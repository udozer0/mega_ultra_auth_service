#include <auth/services/PasswordChangeService.h>

#include "mocks/MockAccessTokenIssuer.h"
#include "mocks/MockPasswordVerifier.h"
#include "mocks/MockRefreshTokenGenerator.h"
#include "mocks/MockSessionRepository.h"
#include "mocks/MockUserRepository.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::_;
using ::testing::InSequence;
using ::testing::Return;

namespace
{

TEST(PasswordChangeServiceTest, WeakPassword_NoSideEffects)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::security::MockPasswordVerifier verifier;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::PasswordChangeService svc(userRepo, sessionRepo, verifier, refreshGen, issuer);

    auth::services::PasswordChangeResult out;
    const auto err = svc.changePassword("u1", "sid1", "oldpass", "short", out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::PasswordChangeError::WeakPassword);
}

TEST(PasswordChangeServiceTest, InvalidCurrentPassword_NoSideEffects)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::security::MockPasswordVerifier verifier;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::PasswordChangeService svc(userRepo, sessionRepo, verifier, refreshGen, issuer);

    auth::models::User u;
    u.id = "u1";
    u.passwordHash = "hash";

    auth::models::Session s;
    s.id = "sid1";
    s.userId = "u1";
    s.deviceId = "dev1";

    EXPECT_CALL(userRepo, findById("u1"))
        .WillOnce(Return(u));
    EXPECT_CALL(sessionRepo, findById("sid1"))
        .WillOnce(Return(s));

    EXPECT_CALL(verifier, verify("bad", "hash"))
        .WillOnce(Return(false));

    auth::services::PasswordChangeResult out;
    const auto err = svc.changePassword("u1", "sid1", "bad", "12345678", out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::PasswordChangeError::InvalidCurrentPassword);
}

TEST(PasswordChangeServiceTest, Success_RevokesAndBumpsAndReturnsNewTokens)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::security::MockPasswordVerifier verifier;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::PasswordChangeService svc(userRepo, sessionRepo, verifier, refreshGen, issuer);

    auth::models::User u;
    u.id = "u1";
    u.passwordHash = "hash";

    auth::models::Session oldS;
    oldS.id = "sid1";
    oldS.userId = "u1";
    oldS.deviceId = "dev1";

    auth::crypto::RefreshTokenPair newRefresh;
    newRefresh.raw = "refresh_raw";
    newRefresh.hash = "refresh_hash";

    auth::models::Session newS;
    newS.id = "sid_new";
    newS.userId = "u1";
    newS.deviceId = "dev1";

    {
        InSequence seq;

        EXPECT_CALL(userRepo, findById("u1"))
            .WillOnce(Return(u));
        EXPECT_CALL(sessionRepo, findById("sid1"))
            .WillOnce(Return(oldS));
        EXPECT_CALL(verifier, verify("oldpass", "hash"))
            .WillOnce(Return(true));

        EXPECT_CALL(userRepo, updatePasswordHash("u1", _));
        EXPECT_CALL(userRepo, incrementTokenVersion("u1"))
            .WillOnce(Return(7));

        EXPECT_CALL(sessionRepo, revokeAllExcept("u1", "sid1"))
            .WillOnce(Return(3));

        EXPECT_CALL(refreshGen, generate())
            .WillOnce(Return(newRefresh));

        EXPECT_CALL(sessionRepo, createSession("u1", "dev1", "refresh_hash", _, _))
            .WillOnce(Return(newS));

        EXPECT_CALL(sessionRepo, revokeSession("sid1", "sid_new"));

        EXPECT_CALL(issuer, createAccessToken("u1", "sid_new", 7))
            .WillOnce(Return("jwt_new"));
        EXPECT_CALL(issuer, accessTtlSeconds())
            .WillOnce(Return(900));
    }

    auth::services::PasswordChangeResult out;
    const auto err = svc.changePassword("u1", "sid1", "oldpass", "12345678", out);

    EXPECT_FALSE(err.has_value());
    EXPECT_EQ(out.accessToken, "jwt_new");
    EXPECT_EQ(out.refreshToken, "refresh_raw");
    EXPECT_EQ(out.expiresIn, 900);
    EXPECT_EQ(out.revokedCount, 3u);
}

}  // namespace
