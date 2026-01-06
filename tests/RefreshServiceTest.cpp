#include <auth/services/RefreshService.h>

#include "mocks/MockAccessTokenIssuer.h"
#include "mocks/MockRefreshTokenGenerator.h"
#include "mocks/MockSessionRepository.h"
#include "mocks/MockUserRepository.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::_;
using ::testing::Return;

namespace
{

TEST(RefreshServiceTest, InvalidRequest_WhenEmptyToken)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::RefreshService svc(userRepo, sessionRepo, refreshGen, issuer);

    auth::services::RefreshResult out;
    const auto err = svc.refresh("", out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::RefreshError::InvalidRequest);
}

TEST(RefreshServiceTest, InvalidRefresh_WhenNoActiveSession)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    EXPECT_CALL(sessionRepo, findActiveByRefreshHash(_))
        .WillOnce(Return(std::nullopt));

    auth::services::RefreshService svc(userRepo, sessionRepo, refreshGen, issuer);

    auth::services::RefreshResult out;
    const auto err = svc.refresh("raw", out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::RefreshError::InvalidRefresh);
}

TEST(RefreshServiceTest, Success_Rotation_CreatesNewSession_RevokesOld_ReturnsNewTokens)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::models::Session oldS;
    oldS.id = "sid_old";
    oldS.userId = "u1";
    oldS.deviceId = "dev-1";
    oldS.refreshTokenHash = "oldhash";
    oldS.createdAt = "2099-01-01T00:00:00Z";  // not expired

    EXPECT_CALL(sessionRepo, findActiveByRefreshHash(_))
        .WillOnce(Return(oldS));

    auth::models::User u;
    u.id = "u1";
    u.tokenVersion = 3;
    EXPECT_CALL(userRepo, findById("u1"))
        .WillOnce(Return(u));

    auth::crypto::RefreshTokenPair pair;
    pair.raw = "new_raw";
    pair.hash = "new_hash";
    EXPECT_CALL(refreshGen, generate())
        .WillOnce(Return(pair));

    auth::models::Session newS;
    newS.id = "sid_new";
    newS.userId = "u1";
    newS.deviceId = "dev-1";
    newS.refreshTokenHash = "new_hash";
    EXPECT_CALL(sessionRepo, createSession("u1", "dev-1", "new_hash", _, _))
        .WillOnce(Return(newS));

    EXPECT_CALL(sessionRepo, revokeSession("sid_old", "sid_new"))
        .Times(1);

    EXPECT_CALL(issuer, createAccessToken("u1", "sid_new", 3))
        .WillOnce(Return("jwt_new"));

    EXPECT_CALL(issuer, accessTtlSeconds())
        .WillOnce(Return(900));

    auth::services::RefreshService svc(userRepo, sessionRepo, refreshGen, issuer);

    auth::services::RefreshResult out;
    const auto err = svc.refresh("raw", out);

    EXPECT_FALSE(err.has_value());
    EXPECT_EQ(out.accessToken, "jwt_new");
    EXPECT_EQ(out.refreshToken, "new_raw");
    EXPECT_EQ(out.expiresIn, 900);
}

}  // namespace
