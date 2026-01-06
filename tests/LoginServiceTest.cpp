#include <auth/services/LoginService.h>

#include "mocks/MockAccessTokenIssuer.h"
#include "mocks/MockPasswordVerifier.h"
#include "mocks/MockRefreshTokenGenerator.h"
#include "mocks/MockSessionRepository.h"
#include "mocks/MockUserRepository.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::_;
using ::testing::Return;

namespace
{

TEST(LoginServiceTest, InvalidRequest_WhenNoIdentifier)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::security::MockPasswordVerifier passwordVerifier;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::LoginService svc(userRepo, sessionRepo, passwordVerifier, refreshGen, issuer);

    auth::services::LoginResult out;
    const auto err = svc.login(std::nullopt,
                               std::nullopt,
                               "123",
                               "dev-1",
                               std::nullopt,
                               std::nullopt,
                               out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::LoginError::InvalidRequest);
}

TEST(LoginServiceTest, InvalidCredentials_WhenUserNotFound)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::security::MockPasswordVerifier passwordVerifier;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    EXPECT_CALL(userRepo, findByMasterKey("MK"))
        .WillOnce(Return(std::nullopt));

    auth::services::LoginService svc(userRepo, sessionRepo, passwordVerifier, refreshGen, issuer);

    auth::services::LoginResult out;
    const auto err = svc.login(std::nullopt,
                               std::make_optional<std::string>("MK"),
                               "123",
                               "dev-1",
                               std::nullopt,
                               std::nullopt,
                               out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::LoginError::InvalidCredentials);
}

TEST(LoginServiceTest, EmailNotVerified_WhenEmailLoginAndNotVerified)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::security::MockPasswordVerifier passwordVerifier;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::models::User u;
    u.id = "u1";
    u.email = "user@example.com";
    u.emailVerified = false;
    u.passwordHash = "ph";

    EXPECT_CALL(userRepo, findByEmail("user@example.com"))
        .WillOnce(Return(u));

    auth::services::LoginService svc(userRepo, sessionRepo, passwordVerifier, refreshGen, issuer);

    auth::services::LoginResult out;
    const auto err = svc.login(std::make_optional<std::string>("user@example.com"),
                               std::nullopt,
                               "123",
                               "dev-1",
                               std::nullopt,
                               std::nullopt,
                               out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::LoginError::EmailNotVerified);
}

TEST(LoginServiceTest, Locked_WhenThirdFailedAttemptTriggersLock)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::security::MockPasswordVerifier passwordVerifier;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::models::User u;
    u.id = "u1";
    u.masterKey = "MK";
    u.emailVerified = true;
    u.passwordHash = "ph";

    EXPECT_CALL(userRepo, findByMasterKey("MK"))
        .WillOnce(Return(u));

    EXPECT_CALL(passwordVerifier, verify("wrong", "ph"))
        .WillOnce(Return(false));

    auth::repositories::AuthStateUpdate state;
    state.failedAttempts = 3;
    state.lockedUntil = std::make_optional<std::string>("2026-01-01T00:00:00Z");

    EXPECT_CALL(userRepo, incrementFailedAttemptsAndMaybeLock("u1"))
        .WillOnce(Return(state));

    auth::services::LoginService svc(userRepo, sessionRepo, passwordVerifier, refreshGen, issuer);

    auth::services::LoginResult out;
    const auto err = svc.login(std::nullopt,
                               std::make_optional<std::string>("MK"),
                               "wrong",
                               "dev-1",
                               std::nullopt,
                               std::nullopt,
                               out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::LoginError::Locked);
    ASSERT_TRUE(out.lockedUntil.has_value());
}

TEST(LoginServiceTest, Success_ResetsAuthState_RevokesDeviceSessions_CreatesSession_ReturnsTokens)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::security::MockPasswordVerifier passwordVerifier;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::models::User u;
    u.id = "u1";
    u.masterKey = "MK";
    u.emailVerified = true;
    u.passwordHash = "ph";
    u.tokenVersion = 7;

    EXPECT_CALL(userRepo, findByMasterKey("MK"))
        .WillOnce(Return(u));

    EXPECT_CALL(passwordVerifier, verify("123", "ph"))
        .WillOnce(Return(true));

    EXPECT_CALL(userRepo, resetAuthState("u1"))
        .Times(1);

    EXPECT_CALL(sessionRepo, revokeAllForDevice("u1", "dev-1"))
        .WillOnce(Return(1));

    auth::crypto::RefreshTokenPair pair;
    pair.raw = "r1";
    pair.hash = "h1";
    EXPECT_CALL(refreshGen, generate())
        .WillOnce(Return(pair));

    auth::models::Session s;
    s.id = "sid1";
    s.userId = "u1";
    s.deviceId = "dev-1";
    s.refreshTokenHash = "h1";
    EXPECT_CALL(sessionRepo, createSession("u1", "dev-1", "h1", _, _))
        .WillOnce(Return(s));

    EXPECT_CALL(issuer, createAccessToken("u1", "sid1", 7))
        .WillOnce(Return("jwt1"));
    EXPECT_CALL(issuer, accessTtlSeconds())
        .WillOnce(Return(900));

    auth::services::LoginService svc(userRepo, sessionRepo, passwordVerifier, refreshGen, issuer);

    auth::services::LoginResult out;
    const auto err = svc.login(std::nullopt,
                               std::make_optional<std::string>("MK"),
                               "123",
                               "dev-1",
                               std::nullopt,
                               std::nullopt,
                               out);

    EXPECT_FALSE(err.has_value());
    EXPECT_EQ(out.userId, "u1");
    EXPECT_EQ(out.sessionId, "sid1");
    EXPECT_EQ(out.accessToken, "jwt1");
    EXPECT_EQ(out.refreshToken, "r1");
    EXPECT_EQ(out.expiresIn, 900);
}

}  // namespace
