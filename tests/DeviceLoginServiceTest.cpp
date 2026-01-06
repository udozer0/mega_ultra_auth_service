#include <auth/services/DeviceLoginService.h>

#include <auth/crypto/Crypto.h>

#include "mocks/MockAccessTokenIssuer.h"
#include "mocks/MockDeviceLoginRequestRepository.h"
#include "mocks/MockRawTokenGenerator.h"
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

TEST(DeviceLoginServiceTest, Start_CreatesPendingAndReturnsCode)
{
    auth::repositories::MockDeviceLoginRequestRepository reqRepo;
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRawTokenGenerator rawGen;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::DeviceLoginService svc(reqRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

    auth::models::DeviceLoginRequest created;
    created.id = "rid";

    EXPECT_CALL(rawGen, generate(32)).WillOnce(Return("code_raw"));
    EXPECT_CALL(reqRepo, createPending("devA", _, _, _, _)).WillOnce(Return(created));

    auth::services::DeviceLoginStartResult out;
    const auto err = svc.start("devA", std::nullopt, std::nullopt, out);

    EXPECT_FALSE(err.has_value());
    EXPECT_EQ(out.requestId, "rid");
    EXPECT_EQ(out.code, "code_raw");
    EXPECT_EQ(out.expiresIn, 120);
}

TEST(DeviceLoginServiceTest, Approve_HappyPath)
{
    auth::repositories::MockDeviceLoginRequestRepository reqRepo;
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRawTokenGenerator rawGen;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::DeviceLoginService svc(reqRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

    EXPECT_CALL(reqRepo, approveIfPendingValid("rid", _, "u1"))
        .WillOnce(Return(true));

    const auto err = svc.approve("u1", "rid", "code_raw");

    EXPECT_FALSE(err.has_value());
}

TEST(DeviceLoginServiceTest, Approve_WrongCode_ReturnsInvalidOrExpired)
{
    auth::repositories::MockDeviceLoginRequestRepository reqRepo;
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRawTokenGenerator rawGen;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::DeviceLoginService svc(reqRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

    EXPECT_CALL(reqRepo, approveIfPendingValid("rid", _, "u1"))
        .WillOnce(Return(false));

    const auto err = svc.approve("u1", "rid", "wrong");

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::DeviceLoginError::InvalidOrExpiredRequest);
}

TEST(DeviceLoginServiceTest, Poll_Pending)
{
    auth::repositories::MockDeviceLoginRequestRepository reqRepo;
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRawTokenGenerator rawGen;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::DeviceLoginService svc(reqRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

    auth::models::DeviceLoginRequest r;
    r.id = "rid";
    r.codeHash = auth::crypto::sha256Hex("code_raw");
    r.status = "pending";

    EXPECT_CALL(reqRepo, markExpiredIfNeeded("rid"));
    EXPECT_CALL(reqRepo, findById("rid"))
        .WillOnce(Return(r));

    auth::services::DeviceLoginPollResult out;
    const auto err = svc.poll("rid", "code_raw", std::nullopt, std::nullopt, out);

    EXPECT_FALSE(err.has_value());
    EXPECT_EQ(out.status, auth::services::DeviceLoginPollStatus::Pending);
}

TEST(DeviceLoginServiceTest, Poll_Approved_IssuesTokensAndConsumes)
{
    auth::repositories::MockDeviceLoginRequestRepository reqRepo;
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRawTokenGenerator rawGen;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::DeviceLoginService svc(reqRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

    const auto codeHash = auth::crypto::sha256Hex("code_raw");

    auth::models::DeviceLoginRequest approved;
    approved.id = "rid";
    approved.codeHash = codeHash;
    approved.status = "approved";
    approved.userId = "u1";
    approved.deviceId = "devA";

    auth::models::DeviceLoginRequest consumed = approved;
    consumed.status = "consumed";

    auth::models::User u;
    u.id = "u1";
    u.tokenVersion = 5;

    auth::crypto::RefreshTokenPair refresh;
    refresh.raw = "refresh_raw";
    refresh.hash = "refresh_hash";

    auth::models::Session s;
    s.id = "sid";

    {
        InSequence seq;

        EXPECT_CALL(reqRepo, markExpiredIfNeeded("rid"));
        EXPECT_CALL(reqRepo, findById("rid"))
            .WillOnce(Return(approved));
        EXPECT_CALL(reqRepo, consumeIfApprovedValid("rid", codeHash))
            .WillOnce(Return(consumed));

        EXPECT_CALL(userRepo, findById("u1"))
            .WillOnce(Return(u));

        EXPECT_CALL(sessionRepo, revokeAllForDevice("u1", "devA"))
            .WillOnce(Return(1));

        EXPECT_CALL(refreshGen, generate())
            .WillOnce(Return(refresh));

        EXPECT_CALL(sessionRepo, createSession("u1", "devA", "refresh_hash", _, _))
            .WillOnce(Return(s));

        EXPECT_CALL(issuer, createAccessToken("u1", "sid", 5))
            .WillOnce(Return("jwt"));
        EXPECT_CALL(issuer, accessTtlSeconds())
            .WillOnce(Return(900));
    }

    auth::services::DeviceLoginPollResult out;
    const auto err = svc.poll("rid", "code_raw", std::nullopt, std::nullopt, out);

    EXPECT_FALSE(err.has_value());
    EXPECT_EQ(out.status, auth::services::DeviceLoginPollStatus::Approved);
    EXPECT_EQ(out.accessToken, "jwt");
    EXPECT_EQ(out.refreshToken, "refresh_raw");
    EXPECT_EQ(out.expiresIn, 900);
}

TEST(DeviceLoginServiceTest, Poll_Consumed_ReturnsInvalidOrExpired)
{
    auth::repositories::MockDeviceLoginRequestRepository reqRepo;
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRawTokenGenerator rawGen;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::DeviceLoginService svc(reqRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

    auth::models::DeviceLoginRequest r;
    r.id = "rid";
    r.codeHash = auth::crypto::sha256Hex("code_raw");
    r.status = "consumed";

    EXPECT_CALL(reqRepo, markExpiredIfNeeded("rid"));
    EXPECT_CALL(reqRepo, findById("rid"))
        .WillOnce(Return(r));

    auth::services::DeviceLoginPollResult out;
    const auto err = svc.poll("rid", "code_raw", std::nullopt, std::nullopt, out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::DeviceLoginError::InvalidOrExpiredRequest);
}

TEST(DeviceLoginServiceTest, Poll_Expired_ReturnsInvalidOrExpired)
{
    auth::repositories::MockDeviceLoginRequestRepository reqRepo;
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::crypto::MockRawTokenGenerator rawGen;
    auth::crypto::MockRefreshTokenGenerator refreshGen;
    auth::jwt::MockAccessTokenIssuer issuer;

    auth::services::DeviceLoginService svc(reqRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

    auth::models::DeviceLoginRequest r;
    r.id = "rid";
    r.codeHash = auth::crypto::sha256Hex("code_raw");
    r.status = "expired";

    EXPECT_CALL(reqRepo, markExpiredIfNeeded("rid"));
    EXPECT_CALL(reqRepo, findById("rid"))
        .WillOnce(Return(r));

    auth::services::DeviceLoginPollResult out;
    const auto err = svc.poll("rid", "code_raw", std::nullopt, std::nullopt, out);

    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::DeviceLoginError::InvalidOrExpiredRequest);
}

}  // namespace
