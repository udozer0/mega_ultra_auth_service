#include <auth/services/LogoutService.h>

#include "mocks/MockSessionRepository.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::_;
using ::testing::Return;

namespace
{

TEST(LogoutServiceTest, InvalidRequest_WhenEmptyToken)
{
    auth::repositories::MockSessionRepository sessionRepo;
    auth::services::LogoutService svc(sessionRepo);

    const auto err = svc.logout("");
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::LogoutError::InvalidRequest);
}

TEST(LogoutServiceTest, Idempotent_WhenSessionNotFound)
{
    auth::repositories::MockSessionRepository sessionRepo;

    EXPECT_CALL(sessionRepo, findActiveByRefreshHash(_))
        .WillOnce(Return(std::nullopt));

    auth::services::LogoutService svc(sessionRepo);

    const auto err = svc.logout("raw");
    EXPECT_FALSE(err.has_value());
}

TEST(LogoutServiceTest, RevokesActiveSession)
{
    auth::repositories::MockSessionRepository sessionRepo;

    auth::models::Session s;
    s.id = "sid";

    EXPECT_CALL(sessionRepo, findActiveByRefreshHash(_))
        .WillOnce(Return(s));

    EXPECT_CALL(sessionRepo, revokeSession("sid"))
        .Times(1);

    auth::services::LogoutService svc(sessionRepo);

    const auto err = svc.logout("raw");
    EXPECT_FALSE(err.has_value());
}

}  // namespace
