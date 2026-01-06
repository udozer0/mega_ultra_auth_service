#include <auth/services/PasswordResetService.h>

#include "mocks/MockOutboxRepository.h"
#include "mocks/MockPasswordResetRepository.h"
#include "mocks/MockRawTokenGenerator.h"
#include "mocks/MockSessionRepository.h"
#include "mocks/MockUserRepository.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::_;
using ::testing::Return;

namespace
{

TEST(PasswordResetServiceTest, Forgot_NonExistingEmail_DoesNothing)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockPasswordResetRepository resetRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::repositories::MockOutboxRepository outboxRepo;
    auth::crypto::MockRawTokenGenerator tokenGen;

    auth::services::PasswordResetService svc(userRepo, resetRepo, sessionRepo, outboxRepo, tokenGen);

    EXPECT_CALL(userRepo, findByEmail("u@e.com"))
        .WillOnce(Return(std::optional<auth::models::User>{}));

    svc.forgot("u@e.com");
}

TEST(PasswordResetServiceTest, Forgot_ExistingEmail_CreatesTokenAndOutbox)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockPasswordResetRepository resetRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::repositories::MockOutboxRepository outboxRepo;
    auth::crypto::MockRawTokenGenerator tokenGen;

    auth::services::PasswordResetService svc(userRepo, resetRepo, sessionRepo, outboxRepo, tokenGen);

    auth::models::User u;
    u.id = "u1";

    EXPECT_CALL(userRepo, findByEmail("u@e.com"))
        .WillOnce(Return(u));

    EXPECT_CALL(resetRepo, invalidateAllActiveForUser("u1"));
    EXPECT_CALL(tokenGen, generate(32))
        .WillOnce(Return("raw"));

    auth::models::PasswordReset pr;
    pr.id = "r1";
    pr.userId = "u1";
    pr.resetTokenHash = "h";

    EXPECT_CALL(resetRepo, create("u1", _, _))
        .WillOnce(Return(pr));

    EXPECT_CALL(outboxRepo, enqueue("password_reset", "u@e.com", _));

    svc.forgot("u@e.com");
}

TEST(PasswordResetServiceTest, Reset_InvalidToken_ReturnsInvalidOrExpired)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockPasswordResetRepository resetRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::repositories::MockOutboxRepository outboxRepo;
    auth::crypto::MockRawTokenGenerator tokenGen;

    auth::services::PasswordResetService svc(userRepo, resetRepo, sessionRepo, outboxRepo, tokenGen);

    EXPECT_CALL(resetRepo, findActiveValidByTokenHash(_))
        .WillOnce(Return(std::optional<auth::models::PasswordReset>{}));

    const auto err = svc.reset("raw", "newpass");
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::PasswordResetError::InvalidOrExpiredToken);
}

TEST(PasswordResetServiceTest, Reset_Success_UpdatesAndRevokes)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockPasswordResetRepository resetRepo;
    auth::repositories::MockSessionRepository sessionRepo;
    auth::repositories::MockOutboxRepository outboxRepo;
    auth::crypto::MockRawTokenGenerator tokenGen;

    auth::services::PasswordResetService svc(userRepo, resetRepo, sessionRepo, outboxRepo, tokenGen);

    auth::models::PasswordReset pr;
    pr.id = "r1";
    pr.userId = "u1";
    pr.resetTokenHash = "h";

    EXPECT_CALL(resetRepo, findActiveValidByTokenHash(_))
        .WillOnce(Return(pr));

    EXPECT_CALL(userRepo, updatePasswordHashAndBumpTokenVersion("u1", _));
    EXPECT_CALL(resetRepo, markUsed("r1"));
    EXPECT_CALL(sessionRepo, revokeAllForUser("u1"))
        .WillOnce(Return(1));

    const auto err = svc.reset("raw", "newpass");
    EXPECT_FALSE(err.has_value());
}

}  // namespace
