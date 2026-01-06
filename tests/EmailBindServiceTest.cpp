#include <auth/services/EmailBindService.h>

#include "mocks/MockEmailVerificationRepository.h"
#include "mocks/MockOutboxRepository.h"
#include "mocks/MockRawTokenGenerator.h"
#include "mocks/MockUserRepository.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::_;
using ::testing::Return;

namespace
{

TEST(EmailBindServiceTest, StartBind_EmailAlreadyRegistered_Returns409)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockEmailVerificationRepository emailVerRepo;
    auth::repositories::MockOutboxRepository outboxRepo;
    auth::crypto::MockRawTokenGenerator tokenGen;

    auth::services::EmailBindService svc(userRepo, emailVerRepo, outboxRepo, tokenGen);

    auth::models::User u;
    u.id = "u1";

    auth::models::User existing;
    existing.id = "u2";

    EXPECT_CALL(userRepo, findById("u1"))
        .WillOnce(Return(u));
    EXPECT_CALL(userRepo, findByEmail("new@example.com"))
        .WillOnce(Return(existing));

    const auto err = svc.startBind("u1", "new@example.com");
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::EmailBindError::EmailAlreadyRegistered);
}

TEST(EmailBindServiceTest, StartBind_Success_CreatesTokenAndOutbox)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockEmailVerificationRepository emailVerRepo;
    auth::repositories::MockOutboxRepository outboxRepo;
    auth::crypto::MockRawTokenGenerator tokenGen;

    auth::services::EmailBindService svc(userRepo, emailVerRepo, outboxRepo, tokenGen);

    auth::models::User u;
    u.id = "u1";

    EXPECT_CALL(userRepo, findById("u1"))
        .WillOnce(Return(u));
    EXPECT_CALL(userRepo, findByEmail("new@example.com"))
        .WillOnce(Return(std::optional<auth::models::User>{}));

    EXPECT_CALL(emailVerRepo, invalidateAllActiveForUser("u1"));
    EXPECT_CALL(tokenGen, generate(32))
        .WillOnce(Return("raw"));

    auth::models::EmailVerification ver;
    ver.id = "v1";
    ver.userId = "u1";
    ver.tokenHash = "h";
    ver.pendingEmail = "new@example.com";

    EXPECT_CALL(emailVerRepo, createForBind("u1", _, "new@example.com", _))
        .WillOnce(Return(ver));

    EXPECT_CALL(outboxRepo, enqueue("email_bind_verification", "new@example.com", _));

    const auto err = svc.startBind("u1", "new@example.com");
    EXPECT_FALSE(err.has_value());
}

TEST(EmailBindServiceTest, ConfirmBind_InvalidToken_ReturnsInvalidOrExpired)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockEmailVerificationRepository emailVerRepo;
    auth::repositories::MockOutboxRepository outboxRepo;
    auth::crypto::MockRawTokenGenerator tokenGen;

    auth::services::EmailBindService svc(userRepo, emailVerRepo, outboxRepo, tokenGen);

    EXPECT_CALL(emailVerRepo, findActiveValidByTokenHash(_))
        .WillOnce(Return(std::optional<auth::models::EmailVerification>{}));

    const auto err = svc.confirmBind("raw");
    ASSERT_TRUE(err.has_value());
    EXPECT_EQ(*err, auth::services::EmailBindError::InvalidOrExpiredToken);
}

TEST(EmailBindServiceTest, ConfirmBind_Success_SetsEmailAndMarksUsed)
{
    auth::repositories::MockUserRepository userRepo;
    auth::repositories::MockEmailVerificationRepository emailVerRepo;
    auth::repositories::MockOutboxRepository outboxRepo;
    auth::crypto::MockRawTokenGenerator tokenGen;

    auth::services::EmailBindService svc(userRepo, emailVerRepo, outboxRepo, tokenGen);

    auth::models::EmailVerification ver;
    ver.id = "v1";
    ver.userId = "u1";
    ver.tokenHash = "h";
    ver.pendingEmail = "new@example.com";

    EXPECT_CALL(emailVerRepo, findActiveValidByTokenHash(_))
        .WillOnce(Return(ver));

    EXPECT_CALL(userRepo, findByEmail("new@example.com"))
        .WillOnce(Return(std::optional<auth::models::User>{}));

    EXPECT_CALL(userRepo, setEmailAndVerified("u1", "new@example.com"));
    EXPECT_CALL(emailVerRepo, markUsed("v1"));

    const auto err = svc.confirmBind("raw");
    EXPECT_FALSE(err.has_value());
}

}  // namespace
