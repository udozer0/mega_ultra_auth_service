#pragma once

#include <auth/repositories/IEmailVerificationRepository.h>

#include <gmock/gmock.h>

namespace auth::repositories
{

class MockEmailVerificationRepository final : public IEmailVerificationRepository
{
public:
    MOCK_METHOD(void, invalidateAllActiveForUser, (const std::string &userId), (override));

    MOCK_METHOD(auth::models::EmailVerification,
                create,
                (const std::string &userId, const std::string &tokenHash, const std::string &expiresAt),
                (override));

    MOCK_METHOD(auth::models::EmailVerification,
                createForBind,
                (const std::string &userId,
                 const std::string &tokenHash,
                 const std::string &pendingEmail,
                 const std::string &expiresAt),
                (override));

    MOCK_METHOD(std::optional<auth::models::EmailVerification>,
                findActiveValidByTokenHash,
                (const std::string &tokenHash),
                (override));

    MOCK_METHOD(void, markUsed, (const std::string &id), (override));
};

}  // namespace auth::repositories
