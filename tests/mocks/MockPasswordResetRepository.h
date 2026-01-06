#pragma once

#include <auth/repositories/IPasswordResetRepository.h>

#include <gmock/gmock.h>

namespace auth::repositories
{

class MockPasswordResetRepository final : public IPasswordResetRepository
{
public:
    MOCK_METHOD(void, invalidateAllActiveForUser, (const std::string &userId), (override));

    MOCK_METHOD(auth::models::PasswordReset,
                create,
                (const std::string &userId, const std::string &tokenHash, const std::string &expiresAt),
                (override));

    MOCK_METHOD(std::optional<auth::models::PasswordReset>,
                findActiveValidByTokenHash,
                (const std::string &tokenHash),
                (override));

    MOCK_METHOD(void, markUsed, (const std::string &id), (override));
};

}  // namespace auth::repositories
