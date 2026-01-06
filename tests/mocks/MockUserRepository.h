#pragma once

#include <auth/repositories/IUserRepository.h>

#include <gmock/gmock.h>

namespace auth::repositories
{

class MockUserRepository : public IUserRepository
{
public:
    MOCK_METHOD(std::optional<auth::models::User>, findById, (const std::string &userId), (override));
    MOCK_METHOD(std::optional<auth::models::User>, findByEmail, (const std::string &email), (override));
    MOCK_METHOD(std::optional<auth::models::User>, findByMasterKey, (const std::string &masterKey), (override));
    MOCK_METHOD(AuthStateUpdate, incrementFailedAttemptsAndMaybeLock, (const std::string &userId), (override));
    MOCK_METHOD(void, resetAuthState, (const std::string &userId), (override));
    MOCK_METHOD(void,
                updatePasswordHashAndBumpTokenVersion,
                (const std::string &userId, const std::string &newHash),
                (override));
    MOCK_METHOD(void, updatePasswordHash, (const std::string &userId, const std::string &newHash), (override));
    MOCK_METHOD(int, incrementTokenVersion, (const std::string &userId), (override));
    MOCK_METHOD(void, setEmailAndVerified, (const std::string &userId, const std::string &email), (override));
};

}  // namespace auth::repositories
