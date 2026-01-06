#pragma once

#include <auth/security/IPasswordVerifier.h>

#include <gmock/gmock.h>

namespace auth::security
{

class MockPasswordVerifier : public IPasswordVerifier
{
public:
    MOCK_METHOD(bool, verify, (const std::string &password, const std::string &passwordHash), (override));
};

}  // namespace auth::security
