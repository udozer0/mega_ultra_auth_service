#pragma once

#include <auth/jwt/IAccessTokenIssuer.h>

#include <gmock/gmock.h>

namespace auth::jwt
{

class MockAccessTokenIssuer : public IAccessTokenIssuer
{
public:
    MOCK_METHOD(std::string,
                createAccessToken,
                (const std::string &userId, const std::string &sessionId, int tokenVersion),
                (override));
    MOCK_METHOD(int, accessTtlSeconds, (), (override));
};

}  // namespace auth::jwt
