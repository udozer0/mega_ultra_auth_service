#pragma once

#include <auth/jwt/IAccessTokenVerifier.h>

#include <gmock/gmock.h>

namespace auth::jwt
{

class MockAccessTokenVerifier final : public IAccessTokenVerifier
{
public:
    MOCK_METHOD(std::optional<auth::jwt::AccessTokenClaims>, verify, (const std::string &token), (override));
};

}  // namespace auth::jwt
