#include <auth/jwt/JwtAccessTokenVerifier.h>

#include <auth/jwt/JwtService.h>

namespace auth::jwt
{

std::optional<auth::jwt::AccessTokenClaims> JwtAccessTokenVerifier::verify(const std::string &token)
{
    return auth::jwt::JwtService::verifyAccessToken(token);
}

}  // namespace auth::jwt
