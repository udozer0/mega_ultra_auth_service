#include <auth/jwt/JwtAccessTokenIssuer.h>

#include <auth/jwt/JwtService.h>

namespace auth::jwt
{

std::string JwtAccessTokenIssuer::createAccessToken(const std::string &userId,
                                                    const std::string &sessionId,
                                                    int tokenVersion)
{
    return auth::jwt::JwtService::createAccessToken(userId, sessionId, tokenVersion);
}

int JwtAccessTokenIssuer::accessTtlSeconds()
{
    return auth::jwt::JwtService::accessTtlSeconds();
}

}  // namespace auth::jwt
