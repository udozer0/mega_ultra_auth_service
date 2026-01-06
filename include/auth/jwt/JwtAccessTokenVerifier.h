#pragma once

#include <auth/jwt/IAccessTokenVerifier.h>

namespace auth::jwt
{

/**
 * @brief Реализация IAccessTokenVerifier на базе JwtService.
 */
class JwtAccessTokenVerifier final : public IAccessTokenVerifier
{
public:
    /** @brief Проверить access token через JwtService::verifyAccessToken. */
    std::optional<auth::jwt::AccessTokenClaims> verify(const std::string &token) override;
};

}  // namespace auth::jwt
