#pragma once

#include <auth/jwt/JwtService.h>

#include <optional>
#include <string>

namespace auth::jwt
{

/**
 * @brief Интерфейс верификации access token для unit-тестирования guard'ов.
 */
class IAccessTokenVerifier
{
public:
    virtual ~IAccessTokenVerifier() = default;

    /**
     * @brief Проверить и распарсить access token.
     * @param token JWT строка.
     * @return Извлечённые claims или std::nullopt при ошибке.
     */
    virtual std::optional<auth::jwt::AccessTokenClaims> verify(const std::string &token) = 0;
};

}  // namespace auth::jwt
