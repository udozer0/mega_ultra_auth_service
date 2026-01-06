#pragma once

#include <auth/jwt/IAccessTokenIssuer.h>

namespace auth::jwt
{

/**
 * @brief Реализация IAccessTokenIssuer поверх JwtService.
 */
class JwtAccessTokenIssuer final : public IAccessTokenIssuer
{
public:
    /**
     * @brief Создать access token.
     * @param userId UUID пользователя.
     * @param sessionId UUID сессии.
     * @param tokenVersion Версия токенов пользователя.
     * @return JWT (строка).
     */
    std::string createAccessToken(const std::string &userId,
                                  const std::string &sessionId,
                                  int tokenVersion) override;

    /**
     * @brief Вернуть TTL access token в секундах.
     */
    int accessTtlSeconds() override;
};

}  // namespace auth::jwt
