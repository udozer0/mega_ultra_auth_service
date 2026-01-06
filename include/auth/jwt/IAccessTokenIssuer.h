#pragma once

#include <string>

namespace auth::jwt
{

/**
 * @brief Интерфейс генерации access token для unit-тестов.
 */
class IAccessTokenIssuer
{
public:
    virtual ~IAccessTokenIssuer() = default;

    /**
     * @brief Создать access token.
     *
     * @param userId UUID пользователя.
     * @param sessionId UUID сессии.
     * @param tokenVersion Версия токенов пользователя.
     * @return JWT access token (строка).
     */
    virtual std::string createAccessToken(const std::string &userId,
                                          const std::string &sessionId,
                                          int tokenVersion) = 0;

    /**
     * @brief Вернуть TTL access token в секундах.
     * @return TTL в секундах.
     */
    virtual int accessTtlSeconds() = 0;
};

}  // namespace auth::jwt
