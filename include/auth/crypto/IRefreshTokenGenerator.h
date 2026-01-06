#pragma once

#include <string>

namespace auth::crypto
{

/**
 * @brief Пара refresh токенов: raw (для клиента) и hash (для хранения в БД).
 */
struct RefreshTokenPair
{
    /**
     * @brief Raw refresh token (base64url), который возвращается клиенту.
     */
    std::string raw;

    /**
     * @brief Хеш refresh token (sha256 hex), который хранится в БД.
     */
    std::string hash;
};

/**
 * @brief Интерфейс генерации refresh токена для unit-тестов.
 */
class IRefreshTokenGenerator
{
public:
    virtual ~IRefreshTokenGenerator() = default;

    /**
     * @brief Сгенерировать новый refresh token.
     * @return Пара raw/hash.
     */
    virtual RefreshTokenPair generate() = 0;
};

}  // namespace auth::crypto
