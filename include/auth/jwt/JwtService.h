#pragma once

#include <json/value.h>

#include <optional>
#include <string>

namespace auth::jwt
{

/**
 * @brief Claims access token, необходимые для session-management.
 */
struct AccessTokenClaims
{
    /** @brief UUID пользователя (sub). */
    std::string userId;
    /** @brief UUID текущей сессии (sid). */
    std::string sessionId;
    /** @brief Версия токена (tv). */
    int tokenVersion{0};
};

/**
 * @brief Сервис для генерации access token (JWT) и публикации JWKS.
 *
 * JWT:
 * - алгоритм подписи: RS256
 * - claims: iss, aud, sub, sid, tv, iat, exp
 *
 * Ключи:
 * - приватный ключ читается из файла `JWT_PRIVATE_KEY_PATH`
 *   (либо может быть передан напрямую через `JWT_PRIVATE_KEY_PEM`)
 * - публичная часть публикуется через endpoint `/.well-known/jwks.json`
 */
class JwtService final
{
public:
    /**
     * @brief Инициализировать JWT конфигурацию и RSA ключ.
     *
     * Требуемые переменные окружения:
     * - `JWT_PRIVATE_KEY_PATH` (или `JWT_PRIVATE_KEY_PEM`)
     *
     * Опциональные:
     * - `JWT_ISSUER` (default: "auth-service")
     * - `JWT_AUDIENCE` (default: "internal")
     * - `ACCESS_TTL_SECONDS` (default: 900)
     *
     * @throws std::runtime_error при ошибках чтения ключа/конфига.
     */
    static void initFromEnv();

    /**
     * @brief Сгенерировать access token (JWT RS256).
     *
     * @param userId UUID пользователя (sub).
     * @param sessionId UUID сессии (sid).
     * @param tokenVersion Текущая версия токена (tv).
     * @return JWT строка.
     */
    static std::string createAccessToken(const std::string &userId,
                                         const std::string &sessionId,
                                         int tokenVersion);

    /**
     * @brief Проверить и распарсить access token.
     *
     * Проверки:
     * - подпись RS256
     * - exp
     * - iss/aud
     * - обязательные claims: sub, sid, tv
     *
     * @param token JWT строка.
     * @return Извлечённые claims (sub, sid, tv) или std::nullopt при ошибке.
     *
     * @note Side effects (DB writes): отсутствуют.
     *
     * @security:
     * - метод не проверяет `users.token_version` (это делает AccessGuard);
     * - при любой ошибке возвращает `std::nullopt`.
     */
    static std::optional<AccessTokenClaims> verifyAccessToken(const std::string &token);

    /**
     * @brief Вернуть TTL access token в секундах.
     */
    static int accessTtlSeconds();

    /**
     * @brief Вернуть JWKS документ.
     */
    static Json::Value jwks();

private:
    JwtService() = delete;
};

}  // namespace auth::jwt
