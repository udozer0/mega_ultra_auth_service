#pragma once

#include <auth/jwt/IAccessTokenVerifier.h>
#include <auth/repositories/IUserRepository.h>

#include <optional>
#include <string>

namespace auth::security
{

/**
 * @brief Результат успешной авторизации по access token.
 */
struct AuthorizedUser
{
    /** @brief UUID пользователя (sub). */
    std::string userId;
    /** @brief UUID текущей сессии (sid). */
    std::string sessionId;
};

/**
 * @brief Ошибка авторизации по access token.
 */
enum class AccessGuardError
{
    /** @brief Ошибки нет. */
    Ok = 0,
    /** @brief Access token невалиден (подпись/exp/iss/aud/claims). */
    InvalidToken,
    /** @brief Пользователь не найден. */
    UserNotFound,
    /** @brief tv из токена не совпадает с users.token_version. */
    TokenVersionMismatch,
    /** @brief Внутренняя ошибка (например, исключение в репозитории). */
    InternalError,
};

/**
 * @brief Мини-guard для access JWT (JWT verify + token_version check).
 */
class AccessGuard final
{
public:
    /**
     * @brief Создать guard.
     * @param verifier Верификатор access token.
     * @param userRepo Репозиторий пользователей.
     */
    AccessGuard(auth::jwt::IAccessTokenVerifier &verifier, auth::repositories::IUserRepository &userRepo);

    /**
     * @brief Авторизовать пользователя по access token.
     * @param token JWT строка.
     * @param errorOut Ошибка (если не Ok).
     * @return AuthorizedUser при успехе.
     */
    std::optional<AuthorizedUser> authorize(const std::string &token, AccessGuardError &errorOut);

private:
    auth::jwt::IAccessTokenVerifier *verifier_{nullptr};
    auth::repositories::IUserRepository *userRepo_{nullptr};
};

}  // namespace auth::security
