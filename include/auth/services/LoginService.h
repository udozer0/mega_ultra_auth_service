#pragma once

#include <auth/crypto/IRefreshTokenGenerator.h>
#include <auth/jwt/IAccessTokenIssuer.h>
#include <auth/repositories/ISessionRepository.h>
#include <auth/repositories/IUserRepository.h>
#include <auth/repositories/SessionRepository.h>
#include <auth/repositories/UserRepository.h>
#include <auth/security/IPasswordVerifier.h>

#include <optional>
#include <string>
#include <memory>

namespace auth::services
{

/**
 * @brief Коды ошибок входа (логина).
 */
enum class LoginError
{
    InvalidRequest,
    InvalidCredentials,
    EmailNotVerified,
    Locked,
    InternalError,
};

/**
 * @brief Результат логина.
 */
struct LoginResult
{
    /** @brief UUID пользователя. */
    std::string userId;
    /** @brief UUID созданной сессии. */
    std::string sessionId;
    /** @brief Access token (JWT) при успешном логине. */
    std::string accessToken;
    /** @brief Refresh token (opaque) при успешном логине. */
    std::string refreshToken;
    /** @brief Время жизни access token в секундах. */
    int expiresIn{0};
    /** @brief Время окончания блокировки (если применимо). */
    std::optional<std::string> lockedUntil;
};

/**
 * @brief Сервис входа пользователя.
 *
 * Реализует логику из iter3.md:
 * - поиск пользователя по email/masterKey;
 * - проверка блокировки (3 попытки -> lock 3 минуты);
 * - запрет логина по email для непроверенного email;
 * - проверка пароля (Argon2id);
 * - создание записи в sessions.
 */
class LoginService final
{
public:
    /**
     * @brief Создать сервис на интерфейсах (для unit-тестов).
     * @param userRepo Репозиторий пользователей.
     * @param sessionRepo Репозиторий сессий.
     * @param passwordVerifier Проверка пароля.
     * @param refreshTokenGenerator Генератор refresh токена.
     * @param accessTokenIssuer Генератор access token.
     */
    LoginService(auth::repositories::IUserRepository &userRepo,
                 auth::repositories::ISessionRepository &sessionRepo,
                 auth::security::IPasswordVerifier &passwordVerifier,
                 auth::crypto::IRefreshTokenGenerator &refreshTokenGenerator,
                 auth::jwt::IAccessTokenIssuer &accessTokenIssuer);

    /**
     * @brief Создать сервис.
     * @param userRepo Репозиторий пользователей.
     * @param sessionRepo Репозиторий сессий.
     */
    LoginService(auth::repositories::UserRepository userRepo,
                 auth::repositories::SessionRepository sessionRepo);

    /**
     * @brief Выполнить логин.
     *
     * Требования:
     * - должен быть указан ровно один идентификатор: `email` или `masterKey`;
     * - `password` и `deviceId` обязательны и не пустые.
     *
     * При успехе:
     * - сбрасывает `failed_attempts` и `locked_until`;
     * - создаёт запись `sessions`.
     *
     * @param email Email (опционально).
     * @param masterKey MasterKey (опционально).
     * @param password Пароль.
     * @param deviceId Идентификатор устройства.
     * @param ip IP клиента (опционально).
     * @param userAgent User-Agent (опционально).
     * @param out Результат (заполняется при успехе и при Locked).
     * @return Код ошибки или `std::nullopt` при успехе.
     */
    std::optional<LoginError> login(const std::optional<std::string> &email,
                                    const std::optional<std::string> &masterKey,
                                    const std::string &password,
                                    const std::string &deviceId,
                                    const std::optional<std::string> &ip,
                                    const std::optional<std::string> &userAgent,
                                    LoginResult &out);

private:
    auth::repositories::IUserRepository *userRepo_{nullptr};
    auth::repositories::ISessionRepository *sessionRepo_{nullptr};
    auth::security::IPasswordVerifier *passwordVerifier_{nullptr};
    auth::crypto::IRefreshTokenGenerator *refreshTokenGenerator_{nullptr};
    auth::jwt::IAccessTokenIssuer *accessTokenIssuer_{nullptr};

    std::optional<auth::repositories::UserRepository> ownedUserRepo_;
    std::optional<auth::repositories::SessionRepository> ownedSessionRepo_;
    std::unique_ptr<auth::security::IPasswordVerifier> ownedPasswordVerifier_;
    std::unique_ptr<auth::crypto::IRefreshTokenGenerator> ownedRefreshTokenGenerator_;
    std::unique_ptr<auth::jwt::IAccessTokenIssuer> ownedAccessTokenIssuer_;
};

}  // namespace auth::services
