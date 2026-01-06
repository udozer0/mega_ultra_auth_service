#pragma once

#include <auth/crypto/IRefreshTokenGenerator.h>
#include <auth/jwt/IAccessTokenIssuer.h>
#include <auth/repositories/ISessionRepository.h>
#include <auth/repositories/IUserRepository.h>
#include <auth/repositories/SessionRepository.h>
#include <auth/repositories/UserRepository.h>

#include <optional>
#include <string>
#include <memory>

namespace auth::services
{

/**
 * @brief Коды ошибок refresh.
 */
enum class RefreshError
{
    InvalidRequest,
    InvalidRefresh,
    InternalError,
};

/**
 * @brief Результат refresh.
 */
struct RefreshResult
{
    /** @brief Новый access token (JWT). */
    std::string accessToken;
    /** @brief Новый refresh token (opaque). */
    std::string refreshToken;
    /** @brief Время жизни access token в секундах. */
    int expiresIn{0};
};

/**
 * @brief Сервис обновления токенов по refresh token.
 *
 * Реализует строгую rotation:
 * - старый refresh становится недействительным
 * - создаётся новая session
 * - старая session помечается revoked_at и replaced_by
 */
class RefreshService final
{
public:
    /**
     * @brief Создать сервис на интерфейсах (для unit-тестов).
     * @param userRepo Репозиторий пользователей.
     * @param sessionRepo Репозиторий сессий.
     * @param refreshTokenGenerator Генератор refresh токена.
     * @param accessTokenIssuer Генератор access token.
     */
    RefreshService(auth::repositories::IUserRepository &userRepo,
                  auth::repositories::ISessionRepository &sessionRepo,
                  auth::crypto::IRefreshTokenGenerator &refreshTokenGenerator,
                  auth::jwt::IAccessTokenIssuer &accessTokenIssuer);

    /**
     * @brief Создать сервис.
     * @param userRepo Репозиторий пользователей.
     * @param sessionRepo Репозиторий сессий.
     */
    RefreshService(auth::repositories::UserRepository userRepo,
                  auth::repositories::SessionRepository sessionRepo);

    /**
     * @brief Выполнить refresh.
     *
     * @param refreshTokenRaw Raw refresh token (opaque) от клиента.
     * @param out Результат (заполняется при успехе).
     * @return Код ошибки или `std::nullopt` при успехе.
     */
    std::optional<RefreshError> refresh(const std::string &refreshTokenRaw, RefreshResult &out);

private:
    auth::repositories::IUserRepository *userRepo_{nullptr};
    auth::repositories::ISessionRepository *sessionRepo_{nullptr};
    auth::crypto::IRefreshTokenGenerator *refreshTokenGenerator_{nullptr};
    auth::jwt::IAccessTokenIssuer *accessTokenIssuer_{nullptr};

    std::optional<auth::repositories::UserRepository> ownedUserRepo_;
    std::optional<auth::repositories::SessionRepository> ownedSessionRepo_;
    std::unique_ptr<auth::crypto::IRefreshTokenGenerator> ownedRefreshTokenGenerator_;
    std::unique_ptr<auth::jwt::IAccessTokenIssuer> ownedAccessTokenIssuer_;
};

}  // namespace auth::services
