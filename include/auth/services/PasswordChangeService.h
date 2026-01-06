#pragma once

#include <auth/crypto/IRefreshTokenGenerator.h>
#include <auth/jwt/IAccessTokenIssuer.h>
#include <auth/repositories/ISessionRepository.h>
#include <auth/repositories/IUserRepository.h>
#include <auth/security/IPasswordVerifier.h>

#include <optional>
#include <string>

namespace auth::services
{

/**
 * @brief Ошибка смены пароля.
 */
enum class PasswordChangeError
{
    InvalidRequest,
    InvalidAccess,
    InvalidCurrentPassword,
    WeakPassword,
    InternalError,
};

/**
 * @brief Результат успешной смены пароля.
 */
struct PasswordChangeResult
{
    std::string accessToken;
    std::string refreshToken;
    int expiresIn{0};
    std::size_t revokedCount{0};
};

/**
 * @brief Сервис смены пароля из личного кабинета (итерация 7).
 */
class PasswordChangeService final
{
public:
    /**
     * @brief Создать сервис.
     */
    PasswordChangeService(auth::repositories::IUserRepository &userRepo,
                          auth::repositories::ISessionRepository &sessionRepo,
                          auth::security::IPasswordVerifier &passwordVerifier,
                          auth::crypto::IRefreshTokenGenerator &refreshTokenGenerator,
                          auth::jwt::IAccessTokenIssuer &accessTokenIssuer);

    /**
     * @brief Сменить пароль.
     *
     * @param userId UUID пользователя (из sub).
     * @param currentSessionId UUID текущей сессии (из sid).
     * @param currentPassword Текущий пароль.
     * @param newPassword Новый пароль.
     * @param out Выходные данные (новые токены, revokedCount).
     */
    std::optional<PasswordChangeError> changePassword(const std::string &userId,
                                                      const std::string &currentSessionId,
                                                      const std::string &currentPassword,
                                                      const std::string &newPassword,
                                                      PasswordChangeResult &out);

private:
    auth::repositories::IUserRepository *userRepo_{nullptr};
    auth::repositories::ISessionRepository *sessionRepo_{nullptr};
    auth::security::IPasswordVerifier *passwordVerifier_{nullptr};
    auth::crypto::IRefreshTokenGenerator *refreshTokenGenerator_{nullptr};
    auth::jwt::IAccessTokenIssuer *accessTokenIssuer_{nullptr};
};

}  // namespace auth::services
