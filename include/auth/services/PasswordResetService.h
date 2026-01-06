#pragma once

#include <auth/crypto/IRawTokenGenerator.h>
#include <auth/repositories/IOutboxRepository.h>
#include <auth/repositories/IPasswordResetRepository.h>
#include <auth/repositories/ISessionRepository.h>
#include <auth/repositories/IUserRepository.h>

#include <optional>
#include <string>

namespace auth::services
{

/**
 * @brief Ошибка сброса пароля.
 */
enum class PasswordResetError
{
    InvalidRequest,
    InvalidOrExpiredToken,
    InternalError,
};

/**
 * @brief Сервис forgot/reset password (итерация 6).
 */
class PasswordResetService final
{
public:
    /**
     * @brief Создать сервис.
     */
    PasswordResetService(auth::repositories::IUserRepository &userRepo,
                         auth::repositories::IPasswordResetRepository &pwdResetRepo,
                         auth::repositories::ISessionRepository &sessionRepo,
                         auth::repositories::IOutboxRepository &outboxRepo,
                         auth::crypto::IRawTokenGenerator &tokenGen);

    /**
     * @brief Запросить сброс пароля.
     *
     * Безопасность: метод не должен раскрывать существование email.
     *
     * @param email Email (будет нормализован).
     */
    void forgot(const std::string &email);

    /**
     * @brief Выполнить сброс пароля по токену.
     *
     * При успехе:
     * - обновляет password_hash
     * - bump token_version
     * - revokeAllForUser
     * - помечает reset token used
     */
    std::optional<PasswordResetError> reset(const std::string &rawToken, const std::string &newPassword);

private:
    auth::repositories::IUserRepository *userRepo_{nullptr};
    auth::repositories::IPasswordResetRepository *pwdResetRepo_{nullptr};
    auth::repositories::ISessionRepository *sessionRepo_{nullptr};
    auth::repositories::IOutboxRepository *outboxRepo_{nullptr};
    auth::crypto::IRawTokenGenerator *tokenGen_{nullptr};
};

}  // namespace auth::services
