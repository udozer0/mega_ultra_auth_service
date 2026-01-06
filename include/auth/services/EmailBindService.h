#pragma once

#include <auth/crypto/IRawTokenGenerator.h>
#include <auth/repositories/IEmailVerificationRepository.h>
#include <auth/repositories/IOutboxRepository.h>
#include <auth/repositories/IUserRepository.h>

#include <optional>
#include <string>

namespace auth::services
{

/**
 * @brief Ошибка начала/подтверждения привязки email.
 */
enum class EmailBindError
{
    InvalidRequest,
    EmailAlreadyRegistered,
    InvalidOrExpiredToken,
    InternalError,
};

/**
 * @brief Сервис привязки email из личного кабинета (итерация 6).
 */
class EmailBindService final
{
public:
    /**
     * @brief Создать сервис.
     */
    EmailBindService(auth::repositories::IUserRepository &userRepo,
                     auth::repositories::IEmailVerificationRepository &emailVerRepo,
                     auth::repositories::IOutboxRepository &outboxRepo,
                     auth::crypto::IRawTokenGenerator &tokenGen);

    /**
     * @brief Начать привязку email.
     *
     * Правила:
     * - доступно только если у пользователя ещё нет email
     * - email должен быть уникален
     * - строгая политика: перед созданием нового токена старые активные токены пользователя инвалидируются
     * - токен уходит через outbox (type=email_bind_verification)
     *
     * @param userId UUID пользователя.
     * @param email Email (любой регистр/пробелы допускаются, будет нормализован).
     */
    std::optional<EmailBindError> startBind(const std::string &userId, const std::string &email);

    /**
     * @brief Подтвердить привязку email по токену.
     *
     * @param rawToken Сырой токен из письма.
     */
    std::optional<EmailBindError> confirmBind(const std::string &rawToken);

private:
    auth::repositories::IUserRepository *userRepo_{nullptr};
    auth::repositories::IEmailVerificationRepository *emailVerRepo_{nullptr};
    auth::repositories::IOutboxRepository *outboxRepo_{nullptr};
    auth::crypto::IRawTokenGenerator *tokenGen_{nullptr};
};

}  // namespace auth::services
