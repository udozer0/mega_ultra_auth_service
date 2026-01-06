#pragma once

#include <auth/models/EmailVerification.h>

#include <optional>
#include <string>

namespace auth::repositories
{

/**
 * @brief Интерфейс репозитория email_verifications для unit-тестирования сервисов.
 */
class IEmailVerificationRepository
{
public:
    virtual ~IEmailVerificationRepository() = default;

    /** @brief Инвалидировать все активные токены пользователя (`used_at = now()`). */
    virtual void invalidateAllActiveForUser(const std::string &userId) = 0;

    /** @brief Создать запись для верификации email (register/email verify). */
    virtual auth::models::EmailVerification create(const std::string &userId,
                                                   const std::string &tokenHash,
                                                   const std::string &expiresAt) = 0;

    /** @brief Создать запись для bind email (pending_email сохраняется в таблице). */
    virtual auth::models::EmailVerification createForBind(const std::string &userId,
                                                          const std::string &tokenHash,
                                                          const std::string &pendingEmail,
                                                          const std::string &expiresAt) = 0;

    /** @brief Найти только активный и ещё не истёкший токен. */
    virtual std::optional<auth::models::EmailVerification> findActiveValidByTokenHash(
        const std::string &tokenHash) = 0;

    /** @brief Пометить токен использованным (`used_at = now()`). */
    virtual void markUsed(const std::string &id) = 0;
};

}  // namespace auth::repositories
