#pragma once

#include <auth/models/PasswordReset.h>

#include <optional>
#include <string>

namespace auth::repositories
{

/**
 * @brief Интерфейс репозитория password_resets для unit-тестирования сервисов.
 */
class IPasswordResetRepository
{
public:
    virtual ~IPasswordResetRepository() = default;

    /** @brief Инвалидировать все активные reset-токены пользователя (`used_at = now()`). */
    virtual void invalidateAllActiveForUser(const std::string &userId) = 0;

    /** @brief Создать запись reset. */
    virtual auth::models::PasswordReset create(const std::string &userId,
                                               const std::string &tokenHash,
                                               const std::string &expiresAt) = 0;

    /** @brief Найти активный и не истёкший reset-токен. */
    virtual std::optional<auth::models::PasswordReset> findActiveValidByTokenHash(
        const std::string &tokenHash) = 0;

    /** @brief Пометить токен использованным (`used_at = now()`). */
    virtual void markUsed(const std::string &id) = 0;
};

}  // namespace auth::repositories
