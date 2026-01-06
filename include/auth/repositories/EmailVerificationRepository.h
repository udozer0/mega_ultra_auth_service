#pragma once

#include <auth/models/EmailVerification.h>
#include <auth/repositories/IEmailVerificationRepository.h>

#include <drogon/orm/DbClient.h>

#include <optional>
#include <string>

namespace auth::repositories
{

/**
 * @brief Репозиторий для работы с таблицей `email_verifications`.
 *
 * Таблица хранит только `token_hash` (сырой токен в БД не пишем).
 *
 * Политика (итерация 2): «строгая» — один активный токен на пользователя.
 */
class EmailVerificationRepository final
    : public IEmailVerificationRepository
{
public:
    /**
     * @brief Создать репозиторий на базе DbClient.
     * @param client Инициализированный клиент БД.
     */
    explicit EmailVerificationRepository(drogon::orm::DbClientPtr client);

    /**
     * @brief Инвалидировать все активные токены пользователя.
     *
     * Реализовано через `used_at = now()` для всех строк `used_at IS NULL`.
     */
    void invalidateAllActiveForUser(const std::string &userId) override;

    /**
     * @brief Создать запись для верификации email.
     * @param userId UUID пользователя.
     * @param tokenHash SHA-256(raw_token) в hex.
     * @param expiresAt Время истечения (TIMESTAMPTZ в строковом виде).
     */
    auth::models::EmailVerification create(const std::string &userId,
                                           const std::string &tokenHash,
                                           const std::string &expiresAt) override;

    /**
     * @brief Создать запись для привязки email (bind) с сохранением `pending_email`.
     */
    auth::models::EmailVerification createForBind(const std::string &userId,
                                                  const std::string &tokenHash,
                                                  const std::string &pendingEmail,
                                                  const std::string &expiresAt) override;

    /**
     * @brief Найти запись по `token_hash` (без проверок used/expiry).
     */
    std::optional<auth::models::EmailVerification> findByTokenHash(const std::string &tokenHash);

    /**
     * @brief Найти только активный и ещё не истёкший токен.
     *
     * Условия:
     * - `used_at IS NULL`
     * - `expires_at > now()`
     */
    std::optional<auth::models::EmailVerification> findActiveValidByTokenHash(
        const std::string &tokenHash) override;

    /**
     * @brief Пометить токен использованным (`used_at = now()`).
     */
    void markUsed(const std::string &id) override;

private:
    drogon::orm::DbClientPtr client_;
};

}  // namespace auth::repositories
