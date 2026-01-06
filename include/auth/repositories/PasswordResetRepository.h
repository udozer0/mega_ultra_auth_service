#pragma once

#include <auth/models/PasswordReset.h>
#include <auth/repositories/IPasswordResetRepository.h>

#include <drogon/orm/DbClient.h>

#include <optional>
#include <string>

namespace auth::repositories
{

/**
 * @brief Репозиторий для работы с таблицей `password_resets`.
 *
 * В итерациях 1-2 используется как каркас. В следующих итерациях будет
 * задействован в функциональности «сброс пароля».
 */
class PasswordResetRepository final
    : public IPasswordResetRepository
{
public:
    /**
     * @brief Создать репозиторий на базе DbClient.
     * @param client Инициализированный клиент БД.
     */
    explicit PasswordResetRepository(drogon::orm::DbClientPtr client);

    /**
     * @brief Создать запись сброса пароля.
     * @param userId UUID пользователя.
     * @param tokenHash SHA-256(raw_token) в hex.
     * @param expiresAt Время истечения (TIMESTAMPTZ в строковом виде).
     */
    auth::models::PasswordReset create(const std::string &userId,
                                       const std::string &tokenHash,
                                       const std::string &expiresAt) override;

    /**
     * @brief Инвалидировать все активные reset-токены пользователя.
     */
    void invalidateAllActiveForUser(const std::string &userId) override;

    /**
     * @brief Найти запись по хешу токена.
     */
    std::optional<auth::models::PasswordReset> findByTokenHash(const std::string &tokenHash);

    /**
     * @brief Найти активный (не used) и ещё не истёкший reset token.
     */
    std::optional<auth::models::PasswordReset> findActiveValidByTokenHash(
        const std::string &tokenHash) override;

    /**
     * @brief Пометить токен использованным (`used_at = now()`).
     */
    void markUsed(const std::string &id) override;

private:
    drogon::orm::DbClientPtr client_;
};

}  // namespace auth::repositories
