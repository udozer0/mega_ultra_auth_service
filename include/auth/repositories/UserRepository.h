#pragma once

#include <auth/models/User.h>
#include <auth/repositories/AuthStateUpdate.h>
#include <auth/repositories/IUserRepository.h>

#include <drogon/orm/DbClient.h>

#include <optional>
#include <string>

namespace auth::repositories
{

/**
 * @brief Репозиторий для работы с таблицей `users`.
 *
 * Основная ответственность:
 * - создание пользователей;
 * - поиск по различным идентификаторам;
 * - обновление флагов/счётчиков, связанных с безопасностью.
 *
 * Репозиторий использует синхронные запросы `execSqlSync`.
 */
class UserRepository final : public IUserRepository
{
public:
    /**
     * @brief Создать репозиторий на базе DbClient.
     * @param client Инициализированный клиент БД.
     */
    explicit UserRepository(drogon::orm::DbClientPtr client);

    /**
     * @brief Создать пользователя.
     *
     * Важно:
     * - должен быть задан хотя бы один идентификатор: `email` или `masterKey`.
     * - уникальность email/masterKey обеспечивается ограничениями БД.
     *
     * @param email Email (может отсутствовать).
     * @param masterKey MasterKey (может отсутствовать).
     * @param passwordHash Хеш пароля (Argon2id), строка для хранения в БД.
     * @return Созданный пользователь.
     */
    auth::models::User createUser(const std::optional<std::string> &email,
                                  const std::optional<std::string> &masterKey,
                                  const std::string &passwordHash);

    /**
     * @brief Найти пользователя по UUID.
     */
    std::optional<auth::models::User> findById(const std::string &userId) override;

    /**
     * @brief Найти пользователя по email.
     */
    std::optional<auth::models::User> findByEmail(const std::string &email) override;

    /**
     * @brief Найти пользователя по masterKey.
     */
    std::optional<auth::models::User> findByMasterKey(const std::string &masterKey) override;

    /**
     * @brief Установить флаг подтверждения email.
     * @param userId UUID пользователя.
     * @param value Новое значение флага.
     */
    void setEmailVerified(const std::string &userId, bool value);

    /**
     * @brief Установить пользователю email и пометить его подтверждённым.
     * @param userId UUID пользователя.
     * @param email Новый email.
     */
    void setEmailAndVerified(const std::string &userId, const std::string &email) override;

    /**
     * @brief Обновить счетчик неудачных попыток и время блокировки.
     *
     * Используется для lock-policy (в следующих итерациях).
     */
    void updateFailedLogin(const std::string &userId,
                           int failedAttempts,
                           const std::optional<std::string> &lockedUntil);

    /**
     * @brief Атомарно увеличить `failed_attempts` и при необходимости выставить `locked_until`.
     *
     * Используется в login flow, чтобы избежать гонок: `failed_attempts = failed_attempts + 1`.
     * Если после увеличения `failed_attempts >= 3`, выставляется `locked_until = now() + 3 минуты`.
     *
     * @param userId UUID пользователя.
     * @return Обновлённые значения `failed_attempts` и `locked_until`.
     */
    AuthStateUpdate incrementFailedAttemptsAndMaybeLock(const std::string &userId) override;

    /**
     * @brief Сбросить auth-состояние пользователя (attempts + lock).
     *
     * Делает:
     * - `failed_attempts = 0`
     * - `locked_until = NULL`
     *
     * @param userId UUID пользователя.
     */
    void resetAuthState(const std::string &userId) override;

    /**
     * @brief Обновить хеш пароля и увеличить `token_version`.
     *
     * Увеличение `token_version` позволяет инвалидировать ранее выпущенные токены.
     */
    void updatePasswordHashAndBumpTokenVersion(const std::string &userId,
                                               const std::string &newHash) override;

    /**
     * @brief Обновить хеш пароля.
     * @param userId UUID пользователя.
     * @param newHash Новый Argon2id хеш.
     */
    void updatePasswordHash(const std::string &userId, const std::string &newHash) override;

    /**
     * @brief Увеличить `token_version` пользователя.
     * @param userId UUID пользователя.
     * @return Новое значение `token_version`.
     */
    int incrementTokenVersion(const std::string &userId) override;

private:
    drogon::orm::DbClientPtr client_;
};

}  // namespace auth::repositories
