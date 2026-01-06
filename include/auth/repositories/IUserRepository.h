#pragma once

#include <auth/models/User.h>
#include <auth/repositories/AuthStateUpdate.h>

#include <optional>
#include <string>

namespace auth::repositories
{

/**
 * @brief Интерфейс репозитория пользователей для unit-тестирования бизнес-логики.
 */
class IUserRepository
{
public:
    virtual ~IUserRepository() = default;

    /**
     * @brief Найти пользователя по UUID.
     * @param userId UUID пользователя.
     * @return Пользователь или std::nullopt, если не найден.
     */
    virtual std::optional<auth::models::User> findById(const std::string &userId) = 0;

    /**
     * @brief Найти пользователя по email.
     * @param email Email (в нормализованном виде).
     * @return Пользователь или std::nullopt, если не найден.
     */
    virtual std::optional<auth::models::User> findByEmail(const std::string &email) = 0;

    /**
     * @brief Найти пользователя по masterKey.
     * @param masterKey MasterKey.
     * @return Пользователь или std::nullopt, если не найден.
     */
    virtual std::optional<auth::models::User> findByMasterKey(const std::string &masterKey) = 0;

    /**
     * @brief Атомарно увеличить `failed_attempts` и при необходимости выставить `locked_until`.
     * @param userId UUID пользователя.
     * @return Обновлённые значения `failed_attempts` и `locked_until`.
     */
    virtual AuthStateUpdate incrementFailedAttemptsAndMaybeLock(const std::string &userId) = 0;

    /**
     * @brief Сбросить auth-состояние пользователя (attempts + lock).
     * @param userId UUID пользователя.
     */
    virtual void resetAuthState(const std::string &userId) = 0;

    /**
     * @brief Обновить хеш пароля и увеличить `token_version`.
     * @param userId UUID пользователя.
     * @param newHash Новый Argon2id хеш.
     */
    virtual void updatePasswordHashAndBumpTokenVersion(const std::string &userId,
                                                       const std::string &newHash) = 0;

    /**
     * @brief Обновить хеш пароля.
     * @param userId UUID пользователя.
     * @param newHash Новый Argon2id хеш.
     */
    virtual void updatePasswordHash(const std::string &userId, const std::string &newHash) = 0;

    /**
     * @brief Увеличить `token_version` пользователя.
     * @param userId UUID пользователя.
     * @return Новое значение `token_version`.
     */
    virtual int incrementTokenVersion(const std::string &userId) = 0;

    /**
     * @brief Установить пользователю email и пометить его подтверждённым.
     * @param userId UUID пользователя.
     * @param email Новый email.
     */
    virtual void setEmailAndVerified(const std::string &userId, const std::string &email) = 0;
};

}  // namespace auth::repositories
