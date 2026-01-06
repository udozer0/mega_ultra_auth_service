#pragma once

#include <optional>
#include <string>

namespace auth::models
{

/**
 * @brief Модель пользователя (таблица `users`).
 *
 * Поля соответствуют колонкам БД и используются на уровне репозиториев/сервисов.
 */
struct User
{
    std::string id;
    std::optional<std::string> email;
    std::optional<std::string> masterKey;

    std::string passwordHash;
    bool emailVerified{false};
    int tokenVersion{0};
    int failedAttempts{0};

    std::optional<std::string> lockedUntil;
    std::string createdAt;
    std::string updatedAt;
};

}  // namespace auth::models
