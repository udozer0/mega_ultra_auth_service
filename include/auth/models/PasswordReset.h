#pragma once

#include <optional>
#include <string>

namespace auth::models
{

/**
 * @brief Модель токена сброса пароля (таблица `password_resets`).
 */
struct PasswordReset
{
    std::string id;
    std::string userId;

    std::string resetTokenHash;
    std::string expiresAt;
    std::optional<std::string> usedAt;

    std::string createdAt;
};

}  // namespace auth::models
