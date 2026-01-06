#pragma once

#include <optional>
#include <string>

namespace auth::models
{

/**
 * @brief Модель токена подтверждения email (таблица `email_verifications`).
 */
struct EmailVerification
{
    std::string id;
    std::string userId;

    std::string tokenHash;
    std::optional<std::string> pendingEmail;
    std::string expiresAt;
    std::optional<std::string> usedAt;

    std::string createdAt;
};

}  // namespace auth::models
