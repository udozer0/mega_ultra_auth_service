#pragma once

#include <optional>
#include <string>

namespace auth::models
{

/**
 * @brief Модель сессии (таблица `sessions`).
 */
struct Session
{
    std::string id;
    std::string userId;

    std::string deviceId;
    std::string refreshTokenHash;

    std::string createdAt;
    std::string lastSeenAt;

    std::optional<std::string> revokedAt;
    std::optional<std::string> replacedBy;

    std::optional<std::string> ip;
    std::optional<std::string> userAgent;
};

}  // namespace auth::models
