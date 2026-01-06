#pragma once

#include <optional>
#include <string>

namespace auth::models
{

struct DeviceLoginRequest
{
    std::string id;
    std::string codeHash;
    std::string status;

    std::optional<std::string> userId;
    std::optional<std::string> deviceId;

    std::optional<std::string> ip;
    std::optional<std::string> userAgent;

    std::string createdAt;
    std::string expiresAt;

    std::optional<std::string> approvedAt;
    std::optional<std::string> consumedAt;
};

}  // namespace auth::models
