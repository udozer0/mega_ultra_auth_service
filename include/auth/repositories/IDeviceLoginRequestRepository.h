#pragma once

#include <auth/models/DeviceLoginRequest.h>

#include <optional>
#include <string>

namespace auth::repositories
{

class IDeviceLoginRequestRepository
{
public:
    virtual ~IDeviceLoginRequestRepository() = default;

    virtual auth::models::DeviceLoginRequest createPending(const std::string &deviceId,
                                                           const std::string &codeHash,
                                                           const std::string &expiresAt,
                                                           const std::optional<std::string> &ip,
                                                           const std::optional<std::string> &userAgent) = 0;

    virtual std::optional<auth::models::DeviceLoginRequest> findById(const std::string &id) = 0;

    virtual bool approveIfPendingValid(const std::string &id,
                                      const std::string &codeHash,
                                      const std::string &userId) = 0;

    virtual std::optional<auth::models::DeviceLoginRequest> consumeIfApprovedValid(const std::string &id,
                                                                                   const std::string &codeHash) = 0;

    virtual void markExpiredIfNeeded(const std::string &id) = 0;
};

}  // namespace auth::repositories
