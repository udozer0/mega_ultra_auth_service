#pragma once

#include <auth/repositories/IDeviceLoginRequestRepository.h>

#include <drogon/orm/DbClient.h>

#include <utility>

namespace auth::repositories
{

class DeviceLoginRequestRepository final : public IDeviceLoginRequestRepository
{
public:
    explicit DeviceLoginRequestRepository(drogon::orm::DbClientPtr client);

    auth::models::DeviceLoginRequest createPending(const std::string &deviceId,
                                                   const std::string &codeHash,
                                                   const std::string &expiresAt,
                                                   const std::optional<std::string> &ip,
                                                   const std::optional<std::string> &userAgent) override;

    std::optional<auth::models::DeviceLoginRequest> findById(const std::string &id) override;

    bool approveIfPendingValid(const std::string &id,
                              const std::string &codeHash,
                              const std::string &userId) override;

    std::optional<auth::models::DeviceLoginRequest> consumeIfApprovedValid(const std::string &id,
                                                                           const std::string &codeHash) override;

    void markExpiredIfNeeded(const std::string &id) override;

private:
    drogon::orm::DbClientPtr client_;
};

}  // namespace auth::repositories
