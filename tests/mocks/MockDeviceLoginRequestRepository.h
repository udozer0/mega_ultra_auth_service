#pragma once

#include <auth/repositories/IDeviceLoginRequestRepository.h>

#include <gmock/gmock.h>

namespace auth::repositories
{

class MockDeviceLoginRequestRepository : public IDeviceLoginRequestRepository
{
public:
    MOCK_METHOD(auth::models::DeviceLoginRequest,
                createPending,
                (const std::string &deviceId,
                 const std::string &codeHash,
                 const std::string &expiresAt,
                 const std::optional<std::string> &ip,
                 const std::optional<std::string> &userAgent),
                (override));

    MOCK_METHOD(std::optional<auth::models::DeviceLoginRequest>,
                findById,
                (const std::string &id),
                (override));

    MOCK_METHOD(bool,
                approveIfPendingValid,
                (const std::string &id, const std::string &codeHash, const std::string &userId),
                (override));

    MOCK_METHOD(std::optional<auth::models::DeviceLoginRequest>,
                consumeIfApprovedValid,
                (const std::string &id, const std::string &codeHash),
                (override));

    MOCK_METHOD(void, markExpiredIfNeeded, (const std::string &id), (override));
};

}  // namespace auth::repositories
