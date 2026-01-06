#include <auth/repositories/DeviceLoginRequestRepository.h>

namespace auth::repositories
{

namespace
{

auth::models::DeviceLoginRequest mapDeviceLoginRequest(const drogon::orm::Row &row)
{
    auth::models::DeviceLoginRequest r;
    r.id = row["id"].as<std::string>();
    r.codeHash = row["code_hash"].as<std::string>();
    r.status = row["status"].as<std::string>();

    if (!row["user_id"].isNull())
    {
        r.userId = row["user_id"].as<std::string>();
    }

    if (!row["device_id"].isNull())
    {
        r.deviceId = row["device_id"].as<std::string>();
    }

    if (!row["ip"].isNull())
    {
        r.ip = row["ip"].as<std::string>();
    }

    if (!row["user_agent"].isNull())
    {
        r.userAgent = row["user_agent"].as<std::string>();
    }

    r.createdAt = row["created_at"].as<std::string>();
    r.expiresAt = row["expires_at"].as<std::string>();

    if (!row["approved_at"].isNull())
    {
        r.approvedAt = row["approved_at"].as<std::string>();
    }

    if (!row["consumed_at"].isNull())
    {
        r.consumedAt = row["consumed_at"].as<std::string>();
    }

    return r;
}

std::optional<auth::models::DeviceLoginRequest> firstOrNull(const drogon::orm::Result &r)
{
    if (r.empty())
    {
        return std::nullopt;
    }
    return mapDeviceLoginRequest(r[0]);
}

}  // namespace

DeviceLoginRequestRepository::DeviceLoginRequestRepository(drogon::orm::DbClientPtr client)
    : client_(std::move(client))
{
}

auth::models::DeviceLoginRequest DeviceLoginRequestRepository::createPending(
    const std::string &deviceId,
    const std::string &codeHash,
    const std::string &expiresAt,
    const std::optional<std::string> &ip,
    const std::optional<std::string> &userAgent)
{
    const char *returningClause =
        " RETURNING id, code_hash, status, user_id, device_id, ip, user_agent, created_at, expires_at, approved_at, consumed_at";

    if (ip && userAgent)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO device_login_requests(code_hash, status, user_id, device_id, ip, user_agent, expires_at) "
                        "VALUES($1, 'pending', NULL, $2, $3, $4, $5)"} +
                returningClause,
            codeHash,
            deviceId,
            *ip,
            *userAgent,
            expiresAt);
        return mapDeviceLoginRequest(r[0]);
    }
    else if (ip)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO device_login_requests(code_hash, status, user_id, device_id, ip, user_agent, expires_at) "
                        "VALUES($1, 'pending', NULL, $2, $3, NULL, $4)"} +
                returningClause,
            codeHash,
            deviceId,
            *ip,
            expiresAt);
        return mapDeviceLoginRequest(r[0]);
    }
    else if (userAgent)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO device_login_requests(code_hash, status, user_id, device_id, ip, user_agent, expires_at) "
                        "VALUES($1, 'pending', NULL, $2, NULL, $3, $4)"} +
                returningClause,
            codeHash,
            deviceId,
            *userAgent,
            expiresAt);
        return mapDeviceLoginRequest(r[0]);
    }

    const auto r = client_->execSqlSync(
        std::string{"INSERT INTO device_login_requests(code_hash, status, user_id, device_id, ip, user_agent, expires_at) "
                    "VALUES($1, 'pending', NULL, $2, NULL, NULL, $3)"} +
            returningClause,
        codeHash,
        deviceId,
        expiresAt);

    return mapDeviceLoginRequest(r[0]);
}

std::optional<auth::models::DeviceLoginRequest> DeviceLoginRequestRepository::findById(const std::string &id)
{
    const auto r = client_->execSqlSync(
        "SELECT id, code_hash, status, user_id, device_id, ip, user_agent, created_at, expires_at, approved_at, consumed_at "
        "FROM device_login_requests WHERE id = $1",
        id);
    return firstOrNull(r);
}

bool DeviceLoginRequestRepository::approveIfPendingValid(const std::string &id,
                                                        const std::string &codeHash,
                                                        const std::string &userId)
{
    const auto r = client_->execSqlSync(
        "UPDATE device_login_requests "
        "SET status = 'approved', user_id = $3, approved_at = now() "
        "WHERE id = $1 AND status = 'pending' AND expires_at > now() AND code_hash = $2",
        id,
        codeHash,
        userId);
    return r.affectedRows() > 0;
}

std::optional<auth::models::DeviceLoginRequest> DeviceLoginRequestRepository::consumeIfApprovedValid(
    const std::string &id,
    const std::string &codeHash)
{
    const auto r = client_->execSqlSync(
        "UPDATE device_login_requests "
        "SET status = 'consumed', consumed_at = now() "
        "WHERE id = $1 AND status = 'approved' AND expires_at > now() AND code_hash = $2 "
        "RETURNING id, code_hash, status, user_id, device_id, ip, user_agent, created_at, expires_at, approved_at, consumed_at",
        id,
        codeHash);

    return firstOrNull(r);
}

void DeviceLoginRequestRepository::markExpiredIfNeeded(const std::string &id)
{
    (void)client_->execSqlSync(
        "UPDATE device_login_requests SET status = 'expired' "
        "WHERE id = $1 AND status = 'pending' AND expires_at <= now()",
        id);
}

}  // namespace auth::repositories
