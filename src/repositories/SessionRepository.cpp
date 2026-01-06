#include <auth/repositories/SessionRepository.h>

#include <vector>

namespace auth::repositories
{

namespace
{

auth::models::Session mapSession(const drogon::orm::Row &row)
{
    auth::models::Session s;
    s.id = row["id"].as<std::string>();
    s.userId = row["user_id"].as<std::string>();
    s.deviceId = row["device_id"].as<std::string>();
    s.refreshTokenHash = row["refresh_token_hash"].as<std::string>();

    s.createdAt = row["created_at"].as<std::string>();
    s.lastSeenAt = row["last_seen_at"].as<std::string>();

    if (!row["revoked_at"].isNull())
    {
        s.revokedAt = row["revoked_at"].as<std::string>();
    }
    if (!row["replaced_by"].isNull())
    {
        s.replacedBy = row["replaced_by"].as<std::string>();
    }
    if (!row["ip"].isNull())
    {
        s.ip = row["ip"].as<std::string>();
    }
    if (!row["user_agent"].isNull())
    {
        s.userAgent = row["user_agent"].as<std::string>();
    }
    return s;
}

std::optional<auth::models::Session> firstSessionOrNull(const drogon::orm::Result &r)
{
    if (r.empty())
    {
        return std::nullopt;
    }
    return mapSession(r[0]);
}

}  // namespace

SessionRepository::SessionRepository(drogon::orm::DbClientPtr client) : client_(std::move(client))
{
}

auth::models::Session SessionRepository::createSession(const std::string &userId,
                                                       const std::string &deviceId,
                                                       const std::string &refreshHash,
                                                       const std::optional<std::string> &ip,
                                                       const std::optional<std::string> &userAgent)
{
    const char *returningClause =
        " RETURNING id, user_id, device_id, refresh_token_hash, created_at, last_seen_at, "
        "revoked_at, replaced_by, ip, user_agent";

    if (ip && userAgent)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO sessions(user_id, device_id, refresh_token_hash, ip, user_agent) "
                        "VALUES($1, $2, $3, $4, $5)"} +
                returningClause,
            userId,
            deviceId,
            refreshHash,
            *ip,
            *userAgent);
        return mapSession(r[0]);
    }
    else if (ip)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO sessions(user_id, device_id, refresh_token_hash, ip, user_agent) "
                        "VALUES($1, $2, $3, $4, NULL)"} +
                returningClause,
            userId,
            deviceId,
            refreshHash,
            *ip);
        return mapSession(r[0]);
    }
    else if (userAgent)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO sessions(user_id, device_id, refresh_token_hash, ip, user_agent) "
                        "VALUES($1, $2, $3, NULL, $4)"} +
                returningClause,
            userId,
            deviceId,
            refreshHash,
            *userAgent);
        return mapSession(r[0]);
    }

    const auto r = client_->execSqlSync(
        std::string{"INSERT INTO sessions(user_id, device_id, refresh_token_hash, ip, user_agent) "
                    "VALUES($1, $2, $3, NULL, NULL)"} +
            returningClause,
        userId,
        deviceId,
        refreshHash);

    return mapSession(r[0]);
}

std::optional<auth::models::Session> SessionRepository::findByRefreshHash(
    const std::string &refreshHash)
{
    const auto r = client_->execSqlSync(
        "SELECT id, user_id, device_id, refresh_token_hash, created_at, last_seen_at, "
        "revoked_at, replaced_by, ip, user_agent "
        "FROM sessions WHERE refresh_token_hash = $1",
        refreshHash);
    return firstSessionOrNull(r);
}

std::optional<auth::models::Session> SessionRepository::findById(const std::string &sessionId)
{
    const auto r = client_->execSqlSync(
        "SELECT id, user_id, device_id, refresh_token_hash, created_at, last_seen_at, "
        "revoked_at, replaced_by, ip, user_agent "
        "FROM sessions WHERE id = $1",
        sessionId);
    return firstSessionOrNull(r);
}

std::optional<auth::models::Session> SessionRepository::findActiveByRefreshHash(
    const std::string &refreshHash)
{
    const auto r = client_->execSqlSync(
        "SELECT id, user_id, device_id, refresh_token_hash, created_at, last_seen_at, "
        "revoked_at, replaced_by, ip, user_agent "
        "FROM sessions WHERE refresh_token_hash = $1 AND revoked_at IS NULL",
        refreshHash);
    return firstSessionOrNull(r);
}

void SessionRepository::revokeSession(const std::string &sessionId)
{
    (void)client_->execSqlSync(
        "UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        sessionId);
}

void SessionRepository::revokeSession(const std::string &sessionId, const std::string &replacedBySessionId)
{
    (void)client_->execSqlSync(
        "UPDATE sessions SET revoked_at = now(), replaced_by = $2 WHERE id = $1 AND revoked_at IS NULL",
        sessionId,
        replacedBySessionId);
}

std::size_t SessionRepository::revokeAllForDevice(const std::string &userId, const std::string &deviceId)
{
    const auto r = client_->execSqlSync(
        "UPDATE sessions SET revoked_at = now() "
        "WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL",
        userId,
        deviceId);
    return r.affectedRows();
}

std::size_t SessionRepository::revokeAllExcept(const std::string &userId,
                                               const std::string &currentSessionId)
{
    const auto r = client_->execSqlSync(
        "UPDATE sessions SET revoked_at = now() "
        "WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL",
        userId,
        currentSessionId);
    return r.affectedRows();
}

std::vector<auth::models::Session> SessionRepository::listActiveSessions(const std::string &userId)
{
    const auto r = client_->execSqlSync(
        "SELECT id, user_id, device_id, refresh_token_hash, created_at, last_seen_at, "
        "revoked_at, replaced_by, ip, user_agent "
        "FROM sessions "
        "WHERE user_id = $1 AND revoked_at IS NULL "
        "ORDER BY last_seen_at DESC",
        userId);

    std::vector<auth::models::Session> out;
    out.reserve(r.size());
    for (const auto &row : r)
    {
        out.push_back(mapSession(row));
    }
    return out;
}

bool SessionRepository::revokeById(const std::string &userId, const std::string &sessionId)
{
    const auto r = client_->execSqlSync(
        "UPDATE sessions SET revoked_at = now() "
        "WHERE user_id = $1 AND id = $2 AND revoked_at IS NULL",
        userId,
        sessionId);
    return r.affectedRows() > 0;
}

std::size_t SessionRepository::revokeAllForUser(const std::string &userId)
{
    const auto r = client_->execSqlSync(
        "UPDATE sessions SET revoked_at = now() "
        "WHERE user_id = $1 AND revoked_at IS NULL",
        userId);
    return r.affectedRows();
}

void SessionRepository::updateLastSeen(const std::string &sessionId)
{
    (void)client_->execSqlSync("UPDATE sessions SET last_seen_at = now() WHERE id = $1", sessionId);
}

}  // namespace auth::repositories
