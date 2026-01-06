#include <auth/repositories/PasswordResetRepository.h>

namespace auth::repositories
{

namespace
{

auth::models::PasswordReset mapPasswordReset(const drogon::orm::Row &row)
{
    auth::models::PasswordReset r;
    r.id = row["id"].as<std::string>();
    r.userId = row["user_id"].as<std::string>();
    r.resetTokenHash = row["reset_token_hash"].as<std::string>();
    r.expiresAt = row["expires_at"].as<std::string>();

    if (!row["used_at"].isNull())
    {
        r.usedAt = row["used_at"].as<std::string>();
    }

    r.createdAt = row["created_at"].as<std::string>();
    return r;
}

std::optional<auth::models::PasswordReset> firstOrNull(const drogon::orm::Result &res)
{
    if (res.empty())
    {
        return std::nullopt;
    }
    return mapPasswordReset(res[0]);
}

}  // namespace

PasswordResetRepository::PasswordResetRepository(drogon::orm::DbClientPtr client)
    : client_(std::move(client))
{
}

void PasswordResetRepository::invalidateAllActiveForUser(const std::string &userId)
{
    (void)client_->execSqlSync(
        "UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND used_at IS NULL",
        userId);
}

auth::models::PasswordReset PasswordResetRepository::create(const std::string &userId,
                                                            const std::string &tokenHash,
                                                            const std::string &expiresAt)
{
    const auto res = client_->execSqlSync(
        "INSERT INTO password_resets(user_id, reset_token_hash, expires_at) VALUES($1, $2, $3) "
        "RETURNING id, user_id, reset_token_hash, expires_at, used_at, created_at",
        userId,
        tokenHash,
        expiresAt);

    return mapPasswordReset(res[0]);
}

std::optional<auth::models::PasswordReset> PasswordResetRepository::findByTokenHash(
    const std::string &tokenHash)
{
    const auto res = client_->execSqlSync(
        "SELECT id, user_id, reset_token_hash, expires_at, used_at, created_at "
        "FROM password_resets WHERE reset_token_hash = $1",
        tokenHash);

    return firstOrNull(res);
}

std::optional<auth::models::PasswordReset> PasswordResetRepository::findActiveValidByTokenHash(
    const std::string &tokenHash)
{
    const auto res = client_->execSqlSync(
        "SELECT id, user_id, reset_token_hash, expires_at, used_at, created_at "
        "FROM password_resets "
        "WHERE reset_token_hash = $1 AND used_at IS NULL AND expires_at > now()",
        tokenHash);

    return firstOrNull(res);
}

void PasswordResetRepository::markUsed(const std::string &id)
{
    (void)client_->execSqlSync("UPDATE password_resets SET used_at = now() WHERE id = $1", id);
}

}  // namespace auth::repositories
