#include <auth/repositories/EmailVerificationRepository.h>

namespace auth::repositories
{

namespace
{

auth::models::EmailVerification mapEmailVerification(const drogon::orm::Row &row)
{
    auth::models::EmailVerification v;
    v.id = row["id"].as<std::string>();
    v.userId = row["user_id"].as<std::string>();
    v.tokenHash = row["token_hash"].as<std::string>();

    if (!row["pending_email"].isNull())
    {
        v.pendingEmail = row["pending_email"].as<std::string>();
    }

    v.expiresAt = row["expires_at"].as<std::string>();

    if (!row["used_at"].isNull())
    {
        v.usedAt = row["used_at"].as<std::string>();
    }

    v.createdAt = row["created_at"].as<std::string>();
    return v;
}

std::optional<auth::models::EmailVerification> firstOrNull(const drogon::orm::Result &r)
{
    if (r.empty())
    {
        return std::nullopt;
    }
    return mapEmailVerification(r[0]);
}

}  // namespace

EmailVerificationRepository::EmailVerificationRepository(drogon::orm::DbClientPtr client)
    : client_(std::move(client))
{
}

void EmailVerificationRepository::invalidateAllActiveForUser(const std::string &userId)
{
    (void)client_->execSqlSync(
        "UPDATE email_verifications SET used_at = now() WHERE user_id = $1 AND used_at IS NULL",
        userId);
}

auth::models::EmailVerification EmailVerificationRepository::create(const std::string &userId,
                                                                    const std::string &tokenHash,
                                                                    const std::string &expiresAt)
{
    const auto r = client_->execSqlSync(
        "INSERT INTO email_verifications(user_id, token_hash, expires_at) VALUES($1, $2, $3) "
        "RETURNING id, user_id, token_hash, pending_email, expires_at, used_at, created_at",
        userId,
        tokenHash,
        expiresAt);

    return mapEmailVerification(r[0]);
}

auth::models::EmailVerification EmailVerificationRepository::createForBind(const std::string &userId,
                                                                          const std::string &tokenHash,
                                                                          const std::string &pendingEmail,
                                                                          const std::string &expiresAt)
{
    const auto r = client_->execSqlSync(
        "INSERT INTO email_verifications(user_id, token_hash, pending_email, expires_at) "
        "VALUES($1, $2, $3, $4) "
        "RETURNING id, user_id, token_hash, pending_email, expires_at, used_at, created_at",
        userId,
        tokenHash,
        pendingEmail,
        expiresAt);

    return mapEmailVerification(r[0]);
}

std::optional<auth::models::EmailVerification> EmailVerificationRepository::findByTokenHash(
    const std::string &tokenHash)
{
    const auto r = client_->execSqlSync(
        "SELECT id, user_id, token_hash, pending_email, expires_at, used_at, created_at "
        "FROM email_verifications WHERE token_hash = $1",
        tokenHash);
    return firstOrNull(r);
}

std::optional<auth::models::EmailVerification> EmailVerificationRepository::findActiveValidByTokenHash(
    const std::string &tokenHash)
{
    const auto r = client_->execSqlSync(
        "SELECT id, user_id, token_hash, pending_email, expires_at, used_at, created_at "
        "FROM email_verifications "
        "WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()",
        tokenHash);
    return firstOrNull(r);
}

void EmailVerificationRepository::markUsed(const std::string &id)
{
    (void)client_->execSqlSync("UPDATE email_verifications SET used_at = now() WHERE id = $1", id);
}

}  // namespace auth::repositories
