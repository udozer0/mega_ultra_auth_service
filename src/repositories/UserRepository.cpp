#include <auth/repositories/UserRepository.h>

#include <drogon/orm/Exception.h>

#include <stdexcept>

namespace auth::repositories
{

namespace
{

auth::models::User mapUser(const drogon::orm::Row &row)
{
    auth::models::User u;
    u.id = row["id"].as<std::string>();

    if (!row["email"].isNull())
    {
        u.email = row["email"].as<std::string>();
    }
    if (!row["master_key"].isNull())
    {
        u.masterKey = row["master_key"].as<std::string>();
    }

    u.passwordHash = row["password_hash"].as<std::string>();
    u.emailVerified = row["email_verified"].as<bool>();
    u.tokenVersion = row["token_version"].as<int>();
    u.failedAttempts = row["failed_attempts"].as<int>();

    if (!row["locked_until"].isNull())
    {
        u.lockedUntil = row["locked_until"].as<std::string>();
    }

    u.createdAt = row["created_at"].as<std::string>();
    u.updatedAt = row["updated_at"].as<std::string>();
    return u;
}

std::optional<auth::models::User> firstUserOrNull(const drogon::orm::Result &r)
{
    if (r.empty())
    {
        return std::nullopt;
    }
    return mapUser(r[0]);
}

}  // namespace

UserRepository::UserRepository(drogon::orm::DbClientPtr client) : client_(std::move(client))
{
}

auth::models::User UserRepository::createUser(const std::optional<std::string> &email,
                                              const std::optional<std::string> &masterKey,
                                              const std::string &passwordHash)
{
    const char *returningClause =
        " RETURNING id, email, master_key, password_hash, email_verified, token_version, "
        "failed_attempts, locked_until, created_at, updated_at";

    if (email && masterKey)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO users(email, master_key, password_hash) VALUES($1, $2, $3)"} +
                returningClause,
            *email,
            *masterKey,
            passwordHash);
        return mapUser(r[0]);
    }
    else if (email)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO users(email, master_key, password_hash) VALUES($1, NULL, $2)"} +
                returningClause,
            *email,
            passwordHash);
        return mapUser(r[0]);
    }
    else if (masterKey)
    {
        const auto r = client_->execSqlSync(
            std::string{"INSERT INTO users(email, master_key, password_hash) VALUES(NULL, $1, $2)"} +
                returningClause,
            *masterKey,
            passwordHash);
        return mapUser(r[0]);
    }

    throw std::invalid_argument("Either email or masterKey must be provided");
}

std::optional<auth::models::User> UserRepository::findById(const std::string &userId)
{
    const auto r = client_->execSqlSync(
        "SELECT id, email, master_key, password_hash, email_verified, token_version, "
        "failed_attempts, locked_until, created_at, updated_at FROM users WHERE id = $1",
        userId);
    return firstUserOrNull(r);
}

std::optional<auth::models::User> UserRepository::findByEmail(const std::string &email)
{
    const auto r = client_->execSqlSync(
        "SELECT id, email, master_key, password_hash, email_verified, token_version, "
        "failed_attempts, locked_until, created_at, updated_at FROM users WHERE email = $1",
        email);
    return firstUserOrNull(r);
}

std::optional<auth::models::User> UserRepository::findByMasterKey(const std::string &masterKey)
{
    const auto r = client_->execSqlSync(
        "SELECT id, email, master_key, password_hash, email_verified, token_version, "
        "failed_attempts, locked_until, created_at, updated_at FROM users WHERE master_key = $1",
        masterKey);
    return firstUserOrNull(r);
}

void UserRepository::setEmailVerified(const std::string &userId, bool value)
{
    (void)client_->execSqlSync(
        "UPDATE users SET email_verified = $2, updated_at = now() WHERE id = $1", userId, value);
}

void UserRepository::setEmailAndVerified(const std::string &userId, const std::string &email)
{
    (void)client_->execSqlSync(
        "UPDATE users SET email = $2, email_verified = TRUE, updated_at = now() WHERE id = $1",
        userId,
        email);
}

void UserRepository::updateFailedLogin(const std::string &userId,
                                       int failedAttempts,
                                       const std::optional<std::string> &lockedUntil)
{
    if (lockedUntil)
    {
        (void)client_->execSqlSync(
            "UPDATE users SET failed_attempts = $2, locked_until = $3, updated_at = now() WHERE id = $1",
            userId,
            failedAttempts,
            *lockedUntil);
    }
    else
    {
        (void)client_->execSqlSync(
            "UPDATE users SET failed_attempts = $2, locked_until = NULL, updated_at = now() WHERE id = $1",
            userId,
            failedAttempts);
    }
}

void UserRepository::updatePasswordHashAndBumpTokenVersion(const std::string &userId,
                                                          const std::string &newHash)
{
    (void)client_->execSqlSync(
        "UPDATE users SET password_hash = $2, token_version = token_version + 1, "
        "updated_at = now() WHERE id = $1",
        userId,
        newHash);
}

void UserRepository::updatePasswordHash(const std::string &userId, const std::string &newHash)
{
    (void)client_->execSqlSync(
        "UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1",
        userId,
        newHash);
}

int UserRepository::incrementTokenVersion(const std::string &userId)
{
    const auto r = client_->execSqlSync(
        "UPDATE users SET token_version = token_version + 1, updated_at = now() "
        "WHERE id = $1 RETURNING token_version",
        userId);
    return r[0]["token_version"].as<int>();
}

AuthStateUpdate UserRepository::incrementFailedAttemptsAndMaybeLock(const std::string &userId)
{
    const auto r = client_->execSqlSync(
        "UPDATE users "
        "SET failed_attempts = failed_attempts + 1, "
        "    locked_until = CASE WHEN failed_attempts + 1 >= 3 "
        "                       THEN now() + interval '3 minutes' "
        "                       ELSE NULL END, "
        "    updated_at = now() "
        "WHERE id = $1 "
        "RETURNING failed_attempts, locked_until",
        userId);

    AuthStateUpdate out;
    out.failedAttempts = r[0]["failed_attempts"].as<int>();
    if (!r[0]["locked_until"].isNull())
    {
        out.lockedUntil = r[0]["locked_until"].as<std::string>();
    }
    return out;
}

void UserRepository::resetAuthState(const std::string &userId)
{
    (void)client_->execSqlSync(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL, updated_at = now() WHERE id = $1",
        userId);
}

}  // namespace auth::repositories
