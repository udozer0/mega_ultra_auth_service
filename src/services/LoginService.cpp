#include <auth/services/LoginService.h>

#include <auth/jwt/JwtService.h>
#include <auth/crypto/CryptoRefreshTokenGenerator.h>
#include <auth/jwt/JwtAccessTokenIssuer.h>
#include <auth/security/PasswordHasherVerifier.h>
#include <auth/utils/Strings.h>
#include <auth/utils/Time.h>

#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace auth::services
{

namespace
{

bool looksLikeEmail(const std::string &email)
{
    const auto at = email.find('@');
    if (at == std::string::npos)
    {
        return false;
    }
    const auto dot = email.find('.', at);
    return dot != std::string::npos && dot + 1 < email.size();
}

std::optional<std::chrono::system_clock::time_point> parseTimestampUtc(const std::string &s)
{
    if (s.size() < 19)
    {
        return std::nullopt;
    }

    // PostgreSQL by default often returns TIMESTAMPTZ as:
    // "YYYY-MM-DD HH:MM:SS+00". We only need the UTC moment, so we parse the
    // first 19 chars and treat it as UTC.
    auto core = s.substr(0, 19);
    if (core.size() >= 11 && core[10] == 'T')
    {
        core[10] = ' ';
    }

    std::tm tm{};
    std::istringstream iss(core);
    iss >> std::get_time(&tm, "%Y-%m-%d %H:%M:%S");
    if (iss.fail())
    {
        return std::nullopt;
    }

    // Linux/glibc: timegm interprets tm as UTC.
    const auto t = timegm(&tm);
    if (t < 0)
    {
        return std::nullopt;
    }

    return std::chrono::system_clock::from_time_t(t);
}

std::optional<std::string> normalizeTimestampToIsoZ(const std::optional<std::string> &ts)
{
    if (!ts)
    {
        return std::nullopt;
    }
    const auto tp = parseTimestampUtc(*ts);
    if (!tp)
    {
        return *ts;
    }
    return auth::utils::formatUtcTimestamp(*tp);
}

std::string normalizeTimestampToIsoZ(const std::string &ts)
{
    const auto tp = parseTimestampUtc(ts);
    if (!tp)
    {
        return ts;
    }
    return auth::utils::formatUtcTimestamp(*tp);
}

}  // namespace

LoginService::LoginService(auth::repositories::UserRepository userRepo,
                           auth::repositories::SessionRepository sessionRepo)
    : ownedUserRepo_(std::move(userRepo)), ownedSessionRepo_(std::move(sessionRepo))
{
    userRepo_ = &*ownedUserRepo_;
    sessionRepo_ = &*ownedSessionRepo_;

    ownedPasswordVerifier_ = std::make_unique<auth::security::PasswordHasherVerifier>();
    passwordVerifier_ = ownedPasswordVerifier_.get();

    ownedRefreshTokenGenerator_ = std::make_unique<auth::crypto::CryptoRefreshTokenGenerator>();
    refreshTokenGenerator_ = ownedRefreshTokenGenerator_.get();

    ownedAccessTokenIssuer_ = std::make_unique<auth::jwt::JwtAccessTokenIssuer>();
    accessTokenIssuer_ = ownedAccessTokenIssuer_.get();
}

LoginService::LoginService(auth::repositories::IUserRepository &userRepo,
                           auth::repositories::ISessionRepository &sessionRepo,
                           auth::security::IPasswordVerifier &passwordVerifier,
                           auth::crypto::IRefreshTokenGenerator &refreshTokenGenerator,
                           auth::jwt::IAccessTokenIssuer &accessTokenIssuer)
    : userRepo_(&userRepo),
      sessionRepo_(&sessionRepo),
      passwordVerifier_(&passwordVerifier),
      refreshTokenGenerator_(&refreshTokenGenerator),
      accessTokenIssuer_(&accessTokenIssuer)
{
}

std::optional<LoginError> LoginService::login(const std::optional<std::string> &email,
                                              const std::optional<std::string> &masterKey,
                                              const std::string &password,
                                              const std::string &deviceId,
                                              const std::optional<std::string> &ip,
                                              const std::optional<std::string> &userAgent,
                                              LoginResult &out)
{
    if (password.empty() || deviceId.empty())
    {
        return LoginError::InvalidRequest;
    }

    const bool hasEmail = email && !email->empty();
    const bool hasMasterKey = masterKey && !masterKey->empty();
    if ((hasEmail && hasMasterKey) || (!hasEmail && !hasMasterKey))
    {
        return LoginError::InvalidRequest;
    }

    std::optional<std::string> normEmail;
    std::optional<std::string> normMasterKey;

    if (hasEmail)
    {
        auto e = auth::utils::toLowerCopy(auth::utils::trimCopy(*email));
        if (e.empty() || !looksLikeEmail(e))
        {
            return LoginError::InvalidRequest;
        }
        normEmail = std::move(e);
    }

    if (hasMasterKey)
    {
        auto mk = auth::utils::trimCopy(*masterKey);
        if (mk.empty())
        {
            return LoginError::InvalidRequest;
        }
        normMasterKey = std::move(mk);
    }

    std::optional<auth::models::User> userOpt;
    if (normEmail)
    {
        userOpt = userRepo_->findByEmail(*normEmail);
    }
    else
    {
        userOpt = userRepo_->findByMasterKey(*normMasterKey);
    }

    if (!userOpt)
    {
        return LoginError::InvalidCredentials;
    }

    auto user = *userOpt;

    const auto nowTp = std::chrono::system_clock::now();

    if (user.lockedUntil)
    {
        const auto lockTp = parseTimestampUtc(*user.lockedUntil);
        if (lockTp && *lockTp > nowTp)
        {
            out.lockedUntil = normalizeTimestampToIsoZ(user.lockedUntil);
            return LoginError::Locked;
        }

        // Lock expired or unparsable -> clear lock and reset attempts.
        userRepo_->resetAuthState(user.id);
        user.failedAttempts = 0;
        user.lockedUntil = std::nullopt;
    }

    if (normEmail && !user.emailVerified)
    {
        return LoginError::EmailNotVerified;
    }

    const bool ok = passwordVerifier_->verify(password, user.passwordHash);
    if (!ok)
    {
        const auto state = userRepo_->incrementFailedAttemptsAndMaybeLock(user.id);
        if (state.lockedUntil)
        {
            out.lockedUntil = normalizeTimestampToIsoZ(state.lockedUntil);
            return LoginError::Locked;
        }
        return LoginError::InvalidCredentials;
    }

    userRepo_->resetAuthState(user.id);

    (void)sessionRepo_->revokeAllForDevice(user.id, deviceId);

    const auto refresh = refreshTokenGenerator_->generate();

    const auto session =
        sessionRepo_->createSession(user.id, deviceId, refresh.hash, ip, userAgent);

    out.userId = user.id;
    out.sessionId = session.id;
    out.accessToken = accessTokenIssuer_->createAccessToken(user.id, session.id, user.tokenVersion);
    out.refreshToken = refresh.raw;
    out.expiresIn = accessTokenIssuer_->accessTtlSeconds();
    out.lockedUntil = std::nullopt;

    return std::nullopt;
}

}  // namespace auth::services
