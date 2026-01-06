#include <auth/controllers/AuthController.h>

#include <auth/db/Db.h>
#include <auth/jwt/JwtService.h>
#include <auth/repositories/EmailVerificationRepository.h>
#include <auth/repositories/OutboxRepository.h>
#include <auth/repositories/PasswordResetRepository.h>
#include <auth/repositories/SessionRepository.h>
#include <auth/repositories/UserRepository.h>
#include <auth/repositories/DeviceLoginRequestRepository.h>
#include <auth/services/EmailVerificationService.h>
#include <auth/services/EmailBindService.h>
#include <auth/services/DeviceLoginService.h>
#include <auth/services/LoginService.h>
#include <auth/services/LogoutService.h>
#include <auth/services/PasswordResetService.h>
#include <auth/services/RefreshService.h>
#include <auth/services/PasswordChangeService.h>
#include <auth/services/RegistrationService.h>
#include <auth/services/SessionManagementService.h>
#include <auth/security/AccessGuard.h>
#include <auth/jwt/JwtAccessTokenVerifier.h>
#include <auth/crypto/CryptoRawTokenGenerator.h>
#include <auth/utils/Strings.h>

#include <auth/crypto/CryptoRefreshTokenGenerator.h>
#include <auth/jwt/JwtAccessTokenIssuer.h>
#include <auth/security/PasswordHasherVerifier.h>

#include <drogon/HttpResponse.h>
#include <json/value.h>

#include <algorithm>
#include <chrono>
#include <mutex>
#include <unordered_map>

namespace auth
{

std::optional<std::string> getOptionalString(const Json::Value &obj, const char *name)
{
    if (!obj.isMember(name) || obj[name].isNull())
    {
        return std::nullopt;
    }
    if (!obj[name].isString())
    {
        return std::nullopt;
    }
    return obj[name].asString();
}

void respondJson(const std::function<void(const drogon::HttpResponsePtr &)> &callback,
                 drogon::HttpStatusCode code,
                 const Json::Value &body);

std::string getRequiredStringOrEmpty(const Json::Value &obj, const char *name);

class IpRateLimiter final
{
public:
    bool allow(const std::string &key, double capacity, double refillPerSecond)
    {
        const auto now = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(mu_);

        auto &b = buckets_[key];
        if (!b.initialized)
        {
            b.initialized = true;
            b.tokens = capacity;
            b.last = now;
        }

        const double elapsed = std::chrono::duration<double>(now - b.last).count();
        if (elapsed > 0.0)
        {
            b.tokens = std::min(capacity, b.tokens + elapsed * refillPerSecond);
            b.last = now;
        }

        if (b.tokens < 1.0)
        {
            return false;
        }

        b.tokens -= 1.0;
        return true;
    }

private:
    struct Bucket
    {
        bool initialized{false};
        double tokens{0.0};
        std::chrono::steady_clock::time_point last{};
    };

    std::mutex mu_;
    std::unordered_map<std::string, Bucket> buckets_;
};

IpRateLimiter &ipRateLimiter()
{
    static IpRateLimiter limiter;
    return limiter;
}

std::optional<std::string> peerIpOpt(const drogon::HttpRequestPtr &req)
{
    const auto ipStr = req->getPeerAddr().toIp();
    if (ipStr.empty())
    {
        return std::nullopt;
    }
    return std::make_optional(ipStr);
}

std::optional<std::string> userAgentOpt(const drogon::HttpRequestPtr &req)
{
    const auto uaStr = req->getHeader("User-Agent");
    if (uaStr.empty())
    {
        return std::nullopt;
    }
    return std::make_optional(std::string{uaStr});
}

std::optional<std::string> getBearerToken(const drogon::HttpRequestPtr &req)
{
    const auto h = req->getHeader("Authorization");
    if (h.empty())
    {
        return std::nullopt;
    }

    static const std::string prefix = "Bearer ";
    if (h.rfind(prefix, 0) != 0)
    {
        return std::nullopt;
    }
    const auto token = h.substr(prefix.size());
    if (token.empty())
    {
        return std::nullopt;
    }
    return token;
}

std::optional<auth::jwt::AccessTokenClaims> getAccessClaimsOrRespondUnauthorized(
    const drogon::HttpRequestPtr &req,
    const std::function<void(const drogon::HttpResponsePtr &)> &callback)
{
    const auto tokenOpt = getBearerToken(req);
    if (!tokenOpt)
    {
        Json::Value body;
        body["error"] = "invalid_access";
        respondJson(callback, drogon::k401Unauthorized, body);
        return std::nullopt;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::UserRepository userRepo(client);
        auth::jwt::JwtAccessTokenVerifier verifier;

        auth::security::AccessGuard guard(verifier, userRepo);
        auth::security::AccessGuardError err = auth::security::AccessGuardError::Ok;
        const auto authorized = guard.authorize(*tokenOpt, err);
        if (!authorized)
        {
            Json::Value body;
            body["error"] = "invalid_access";
            respondJson(callback, drogon::k401Unauthorized, body);
            return std::nullopt;
        }

        auth::jwt::AccessTokenClaims out;
        out.userId = authorized->userId;
        out.sessionId = authorized->sessionId;
        return out;
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "invalid_access";
        respondJson(callback, drogon::k401Unauthorized, body);
        return std::nullopt;
    }
}

void AuthController::deviceLoginStart(const drogon::HttpRequestPtr &req,
                                      std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto ip = peerIpOpt(req);
    const auto userAgent = userAgentOpt(req);

    const std::string ipKey = ip ? *ip : std::string{"unknown"};
    if (!ipRateLimiter().allow(ipKey, 10.0, 10.0 / 60.0))
    {
        Json::Value body;
        body["error"] = "rate_limited";
        respondJson(callback, static_cast<drogon::HttpStatusCode>(429), body);
        return;
    }

    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto deviceId = getRequiredStringOrEmpty(*json, "deviceId");
    if (deviceId.empty())
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::DeviceLoginRequestRepository requestRepo(client);
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::SessionRepository sessionRepo(client);

        auth::crypto::CryptoRawTokenGenerator rawGen;
        auth::crypto::CryptoRefreshTokenGenerator refreshGen;
        auth::jwt::JwtAccessTokenIssuer issuer;

        auth::services::DeviceLoginService svc(requestRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

        auth::services::DeviceLoginStartResult result;
        const auto err = svc.start(deviceId, ip, userAgent, result);
        if (err)
        {
            Json::Value body;
            switch (*err)
            {
            case auth::services::DeviceLoginError::InvalidRequest:
                body["error"] = "invalid_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::DeviceLoginError::InvalidOrExpiredRequest:
                body["error"] = "invalid_or_expired_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::DeviceLoginError::InternalError:
                body["error"] = "internal_error";
                respondJson(callback, drogon::k500InternalServerError, body);
                return;
            }
        }

        Json::Value body;
        body["ok"] = true;
        body["requestId"] = result.requestId;
        body["code"] = result.code;
        body["expiresIn"] = result.expiresIn;
        respondJson(callback, drogon::k201Created, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::deviceLoginApprove(const drogon::HttpRequestPtr &req,
                                       std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto claims = getAccessClaimsOrRespondUnauthorized(req, callback);
    if (!claims)
    {
        return;
    }

    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto requestId = getRequiredStringOrEmpty(*json, "requestId");
    const auto code = getRequiredStringOrEmpty(*json, "code");
    if (requestId.empty() || code.empty())
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::DeviceLoginRequestRepository requestRepo(client);
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::SessionRepository sessionRepo(client);

        auth::crypto::CryptoRawTokenGenerator rawGen;
        auth::crypto::CryptoRefreshTokenGenerator refreshGen;
        auth::jwt::JwtAccessTokenIssuer issuer;

        auth::services::DeviceLoginService svc(requestRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

        const auto err = svc.approve(claims->userId, requestId, code);
        if (err)
        {
            Json::Value body;
            switch (*err)
            {
            case auth::services::DeviceLoginError::InvalidRequest:
                body["error"] = "invalid_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::DeviceLoginError::InvalidOrExpiredRequest:
                body["error"] = "invalid_or_expired_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::DeviceLoginError::InternalError:
                body["error"] = "internal_error";
                respondJson(callback, drogon::k500InternalServerError, body);
                return;
            }
        }

        Json::Value body;
        body["ok"] = true;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::deviceLoginPoll(const drogon::HttpRequestPtr &req,
                                     std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto ip = peerIpOpt(req);
    const auto userAgent = userAgentOpt(req);

    const std::string ipKey = ip ? *ip : std::string{"unknown"};
    if (!ipRateLimiter().allow(ipKey, 60.0, 60.0 / 60.0))
    {
        Json::Value body;
        body["error"] = "rate_limited";
        respondJson(callback, static_cast<drogon::HttpStatusCode>(429), body);
        return;
    }

    const auto requestId = req->getParameter("requestId");
    const auto code = req->getParameter("code");
    if (requestId.empty() || code.empty())
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::DeviceLoginRequestRepository requestRepo(client);
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::SessionRepository sessionRepo(client);

        auth::crypto::CryptoRawTokenGenerator rawGen;
        auth::crypto::CryptoRefreshTokenGenerator refreshGen;
        auth::jwt::JwtAccessTokenIssuer issuer;

        auth::services::DeviceLoginService svc(requestRepo, userRepo, sessionRepo, rawGen, refreshGen, issuer);

        auth::services::DeviceLoginPollResult result;
        const auto err = svc.poll(requestId, code, ip, userAgent, result);
        if (err)
        {
            Json::Value body;
            switch (*err)
            {
            case auth::services::DeviceLoginError::InvalidRequest:
                body["error"] = "invalid_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::DeviceLoginError::InvalidOrExpiredRequest:
                body["error"] = "invalid_or_expired_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::DeviceLoginError::InternalError:
                body["error"] = "internal_error";
                respondJson(callback, drogon::k500InternalServerError, body);
                return;
            }
        }

        Json::Value body;
        if (result.status == auth::services::DeviceLoginPollStatus::Pending)
        {
            body["status"] = "pending";
            respondJson(callback, drogon::k200OK, body);
            return;
        }

        body["status"] = "approved";
        body["accessToken"] = result.accessToken;
        body["refreshToken"] = result.refreshToken;
        body["expiresIn"] = result.expiresIn;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::changePassword(const drogon::HttpRequestPtr &req,
                                    std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto claims = getAccessClaimsOrRespondUnauthorized(req, callback);
    if (!claims)
    {
        return;
    }

    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto currentPassword = getRequiredStringOrEmpty(*json, "currentPassword");
    const auto newPassword = getRequiredStringOrEmpty(*json, "newPassword");
    if (currentPassword.empty() || newPassword.empty())
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::SessionRepository sessionRepo(client);

        auth::security::PasswordHasherVerifier verifier;
        auth::crypto::CryptoRefreshTokenGenerator refreshGen;
        auth::jwt::JwtAccessTokenIssuer issuer;

        auth::services::PasswordChangeService svc(userRepo, sessionRepo, verifier, refreshGen, issuer);

        auth::services::PasswordChangeResult result;
        const auto err = svc.changePassword(claims->userId,
                                            claims->sessionId,
                                            currentPassword,
                                            newPassword,
                                            result);
        if (err)
        {
            Json::Value body;
            switch (*err)
            {
            case auth::services::PasswordChangeError::InvalidRequest:
                body["error"] = "invalid_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::PasswordChangeError::InvalidAccess:
                body["error"] = "invalid_access";
                respondJson(callback, drogon::k401Unauthorized, body);
                return;
            case auth::services::PasswordChangeError::InvalidCurrentPassword:
                body["error"] = "invalid_current_password";
                respondJson(callback, drogon::k403Forbidden, body);
                return;
            case auth::services::PasswordChangeError::WeakPassword:
                body["error"] = "weak_password";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::PasswordChangeError::InternalError:
                body["error"] = "internal_error";
                respondJson(callback, drogon::k500InternalServerError, body);
                return;
            }
        }

        Json::Value body;
        body["ok"] = true;
        body["accessToken"] = result.accessToken;
        body["refreshToken"] = result.refreshToken;
        body["expiresIn"] = result.expiresIn;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::logoutAll(const drogon::HttpRequestPtr &req,
                               std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto claims = getAccessClaimsOrRespondUnauthorized(req, callback);
    if (!claims)
    {
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::SessionRepository sessionRepo(client);

        (void)userRepo.incrementTokenVersion(claims->userId);
        (void)sessionRepo.revokeAllForUser(claims->userId);

        Json::Value body;
        body["ok"] = true;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::forgotPassword(const drogon::HttpRequestPtr &req,
                                    std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    Json::Value body;
    body["ok"] = true;

    const auto json = req->getJsonObject();
    if (!json)
    {
        respondJson(callback, drogon::k200OK, body);
        return;
    }

    const auto emailRaw = getOptionalString(*json, "email");
    if (!emailRaw)
    {
        respondJson(callback, drogon::k200OK, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::PasswordResetRepository pwdResetRepo(client);
        auth::repositories::SessionRepository sessionRepo(client);
        auth::repositories::OutboxRepository outboxRepo(client);
        auth::crypto::CryptoRawTokenGenerator tokenGen;

        auth::services::PasswordResetService svc(userRepo, pwdResetRepo, sessionRepo, outboxRepo, tokenGen);
        svc.forgot(*emailRaw);

        respondJson(callback, drogon::k200OK, body);
        return;
    }
    catch (...)
    {
        respondJson(callback, drogon::k200OK, body);
        return;
    }
}

void AuthController::resetPassword(const drogon::HttpRequestPtr &req,
                                   std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto token = getRequiredStringOrEmpty(*json, "token");
    const auto newPassword = getRequiredStringOrEmpty(*json, "newPassword");
    if (token.empty() || newPassword.empty())
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::PasswordResetRepository pwdResetRepo(client);
        auth::repositories::SessionRepository sessionRepo(client);
        auth::repositories::OutboxRepository outboxRepo(client);
        auth::crypto::CryptoRawTokenGenerator tokenGen;

        auth::services::PasswordResetService svc(userRepo, pwdResetRepo, sessionRepo, outboxRepo, tokenGen);
        const auto err = svc.reset(token, newPassword);
        if (err)
        {
            Json::Value body;
            switch (*err)
            {
            case auth::services::PasswordResetError::InvalidRequest:
                body["error"] = "invalid_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::PasswordResetError::InvalidOrExpiredToken:
                body["error"] = "invalid_or_expired_token";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::PasswordResetError::InternalError:
                body["error"] = "internal_error";
                respondJson(callback, drogon::k500InternalServerError, body);
                return;
            }
        }

        Json::Value body;
        body["ok"] = true;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::startEmailBind(const drogon::HttpRequestPtr &req,
                                    std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto claims = getAccessClaimsOrRespondUnauthorized(req, callback);
    if (!claims)
    {
        return;
    }

    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto email = getRequiredStringOrEmpty(*json, "email");
    if (email.empty())
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::EmailVerificationRepository emailVerRepo(client);
        auth::repositories::OutboxRepository outboxRepo(client);
        auth::crypto::CryptoRawTokenGenerator tokenGen;

        auth::services::EmailBindService svc(userRepo, emailVerRepo, outboxRepo, tokenGen);
        const auto err = svc.startBind(claims->userId, email);
        if (err)
        {
            Json::Value body;
            switch (*err)
            {
            case auth::services::EmailBindError::InvalidRequest:
                body["error"] = "invalid_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::EmailBindError::EmailAlreadyRegistered:
                body["error"] = "email_already_registered";
                respondJson(callback, drogon::k409Conflict, body);
                return;
            case auth::services::EmailBindError::InvalidOrExpiredToken:
                body["error"] = "invalid_or_expired_token";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::EmailBindError::InternalError:
                body["error"] = "internal_error";
                respondJson(callback, drogon::k500InternalServerError, body);
                return;
            }
        }

        Json::Value body;
        body["ok"] = true;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::confirmEmailBind(const drogon::HttpRequestPtr &req,
                                      std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto token = getRequiredStringOrEmpty(*json, "token");
    if (token.empty())
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::UserRepository userRepo(client);
        auth::repositories::EmailVerificationRepository emailVerRepo(client);
        auth::repositories::OutboxRepository outboxRepo(client);
        auth::crypto::CryptoRawTokenGenerator tokenGen;

        auth::services::EmailBindService svc(userRepo, emailVerRepo, outboxRepo, tokenGen);
        const auto err = svc.confirmBind(token);
        if (err)
        {
            Json::Value body;
            switch (*err)
            {
            case auth::services::EmailBindError::InvalidRequest:
                body["error"] = "invalid_request";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::EmailBindError::EmailAlreadyRegistered:
                body["error"] = "email_already_registered";
                respondJson(callback, drogon::k409Conflict, body);
                return;
            case auth::services::EmailBindError::InvalidOrExpiredToken:
                body["error"] = "invalid_or_expired_token";
                respondJson(callback, drogon::k400BadRequest, body);
                return;
            case auth::services::EmailBindError::InternalError:
                body["error"] = "internal_error";
                respondJson(callback, drogon::k500InternalServerError, body);
                return;
            }
        }

        Json::Value body;
        body["ok"] = true;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

std::string getRequiredStringOrEmpty(const Json::Value &obj, const char *name)
{
    if (!obj.isMember(name) || obj[name].isNull() || !obj[name].isString())
    {
        return {};
    }
    return obj[name].asString();
}

void respondJson(const std::function<void(const drogon::HttpResponsePtr &)> &callback,
                 drogon::HttpStatusCode code,
                 const Json::Value &body)
{
    auto resp = drogon::HttpResponse::newHttpJsonResponse(body);
    resp->setStatusCode(code);
    callback(resp);
}

void AuthController::registerUser(const drogon::HttpRequestPtr &req,
                                  std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto email = getOptionalString(*json, "email");
    const auto masterKey = getOptionalString(*json, "masterKey");
    const auto password = getRequiredStringOrEmpty(*json, "password");

    const auto client = auth::db::Db::client();
    auth::repositories::UserRepository userRepo(client);
    auth::repositories::EmailVerificationRepository emailVerRepo(client);
    auth::repositories::OutboxRepository outboxRepo(client);

    auth::services::EmailVerificationService emailVerificationService(userRepo, emailVerRepo, outboxRepo);
    auth::services::RegistrationService regService(emailVerificationService);

    auth::services::RegisterResult result;
    const auto err = regService.registerUser(email, masterKey, password, result);

    if (err)
    {
        Json::Value body;
        switch (*err)
        {
        case auth::services::RegisterError::InvalidRequest:
            body["error"] = "invalid_request";
            respondJson(callback, drogon::k400BadRequest, body);
            return;
        case auth::services::RegisterError::EmailAlreadyRegistered:
            body["error"] = "email_already_registered";
            respondJson(callback, drogon::k409Conflict, body);
            return;
        case auth::services::RegisterError::MasterKeyAlreadyRegistered:
            body["error"] = "masterkey_already_registered";
            respondJson(callback, drogon::k409Conflict, body);
            return;
        }
    }

    Json::Value body;
    body["status"] = result.status;
    body["userId"] = result.userId;
    if (result.email)
    {
        body["email"] = *result.email;
    }

    respondJson(callback, drogon::k201Created, body);
}

void AuthController::verifyEmail(const drogon::HttpRequestPtr &req,
                                 std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_or_expired_token";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto token = getRequiredStringOrEmpty(*json, "token");
    if (token.empty())
    {
        Json::Value body;
        body["error"] = "invalid_or_expired_token";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto client = auth::db::Db::client();
    auth::repositories::UserRepository userRepo(client);
    auth::repositories::EmailVerificationRepository emailVerRepo(client);
    auth::repositories::OutboxRepository outboxRepo(client);

    auth::services::EmailVerificationService svc(userRepo, emailVerRepo, outboxRepo);

    if (!svc.verify(token))
    {
        Json::Value body;
        body["error"] = "invalid_or_expired_token";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    Json::Value body;
    body["ok"] = true;
    respondJson(callback, drogon::k200OK, body);
}

void AuthController::sessions(const drogon::HttpRequestPtr &req,
                              std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto claims = getAccessClaimsOrRespondUnauthorized(req, callback);
    if (!claims)
    {
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::SessionRepository sessionRepo(client);

        // Best-effort update last_seen for current session.
        sessionRepo.updateLastSeen(claims->sessionId);

        auth::services::SessionManagementService svc(sessionRepo);
        const auto result = svc.listSessions(claims->userId, claims->sessionId);

        Json::Value sessionsJson(Json::arrayValue);
        for (const auto &s : result.sessions)
        {
            Json::Value item;
            item["sessionId"] = s.id;
            item["deviceId"] = s.deviceId;
            item["createdAt"] = s.createdAt;
            item["lastSeenAt"] = s.lastSeenAt;
            if (s.ip)
            {
                item["ip"] = *s.ip;
            }
            if (s.userAgent)
            {
                item["userAgent"] = *s.userAgent;
            }
            sessionsJson.append(item);
        }

        Json::Value body;
        body["ok"] = true;
        body["currentSessionId"] = result.currentSessionId;
        body["sessions"] = sessionsJson;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::logoutOthers(const drogon::HttpRequestPtr &req,
                                  std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto claims = getAccessClaimsOrRespondUnauthorized(req, callback);
    if (!claims)
    {
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::SessionRepository sessionRepo(client);

        // Best-effort update last_seen for current session.
        sessionRepo.updateLastSeen(claims->sessionId);

        auth::services::SessionManagementService svc(sessionRepo);
        const auto result = svc.logoutOthers(claims->userId, claims->sessionId);

        Json::Value body;
        body["ok"] = true;
        body["revokedCount"] = static_cast<Json::UInt64>(result.revokedCount);
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::revokeSession(const drogon::HttpRequestPtr &req,
                                  std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto claims = getAccessClaimsOrRespondUnauthorized(req, callback);
    if (!claims)
    {
        return;
    }

    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto sessionId = getRequiredStringOrEmpty(*json, "sessionId");
    if (sessionId.empty())
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::SessionRepository sessionRepo(client);

        // Best-effort update last_seen for current session.
        sessionRepo.updateLastSeen(claims->sessionId);

        auth::services::SessionManagementService svc(sessionRepo);
        svc.revokeSession(claims->userId, sessionId, claims->sessionId);

        Json::Value body;
        body["ok"] = true;
        respondJson(callback, drogon::k200OK, body);
    }
    catch (...)
    {
        Json::Value body;
        body["error"] = "internal_error";
        respondJson(callback, drogon::k500InternalServerError, body);
    }
}

void AuthController::login(const drogon::HttpRequestPtr &req,
                           std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto email = getOptionalString(*json, "email");
    const auto masterKey = getOptionalString(*json, "masterKey");
    const auto password = getRequiredStringOrEmpty(*json, "password");
    const auto deviceId = getRequiredStringOrEmpty(*json, "deviceId");

    const auto ipStr = req->getPeerAddr().toIp();
    const std::optional<std::string> ip = ipStr.empty() ? std::nullopt : std::make_optional(ipStr);

    const auto uaStr = req->getHeader("User-Agent");
    const std::optional<std::string> userAgent =
        uaStr.empty() ? std::nullopt : std::make_optional(std::string{uaStr});

    const auto client = auth::db::Db::client();
    auth::repositories::UserRepository userRepo(client);
    auth::repositories::SessionRepository sessionRepo(client);

    auth::services::LoginService loginService(userRepo, sessionRepo);

    auth::services::LoginResult result;
    const auto err = loginService.login(email, masterKey, password, deviceId, ip, userAgent, result);

    if (err)
    {
        Json::Value body;
        switch (*err)
        {
        case auth::services::LoginError::InvalidRequest:
            body["error"] = "invalid_request";
            respondJson(callback, drogon::k400BadRequest, body);
            return;
        case auth::services::LoginError::InvalidCredentials:
            body["error"] = "invalid_credentials";
            respondJson(callback, drogon::k401Unauthorized, body);
            return;
        case auth::services::LoginError::EmailNotVerified:
            body["error"] = "email_not_verified";
            respondJson(callback, drogon::k403Forbidden, body);
            return;
        case auth::services::LoginError::Locked:
            body["error"] = "locked";
            if (result.lockedUntil)
            {
                body["lockedUntil"] = *result.lockedUntil;
            }
            respondJson(callback, static_cast<drogon::HttpStatusCode>(423), body);
            return;
        case auth::services::LoginError::InternalError:
            body["error"] = "internal_error";
            respondJson(callback, drogon::k500InternalServerError, body);
            return;
        }
    }

    Json::Value body;
    body["ok"] = true;
    body["userId"] = result.userId;
    body["accessToken"] = result.accessToken;
    body["refreshToken"] = result.refreshToken;
    body["expiresIn"] = result.expiresIn;
    respondJson(callback, drogon::k200OK, body);
}

void AuthController::refresh(const drogon::HttpRequestPtr &req,
                             std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto refreshToken = getRequiredStringOrEmpty(*json, "refreshToken");

    const auto client = auth::db::Db::client();
    auth::repositories::UserRepository userRepo(client);
    auth::repositories::SessionRepository sessionRepo(client);

    auth::services::RefreshService refreshService(userRepo, sessionRepo);

    auth::services::RefreshResult result;
    const auto err = refreshService.refresh(refreshToken, result);

    if (err)
    {
        Json::Value body;
        switch (*err)
        {
        case auth::services::RefreshError::InvalidRequest:
            body["error"] = "invalid_request";
            respondJson(callback, drogon::k400BadRequest, body);
            return;
        case auth::services::RefreshError::InvalidRefresh:
            body["error"] = "invalid_refresh";
            respondJson(callback, drogon::k401Unauthorized, body);
            return;
        case auth::services::RefreshError::InternalError:
            body["error"] = "internal_error";
            respondJson(callback, drogon::k500InternalServerError, body);
            return;
        }
    }

    Json::Value body;
    body["ok"] = true;
    body["accessToken"] = result.accessToken;
    body["refreshToken"] = result.refreshToken;
    body["expiresIn"] = result.expiresIn;
    respondJson(callback, drogon::k200OK, body);
}

void AuthController::logout(const drogon::HttpRequestPtr &req,
                            std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    const auto json = req->getJsonObject();
    if (!json)
    {
        Json::Value body;
        body["error"] = "invalid_request";
        respondJson(callback, drogon::k400BadRequest, body);
        return;
    }

    const auto refreshToken = getRequiredStringOrEmpty(*json, "refreshToken");

    const auto client = auth::db::Db::client();
    auth::repositories::SessionRepository sessionRepo(client);

    auth::services::LogoutService logoutService(sessionRepo);
    const auto err = logoutService.logout(refreshToken);

    if (err)
    {
        Json::Value body;
        switch (*err)
        {
        case auth::services::LogoutError::InvalidRequest:
            body["error"] = "invalid_request";
            respondJson(callback, drogon::k400BadRequest, body);
            return;
        case auth::services::LogoutError::InternalError:
            body["error"] = "internal_error";
            respondJson(callback, drogon::k500InternalServerError, body);
            return;
        }
    }

    Json::Value body;
    body["ok"] = true;
    respondJson(callback, drogon::k200OK, body);
}

void AuthController::sendVerification(
    const drogon::HttpRequestPtr &req,
    std::function<void(const drogon::HttpResponsePtr &)> &&callback)
{
    // Always respond ok:true (don't leak existence).
    Json::Value body;
    body["ok"] = true;

    const auto json = req->getJsonObject();
    if (!json)
    {
        respondJson(callback, drogon::k200OK, body);
        return;
    }

    const auto emailRaw = getOptionalString(*json, "email");
    if (!emailRaw)
    {
        respondJson(callback, drogon::k200OK, body);
        return;
    }

    const auto email = auth::utils::toLowerCopy(auth::utils::trimCopy(*emailRaw));
    if (email.empty())
    {
        respondJson(callback, drogon::k200OK, body);
        return;
    }

    try
    {
        const auto client = auth::db::Db::client();
        auth::repositories::UserRepository userRepo(client);
        auto userOpt = userRepo.findByEmail(email);
        if (!userOpt)
        {
            respondJson(callback, drogon::k200OK, body);
            return;
        }

        if (userOpt->emailVerified)
        {
            respondJson(callback, drogon::k200OK, body);
            return;
        }

        auth::repositories::EmailVerificationRepository emailVerRepo(client);
        auth::repositories::OutboxRepository outboxRepo(client);
        auth::services::EmailVerificationService svc(userRepo, emailVerRepo, outboxRepo);

        if (userOpt->email)
        {
            (void)svc.createAndEnqueue(userOpt->id, *userOpt->email);
        }
    }
    catch (...)
    {
        // Intentionally ignore errors here to keep response stable.
    }

    respondJson(callback, drogon::k200OK, body);
}

}  // namespace auth
