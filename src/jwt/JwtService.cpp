#include <auth/jwt/JwtService.h>

#include <auth/crypto/Crypto.h>

#include <drogon/drogon.h>
#include <json/reader.h>
#include <json/writer.h>
#include <sodium.h>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace auth::jwt
{

namespace
{

struct JwtState
{
    EVP_PKEY *pkey{nullptr};
    std::string issuer{"auth-service"};
    std::string audience{"internal"};
    int accessTtlSeconds{900};

    std::string kid;
    std::string n_b64;
    std::string e_b64;

    Json::Value jwks;
};

JwtState &state()
{
    static JwtState s;
    return s;
}

void ensureInitialized();

void ensureSodiumInit()
{
    static const bool inited = (sodium_init() >= 0);
    if (!inited)
    {
        throw std::runtime_error("sodium_init failed");
    }
}

std::string base64UrlNoPaddingEncode(const unsigned char *bin, std::size_t len)
{
    ensureSodiumInit();

    const std::size_t maxLen = sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    std::string b64;
    b64.resize(maxLen);

    sodium_bin2base64(b64.data(), b64.size(), bin, len, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    b64.resize(std::strlen(b64.c_str()));
    return b64;
}

std::string base64UrlNoPaddingEncode(const std::string &s)
{
    return base64UrlNoPaddingEncode(reinterpret_cast<const unsigned char *>(s.data()), s.size());
}

bool base64UrlNoPaddingDecode(const std::string &b64, std::string &out)
{
    ensureSodiumInit();

    // Output length is <= input length for base64url without padding.
    std::string bin;
    bin.resize(b64.size());

    std::size_t binLen = 0;
    if (sodium_base642bin(reinterpret_cast<unsigned char *>(bin.data()),
                          bin.size(),
                          b64.c_str(),
                          b64.size(),
                          nullptr,
                          &binLen,
                          nullptr,
                          sodium_base64_VARIANT_URLSAFE_NO_PADDING) != 0)
    {
        return false;
    }
    bin.resize(binLen);
    out = std::move(bin);
    return true;
}

bool parseJsonObject(const std::string &s, Json::Value &out)
{
    Json::CharReaderBuilder b;
    b["collectComments"] = false;
    std::unique_ptr<Json::CharReader> reader(b.newCharReader());

    std::string errs;
    const bool ok = reader->parse(s.data(), s.data() + s.size(), &out, &errs);
    return ok && out.isObject();
}

bool verifyRs256Signature(const std::string &signingInput, const std::string &sig)
{
    ensureInitialized();

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
    {
        return false;
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctxGuard(ctx, &EVP_MD_CTX_free);

    if (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, state().pkey) != 1)
    {
        return false;
    }

    if (EVP_DigestVerifyUpdate(ctx, signingInput.data(), signingInput.size()) != 1)
    {
        return false;
    }

    const int rc = EVP_DigestVerifyFinal(ctx,
                                        reinterpret_cast<const unsigned char *>(sig.data()),
                                        sig.size());
    return rc == 1;
}

std::string readFileToString(const std::string &path)
{
    std::ifstream in(path, std::ios::in | std::ios::binary);
    if (!in)
    {
        throw std::runtime_error("Failed to open key file: " + path);
    }
    std::string data;
    in.seekg(0, std::ios::end);
    data.resize(static_cast<std::size_t>(in.tellg()));
    in.seekg(0, std::ios::beg);
    in.read(data.data(), static_cast<std::streamsize>(data.size()));
    if (!in)
    {
        throw std::runtime_error("Failed to read key file: " + path);
    }
    return data;
}

std::string stripOptionalQuotes(const std::string &s)
{
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"')
    {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

void ensureInitialized()
{
    if (!state().pkey)
    {
        throw std::runtime_error("JwtService is not initialized");
    }
}

std::string jsonCompact(const Json::Value &v)
{
    Json::StreamWriterBuilder b;
    b["indentation"] = "";
    return Json::writeString(b, v);
}

std::string signRs256(const std::string &data)
{
    ensureInitialized();

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
    {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }

    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctxGuard(ctx, &EVP_MD_CTX_free);

    if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, state().pkey) != 1)
    {
        throw std::runtime_error("EVP_DigestSignInit failed");
    }

    if (EVP_DigestSignUpdate(ctx, data.data(), data.size()) != 1)
    {
        throw std::runtime_error("EVP_DigestSignUpdate failed");
    }

    std::size_t sigLen = 0;
    if (EVP_DigestSignFinal(ctx, nullptr, &sigLen) != 1)
    {
        throw std::runtime_error("EVP_DigestSignFinal (size) failed");
    }

    std::string sig;
    sig.resize(sigLen);
    if (EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char *>(sig.data()), &sigLen) != 1)
    {
        throw std::runtime_error("EVP_DigestSignFinal failed");
    }
    sig.resize(sigLen);
    return sig;
}

std::string envOrDefault(const char *name, const char *def)
{
    const char *v = std::getenv(name);
    if (!v || *v == '\0')
    {
        return def;
    }
    return v;
}

int envIntOrDefault(const char *name, int def)
{
    const char *v = std::getenv(name);
    if (!v || *v == '\0')
    {
        return def;
    }
    try
    {
        return std::stoi(v);
    }
    catch (...)
    {
        return def;
    }
}

}  // namespace

std::optional<AccessTokenClaims> JwtService::verifyAccessToken(const std::string &token)
{
    try
    {
        ensureInitialized();

        const auto firstDot = token.find('.');
        if (firstDot == std::string::npos)
        {
            return std::nullopt;
        }
        const auto secondDot = token.find('.', firstDot + 1);
        if (secondDot == std::string::npos)
        {
            return std::nullopt;
        }

        const auto headerB64 = token.substr(0, firstDot);
        const auto payloadB64 = token.substr(firstDot + 1, secondDot - firstDot - 1);
        const auto sigB64 = token.substr(secondDot + 1);

        std::string headerJson;
        std::string payloadJson;
        std::string sig;
        if (!base64UrlNoPaddingDecode(headerB64, headerJson) ||
            !base64UrlNoPaddingDecode(payloadB64, payloadJson) ||
            !base64UrlNoPaddingDecode(sigB64, sig))
        {
            return std::nullopt;
        }

        Json::Value header;
        Json::Value payload;
        if (!parseJsonObject(headerJson, header) || !parseJsonObject(payloadJson, payload))
        {
            return std::nullopt;
        }

        if (!header.isMember("alg") || !header["alg"].isString() || header["alg"].asString() != "RS256")
        {
            return std::nullopt;
        }

        const auto signingInput = headerB64 + "." + payloadB64;
        if (!verifyRs256Signature(signingInput, sig))
        {
            return std::nullopt;
        }

        if (!payload.isMember("iss") || !payload["iss"].isString() || payload["iss"].asString() != state().issuer)
        {
            return std::nullopt;
        }
        if (!payload.isMember("aud") || !payload["aud"].isString() || payload["aud"].asString() != state().audience)
        {
            return std::nullopt;
        }

        if (!payload.isMember("exp") || !payload["exp"].isInt64())
        {
            return std::nullopt;
        }

        const auto exp = payload["exp"].asInt64();
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        if (now >= exp)
        {
            return std::nullopt;
        }

        if (!payload.isMember("sub") || !payload["sub"].isString())
        {
            return std::nullopt;
        }
        if (!payload.isMember("sid") || !payload["sid"].isString())
        {
            return std::nullopt;
        }
        if (!payload.isMember("tv") || !payload["tv"].isInt())
        {
            return std::nullopt;
        }

        AccessTokenClaims out;
        out.userId = payload["sub"].asString();
        out.sessionId = payload["sid"].asString();
        out.tokenVersion = payload["tv"].asInt();
        if (out.userId.empty() || out.sessionId.empty())
        {
            return std::nullopt;
        }
        return out;
    }
    catch (...)
    {
        return std::nullopt;
    }
}

void JwtService::initFromEnv()
{
    auto &s = state();

    const char *keyPathEnv = std::getenv("JWT_PRIVATE_KEY_PATH");
    const char *keyPemEnv = std::getenv("JWT_PRIVATE_KEY_PEM");
    if ((!keyPathEnv || *keyPathEnv == '\0') && (!keyPemEnv || *keyPemEnv == '\0'))
    {
        throw std::runtime_error("JWT_PRIVATE_KEY_PATH or JWT_PRIVATE_KEY_PEM is required");
    }

    s.issuer = envOrDefault("JWT_ISSUER", "auth-service");
    s.audience = envOrDefault("JWT_AUDIENCE", "internal");
    s.accessTtlSeconds = envIntOrDefault("ACCESS_TTL_SECONDS", 900);

    std::string pem;
    if (keyPemEnv && *keyPemEnv != '\0')
    {
        pem = keyPemEnv;
    }
    else
    {
        const auto keyPath = stripOptionalQuotes(std::string{keyPathEnv});
        pem = readFileToString(keyPath);
    }

    BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (!bio)
    {
        throw std::runtime_error("BIO_new_mem_buf failed");
    }
    std::unique_ptr<BIO, decltype(&BIO_free)> bioGuard(bio, &BIO_free);

    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    if (!pkey)
    {
        throw std::runtime_error("Failed to read private key PEM");
    }

    if (s.pkey)
    {
        EVP_PKEY_free(s.pkey);
        s.pkey = nullptr;
    }
    s.pkey = pkey;

    // Extract RSA public components for JWKS.
    RSA *rsa = EVP_PKEY_get1_RSA(pkey);
    if (!rsa)
    {
        throw std::runtime_error("Private key is not RSA");
    }
    std::unique_ptr<RSA, decltype(&RSA_free)> rsaGuard(rsa, &RSA_free);

    const BIGNUM *n = nullptr;
    const BIGNUM *e = nullptr;
    RSA_get0_key(rsa, &n, &e, nullptr);
    if (!n || !e)
    {
        throw std::runtime_error("RSA_get0_key failed");
    }

    std::string nBin;
    nBin.resize(static_cast<std::size_t>(BN_num_bytes(n)));
    (void)BN_bn2bin(n, reinterpret_cast<unsigned char *>(nBin.data()));

    std::string eBin;
    eBin.resize(static_cast<std::size_t>(BN_num_bytes(e)));
    (void)BN_bn2bin(e, reinterpret_cast<unsigned char *>(eBin.data()));

    s.n_b64 = base64UrlNoPaddingEncode(nBin);
    s.e_b64 = base64UrlNoPaddingEncode(eBin);

    // kid = sha256("n|e")
    s.kid = auth::crypto::sha256Hex(s.n_b64 + "." + s.e_b64);

    Json::Value jwk;
    jwk["kty"] = "RSA";
    jwk["use"] = "sig";
    jwk["alg"] = "RS256";
    jwk["kid"] = s.kid;
    jwk["n"] = s.n_b64;
    jwk["e"] = s.e_b64;

    Json::Value keys(Json::arrayValue);
    keys.append(jwk);

    s.jwks = Json::Value(Json::objectValue);
    s.jwks["keys"] = keys;

    LOG_INFO << "JWT initialized: iss=" << s.issuer << " aud=" << s.audience
             << " access_ttl=" << s.accessTtlSeconds;
}

std::string JwtService::createAccessToken(const std::string &userId,
                                         const std::string &sessionId,
                                         int tokenVersion)
{
    ensureInitialized();

    const auto now = std::chrono::system_clock::now();
    const auto iat = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    const auto exp = iat + state().accessTtlSeconds;

    Json::Value header;
    header["alg"] = "RS256";
    header["typ"] = "JWT";
    header["kid"] = state().kid;

    Json::Value payload;
    payload["iss"] = state().issuer;
    payload["aud"] = state().audience;
    payload["sub"] = userId;
    payload["sid"] = sessionId;
    payload["tv"] = tokenVersion;
    payload["iat"] = static_cast<Json::Int64>(iat);
    payload["exp"] = static_cast<Json::Int64>(exp);

    const auto headerStr = jsonCompact(header);
    const auto payloadStr = jsonCompact(payload);

    const auto headerB64 = base64UrlNoPaddingEncode(headerStr);
    const auto payloadB64 = base64UrlNoPaddingEncode(payloadStr);

    const auto signingInput = headerB64 + "." + payloadB64;
    const auto sig = signRs256(signingInput);
    const auto sigB64 = base64UrlNoPaddingEncode(sig);

    return signingInput + "." + sigB64;
}

int JwtService::accessTtlSeconds()
{
    ensureInitialized();
    return state().accessTtlSeconds;
}

Json::Value JwtService::jwks()
{
    ensureInitialized();
    return state().jwks;
}

}  // namespace auth::jwt
