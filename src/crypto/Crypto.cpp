#include <auth/crypto/Crypto.h>

#include <sodium.h>

#include <array>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace auth::crypto
{

static void ensureSodiumInit()
{
    static const bool inited = (sodium_init() >= 0);
    if (!inited)
    {
        throw std::runtime_error("sodium_init failed");
    }
}

static std::string binToHex(const unsigned char *bin, std::size_t len)
{
    std::string hex;
    hex.resize(len * 2 + 1);
    sodium_bin2hex(hex.data(), hex.size(), bin, len);
    hex.resize(len * 2);
    return hex;
}

std::string sha256Hex(const std::string &data)
{
    ensureSodiumInit();

    std::array<unsigned char, crypto_hash_sha256_BYTES> out{};
    crypto_hash_sha256(out.data(),
                       reinterpret_cast<const unsigned char *>(data.data()),
                       static_cast<unsigned long long>(data.size()));

    return binToHex(out.data(), out.size());
}

std::string randomTokenBase64UrlNoPadding(std::size_t byteLen)
{
    ensureSodiumInit();

    std::vector<unsigned char> buf(byteLen);
    randombytes_buf(buf.data(), buf.size());

    const std::size_t maxLen = sodium_base64_ENCODED_LEN(buf.size(),
                                                         sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    std::string b64;
    b64.resize(maxLen);

    sodium_bin2base64(b64.data(),
                      b64.size(),
                      buf.data(),
                      buf.size(),
                      sodium_base64_VARIANT_URLSAFE_NO_PADDING);

    b64.resize(std::strlen(b64.c_str()));

    return b64;
}

}  // namespace auth::crypto
