#include <auth/crypto/CryptoRawTokenGenerator.h>

#include <auth/crypto/Crypto.h>

namespace auth::crypto
{

std::string CryptoRawTokenGenerator::generate(std::size_t bytes)
{
    return auth::crypto::randomTokenBase64UrlNoPadding(bytes);
}

}  // namespace auth::crypto
