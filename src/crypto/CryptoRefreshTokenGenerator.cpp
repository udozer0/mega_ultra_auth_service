#include <auth/crypto/CryptoRefreshTokenGenerator.h>

#include <auth/crypto/Crypto.h>

namespace auth::crypto
{

RefreshTokenPair CryptoRefreshTokenGenerator::generate()
{
    RefreshTokenPair out;
    out.raw = auth::crypto::randomTokenBase64UrlNoPadding(32);
    out.hash = auth::crypto::sha256Hex(out.raw);
    return out;
}

}  // namespace auth::crypto
