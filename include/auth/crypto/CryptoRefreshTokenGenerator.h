#pragma once

#include <auth/crypto/IRefreshTokenGenerator.h>

namespace auth::crypto
{

/**
 * @brief Реализация IRefreshTokenGenerator поверх auth::crypto::Crypto.
 */
class CryptoRefreshTokenGenerator final : public IRefreshTokenGenerator
{
public:
    /**
     * @brief Сгенерировать новый refresh token.
     * @return Пара raw/hash.
     */
    RefreshTokenPair generate() override;
};

}  // namespace auth::crypto
