#pragma once

#include <auth/crypto/IRawTokenGenerator.h>

namespace auth::crypto
{

/**
 * @brief Генератор токенов на базе auth::crypto утилит.
 */
class CryptoRawTokenGenerator final : public IRawTokenGenerator
{
public:
    /** @brief Сгенерировать токен через randomTokenBase64UrlNoPadding. */
    std::string generate(std::size_t bytes) override;
};

}  // namespace auth::crypto
