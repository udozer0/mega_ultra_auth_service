#pragma once

#include <string>

namespace auth::crypto
{

/**
 * @brief Интерфейс генератора «сырых» одноразовых токенов.
 */
class IRawTokenGenerator
{
public:
    virtual ~IRawTokenGenerator() = default;

    /**
     * @brief Сгенерировать сырой токен (base64url без padding).
     * @param bytes Количество случайных байт до кодирования.
     */
    virtual std::string generate(std::size_t bytes) = 0;
};

}  // namespace auth::crypto
