#pragma once

#include <string>

namespace auth::security
{

/**
 * @brief Интерфейс проверки пароля для unit-тестирования.
 */
class IPasswordVerifier
{
public:
    virtual ~IPasswordVerifier() = default;

    /**
     * @brief Проверить пароль по хешу.
     * @param password Пароль в открытом виде.
     * @param passwordHash Хеш пароля из БД.
     * @return true если пароль корректный.
     */
    virtual bool verify(const std::string &password, const std::string &passwordHash) = 0;
};

}  // namespace auth::security
