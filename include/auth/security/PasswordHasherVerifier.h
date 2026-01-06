#pragma once

#include <auth/security/IPasswordVerifier.h>

namespace auth::security
{

/**
 * @brief Реализация IPasswordVerifier поверх PasswordHasher.
 */
class PasswordHasherVerifier final : public IPasswordVerifier
{
public:
    /**
     * @brief Проверить пароль по хешу.
     * @param password Пароль в открытом виде.
     * @param passwordHash Хеш пароля.
     * @return true если пароль корректный.
     */
    bool verify(const std::string &password, const std::string &passwordHash) override;
};

}  // namespace auth::security
