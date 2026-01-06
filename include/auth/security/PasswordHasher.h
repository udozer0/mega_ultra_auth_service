#pragma once

#include <string>

namespace auth::security
{

/**
 * @brief Хелпер для хеширования и проверки пароля.
 *
 * Текущая реализация использует libsodium `crypto_pwhash_*` (Argon2id).
 * Результат — самодостаточная кодированная строка (включает salt + параметры).
 */
class PasswordHasher final
{
public:
    /**
     * @brief Захешировать пароль алгоритмом Argon2id.
     * @param password Пароль в открытом виде.
     * @return Кодированная строка-хеш для хранения в БД.
     * @throws std::runtime_error при ошибке хеширования.
     */
    static std::string hash(const std::string &password);

    /**
     * @brief Проверить пароль по сохранённому хешу.
     * @param password Пароль в открытом виде.
     * @param hash Кодированная строка-хеш.
     * @return true, если пароль совпал.
     */
    static bool verify(const std::string &password, const std::string &hash);
};

}  // namespace auth::security
