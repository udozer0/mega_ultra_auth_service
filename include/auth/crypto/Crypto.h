#pragma once

#include <string>

namespace auth::crypto
{

/**
 * @brief Посчитать SHA-256 и вернуть результат в виде hex-строки.
 *
 * @param data Входные байты (строка трактуется как «сырые» байты).
 * @return Hex-строка длиной 64 символа (lowercase).
 * @throws std::runtime_error если libsodium не удалось инициализировать.
 */
std::string sha256Hex(const std::string &data);

/**
 * @brief Сгенерировать криптографически стойкий случайный токен в base64url.
 *
 * Вариант кодирования — URL-safe, без символов padding.
 *
 * @param byteLen Количество случайных байт до кодирования (например, 32).
 * @return base64url-строка без padding.
 * @throws std::runtime_error если libsodium не удалось инициализировать.
 */
std::string randomTokenBase64UrlNoPadding(std::size_t byteLen);

}  // namespace auth::crypto
