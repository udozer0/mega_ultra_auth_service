#pragma once

#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <string>

namespace auth::utils
{

/**
 * @brief Отформатировать время в UTC в виде ISO-строки.
 *
 * Формат: `YYYY-MM-DDTHH:MM:SSZ`.
 *
 * Используется:
 * - для передачи времён в PostgreSQL (TIMESTAMPTZ);
 * - для возврата `lockedUntil` в API.
 */
inline std::string formatUtcTimestamp(std::chrono::system_clock::time_point tp)
{
    const auto tt = std::chrono::system_clock::to_time_t(tp);

    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &tt);
#else
    gmtime_r(&tt, &tm);
#endif

    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

}  // namespace auth::utils
