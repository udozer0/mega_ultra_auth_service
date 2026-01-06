#pragma once

#include <drogon/HttpController.h>

namespace auth
{

/**
 * @brief REST API контроллер для эндпоинтов, связанных с аутентификацией.
 *
 * Эндпоинты (итерация 2):
 * - `POST /auth/register`
 * - `POST /auth/email/verify`
 * - `POST /auth/email/send-verification`
 */
class AuthController final : public drogon::HttpController<AuthController>
{
public:
    METHOD_LIST_BEGIN
    ADD_METHOD_TO(AuthController::registerUser, "/auth/register", drogon::Post);
    ADD_METHOD_TO(AuthController::login, "/auth/login", drogon::Post);
    ADD_METHOD_TO(AuthController::refresh, "/auth/refresh", drogon::Post);
    ADD_METHOD_TO(AuthController::logout, "/auth/logout", drogon::Post);
    ADD_METHOD_TO(AuthController::sessions, "/auth/sessions", drogon::Get);
    ADD_METHOD_TO(AuthController::logoutOthers, "/auth/logout-others", drogon::Post);
    ADD_METHOD_TO(AuthController::revokeSession, "/auth/sessions/revoke", drogon::Post);
    ADD_METHOD_TO(AuthController::logoutAll, "/auth/logout-all", drogon::Post);
    ADD_METHOD_TO(AuthController::forgotPassword, "/auth/password/forgot", drogon::Post);
    ADD_METHOD_TO(AuthController::resetPassword, "/auth/password/reset", drogon::Post);
    ADD_METHOD_TO(AuthController::changePassword, "/auth/password/change", drogon::Post);
    ADD_METHOD_TO(AuthController::deviceLoginStart, "/auth/device-login/start", drogon::Post);
    ADD_METHOD_TO(AuthController::deviceLoginApprove, "/auth/device-login/approve", drogon::Post);
    ADD_METHOD_TO(AuthController::deviceLoginPoll, "/auth/device-login/poll", drogon::Get);
    ADD_METHOD_TO(AuthController::startEmailBind, "/auth/email/bind/start", drogon::Post);
    ADD_METHOD_TO(AuthController::confirmEmailBind, "/auth/email/bind/confirm", drogon::Post);
    ADD_METHOD_TO(AuthController::verifyEmail, "/auth/email/verify", drogon::Post);
    ADD_METHOD_TO(AuthController::sendVerification, "/auth/email/send-verification", drogon::Post);
    METHOD_LIST_END

    /**
     * @brief Регистрация пользователя по email и/или masterKey.
     *
     * Тело запроса (JSON):
     * - `{ "email": "user@example.com", "password": "..." }`
     * - `{ "masterKey": "...", "password": "..." }`
     * - `{ "email": "...", "masterKey": "...", "password": "..." }`
     */
    void registerUser(const drogon::HttpRequestPtr &req,
                      std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Вход в аккаунт (итерация 3).
     *
     * Тело запроса (JSON):
     * - `{ "email": "user@example.com", "password": "123", "deviceId": "dev1" }`
     * - `{ "masterKey": "SOME_MASTER_KEY", "password": "123", "deviceId": "dev1" }`
     */
    void login(const drogon::HttpRequestPtr &req,
               std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Обновление access token по refresh token (итерация 4).
     *
     * Тело запроса (JSON): `{ "refreshToken": "<opaque>" }`
     */
    void refresh(const drogon::HttpRequestPtr &req,
                 std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Выход (logout) текущей сессии по refresh token (итерация 4).
     *
     * Тело запроса (JSON): `{ "refreshToken": "<opaque>" }`
     */
    void logout(const drogon::HttpRequestPtr &req,
                std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Список активных сессий пользователя (итерация 5).
     *
     * Требует access JWT:
     * - `sub` используется как userId
     * - `sid` используется как currentSessionId
     */
    void sessions(const drogon::HttpRequestPtr &req,
                  std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Logout со всех устройств, кроме текущего (итерация 5).
     *
     * Требует access JWT:
     * - `sub` используется как userId
     * - `sid` используется как currentSessionId
     */
    void logoutOthers(const drogon::HttpRequestPtr &req,
                      std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Отзыв конкретной сессии пользователя (итерация 5).
     *
     * Требует access JWT.
     * Тело запроса (JSON): `{ "sessionId": "<uuid>" }`
     */
    void revokeSession(const drogon::HttpRequestPtr &req,
                       std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Logout everywhere (итерация 6).
     *
     * Требует access JWT.
     * Делает:
     * - `users.token_version = token_version + 1`
     * - revoke всех активных сессий пользователя
     */
    void logoutAll(const drogon::HttpRequestPtr &req,
                   std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Запросить сброс пароля по email (итерация 6).
     *
     * Всегда возвращает `200 {"ok":true}`, чтобы не раскрывать существование email.
     * Тело запроса (JSON): `{ "email": "user@example.com" }`
     */
    void forgotPassword(const drogon::HttpRequestPtr &req,
                        std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Сбросить пароль по reset token (итерация 6).
     *
     * Тело запроса (JSON): `{ "token": "...", "newPassword": "..." }`
     */
    void resetPassword(const drogon::HttpRequestPtr &req,
                       std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Сменить пароль из личного кабинета (итерация 7).
     *
     * Требует access JWT.
     * Тело запроса (JSON): `{ "currentPassword": "...", "newPassword": "..." }`
     *
     * Успех: `200 {"ok":true,"accessToken":"...","refreshToken":"...","expiresIn":900}`
     */
    void changePassword(const drogon::HttpRequestPtr &req,
                        std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    void deviceLoginStart(const drogon::HttpRequestPtr &req,
                          std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    void deviceLoginApprove(const drogon::HttpRequestPtr &req,
                            std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    void deviceLoginPoll(const drogon::HttpRequestPtr &req,
                         std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Начать привязку email (итерация 6).
     *
     * Требует access JWT.
     * Тело запроса (JSON): `{ "email": "new@example.com" }`
     */
    void startEmailBind(const drogon::HttpRequestPtr &req,
                        std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Подтвердить привязку email по токену (итерация 6).
     *
     * Тело запроса (JSON): `{ "token": "..." }`
     */
    void confirmEmailBind(const drogon::HttpRequestPtr &req,
                          std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Подтверждение email по «сырому» токену верификации.
     *
     * Тело запроса (JSON): `{ "token": "<raw_token>" }`
     * Успех: `200 {"ok":true}`
     * Ошибка: `400 {"error":"invalid_or_expired_token"}`
     */
    void verifyEmail(const drogon::HttpRequestPtr &req,
                     std::function<void(const drogon::HttpResponsePtr &)> &&callback);

    /**
     * @brief Запрос повторной отправки письма с верификацией.
     *
     * Всегда возвращает `200 {"ok":true}`, чтобы не раскрывать существование email.
     * Тело запроса (JSON): `{ "email": "user@example.com" }`
     */
    void sendVerification(const drogon::HttpRequestPtr &req,
                          std::function<void(const drogon::HttpResponsePtr &)> &&callback);
};

}  // namespace auth
