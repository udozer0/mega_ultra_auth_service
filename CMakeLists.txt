cmake_minimum_required(VERSION 3.20)
project(AuthService LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Drogon CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)

option(BUILD_TESTS "Build unit tests" OFF)

add_executable(auth_service
    src/main.cpp
    src/controllers/HealthController.cpp
    src/controllers/DbController.cpp
    src/controllers/AuthController.cpp
    src/controllers/JwksController.cpp
    src/db/Db.cpp
    src/db/MigrationRunner.cpp
    src/crypto/Crypto.cpp
    src/crypto/CryptoRefreshTokenGenerator.cpp
    src/crypto/CryptoRawTokenGenerator.cpp
    src/security/PasswordHasher.cpp
    src/security/PasswordHasherVerifier.cpp
    src/security/AccessGuard.cpp
    src/jwt/JwtAccessTokenIssuer.cpp
    src/jwt/JwtAccessTokenVerifier.cpp
    src/jwt/JwtService.cpp
    src/services/EmailVerificationService.cpp
    src/services/LogoutService.cpp
    src/services/LoginService.cpp
    src/services/RefreshService.cpp
    src/services/SessionManagementService.cpp
    src/services/EmailBindService.cpp
    src/services/PasswordResetService.cpp
    src/services/PasswordChangeService.cpp
    src/services/DeviceLoginService.cpp
    src/services/RegistrationService.cpp
    src/repositories/UserRepository.cpp
    src/repositories/SessionRepository.cpp
    src/repositories/DeviceLoginRequestRepository.cpp
    src/repositories/EmailVerificationRepository.cpp
    src/repositories/PasswordResetRepository.cpp
    src/repositories/OutboxRepository.cpp
)

find_library(SODIUM_LIB sodium)

target_link_libraries(auth_service PRIVATE Drogon::Drogon ${SODIUM_LIB} OpenSSL::Crypto OpenSSL::SSL)

target_compile_options(auth_service PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wall>
    $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wextra>
    $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wpedantic>
)

target_include_directories(auth_service PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if (BUILD_TESTS)
    include(FetchContent)
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
    )

    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    enable_testing()

    add_executable(auth_service_tests
        tests/AccessGuardTest.cpp
        tests/LoginServiceTest.cpp
        tests/RefreshServiceTest.cpp
        tests/LogoutServiceTest.cpp
        tests/SessionManagementServiceTest.cpp
        tests/EmailBindServiceTest.cpp
        tests/PasswordResetServiceTest.cpp
        tests/PasswordChangeServiceTest.cpp
        tests/DeviceLoginServiceTest.cpp
        src/crypto/Crypto.cpp
        src/crypto/CryptoRefreshTokenGenerator.cpp
        src/crypto/CryptoRawTokenGenerator.cpp
        src/jwt/JwtAccessTokenIssuer.cpp
        src/jwt/JwtAccessTokenVerifier.cpp
        src/jwt/JwtService.cpp
        src/security/PasswordHasher.cpp
        src/security/PasswordHasherVerifier.cpp
        src/security/AccessGuard.cpp
        src/services/LoginService.cpp
        src/services/RefreshService.cpp
        src/services/LogoutService.cpp
        src/services/SessionManagementService.cpp
        src/services/EmailBindService.cpp
        src/services/PasswordResetService.cpp
        src/services/PasswordChangeService.cpp
        src/services/DeviceLoginService.cpp
        src/repositories/UserRepository.cpp
        src/repositories/SessionRepository.cpp
        src/repositories/DeviceLoginRequestRepository.cpp
    )

    target_include_directories(auth_service_tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )

    target_link_libraries(auth_service_tests PRIVATE
        GTest::gtest
        GTest::gmock
        GTest::gtest_main
        Drogon::Drogon
        ${SODIUM_LIB}
        OpenSSL::Crypto
        OpenSSL::SSL
    )

    add_test(NAME auth_service_tests COMMAND auth_service_tests)
endif()
