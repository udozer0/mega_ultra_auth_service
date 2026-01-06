#include <auth/security/AccessGuard.h>

#include "mocks/MockAccessTokenVerifier.h"
#include "mocks/MockUserRepository.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

using ::testing::Return;

namespace
{

TEST(AccessGuardTest, TokenVersionMismatch_ReturnsInvalidAccess)
{
    auth::jwt::MockAccessTokenVerifier verifier;
    auth::repositories::MockUserRepository userRepo;

    auth::jwt::AccessTokenClaims claims;
    claims.userId = "u1";
    claims.sessionId = "s1";
    claims.tokenVersion = 5;

    auth::models::User u;
    u.id = "u1";
    u.tokenVersion = 6;

    EXPECT_CALL(verifier, verify("jwt"))
        .WillOnce(Return(claims));

    EXPECT_CALL(userRepo, findById("u1"))
        .WillOnce(Return(u));

    auth::security::AccessGuard guard(verifier, userRepo);
    auth::security::AccessGuardError err = auth::security::AccessGuardError::Ok;
    const auto out = guard.authorize("jwt", err);

    EXPECT_FALSE(out.has_value());
    EXPECT_EQ(err, auth::security::AccessGuardError::TokenVersionMismatch);
}

}  // namespace
