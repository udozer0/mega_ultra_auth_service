#include <auth/security/PasswordHasherVerifier.h>

#include <auth/security/PasswordHasher.h>

namespace auth::security
{

bool PasswordHasherVerifier::verify(const std::string &password, const std::string &passwordHash)
{
    return auth::security::PasswordHasher::verify(password, passwordHash);
}

}  // namespace auth::security
