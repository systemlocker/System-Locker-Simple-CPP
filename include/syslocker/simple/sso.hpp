#pragma once

#include "export.hpp"
#include "result.hpp"

#include <string>
#include <string_view>

namespace syslocker::simple
{
    /// Returns the Google SSO portal URL for a system. After the user signs
    /// in there, the portal shows a system-specific password that is valid
    /// for 180 days and is then used as the account password.
    ///
    /// The Simple protocol targets trusted machines (typically servers), so
    /// the library deliberately stops at the URL: route it to your user
    /// through your own channel (API response, email, chat) rather than
    /// expecting a browser on the host.
    SYSLOCKER_SIMPLE_API std::string googleSsoUrl(std::string_view systemId);

    /// Returns the portal URL embedded in an sso/ssoexp/ssowrong denial, or
    /// "" for any other error.
    SYSLOCKER_SIMPLE_API std::string ssoLink(const Error &error);
}
