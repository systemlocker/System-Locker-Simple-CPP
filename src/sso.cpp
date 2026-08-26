#include "syslocker/simple/sso.hpp"

#include <string>

namespace syslocker::simple
{
    namespace
    {
        // Percent-encodes everything except unreserved characters, matching
        // the server's rawurlencode so every client builds byte-identical
        // portal URLs.
        std::string escapeSystemId(const std::string &value)
        {
            static const char *hexDigits = "0123456789ABCDEF";
            std::string encoded;
            encoded.reserve(value.size());
            for (const unsigned char c : value)
            {
                const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                                        (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                                        c == '.' || c == '~';
                if (unreserved)
                {
                    encoded.push_back(static_cast<char>(c));
                }
                else
                {
                    encoded.push_back('%');
                    encoded.push_back(hexDigits[c >> 4]);
                    encoded.push_back(hexDigits[c & 0x0f]);
                }
            }
            return encoded;
        }
    }

    std::string googleSsoUrl(std::string_view systemId)
    {
        // The fixed entry point of the Google SSO flow. The server embeds
        // this URL in sso/ssoexp/ssowrong denial reasons; the client mirrors
        // it so the flow can start before a denial is ever seen.
        const std::string portal = "https://systemlocker.net/user/sso?system=";
        return portal + escapeSystemId(std::string(systemId));
    }

    std::string ssoLink(const Error &error)
    {
        if (error.kind != ErrorKind::Sso)
            return "";
        const auto space = error.reason.find(' ');
        return space == std::string::npos ? std::string() : error.reason.substr(space + 1);
    }
}
