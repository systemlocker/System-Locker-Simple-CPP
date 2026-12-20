#include "simple_internal.hpp"

#include "syslocker/simple/http.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <string>
#include <string_view>

namespace syslocker::simple
{
    std::string HttpResponse::header(std::string_view name) const
    {
        std::string lower(name);
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
        const auto it = headers.find(lower);
        return it == headers.end() ? std::string() : it->second;
    }

    namespace
    {
        bool hasPrefix(std::string_view value, std::string_view prefix)
        {
            return value.size() > prefix.size() && value.substr(0, prefix.size()) == prefix;
        }

        // The documented reason strings that map to a plain denial.
        const std::set<std::string> &deniedReasons()
        {
            static const std::set<std::string> reasons = {
                "NIGHTFLYER_LEASE_ACTIVE", "HWID_BAN", "VPN_BAN", "no version", "no username", "no password", "no key", "no sys", "no hwid",
                "false", // missing version
                "not verified", "bad u/p", "bad key", "bad keys", "frozen",
                "paused", "destitute", "user limit", "hwid banned",
                "spoofsuspected", "hwid", "expired key", "outdated", "digest",
                "exp err big", "no var",
            };
            return reasons;
        }

        Error ssoError(const std::string &stage, const std::string &reason)
        {
            std::string link;
            if (reason.size() > stage.size() && reason[stage.size()] == ' ')
                link = reason.substr(stage.size() + 1);
            std::string message = "This account signs in through Google.";
            if (stage == "sso")
                message = "This account requires a Google SSO token; visit the link to create one.";
            else if (stage == "ssoexp")
                message = "The Google SSO token expired; visit the link to renew it.";
            else if (stage == "ssowrong")
                message = "The supplied password is not the Google SSO token; visit the link.";
            return Error{ErrorKind::Sso, reason, message + " Portal: " + link};
        }
    }

    namespace detail
    {
        Error classify(const std::string &reason)
        {
            if (reason == "dbe")
                return Error{ErrorKind::Server, reason, "The server reported an internal error."};
            if (reason == "sso" || hasPrefix(reason, "sso "))
                return ssoError("sso", reason);
            if (hasPrefix(reason, "ssoexp"))
                return ssoError("ssoexp", reason);
            if (hasPrefix(reason, "ssowrong"))
                return ssoError("ssowrong", reason);
            if (deniedReasons().count(reason) != 0)
                return Error{ErrorKind::Denied, reason, "The request was rejected: " + reason + "."};
            // Unknown reasons (including enforcement-layer failures) still
            // carry their raw string.
            return Error{ErrorKind::UnknownReason, reason,
                         "The server returned an unrecognized failure: " + reason};
        }
    }
}
