#include "syslocker/simple/hwid.hpp"

#include "sha256.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <set>
#include <stdexcept>

namespace syslocker::simple::hwid
{
    namespace
    {
        // The canonical composition order from the specification.
        const std::array<const char *, 6> factorOrder = {
            "machine_guid", "product_uuid", "board_serial", "cpu_id", "disk_serial", "mac",
        };

        bool isPlaceholder(const std::string &value)
        {
            static const std::set<std::string> placeholders = {
                "", "none", "unknown", "default string", "to be filled by o.e.m.",
                "not specified", "system serial number",
            };
            return placeholders.count(value) != 0;
        }

        // Trims surrounding whitespace and NUL bytes and lowercases; inner
        // whitespace survives (CPU identifiers contain spaces). MAC values
        // additionally drop ":" and "-" separators; other factors (UUIDs,
        // machine IDs) keep theirs.
        std::string normalize(const std::string &name, const std::string &raw)
        {
            std::size_t begin = 0;
            std::size_t end = raw.size();
            const auto ignorable = [](char c)
            {
                const auto byte = static_cast<unsigned char>(c);
                return byte == '\0' || std::isspace(byte) != 0;
            };
            while (begin < end && ignorable(raw[begin]))
                ++begin;
            while (end > begin && ignorable(raw[end - 1]))
                --end;
            std::string value;
            value.reserve(end - begin);
            for (std::size_t i = begin; i < end; ++i)
                value.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(raw[i]))));
            if (name == "mac")
                value.erase(std::remove_if(value.begin(), value.end(),
                                           [](char c) { return c == ':' || c == '-'; }),
                            value.end());
            return value;
        }
    }

    std::string canonicalString(const std::map<std::string, std::string> &factors)
    {
        std::string canonical;
        for (const char *name : factorOrder)
        {
            const auto it = factors.find(name);
            if (it == factors.end())
                continue;
            const std::string value = normalize(name, it->second);
            if (value.empty() || isPlaceholder(value))
                continue;
            if (!canonical.empty())
                canonical.push_back('&');
            canonical.append("factor=").append(name).append("|value=").append(value);
        }
        return canonical;
    }

    std::string fromCanonical(const std::string &canonical)
    {
        return detail::base64UrlUnpadded(detail::sha256(canonical));
    }

    std::string compose(const std::map<std::string, std::string> &factors)
    {
        return fromCanonical(canonicalString(factors));
    }

    std::string deviceHwid()
    {
        return compose(collect());
    }
}
