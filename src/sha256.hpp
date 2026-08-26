#pragma once

// Self-contained SHA-256 (FIPS 180-4) and base64url helpers for the legacy
// hardware-hash composition. The SL-HWID module embeds its own copy; this
// one serves the rest of the client without linking a crypto library.

#include <cstddef>
#include <string>
#include <vector>

namespace syslocker::simple::detail
{
    std::string sha256Hex(const std::string &data);                 // for tests/diagnostics
    std::vector<unsigned char> sha256(const std::string &data);
    std::string base64UrlUnpadded(const std::vector<unsigned char> &bytes);
}
