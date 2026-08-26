// Platforms without a legacy collector (macOS and friends): deriving the
// plain hardware hash is unsupported — supply a custom HWID through the
// configuration, or use the SL-HWID module (hwidMode = "sl-hwid"), which does
// support these platforms.

#if !defined(_WIN32) && !defined(__linux__)

#include "syslocker/simple/hwid.hpp"

#include <stdexcept>

namespace syslocker::simple::hwid
{
    std::map<std::string, std::string> collect()
    {
        throw std::runtime_error(
            "hwid: hardware factor collection is not supported on this platform. "
            "Supply a custom HWID through the configuration instead.");
    }
}

#endif
