#pragma once

#include "export.hpp"

#include <map>
#include <string>

namespace syslocker::simple::hwid
{
    /// Builds the canonical factor string from collected factors, following
    /// the shared System Locker HWID specification: factors are normalized,
    /// wrapped as factor=<name>|value=<value>, joined in the fixed order
    /// machine_guid, product_uuid, board_serial, cpu_id, disk_serial, mac.
    /// Absent or placeholder factors contribute nothing.
    SYSLOCKER_SIMPLE_API std::string canonicalString(const std::map<std::string, std::string> &factors);

    /// Hashes a canonical string into the final HWID (SHA-256, base64url,
    /// unpadded — 43 characters).
    SYSLOCKER_SIMPLE_API std::string fromCanonical(const std::string &canonical);

    /// Derives an HWID from collected factors.
    SYSLOCKER_SIMPLE_API std::string compose(const std::map<std::string, std::string> &factors);

    /// Collects the available hardware factors on this machine. machine_guid
    /// is required and fails closed (throws std::runtime_error); the rest
    /// degrade gracefully. Unsupported platforms throw — supply a custom HWID
    /// through the configuration instead.
    SYSLOCKER_SIMPLE_API std::map<std::string, std::string> collect();

    /// Derives the HWID for this machine in one call.
    SYSLOCKER_SIMPLE_API std::string deviceHwid();
}
