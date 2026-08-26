#pragma once

// Internal surface shared between the implementation translation units and
// the offline test suite. Not installed and not part of the ABI.

#include "syslocker/simple/result.hpp"

#include "slhwid/slhwid.hpp"

#include <functional>
#include <memory>
#include <string>

namespace syslocker::simple::detail
{
    // The slice of the SL-HWID session the client needs; the indirection
    // keeps the module swappable in tests without exposing test hooks
    // publicly.
    class SlHwidSession
    {
    public:
        virtual ~SlHwidSession() = default;
        virtual const std::string &hwid() const = 0;
        virtual void commit() = 0;
    };

    // Production default: slhwid::prepare. Tests assign a replacement here
    // to drive the module without touching real hardware or storage; a null
    // function selects the real module. A replacement signals failure by
    // throwing (the client maps that to LocalFailure).
    using SlHwidPrepare = std::function<std::unique_ptr<SlHwidSession>(const slhwid::Options &)>;

    SlHwidPrepare &slHwidPrepareOverride();

    // Turns a server reason string into a typed Error (see the Simple
    // protocol's documented reason list).
    Error classify(const std::string &reason);
}
