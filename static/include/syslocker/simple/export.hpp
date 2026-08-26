#pragma once

// Export control for the Simple client library. Static builds (the default)
// need no annotations; shared builds annotate through SYSLOCKER_SIMPLE_SHARED
// (defined by the CMake target for consumers) and SYSLOCKER_SIMPLE_BUILDING
// (defined while compiling the library itself).

#if defined(_WIN32) && defined(SYSLOCKER_SIMPLE_SHARED)
#ifdef SYSLOCKER_SIMPLE_BUILDING
#define SYSLOCKER_SIMPLE_API __declspec(dllexport)
#else
#define SYSLOCKER_SIMPLE_API __declspec(dllimport)
#endif
#else
#define SYSLOCKER_SIMPLE_API
#endif
