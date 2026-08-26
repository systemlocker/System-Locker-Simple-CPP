// Windows hardware factors for the legacy HWID hash: registry values plus
// the first physical NIC. disk_serial is not collected here (no fast,
// dependency-free source); the remaining factors still produce a strong
// composite.

#if defined(_WIN32)

#include "syslocker/simple/hwid.hpp"

// NOMINMAX keeps windows.h from defining min/max macros that break std::min;
// winsock2/ws2tcpip must precede iphlpapi for the address-family types.
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <iphlpapi.h>

#include <algorithm>
#include <cctype>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")

namespace syslocker::simple::hwid
{
    namespace
    {
        std::string registryString(HKEY root, const char *path, const char *name)
        {
            HKEY handle = nullptr;
            if (RegOpenKeyExA(root, path, 0, KEY_QUERY_VALUE, &handle) != ERROR_SUCCESS)
                return "";
            char buffer[512]{};
            DWORD size = sizeof(buffer);
            DWORD type = 0;
            const LSTATUS status = RegQueryValueExA(handle, name, nullptr, &type,
                                                    reinterpret_cast<LPBYTE>(buffer), &size);
            RegCloseKey(handle);
            if (status != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
                return "";
            // The value may or may not include the terminating NUL.
            size = static_cast<DWORD>(std::min<std::size_t>(size, sizeof(buffer) - 1));
            buffer[size] = '\0';
            return buffer;
        }

        std::string trimBraces(const std::string &value)
        {
            std::string trimmed = value;
            if (!trimmed.empty() && trimmed.front() == '{')
                trimmed.erase(trimmed.begin());
            if (!trimmed.empty() && trimmed.back() == '}')
                trimmed.pop_back();
            return trimmed;
        }

        bool isVirtualAdapter(const wchar_t *description)
        {
            static const wchar_t *markers[] = {
                L"virtual", L"vmware", L"hyper-v", L"wsl", L"vethernet", L"tailscale",
                L"vpn", L"docker", L"bluetooth", L"tap ", L"tun ",
            };
            std::wstring lower(description ? description : L"");
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](wchar_t c) { return static_cast<wchar_t>(std::tolower(static_cast<unsigned char>(c & 0xff))); });
            for (const wchar_t *marker : markers)
            {
                if (lower.find(marker) != std::wstring::npos)
                    return true;
            }
            return false;
        }

        // MAC of the first physical-looking NIC, empty when none is
        // identifiable.
        std::string macAddress()
        {
            ULONG size = 0;
            if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &size) != ERROR_BUFFER_OVERFLOW)
                return "";
            std::vector<unsigned char> buffer(size);
            auto *adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
            if (GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, adapters, &size) != ERROR_SUCCESS)
                return "";
            for (auto *adapter = adapters; adapter != nullptr; adapter = adapter->Next)
            {
                if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
                    adapter->IfType == IF_TYPE_TUNNEL ||
                    adapter->PhysicalAddressLength != 6)
                    continue;
                if (isVirtualAdapter(adapter->Description))
                    continue;
                static const char *hex = "0123456789abcdef";
                std::string mac;
                for (ULONG i = 0; i < adapter->PhysicalAddressLength; ++i)
                {
                    if (i != 0)
                        mac.push_back(':');
                    const unsigned int addressByte = adapter->PhysicalAddress[i];
                    mac.push_back(hex[addressByte >> 4]);
                    mac.push_back(hex[addressByte & 0x0f]);
                }
                return mac;
            }
            return "";
        }
    }

    std::map<std::string, std::string> collect()
    {
        std::map<std::string, std::string> factors;

        const std::string machineGuid = registryString(
            HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid");
        if (machineGuid.empty())
            throw std::runtime_error("hwid: machine GUID unavailable");
        factors["machine_guid"] = machineGuid;

        if (const std::string hardwareId = registryString(
                HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SystemInformation",
                "ComputerHardwareId");
            !hardwareId.empty())
        {
            factors["product_uuid"] = trimBraces(hardwareId);
        }
        if (const std::string boardSerial = registryString(
                HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", "BaseBoardSerialNumber");
            !boardSerial.empty())
        {
            factors["board_serial"] = boardSerial;
        }
        if (const std::string cpuId = registryString(
                HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "Identifier");
            !cpuId.empty())
        {
            factors["cpu_id"] = cpuId;
        }
        if (const std::string mac = macAddress(); !mac.empty())
            factors["mac"] = mac;
        return factors;
    }
}

#endif // defined(_WIN32)
