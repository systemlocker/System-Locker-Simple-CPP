// Linux hardware factors for the legacy HWID hash: /etc/machine-id, SMBIOS
// sysfs, /proc/cpuinfo, the primary disk serial, and the first physical NIC.

#if defined(__linux__)

#include "syslocker/simple/hwid.hpp"

#include <algorithm>
#include <cctype>
#include <dirent.h>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace syslocker::simple::hwid
{
    namespace
    {
        std::string readTrimmed(const std::string &path)
        {
            std::ifstream stream(path);
            if (!stream.is_open())
                return "";
            std::string content((std::istreambuf_iterator<char>(stream)),
                                std::istreambuf_iterator<char>());
            // Trim surrounding whitespace and NULs; the canonical fold also
            // happens in the composer, this keeps factor sources honest.
            std::size_t begin = 0;
            while (begin < content.size() &&
                   (std::isspace(static_cast<unsigned char>(content[begin])) != 0 || content[begin] == '\0'))
                ++begin;
            std::size_t end = content.size();
            while (end > begin &&
                   (std::isspace(static_cast<unsigned char>(content[end - 1])) != 0 || content[end - 1] == '\0'))
                --end;
            return content.substr(begin, end - begin);
        }

        std::string cpuSerial()
        {
            std::ifstream stream("/proc/cpuinfo");
            std::string line;
            while (std::getline(stream, line))
            {
                const auto separator = line.find(':');
                if (separator == std::string::npos)
                    continue;
                std::string key = line.substr(0, separator);
                std::string value = line.substr(separator + 1);
                auto trim = [](std::string &text)
                {
                    std::size_t b = 0, e = text.size();
                    while (b < e && std::isspace(static_cast<unsigned char>(text[b])) != 0) ++b;
                    while (e > b && std::isspace(static_cast<unsigned char>(text[e - 1])) != 0) --e;
                    text = text.substr(b, e - b);
                };
                trim(key);
                trim(value);
                if (key == "Serial")
                    return value;
            }
            return "";
        }

        std::string diskSerial()
        {
            std::vector<std::string> entries;
            if (DIR *directory = opendir("/sys/block"))
            {
                while (const dirent *entry = readdir(directory))
                    entries.emplace_back(entry->d_name);
                closedir(directory);
            }
            std::sort(entries.begin(), entries.end());
            for (const std::string &name : entries)
            {
                if (name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0 || name.rfind("dm-", 0) == 0)
                    continue;
                for (const char *candidate : {"device/ident", "device/serial", "serial"})
                {
                    const std::string serial = readTrimmed("/sys/block/" + name + "/" + candidate);
                    if (!serial.empty())
                        return serial;
                }
            }
            return "";
        }

        bool isVirtualInterface(const std::string &name)
        {
            static const char *prefixes[] = {
                "lo", "veth", "docker", "br-", "tun", "tap", "tailscale", "zt", "wg", "virbr",
            };
            for (const char *prefix : prefixes)
            {
                if (name.rfind(prefix, 0) == 0)
                    return true;
            }
            return false;
        }

        std::string macAddress()
        {
            std::vector<std::string> entries;
            if (DIR *directory = opendir("/sys/class/net"))
            {
                while (const dirent *entry = readdir(directory))
                    entries.emplace_back(entry->d_name);
                closedir(directory);
            }
            std::sort(entries.begin(), entries.end());
            for (const std::string &name : entries)
            {
                if (isVirtualInterface(name))
                    continue;
                const std::string mac = readTrimmed("/sys/class/net/" + name + "/address");
                if (mac.size() == 17 && mac != "00:00:00:00:00:00")
                    return mac;
            }
            return "";
        }
    }

    std::map<std::string, std::string> collect()
    {
        std::map<std::string, std::string> factors;

        std::string machineId = readTrimmed("/etc/machine-id");
        if (machineId.empty())
            machineId = readTrimmed("/var/lib/dbus/machine-id");
        if (machineId.empty())
            throw std::runtime_error("hwid: /etc/machine-id unavailable");
        factors["machine_guid"] = machineId;

        if (const std::string productUuid = readTrimmed("/sys/class/dmi/id/product_uuid");
            !productUuid.empty())
        {
            factors["product_uuid"] = productUuid;
        }
        if (const std::string boardSerial = readTrimmed("/sys/class/dmi/id/board_serial");
            !boardSerial.empty())
        {
            factors["board_serial"] = boardSerial;
        }
        if (const std::string serial = cpuSerial(); !serial.empty())
            factors["cpu_id"] = serial;
        if (const std::string serial = diskSerial(); !serial.empty())
            factors["disk_serial"] = serial;
        if (const std::string mac = macAddress(); !mac.empty())
            factors["mac"] = mac;
        return factors;
    }
}

#endif // defined(__linux__)
