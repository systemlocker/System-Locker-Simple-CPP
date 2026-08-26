#pragma once

#include "export.hpp"

#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace syslocker::simple
{
    using FormFields = std::vector<std::pair<std::string, std::string>>;

    struct SYSLOCKER_SIMPLE_API HttpResponse
    {
        long status = 0;
        std::string body;
        std::string error;
        std::map<std::string, std::string> headers; // lowercase names

        bool ok() const noexcept
        {
            return error.empty() && status >= 200 && status < 300;
        }

        std::string header(std::string_view name) const;
    };

    class SYSLOCKER_SIMPLE_API IHttpClient
    {
    public:
        virtual ~IHttpClient() = default;
        virtual HttpResponse post(std::string_view url, const FormFields &fields) = 0;
    };

    struct CurlHttpOptions
    {
        std::chrono::milliseconds timeout{15000};
        std::string userAgent = "systemlocker-simple-cpp/0.1";
    };

    SYSLOCKER_SIMPLE_API std::unique_ptr<IHttpClient> makeCurlHttpClient(CurlHttpOptions options = {});
}
