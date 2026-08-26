// Quickstart shows the smallest working Simple integration.

#include <syslocker/simple/client.hpp>

#include <iostream>

int main()
{
    syslocker::simple::Config config;
    config.systemId = "abcdefghijklmnopqrst"; // from the dashboard
    config.version = "1.0.0";
    // config.hwid stays empty: the default SL-HWID identity, shared with a
    // Bedrock program on the same machine. Use "1" to disable device locking.

    try
    {
        syslocker::simple::Client client(std::move(config));

        auto authenticated = client.authenticateWithKey("SL-XXXX-XXXX-XXXX");
        if (!authenticated.ok())
        {
            std::cerr << "check failed: " << authenticated.error().message << "\n";
            return 1;
        }
        if (!*authenticated)
        {
            std::cout << "license rejected\n";
            return 0;
        }
        std::cout << "license ok — run your protected action\n";

        // Server-side variables, expiration, and self-service HWID resets:
        auto expiration = client.keyExpirationForKey("SL-XXXX-XXXX-XXXX");
        if (expiration.ok())
            std::cout << "expires: " << expiration->expiresAt << "\n";

        auto variable = client.getVariable("feature_flags");
        if (variable.ok() && variable->found)
            std::cout << "feature_flags = " << variable->value << "\n";
    }
    catch (const std::exception &error)
    {
        std::cerr << "configuration error: " << error.what() << "\n";
        return 1;
    }
    return 0;
}
