#pragma once

#include "export.hpp"
#include "http.hpp"
#include "invisible_folder.hpp"
#include "result.hpp"
#include "sso.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace syslocker::simple
{
    namespace detail
    {
        class SlHwidSession; // internal SL-HWID seam; defined in src/
    }

    /// Configuration for a Simple Client. One client per system.
    struct Config
    {
        /// The system identifier from the developer dashboard. Required.
        std::string systemId;

        /// The client version reported to the server.
        std::string version;

        /// The device identifier reported to the server. An empty value (the
        /// default) derives a hardware ID according to hwidMode. Supply a
        /// custom value, or use "1" to explicitly disable device locking. An
        /// explicit value always wins over both modes.
        std::string hwid;

        /// Selects how the device identifier is derived when hwid is empty.
        /// The default is "sl-hwid": the fault-tolerant SL-HWID module
        /// (slhwid.hpp) — the right choice for a launcher that gates access
        /// to a Bedrock-protected program, because it reports the same device
        /// identity the Bedrock client reports. Set "legacy" to opt into the
        /// plain hardware-factor hash (hwid.hpp) used by the other Simple
        /// clients.
        std::string hwidMode = "sl-hwid";

        /// Optionally redirects the SL-HWID module's storage to a directory
        /// (files on every platform). Empty uses the platform default (the
        /// registry on Windows, an application-support directory elsewhere) —
        /// the same location the Bedrock clients use, so a Simple launcher
        /// and a Bedrock application share one device identity.
        std::string slhwidStore;

        /// Names additional hard-locked SL-HWID slots beyond the module's own
        /// persisted value (for example, "machine_guid").
        std::vector<std::string> slhwidExtraMandatory;

        /// Bounds each HTTP request. Default 15s.
        std::chrono::milliseconds requestTimeout{15000};

        /// The System Locker API root. HTTPS is enforced.
        std::string baseUrl = "https://systemlocker.net";

        /// The Invisible Folder root. HTTPS is enforced.
        std::string invisibleFolderBaseUrl = "https://invisiblefolder.net";

        /// Identifies the client to the server.
        std::string userAgent = "systemlocker-simple-cpp/2.0.0";

        /// When set, checked against the system's expected program digest.
        std::string programDigest;

        /// Only required to read Invisible Folder metadata for API Available,
        /// Password Protected, and System Locker Simple files. System Locker
        /// Advanced files are not reachable from the Simple clients.
        std::string invisibleFolderApiKey;

        /// The scoped v2 management bearer credential. Only needed for the Management sub-API.
        std::string apiKey;
    };

    /// The outcome of a key-expiration lookup.
    struct Expiration
    {
        /// Permanent keys never expire ("Never").
        bool permanent = false;
        /// The formatted UTC expiry string (for example
        /// "2026-08-15 12:00:00 UTC"). "Never" for permanent keys.
        /// Management::keyExpiration instead reports an RFC 3339 UTC
        /// timestamp, or an empty string when the key has no fixed expiry.
        std::string expiresAt;
    };

    /// The outcome of a variable lookup.
    struct VariableValue
    {
        /// False when the variable is missing, protected, or the key check
        /// failed.
        bool found = false;
        /// The variable contents when found — including a literal "false"
        /// value.
        std::string value;
    };

    /// The outcome of a self-service HWID reset request.
    enum class ResetOutcome
    {
        Granted, ///< The HWID was cleared.
        Denied,  ///< Self-service resets are disabled (or the key is not eligible).
        TooSoon, ///< The 30-day cooldown is still running.
    };

    class Client;

    /// Wraps the Management API v2 (/api/v2). Independent of the
    /// authentication protocol and meant for your server-side tooling.
    /// Config::apiKey must hold a scoped v2 bearer credential for this
    /// system; treat it as a secret. Access it through Client::management().
    /// The HTTP client must implement IHttpClient::requestJson (the default
    /// libcurl client does). On a non-2xx response, error().reason is the
    /// server's error code (for example "INSUFFICIENT_SCOPE").
    class SYSLOCKER_SIMPLE_API Management
    {
    public:
        /// Calls any v2 resource path (relative to /api/v2, for example
        /// "/permissions" or "/systems/{id}/nightflyer") and returns the
        /// response's data member as serialized JSON. json is the request
        /// body; POST, PUT and PATCH without one send "{}". Mutations are
        /// never retried.
        Result<std::string> request(const std::string &method, const std::string &path, const std::string &json = "") const;
        /// Returns the credential's granted scopes as a serialized JSON
        /// array. Requires no scope.
        Result<std::string> permissions();
        /// Returns the system's user count (accounts plus key-only
        /// redemptions). The server refreshes it periodically, so it can lag
        /// behind recent redemptions. Requires systems.read.
        Result<int> redeemedUserCount();
        /// Returns how a key is claimed: "user" (attached to an account),
        /// "mikros" (redeemed without an account) or "unclaimed". Requires
        /// keys.read.
        Result<std::string> keyStatus(const std::string &license);
        /// Returns a key's expiry. permanent is only reported for redeemed
        /// keys: an unredeemed duration key has no timestamp yet either.
        /// Requires keys.read.
        Result<Expiration> keyExpiration(const std::string &license);
        /// Administrative HWID reset of one key (no cooldown); returns the
        /// key's details as JSON. Use Client::resetHwidForKey for
        /// self-service resets. Requires keys.update.
        Result<std::string> resetHwid(const std::string &license);
        /// Resets the HWID of every key in the system; returns
        /// {"updated":count}. Use with care. Requires keys.update.
        Result<std::string> resetAllHwids();
        /// Generates count (1-100) license keys with expiry preset expire
        /// (0 permanent, 1 day, 2 week, 3 month, 4 three months, 5 year),
        /// optionally annotated with a note (<=250 bytes), and returns them
        /// one per line. Duration presets start at redemption. Requires
        /// keys.create.
        Result<std::string> generateKeys(int expire, int count, const std::string &note = "");
        /// Permanently deletes a key; returns {"deleted":true}. Requires
        /// keys.delete.
        Result<std::string> banKey(const std::string &license);
        /// Extends a key's expiry by a positive number of seconds; returns
        /// the key's details as JSON. Replaces the retired absolute-expiry
        /// adjustment, which has no v2 equivalent. Requires keys.update.
        Result<std::string> addTime(const std::string &license, std::int64_t seconds);

    private:
        friend class Client;
        explicit Management(const Client &client);
        std::string systemPath() const;
        std::string keyPath(const std::string &license) const;
        const Client &client_;
    };

    /// Stateless Simple client: one POST /auth per check, no sessions, no
    /// signatures. One client per system; safe for concurrent use. Success is
    /// reported only when the server answers literally "true" — everything
    /// else is a typed Error.
    class SYSLOCKER_SIMPLE_API Client
    {
    public:
        /// Throws std::runtime_error when the configuration is invalid.
        explicit Client(Config config);
        /// Throws std::runtime_error when the configuration is invalid.
        Client(Config config, std::unique_ptr<IHttpClient> http);
        ~Client();

        Client(const Client &) = delete;
        Client &operator=(const Client &) = delete;

        /// Checks a license key (key-only mode). ok() is true only when the
        /// server answers literally "true".
        Result<bool> authenticateWithKey(const std::string &licenseKey);
        /// Checks username + password credentials (account mode).
        Result<bool> authenticateWithPassword(const std::string &username, const std::string &password);

        /// Returns the expiry of a license key.
        Result<Expiration> keyExpirationForKey(const std::string &licenseKey);
        /// Returns the expiry of the authenticated user's key for this system.
        Result<Expiration> keyExpirationForPassword(const std::string &username, const std::string &password);

        /// Fetches a server-side variable. Pass a license key when the
        /// variable is protected.
        Result<VariableValue> getVariable(const std::string &name, const std::string &licenseKey = "");

        /// Clears the HWID bound to a license key (self-service; per-system
        /// flag and a 30-day cooldown apply).
        Result<ResetOutcome> resetHwidForKey(const std::string &licenseKey);
        /// Clears the HWID of the authenticated user's key.
        Result<ResetOutcome> resetHwidForPassword(const std::string &username, const std::string &password);

        /// Returns the Google SSO portal URL for the configured system.
        std::string googleSsoUrl() const;

        /// The management sub-API. Requires Config::apiKey.
        Management management() const noexcept { return Management(*this); }

        /// The Invisible Folder sub-API (GET downloads and metadata).
        InvisibleFolder invisibleFolder() const noexcept { return InvisibleFolder(*this); }

        const Config &config() const noexcept { return config_; }

    private:
        friend class Management;
        friend class InvisibleFolder;

        Result<FormFields> baseFields();
        Result<bool> authenticate(FormFields fields);
        Result<Expiration> expiration(FormFields fields) const;
        Result<ResetOutcome> resetHwid(FormFields fields) const;
        // The hwid for outgoing requests. The legacy mode (and any explicit
        // value) was already resolved at construction; "sl-hwid" enrolls or
        // recovers lazily on the first request and caches the session so a
        // later successful authentication can commit a refresh.
        Result<std::string> resolveHwid();
        // Re-centers the SL-HWID shares on the hardware observed this launch.
        // Runs only after the server accepted an authentication; failures
        // are non-fatal — the next launch re-derives.
        void commitHwid() noexcept;
        std::string endpoint(const std::string &path) const;
        Result<std::pair<std::string, HttpResponse>> request(const std::string &path, const FormFields &fields) const;

        Config config_;
        std::unique_ptr<IHttpClient> http_;
        std::string legacyHwid_; // eagerly derived when hwid is empty and mode is "legacy"
        mutable std::mutex mutex_;
        std::shared_ptr<detail::SlHwidSession> slHwidSession_;
    };
}
