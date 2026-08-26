#include "syslocker/simple/client.hpp"

#include "simple_internal.hpp"

#include "syslocker/simple/hwid.hpp"
#include "slhwid/slhwid.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <utility>

namespace syslocker::simple
{
    namespace
    {
        std::string trim(std::string value)
        {
            const auto notWhitespace = [](unsigned char character)
            {
                return std::isspace(character) == 0;
            };
            value.erase(value.begin(), std::find_if(value.begin(), value.end(), notWhitespace));
            value.erase(std::find_if(value.rbegin(), value.rend(), notWhitespace).base(), value.end());
            return value;
        }

        // The real module session behind the internal seam.
        class ModuleSlHwidSession final : public detail::SlHwidSession
        {
        public:
            explicit ModuleSlHwidSession(slhwid::Session session) : session_(std::move(session)) {}

            const std::string &hwid() const override { return session_.hwid(); }
            void commit() override { session_.commit(); }

        private:
            slhwid::Session session_;
        };

        std::unique_ptr<detail::SlHwidSession> prepareSlHwid(const slhwid::Options &options)
        {
            if (const auto &overridePrepare = detail::slHwidPrepareOverride())
                return overridePrepare(options); // may throw; the caller maps it
            auto result = slhwid::prepare(options);
            if (!result)
                throw std::runtime_error(result.error().message);
            return std::make_unique<ModuleSlHwidSession>(std::move(*result));
        }
    }

    namespace detail
    {
        SlHwidPrepare &slHwidPrepareOverride()
        {
            static SlHwidPrepare overridePrepare;
            return overridePrepare;
        }
    }

    // ── construction ─────────────────────────────────────────────────

    Client::Client(Config config) : Client(std::move(config), nullptr) {}

    Client::Client(Config config, std::unique_ptr<IHttpClient> http)
    {
        if (config.hwidMode != "legacy" && config.hwidMode != "sl-hwid")
            throw std::runtime_error("HWID mode must be \"legacy\" or \"sl-hwid\".");
        if (config.hwid.empty() && config.hwidMode == "legacy")
        {
            // An explicit hwid always wins. With an empty hwid the default
            // "sl-hwid" mode defers to the module at authentication time so a
            // client that never authenticates persists nothing; the opt-in
            // "legacy" mode derives the hardware hash eagerly instead.
            try
            {
                legacyHwid_ = hwid::deviceHwid();
            }
            catch (const std::exception &error)
            {
                throw std::runtime_error(std::string("Could not derive the default hardware ID: ") +
                                         error.what() + ". Supply a custom HWID or use \"1\" to disable device checks.");
            }
        }
        if (config.systemId.empty())
            throw std::runtime_error("System ID must not be empty.");
        if (config.version.empty())
            throw std::runtime_error("Version must not be empty.");
        if (config.baseUrl.rfind("https://", 0) != 0)
            throw std::runtime_error("Base URL must use HTTPS.");
        config_ = std::move(config);
        http_ = std::move(http);
        if (!http_)
        {
            CurlHttpOptions options;
            options.timeout = config_.requestTimeout;
            options.userAgent = config_.userAgent;
            http_ = makeCurlHttpClient(std::move(options));
        }
    }

    Client::~Client() = default;

    std::string Client::endpoint(const std::string &path) const
    {
        std::string base = config_.baseUrl;
        if (!base.empty() && base.back() == '/')
            base.pop_back();
        return base + path;
    }

    Result<std::pair<std::string, HttpResponse>> Client::request(const std::string &path,
                                                                 const FormFields &fields) const
    {
        HttpResponse response = http_->post(endpoint(path), fields);
        if (!response.ok())
        {
            if (!response.error.empty())
                return Result<std::pair<std::string, HttpResponse>>::fail(
                    ErrorKind::Transport, "", "request failed: " + response.error);
            return Result<std::pair<std::string, HttpResponse>>::fail(
                ErrorKind::Transport, "", "server returned HTTP " + std::to_string(response.status) +
                                              ": " + trim(response.body));
        }
        return std::make_pair(trim(response.body), std::move(response));
    }

    // ── the device identifier ────────────────────────────────────────

    Result<std::string> Client::resolveHwid()
    {
        if (!config_.hwid.empty())
            return config_.hwid;
        if (config_.hwidMode == "legacy")
            return legacyHwid_;
        std::shared_ptr<detail::SlHwidSession> session;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            session = slHwidSession_;
        }
        if (!session)
        {
            slhwid::Options options;
            options.storePath = config_.slhwidStore;
            options.extraMandatory = config_.slhwidExtraMandatory;
            try
            {
                session = std::shared_ptr<detail::SlHwidSession>(prepareSlHwid(options).release());
            }
            catch (const std::exception &error)
            {
                return Result<std::string>::fail(ErrorKind::LocalFailure, "",
                                                 "SL-HWID unavailable: " + std::string(error.what()));
            }
            std::lock_guard<std::mutex> guard(mutex_);
            if (!slHwidSession_)
                slHwidSession_ = session;
            else
                session = slHwidSession_; // another thread enrolled first
        }
        return session->hwid();
    }

    void Client::commitHwid() noexcept
    {
        std::shared_ptr<detail::SlHwidSession> session;
        {
            std::lock_guard<std::mutex> guard(mutex_);
            session = slHwidSession_;
        }
        if (!session)
            return;
        try
        {
            session->commit();
        }
        catch (...)
        {
            // A failed refresh is non-fatal: the next launch re-derives.
        }
    }

    Result<FormFields> Client::baseFields()
    {
        auto hwidValue = resolveHwid();
        if (!hwidValue)
            return Result<FormFields>::fail(hwidValue.error());
        FormFields fields{
            {"system", config_.systemId},
            {"version", config_.version},
            {"hwid", std::move(*hwidValue)},
            {"clean", "1"},
        };
        if (!config_.programDigest.empty())
            fields.emplace_back("digest", config_.programDigest);
        return fields;
    }

    // ── authentication ───────────────────────────────────────────────

    Result<bool> Client::authenticateWithKey(const std::string &licenseKey)
    {
        auto fields = baseFields();
        if (!fields)
            return Result<bool>::fail(fields.error());
        fields->emplace_back("key", licenseKey);
        return authenticate(std::move(*fields));
    }

    Result<bool> Client::authenticateWithPassword(const std::string &username, const std::string &password)
    {
        auto fields = baseFields();
        if (!fields)
            return Result<bool>::fail(fields.error());
        fields->emplace_back("username", username);
        fields->emplace_back("password", password);
        return authenticate(std::move(*fields));
    }

    Result<bool> Client::authenticate(FormFields fields)
    {
        auto response = request("/auth", fields);
        if (!response)
            return Result<bool>::fail(response.error());
        if (response->first == "true")
        {
            // The server accepted this identity on this device.
            commitHwid();
            return true;
        }
        return Result<bool>::fail(detail::classify(response->first));
    }

    // ── key expiration ───────────────────────────────────────────────

    Result<Expiration> Client::keyExpirationForKey(const std::string &licenseKey)
    {
        auto fields = baseFields();
        if (!fields)
            return Result<Expiration>::fail(fields.error());
        fields->emplace_back("key", licenseKey);
        fields->emplace_back("intent", "expiration");
        return expiration(std::move(*fields));
    }

    Result<Expiration> Client::keyExpirationForPassword(const std::string &username, const std::string &password)
    {
        auto fields = baseFields();
        if (!fields)
            return Result<Expiration>::fail(fields.error());
        fields->emplace_back("username", username);
        fields->emplace_back("password", password);
        fields->emplace_back("intent", "expiration");
        return expiration(std::move(*fields));
    }

    Result<Expiration> Client::expiration(FormFields fields) const
    {
        auto response = request("/auth", fields);
        if (!response)
            return Result<Expiration>::fail(response.error());
        // A successful intent response carries auth: true; failures carry
        // the reason in auth (and the body).
        if (response->second.header("auth") != "true")
            return Result<Expiration>::fail(detail::classify(response->first));
        Expiration expirationValue;
        expirationValue.expiresAt = response->first;
        expirationValue.permanent = response->first == "Never" || response->first == "N/A";
        return expirationValue;
    }

    // ── variables ────────────────────────────────────────────────────

    Result<VariableValue> Client::getVariable(const std::string &name, const std::string &licenseKey)
    {
        // The variable endpoint takes no version/hwid/digest: it is not an
        // authentication path.
        FormFields fields{
            {"system", config_.systemId},
            {"variable", name},
            {"clean", "1"},
        };
        if (!licenseKey.empty())
            fields.emplace_back("key", licenseKey);

        auto response = request("/auth/variable", fields);
        if (!response)
            return Result<VariableValue>::fail(response.error());
        // The intent header disambiguates: "true" means the body is the
        // value (even when the value is literally "false"); "false" means
        // missing, protected, or unauthorized; anything else is an error
        // reason.
        VariableValue value;
        const std::string intent = response->second.header("intent");
        if (intent == "true")
        {
            value.found = true;
            value.value = response->first;
            return value;
        }
        if (intent == "false")
            return value;
        return Result<VariableValue>::fail(detail::classify(response->first));
    }

    // ── self-service HWID reset ──────────────────────────────────────

    Result<ResetOutcome> Client::resetHwidForKey(const std::string &licenseKey)
    {
        auto fields = baseFields();
        if (!fields)
            return Result<ResetOutcome>::fail(fields.error());
        fields->emplace_back("key", licenseKey);
        fields->emplace_back("intent", "hwidreset");
        return resetHwid(std::move(*fields));
    }

    Result<ResetOutcome> Client::resetHwidForPassword(const std::string &username, const std::string &password)
    {
        auto fields = baseFields();
        if (!fields)
            return Result<ResetOutcome>::fail(fields.error());
        fields->emplace_back("username", username);
        fields->emplace_back("password", password);
        fields->emplace_back("intent", "hwidreset");
        return resetHwid(std::move(*fields));
    }

    Result<ResetOutcome> Client::resetHwid(FormFields fields) const
    {
        auto response = request("/auth", fields);
        if (!response)
            return Result<ResetOutcome>::fail(response.error());
        // Credential failures carry the reason in the auth header (and body).
        const std::string authHeader = response->second.header("auth");
        if (!authHeader.empty() && authHeader != "true")
            return Result<ResetOutcome>::fail(detail::classify(response->first));
        // The intent header carries true/false/toosoon; the clean body
        // carries "1"/""/"toosoon".
        const std::string intent = response->second.header("intent");
        if (intent == "true" || intent == "1")
            return ResetOutcome::Granted;
        if (intent == "toosoon")
            return ResetOutcome::TooSoon;
        if (intent == "false" || intent.empty())
        {
            if (response->first == "toosoon")
                return ResetOutcome::TooSoon;
            if (response->first == "true" || response->first == "1")
                return ResetOutcome::Granted;
            return ResetOutcome::Denied;
        }
        return Result<ResetOutcome>::fail(ErrorKind::UnknownReason, intent, "Unexpected hwidreset response.");
    }

    std::string Client::googleSsoUrl() const
    {
        return syslocker::simple::googleSsoUrl(config_.systemId);
    }

    // ── management ───────────────────────────────────────────────────

    Management::Management(const Client &client) : client_(client) {}

    Result<std::string> Management::post(FormFields fields) const
    {
        if (client_.config_.apiKey.empty())
            return Result<std::string>::fail(ErrorKind::Configuration, "", "management API key not configured");
        fields.emplace_back("key", client_.config_.apiKey);
        auto response = client_.request("/api/v1", fields);
        if (!response)
            return Result<std::string>::fail(response.error());
        return response->first;
    }

    Result<int> Management::redeemedUserCount()
    {
        auto body = post({{"select", "users"}});
        if (!body)
            return Result<int>::fail(body.error());
        try
        {
            return std::stoi(*body);
        }
        catch (const std::exception &)
        {
            return Result<int>::fail(ErrorKind::UnknownReason, *body,
                                     "non-numeric users response: " + *body);
        }
    }

    Result<std::string> Management::keyStatus(const std::string &license)
    {
        return post({{"select", "key"}, {"lkey", license}});
    }

    Result<Expiration> Management::keyExpiration(const std::string &license)
    {
        auto body = post({{"select", "expiration"}, {"lkey", license}});
        if (!body)
            return Result<Expiration>::fail(body.error());
        Expiration expirationValue;
        expirationValue.expiresAt = *body;
        std::string lower = *body;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        expirationValue.permanent = lower == "permanent" || lower == "never" || *body == "0";
        return expirationValue;
    }

    Result<std::string> Management::resetHwid(const std::string &license, bool asAdmin)
    {
        FormFields fields{{"command", "hwidreset"}, {"license", license}};
        if (!asAdmin)
            fields.emplace_back("as_admin", "false");
        return post(std::move(fields));
    }

    Result<std::string> Management::resetAllHwids()
    {
        return post({{"command", "systemhwidreset"}});
    }

    Result<std::string> Management::generateKeys(int expire, int count, const std::string &note)
    {
        if (count < 1 || count > 100)
            return Result<std::string>::fail(ErrorKind::Configuration, "", "count must be in [1, 100]");
        if (note.size() > 250)
            return Result<std::string>::fail(ErrorKind::Configuration, "",
                                             "note must be at most 250 characters");
        FormFields fields{
            {"command", "genkeys"},
            {"expire", std::to_string(expire)},
            {"count", std::to_string(count)},
        };
        if (!note.empty())
            fields.emplace_back("note", note);
        return post(std::move(fields));
    }

    Result<std::string> Management::banKey(const std::string &license)
    {
        return post({{"command", "bankey"}, {"license", license}});
    }

    Result<std::string> Management::adjustExpiry(const std::string &license, const std::string &newExpiry,
                                                 const std::string &tz)
    {
        return post({{"command", "adjustexpiry"},
                     {"license", license},
                     {"newexpiry", newExpiry},
                     {"tz", tz}});
    }
}
