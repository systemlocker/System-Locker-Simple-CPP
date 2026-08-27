#pragma once

#include <optional>
#include <string>
#include <utility>

namespace syslocker::simple
{
    enum class ErrorKind
    {
        // The local configuration is invalid; no request was sent.
        Configuration,
        // The HTTP exchange failed or returned a non-2xx status.
        Transport,
        // The server misbehaved: an internal database error (reason "dbe"),
        // or — for the Invisible Folder module — a 2xx response this library
        // could not parse.
        Server,
        // The server rejected the request for a known, license-related
        // reason (frozen key, banned HWID, bad credentials...).
        Denied,
        // The account requires Google SSO handling; the portal link is in
        // the error (see ssoLink in sso.hpp).
        Sso,
        // A local subsystem needed by the request failed — currently only
        // the opt-in SL-HWID module (for example hardware drifted past its
        // recovery threshold, requiring re-activation).
        LocalFailure,
        // The server returned a 2xx failure with a reason this library does
        // not recognize; the raw reason is carried.
        UnknownReason,
    };

    struct Error
    {
        ErrorKind kind = ErrorKind::LocalFailure;
        // The raw reason string from the server ("" for local failures).
        std::string reason;
        std::string message;
    };

    template <class T>
    class Result
    {
    public:
        Result(T value) : value_(std::move(value)) {}

        static Result fail(Error error)
        {
            Result result;
            result.error_ = std::move(error);
            return result;
        }

        static Result fail(ErrorKind kind, std::string message)
        {
            return fail(Error{kind, "", std::move(message)});
        }

        static Result fail(ErrorKind kind, std::string reason, std::string message)
        {
            return fail(Error{kind, std::move(reason), std::move(message)});
        }

        explicit operator bool() const noexcept { return value_.has_value(); }
        bool ok() const noexcept { return value_.has_value(); }
        T &operator*() { return *value_; }
        const T &operator*() const { return *value_; }
        T *operator->() { return &*value_; }
        const T *operator->() const { return &*value_; }

        const Error &error() const noexcept { return *error_; }

    private:
        Result() = default;
        std::optional<T> value_;
        std::optional<Error> error_;
    };
}
