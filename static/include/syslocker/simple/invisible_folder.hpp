#pragma once

#include "export.hpp"
#include "result.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace syslocker::simple
{
    class Client;

    /// Selects how a download authorizes against the file's protection. The
    /// default-constructed credential downloads a public or hidden file. Set
    /// exactly one mode: filePassword for password-protected files, licenseKey
    /// for System Locker Simple files, or username and password together for
    /// System Locker Simple files (account mode). Supplying more than one mode
    /// is a configuration error caught before any request.
    struct SYSLOCKER_SIMPLE_API InvisibleFolderCredential
    {
        /// Unlocks password-protected files (X-Invisiblefolder-Password).
        std::string filePassword;

        /// Unlocks System Locker Simple files (X-Systemlocker-Key).
        std::string licenseKey;

        /// Unlock System Locker Simple files in account mode
        /// (X-Systemlocker-Username + X-Systemlocker-Password).
        std::string username;
        std::string password;
    };

    struct SYSLOCKER_SIMPLE_API InvisibleFolderFile
    {
        std::string id;
        std::string referenceId;
        std::string name;
        std::string mimeType;
        std::uint64_t size = 0;
        std::uint64_t downloads = 0;
        std::string uploadedAt;
        std::int64_t permissionTypeId = 0;
    };

    struct SYSLOCKER_SIMPLE_API InvisibleFolderMetadataValue
    {
        std::string value;
        std::optional<std::string> createdAt;
    };

    struct SYSLOCKER_SIMPLE_API InvisibleFolderMetadata
    {
        InvisibleFolderFile file;
        std::map<std::string, InvisibleFolderMetadataValue, std::less<>> values;
    };

    struct SYSLOCKER_SIMPLE_API DownloadIfNewResult
    {
        bool downloaded = false;
        std::string revision;
        InvisibleFolderMetadata metadata;
        std::optional<std::vector<std::uint8_t>> bytes;
        std::optional<std::filesystem::path> destination;
    };

    /// Downloads files from Invisible Folder using the end user's own
    /// credentials. The token-based Advanced permission is a Bedrock feature
    /// and is intentionally absent here. Metadata for API Available, Password
    /// Protected, and System Locker Simple files uses Config's API key.
    /// Access it through Client::invisibleFolder().
    class SYSLOCKER_SIMPLE_API InvisibleFolder
    {
    public:
        /// Downloads a file into memory. credential selects the file's
        /// protection mode; leave it default for a public or hidden file.
        Result<std::vector<std::uint8_t>> download(std::string_view referenceId,
                                                   const InvisibleFolderCredential &credential = {}) const;
        /// Downloads a file and writes it to destination (unencrypted).
        Result<void *> downloadToFile(std::string_view referenceId,
                                      const std::filesystem::path &destination,
                                      const InvisibleFolderCredential &credential = {}) const;
        /// Fetches a file's description and metadata entries. keys selects
        /// specific entries; empty fetches all. Requires Config's API key to
        /// read metadata for API Available, Password Protected, and System
        /// Locker Simple files.
        Result<InvisibleFolderMetadata> metadata(std::string_view referenceId,
                                                 const std::vector<std::string> &keys = {}) const;
        /// Downloads only when the file's __revisions metadata differs from
        /// knownRevision. With a destination the file is written to disk;
        /// without one it is returned in memory.
        Result<DownloadIfNewResult> downloadIfNew(std::string_view referenceId,
                                                  std::optional<std::string_view> knownRevision = std::nullopt,
                                                  std::optional<std::filesystem::path> destination = std::nullopt,
                                                  const InvisibleFolderCredential &credential = {}) const;

    private:
        friend class Client;
        explicit InvisibleFolder(const Client &client);

        const Client &client_;
    };
}
