# Third-party notices

The Simple C++ client embeds no third-party source code. The vendored
SL-HWID module under `src/slhwid/` and `include/slhwid/` is System Locker's
own MIT-licensed module, distributed unchanged from the standalone SL-HWID
repository; the SHA-256 implementation in `src/sha256.cpp` is original code
implementing the public FIPS 180-4 algorithm.

## Prebuilt static SDK dependencies

The Windows static SDK under `static/` contains compiled copies of:

- **libcurl** (curl license — see `static/licenses/COPYING-curl.txt`)
- **OpenSSL Crypto** (Apache License 2.0 — see
  `static/licenses/LICENSE-OpenSSL.txt`), linked statically by libcurl
- **zlib** (zlib license — see `static/licenses/LICENSE-zlib.txt`), linked
  statically by libcurl

No Simple, curl, OpenSSL, or zlib DLLs are needed at runtime when linking the
static package.
