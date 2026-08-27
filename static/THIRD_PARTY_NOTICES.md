# Third-party notices

## JSON for Modern C++

This project includes nlohmann/json 3.11.3 under `third_party/nlohmann/json.hpp`.

Copyright (c) 2013-2023 Niels Lohmann and contributors.

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Vendored System Locker modules

The vendored SL-HWID module under `src/slhwid/` and `include/slhwid/` is
System Locker's own MIT-licensed module, distributed unchanged from the
standalone SL-HWID repository; the SHA-256 implementation in `src/sha256.cpp`
is original code implementing the public FIPS 180-4 algorithm.

## Prebuilt static SDK dependencies

The Windows static SDK under `static/` contains compiled copies of:

- **libcurl** (curl license — see `static/licenses/COPYING-curl.txt`)
- **OpenSSL Crypto** (Apache License 2.0 — see
  `static/licenses/LICENSE-OpenSSL.txt`), linked statically by libcurl
- **zlib** (zlib license — see `static/licenses/LICENSE-zlib.txt`), linked
  statically by libcurl

No Simple, curl, OpenSSL, or zlib DLLs are needed at runtime when linking the
static package.
