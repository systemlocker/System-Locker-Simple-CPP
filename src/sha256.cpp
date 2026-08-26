#include "sha256.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <sstream>

namespace syslocker::simple::detail
{
    namespace
    {
        constexpr std::uint32_t kRoundConstants[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        };

        std::uint32_t rotateRight(std::uint32_t value, unsigned bits)
        {
            return (value >> bits) | (value << (32 - bits));
        }

        struct Sha256State
        {
            std::array<std::uint32_t, 8> hash{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
            std::array<unsigned char, 64> buffer{};
            std::size_t buffered = 0;
            std::uint64_t totalLength = 0;

            void compress(const unsigned char *block)
            {
                std::array<std::uint32_t, 64> w{};
                for (int i = 0; i < 16; ++i)
                    w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                           (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                           (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                           static_cast<std::uint32_t>(block[i * 4 + 3]);
                for (int i = 16; i < 64; ++i)
                {
                    const std::uint32_t s0 = rotateRight(w[i - 15], 7) ^ rotateRight(w[i - 15], 18) ^ (w[i - 15] >> 3);
                    const std::uint32_t s1 = rotateRight(w[i - 2], 17) ^ rotateRight(w[i - 2], 19) ^ (w[i - 2] >> 10);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }
                std::uint32_t a = hash[0], b = hash[1], c = hash[2], d = hash[3];
                std::uint32_t e = hash[4], f = hash[5], g = hash[6], h = hash[7];
                for (int i = 0; i < 64; ++i)
                {
                    const std::uint32_t sum1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
                    const std::uint32_t choice = (e & f) ^ (~e & g);
                    const std::uint32_t temp1 = h + sum1 + choice + kRoundConstants[i] + w[i];
                    const std::uint32_t sum0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
                    const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
                    const std::uint32_t temp2 = sum0 + majority;
                    h = g;
                    g = f;
                    f = e;
                    e = d + temp1;
                    d = c;
                    c = b;
                    b = a;
                    a = temp1 + temp2;
                }
                hash[0] += a;
                hash[1] += b;
                hash[2] += c;
                hash[3] += d;
                hash[4] += e;
                hash[5] += f;
                hash[6] += g;
                hash[7] += h;
            }
        };
    }

    std::vector<unsigned char> sha256(const std::string &data)
    {
        Sha256State state;
        auto absorb = [&](const unsigned char *bytes, std::size_t length)
        {
            state.totalLength += length;
            while (length > 0)
            {
                const std::size_t take = std::min(length, std::size_t{64} - state.buffered);
                std::copy(bytes, bytes + take, state.buffer.begin() + static_cast<std::ptrdiff_t>(state.buffered));
                state.buffered += take;
                bytes += take;
                length -= take;
                if (state.buffered == 64)
                {
                    state.compress(state.buffer.data());
                    state.buffered = 0;
                }
            }
        };
        absorb(reinterpret_cast<const unsigned char *>(data.data()), data.size());

        // Padding: 0x80, zeros, then the 64-bit big-endian bit length.
        std::array<unsigned char, 72> padding{};
        padding[0] = 0x80;
        const std::uint64_t bitLength = state.totalLength * 8;
        const std::size_t paddingLength = (state.buffered < 56 ? 56 : 120) - state.buffered;
        for (int i = 0; i < 8; ++i)
            padding[paddingLength + static_cast<std::size_t>(i)] =
                static_cast<unsigned char>(bitLength >> (56 - 8 * i));
        absorb(padding.data(), paddingLength + 8);

        std::vector<unsigned char> digest(32);
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 4; ++j)
                digest[static_cast<std::size_t>(i * 4 + j)] =
                    static_cast<unsigned char>(state.hash[static_cast<std::size_t>(i)] >> (24 - 8 * j));
        return digest;
    }

    std::string sha256Hex(const std::string &data)
    {
        const auto digest = sha256(data);
        std::ostringstream stream;
        stream << std::hex << std::setfill('0');
        for (const auto byte : digest)
            stream << std::setw(2) << static_cast<int>(byte);
        return stream.str();
    }

    std::string base64UrlUnpadded(const std::vector<unsigned char> &bytes)
    {
        static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        std::string encoded;
        encoded.reserve((bytes.size() + 2) / 3 * 4);
        std::size_t i = 0;
        for (; i + 2 < bytes.size(); i += 3)
        {
            const std::uint32_t triple = (static_cast<std::uint32_t>(bytes[i]) << 16) |
                                         (static_cast<std::uint32_t>(bytes[i + 1]) << 8) |
                                         static_cast<std::uint32_t>(bytes[i + 2]);
            encoded.push_back(alphabet[(triple >> 18) & 0x3f]);
            encoded.push_back(alphabet[(triple >> 12) & 0x3f]);
            encoded.push_back(alphabet[(triple >> 6) & 0x3f]);
            encoded.push_back(alphabet[triple & 0x3f]);
        }
        const std::size_t remainder = bytes.size() - i;
        if (remainder == 1)
        {
            const std::uint32_t pair = static_cast<std::uint32_t>(bytes[i]) << 16;
            encoded.push_back(alphabet[(pair >> 18) & 0x3f]);
            encoded.push_back(alphabet[(pair >> 12) & 0x3f]);
        }
        else if (remainder == 2)
        {
            const std::uint32_t pair = (static_cast<std::uint32_t>(bytes[i]) << 16) |
                                       (static_cast<std::uint32_t>(bytes[i + 1]) << 8);
            encoded.push_back(alphabet[(pair >> 18) & 0x3f]);
            encoded.push_back(alphabet[(pair >> 12) & 0x3f]);
            encoded.push_back(alphabet[(pair >> 6) & 0x3f]);
        }
        return encoded;
    }
}
