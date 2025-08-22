// sha256.hpp — simple, header-only SHA-256 (C++11+)
#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace sha256_detail {

// rotate right
static inline uint32_t rotr(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

// SHA-256 functions (textbook)
static inline uint32_t Ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ ((~x) & z); }
static inline uint32_t Maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
static inline uint32_t Sigma0(uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
static inline uint32_t Sigma1(uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
static inline uint32_t sigma0(uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
static inline uint32_t sigma1(uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }

// K constants (first 32 bits of the fractional parts of the cube roots of the first 64 primes)
// as given in the SHA-256 specification / textbook
static constexpr uint32_t K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

struct SHA256 {
    // initial hash values (first 32 bits of the fractional parts of the square roots of the first 8 primes)
    uint32_t H[8] = {
        0x6a09e667u,
        0xbb67ae85u,
        0x3c6ef372u,
        0xa54ff53au,
        0x510e527fu,
        0x9b05688cu,
        0x1f83d9abu,
        0x5be0cd19u
    };

    uint64_t total_len = 0;             // total message length in bytes
    std::vector<uint8_t> buffer;        // partial block (0..63 bytes)

    SHA256() { buffer.reserve(64); }

    void update(const uint8_t* data, size_t len) {
        total_len += len;
        // finish any buffered partial block
        if (!buffer.empty()) {
            size_t need = 64 - buffer.size();
            size_t take = (len < need) ? len : need;
            buffer.insert(buffer.end(), data, data + take);
            data += take;
            len -= take;
            if (buffer.size() == 64) {
                transform(buffer.data());
                buffer.clear();
            }
        }
        // process full blocks directly
        while (len >= 64) {
            transform(data);
            data += 64;
            len -= 64;
        }
        // leftover
        if (len) buffer.insert(buffer.end(), data, data + len);
    }

    void finalize(uint8_t out[32]) {
        // append '1' bit (0x80), then pad with 0x00 until length ≡ 56 (mod 64), then append 64-bit big-endian length (bits)
        uint8_t pad = 0x80;
        update(&pad, 1);

        uint8_t zero = 0x00;
        while (buffer.size() != 56) {
            if (buffer.size() > 56) {
                // fill current block and transform, then continue adding zeros
                while (buffer.size() < 64) update(&zero, 1);
            } else {
                update(&zero, 1);
            }
        }

        // append 64-bit big-endian length in bits
        uint64_t bit_len = total_len * 8ULL;
        uint8_t len_be[8];
        for (int i = 0; i < 8; ++i) {
            len_be[7 - i] = static_cast<uint8_t>((bit_len >> (8 * i)) & 0xffu);
        }
        update(len_be, 8);

        // Now the digest is the concatenation of H0..H7 in big-endian
        for (int i = 0; i < 8; ++i) {
            out[i*4 + 0] = static_cast<uint8_t>((H[i] >> 24) & 0xffu);
            out[i*4 + 1] = static_cast<uint8_t>((H[i] >> 16) & 0xffu);
            out[i*4 + 2] = static_cast<uint8_t>((H[i] >> 8) & 0xffu);
            out[i*4 + 3] = static_cast<uint8_t>((H[i] >> 0) & 0xffu);
        }
    }

    static std::string hex(const uint8_t digest[32]) {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (int i = 0; i < 32; ++i) oss << std::setw(2) << static_cast<unsigned>(digest[i]);
        return oss.str();
    }

    static std::string compute(const void* data, size_t len) {
        SHA256 ctx;
        ctx.update(static_cast<const uint8_t*>(data), len);
        uint8_t out[32];
        ctx.finalize(out);
        return hex(out);
    }

    static std::string compute(const std::string& s) {
        return compute(s.data(), s.size());
    }

private:
    void transform(const uint8_t block[64]) {
        uint32_t W[64];
        // Prepare message schedule (big-endian)
        for (int t = 0; t < 16; ++t) {
            W[t] = (static_cast<uint32_t>(block[t*4 + 0]) << 24)
                 | (static_cast<uint32_t>(block[t*4 + 1]) << 16)
                 | (static_cast<uint32_t>(block[t*4 + 2]) << 8)
                 | (static_cast<uint32_t>(block[t*4 + 3]) << 0);
        }
        for (int t = 16; t < 64; ++t) {
            W[t] = sigma1(W[t-2]) + W[t-7] + sigma0(W[t-15]) + W[t-16];
        }

        // Initialize working variables with current hash value
        uint32_t a = H[0];
        uint32_t b = H[1];
        uint32_t c = H[2];
        uint32_t d = H[3];
        uint32_t e = H[4];
        uint32_t f = H[5];
        uint32_t g = H[6];
        uint32_t h = H[7];

        // Main loop
        for (int t = 0; t < 64; ++t) {
            uint32_t T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t];
            uint32_t T2 = Sigma0(a) + Maj(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }

        // Compute intermediate hash value
        H[0] += a;
        H[1] += b;
        H[2] += c;
        H[3] += d;
        H[4] += e;
        H[5] += f;
        H[6] += g;
        H[7] += h;
    }
};

} // namespace sha256_detail

// Convenience wrapper
inline std::string sha256(const std::string& input) {
    return sha256_detail::SHA256::compute(input);
}
inline std::string sha256(const void* data, size_t len) {
    return sha256_detail::SHA256::compute(data, len);
}
