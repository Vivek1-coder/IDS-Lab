// md5.hpp — public-domain / CC0 style
#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace md5_detail {

// left rotate a 32-bit value
static inline uint32_t rotl(uint32_t x, uint32_t n) { return (x << n) | (x >> (32U - n)); }

// Per-round left-rotation amounts
static constexpr uint32_t S[64] = {
    7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
    5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
    4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
    6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
};

// K[i] = floor(2^32 * abs(sin(i+1))), i=0..63
static constexpr uint32_t K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
};

struct MD5 {
    uint32_t a = 0x67452301u;
    uint32_t b = 0xefcdab89u;
    uint32_t c = 0x98badcfeu;
    uint32_t d = 0x10325476u;
    uint64_t total_len = 0;                 // in bytes
    std::vector<uint8_t> buffer;            // stores partial block (0..63 bytes)

    void update(const uint8_t* data, size_t len) {
        total_len += len;
        // If we have leftover bytes, fill to a block first
        if (!buffer.empty()) {
            size_t need = 64 - buffer.size();
            size_t take = (len < need) ? len : need;
            buffer.insert(buffer.end(), data, data + take);
            data += take;
            len  -= take;
            if (buffer.size() == 64) {
                transform(buffer.data());
                buffer.clear();
            }
        }
        // Process full 64-byte blocks directly
        while (len >= 64) {
            transform(data);
            data += 64;
            len  -= 64;
        }
        // Save leftovers
        if (len) buffer.insert(buffer.end(), data, data + len);
    }

    void finalize(uint8_t out[16]) {
        // Pad: 0x80, then 0x00 … until 56 mod 64, then length (bits) as 64-bit little-endian
        uint64_t bit_len = total_len * 8ULL;

        // Append 0x80
        uint8_t pad0x80 = 0x80;
        update(&pad0x80, 1);

        // Append 0x00 until buffer length ≡ 56 (mod 64)
        static const uint8_t zero = 0x00;
        while (buffer.size() != 56) {
            if (buffer.size() > 56) {
                // add zeros to complete this block, then transform and continue to reach 56 in new block
                while (buffer.size() < 64) update(&zero, 1);
            } else {
                update(&zero, 1);
            }
        }

        // Append original length (little-endian)
        uint8_t len_le[8];
        for (int i = 0; i < 8; ++i) len_le[i] = static_cast<uint8_t>((bit_len >> (8*i)) & 0xffu);
        update(len_le, 8);

        // Output A, B, C, D in little-endian
        write_le(a, out + 0);
        write_le(b, out + 4);
        write_le(c, out + 8);
        write_le(d, out + 12);
    }

    static std::string hex(const uint8_t digest[16]) {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (int i = 0; i < 16; ++i) oss << std::setw(2) << static_cast<unsigned>(digest[i]);
        return oss.str();
    }

    static std::string compute(const void* data, size_t len) {
        MD5 ctx;
        ctx.update(static_cast<const uint8_t*>(data), len);
        uint8_t out[16];
        ctx.finalize(out);
        return hex(out);
    }

    static std::string compute(const std::string& s) {
        return compute(s.data(), s.size());
    }

private:
    static inline void write_le(uint32_t v, uint8_t* dst) {
        dst[0] = static_cast<uint8_t>(v & 0xffu);
        dst[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
        dst[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
        dst[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
    }

    void transform(const uint8_t block[64]) {
        // Interpret block as 16 little-endian 32-bit words
        uint32_t M[16];
        for (int i = 0; i < 16; ++i) {
            M[i] =  (static_cast<uint32_t>(block[i*4 + 0])      )
                  | (static_cast<uint32_t>(block[i*4 + 1]) <<  8)
                  | (static_cast<uint32_t>(block[i*4 + 2]) << 16)
                  | (static_cast<uint32_t>(block[i*4 + 3]) << 24);
        }

        uint32_t A = a, B = b, C = c, D = d;

        for (uint32_t i = 0; i < 64; ++i) {
            uint32_t F_val, g;
            if (i < 16) {
                F_val = (B & C) | ((~B) & D);
                g = i;
            } else if (i < 32) {
                F_val = (D & B) | ((~D) & C);
                g = (5*i + 1) & 0x0f;
            } else if (i < 48) {
                F_val = B ^ C ^ D;
                g = (3*i + 5) & 0x0f;
            } else {
                F_val = C ^ (B | (~D));
                g = (7*i) & 0x0f;
            }

            uint32_t temp = D;
            D = C;
            C = B;
            uint32_t sum = A + F_val + K[i] + M[g];
            B = B + rotl(sum, S[i]);
            A = temp;
        }

        a += A; b += B; c += C; d += D;
    }
};

} // namespace md5_detail

// Simple convenience wrapper
inline std::string md5(const std::string& input) {
    return md5_detail::MD5::compute(input);
}
inline std::string md5(const void* data, size_t len) {
    return md5_detail::MD5::compute(data, len);
}
