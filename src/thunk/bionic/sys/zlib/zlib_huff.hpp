// SPDX-License-Identifier: Apache-2.0
// RFC 1950/1951/1952 CRC32, unrolled Adler32, 10-bit fast Huffman LUT, and 64-bit bit reader.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>

namespace nemc::thunk::bionic::zlib_detail {

inline std::uint32_t ComputeCrc32(std::uint32_t crc, const std::uint8_t* data, std::size_t len) noexcept {
    static const auto kT = []() {
        std::array<std::array<std::uint32_t, 256>, 8> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
            t[0][i] = c;
        }
        for (int s = 1; s < 8; ++s) {
            for (std::uint32_t i = 0; i < 256; ++i) t[s][i] = (t[s - 1][i] >> 8) ^ t[0][t[s - 1][i] & 0xFFU];
        }
        return t;
    }();
    if (!data) return 0;
    crc ^= 0xFFFFFFFFU;
    std::size_t i = 0;
    for (; i + 8U <= len; i += 8U) {
        std::uint32_t lo = 0, hi = 0;
        std::memcpy(&lo, data + i, 4);
        std::memcpy(&hi, data + i + 4, 4);
        lo ^= crc;
        crc = kT[7][lo & 0xFFU] ^ kT[6][(lo >> 8) & 0xFFU] ^
              kT[5][(lo >> 16) & 0xFFU] ^ kT[4][lo >> 24] ^
              kT[3][hi & 0xFFU] ^ kT[2][(hi >> 8) & 0xFFU] ^
              kT[1][(hi >> 16) & 0xFFU] ^ kT[0][hi >> 24];
    }
    for (; i < len; ++i) crc = kT[0][(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFU;
}

inline std::uint32_t ComputeAdler32(std::uint32_t adler, const std::uint8_t* data, std::size_t len) noexcept {
    if (!data) return 1;
    constexpr std::uint32_t kMod = 65521U;
    std::uint32_t s1 = adler & 0xFFFFU, s2 = (adler >> 16) & 0xFFFFU;
    std::size_t i = 0;
    while (i < len) {
        const std::size_t chunk = std::min<std::size_t>(len - i, 5552U);
        const std::uint8_t* p = data + i;
        std::size_t k = 0;
        for (; k + 8U <= chunk; k += 8U) {
            s1 += p[k + 0]; s2 += s1; s1 += p[k + 1]; s2 += s1;
            s1 += p[k + 2]; s2 += s1; s1 += p[k + 3]; s2 += s1;
            s1 += p[k + 4]; s2 += s1; s1 += p[k + 5]; s2 += s1;
            s1 += p[k + 6]; s2 += s1; s1 += p[k + 7]; s2 += s1;
        }
        for (; k < chunk; ++k) { s1 += p[k]; s2 += s1; }
        s1 %= kMod; s2 %= kMod;
        i += chunk;
    }
    return (s2 << 16) | s1;
}

struct HuffTable {
    static constexpr int kMaxBits = 15;
    static constexpr int kFastBits = 10;
    static constexpr int kFastSize = 1 << kFastBits;
    static constexpr int kFastMask = kFastSize - 1;
    std::array<std::uint16_t, kMaxBits + 1> count{};
    std::array<std::uint16_t, 320> symbols{};
    std::array<std::uint16_t, kFastSize> fast{}; // high 4 bits = len (1..10), low 12 bits = sym

    bool Build(const std::uint8_t* lengths, int num_syms) noexcept {
        count.fill(0); fast.fill(0);
        for (int i = 0; i < num_syms; ++i) {
            if (lengths[i] > kMaxBits) return false;
            ++count[lengths[i]];
        }
        if (count[0] == num_syms) return true;
        int left = 1;
        for (int len = 1; len <= kMaxBits; ++len) {
            left = (left << 1) - count[len];
            if (left < 0) return false;
        }
        std::array<std::uint16_t, kMaxBits + 1> offs{};
        std::array<int, kMaxBits + 1> next_code{};
        int code = 0;
        for (int len = 1; len <= kMaxBits; ++len) {
            if (len < kMaxBits) offs[len + 1] = static_cast<std::uint16_t>(offs[len] + count[len]);
            if (len > 1) code = (code + count[len - 1]) << 1;
            next_code[len] = code;
        }
        for (int sym = 0; sym < num_syms; ++sym) {
            const int len = lengths[sym];
            if (len == 0) continue;
            symbols[offs[len]++] = static_cast<std::uint16_t>(sym);
            const int c = next_code[len]++;
            if (len <= kFastBits) {
                int rev = 0;
                for (int b = 0; b < len; ++b) rev = (rev << 1) | ((c >> b) & 1);
                const std::uint16_t entry = static_cast<std::uint16_t>((len << 12) | sym);
                for (int hi = rev; hi < kFastSize; hi += (1 << len)) fast[hi] = entry;
            }
        }
        return true;
    }
};

inline const std::pair<HuffTable, HuffTable>& GetFixedHuffTables() noexcept {
    static const auto kTables = []() {
        std::pair<HuffTable, HuffTable> p{};
        std::array<std::uint8_t, 288> ll{};
        for (int i = 0; i <= 143; ++i) ll[i] = 8;
        for (int i = 144; i <= 255; ++i) ll[i] = 9;
        for (int i = 256; i <= 279; ++i) ll[i] = 7;
        for (int i = 280; i <= 287; ++i) ll[i] = 8;
        std::array<std::uint8_t, 32> dl{};
        dl.fill(5);
        (void)p.first.Build(ll.data(), 288);
        (void)p.second.Build(dl.data(), 32);
        return p;
    }();
    return kTables;
}

inline void CopyMatchFast(std::uint8_t* dst, const std::uint8_t* src,
                          std::size_t dist, std::size_t len) noexcept {
    if (dist >= len) { std::memcpy(dst, src, len); return; }
    if (dist == 1) { std::memset(dst, src[0], len); return; }
    std::size_t k = 0;
    if (dist >= 8) {
        for (; k + 8 <= len; k += 8) std::memcpy(dst + k, src + k, 8);
    }
    for (; k < len; ++k) dst[k] = src[k];
}

struct BitState { std::size_t pos = 0; std::uint64_t buf = 0; int count = 0; };

class BitReader {
public:
    BitReader(const std::uint8_t* data, std::size_t size, BitState& state) noexcept
        : data_(data), size_(size), s_(state) {}

    [[nodiscard]] BitState Save() const noexcept { return s_; }
    void Restore(const BitState& cp) noexcept { s_ = cp; }
    [[nodiscard]] bool HasFastBytes() const noexcept { return s_.pos + 8U <= size_; }

    void RefillFast() noexcept {
        if (s_.count <= 55 && s_.pos + 8U <= size_) {
            std::uint64_t w = 0;
            std::memcpy(&w, data_ + s_.pos, 8);
            const int bytes = (63 - s_.count) >> 3;
            const int bits = bytes << 3;
            const std::uint64_t mask = (1ULL << bits) - 1ULL;
            s_.buf |= (w & mask) << s_.count;
            s_.pos += static_cast<std::size_t>(bytes);
            s_.count += bits;
            return;
        }
        while (s_.count <= 56 && s_.pos < size_) {
            s_.buf |= static_cast<std::uint64_t>(data_[s_.pos++]) << s_.count;
            s_.count += 8;
        }
    }

    bool ReadBits(int n, std::uint32_t& out) noexcept {
        if (n == 0) { out = 0; return true; }
        if (s_.count < n) {
            RefillFast();
            if (s_.count < n) return false;
        }
        out = static_cast<std::uint32_t>(s_.buf & ((1ULL << n) - 1ULL));
        s_.buf >>= n;
        s_.count -= n;
        return true;
    }

    [[nodiscard]] std::uint32_t ReadBitsFast(int n) noexcept {
        if (n == 0) return 0;
        if (s_.count < n) RefillFast();
        const std::uint32_t out = static_cast<std::uint32_t>(s_.buf & ((1ULL << n) - 1ULL));
        s_.buf >>= n;
        s_.count -= n;
        return out;
    }

    void AlignByte() noexcept {
        const int d = s_.count & 7;
        s_.buf >>= d;
        s_.count -= d;
    }

    [[nodiscard]] std::size_t AvailableAlignedBytes() const noexcept {
        return (size_ - s_.pos) + static_cast<std::size_t>(s_.count / 8);
    }

    bool ReadAlignedBytes(std::uint8_t* dst, std::size_t n) noexcept {
        AlignByte();
        if (n > AvailableAlignedBytes()) return false;
        while (n > 0 && s_.count >= 8) {
            if (dst) *dst++ = static_cast<std::uint8_t>(s_.buf & 0xFFU);
            s_.buf >>= 8;
            s_.count -= 8;
            --n;
        }
        if (n > 0) {
            if (dst) std::memcpy(dst, data_ + s_.pos, n);
            s_.pos += n;
        }
        return true;
    }

    // Returns 1 on match, 0 on NeedMoreInput, -1 on DataError.
    int DecodeSymbol(const HuffTable& tbl, int& out_sym) noexcept {
        if (s_.count < HuffTable::kFastBits) RefillFast();
        const std::uint16_t fe = tbl.fast[s_.buf & HuffTable::kFastMask];
        if (fe != 0) {
            const int len = fe >> 12;
            if (s_.count < len) return 0;
            s_.buf >>= len;
            s_.count -= len;
            out_sym = fe & 0x0FFF;
            return 1;
        }
        const BitState cp = s_;
        int code = 0, first = 0, index = 0;
        for (int len = 1; len <= HuffTable::kMaxBits; ++len) {
            std::uint32_t bit = 0;
            if (!ReadBits(1, bit)) { s_ = cp; return 0; }
            code |= static_cast<int>(bit);
            const int cnt = tbl.count[len];
            if (code - cnt < first) {
                out_sym = tbl.symbols[index + (code - first)];
                return 1;
            }
            index += cnt;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        s_ = cp;
        return -1;
    }

private:
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    BitState& s_;
};

} // namespace nemc::thunk::bionic::zlib_detail
