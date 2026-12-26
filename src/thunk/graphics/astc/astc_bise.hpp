// SPDX-License-Identifier: Apache-2.0
// Clean-room Khronos ASTC LDR BISE (trits/quints/bits) decoder, unquantizers & partition hash.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace nemc::thunk::graphics::astc {

struct BiseRange {
    std::uint8_t max_val;
    std::uint8_t bits;
    std::uint8_t trits;
    std::uint8_t quints;
};

// 21 valid ASTC BISE integer sequence ranges (Khronos Data Format Spec §C.2.12).
inline constexpr std::array<BiseRange, 21> kBiseRanges = {{
    {1, 1, 0, 0},   {2, 0, 1, 0},   {3, 2, 0, 0},   {4, 0, 0, 1},   {5, 1, 1, 0},
    {7, 3, 0, 0},   {9, 1, 0, 1},   {11, 2, 1, 0},  {15, 4, 0, 0},  {19, 2, 0, 1},
    {23, 3, 1, 0},  {31, 5, 0, 0},  {39, 3, 0, 1},  {47, 4, 1, 0},  {63, 6, 0, 0},
    {79, 4, 0, 1},  {95, 5, 1, 0},  {127, 7, 0, 0}, {159, 5, 0, 1}, {191, 6, 1, 0},
    {255, 8, 0, 0},
}};

inline constexpr int BiseBitCount(int count, int range_idx) noexcept {
    if (count <= 0 || range_idx < 0 || range_idx >= 21) return 0;
    const auto& r = kBiseRanges[static_cast<std::size_t>(range_idx)];
    return count * r.bits + (r.trits ? (8 * count + 4) / 5 : 0) + (r.quints ? (7 * count + 2) / 3 : 0);
}

// Finds the largest color endpoint BISE range (index 4..20) fitting `count` integers in `avail_bits`.
inline constexpr int FindColorRangeForBits(int count, int avail_bits) noexcept {
    int best = -1;
    for (int r = 4; r <= 20; ++r) {
        if (BiseBitCount(count, r) <= avail_bits) best = r;
        else break;
    }
    return best;
}

inline std::uint64_t ReverseBits64(std::uint64_t x) noexcept {
    x = ((x & 0x5555555555555555ULL) << 1) | ((x >> 1) & 0x5555555555555555ULL);
    x = ((x & 0x3333333333333333ULL) << 2) | ((x >> 2) & 0x3333333333333333ULL);
    x = ((x & 0x0F0F0F0F0F0F0F0FULL) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL);
    x = ((x & 0x00FF00FF00FF00FFULL) << 8) | ((x >> 8) & 0x00FF00FF00FF00FFULL);
    x = ((x & 0x0000FFFF0000FFFFULL) << 16) | ((x >> 16) & 0x0000FFFF0000FFFFULL);
    return (x << 32) | (x >> 32);
}

inline std::uint32_t GetBits128(std::uint64_t lo, std::uint64_t hi, int pos, int len) noexcept {
    if (len <= 0 || pos < 0 || pos >= 128) return 0;
    if (pos + len > 128) len = 128 - pos;
    const std::uint64_t mask = (len >= 64) ? ~0ULL : ((1ULL << len) - 1ULL);
    if (pos + len <= 64) return static_cast<std::uint32_t>((lo >> pos) & mask);
    if (pos >= 64) return static_cast<std::uint32_t>((hi >> (pos - 64)) & mask);
    const int lo_bits = 64 - pos;
    return static_cast<std::uint32_t>(((lo >> pos) | (hi << lo_bits)) & mask);
}

inline void DecodeTritBlock(std::uint32_t T, std::uint32_t t[5]) noexcept {
    std::uint32_t C = 0;
    if (((T >> 2) & 7U) == 7U) {
        C = ((T & 0xE0U) >> 3) | (T & 3U);
        t[4] = 2;
        t[3] = 2;
    } else {
        C = T & 0x1FU;
        if (((T >> 5) & 3U) == 3U) {
            t[4] = 2;
            t[3] = (T >> 7) & 1U;
        } else {
            t[4] = (T >> 7) & 1U;
            t[3] = (T >> 5) & 3U;
        }
    }
    if (((C >> 2) & 3U) == 3U) {
        t[2] = 2;
        t[1] = 2;
        t[0] = C & 3U;
    } else if ((C & 3U) == 3U) {
        t[2] = 2;
        t[1] = (C >> 4) & 1U;
        t[0] = (C >> 2) & 3U;
    } else {
        t[2] = (C >> 4) & 1U;
        t[1] = (C >> 2) & 3U;
        t[0] = C & 3U;
    }
}

inline void DecodeQuintBlock(std::uint32_t Q, std::uint32_t q[3]) noexcept {
    if (((Q >> 1) & 3U) == 3U && ((Q >> 5) & 3U) == 0U) {
        const std::uint32_t b0 = Q & 1U;
        q[2] = (b0 << 2) | ((((Q >> 4) & 1U) & (1U - b0)) << 1) | (((Q >> 3) & 1U) & (1U - b0));
        q[1] = 4;
        q[0] = 4;
        return;
    }
    std::uint32_t C = 0;
    if (((Q >> 1) & 3U) == 3U) {
        q[2] = 4;
        C = (Q & 0x18U) | (((~(Q >> 5)) & 3U) << 1) | (Q & 1U);
    } else {
        q[2] = (Q >> 5) & 3U;
        C = Q & 0x1FU;
    }
    if ((C & 7U) == 5U) {
        q[1] = 4;
        q[0] = (C >> 3) & 3U;
    } else {
        q[1] = (C >> 3) & 3U;
        q[0] = C & 7U;
    }
}

// Decodes `count` BISE values from 128-bit stream starting at `start_pos` (masked to exact bit budget).
inline void DecodeBise(std::uint64_t lo, std::uint64_t hi, int start_pos,
                       int count, int range_idx, std::uint8_t* out) noexcept {
    if (count <= 0 || range_idx < 0 || range_idx >= 21) return;
    const auto& r = kBiseRanges[static_cast<std::size_t>(range_idx)];
    const int end_pos = start_pos + BiseBitCount(count, range_idx);
    auto read_clamped = [&](int& pos, int n) noexcept -> std::uint32_t {
        if (n <= 0 || pos >= end_pos) { pos += n; return 0U; }
        const int avail = (pos + n <= end_pos) ? n : (end_pos - pos);
        const std::uint32_t v = GetBits128(lo, hi, pos, avail);
        pos += n;
        return v;
    };
    int pos = start_pos;
    if (r.trits) {
        for (int i = 0; i < count; i += 5) {
            std::uint32_t m[5]{}, T = 0;
            m[0] = read_clamped(pos, r.bits); T |= read_clamped(pos, 2);
            m[1] = read_clamped(pos, r.bits); T |= read_clamped(pos, 2) << 2;
            m[2] = read_clamped(pos, r.bits); T |= read_clamped(pos, 1) << 4;
            m[3] = read_clamped(pos, r.bits); T |= read_clamped(pos, 2) << 5;
            m[4] = read_clamped(pos, r.bits); T |= read_clamped(pos, 1) << 7;
            std::uint32_t t[5]{};
            DecodeTritBlock(T, t);
            for (int k = 0; k < 5 && i + k < count; ++k) {
                out[i + k] = static_cast<std::uint8_t>((t[k] << r.bits) | m[k]);
            }
        }
    } else if (r.quints) {
        for (int i = 0; i < count; i += 3) {
            std::uint32_t m[3]{}, Q = 0;
            m[0] = read_clamped(pos, r.bits); Q |= read_clamped(pos, 3);
            m[1] = read_clamped(pos, r.bits); Q |= read_clamped(pos, 2) << 3;
            m[2] = read_clamped(pos, r.bits); Q |= read_clamped(pos, 2) << 5;
            std::uint32_t q[3]{};
            DecodeQuintBlock(Q, q);
            for (int k = 0; k < 3 && i + k < count; ++k) {
                out[i + k] = static_cast<std::uint8_t>((q[k] << r.bits) | m[k]);
            }
        }
    } else {
        for (int i = 0; i < count; ++i) {
            out[i] = static_cast<std::uint8_t>(read_clamped(pos, r.bits));
        }
    }
}

// Khronos Table C.2.17 weight unquantization -> [0..64].
inline std::uint8_t UnquantizeWeight(std::uint8_t v, int range_idx) noexcept {
    std::uint32_t u = 0;
    const auto& r = kBiseRanges[static_cast<std::size_t>(range_idx)];
    if (!r.trits && !r.quints) {
        if (r.bits == 1) u = v ? 63U : 0U;
        else if (r.bits == 2) u = static_cast<std::uint32_t>(v) * 21U;
        else if (r.bits == 3) u = (static_cast<std::uint32_t>(v) << 3) | v;
        else if (r.bits == 4) u = (static_cast<std::uint32_t>(v) << 2) | (v >> 2);
        else u = (static_cast<std::uint32_t>(v) << 1) | (v >> 4);
    } else if (r.trits) {
        if (r.bits == 0) {
            static constexpr std::uint8_t kT0[3] = {0, 32, 63};
            u = (v < 3) ? kT0[v] : 63U;
        } else {
            const std::uint32_t a = (v & 1U) ? 0x7FU : 0U;
            const std::uint32_t d = v >> r.bits;
            std::uint32_t b = 0, c = 0;
            if (r.bits == 1) { c = 50U; b = 0U; }
            else if (r.bits == 2) { c = 23U; const std::uint32_t x = (v >> 1) & 1U; b = (x << 6) | (x << 2) | x; }
            else { c = 11U; const std::uint32_t x = (v >> 1) & 3U; b = (x << 5) | x; }
            u = (((d * c + b) ^ a) & 0x7FU);
            u = (a & 0x20U) | (u >> 2);
        }
    } else {
        if (r.bits == 0) {
            static constexpr std::uint8_t kQ0[5] = {0, 16, 32, 47, 63};
            u = (v < 5) ? kQ0[v] : 63U;
        } else {
            const std::uint32_t a = (v & 1U) ? 0x7FU : 0U;
            const std::uint32_t d = v >> r.bits;
            std::uint32_t b = 0, c = 0;
            if (r.bits == 1) { c = 28U; b = 0U; }
            else { c = 13U; const std::uint32_t x = (v >> 1) & 1U; b = (x << 6) | (x << 1); }
            u = (((d * c + b) ^ a) & 0x7FU);
            u = (a & 0x20U) | (u >> 2);
        }
    }
    return static_cast<std::uint8_t>(u > 32U ? (u + 1U) : u);
}

// Khronos Table C.2.13 color endpoint unquantization -> [0..255].
inline std::uint8_t UnquantizeColor(std::uint8_t v, int range_idx) noexcept {
    const auto& r = kBiseRanges[static_cast<std::size_t>(range_idx)];
    if (!r.trits && !r.quints) {
        if (r.bits == 8) return v;
        if (r.bits == 7) return static_cast<std::uint8_t>((v << 1) | (v >> 6));
        if (r.bits == 6) return static_cast<std::uint8_t>((v << 2) | (v >> 4));
        if (r.bits == 5) return static_cast<std::uint8_t>((v << 3) | (v >> 2));
        if (r.bits == 4) return static_cast<std::uint8_t>((v << 4) | v);
        if (r.bits == 3) return static_cast<std::uint8_t>((v << 5) | (v << 2) | (v >> 1));
        return static_cast<std::uint8_t>((v << 6) | (v << 4) | (v << 2) | v);
    }
    const std::uint32_t a = (v & 1U) ? 0x1FFU : 0U;
    const std::uint32_t d = v >> r.bits;
    std::uint32_t b = 0, c = 0;
    if (r.trits) {
        static constexpr std::uint32_t kC[6] = {204, 93, 44, 22, 11, 5};
        c = kC[r.bits - 1];
        if (r.bits == 2) { const std::uint32_t x = (v >> 1) & 1U; b = (x << 8) | (x << 4) | (x << 2) | (x << 1); }
        else if (r.bits == 3) { const std::uint32_t x = (v >> 1) & 3U; b = (x << 7) | (x << 2) | x; }
        else if (r.bits == 4) { const std::uint32_t x = (v >> 1) & 7U; b = (x << 6) | x; }
        else if (r.bits == 5) { const std::uint32_t x = (v >> 1) & 15U; b = (x << 5) | (x >> 2); }
        else if (r.bits == 6) { const std::uint32_t x = (v >> 1) & 31U; b = (x << 4) | (x >> 4); }
    } else {
        static constexpr std::uint32_t kC[5] = {113, 54, 26, 13, 6};
        c = kC[r.bits - 1];
        if (r.bits == 2) { const std::uint32_t x = (v >> 1) & 1U; b = (x << 8) | (x << 3) | (x << 2); }
        else if (r.bits == 3) { const std::uint32_t x = (v >> 1) & 3U; b = (x << 7) | (x << 1) | (x >> 1); }
        else if (r.bits == 4) { const std::uint32_t x = (v >> 1) & 7U; b = (x << 6) | (x >> 1); }
        else if (r.bits == 5) { const std::uint32_t x = (v >> 1) & 15U; b = (x << 5) | (x >> 3); }
    }
    std::uint32_t t = ((d * c + b) ^ a) & 0x1FFU;
    return static_cast<std::uint8_t>((a & 0x80U) | (t >> 2));
}

// Khronos §C.2.21 partition seed hash and 2D partition selector.
inline std::uint32_t Hash52(std::uint32_t p) noexcept {
    p ^= p >> 15; p -= p << 17; p += p << 7; p += p << 4;
    p ^= p >> 5;  p += p << 16; p ^= p >> 7; p ^= p >> 3;
    p ^= p << 6;  p ^= p >> 17;
    return p;
}

inline int SelectPartition2D(int seed, int x, int y, bool small_block, int part_count) noexcept {
    if (part_count <= 1) return 0;
    if (small_block) { x <<= 1; y <<= 1; }
    std::uint32_t s = static_cast<std::uint32_t>(seed) + static_cast<std::uint32_t>(part_count - 1) * 1024U;
    std::uint32_t rnum = Hash52(s);
    std::uint32_t s1 = rnum & 0xFU, s2 = (rnum >> 4) & 0xFU, s3 = (rnum >> 8) & 0xFU, s4 = (rnum >> 12) & 0xFU;
    std::uint32_t s5 = (rnum >> 16) & 0xFU, s6 = (rnum >> 20) & 0xFU, s7 = (rnum >> 24) & 0xFU, s8 = (rnum >> 28) & 0xFU;
    s1 *= s1; s2 *= s2; s3 *= s3; s4 *= s4; s5 *= s5; s6 *= s6; s7 *= s7; s8 *= s8;
    const int sh1 = (s & 1U) ? ((s & 2U) ? 4 : 5) : ((part_count == 3) ? 6 : 5);
    const int sh2 = (s & 1U) ? ((part_count == 3) ? 6 : 5) : ((s & 2U) ? 4 : 5);
    s1 >>= sh1; s2 >>= sh2; s3 >>= sh1; s4 >>= sh2; s5 >>= sh1; s6 >>= sh2; s7 >>= sh1; s8 >>= sh2;
    const std::uint32_t ux = static_cast<std::uint32_t>(x), uy = static_cast<std::uint32_t>(y);
    int a = static_cast<int>((s1 * ux + s2 * uy + (rnum >> 14)) & 0x3FU);
    int b = static_cast<int>((s3 * ux + s4 * uy + (rnum >> 10)) & 0x3FU);
    int c = (part_count >= 3) ? static_cast<int>((s5 * ux + s6 * uy + (rnum >> 6)) & 0x3FU) : 0;
    int d = (part_count >= 4) ? static_cast<int>((s7 * ux + s8 * uy + (rnum >> 2)) & 0x3FU) : 0;
    if (a >= b && a >= c && a >= d) return 0;
    if (b >= c && b >= d) return 1;
    if (c >= d) return 2;
    return 3;
}

} // namespace nemc::thunk::graphics::astc
