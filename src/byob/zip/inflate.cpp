// SPDX-License-Identifier: Apache-2.0
// Clean-room RFC 1951 raw DEFLATE decompressor with 11-bit Huffman LUT & raw-pointer fast loop.
#include "byob/zip/inflate.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <initializer_list>
#include <utility>

namespace nemc::byob::detail {

namespace {

template <int FastBits>
struct HuffmanTable {
    static constexpr int kMaxBits  = 15;
    static constexpr int kFastBits = FastBits;
    static constexpr int kFastSize = 1 << FastBits;
    static constexpr int kFastMask = kFastSize - 1;
    static constexpr int kMaxSyms  = 320;

    std::array<std::uint16_t, kMaxBits + 1> count{};
    std::array<std::uint16_t, kMaxSyms> symbols{};
    std::array<std::uint16_t, kFastSize> fast_lut{}; // low 4 bits = length (1..FastBits), high 12 bits = sym

    static std::uint32_t ReverseBits(std::uint32_t code, int len) noexcept {
        std::uint32_t rev = 0;
        for (int i = 0; i < len; ++i) { rev = (rev << 1) | (code & 1U); code >>= 1; }
        return rev;
    }

    bool Build(const std::uint8_t* lengths, int num_syms) noexcept {
        if (num_syms <= 0 || num_syms > kMaxSyms) return false;
        count.fill(0);
        fast_lut.fill(0);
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
        std::array<std::uint32_t, kMaxBits + 1> next_code{};
        std::uint32_t code = 0;
        for (int len = 1; len <= kMaxBits; ++len) {
            if (len < kMaxBits) offs[len + 1] = static_cast<std::uint16_t>(offs[len] + count[len]);
            if (len > 1) code = (code + count[len - 1]) << 1;
            next_code[len] = code;
        }
        for (int sym = 0; sym < num_syms; ++sym) {
            const int len = lengths[sym];
            if (len == 0) continue;
            symbols[offs[len]++] = static_cast<std::uint16_t>(sym);
            const std::uint32_t c = next_code[len]++;
            if (len <= kFastBits) {
                const std::uint32_t rev = ReverseBits(c, len);
                const std::uint32_t step = 1U << len;
                const std::uint16_t entry = static_cast<std::uint16_t>((sym << 4) | len);
                for (std::uint32_t slot = rev; slot < kFastSize; slot += step) fast_lut[slot] = entry;
            }
        }
        return true;
    }
};

using MainHuffTable = HuffmanTable<11>;
using CodeLenHuffTable = HuffmanTable<7>;

class BitReader {
public:
    BitReader(const std::uint8_t* data, std::size_t size) noexcept : data_(data), size_(size) {}

    [[nodiscard]] bool HasFastBytes() const noexcept { return pos_ + 8U <= size_; }
    [[nodiscard]] int BitCount() const noexcept { return bit_count_; }

    void RefillFast() noexcept {
        if (bit_count_ <= 55 && pos_ + 8U <= size_) {
            std::uint64_t w = 0;
            std::memcpy(&w, data_ + pos_, 8);
            const int bytes = (63 - bit_count_) >> 3;
            const int bits = bytes << 3;
            bit_buf_ |= (w & ((1ULL << bits) - 1ULL)) << bit_count_;
            pos_ += static_cast<std::size_t>(bytes);
            bit_count_ += bits;
            return;
        }
        while (bit_count_ <= 55 && pos_ < size_) {
            bit_buf_ |= static_cast<std::uint64_t>(data_[pos_++]) << bit_count_;
            bit_count_ += 8;
        }
    }

    bool ReadBits(int n, std::uint32_t& out) noexcept {
        if (n == 0) { out = 0; return true; }
        if (bit_count_ < n) { RefillFast(); if (bit_count_ < n) return false; }
        out = static_cast<std::uint32_t>(bit_buf_ & ((1ULL << n) - 1ULL));
        bit_buf_ >>= n;
        bit_count_ -= n;
        return true;
    }

    // Precondition: bit_count_ >= n (guaranteed in fast loop after refill).
    [[nodiscard]] std::uint32_t ReadBitsFast(int n) noexcept {
        if (n == 0) return 0U;
        const std::uint32_t out = static_cast<std::uint32_t>(bit_buf_ & ((1ULL << n) - 1ULL));
        bit_buf_ >>= n;
        bit_count_ -= n;
        return out;
    }

    void AlignToByte() noexcept {
        const int discard = bit_count_ & 7;
        bit_buf_ >>= discard;
        bit_count_ -= discard;
    }

    bool ReadAlignedBytes(std::uint8_t* dst, std::size_t n) noexcept {
        AlignToByte();
        const std::size_t from_buf = std::min(n, static_cast<std::size_t>(bit_count_ >> 3));
        const std::size_t from_src = n - from_buf;
        if (from_src > size_ - pos_) return false;
        for (std::size_t i = 0; i < from_buf; ++i) {
            *dst++ = static_cast<std::uint8_t>(bit_buf_ & 0xFFU);
            bit_buf_ >>= 8; bit_count_ -= 8;
        }
        if (from_src > 0) { std::memcpy(dst, data_ + pos_, from_src); pos_ += from_src; }
        return true;
    }

    // Precondition: bit_count_ >= 15 (guaranteed in fast tight inner loop).
    template <int FastBits>
    [[nodiscard]] bool DecodeSymbolFast(const HuffmanTable<FastBits>& table, int& out_sym) noexcept {
        const std::uint16_t entry = table.fast_lut[bit_buf_ & HuffmanTable<FastBits>::kFastMask];
        const int flen = entry & 0xF;
        if (flen != 0) { bit_buf_ >>= flen; bit_count_ -= flen; out_sym = entry >> 4; return true; }
        int code = 0, first = 0, index = 0;
        for (int len = 1; len <= HuffmanTable<FastBits>::kMaxBits; ++len) {
            code |= static_cast<int>(bit_buf_ & 1ULL);
            bit_buf_ >>= 1; --bit_count_;
            const int cnt = table.count[len];
            if (code - cnt < first) { out_sym = table.symbols[index + (code - first)]; return true; }
            index += cnt; first = (first + cnt) << 1; code <<= 1;
        }
        return false;
    }

    template <int FastBits>
    [[nodiscard]] bool DecodeSymbol(const HuffmanTable<FastBits>& table, int& out_sym) noexcept {
        if (bit_count_ < HuffmanTable<FastBits>::kFastBits) RefillFast();
        const std::uint16_t entry = table.fast_lut[bit_buf_ & HuffmanTable<FastBits>::kFastMask];
        const int flen = entry & 0xF;
        if (flen != 0 && bit_count_ >= flen) {
            bit_buf_ >>= flen; bit_count_ -= flen; out_sym = entry >> 4; return true;
        }
        int code = 0, first = 0, index = 0;
        for (int len = 1; len <= HuffmanTable<FastBits>::kMaxBits; ++len) {
            std::uint32_t bit = 0;
            if (!ReadBits(1, bit)) return false;
            code |= static_cast<int>(bit);
            const int cnt = table.count[len];
            if (code - cnt < first) { out_sym = table.symbols[index + (code - first)]; return true; }
            index += cnt; first = (first + cnt) << 1; code <<= 1;
        }
        return false;
    }

private:
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t pos_ = 0;
    std::uint64_t bit_buf_ = 0;
    int bit_count_ = 0;
};

const std::pair<MainHuffTable, MainHuffTable>& GetFixedHuffmanTables() noexcept {
    static const auto kTables = []() {
        std::pair<MainHuffTable, MainHuffTable> p{};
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
    if (dist >= 8) { for (; k + 8 <= len; k += 8) std::memcpy(dst + k, src + k, 8); }
    for (; k < len; ++k) dst[k] = src[k];
}

const char* ParseDynamicTables(BitReader& br, MainHuffTable& dyn_lit, MainHuffTable& dyn_dist) noexcept {
    static constexpr std::array<std::uint8_t, 19> kCodeLenOrder = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    std::uint32_t hlit = 0, hdist = 0, hclen = 0;
    if (!br.ReadBits(5, hlit) || !br.ReadBits(5, hdist) || !br.ReadBits(4, hclen)) {
        return "deflate: truncated dynamic header";
    }
    const int nlit = static_cast<int>(hlit) + 257;
    const int ndist = static_cast<int>(hdist) + 1;
    const int ncode = static_cast<int>(hclen) + 4;
    if (nlit > 286 || ndist > 30) return "deflate: invalid dynamic symbol counts";

    std::array<std::uint8_t, 19> cl_lens{};
    for (int i = 0; i < ncode; ++i) {
        std::uint32_t v = 0;
        if (!br.ReadBits(3, v)) return "deflate: truncated code-length table";
        cl_lens[kCodeLenOrder[i]] = static_cast<std::uint8_t>(v);
    }
    CodeLenHuffTable cl_tbl{};
    if (!cl_tbl.Build(cl_lens.data(), 19)) return "deflate: invalid code-length Huffman tree";

    std::array<std::uint8_t, 320> lens{};
    int idx = 0;
    const int total = nlit + ndist;
    while (idx < total) {
        int sym = 0;
        if (!br.DecodeSymbol(cl_tbl, sym)) return "deflate: failed decoding length symbol";
        if (sym < 16) { lens[idx++] = static_cast<std::uint8_t>(sym); continue; }
        std::uint8_t rep_val = 0;
        int rep_cnt = 0;
        std::uint32_t extra = 0;
        if (sym == 16) {
            if (idx == 0 || !br.ReadBits(2, extra)) return "deflate: invalid repeat-prev";
            rep_val = lens[idx - 1];
            rep_cnt = 3 + static_cast<int>(extra);
        } else if (sym == 17) {
            if (!br.ReadBits(3, extra)) return "deflate: invalid repeat-zero-3";
            rep_cnt = 3 + static_cast<int>(extra);
        } else if (sym == 18) {
            if (!br.ReadBits(7, extra)) return "deflate: invalid repeat-zero-7";
            rep_cnt = 11 + static_cast<int>(extra);
        } else {
            return "deflate: bad code-length symbol";
        }
        if (idx + rep_cnt > total) return "deflate: code-length overflow";
        for (int r = 0; r < rep_cnt; ++r) lens[idx++] = rep_val;
    }
    if (!dyn_lit.Build(lens.data(), nlit) || !dyn_dist.Build(lens.data() + nlit, ndist)) {
        return "deflate: invalid dynamic Huffman trees";
    }
    return nullptr;
}

} // namespace

Result<std::vector<std::uint8_t>> InflateRaw(
    const std::uint8_t* src,
    std::size_t src_size,
    std::size_t expected_out_size) {
    if (src_size > 0 && !src) return Result<std::vector<std::uint8_t>>::Err("deflate: null input buffer");

    static constexpr std::array<std::uint16_t, 29> kLenBase = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static constexpr std::array<std::uint8_t, 29> kLenExtra = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static constexpr std::array<std::uint16_t, 30> kDistBase = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static constexpr std::array<std::uint8_t, 30> kDistExtra = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    constexpr std::size_t kMaxPrealloc = 64ULL * 1024 * 1024;
    const std::size_t ratio_cap = std::max<std::size_t>(
        (src_size <= (~std::size_t{0} / 32U)) ? (src_size * 32U) : kMaxPrealloc, 256ULL * 1024ULL);
    const std::size_t init_sz = (expected_out_size > 0)
        ? (std::min<std::size_t>({expected_out_size, kMaxPrealloc, ratio_cap}) + 512U)
        : 4096U;
    std::vector<std::uint8_t> out(init_sz);
    std::size_t out_len = 0;

    auto ensure_out = [&](std::size_t need) -> bool {
        if (need <= out.size() - out_len) return true;
        if (out_len > (~std::size_t{0} - need - 4096U)) return false;
        const std::size_t min_sz = out_len + need + 4096U;
        const std::size_t doubled = (out.size() <= (~std::size_t{0} / 2U)) ? (out.size() * 2U) : min_sz;
        out.resize(std::max<std::size_t>(doubled, min_sz));
        return true;
    };

    BitReader br(src, src_size);
    std::uint32_t bfinal = 0;
    while (!bfinal) {
        std::uint32_t btype = 0;
        if (!br.ReadBits(1, bfinal) || !br.ReadBits(2, btype)) {
            return Result<std::vector<std::uint8_t>>::Err("deflate: unexpected EOF in block header");
        }
        if (btype == 0) {
            std::uint8_t hdr[4]{};
            if (!br.ReadAlignedBytes(hdr, 4)) return Result<std::vector<std::uint8_t>>::Err("deflate: truncated stored block header");
            const std::uint16_t len  = static_cast<std::uint16_t>(hdr[0] | (hdr[1] << 8));
            const std::uint16_t nlen = static_cast<std::uint16_t>(hdr[2] | (hdr[3] << 8));
            if (static_cast<std::uint16_t>(~len) != nlen) return Result<std::vector<std::uint8_t>>::Err("deflate: stored block length mismatch");
            if (len > 0) {
                if (!ensure_out(len)) return Result<std::vector<std::uint8_t>>::Err("deflate: output buffer overflow");
                if (!br.ReadAlignedBytes(out.data() + out_len, len)) return Result<std::vector<std::uint8_t>>::Err("deflate: truncated stored block payload");
                out_len += len;
            }
            continue;
        }
        if (btype != 1 && btype != 2) return Result<std::vector<std::uint8_t>>::Err("deflate: invalid block type 3");

        MainHuffTable dyn_lit{}, dyn_dist{};
        const MainHuffTable* lit_tbl = nullptr;
        const MainHuffTable* dist_tbl = nullptr;
        if (btype == 1) {
            const auto& fixed = GetFixedHuffmanTables();
            lit_tbl = &fixed.first;
            dist_tbl = &fixed.second;
        } else {
            if (const char* err = ParseDynamicTables(br, dyn_lit, dyn_dist)) {
                return Result<std::vector<std::uint8_t>>::Err(err);
            }
            lit_tbl = &dyn_lit;
            dist_tbl = &dyn_dist;
        }

        // Fast raw-pointer tight inner loop while >= 48 buffered bits or >= 8 input bytes remain.
        bool block_done = false;
        while (!block_done && (br.BitCount() >= 48 || br.HasFastBytes())) {
            if (!ensure_out(259U)) return Result<std::vector<std::uint8_t>>::Err("deflate: output buffer overflow");
            std::uint8_t* base = out.data();
            const std::size_t fast_cap = out.size() - 258U;
            while (out_len < fast_cap) {
                if (br.BitCount() < 48) {
                    if (!br.HasFastBytes()) break;
                    br.RefillFast();
                }
                int sym = 0;
                if (!br.DecodeSymbolFast(*lit_tbl, sym)) return Result<std::vector<std::uint8_t>>::Err("deflate: literal/length decode failed");
                if (sym < 256) { base[out_len++] = static_cast<std::uint8_t>(sym); continue; }
                if (sym == 256) { block_done = true; break; }
                const int len_idx = sym - 257;
                if (len_idx < 0 || len_idx >= 29) return Result<std::vector<std::uint8_t>>::Err("deflate: invalid length symbol");
                const std::size_t length = kLenBase[len_idx] + br.ReadBitsFast(kLenExtra[len_idx]);
                int dsym = 0;
                if (!br.DecodeSymbolFast(*dist_tbl, dsym) || dsym < 0 || dsym >= 30) {
                    return Result<std::vector<std::uint8_t>>::Err("deflate: invalid distance symbol");
                }
                const std::size_t dist = kDistBase[dsym] + br.ReadBitsFast(kDistExtra[dsym]);
                if (dist == 0 || dist > out_len) return Result<std::vector<std::uint8_t>>::Err("deflate: distance beyond window");
                std::uint8_t* dst = base + out_len;
                CopyMatchFast(dst, dst - dist, dist, length);
                out_len += length;
            }
        }

        // Strict bounds-checked tail loop for the final < 8 bytes of input.
        while (!block_done) {
            int sym = 0;
            if (!br.DecodeSymbol(*lit_tbl, sym)) return Result<std::vector<std::uint8_t>>::Err("deflate: literal/length decode failed");
            if (sym < 256) {
                if (!ensure_out(1U)) return Result<std::vector<std::uint8_t>>::Err("deflate: output buffer overflow");
                out[out_len++] = static_cast<std::uint8_t>(sym);
                continue;
            }
            if (sym == 256) break;
            const int len_idx = sym - 257;
            if (len_idx < 0 || len_idx >= 29) return Result<std::vector<std::uint8_t>>::Err("deflate: invalid length symbol");
            std::uint32_t extra = 0, dextra = 0;
            if (!br.ReadBits(kLenExtra[len_idx], extra)) return Result<std::vector<std::uint8_t>>::Err("deflate: truncated length extra");
            const std::size_t length = kLenBase[len_idx] + extra;
            int dsym = 0;
            if (!br.DecodeSymbol(*dist_tbl, dsym) || dsym < 0 || dsym >= 30) {
                return Result<std::vector<std::uint8_t>>::Err("deflate: invalid distance symbol");
            }
            if (!br.ReadBits(kDistExtra[dsym], dextra)) return Result<std::vector<std::uint8_t>>::Err("deflate: truncated dist extra");
            const std::size_t dist = kDistBase[dsym] + dextra;
            if (dist == 0 || dist > out_len) return Result<std::vector<std::uint8_t>>::Err("deflate: distance beyond window");
            if (!ensure_out(length)) return Result<std::vector<std::uint8_t>>::Err("deflate: output buffer overflow");
            std::uint8_t* dst = out.data() + out_len;
            CopyMatchFast(dst, dst - dist, dist, length);
            out_len += length;
        }
    }

    out.resize(out_len);
    return Result<std::vector<std::uint8_t>>::Ok(std::move(out));
}

} // namespace nemc::byob::detail
