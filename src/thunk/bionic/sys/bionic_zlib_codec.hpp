// SPDX-License-Identifier: Apache-2.0
// Clean-room RFC 1950/1951/1952 streaming O(N) zlib/gzip/raw DEFLATE inflate & deflate codec.
#pragma once

#include "thunk/bionic/sys/zlib/zlib_huff.hpp"

#include <vector>

namespace nemc::thunk::bionic::zlib_detail {

enum class InflateStatus { Ok, NeedMoreInput, DataError };
enum class InflatePhase : std::uint8_t { Header, BlockHeader, StoredBlock, HuffmanSymbols, Trailer, Done };

struct StreamInflater {
    int window_bits = 15;
    bool is_gzip = false;
    bool bfinal = false;
    InflatePhase phase = InflatePhase::Header;
    std::size_t stored_rem = 0;
    BitState bs{};
    std::vector<std::uint8_t> in_buf;
    std::vector<std::uint8_t> out_buf;
    std::size_t out_pos = 0;
    std::uint32_t running_adler = 1;
    HuffTable lit_tbl{}, dist_tbl{};

    void Reset(int wbits) {
        window_bits = wbits; is_gzip = false; bfinal = false;
        phase = InflatePhase::Header; stored_rem = 0; bs = {};
        in_buf.clear(); out_buf.clear(); out_pos = 0; running_adler = 1;
    }

    [[nodiscard]] std::size_t ConsumedBytes() const noexcept {
        return bs.pos - static_cast<std::size_t>(bs.count / 8);
    }

    void Compact(bool keep_sliding_window) {
        if (bs.pos >= 131072U) {
            in_buf.erase(in_buf.begin(), in_buf.begin() + static_cast<std::ptrdiff_t>(bs.pos));
            bs.pos = 0;
        }
        if (keep_sliding_window && out_pos > 163840U) {
            const std::size_t drop = out_pos - 32768U;
            out_buf.erase(out_buf.begin(), out_buf.begin() + static_cast<std::ptrdiff_t>(drop));
            out_pos -= drop;
        }
    }

    InflateStatus ParseHeader() noexcept {
        if (window_bits < 0) { phase = InflatePhase::BlockHeader; return InflateStatus::Ok; }
        const std::uint8_t* src = in_buf.data();
        const std::size_t len = in_buf.size();
        is_gzip = (window_bits >= 16 && window_bits < 32);
        if (window_bits >= 32) {
            if (len < 2) return InflateStatus::NeedMoreInput;
            is_gzip = (src[0] == 0x1FU && src[1] == 0x8BU);
        }
        if (is_gzip) {
            if (len < 10) return InflateStatus::NeedMoreInput;
            if (src[0] != 0x1FU || src[1] != 0x8BU || src[2] != 0x08U) return InflateStatus::DataError;
            const std::uint8_t flg = src[3];
            std::size_t pos = 10;
            if (flg & 0x04U) {
                if (pos + 2 > len) return InflateStatus::NeedMoreInput;
                pos += 2U + static_cast<std::uint16_t>(src[pos] | (src[pos + 1] << 8));
            }
            if (flg & 0x08U) { while (pos < len && src[pos] != 0) ++pos; if (pos >= len) return InflateStatus::NeedMoreInput; ++pos; }
            if (flg & 0x10U) { while (pos < len && src[pos] != 0) ++pos; if (pos >= len) return InflateStatus::NeedMoreInput; ++pos; }
            if (flg & 0x02U) pos += 2;
            if (pos > len) return InflateStatus::NeedMoreInput;
            bs.pos = pos;
        } else {
            if (len < 2) return InflateStatus::NeedMoreInput;
            const std::uint16_t hdr = static_cast<std::uint16_t>((src[0] << 8) | src[1]);
            if ((src[0] & 0x0FU) != 8U || (hdr % 31U) != 0U) return InflateStatus::DataError;
            const std::size_t start = (src[1] & 0x20U) ? 6ULL : 2ULL;
            if (start > len) return InflateStatus::NeedMoreInput;
            bs.pos = start;
        }
        phase = InflatePhase::BlockHeader;
        return InflateStatus::Ok;
    }

    InflateStatus Step(std::size_t max_new_out) {
        static constexpr std::array<std::uint16_t, 29> kLenBase = {
            3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
        static constexpr std::array<std::uint8_t, 29> kLenExtra = {
            0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
        static constexpr std::array<std::uint16_t, 30> kDistBase = {
            1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
        static constexpr std::array<std::uint8_t, 30> kDistExtra = {
            0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
        static constexpr std::array<std::uint8_t, 19> kClOrder = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};

        const std::size_t limit = (max_new_out > (~std::size_t{0} - out_buf.size()))
            ? ~std::size_t{0} : (out_buf.size() + max_new_out);
        BitReader br(in_buf.data(), in_buf.size(), bs);
        while (phase != InflatePhase::Done) {
            if (phase == InflatePhase::Header) {
                const auto st = ParseHeader();
                if (st != InflateStatus::Ok) return st;
                continue;
            }
            if (phase == InflatePhase::BlockHeader) {
                const BitState cp = br.Save();
                std::uint32_t bf = 0, btype = 0;
                if (!br.ReadBits(1, bf) || !br.ReadBits(2, btype)) { br.Restore(cp); return InflateStatus::NeedMoreInput; }
                bfinal = (bf != 0);
                if (btype == 0) {
                    std::uint8_t hdr[4]{};
                    if (!br.ReadAlignedBytes(hdr, 4)) { br.Restore(cp); return InflateStatus::NeedMoreInput; }
                    const std::uint16_t len = static_cast<std::uint16_t>(hdr[0] | (hdr[1] << 8));
                    const std::uint16_t nlen = static_cast<std::uint16_t>(hdr[2] | (hdr[3] << 8));
                    if (static_cast<std::uint16_t>(~len) != nlen) return InflateStatus::DataError;
                    stored_rem = len; phase = InflatePhase::StoredBlock; continue;
                }
                if (btype == 1) {
                    const auto& fixed = GetFixedHuffTables();
                    lit_tbl = fixed.first;
                    dist_tbl = fixed.second;
                    phase = InflatePhase::HuffmanSymbols; continue;
                }
                if (btype != 2) return InflateStatus::DataError;
                std::uint32_t hlit = 0, hdist = 0, hclen = 0;
                if (!br.ReadBits(5, hlit) || !br.ReadBits(5, hdist) || !br.ReadBits(4, hclen)) { br.Restore(cp); return InflateStatus::NeedMoreInput; }
                const int nlit = static_cast<int>(hlit) + 257, ndist = static_cast<int>(hdist) + 1, ncode = static_cast<int>(hclen) + 4;
                if (nlit > 286 || ndist > 30) return InflateStatus::DataError;
                std::array<std::uint8_t, 19> cl_lens{};
                for (int i = 0; i < ncode; ++i) {
                    std::uint32_t v = 0;
                    if (!br.ReadBits(3, v)) { br.Restore(cp); return InflateStatus::NeedMoreInput; }
                    cl_lens[kClOrder[i]] = static_cast<std::uint8_t>(v);
                }
                HuffTable cl_tbl{};
                if (!cl_tbl.Build(cl_lens.data(), 19)) return InflateStatus::DataError;
                std::array<std::uint8_t, 320> lens{};
                int idx = 0, total = nlit + ndist;
                while (idx < total) {
                    int sym = 0;
                    const int d = br.DecodeSymbol(cl_tbl, sym);
                    if (d == 0) { br.Restore(cp); return InflateStatus::NeedMoreInput; }
                    if (d < 0) return InflateStatus::DataError;
                    if (sym < 16) { lens[idx++] = static_cast<std::uint8_t>(sym); continue; }
                    std::uint8_t rep_val = 0; int rep_cnt = 0; std::uint32_t extra = 0;
                    if (sym == 16) { if (idx == 0) return InflateStatus::DataError; if (!br.ReadBits(2, extra)) { br.Restore(cp); return InflateStatus::NeedMoreInput; } rep_val = lens[idx - 1]; rep_cnt = 3 + static_cast<int>(extra); }
                    else if (sym == 17) { if (!br.ReadBits(3, extra)) { br.Restore(cp); return InflateStatus::NeedMoreInput; } rep_cnt = 3 + static_cast<int>(extra); }
                    else if (sym == 18) { if (!br.ReadBits(7, extra)) { br.Restore(cp); return InflateStatus::NeedMoreInput; } rep_cnt = 11 + static_cast<int>(extra); }
                    else return InflateStatus::DataError;
                    if (idx + rep_cnt > total) return InflateStatus::DataError;
                    for (int r = 0; r < rep_cnt; ++r) lens[idx++] = rep_val;
                }
                if (!lit_tbl.Build(lens.data(), nlit) || !dist_tbl.Build(lens.data() + nlit, ndist)) return InflateStatus::DataError;
                phase = InflatePhase::HuffmanSymbols; continue;
            }
            if (phase == InflatePhase::StoredBlock) {
                if (stored_rem == 0) { phase = bfinal ? InflatePhase::Trailer : InflatePhase::BlockHeader; continue; }
                const std::size_t avail = br.AvailableAlignedBytes();
                if (avail == 0) return InflateStatus::NeedMoreInput;
                const std::size_t rem_cap = (out_buf.size() < limit) ? (limit - out_buf.size()) : 0U;
                if (rem_cap == 0) return InflateStatus::Ok;
                const std::size_t take = std::min<std::size_t>({stored_rem, avail, rem_cap});
                const std::size_t old_sz = out_buf.size();
                out_buf.resize(old_sz + take);
                (void)br.ReadAlignedBytes(out_buf.data() + old_sz, take);
                running_adler = ComputeAdler32(running_adler, out_buf.data() + old_sz, take);
                stored_rem -= take;
                if (stored_rem == 0) phase = bfinal ? InflatePhase::Trailer : InflatePhase::BlockHeader;
                if (out_buf.size() >= limit) return InflateStatus::Ok;
                continue;
            }
            if (phase == InflatePhase::HuffmanSymbols) {
                const std::size_t start_out = out_buf.size();
                std::size_t out_len = start_out;
                auto ensure_out = [&](std::size_t need) {
                    if (out_len + need > out_buf.size()) {
                        out_buf.resize(std::max<std::size_t>(out_buf.size() * 2U, out_len + need + 4096U));
                    }
                };
                auto finish_adler = [&]() {
                    out_buf.resize(out_len);
                    if (out_len > start_out) {
                        running_adler = ComputeAdler32(running_adler, out_buf.data() + start_out, out_len - start_out);
                    }
                };
                // Fast tight inner loop while >= 8 raw input bytes remain (guaranteed no NeedMoreInput).
                while (out_len < limit && br.HasFastBytes()) {
                    ensure_out(258U);
                    std::uint8_t* base = out_buf.data();
                    const std::size_t fast_cap = std::min<std::size_t>(limit, out_buf.size() - 258U);
                    while (out_len < fast_cap && br.HasFastBytes()) {
                        int sym = 0;
                        const int d = br.DecodeSymbol(lit_tbl, sym);
                        if (d <= 0) { finish_adler(); return InflateStatus::DataError; }
                        if (sym < 256) { base[out_len++] = static_cast<std::uint8_t>(sym); continue; }
                        if (sym == 256) { finish_adler(); phase = bfinal ? InflatePhase::Trailer : InflatePhase::BlockHeader; goto huff_done; }
                        const int li = sym - 257;
                        if (li < 0 || li >= 29) { finish_adler(); return InflateStatus::DataError; }
                        const std::size_t length = kLenBase[li] + br.ReadBitsFast(kLenExtra[li]);
                        int dsym = 0;
                        const int dd = br.DecodeSymbol(dist_tbl, dsym);
                        if (dd <= 0 || dsym < 0 || dsym >= 30) { finish_adler(); return InflateStatus::DataError; }
                        const std::size_t dist = kDistBase[dsym] + br.ReadBitsFast(kDistExtra[dsym]);
                        if (dist == 0 || dist > out_len) { finish_adler(); return InflateStatus::DataError; }
                        std::uint8_t* dst = base + out_len;
                        CopyMatchFast(dst, dst - dist, dist, length);
                        out_len += length;
                    }
                }
                // Checkpointed tail loop for the final < 8 bytes of input buffer.
                while (out_len < limit) {
                    const BitState cp = br.Save();
                    int sym = 0;
                    const int d = br.DecodeSymbol(lit_tbl, sym);
                    if (d == 0) { br.Restore(cp); finish_adler(); return InflateStatus::NeedMoreInput; }
                    if (d < 0) { finish_adler(); return InflateStatus::DataError; }
                    if (sym < 256) {
                        ensure_out(1U);
                        out_buf[out_len++] = static_cast<std::uint8_t>(sym);
                        continue;
                    }
                    if (sym == 256) { finish_adler(); phase = bfinal ? InflatePhase::Trailer : InflatePhase::BlockHeader; break; }
                    const int li = sym - 257;
                    if (li < 0 || li >= 29) { finish_adler(); return InflateStatus::DataError; }
                    std::uint32_t extra = 0, dextra = 0;
                    if (!br.ReadBits(kLenExtra[li], extra)) { br.Restore(cp); finish_adler(); return InflateStatus::NeedMoreInput; }
                    const std::size_t length = kLenBase[li] + extra;
                    int dsym = 0;
                    const int dd = br.DecodeSymbol(dist_tbl, dsym);
                    if (dd == 0) { br.Restore(cp); finish_adler(); return InflateStatus::NeedMoreInput; }
                    if (dd < 0 || dsym < 0 || dsym >= 30) { finish_adler(); return InflateStatus::DataError; }
                    if (!br.ReadBits(kDistExtra[dsym], dextra)) { br.Restore(cp); finish_adler(); return InflateStatus::NeedMoreInput; }
                    const std::size_t dist = kDistBase[dsym] + dextra;
                    if (dist == 0 || dist > out_len) { finish_adler(); return InflateStatus::DataError; }
                    ensure_out(length);
                    std::uint8_t* dst = out_buf.data() + out_len;
                    CopyMatchFast(dst, dst - dist, dist, length);
                    out_len += length;
                }
            huff_done:
                if (phase == InflatePhase::HuffmanSymbols) { finish_adler(); return InflateStatus::Ok; }
                continue;
            }
            if (phase == InflatePhase::Trailer) {
                br.AlignByte();
                const std::size_t need = (window_bits < 0) ? 0U : (is_gzip ? 8U : 4U);
                if (br.AvailableAlignedBytes() < need) return InflateStatus::NeedMoreInput;
                if (need > 0) (void)br.ReadAlignedBytes(nullptr, need);
                phase = InflatePhase::Done;
                return InflateStatus::Ok;
            }
        }
        return InflateStatus::Ok;
    }
};

inline void DeflateRawStored(const std::uint8_t* src, std::size_t len, std::vector<std::uint8_t>& out) {
    std::size_t pos = 0;
    do {
        const std::size_t chunk = std::min<std::size_t>(len - pos, 65535ULL);
        out.push_back((pos + chunk >= len) ? 0x01U : 0x00U);
        const std::uint16_t l = static_cast<std::uint16_t>(chunk), nl = static_cast<std::uint16_t>(~l);
        out.push_back(static_cast<std::uint8_t>(l & 0xFFU)); out.push_back(static_cast<std::uint8_t>(l >> 8));
        out.push_back(static_cast<std::uint8_t>(nl & 0xFFU)); out.push_back(static_cast<std::uint8_t>(nl >> 8));
        if (chunk > 0) out.insert(out.end(), src + pos, src + pos + chunk);
        pos += chunk;
    } while (pos < len);
}

inline void WrapDeflateFramed(int window_bits, const std::uint8_t* src, std::size_t len, std::vector<std::uint8_t>& out) {
    out.clear();
    if (window_bits < 0) { DeflateRawStored(src, len, out); return; }
    if (window_bits >= 16) {
        static constexpr std::uint8_t kGzipHdr[10] = {0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03};
        out.insert(out.end(), kGzipHdr, kGzipHdr + 10);
        DeflateRawStored(src, len, out);
        const std::uint32_t crc = ComputeCrc32(0, src, len), isize = static_cast<std::uint32_t>(len & 0xFFFFFFFFU);
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>((crc >> (i * 8)) & 0xFFU));
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>((isize >> (i * 8)) & 0xFFU));
        return;
    }
    out.push_back(0x78U); out.push_back(0x01U);
    DeflateRawStored(src, len, out);
    const std::uint32_t adler = ComputeAdler32(1, src, len);
    for (int i = 3; i >= 0; --i) out.push_back(static_cast<std::uint8_t>((adler >> (i * 8)) & 0xFFU));
}

inline InflateStatus UnwrapAndInflate(int window_bits, const std::uint8_t* src, std::size_t len,
                                      std::vector<std::uint8_t>& out, std::size_t& total_consumed) {
    StreamInflater inf;
    inf.Reset(window_bits);
    if (src && len > 0) inf.in_buf.assign(src, src + len);
    const auto st = inf.Step(~std::size_t{0});
    if (st != InflateStatus::Ok || inf.phase != InflatePhase::Done) {
        return (st == InflateStatus::DataError) ? InflateStatus::DataError : InflateStatus::NeedMoreInput;
    }
    total_consumed = inf.ConsumedBytes();
    out = std::move(inf.out_buf);
    return InflateStatus::Ok;
}

} // namespace nemc::thunk::bionic::zlib_detail
