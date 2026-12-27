// SPDX-License-Identifier: Apache-2.0
// Clean-room Khronos ASTC LDR 2D/3D texture decoder (all 14 block footprints, RGBA + sRGB8_A8).
#pragma once

#include "thunk/graphics/astc/astc_bise.hpp"
#include "thunk/graphics/astc/astc_cache.hpp"
#include "thunk/graphics/astc/astc_cem.hpp"
#include "thunk/graphics/spike_counters.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

namespace nemc::thunk::graphics::astc {

inline constexpr std::uint32_t kGlAstcRgbaFirst = 0x93B0U;
inline constexpr std::uint32_t kGlAstcRgbaLast  = 0x93BDU;
inline constexpr std::uint32_t kGlAstcSrgbFirst = 0x93D0U;
inline constexpr std::uint32_t kGlAstcSrgbLast  = 0x93DDU;

inline bool IsAstcCompressedFormat(std::uint32_t fmt) noexcept {
    return (fmt >= kGlAstcRgbaFirst && fmt <= kGlAstcRgbaLast) ||
           (fmt >= kGlAstcSrgbFirst && fmt <= kGlAstcSrgbLast);
}

inline bool IsAstcSrgbFormat(std::uint32_t fmt) noexcept {
    return fmt >= kGlAstcSrgbFirst && fmt <= kGlAstcSrgbLast;
}

inline bool GetAstcBlockDims(std::uint32_t fmt, int& bw, int& bh) noexcept {
    static constexpr int kDims[14][2] = {
        {4, 4},  {5, 4},  {5, 5},  {6, 5},  {6, 6},  {8, 5},  {8, 6},
        {8, 8},  {10, 5}, {10, 6}, {10, 8}, {10, 10}, {12, 10}, {12, 12},
    };
    int idx = -1;
    if (fmt >= kGlAstcRgbaFirst && fmt <= kGlAstcRgbaLast) idx = static_cast<int>(fmt - kGlAstcRgbaFirst);
    else if (fmt >= kGlAstcSrgbFirst && fmt <= kGlAstcSrgbLast) idx = static_cast<int>(fmt - kGlAstcSrgbFirst);
    if (idx < 0) return false;
    bw = kDims[idx][0];
    bh = kDims[idx][1];
    return true;
}

inline void FillErrorBlock(std::uint8_t out_rgba[144][4], int count) noexcept {
    for (int i = 0; i < count; ++i) {
        out_rgba[i][0] = 255; out_rgba[i][1] = 0; out_rgba[i][2] = 255; out_rgba[i][3] = 255;
    }
}

inline void DecodeAstcBlock2D(const std::uint8_t* blk, int bw, int bh,
                              std::uint8_t out_rgba[144][4]) noexcept {
    std::uint64_t lo = 0, hi = 0;
    std::memcpy(&lo, blk, 8);
    std::memcpy(&hi, blk + 8, 8);

    const std::uint32_t mode_bits = static_cast<std::uint32_t>(lo & 0x7FFU);
    const AstcBlockMode bm = DecodeBlockMode2D(mode_bits);
    const int texels = bw * bh;
    if (!bm.valid) { FillErrorBlock(out_rgba, texels); return; }

    // Void-extent (constant-color) block (Khronos §C.2.23).
    if (bm.void_extent) {
        if ((lo & (1ULL << 9)) != 0ULL) { FillErrorBlock(out_rgba, texels); return; } // HDR void-extent
        const std::uint8_t r = static_cast<std::uint8_t>((hi >> 8) & 0xFFU);
        const std::uint8_t g = static_cast<std::uint8_t>((hi >> 24) & 0xFFU);
        const std::uint8_t b = static_cast<std::uint8_t>((hi >> 40) & 0xFFU);
        const std::uint8_t a = static_cast<std::uint8_t>((hi >> 56) & 0xFFU);
        for (int i = 0; i < texels; ++i) {
            out_rgba[i][0] = r; out_rgba[i][1] = g; out_rgba[i][2] = b; out_rgba[i][3] = a;
        }
        return;
    }

    if (bm.grid_w > bw || bm.grid_h > bh) { FillErrorBlock(out_rgba, texels); return; }

    const int part_count = static_cast<int>((lo >> 11) & 3U) + 1;
    if (part_count == 4 && bm.dual_plane) { FillErrorBlock(out_rgba, texels); return; }

    const int weight_count = bm.grid_w * bm.grid_h * (bm.dual_plane ? 2 : 1);
    if (weight_count > 64) { FillErrorBlock(out_rgba, texels); return; }
    const int weight_bits = BiseBitCount(weight_count, bm.weight_range);
    if (weight_bits < 24 || weight_bits > 96) { FillErrorBlock(out_rgba, texels); return; }

    int seed = 0;
    int cems[4]{};
    int color_start_bit = 17;
    int extra_config_bits = 0;

    if (part_count == 1) {
        cems[0] = static_cast<int>((lo >> 13) & 0xFU);
        color_start_bit = 17;
    } else {
        seed = static_cast<int>((lo >> 13) & 0x3FFU);
        const std::uint32_t cem_base = static_cast<std::uint32_t>((lo >> 23) & 0x3FU);
        if ((cem_base & 3U) == 0U) {
            const int shared = static_cast<int>(cem_base >> 2);
            for (int p = 0; p < part_count; ++p) cems[p] = shared;
            color_start_bit = 29;
        } else {
            const int base_class = static_cast<int>(cem_base & 3U) - 1;
            extra_config_bits = 3 * part_count - 4;
            const int cfg_pos = 128 - weight_bits - extra_config_bits;
            const std::uint32_t cfg = GetBits128(lo, hi, cfg_pos, extra_config_bits);
            const std::uint32_t combined = (cfg << 4) | (cem_base >> 2);
            int cbits[4]{}, mvals[4]{};
            for (int p = 0; p < part_count; ++p) cbits[p] = static_cast<int>((combined >> p) & 1U);
            for (int p = 0; p < part_count; ++p) mvals[p] = static_cast<int>((combined >> (part_count + p * 2)) & 3U);
            for (int p = 0; p < part_count; ++p) cems[p] = ((base_class + cbits[p]) << 2) | mvals[p];
            color_start_bit = 29;
        }
    }

    int ccs = 0;
    const int ccs_bits = bm.dual_plane ? 2 : 0;
    if (bm.dual_plane) {
        ccs = static_cast<int>(GetBits128(lo, hi, 128 - weight_bits - extra_config_bits - 2, 2));
    }

    int total_color_vals = 0;
    for (int p = 0; p < part_count; ++p) total_color_vals += CemValueCount(cems[p]);
    if (total_color_vals > 18) { FillErrorBlock(out_rgba, texels); return; }

    const int color_avail_bits = 128 - weight_bits - ccs_bits - extra_config_bits - color_start_bit;
    if (color_avail_bits <= 0) { FillErrorBlock(out_rgba, texels); return; }
    const int color_range = FindColorRangeForBits(total_color_vals, color_avail_bits);
    if (color_range < 4) { FillErrorBlock(out_rgba, texels); return; }

    std::uint8_t color_q[18]{};
    DecodeBise(lo, hi, color_start_bit, total_color_vals, color_range, color_q);
    for (int i = 0; i < total_color_vals; ++i) color_q[i] = UnquantizeColor(color_q[i], color_range);

    std::uint8_t ep0[4][4]{}, ep1[4][4]{};
    int coff = 0;
    for (int p = 0; p < part_count; ++p) {
        DecodeColorEndpointsLdr(cems[p], color_q + coff, ep0[p], ep1[p]);
        coff += CemValueCount(cems[p]);
    }

    // Decode reversed-bit-order weight stream from bit 127 downwards.
    const std::uint64_t w_lo = ReverseBits64(hi);
    const std::uint64_t w_hi = ReverseBits64(lo);
    std::uint8_t weights[64]{};
    DecodeBise(w_lo, w_hi, 0, weight_count, bm.weight_range, weights);
    for (int i = 0; i < weight_count; ++i) weights[i] = UnquantizeWeight(weights[i], bm.weight_range);

    // Bilinear weight infill (Khronos §C.2.18) and texel color interpolation.
    const int Ds = (1024 + bw / 2) / (bw - 1);
    const int Dt = (1024 + bh / 2) / (bh - 1);
    const int stride = bm.dual_plane ? 2 : 1;
    const bool small_block = (texels < 31);
    const bool direct_grid = (bm.grid_w == bw && bm.grid_h == bh);

    for (int y = 0; y < bh; ++y) {
        int js = 0, jt = 0, ft = 0;
        if (!direct_grid) {
            const int ct = Dt * y;
            const int gt = (ct * (bm.grid_h - 1) + 32) >> 6;
            jt = gt >> 4;
            ft = gt & 15;
        }
        for (int x = 0; x < bw; ++x) {
            int w0 = 0, w1 = 0;
            if (direct_grid) {
                const int idx = (y * bm.grid_w + x) * stride;
                w0 = weights[idx];
                w1 = bm.dual_plane ? weights[idx + 1] : w0;
            } else {
                const int cs = Ds * x;
                const int gs = (cs * (bm.grid_w - 1) + 32) >> 6;
                js = gs >> 4;
                const int fs = gs & 15;
                const int w11 = (fs * ft + 8) >> 4;
                const int w10 = ft - w11;
                const int w01 = fs - w11;
                const int w00 = 16 - fs - ft + w11;
                const int v0 = jt * bm.grid_w + js;
                const int v1 = v0 + (js + 1 < bm.grid_w ? 1 : 0);
                const int v2 = v0 + (jt + 1 < bm.grid_h ? bm.grid_w : 0);
                const int v3 = v2 + (js + 1 < bm.grid_w ? 1 : 0);
                w0 = (weights[v0 * stride] * w00 + weights[v1 * stride] * w01 +
                      weights[v2 * stride] * w10 + weights[v3 * stride] * w11 + 8) >> 4;
                if (bm.dual_plane) {
                    w1 = (weights[v0 * stride + 1] * w00 + weights[v1 * stride + 1] * w01 +
                          weights[v2 * stride + 1] * w10 + weights[v3 * stride + 1] * w11 + 8) >> 4;
                } else {
                    w1 = w0;
                }
            }
            const int part = SelectPartition2D(seed, x, y, small_block, part_count);
            auto* dst = out_rgba[y * bw + x];
            for (int ch = 0; ch < 4; ++ch) {
                const int w = (bm.dual_plane && ch == ccs) ? w1 : w0;
                dst[ch] = static_cast<std::uint8_t>((ep0[part][ch] * (64 - w) + ep1[part][ch] * w + 32) >> 6);
            }
        }
    }
}

inline void DecodeAstcBlockRows(const std::uint8_t* src, int bw, int bh,
                                std::size_t w, std::size_t h, std::size_t bx_cnt,
                                std::size_t row_begin, std::size_t row_end,
                                std::uint8_t* dst_rgba) noexcept {
    std::uint8_t block_px[144][4]{};
    const std::size_t sbw = static_cast<std::size_t>(bw);
    const std::size_t sbh = static_cast<std::size_t>(bh);
    for (std::size_t by = row_begin; by < row_end; ++by) {
        const std::size_t dy_base = by * sbh;
        const std::size_t max_py = std::min<std::size_t>(sbh, h - dy_base);
        for (std::size_t bx = 0; bx < bx_cnt; ++bx) {
            DecodeAstcBlock2D(src + (by * bx_cnt + bx) * 16ULL, bw, bh, block_px);
            const std::size_t dx_base = bx * sbw;
            const std::size_t copy_px = std::min<std::size_t>(sbw, w - dx_base);
            for (std::size_t py = 0; py < max_py; ++py) {
                const std::size_t dst_off = ((dy_base + py) * w + dx_base) * 4ULL;
                std::memcpy(dst_rgba + dst_off, block_px[py * sbw], copy_px * 4ULL);
            }
        }
    }
}

inline std::shared_ptr<const std::vector<std::uint8_t>> DecodeAstcToRgba8Cached(
    std::uint32_t ifmt, std::int32_t w, std::int32_t h,
    const void* data, std::int32_t image_size, bool prefer_bc7_async = false) {
    int bw = 0, bh = 0;
    if (!data || w <= 0 || h <= 0 || image_size <= 0 || !GetAstcBlockDims(ifmt, bw, bh)) return nullptr;
    const std::size_t sw = static_cast<std::size_t>(w);
    const std::size_t sh = static_cast<std::size_t>(h);
    const std::size_t bx_cnt = (sw + static_cast<std::size_t>(bw) - 1ULL) / static_cast<std::size_t>(bw);
    const std::size_t by_cnt = (sh + static_cast<std::size_t>(bh) - 1ULL) / static_cast<std::size_t>(bh);
    if (static_cast<std::size_t>(image_size) < bx_cnt * by_cnt * 16ULL) return nullptr;

    const auto* src = static_cast<const std::uint8_t*>(data);
    auto& rt = GlobalAstcRuntime();
    const AstcCacheKey key = MakeAstcCacheKey(ifmt, w, h, src, image_size);
    const std::uint32_t rgba_gl_fmt = IsAstcSrgbFormat(ifmt) ? 0x8C43U : 0x8058U;
    const std::uint32_t bc7_gl_fmt = IsAstcSrgbFormat(ifmt) ? kGlCompressedSrgbAlphaBptcUnorm : kGlCompressedRgbaBptcUnorm;

    if (auto hit = rt.cache.Get(key)) return hit;
    if (auto disk_hit = rt.disk_cache.Load(key.hash1, key.hash2, ifmt, w, h, image_size)) {
        rt.cache.Put(key, disk_hit, rgba_gl_fmt, false);
        if (prefer_bc7_async) {
            rt.disk_cache.StoreBc7Async(key.hash1, key.hash2, ifmt, w, h, image_size, disk_hit, bc7_gl_fmt,
                [&rt, key](std::vector<std::uint8_t>&& bc7, std::uint32_t gl_fmt) {
                    rt.cache.Put(key, std::make_shared<std::vector<std::uint8_t>>(std::move(bc7)), gl_fmt, true);
                });
        }
        return disk_hit;
    }

    auto buf = std::make_shared<std::vector<std::uint8_t>>(sw * sh * 4ULL);
    {
        graphics::detail::ScopedSpikeTimer timer(graphics::detail::RenderFrameSpikeCounters::Current().astc_bc7_ns);
        if (sw * sh >= 256ULL * 256ULL && by_cnt >= 8ULL) {
            rt.pool.ParallelForRows(by_cnt, 2U, [&](std::size_t r0, std::size_t r1) {
                DecodeAstcBlockRows(src, bw, bh, sw, sh, bx_cnt, r0, r1, buf->data());
            });
        } else {
            DecodeAstcBlockRows(src, bw, bh, sw, sh, bx_cnt, 0, by_cnt, buf->data());
        }
    }
    std::shared_ptr<const std::vector<std::uint8_t>> shared_buf = std::move(buf);
    if (prefer_bc7_async) {
        rt.disk_cache.StoreBc7Async(key.hash1, key.hash2, ifmt, w, h, image_size, shared_buf, bc7_gl_fmt,
            [&rt, key](std::vector<std::uint8_t>&& bc7, std::uint32_t gl_fmt) {
                rt.cache.Put(key, std::make_shared<std::vector<std::uint8_t>>(std::move(bc7)), gl_fmt, true);
            });
    } else {
        rt.disk_cache.Store(key.hash1, key.hash2, ifmt, w, h, image_size, shared_buf);
    }
    rt.cache.Put(key, shared_buf, rgba_gl_fmt, false);
    return shared_buf;
}

struct AstcUploadPayload {
    MappedBc7View mapped_bc7;
    std::shared_ptr<const std::vector<std::uint8_t>> owned_bytes;
    std::uint32_t host_gl_fmt = 0x8058U;
    bool is_bc7 = false;

    [[nodiscard]] const std::uint8_t* data() const noexcept {
        return mapped_bc7.valid() ? mapped_bc7.data() : (owned_bytes ? owned_bytes->data() : nullptr);
    }
    [[nodiscard]] std::size_t size() const noexcept {
        return mapped_bc7.valid() ? mapped_bc7.size() : (owned_bytes ? owned_bytes->size() : 0ULL);
    }
    [[nodiscard]] bool valid() const noexcept { return data() != nullptr && size() > 0; }
};

// Resolves ASTC upload payload: tries 64 MiB BC7 LRU -> zero-copy MapViewOfFile v2 BC7 -> RGBA8 decode + async BC7.
// If force_bc7 is true (e.g. smaller mip levels of an already-BC7 texture), encodes BC7 inline to preserve completeness.
inline AstcUploadPayload ResolveAstcUploadPayload(std::uint32_t ifmt, std::int32_t w, std::int32_t h,
                                                  const void* data, std::int32_t image_size,
                                                  bool bptc_supported, bool force_bc7 = false) {
    AstcUploadPayload out;
    int bw = 0, bh = 0;
    if (!data || w <= 0 || h <= 0 || image_size <= 0 || !GetAstcBlockDims(ifmt, bw, bh)) return out;
    const std::size_t sw = static_cast<std::size_t>(w);
    const std::size_t sh = static_cast<std::size_t>(h);
    const std::size_t bx_cnt = (sw + static_cast<std::size_t>(bw) - 1ULL) / static_cast<std::size_t>(bw);
    const std::size_t by_cnt = (sh + static_cast<std::size_t>(bh) - 1ULL) / static_cast<std::size_t>(bh);
    if (static_cast<std::size_t>(image_size) < bx_cnt * by_cnt * 16ULL) return out;

    const auto* src = static_cast<const std::uint8_t*>(data);
    const std::uint32_t bc7_gl_fmt = IsAstcSrgbFormat(ifmt) ? kGlCompressedSrgbAlphaBptcUnorm : kGlCompressedRgbaBptcUnorm;
    const std::uint32_t rgba_gl_fmt = IsAstcSrgbFormat(ifmt) ? 0x8C43U : 0x8058U;
    auto& rt = GlobalAstcRuntime();
    const AstcCacheKey key = MakeAstcCacheKey(ifmt, w, h, src, image_size);

    if (bptc_supported) {
        AstcCachedEntry cached;
        if (rt.cache.GetAny(key, cached) && cached.is_bc7 && cached.bytes) {
            out.owned_bytes = std::move(cached.bytes);
            out.host_gl_fmt = cached.host_gl_fmt;
            out.is_bc7 = true;
            return out;
        }
        if (auto mapped = rt.disk_cache.LoadBc7Mapped(key.hash1, key.hash2, ifmt, w, h, image_size, bc7_gl_fmt);
            mapped.valid()) {
            // Upload straight from MapViewOfFile without copying the BC7 payload into RAM on RenderThread.
            out.host_gl_fmt = mapped.host_gl_fmt();
            out.mapped_bc7 = std::move(mapped);
            out.is_bc7 = true;
            return out;
        }
    }

    auto rgba = DecodeAstcToRgba8Cached(ifmt, w, h, data, image_size, bptc_supported);
    if (!rgba) return out;
    if (bptc_supported && force_bc7) {
        auto& sc = graphics::detail::RenderFrameSpikeCounters::Current();
        graphics::detail::ScopedSpikeTimer timer(sc.astc_bc7_ns);
        ++sc.inline_bc7_encodes;
        const std::size_t bc7_bx = (sw + 3ULL) >> 2;
        const std::size_t bc7_by = (sh + 3ULL) >> 2;
        auto bc7 = std::make_shared<std::vector<std::uint8_t>>(bc7_bx * bc7_by * 16ULL);
        if (sw * sh >= 128ULL * 128ULL && bc7_by >= 8ULL) {
            rt.pool.ParallelForRows(bc7_by, 2U, [&](std::size_t r0, std::size_t r1) {
                EncodeRgba8ToBc7Rows(rgba->data(), sw, sh, bc7_bx, r0, r1, bc7->data(), true);
            });
        } else {
            EncodeRgba8ToBc7Fast(rgba->data(), w, h, *bc7);
        }
        if (!bc7->empty()) {
            rt.cache.Put(key, bc7, bc7_gl_fmt, true);
            out.owned_bytes = std::move(bc7);
            out.host_gl_fmt = bc7_gl_fmt;
            out.is_bc7 = true;
            return out;
        }
    }
    out.owned_bytes = std::move(rgba);
    out.host_gl_fmt = rgba_gl_fmt;
    out.is_bc7 = false;
    return out;
}

inline bool DecodeAstcVolumeToRgba8(std::uint32_t fmt, std::int32_t w, std::int32_t h, std::int32_t d,
                                    std::int32_t image_size, const void* data,
                                    std::vector<std::uint8_t>& out_vol) {
    if (w <= 0 || h <= 0 || d <= 0 || !data) return false;
    const std::int32_t slice_bytes = image_size / d;
    out_vol.resize(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * static_cast<std::size_t>(d) * 4ULL);
    const auto* src = static_cast<const std::uint8_t*>(data);
    for (std::int32_t z = 0; z < d; ++z) {
        auto slice = DecodeAstcToRgba8Cached(fmt, w, h, src + static_cast<std::size_t>(z) * slice_bytes, slice_bytes);
        if (!slice) return false;
        std::memcpy(out_vol.data() + static_cast<std::size_t>(z) * slice->size(), slice->data(), slice->size());
    }
    return true;
}

} // namespace nemc::thunk::graphics::astc
