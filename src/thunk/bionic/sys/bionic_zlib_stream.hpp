// SPDX-License-Identifier: Apache-2.0
// Registers full AArch64 libz.so streaming & one-shot inflate/deflate/compress/uncompress thunks.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/sys/bionic_zlib_codec.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::bionic::zlib_detail {

inline constexpr std::int32_t kZOk = 0, kZStreamEnd = 1, kZStreamError = -2, kZDataError = -3, kZBufError = -5;
inline constexpr std::int32_t kZSyncFlush = 2, kZFullFlush = 3, kZFinish = 4;

struct alignas(8) GuestZStream {
    std::uint64_t next_in = 0;
    std::uint32_t avail_in = 0;
    std::uint32_t pad0 = 0;
    std::uint64_t total_in = 0;
    std::uint64_t next_out = 0;
    std::uint32_t avail_out = 0;
    std::uint32_t pad1 = 0;
    std::uint64_t total_out = 0;
    std::uint64_t msg = 0;
    std::uint64_t state = 0;
    std::uint64_t zalloc = 0;
    std::uint64_t zfree = 0;
    std::uint64_t opaque = 0;
    std::int32_t data_type = 0;
    std::uint32_t pad2 = 0;
    std::uint64_t adler = 1;
    std::uint64_t reserved = 0;
};
static_assert(sizeof(GuestZStream) == 112, "Android AArch64 z_stream must be 112 bytes");

struct ZStreamState {
    std::mutex mu;
    bool is_deflate = false;
    int window_bits = 15;
    bool finished = false;
    bool header_emitted = false;
    std::uint32_t running_adler = 1;
    std::uint32_t running_crc = 0;
    std::uint64_t raw_in_total = 0;
    std::vector<std::uint8_t> in_buf;
    std::vector<std::uint8_t> out_buf;
    std::size_t out_pos = 0;
    StreamInflater inf{};
};

struct ZStreamRegistry {
    static constexpr std::size_t kShards = 16U;
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // Intentional cache-line alignment padding for sharded zlib stream map.
#endif
    struct alignas(64) Shard {
        std::mutex mu;
        std::unordered_map<std::uint64_t, std::shared_ptr<ZStreamState>> streams;
    };
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    std::array<Shard, kShards> shards;
    std::atomic<std::uint64_t> next_handle{0x5A1B0001ULL};
    std::mutex version_mu;
    GuestAddr version_va = 0;

    Shard& ShardFor(std::uint64_t h) noexcept { return shards[static_cast<std::size_t>(h & (kShards - 1U))]; }

    std::uint64_t Create(bool is_deflate, int window_bits) {
        auto st = std::make_shared<ZStreamState>();
        st->is_deflate = is_deflate;
        st->window_bits = window_bits;
        if (!is_deflate) st->inf.Reset(window_bits);
        const std::uint64_t h = next_handle.fetch_add(1ULL, std::memory_order_relaxed);
        auto& shard = ShardFor(h);
        std::lock_guard lk(shard.mu);
        shard.streams.emplace(h, std::move(st));
        return h;
    }
    std::shared_ptr<ZStreamState> Lookup(std::uint64_t h) {
        auto& shard = ShardFor(h);
        std::lock_guard lk(shard.mu);
        auto it = shard.streams.find(h);
        return (it != shard.streams.end()) ? it->second : nullptr;
    }
    void Erase(std::uint64_t h) {
        auto& shard = ShardFor(h);
        std::lock_guard lk(shard.mu);
        shard.streams.erase(h);
    }
};

inline bool ReadZStream(const BionicContext& ctx, GuestAddr va, GuestZStream& out) noexcept {
    return va != 0 && ctx.arena.ReadBytes(va, &out, sizeof(out));
}
inline void WriteZStream(const BionicContext& ctx, GuestAddr va, const GuestZStream& zs) noexcept {
    if (va != 0) (void)ctx.WriteGuestBytes(va, &zs, sizeof(zs));
}

inline void DrainVecBuf(const BionicContext& ctx, const std::vector<std::uint8_t>& buf,
                        std::size_t& pos, GuestZStream& zs) noexcept {
    if (pos >= buf.size() || zs.avail_out == 0 || zs.next_out == 0) return;
    const std::size_t n = std::min<std::size_t>(buf.size() - pos, zs.avail_out);
    if (n > 0 && ctx.WriteGuestBytes(zs.next_out, buf.data() + pos, n)) {
        pos += n; zs.next_out += n; zs.avail_out -= static_cast<std::uint32_t>(n); zs.total_out += n;
    }
}

inline void FastZlibCrc32(void* user, GuestCpuState& st) noexcept {
    const std::uint32_t crc = static_cast<std::uint32_t>(st.x[0]);
    const GuestAddr buf = st.x[1];
    const std::size_t len = static_cast<std::uint32_t>(st.x[2]);
    if (buf == 0) { st.x[0] = 0; return; }
    if (len == 0) { st.x[0] = crc; return; }
    const auto* ctx = static_cast<const BionicContext*>(user);
    if (!ctx->arena.Contains(buf, len)) { st.x[0] = crc; return; }
    st.x[0] = ComputeCrc32(crc, ctx->arena.HostPtr(buf), len);
}

inline void FastZlibCrc32Z(void* user, GuestCpuState& st) noexcept {
    const std::uint32_t crc = static_cast<std::uint32_t>(st.x[0]);
    const GuestAddr buf = st.x[1];
    const std::size_t len = static_cast<std::size_t>(st.x[2]);
    if (buf == 0) { st.x[0] = 0; return; }
    if (len == 0) { st.x[0] = crc; return; }
    const auto* ctx = static_cast<const BionicContext*>(user);
    if (!ctx->arena.Contains(buf, len)) { st.x[0] = crc; return; }
    st.x[0] = ComputeCrc32(crc, ctx->arena.HostPtr(buf), len);
}

inline void FastZlibAdler32(void* user, GuestCpuState& st) noexcept {
    const std::uint32_t adler = static_cast<std::uint32_t>(st.x[0]);
    const GuestAddr buf = st.x[1];
    const std::size_t len = static_cast<std::uint32_t>(st.x[2]);
    if (buf == 0) { st.x[0] = 1; return; }
    if (len == 0) { st.x[0] = adler; return; }
    const auto* ctx = static_cast<const BionicContext*>(user);
    if (!ctx->arena.Contains(buf, len)) { st.x[0] = adler; return; }
    st.x[0] = ComputeAdler32(adler, ctx->arena.HostPtr(buf), len);
}

inline void FastZlibAdler32Z(void* user, GuestCpuState& st) noexcept {
    const std::uint32_t adler = static_cast<std::uint32_t>(st.x[0]);
    const GuestAddr buf = st.x[1];
    const std::size_t len = static_cast<std::size_t>(st.x[2]);
    if (buf == 0) { st.x[0] = 1; return; }
    if (len == 0) { st.x[0] = adler; return; }
    const auto* ctx = static_cast<const BionicContext*>(user);
    if (!ctx->arena.Contains(buf, len)) { st.x[0] = adler; return; }
    st.x[0] = ComputeAdler32(adler, ctx->arena.HostPtr(buf), len);
}

inline void RegisterZlibThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto reg = std::make_shared<ZStreamRegistry>();

    (void)t.RegisterFast("crc32", "libz.so", &FastZlibCrc32, ctx.get(), false, 3);
    (void)t.RegisterFast("crc32_z", "libz.so", &FastZlibCrc32Z, ctx.get(), false, 3);
    (void)t.RegisterFast("adler32", "libz.so", &FastZlibAdler32, ctx.get(), false, 3);
    (void)t.RegisterFast("adler32_z", "libz.so", &FastZlibAdler32Z, ctx.get(), false, 3);
    auto bound_fn = [](GuestCpuState& st) {
        const std::uint64_t src_len = st.x[0];
        st.x[0] = src_len + (src_len >> 12) + (src_len >> 14) + (src_len >> 25) + 13ULL;
    };
    (void)t.Register("compressBound", "libz.so", bound_fn, false, 1);
    (void)t.Register("deflateBound", "libz.so", [](GuestCpuState& st) {
        const std::uint64_t src_len = st.x[1];
        st.x[0] = src_len + (src_len >> 12) + (src_len >> 14) + (src_len >> 25) + 32ULL;
    }, false, 2);
    (void)t.Register("zlibVersion", "libz.so", [ctx, reg](GuestCpuState& st) {
        std::lock_guard lk(reg->version_mu);
        if (reg->version_va == 0) reg->version_va = ctx->AllocGuestCString("1.2.13");
        st.x[0] = reg->version_va;
    }, false, 0);
    (void)t.Register("zError", "libz.so", [ctx](GuestCpuState& st) {
        st.x[0] = ctx->data.empty_str_va;
    }, false, 1);

    auto init_stream = [ctx, reg](GuestAddr zs_va, bool is_deflate, int window_bits) -> std::int32_t {
        GuestZStream zs{};
        if (!ReadZStream(*ctx, zs_va, zs)) return kZStreamError;
        zs.total_in = 0; zs.total_out = 0; zs.msg = 0; zs.adler = 1;
        zs.state = reg->Create(is_deflate, window_bits);
        WriteZStream(*ctx, zs_va, zs);
        return kZOk;
    };

    (void)t.Register("inflateInit_", "libz.so", [init_stream](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(init_stream(st.x[0], false, 15)));
    }, false, 3);
    (void)t.Register("inflateInit2_", "libz.so", [init_stream](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(init_stream(st.x[0], false, static_cast<int>(st.x[1]))));
    }, false, 4);
    (void)t.Register("deflateInit_", "libz.so", [init_stream](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(init_stream(st.x[0], true, 15)));
    }, false, 4);
    (void)t.Register("deflateInit2_", "libz.so", [init_stream](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(init_stream(st.x[0], true, static_cast<int>(st.x[3]))));
    }, false, 8);

    auto reset_fn = [ctx, reg](GuestCpuState& st, bool has_wbits) {
        GuestZStream zs{};
        if (!ReadZStream(*ctx, st.x[0], zs)) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        auto sp = reg->Lookup(zs.state);
        if (!sp) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        std::lock_guard lk(sp->mu);
        sp->in_buf.clear(); sp->out_buf.clear(); sp->out_pos = 0;
        sp->finished = false; sp->header_emitted = false;
        sp->running_adler = 1; sp->running_crc = 0; sp->raw_in_total = 0;
        if (has_wbits) sp->window_bits = static_cast<int>(st.x[1]);
        if (!sp->is_deflate) sp->inf.Reset(sp->window_bits);
        zs.total_in = 0; zs.total_out = 0; zs.msg = 0; zs.adler = 1;
        WriteZStream(*ctx, st.x[0], zs);
        st.x[0] = static_cast<std::uint64_t>(kZOk);
    };
    (void)t.Register("inflateReset", "libz.so", [reset_fn](GuestCpuState& st) { reset_fn(st, false); }, false, 1);
    (void)t.Register("inflateReset2", "libz.so", [reset_fn](GuestCpuState& st) { reset_fn(st, true); }, false, 2);
    (void)t.Register("deflateReset", "libz.so", [reset_fn](GuestCpuState& st) { reset_fn(st, false); }, false, 1);

    auto end_fn = [ctx, reg](GuestCpuState& st) {
        GuestZStream zs{};
        if (!ReadZStream(*ctx, st.x[0], zs)) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        reg->Erase(zs.state);
        zs.state = 0;
        WriteZStream(*ctx, st.x[0], zs);
        st.x[0] = static_cast<std::uint64_t>(kZOk);
    };
    (void)t.Register("inflateEnd", "libz.so", end_fn, false, 1);
    (void)t.Register("deflateEnd", "libz.so", end_fn, false, 1);

    (void)t.Register("inflate", "libz.so", [ctx, reg](GuestCpuState& st) {
        GuestZStream zs{};
        if (!ReadZStream(*ctx, st.x[0], zs)) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        auto sp = reg->Lookup(zs.state);
        if (!sp || sp->is_deflate) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        std::lock_guard lk(sp->mu);
        auto& s = *sp;
        std::int32_t rc = kZOk;
        DrainVecBuf(*ctx, s.inf.out_buf, s.inf.out_pos, zs);
        while (!s.finished) {
            const bool have_out = (s.inf.out_pos < s.inf.out_buf.size());
            if (zs.avail_out == 0 && (have_out || s.inf.phase != InflatePhase::Trailer)) break;
            std::uint32_t fed_in = 0;
            if (zs.avail_in > 0 && zs.next_in != 0) {
                const std::size_t buffered = s.inf.in_buf.size() - s.inf.bs.pos;
                if (buffered < 65536U) {
                    const std::size_t take = std::min<std::size_t>(zs.avail_in, 65536U - buffered);
                    if (ctx->arena.Contains(zs.next_in, take)) {
                        const auto* ptr = ctx->arena.HostPtr(zs.next_in);
                        s.inf.in_buf.insert(s.inf.in_buf.end(), ptr, ptr + take);
                        fed_in = static_cast<std::uint32_t>(take);
                        zs.next_in += take; zs.total_in += take; zs.avail_in -= fed_in;
                    }
                }
            }
            const std::size_t budget = (zs.avail_out > 0) ? std::max<std::size_t>(zs.avail_out, 32768U) : 0U;
            const auto ist = s.inf.Step(budget);
            zs.adler = s.inf.running_adler;
            DrainVecBuf(*ctx, s.inf.out_buf, s.inf.out_pos, zs);
            if (s.inf.phase == InflatePhase::Done) {
                const std::size_t unread = std::min<std::size_t>(s.inf.in_buf.size() - s.inf.ConsumedBytes(), fed_in);
                zs.next_in -= unread; zs.avail_in += static_cast<std::uint32_t>(unread); zs.total_in -= unread;
                s.inf.in_buf.clear(); s.inf.bs = {};
                s.finished = true;
                break;
            }
            s.inf.Compact(true);
            if (ist == InflateStatus::DataError) { rc = kZDataError; break; }
            if (ist == InflateStatus::NeedMoreInput && zs.avail_in == 0) break;
            if (zs.avail_out == 0) break;
        }
        if (rc == kZOk && s.finished) {
            DrainVecBuf(*ctx, s.inf.out_buf, s.inf.out_pos, zs);
            rc = (s.inf.out_pos >= s.inf.out_buf.size()) ? kZStreamEnd : kZOk;
        }
        WriteZStream(*ctx, st.x[0], zs);
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(rc));
    }, false, 2);

    (void)t.Register("deflate", "libz.so", [ctx, reg](GuestCpuState& st) {
        GuestZStream zs{};
        const std::int32_t flush = static_cast<std::int32_t>(st.x[1]);
        if (!ReadZStream(*ctx, st.x[0], zs)) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        auto sp = reg->Lookup(zs.state);
        if (!sp || !sp->is_deflate) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        std::lock_guard lk(sp->mu);
        auto& s = *sp;
        if (!s.finished && zs.avail_in > 0 && zs.next_in != 0 && ctx->arena.Contains(zs.next_in, zs.avail_in)) {
            const auto* ptr = ctx->arena.HostPtr(zs.next_in);
            s.in_buf.insert(s.in_buf.end(), ptr, ptr + zs.avail_in);
            zs.next_in += zs.avail_in;
            zs.total_in += zs.avail_in;
            zs.avail_in = 0;
        }
        auto emit_stored_blocks = [&](bool is_final) {
            if (!s.header_emitted) {
                if (s.window_bits >= 16) {
                    static constexpr std::uint8_t kGzipHdr[10] = {0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03};
                    s.out_buf.insert(s.out_buf.end(), kGzipHdr, kGzipHdr + 10);
                } else if (s.window_bits >= 0) {
                    s.out_buf.push_back(0x78U);
                    s.out_buf.push_back(0x01U);
                }
                s.header_emitted = true;
            }
            if (!s.in_buf.empty()) {
                s.running_adler = ComputeAdler32(s.running_adler, s.in_buf.data(), s.in_buf.size());
                s.running_crc = ComputeCrc32(s.running_crc, s.in_buf.data(), s.in_buf.size());
                s.raw_in_total += s.in_buf.size();
            }
            std::size_t pos = 0;
            do {
                const std::size_t chunk = std::min<std::size_t>(s.in_buf.size() - pos, 65535ULL);
                const bool last_blk = is_final && (pos + chunk >= s.in_buf.size());
                s.out_buf.push_back(last_blk ? 0x01U : 0x00U);
                const std::uint16_t l = static_cast<std::uint16_t>(chunk), nl = static_cast<std::uint16_t>(~l);
                s.out_buf.push_back(static_cast<std::uint8_t>(l & 0xFFU));
                s.out_buf.push_back(static_cast<std::uint8_t>(l >> 8));
                s.out_buf.push_back(static_cast<std::uint8_t>(nl & 0xFFU));
                s.out_buf.push_back(static_cast<std::uint8_t>(nl >> 8));
                if (chunk > 0) s.out_buf.insert(s.out_buf.end(), s.in_buf.data() + pos, s.in_buf.data() + pos + chunk);
                pos += chunk;
            } while (pos < s.in_buf.size());
            s.in_buf.clear();
            if (is_final) {
                if (s.window_bits >= 16) {
                    const std::uint32_t isz = static_cast<std::uint32_t>(s.raw_in_total & 0xFFFFFFFFU);
                    for (int i = 0; i < 4; ++i) s.out_buf.push_back(static_cast<std::uint8_t>((s.running_crc >> (i * 8)) & 0xFFU));
                    for (int i = 0; i < 4; ++i) s.out_buf.push_back(static_cast<std::uint8_t>((isz >> (i * 8)) & 0xFFU));
                } else if (s.window_bits >= 0) {
                    for (int i = 3; i >= 0; --i) s.out_buf.push_back(static_cast<std::uint8_t>((s.running_adler >> (i * 8)) & 0xFFU));
                }
                s.finished = true;
            }
            zs.adler = s.running_adler;
        };
        if (!s.finished && (flush == kZFinish || flush == kZSyncFlush || flush == kZFullFlush)) {
            emit_stored_blocks(flush == kZFinish);
        }
        std::int32_t rc = kZOk;
        DrainVecBuf(*ctx, s.out_buf, s.out_pos, zs);
        if (s.finished && s.out_pos >= s.out_buf.size()) rc = kZStreamEnd;
        else if (!s.finished && s.out_pos >= s.out_buf.size()) { s.out_buf.clear(); s.out_pos = 0; }
        WriteZStream(*ctx, st.x[0], zs);
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(rc));
    }, false, 2);

    auto compress_fn = [ctx](GuestCpuState& st) {
        const GuestAddr dst_va = st.x[0], dst_len_va = st.x[1], src_va = st.x[2];
        const std::size_t src_len = static_cast<std::size_t>(st.x[3]);
        std::uint64_t dst_cap = 0;
        if (!ctx->arena.ReadBytes(dst_len_va, &dst_cap, 8)) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        if (src_len > 0 && (src_va == 0 || !ctx->arena.Contains(src_va, src_len))) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        std::vector<std::uint8_t> out;
        WrapDeflateFramed(15, src_len > 0 ? ctx->arena.HostPtr(src_va) : nullptr, src_len, out);
        if (out.size() > dst_cap) { st.x[0] = static_cast<std::uint64_t>(kZBufError); return; }
        if (!out.empty() && !ctx->WriteGuestBytes(dst_va, out.data(), out.size())) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        const std::uint64_t final_len = out.size();
        (void)ctx->WriteGuestBytes(dst_len_va, &final_len, 8);
        st.x[0] = static_cast<std::uint64_t>(kZOk);
    };
    (void)t.Register("compress", "libz.so", compress_fn, false, 4);
    (void)t.Register("compress2", "libz.so", compress_fn, false, 5);

    auto uncompress_fn = [ctx](GuestCpuState& st, bool is_v2) {
        const GuestAddr dst_va = st.x[0], dst_len_va = st.x[1], src_va = st.x[2];
        std::uint64_t dst_cap = 0, src_len = st.x[3];
        if (!ctx->arena.ReadBytes(dst_len_va, &dst_cap, 8)) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        if (is_v2 && !ctx->arena.ReadBytes(st.x[3], &src_len, 8)) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        if (src_va == 0 || !ctx->arena.Contains(src_va, static_cast<std::size_t>(src_len))) { st.x[0] = static_cast<std::uint64_t>(kZDataError); return; }
        std::vector<std::uint8_t> out;
        std::size_t consumed = 0;
        const auto ist = UnwrapAndInflate(15, ctx->arena.HostPtr(src_va), static_cast<std::size_t>(src_len), out, consumed);
        if (ist != InflateStatus::Ok) { st.x[0] = static_cast<std::uint64_t>(kZDataError); return; }
        if (out.size() > dst_cap) { st.x[0] = static_cast<std::uint64_t>(kZBufError); return; }
        if (!out.empty() && !ctx->WriteGuestBytes(dst_va, out.data(), out.size())) { st.x[0] = static_cast<std::uint64_t>(kZStreamError); return; }
        const std::uint64_t final_len = out.size();
        (void)ctx->WriteGuestBytes(dst_len_va, &final_len, 8);
        if (is_v2) { const std::uint64_t c = consumed; (void)ctx->WriteGuestBytes(st.x[3], &c, 8); }
        st.x[0] = static_cast<std::uint64_t>(kZOk);
    };
    (void)t.Register("uncompress", "libz.so", [uncompress_fn](GuestCpuState& st) { uncompress_fn(st, false); }, false, 4);
    (void)t.Register("uncompress2", "libz.so", [uncompress_fn](GuestCpuState& st) { uncompress_fn(st, true); }, false, 4);
}

} // namespace nemc::thunk::bionic::zlib_detail
