// SPDX-License-Identifier: Apache-2.0
// Private shared state, uniform ring drain & registration declarations for EGL/GLES3 thunks.
#pragma once

#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::detail {

struct GraphicsThunkState {
    ThunkTable& thunks;
    mem::FastmemArena& arena;
    std::unique_ptr<IGraphicsBackend> owned_backend;
    IGraphicsBackend* backend = nullptr;

    // Cached primary RenderThread TLS & GlShadowState host pointer (0 FastmemArena lookups per draw!).
    std::atomic<GuestAddr> cached_shadow_tls{0};
    std::atomic<GlShadowState*> shadow_host_ptr{nullptr};

    std::mutex str_mu;
    GuestAddr str_pool_base = 0;
    std::uint64_t str_pool_off = 0;
    std::unordered_map<std::string, GuestAddr> interned_strings;

    GraphicsThunkState(ThunkTable& t, const AndroidShimConfig& cfg)
        : thunks(t), arena(t.arena()) {
        if (cfg.graphics_backend) {
            backend = cfg.graphics_backend;
        } else {
            owned_backend = CreateHeadlessGraphicsBackend(cfg.window_width, cfg.window_height);
            backend = owned_backend.get();
        }
    }

    inline void InvalidateShadowCache() noexcept {
        cached_shadow_tls.store(0ULL, std::memory_order_release);
        shadow_host_ptr.store(nullptr, std::memory_order_release);
    }

    inline GlShadowState* ResolveAndCacheShadow(GuestAddr tpidr_el0) noexcept {
        if (tpidr_el0 == 0 || !arena.Contains(tpidr_el0 + kGlShadowTlsOffset, 8)) return nullptr;
        GuestAddr shadow_va = 0;
        std::memcpy(&shadow_va, arena.HostPtr(tpidr_el0 + kGlShadowTlsOffset), sizeof(shadow_va));
        if (shadow_va == 0 || !arena.Contains(shadow_va, sizeof(GlShadowState))) return nullptr;
        auto* sh = reinterpret_cast<GlShadowState*>(arena.HostPtr(shadow_va));
        shadow_host_ptr.store(sh, std::memory_order_release);
        cached_shadow_tls.store(tpidr_el0, std::memory_order_release);
        return sh;
    }

    inline void FlushUniformRing(const GuestCpuState& st) noexcept {
        if (st.tpidr_el0 == 0) return;
        GlShadowState* sh = nullptr;
        if (cached_shadow_tls.load(std::memory_order_acquire) == st.tpidr_el0) {
            sh = shadow_host_ptr.load(std::memory_order_acquire);
        }
        if (!sh) {
            sh = ResolveAndCacheShadow(st.tpidr_el0);
        }
        if (!sh || sh->ring_count == 0) return;
        DrainUniformRing(sh);
    }

    void DrainUniformRing(GlShadowState* sh) noexcept {
        const std::uint32_t n = std::min<std::uint32_t>(sh->ring_count, kGlShadowRingCapacity);
        sh->ring_count = 0;
        ++sh->ring_flushes;
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto& e = sh->uniform_ring[i];
            const std::int32_t loc = e.location;
            const std::int32_t raw_cnt = (e.count > 0U) ? static_cast<std::int32_t>(e.count) : 1;
            const auto clamp_cnt = [&](std::int32_t comps) noexcept -> std::int32_t {
                return std::clamp<std::int32_t>(raw_cnt, 1, 16 / comps);
            };
            switch (static_cast<GlUniformRingOp>(e.op)) {
                case kGlUniformOp1i:
                    if (const std::int32_t c = clamp_cnt(1); c == 1) backend->GlUniform1i(loc, static_cast<std::int32_t>(e.words[0]));
                    else backend->GlUniformIv(1, loc, c, reinterpret_cast<const std::int32_t*>(e.words));
                    break;
                case kGlUniformOp2i: backend->GlUniformIv(2, loc, clamp_cnt(2), reinterpret_cast<const std::int32_t*>(e.words)); break;
                case kGlUniformOp3i: backend->GlUniformIv(3, loc, clamp_cnt(3), reinterpret_cast<const std::int32_t*>(e.words)); break;
                case kGlUniformOp4i: backend->GlUniformIv(4, loc, clamp_cnt(4), reinterpret_cast<const std::int32_t*>(e.words)); break;
                case kGlUniformOp1f:
                    if (const std::int32_t c = clamp_cnt(1); c == 1) backend->GlUniform1f(loc, std::bit_cast<float>(e.words[0]));
                    else backend->GlUniformFv(1, loc, c, reinterpret_cast<const float*>(e.words));
                    break;
                case kGlUniformOp2f:
                    if (const std::int32_t c = clamp_cnt(2); c == 1) backend->GlUniform2f(loc, std::bit_cast<float>(e.words[0]), std::bit_cast<float>(e.words[1]));
                    else backend->GlUniformFv(2, loc, c, reinterpret_cast<const float*>(e.words));
                    break;
                case kGlUniformOp3f:
                    if (const std::int32_t c = clamp_cnt(3); c == 1) backend->GlUniform3f(loc, std::bit_cast<float>(e.words[0]), std::bit_cast<float>(e.words[1]), std::bit_cast<float>(e.words[2]));
                    else backend->GlUniformFv(3, loc, c, reinterpret_cast<const float*>(e.words));
                    break;
                case kGlUniformOp4f:
                    if (const std::int32_t c = clamp_cnt(4); c == 1) backend->GlUniform4f(loc, std::bit_cast<float>(e.words[0]), std::bit_cast<float>(e.words[1]), std::bit_cast<float>(e.words[2]), std::bit_cast<float>(e.words[3]));
                    else backend->GlUniformFv(4, loc, c, reinterpret_cast<const float*>(e.words));
                    break;
                case kGlUniformOp1ui: backend->GlUniformUiv(1, loc, clamp_cnt(1), e.words); break;
                case kGlUniformOp2ui: backend->GlUniformUiv(2, loc, clamp_cnt(2), e.words); break;
                case kGlUniformOp3ui: backend->GlUniformUiv(3, loc, clamp_cnt(3), e.words); break;
                case kGlUniformOp4ui: backend->GlUniformUiv(4, loc, clamp_cnt(4), e.words); break;
                case kGlUniformOpMat2: backend->GlUniformMatrixFv(2, loc, 1, e.transpose != 0, reinterpret_cast<const float*>(e.words)); break;
                case kGlUniformOpMat3: backend->GlUniformMatrixFv(3, loc, 1, e.transpose != 0, reinterpret_cast<const float*>(e.words)); break;
                case kGlUniformOpMat4: backend->GlUniformMatrixFv(4, loc, 1, e.transpose != 0, reinterpret_cast<const float*>(e.words)); break;
                default: break;
            }
        }
    }

    GuestAddr InternGuestString(const char* text) {
        if (!text) return 0;
        std::string s(text);
        std::lock_guard lk(str_mu);
        if (auto it = interned_strings.find(s); it != interned_strings.end()) return it->second;
        if (str_pool_base == 0) {
            auto reg = arena.AllocateRegion(kPageSize64K, kPageSize16K, mem::Prot::RW);
            if (!reg) return 0;
            str_pool_base = reg.value();
        }
        const std::uint64_t need = s.size() + 1;
        if (str_pool_off + need > kPageSize64K) return 0;
        const GuestAddr va = str_pool_base + str_pool_off;
        if (!arena.WriteBytes(va, s.c_str(), static_cast<std::size_t>(need))) return 0;
        str_pool_off += AlignUp(need, 8);
        interned_strings.emplace(std::move(s), va);
        return va;
    }

    [[nodiscard]] std::string_view ReadCStringView(GuestAddr va, char* buf, std::size_t cap) const noexcept {
        if (va == 0 || !buf || cap < 2) return {};
        const std::uint8_t* ptr = arena.HostPtr(va);
        if (!ptr || !arena.Contains(va, 1)) return {};
        std::size_t n = 0;
        const std::size_t max_len = cap - 1;
        while (n < max_len) {
            if ((n & 0xFFFU) == 0 && !arena.Contains(va + n, 1)) break;
            const char c = static_cast<char>(ptr[n]);
            if (c == '\0') break;
            buf[n++] = c;
        }
        buf[n] = '\0';
        return std::string_view(buf, n);
    }

    std::vector<std::int32_t> ReadAttribList(GuestAddr va, std::size_t max_ints = 64) const {
        std::vector<std::int32_t> out;
        if (va == 0) return out;
        for (std::size_t i = 0; i < max_ints; ++i) {
            std::int32_t v = 0;
            if (!arena.ReadBytes(va + i * 4, &v, 4)) break;
            out.push_back(v);
            if ((i & 1U) == 0 && v == 0x3038) break; // EGL_NONE
        }
        return out;
    }
};

void RegisterGlesDrawThunks(const std::shared_ptr<GraphicsThunkState>& gs);
void RegisterGlesShaderThunks(const std::shared_ptr<GraphicsThunkState>& gs);

} // namespace nemc::thunk::graphics::detail
