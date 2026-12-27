// SPDX-License-Identifier: Apache-2.0
// Zero-overhead thread-local per-frame spike attribution counters (timed only on miss/slow paths).
#pragma once

#include <chrono>
#include <cstdint>

namespace nemc::thunk::graphics::detail {

struct RenderFrameSpikeCounters {
    std::uint64_t shader_link_ns = 0;
    std::uint32_t shader_misses = 0;
    std::uint64_t astc_bc7_ns = 0;
    std::uint32_t inline_bc7_encodes = 0;
    std::uint64_t mipmap_gen_ns = 0;
    std::uint32_t mipmap_gens = 0;

    [[nodiscard]] static RenderFrameSpikeCounters& Current() noexcept {
        thread_local RenderFrameSpikeCounters counters{};
        return counters;
    }

    void Reset() noexcept {
        shader_link_ns = 0;
        shader_misses = 0;
        astc_bc7_ns = 0;
        inline_bc7_encodes = 0;
        mipmap_gen_ns = 0;
        mipmap_gens = 0;
    }
};

struct ScopedSpikeTimer {
    std::uint64_t* target_ns = nullptr;
    std::chrono::steady_clock::time_point start_tp{};

    explicit ScopedSpikeTimer(std::uint64_t& ns_field) noexcept
        : target_ns(&ns_field), start_tp(std::chrono::steady_clock::now()) {}

    ~ScopedSpikeTimer() {
        if (!target_ns) return;
        const auto dt = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - start_tp).count();
        if (dt > 0) *target_ns += static_cast<std::uint64_t>(dt);
    }

    ScopedSpikeTimer(const ScopedSpikeTimer&) = delete;
    ScopedSpikeTimer& operator=(const ScopedSpikeTimer&) = delete;
};

} // namespace nemc::thunk::graphics::detail
