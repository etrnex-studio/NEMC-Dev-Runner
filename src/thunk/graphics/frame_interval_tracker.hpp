// SPDX-License-Identifier: Apache-2.0
// Thread-safe rolling frame-interval tracker (last/avg/p95) & post-HUD lifetime spike telemetry.
#pragma once

#include "nemc/common/log.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "thunk/graphics/spike_counters.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace nemc::thunk::graphics::detail {

class FrameIntervalTracker {
public:
    static constexpr std::size_t kWindowSize = 128;
    static constexpr std::size_t kHistBuckets = 25;
    static constexpr std::uint32_t kMaxSpikeDiagLogs = 64U;
    static constexpr std::array<std::uint64_t, kHistBuckets - 1U> kHistUpperUs = {
        500, 1000, 1500, 2000, 3000, 4000, 6000, 8000,
        10000, 12000, 14000, 16000, 20000, 25000, 33000, 50000,
        75000, 100000, 150000, 200000, 350000, 500000, 1000000, 2000000
    };

    void SetLoadingPacing(bool enabled) noexcept {
        const bool prev = loading_pacing_.exchange(enabled, std::memory_order_acq_rel);
        if (prev && !enabled && lobby_max_fps_.load(std::memory_order_acquire) == 0) {
            ResetSamplesLocked();
        }
    }

    void SetLobbyPacing(bool active, int max_fps = 120) noexcept {
        const int eff_fps = (active && max_fps > 0) ? std::clamp(max_fps, 1, 1000) : 0;
        const int prev = lobby_max_fps_.exchange(eff_fps, std::memory_order_acq_rel);
        if (prev > 0 && eff_fps == 0 && !loading_pacing_.load(std::memory_order_acquire)) {
            ResetSamplesLocked();
        }
    }

    void NotifyHudReached() noexcept {
        std::lock_guard lk(mu_);
        head_ = 0;
        count_ = 0;
        has_prev_ = false;
        has_paced_ = false;
        post_hud_samples_ = 0;
        post_hud_max_us_ = 0;
        spikes_gt_16ms_ = 0;
        spikes_gt_50ms_ = 0;
        spikes_gt_200ms_ = 0;
        diag_logs_emitted_ = 0;
        post_hud_hist_.fill(0ULL);
        post_hud_bucket_max_us_.fill(0ULL);
        post_hud_active_.store(true, std::memory_order_release);
    }

    void RecordSwapIntervalUs(std::uint64_t us, const RenderFrameSpikeCounters* counters = nullptr) noexcept {
        bool log_diag = false;
        {
            std::lock_guard lk(mu_);
            last_swap_us_ = us;
            samples_[head_] = us;
            head_ = (head_ + 1U) % kWindowSize;
            if (count_ < kWindowSize) ++count_;
            if (post_hud_active_.load(std::memory_order_acquire)) {
                ++post_hud_samples_;
                if (us > post_hud_max_us_) post_hud_max_us_ = us;
                const std::size_t bucket = SelectHistBucket(us);
                ++post_hud_hist_[bucket];
                if (us > post_hud_bucket_max_us_[bucket]) post_hud_bucket_max_us_[bucket] = us;
                if (us > 16'000ULL) ++spikes_gt_16ms_;
                if (us > 50'000ULL) {
                    ++spikes_gt_50ms_;
                    if (counters && diag_logs_emitted_ < kMaxSpikeDiagLogs) {
                        ++diag_logs_emitted_;
                        log_diag = true;
                    }
                }
                if (us > 200'000ULL) ++spikes_gt_200ms_;
            }
        }
        if (log_diag && counters) EmitSpikeDiagLog(us, *counters);
    }

    void RecordSwap() noexcept {
        RenderFrameSpikeCounters snap{};
        const bool post_hud = post_hud_active_.load(std::memory_order_acquire);
        if (post_hud) {
            auto& tls_counters = RenderFrameSpikeCounters::Current();
            snap = tls_counters;
            tls_counters.Reset();
        }

        const std::int64_t pace_us = ResolvePaceIntervalUs();
        if (pace_us > 0) {
            const auto step = std::chrono::microseconds(pace_us);
            std::chrono::steady_clock::time_point target{};
            bool need_sleep = false;
            {
                std::lock_guard lk(mu_);
                const auto now = std::chrono::steady_clock::now();
                if (has_paced_) {
                    target = std::max(now, last_paced_ + step);
                    need_sleep = (target > now);
                    last_paced_ = target;
                } else {
                    last_paced_ = now;
                    has_paced_ = true;
                }
            }
            if (need_sleep) std::this_thread::sleep_until(target);
        }
        const auto now = std::chrono::steady_clock::now();
        bool has_delta = false;
        std::uint64_t us = 0;
        {
            std::lock_guard lk(mu_);
            if (pace_us == 0) has_paced_ = false;
            if (has_prev_) {
                us = static_cast<std::uint64_t>(std::max<std::int64_t>(
                    0, std::chrono::duration_cast<std::chrono::microseconds>(now - prev_swap_).count()));
                has_delta = true;
            }
            prev_swap_ = now;
            has_prev_ = true;
        }
        if (has_delta) RecordSwapIntervalUs(us, post_hud ? &snap : nullptr);
    }

    void FillStats(GraphicsStats& out) const noexcept {
        std::array<std::uint64_t, kWindowSize> sorted{};
        std::array<std::uint64_t, kHistBuckets> hist{};
        std::array<std::uint64_t, kHistBuckets> bmax{};
        std::size_t n = 0;
        std::uint64_t last = 0, ph_n = 0, ph_max = 0;
        std::uint64_t s16 = 0, s50 = 0, s200 = 0;
        {
            std::lock_guard lk(mu_);
            last = last_swap_us_;
            n = count_;
            for (std::size_t i = 0; i < n; ++i) sorted[i] = samples_[i];
            ph_n = post_hud_samples_;
            ph_max = post_hud_max_us_;
            s16 = spikes_gt_16ms_;
            s50 = spikes_gt_50ms_;
            s200 = spikes_gt_200ms_;
            hist = post_hud_hist_;
            bmax = post_hud_bucket_max_us_;
        }
        out.last_swap_us = last;
        out.max_frame_ms = static_cast<double>(ph_max) / 1000.0;
        out.p99_frame_ms = ComputeHistogramP99Ms(ph_n, hist, bmax);
        out.spikes_gt_16ms = s16;
        out.spikes_gt_50ms = s50;
        out.spikes_gt_200ms = s200;
        if (n == 0) {
            out.avg_frame_ms = 0.0;
            out.p95_frame_ms = 0.0;
            return;
        }
        std::uint64_t sum = 0;
        for (std::size_t i = 0; i < n; ++i) sum += sorted[i];
        out.avg_frame_ms = (static_cast<double>(sum) / static_cast<double>(n)) / 1000.0;
        std::sort(sorted.begin(), sorted.begin() + static_cast<std::ptrdiff_t>(n));
        const std::size_t p95_idx = std::min<std::size_t>(
            n - 1U, static_cast<std::size_t>(std::ceil(0.95 * static_cast<double>(n))) - 1U);
        out.p95_frame_ms = static_cast<double>(sorted[p95_idx]) / 1000.0;
    }

    std::size_t ReadRecentUs(std::vector<std::uint64_t>& out) const {
        std::lock_guard lk(mu_);
        if (count_ == 0) return 0;
        const std::size_t start = (count_ == kWindowSize) ? head_ : 0U;
        out.reserve(out.size() + count_);
        for (std::size_t i = 0; i < count_; ++i) {
            out.push_back(samples_[(start + i) % kWindowSize]);
        }
        return count_;
    }

private:
    [[nodiscard]] static constexpr std::size_t SelectHistBucket(std::uint64_t us) noexcept {
        for (std::size_t i = 0; i < kHistUpperUs.size(); ++i) {
            if (us <= kHistUpperUs[i]) return i;
        }
        return kHistBuckets - 1U;
    }

    [[nodiscard]] static double ComputeHistogramP99Ms(
        std::uint64_t total,
        const std::array<std::uint64_t, kHistBuckets>& hist,
        const std::array<std::uint64_t, kHistBuckets>& bmax) noexcept {
        if (total == 0) return 0.0;
        const std::uint64_t target = std::max<std::uint64_t>(
            1ULL, static_cast<std::uint64_t>(std::ceil(0.99 * static_cast<double>(total))));
        std::uint64_t acc = 0;
        for (std::size_t i = 0; i < kHistBuckets; ++i) {
            acc += hist[i];
            if (acc >= target) {
                const std::uint64_t val_us = (bmax[i] > 0ULL)
                    ? bmax[i]
                    : ((i < kHistUpperUs.size()) ? kHistUpperUs[i] : 2000000ULL);
                return static_cast<double>(val_us) / 1000.0;
            }
        }
        return 0.0;
    }

    static void EmitSpikeDiagLog(std::uint64_t frame_us, const RenderFrameSpikeCounters& c) noexcept {
        char buf[256]{};
        const double frame_ms = static_cast<double>(frame_us) / 1000.0;
        const double sh_ms = static_cast<double>(c.shader_link_ns) / 1'000'000.0;
        const double astc_ms = static_cast<double>(c.astc_bc7_ns) / 1'000'000.0;
        const double mip_ms = static_cast<double>(c.mipmap_gen_ns) / 1'000'000.0;
        std::snprintf(buf, sizeof(buf),
                      "[SpikeDiag] frame=%.1fms shader=%.2fms/%u astc_bc7=%.2fms/%u mip=%.2fms/%u",
                      frame_ms, sh_ms, c.shader_misses, astc_ms, c.inline_bc7_encodes,
                      mip_ms, c.mipmap_gens);
        try { log::Warn("DesktopGfx", buf); } catch (...) {}
    }

    void ResetSamplesLocked() noexcept {
        std::lock_guard lk(mu_);
        head_ = 0;
        count_ = 0;
        has_prev_ = false;
        has_paced_ = false;
    }

    [[nodiscard]] std::int64_t ResolvePaceIntervalUs() const noexcept {
        if (loading_pacing_.load(std::memory_order_acquire)) return 16000LL;
        const int fps = lobby_max_fps_.load(std::memory_order_acquire);
        return (fps > 0) ? (1'000'000LL / static_cast<std::int64_t>(fps)) : 0LL;
    }

    mutable std::mutex mu_;
    std::array<std::uint64_t, kWindowSize> samples_{};
    std::size_t head_ = 0;
    std::size_t count_ = 0;
    std::uint64_t last_swap_us_ = 0;
    std::chrono::steady_clock::time_point prev_swap_{};
    bool has_prev_ = false;
    std::atomic<bool> loading_pacing_{false};
    std::atomic<int> lobby_max_fps_{0};
    std::atomic<bool> post_hud_active_{false};
    std::chrono::steady_clock::time_point last_paced_{};
    bool has_paced_ = false;
    std::uint64_t post_hud_samples_ = 0;
    std::uint64_t post_hud_max_us_ = 0;
    std::uint64_t spikes_gt_16ms_ = 0;
    std::uint64_t spikes_gt_50ms_ = 0;
    std::uint64_t spikes_gt_200ms_ = 0;
    std::uint32_t diag_logs_emitted_ = 0;
    std::array<std::uint64_t, kHistBuckets> post_hud_hist_{};
    std::array<std::uint64_t, kHistBuckets> post_hud_bucket_max_us_{};
};

class GlGuestIdPool;

// Internal factory allowing Win32DesktopGraphicsBackend to suppress redundant swap-timing work
// and share a 2-phase deferred-delete-safe GlGuestIdPool with its wrapped headless fallback.
[[nodiscard]] std::unique_ptr<IGraphicsBackend> CreateHeadlessGraphicsBackendInternal(
    std::uint32_t width, std::uint32_t height, bool track_swap_timing,
    std::shared_ptr<GlGuestIdPool> shared_id_pool = nullptr);

} // namespace nemc::thunk::graphics::detail
