// SPDX-License-Identifier: Apache-2.0
// Thread-safe rolling frame-interval tracker (last/avg/p95 swap intervals in us/ms).
#pragma once

#include "nemc/thunk/graphics_backend.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

namespace nemc::thunk::graphics::detail {

class FrameIntervalTracker {
public:
    static constexpr std::size_t kWindowSize = 128;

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

    void RecordSwap() noexcept {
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
        std::lock_guard lk(mu_);
        if (pace_us == 0) has_paced_ = false;
        if (has_prev_) {
            const auto us = static_cast<std::uint64_t>(std::max<std::int64_t>(
                0, std::chrono::duration_cast<std::chrono::microseconds>(now - prev_swap_).count()));
            last_swap_us_ = us;
            samples_[head_] = us;
            head_ = (head_ + 1U) % kWindowSize;
            if (count_ < kWindowSize) ++count_;
        }
        prev_swap_ = now;
        has_prev_ = true;
    }

    void FillStats(GraphicsStats& out) const noexcept {
        std::array<std::uint64_t, kWindowSize> sorted{};
        std::size_t n = 0;
        std::uint64_t last = 0;
        {
            std::lock_guard lk(mu_);
            last = last_swap_us_;
            n = count_;
            for (std::size_t i = 0; i < n; ++i) sorted[i] = samples_[i];
        }
        out.last_swap_us = last;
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
    std::chrono::steady_clock::time_point last_paced_{};
    bool has_paced_ = false;
};

} // namespace nemc::thunk::graphics::detail
