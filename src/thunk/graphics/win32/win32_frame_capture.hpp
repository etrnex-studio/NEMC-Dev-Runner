// SPDX-License-Identifier: Apache-2.0
// On-demand render-thread framebuffer capture helper (default disabled; zero per-frame stall).
#pragma once

#ifdef _WIN32

#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

namespace nemc::thunk::graphics::detail {

class Win32FrameCapture {
public:
    void SetEnabled(bool enabled) noexcept {
        capture_enabled_.store(enabled, std::memory_order_release);
    }

    [[nodiscard]] bool IsEnabled() const noexcept {
        return capture_enabled_.load(std::memory_order_acquire);
    }

    void RequestSingleShot() noexcept {
        single_shot_requested_.store(true, std::memory_order_release);
    }

    [[nodiscard]] std::uint64_t CapturedCount() const noexcept {
        return frames_captured_.load(std::memory_order_relaxed);
    }

    // Must be called on the active GL render thread immediately before SwapBuffers.
    // Returns immediately with zero GL calls unless capture_enabled_ or single_shot_requested_.
    void CaptureFromActiveGlContext(std::uint32_t width, std::uint32_t height,
                                    const Win32GlesForwarder& fwd) noexcept {
        const bool continuous = capture_enabled_.load(std::memory_order_acquire);
        const bool one_shot = single_shot_requested_.load(std::memory_order_acquire);
        if (!continuous && !one_shot) return;
        if (!fwd.ext.glReadPixels || width == 0 || height == 0 || width > 8192 || height > 8192) return;

        const auto now = std::chrono::steady_clock::now();
        ++swap_count_;
        if (!one_shot && swap_count_ > 8) {
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_capture_).count();
            const std::int64_t interval_ms = has_non_black_ ? 250 : 100;
            if (elapsed_ms < interval_ms) return;
        }
        last_capture_ = now;
        if (one_shot) single_shot_requested_.store(false, std::memory_order_release);

        const std::size_t row_bytes = static_cast<std::size_t>(width) * 4ULL;
        const std::size_t total_bytes = row_bytes * static_cast<std::size_t>(height);
        if (scratch_.size() != total_bytes) scratch_.resize(total_bytes);

        std::int32_t prev_read_fbo = 0;
        std::int32_t prev_pack_align = 4;
        const bool can_restore_fbo = (fwd.glGetIntegerv != nullptr && fwd.glBindFramebuffer != nullptr);
        if (can_restore_fbo) {
            fwd.glGetIntegerv(0x8CAAU, &prev_read_fbo);
            if (prev_read_fbo != 0) fwd.glBindFramebuffer(0x8CA8U, 0);
        }
        if (fwd.glGetIntegerv && fwd.glPixelStorei) {
            fwd.glGetIntegerv(0x0D05U, &prev_pack_align);
            if (prev_pack_align != 4) fwd.glPixelStorei(0x0D05U, 4);
        }

        fwd.ext.glReadPixels(0, 0, static_cast<std::int32_t>(width), static_cast<std::int32_t>(height),
                             0x1908U, 0x1401U, scratch_.data());
        frames_captured_.fetch_add(1, std::memory_order_relaxed);

        if (fwd.glGetIntegerv && fwd.glPixelStorei && prev_pack_align != 4) {
            fwd.glPixelStorei(0x0D05U, prev_pack_align);
        }
        if (can_restore_fbo && prev_read_fbo != 0) {
            fwd.glBindFramebuffer(0x8CA8U, static_cast<std::uint32_t>(prev_read_fbo));
        }

        bool non_black = false;
        for (std::size_t i = 0; i + 3 < total_bytes; i += 4) {
            if (scratch_[i] != 0 || scratch_[i + 1] != 0 || scratch_[i + 2] != 0) {
                non_black = true;
                break;
            }
        }

        std::lock_guard lk(mu_);
        if (!one_shot && !non_black && has_non_black_ && !rgba_.empty()) return;
        width_ = width;
        height_ = height;
        rgba_.resize(total_bytes);
        for (std::uint32_t y = 0; y < height; ++y) {
            const std::size_t src_off = static_cast<std::size_t>(height - 1U - y) * row_bytes;
            const std::size_t dst_off = static_cast<std::size_t>(y) * row_bytes;
            std::memcpy(rgba_.data() + dst_off, scratch_.data() + src_off, row_bytes);
        }
        if (non_black) has_non_black_ = true;
    }

    [[nodiscard]] bool ReadRgba(std::uint32_t& out_w, std::uint32_t& out_h,
                                std::vector<std::uint8_t>& out_rgba) const {
        std::lock_guard lk(mu_);
        if (rgba_.empty() || width_ == 0 || height_ == 0) return false;
        out_w = width_;
        out_h = height_;
        out_rgba = rgba_;
        return true;
    }

private:
    std::atomic<bool> capture_enabled_{false};
    std::atomic<bool> single_shot_requested_{false};
    std::atomic<std::uint64_t> frames_captured_{0};
    mutable std::mutex mu_;
    std::uint32_t width_ = 0;
    std::uint32_t height_ = 0;
    std::vector<std::uint8_t> rgba_;
    std::vector<std::uint8_t> scratch_;
    bool has_non_black_ = false;
    std::uint64_t swap_count_ = 0;
    std::chrono::steady_clock::time_point last_capture_{};
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
