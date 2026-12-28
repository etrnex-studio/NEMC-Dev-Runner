// SPDX-License-Identifier: Apache-2.0
// Push-mode PCM output stream backed by Windows WASAPI shared event-driven mode or silent null-sink.
// Used by org/fmod/AudioDevice (FMOD AudioTrack output) with immutable stop event and clean joins.
#pragma once

#include "nemc/common/log.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/android/audio/aaudio_types.hpp"
#include "thunk/android/audio/wasapi_sink.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

namespace nemc::thunk::android::audio {

inline constexpr std::uint32_t kMaxWasapiTimeoutsBeforeProbe = 4U;
inline constexpr std::uint32_t kMaxWasapiReconnectRetries = 3U;
inline constexpr std::uint32_t kWasapiReconnectBackoffMs = 50U;

struct HostPcmStatsSink {
    std::atomic<std::uint64_t>* callbacks_invoked = nullptr;
    std::atomic<std::uint64_t>* non_zero_callbacks = nullptr;
    std::atomic<std::uint64_t>* frames_rendered = nullptr;
    std::atomic<std::uint64_t>* wasapi_streams_started = nullptr;
    std::atomic<std::uint32_t>* peak_milli = nullptr;
};

class HostPcmOutput {
public:
    HostPcmOutput(std::uint64_t id,
                  std::int32_t sample_rate,
                  std::int32_t channels,
                  bool silent_sink,
                  const ThunkTable& thunks,
                  HostPcmStatsSink stats)
        : id_(id),
          sample_rate_(ResolveSampleRate(sample_rate)),
          channels_(ResolveChannelCount(channels)),
          silent_sink_(silent_sink),
          thunks_(thunks),
          stats_(stats) {
        const std::size_t cap_frames = std::max<std::size_t>(
            4096U, static_cast<std::size_t>((static_cast<std::int64_t>(sample_rate_) * 120LL) / 1000LL));
        ring_samples_.resize(cap_frames * static_cast<std::size_t>(channels_), 0);
#ifdef _WIN32
        stop_event_ = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
#endif
        if (!silent_sink_) {
            StartWasapiThread();
        } else {
            log::Info("AAudio",
                      "AudioDevice NullSink stream #" + std::to_string(id_) + " opened (" +
                          std::to_string(sample_rate_) + " Hz, " + std::to_string(channels_) + " ch, PCM_I16)");
        }
    }

    ~HostPcmOutput() noexcept {
        Close();
#ifdef _WIN32
        if (stop_event_) {
            ::CloseHandle(stop_event_);
            stop_event_ = nullptr;
        }
#endif
    }

    HostPcmOutput(const HostPcmOutput&) = delete;
    HostPcmOutput& operator=(const HostPcmOutput&) = delete;

    void SignalStop() noexcept {
        stop_requested_.store(true, std::memory_order_release);
#ifdef _WIN32
        if (stop_event_) ::SetEvent(stop_event_);
#endif
        ring_cv_.notify_all();
    }

    void Close() noexcept {
        SignalStop();
        try {
            std::thread to_join;
            {
                std::lock_guard<std::mutex> lk(thread_mu_);
                if (worker_.joinable()) to_join = std::move(worker_);
            }
            if (to_join.joinable()) to_join.join();
            if (!logged_close_.exchange(true, std::memory_order_acq_rel)) {
                std::ostringstream oss;
                oss << "AudioDevice stream #" << id_ << " stopped (writes="
                    << writes_.load(std::memory_order_relaxed)
                    << ", non_zero=" << non_zero_writes_.load(std::memory_order_relaxed)
                    << ", frames=" << frames_.load(std::memory_order_relaxed)
                    << ", peak=" << std::fixed << std::setprecision(3)
                    << (static_cast<float>(peak_milli_.load(std::memory_order_relaxed)) / 1000.0f) << ")";
                log::Info("AAudio", oss.str());
            }
        } catch (...) {}
    }

    void WriteI16(const std::int16_t* samples, std::uint32_t frame_count) {
        if (!samples || frame_count == 0 || ShouldStop()) return;

        const PcmEnergyMetrics energy = MeasurePcmEnergy(
            reinterpret_cast<const std::uint8_t*>(samples),
            static_cast<std::int32_t>(frame_count), channels_, kAAudioFormatPcmI16);
        writes_.fetch_add(1, std::memory_order_relaxed);
        frames_.fetch_add(frame_count, std::memory_order_relaxed);
        if (stats_.callbacks_invoked) stats_.callbacks_invoked->fetch_add(1, std::memory_order_relaxed);
        if (stats_.frames_rendered) stats_.frames_rendered->fetch_add(frame_count, std::memory_order_relaxed);
        if (energy.has_non_zero) {
            non_zero_writes_.fetch_add(1, std::memory_order_relaxed);
            if (stats_.non_zero_callbacks) stats_.non_zero_callbacks->fetch_add(1, std::memory_order_relaxed);
            UpdatePeakAtomic(peak_milli_, energy.peak_abs);
            if (stats_.peak_milli) UpdatePeakAtomic(*stats_.peak_milli, energy.peak_abs);
            if (!logged_first_nonzero_.exchange(true, std::memory_order_acq_rel)) {
                std::ostringstream oss;
                oss << "First non-zero PCM rendered (AudioDevice #" << id_ << ", backend="
                    << (wasapi_active_.load(std::memory_order_acquire) ? "WASAPI" : "NullSink")
                    << ", frames=" << frame_count << ", peak=" << std::fixed << std::setprecision(3)
                    << energy.peak_abs << ")";
                log::Info("AAudio", oss.str());
            }
        }

        if (!wasapi_active_.load(std::memory_order_acquire)) {
            PaceSilentWrite(frame_count);
            return;
        }

        const std::size_t total_samples = static_cast<std::size_t>(frame_count) * static_cast<std::size_t>(channels_);
        std::size_t pushed = 0;
        std::unique_lock<std::mutex> lk(ring_mu_);
        while (pushed < total_samples && !ShouldStop() && wasapi_active_.load(std::memory_order_acquire)) {
            const std::size_t cap = ring_samples_.size();
            const std::size_t avail_space = cap - ring_count_;
            if (avail_space == 0) {
                ring_cv_.wait_for(lk, std::chrono::milliseconds(15), [this, cap]() {
                    return ShouldStop() || !wasapi_active_.load(std::memory_order_acquire) || ring_count_ < cap;
                });
                continue;
            }
            const std::size_t take = std::min(total_samples - pushed, avail_space);
            const std::size_t first = std::min(take, cap - ring_write_);
            std::memcpy(ring_samples_.data() + ring_write_, samples + pushed, first * sizeof(std::int16_t));
            if (take > first) {
                std::memcpy(ring_samples_.data(), samples + pushed + first, (take - first) * sizeof(std::int16_t));
            }
            ring_write_ = (ring_write_ + take) % cap;
            ring_count_ += take;
            pushed += take;
        }
    }

private:
    static void UpdatePeakAtomic(std::atomic<std::uint32_t>& target, float peak_abs) noexcept {
        const auto milli = static_cast<std::uint32_t>(std::clamp(peak_abs * 1000.0f, 0.0f, 100000.0f));
        std::uint32_t cur = target.load(std::memory_order_relaxed);
        while (milli > cur && !target.compare_exchange_weak(cur, milli, std::memory_order_relaxed)) {}
    }

    [[nodiscard]] bool ShouldStop() const noexcept {
        if (stop_requested_.load(std::memory_order_acquire)) return true;
        if (const auto* sp = thunks_.thread_spawner()) {
            if (sp->IsStopRequested()) return true;
        }
        return false;
    }

    [[nodiscard]] bool WaitForStopMs(std::uint32_t ms) noexcept {
        if (ShouldStop()) return true;
        std::uint32_t remaining = ms;
        while (remaining > 0U && !ShouldStop()) {
            const std::uint32_t slice = std::min<std::uint32_t>(remaining, 25U);
#ifdef _WIN32
            if (stop_event_) {
                if (::WaitForSingleObject(stop_event_, slice) == WAIT_OBJECT_0) return true;
            } else {
                std::unique_lock<std::mutex> lk(ring_mu_);
                if (ring_cv_.wait_for(lk, std::chrono::milliseconds(slice), [this]() { return ShouldStop(); })) {
                    return true;
                }
            }
#else
            std::unique_lock<std::mutex> lk(ring_mu_);
            if (ring_cv_.wait_for(lk, std::chrono::milliseconds(slice), [this]() { return ShouldStop(); })) {
                return true;
            }
#endif
            remaining -= slice;
        }
        return ShouldStop();
    }

    void PaceSilentWrite(std::uint32_t frame_count) noexcept {
        if (ShouldStop()) return;
        const std::int64_t frame_us = std::clamp<std::int64_t>(
            (static_cast<std::int64_t>(frame_count) * 1'000'000LL) / std::max(1, sample_rate_),
            1000LL, 250'000LL);
        const auto now = std::chrono::steady_clock::now();
        const auto dur = std::chrono::microseconds(frame_us);
        std::chrono::steady_clock::time_point target{};
        {
            std::lock_guard<std::mutex> lk(ring_mu_);
            if (next_silent_deadline_ == std::chrono::steady_clock::time_point{} ||
                now > next_silent_deadline_ + std::chrono::milliseconds(50)) {
                next_silent_deadline_ = now + dur;
            } else {
                next_silent_deadline_ += dur;
            }
            target = next_silent_deadline_;
        }
        const auto rem = target - now;
        if (rem > std::chrono::microseconds::zero()) {
            const auto rem_us = std::chrono::duration_cast<std::chrono::microseconds>(rem).count();
            const auto wait_ms = static_cast<std::uint32_t>(
                std::clamp<std::int64_t>((rem_us + 999LL) / 1000LL, 1LL, 250LL));
            (void)WaitForStopMs(wait_ms);
        }
    }

    void StartWasapiThread() {
#ifdef _WIN32
        wasapi_active_.store(true, std::memory_order_release);
        std::lock_guard<std::mutex> lk(thread_mu_);
        worker_ = std::thread([this]() { RunWasapiLoop(); });
#endif
    }

#ifdef _WIN32
    void RunWasapiLoop() {
        ScopedComMta com;
        ScopedAudioThreadPriority prio;
        WasapiOutputSink sink;
        if (!com.usable() || !sink.Open(sample_rate_, channels_, kAAudioFormatPcmI16)) {
            wasapi_active_.store(false, std::memory_order_release);
            ring_cv_.notify_all();
            return;
        }
        if (stats_.wasapi_streams_started) stats_.wasapi_streams_started->fetch_add(1, std::memory_order_relaxed);
        log::Info("AAudio",
                  "AudioDevice WASAPI shared event-driven stream #" + std::to_string(id_) + " started (" +
                      std::to_string(sample_rate_) + " Hz, " + std::to_string(channels_) +
                      " ch, PCM_I16, wasapi_buf=" + std::to_string(sink.buffer_frames()) + " frames)");

        auto fill_fn = [&](std::uint8_t* dst, std::uint32_t avail_frames) -> bool {
            const std::size_t need = static_cast<std::size_t>(avail_frames) * static_cast<std::size_t>(channels_);
            auto* out_i16 = reinterpret_cast<std::int16_t*>(dst);
            std::size_t got = 0;
            {
                std::lock_guard<std::mutex> lk(ring_mu_);
                const std::size_t cap = ring_samples_.size();
                got = std::min(need, ring_count_);
                if (got > 0) {
                    const std::size_t first = std::min(got, cap - ring_read_);
                    std::memcpy(out_i16, ring_samples_.data() + ring_read_, first * sizeof(std::int16_t));
                    if (got > first) {
                        std::memcpy(out_i16 + first, ring_samples_.data(), (got - first) * sizeof(std::int16_t));
                    }
                    ring_read_ = (ring_read_ + got) % cap;
                    ring_count_ -= got;
                }
            }
            if (got > 0) ring_cv_.notify_all();
            if (got < need) {
                std::memset(out_i16 + got, 0, (need - got) * sizeof(std::int16_t));
            }
            return got > 0;
        };

        std::uint32_t consecutive_timeouts = 0;
        std::uint32_t reconnect_attempts = 0;
        while (!ShouldStop()) {
            const WasapiWaitResult wr = sink.WaitForBufferOrStop(stop_event_, 25U);
            if (wr == WasapiWaitResult::StopSignaled) break;
            if (wr == WasapiWaitResult::Timeout) {
                if (++consecutive_timeouts < kMaxWasapiTimeoutsBeforeProbe) continue;
                consecutive_timeouts = 0;
            } else if (wr == WasapiWaitResult::BufferReady) {
                consecutive_timeouts = 0;
            } else {
                break;
            }
            const WasapiWaitResult pr = sink.PumpAvailable(fill_fn);
            if (pr == WasapiWaitResult::DeviceLost) {
                sink.Close();
                if (reconnect_attempts >= kMaxWasapiReconnectRetries || WaitForStopMs(kWasapiReconnectBackoffMs)) {
                    log::Warn("AAudio", "AudioDevice WASAPI device lost; switching to silent null-sink");
                    break;
                }
                ++reconnect_attempts;
                if (!ShouldStop() && sink.Open(sample_rate_, channels_, kAAudioFormatPcmI16)) {
                    log::Info("AAudio", "AudioDevice WASAPI reconnected to new default audio endpoint");
                    consecutive_timeouts = 0;
                    continue;
                }
                log::Warn("AAudio", "AudioDevice WASAPI reconnect failed; switching to silent null-sink");
                break;
            }
            if (pr != WasapiWaitResult::BufferReady) break;
            reconnect_attempts = 0;
        }

        sink.Close();
        wasapi_active_.store(false, std::memory_order_release);
        ring_cv_.notify_all();
    }
#endif

    std::uint64_t id_ = 0;
    std::int32_t sample_rate_ = kDefaultSampleRate;
    std::int32_t channels_ = kDefaultChannelCount;
    bool silent_sink_ = true;
    const ThunkTable& thunks_;
    HostPcmStatsSink stats_{};

    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> wasapi_active_{false};
    std::atomic<bool> logged_first_nonzero_{false};
    std::atomic<bool> logged_close_{false};
    std::atomic<std::uint64_t> writes_{0};
    std::atomic<std::uint64_t> non_zero_writes_{0};
    std::atomic<std::uint64_t> frames_{0};
    std::atomic<std::uint32_t> peak_milli_{0};

    std::mutex ring_mu_;
    std::condition_variable ring_cv_;
    std::vector<std::int16_t> ring_samples_;
    std::size_t ring_read_ = 0;
    std::size_t ring_write_ = 0;
    std::size_t ring_count_ = 0;
    std::chrono::steady_clock::time_point next_silent_deadline_{};

    std::mutex thread_mu_;
    std::thread worker_;
#ifdef _WIN32
    HANDLE stop_event_ = nullptr;
#endif
};

} // namespace nemc::thunk::android::audio
