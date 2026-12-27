// SPDX-License-Identifier: Apache-2.0
// Private L2 AAudio stream registry and dedicated guest-thread audio pump (WASAPI / null-sink).
#pragma once

#include "nemc/common/log.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "thunk/android/audio/aaudio_types.hpp"
#include "thunk/android/audio/host_pcm_output.hpp"
#include "thunk/android/audio/wasapi_sink.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <memory>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::android::audio {

inline constexpr GuestAddr kBuilderHandleBase = 0xA0F10000ULL;
inline constexpr GuestAddr kStreamHandleBase = 0xA0F20000ULL;

struct AAudioStreamObj {
    GuestAddr handle = 0;
    AAudioBuilderConfig cfg{};
    std::int32_t sample_rate = kDefaultSampleRate;
    std::int32_t channel_count = kDefaultChannelCount;
    std::int32_t format = kAAudioFormatPcmFloat;
    std::int32_t frames_per_burst = kDefaultFramesPerBurst;
    std::int32_t buffer_capacity_frames = kDefaultBufferCapacityFrames;
    std::int32_t device_id = kDefaultDeviceId;
    std::int32_t direction = kAAudioDirectionOutput;
    GuestAddr guest_pcm_va = 0;

    std::atomic<std::int32_t> state{kAAudioStreamStateOpen};
    std::atomic<std::int32_t> buffer_size_frames{kDefaultBufferSizeFrames};
    std::atomic<std::int32_t> xrun_count{0};
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> callback_stop_requested{false};
    std::atomic<bool> using_wasapi{false};
    std::atomic<bool> logged_first_nonzero{false};
    std::atomic<std::uint64_t> callbacks_invoked{0};
    std::atomic<std::uint64_t> non_zero_callbacks{0};
    std::atomic<std::uint64_t> frames_rendered{0};
    std::atomic<std::uint32_t> peak_milli{0};

    std::mutex worker_mu;
    std::uint64_t worker_handle = 0;

#ifdef _WIN32
    HANDLE stop_event = nullptr;
#endif
    std::mutex wait_mu;
    std::condition_variable wait_cv;

    AAudioStreamObj() noexcept {
#ifdef _WIN32
        stop_event = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
#endif
    }

    ~AAudioStreamObj() noexcept {
#ifdef _WIN32
        if (stop_event) {
            ::CloseHandle(stop_event);
            stop_event = nullptr;
        }
#endif
    }

    AAudioStreamObj(const AAudioStreamObj&) = delete;
    AAudioStreamObj& operator=(const AAudioStreamObj&) = delete;

    void SignalStop() noexcept {
        stop_requested.store(true, std::memory_order_release);
#ifdef _WIN32
        if (stop_event) ::SetEvent(stop_event);
#endif
        wait_cv.notify_all();
    }

    void ResetStop() noexcept {
        stop_requested.store(false, std::memory_order_release);
        callback_stop_requested.store(false, std::memory_order_release);
#ifdef _WIN32
        if (stop_event) ::ResetEvent(stop_event);
#endif
    }

    [[nodiscard]] bool WaitForStopMs(std::uint32_t ms) noexcept {
        if (stop_requested.load(std::memory_order_acquire)) return true;
#ifdef _WIN32
        if (stop_event) return ::WaitForSingleObject(stop_event, ms) == WAIT_OBJECT_0;
#endif
        std::unique_lock<std::mutex> lk(wait_mu);
        return wait_cv.wait_for(lk, std::chrono::milliseconds(ms), [this]() {
            return stop_requested.load(std::memory_order_acquire);
        });
    }
};

inline void UpdateAtomicPeak(std::atomic<std::uint32_t>& target, float peak_abs) noexcept {
    const auto milli = static_cast<std::uint32_t>(std::clamp(peak_abs * 1000.0f, 0.0f, 100000.0f));
    std::uint32_t cur = target.load(std::memory_order_relaxed);
    while (milli > cur && !target.compare_exchange_weak(cur, milli, std::memory_order_relaxed)) {}
}

struct AAudioRegistry {
    explicit AAudioRegistry(ThunkTable& t, bool silent) : thunks(t), silent_sink(silent) {}

    ThunkTable& thunks;
    bool silent_sink = true;
    GuestAddr pump_entry_va = 0;
    std::atomic<bool> shutdown{false};

    std::mutex mu;
    std::uint64_t next_builder_id = 1;
    std::uint64_t next_stream_id = 1;
    std::uint64_t next_pcm_id = 1;
    std::unordered_map<GuestAddr, AAudioBuilderConfig> builders;
    std::unordered_map<GuestAddr, std::shared_ptr<AAudioStreamObj>> streams;
    std::unordered_map<std::uint64_t, std::shared_ptr<HostPcmOutput>> pcm_streams;
    std::vector<GuestAddr> free_pcm_buffers;

    std::atomic<std::uint64_t> streams_opened{0};
    std::atomic<std::uint64_t> streams_started{0};
    std::atomic<std::uint64_t> callbacks_invoked{0};
    std::atomic<std::uint64_t> non_zero_callbacks{0};
    std::atomic<std::uint64_t> frames_rendered{0};
    std::atomic<std::uint64_t> wasapi_streams_started{0};
    std::atomic<std::uint64_t> xruns{0};
    std::atomic<std::uint32_t> peak_milli{0};

    [[nodiscard]] GuestAddr AllocOrReusePcmBufferLocked() {
        if (!free_pcm_buffers.empty()) {
            const GuestAddr va = free_pcm_buffers.back();
            free_pcm_buffers.pop_back();
            return va;
        }
        auto reg = thunks.arena().AllocateRegion(kGuestPcmBufferBytes, kPageSize16K, mem::Prot::RW);
        return reg ? reg.value() : 0ULL;
    }

    void RecyclePcmBufferLocked(GuestAddr va) {
        if (va != 0 && free_pcm_buffers.size() < 8U) free_pcm_buffers.push_back(va);
    }

    [[nodiscard]] std::shared_ptr<AAudioStreamObj> FindStream(GuestAddr h) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = streams.find(h);
        return (it != streams.end()) ? it->second : nullptr;
    }

    void StopAllStreams() noexcept {
        shutdown.store(true, std::memory_order_release);
        try {
            std::unordered_map<std::uint64_t, std::shared_ptr<HostPcmOutput>> pcm_to_close;
            {
                std::lock_guard<std::mutex> lk(mu);
                for (const auto& [h, s] : streams) s->SignalStop();
                pcm_to_close.swap(pcm_streams);
            }
            for (const auto& [id, p] : pcm_to_close) p->SignalStop();
            for (const auto& [id, p] : pcm_to_close) p->Close();
        } catch (...) {}
    }

    void StopAndJoinStreamWorker(const std::shared_ptr<AAudioStreamObj>& stream,
                                 std::uint64_t caller_tpidr) noexcept {
        if (!stream) return;
        stream->SignalStop();
        std::uint64_t wh = 0;
        {
            std::lock_guard<std::mutex> lk(stream->worker_mu);
            wh = stream->worker_handle;
            stream->worker_handle = 0;
        }
        if (wh != 0 && wh != caller_tpidr) {
            if (auto* sp = thunks.thread_spawner()) (void)sp->JoinThread(wh);
        }
    }

    [[nodiscard]] AudioStats SnapshotStats() const noexcept {
        AudioStats out{};
        out.streams_opened = streams_opened.load(std::memory_order_relaxed);
        out.streams_started = streams_started.load(std::memory_order_relaxed);
        out.callbacks_invoked = callbacks_invoked.load(std::memory_order_relaxed);
        out.non_zero_callbacks = non_zero_callbacks.load(std::memory_order_relaxed);
        out.frames_rendered = frames_rendered.load(std::memory_order_relaxed);
        out.wasapi_streams_started = wasapi_streams_started.load(std::memory_order_relaxed);
        out.xruns = xruns.load(std::memory_order_relaxed);
        out.silent_sink = silent_sink;
        out.peak_amplitude = static_cast<float>(peak_milli.load(std::memory_order_relaxed)) / 1000.0f;
        return out;
    }

    void RunAudioPump(GuestAddr stream_handle) {
        auto stream = FindStream(stream_handle);
        if (!stream || stream->cfg.data_callback_va == 0 || stream->guest_pcm_va == 0) return;
        auto* inv = thunks.callback_invoker();
        auto* sp = thunks.thread_spawner();
        if (!inv) return;

        auto should_stop = [&]() noexcept {
            return stream->stop_requested.load(std::memory_order_acquire) ||
                   shutdown.load(std::memory_order_acquire) ||
                   (sp && sp->IsStopRequested());
        };

        const std::uint32_t frame_bytes =
            static_cast<std::uint32_t>(stream->channel_count) * BytesPerSample(stream->format);
        const std::uint32_t max_chunk_frames =
            std::max<std::uint32_t>(1U, static_cast<std::uint32_t>(kGuestPcmBufferBytes / frame_bytes));

        auto render_pcm = [&](std::uint8_t* dst_pcm, std::uint32_t total_frames) -> bool {
            std::uint32_t rendered = 0;
            bool any_nonzero = false;
            while (rendered < total_frames && !should_stop() &&
                   !stream->callback_stop_requested.load(std::memory_order_acquire)) {
                const std::uint32_t chunk = std::min(total_frames - rendered, max_chunk_frames);
                const std::size_t chunk_bytes = static_cast<std::size_t>(chunk) * frame_bytes;
                std::uint8_t* guest_ptr = thunks.arena().HostPtr(stream->guest_pcm_va);
                if (!guest_ptr || !thunks.arena().IsWritable(stream->guest_pcm_va, chunk_bytes)) {
                    stream->callback_stop_requested.store(true, std::memory_order_release);
                    break;
                }
                std::memset(guest_ptr, 0, chunk_bytes);
                auto cb_res = inv->InvokeGuestCallback(
                    stream->cfg.data_callback_va, stream->handle, stream->cfg.data_user_data_va,
                    stream->guest_pcm_va, static_cast<std::uint64_t>(chunk));
                if (!cb_res) {
                    if (!should_stop()) log::Warn("AAudio", "dataCallback stopped: " + cb_res.error());
                    stream->callback_stop_requested.store(true, std::memory_order_release);
                    break;
                }
                const PcmEnergyMetrics energy = MeasurePcmEnergy(
                    guest_ptr, static_cast<std::int32_t>(chunk), stream->channel_count, stream->format);
                stream->callbacks_invoked.fetch_add(1, std::memory_order_relaxed);
                callbacks_invoked.fetch_add(1, std::memory_order_relaxed);
                stream->frames_rendered.fetch_add(chunk, std::memory_order_relaxed);
                frames_rendered.fetch_add(chunk, std::memory_order_relaxed);
                if (energy.has_non_zero) {
                    any_nonzero = true;
                    stream->non_zero_callbacks.fetch_add(1, std::memory_order_relaxed);
                    non_zero_callbacks.fetch_add(1, std::memory_order_relaxed);
                    UpdateAtomicPeak(stream->peak_milli, energy.peak_abs);
                    UpdateAtomicPeak(peak_milli, energy.peak_abs);
                    if (!stream->logged_first_nonzero.exchange(true, std::memory_order_acq_rel)) {
                        std::ostringstream oss;
                        oss << "First non-zero PCM rendered (stream=0x" << std::hex << stream->handle
                            << std::dec << ", backend="
                            << (stream->using_wasapi.load(std::memory_order_relaxed) ? "WASAPI" : "NullSink")
                            << ", frames=" << chunk << ", peak=" << std::fixed << std::setprecision(3)
                            << energy.peak_abs << ")";
                        log::Info("AAudio", oss.str());
                    }
                }
                if (dst_pcm) {
                    std::memcpy(dst_pcm + static_cast<std::size_t>(rendered) * frame_bytes, guest_ptr, chunk_bytes);
                }
                rendered += chunk;
                if (static_cast<std::int32_t>(cb_res.value()) == kAAudioCallbackResultStop) {
                    stream->callback_stop_requested.store(true, std::memory_order_release);
                    break;
                }
            }
            if (dst_pcm && rendered < total_frames) {
                std::memset(dst_pcm + static_cast<std::size_t>(rendered) * frame_bytes, 0,
                            static_cast<std::size_t>(total_frames - rendered) * frame_bytes);
            }
            return rendered > 0 && !silent_sink && any_nonzero;
        };

#ifdef _WIN32
        if (!silent_sink && stream->direction == kAAudioDirectionOutput) {
            ScopedComMta com;
            ScopedAudioThreadPriority prio;
            WasapiOutputSink sink;
            if (com.usable() && sink.Open(stream->sample_rate, stream->channel_count, stream->format)) {
                stream->using_wasapi.store(true, std::memory_order_release);
                wasapi_streams_started.fetch_add(1, std::memory_order_relaxed);
                log::Info("AAudio",
                          "WASAPI shared event-driven stream started (" +
                              std::to_string(stream->sample_rate) + " Hz, " +
                              std::to_string(stream->channel_count) + " ch, " +
                              (stream->format == kAAudioFormatPcmI16 ? "PCM_I16" : "PCM_FLOAT") +
                              ", wasapi_buf=" + std::to_string(sink.buffer_frames()) + " frames)");
                std::uint32_t consecutive_timeouts = 0;
                std::uint32_t reconnect_attempts = 0;
                while (!should_stop() && !stream->callback_stop_requested.load(std::memory_order_acquire)) {
                    const WasapiWaitResult wr = sink.WaitForBufferOrStop(stream->stop_event, 25U);
                    if (wr == WasapiWaitResult::StopSignaled) break;
                    if (wr == WasapiWaitResult::Timeout) {
                        if (++consecutive_timeouts < kMaxWasapiTimeoutsBeforeProbe) continue;
                        consecutive_timeouts = 0;
                    } else if (wr == WasapiWaitResult::BufferReady) {
                        consecutive_timeouts = 0;
                    } else {
                        sink.Close();
                        break;
                    }
                    const WasapiWaitResult pr = sink.PumpAvailable(render_pcm);
                    if (pr == WasapiWaitResult::DeviceLost) {
                        sink.Close();
                        if (reconnect_attempts >= kMaxWasapiReconnectRetries ||
                            stream->WaitForStopMs(kWasapiReconnectBackoffMs)) {
                            log::Warn("AAudio", "WASAPI device lost; switching stream to silent null-sink");
                            break;
                        }
                        ++reconnect_attempts;
                        if (!should_stop() && sink.Open(stream->sample_rate, stream->channel_count, stream->format)) {
                            log::Info("AAudio", "WASAPI reconnected to new default audio endpoint");
                            consecutive_timeouts = 0;
                            continue;
                        }
                        log::Warn("AAudio", "WASAPI reconnect failed; switching stream to silent null-sink");
                        break;
                    }
                    if (pr != WasapiWaitResult::BufferReady) { sink.Close(); break; }
                    reconnect_attempts = 0;
                }
                sink.Close();
                stream->using_wasapi.store(false, std::memory_order_release);
            }
        }
#endif

        if (!should_stop() && !stream->callback_stop_requested.load(std::memory_order_acquire)) {
            log::Info("AAudio",
                      "NullSink audio stream active (" + std::to_string(stream->sample_rate) + " Hz, " +
                          std::to_string(stream->channel_count) + " ch, burst=" +
                          std::to_string(stream->frames_per_burst) + " frames)");
            const std::uint32_t period_ms = std::clamp<std::uint32_t>(
                static_cast<std::uint32_t>((static_cast<std::int64_t>(stream->frames_per_burst) * 1000LL) /
                                           std::max(1, stream->sample_rate)),
                4U, 25U);
            while (!should_stop() && !stream->callback_stop_requested.load(std::memory_order_acquire)) {
                (void)render_pcm(nullptr, static_cast<std::uint32_t>(stream->frames_per_burst));
                if (stream->WaitForStopMs(period_ms)) break;
            }
        }

        if (stream->callback_stop_requested.load(std::memory_order_acquire)) {
            stream->state.store(kAAudioStreamStateStopped, std::memory_order_release);
        }
        std::ostringstream oss;
        oss << "Stream 0x" << std::hex << stream->handle << std::dec
            << " stopped (callbacks=" << stream->callbacks_invoked.load(std::memory_order_relaxed)
            << ", non_zero=" << stream->non_zero_callbacks.load(std::memory_order_relaxed)
            << ", frames=" << stream->frames_rendered.load(std::memory_order_relaxed)
            << ", peak=" << std::fixed << std::setprecision(3)
            << (static_cast<float>(stream->peak_milli.load(std::memory_order_relaxed)) / 1000.0f)
            << ", xruns=" << stream->xrun_count.load(std::memory_order_relaxed) << ")";
        log::Info("AAudio", oss.str());
    }
};

inline std::shared_ptr<AAudioRegistry> AAudioRegistrySlot(const ThunkTable& thunks,
                                                          bool create,
                                                          bool silent = true) {
    static std::mutex reg_mu;
    static std::unordered_map<const ThunkTable*, std::weak_ptr<AAudioRegistry>> map;
    std::lock_guard<std::mutex> lk(reg_mu);
    for (auto it = map.begin(); it != map.end();) {
        if (it->second.expired()) it = map.erase(it);
        else ++it;
    }
    if (auto it = map.find(&thunks); it != map.end()) {
        if (auto sp = it->second.lock()) return sp;
    }
    if (!create) return nullptr;
    auto sp = std::make_shared<AAudioRegistry>(const_cast<ThunkTable&>(thunks), silent);
    map[&thunks] = sp;
    return sp;
}

} // namespace nemc::thunk::android::audio
