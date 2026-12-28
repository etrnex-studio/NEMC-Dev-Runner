// SPDX-License-Identifier: Apache-2.0
// Registers Android NDK libaaudio.so C ABI Host Thunks and lifecycle control hooks.
#include "thunk/android/audio/aaudio_shim.hpp"
#include "nemc/common/log.hpp"
#include "thunk/android/audio/aaudio_registry.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <sstream>

namespace nemc::thunk::android::audio {

namespace {

template <typename Fn>
void RegisterBuilderSetter(ThunkTable& thunks,
                           const std::shared_ptr<AAudioRegistry>& reg,
                           const char* sym,
                           std::uint8_t arg_count,
                           Fn fn) {
    (void)thunks.Register(sym, "libaaudio.so", [reg, fn](GuestCpuState& st) {
        std::lock_guard<std::mutex> lk(reg->mu);
        if (auto it = reg->builders.find(st.x[0]); it != reg->builders.end()) {
            fn(it->second, st);
        }
        st.x[0] = 0;
    }, false, arg_count);
}

void RegisterBuilderShims(ThunkTable& thunks, const std::shared_ptr<AAudioRegistry>& reg) {
    (void)thunks.Register("AAudio_createStreamBuilder", "libaaudio.so", [reg](GuestCpuState& st) {
        const GuestAddr out_va = st.x[0];
        if (out_va == 0 || !reg->thunks.arena().IsWritable(out_va, 8)) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorNull));
            return;
        }
        GuestAddr handle = 0;
        {
            std::lock_guard<std::mutex> lk(reg->mu);
            handle = kBuilderHandleBase + reg->next_builder_id++;
            reg->builders[handle] = AAudioBuilderConfig{};
        }
        (void)reg->thunks.arena().WriteBytes(out_va, &handle, 8);
        st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
    }, false, 1);

    (void)thunks.Register("AAudioStreamBuilder_delete", "libaaudio.so", [reg](GuestCpuState& st) {
        if (st.x[0] == 0) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorNull));
            return;
        }
        std::lock_guard<std::mutex> lk(reg->mu);
        const bool erased = reg->builders.erase(st.x[0]) > 0U;
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(
            erased ? kAAudioOk : kAAudioErrorInvalidHandle));
    }, false, 1);

    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setDeviceId", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.device_id = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setSampleRate", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.sample_rate = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setChannelCount", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.channel_count = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setFormat", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.format = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setSharingMode", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.sharing_mode = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setDirection", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.direction = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setBufferCapacityInFrames", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.buffer_capacity_frames = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setFramesPerDataCallback", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.frames_per_data_callback = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setPerformanceMode", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.performance_mode = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setUsage", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.usage = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setContentType", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.content_type = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setInputPreset", 2,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) { b.input_preset = static_cast<std::int32_t>(s.x[1]); });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setDataCallback", 3,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) {
                              b.data_callback_va = s.x[1];
                              b.data_user_data_va = s.x[2];
                          });
    RegisterBuilderSetter(thunks, reg, "AAudioStreamBuilder_setErrorCallback", 3,
                          [](AAudioBuilderConfig& b, const GuestCpuState& s) {
                              b.error_callback_va = s.x[1];
                              b.error_user_data_va = s.x[2];
                          });

    (void)thunks.Register("AAudioStreamBuilder_openStream", "libaaudio.so", [reg](GuestCpuState& st) {
        const GuestAddr builder_h = st.x[0];
        const GuestAddr out_va = st.x[1];
        if (out_va == 0 || !reg->thunks.arena().IsWritable(out_va, 8)) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorNull));
            return;
        }
        auto stream = std::make_shared<AAudioStreamObj>();
        {
            std::lock_guard<std::mutex> lk(reg->mu);
            auto it = reg->builders.find(builder_h);
            if (it == reg->builders.end()) {
                st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
                return;
            }
            stream->cfg = it->second;
            stream->sample_rate = ResolveSampleRate(stream->cfg.sample_rate);
            stream->channel_count = ResolveChannelCount(stream->cfg.channel_count);
            stream->format = ResolveFormat(stream->cfg.format);
            stream->direction = (stream->cfg.direction == kAAudioDirectionInput)
                                    ? kAAudioDirectionInput : kAAudioDirectionOutput;
            stream->device_id = (stream->cfg.device_id > 0) ? stream->cfg.device_id : kDefaultDeviceId;
            stream->frames_per_burst = (stream->cfg.frames_per_data_callback >= 64 &&
                                        stream->cfg.frames_per_data_callback <= 2048)
                                           ? stream->cfg.frames_per_data_callback : kDefaultFramesPerBurst;
            const std::int32_t min_cap = stream->frames_per_burst * 2;
            const std::int32_t req_cap = (stream->cfg.buffer_capacity_frames >= min_cap)
                                             ? std::min(stream->cfg.buffer_capacity_frames, 8192)
                                             : std::max(kDefaultBufferCapacityFrames, min_cap);
            stream->buffer_capacity_frames = req_cap;
            stream->buffer_size_frames.store(
                std::clamp(stream->frames_per_burst * 2, stream->frames_per_burst, req_cap),
                std::memory_order_relaxed);
            stream->guest_pcm_va = reg->AllocOrReusePcmBufferLocked();
            if (stream->guest_pcm_va == 0) {
                st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorNoMemory));
                return;
            }
            stream->handle = kStreamHandleBase + reg->next_stream_id++;
            reg->streams[stream->handle] = stream;
        }
        reg->streams_opened.fetch_add(1, std::memory_order_relaxed);
        (void)reg->thunks.arena().WriteBytes(out_va, &stream->handle, 8);
        std::ostringstream oss;
        oss << "Opened stream 0x" << std::hex << stream->handle << std::dec
            << " (rate=" << stream->sample_rate << ", ch=" << stream->channel_count
            << ", fmt=" << (stream->format == kAAudioFormatPcmI16 ? "I16" : "FLOAT")
            << ", burst=" << stream->frames_per_burst
            << ", cb=0x" << std::hex << stream->cfg.data_callback_va << std::dec
            << ", silent=" << (reg->silent_sink ? "yes" : "no") << ")";
        log::Info("AAudio", oss.str());
        st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
    }, false, 2);
}

void RegisterStreamShims(ThunkTable& thunks, const std::shared_ptr<AAudioRegistry>& reg) {
    (void)thunks.Register("AAudioStream_requestStart", "libaaudio.so", [reg](GuestCpuState& st) {
        auto stream = reg->FindStream(st.x[0]);
        if (!stream) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
            return;
        }
        if (reg->shutdown.load(std::memory_order_acquire)) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidState));
            return;
        }
        if (stream->state.load(std::memory_order_acquire) == kAAudioStreamStateStarted) {
            st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
            return;
        }
        // Reclaim any prior stopped worker (e.g., after AAUDIO_CALLBACK_RESULT_STOP) before restarting.
        reg->StopAndJoinStreamWorker(stream, st.tpidr_el0);
        stream->ResetStop();
        stream->state.store(kAAudioStreamStateStarted, std::memory_order_release);
        reg->streams_started.fetch_add(1, std::memory_order_relaxed);
        if (stream->cfg.data_callback_va != 0 && stream->direction == kAAudioDirectionOutput) {
            if (auto* sp = reg->thunks.thread_spawner()) {
                std::lock_guard<std::mutex> lk(stream->worker_mu);
                if (stream->worker_handle == 0) {
                    GuestThreadSpawnRequest req{};
                    req.start_routine = reg->pump_entry_va;
                    req.arg = stream->handle;
                    req.stack_size = 512ULL * 1024ULL;
                    req.detached = false;
                    if (auto spawned = sp->SpawnThread(req)) {
                        stream->worker_handle = spawned.value().thread_handle;
                    } else {
                        log::Debug("AAudio", "Audio pump worker spawn skipped: " + spawned.error());
                    }
                }
            }
        }
        st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
    }, false, 1);

    (void)thunks.Register("AAudioStream_requestStop", "libaaudio.so", [reg](GuestCpuState& st) {
        auto stream = reg->FindStream(st.x[0]);
        if (!stream) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
            return;
        }
        stream->state.store(kAAudioStreamStateStopping, std::memory_order_release);
        reg->StopAndJoinStreamWorker(stream, st.tpidr_el0);
        stream->state.store(kAAudioStreamStateStopped, std::memory_order_release);
        st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
    }, false, 1);

    (void)thunks.Register("AAudioStream_requestPause", "libaaudio.so", [reg](GuestCpuState& st) {
        auto stream = reg->FindStream(st.x[0]);
        if (!stream) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
            return;
        }
        reg->StopAndJoinStreamWorker(stream, st.tpidr_el0);
        stream->state.store(kAAudioStreamStatePaused, std::memory_order_release);
        st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
    }, false, 1);

    (void)thunks.Register("AAudioStream_requestFlush", "libaaudio.so", [reg](GuestCpuState& st) {
        auto stream = reg->FindStream(st.x[0]);
        if (!stream) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
            return;
        }
        stream->state.store(kAAudioStreamStateFlushed, std::memory_order_release);
        st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
    }, false, 1);

    (void)thunks.Register("AAudioStream_close", "libaaudio.so", [reg](GuestCpuState& st) {
        std::shared_ptr<AAudioStreamObj> stream;
        {
            std::lock_guard<std::mutex> lk(reg->mu);
            auto it = reg->streams.find(st.x[0]);
            if (it == reg->streams.end()) {
                st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
                return;
            }
            stream = it->second;
            reg->streams.erase(it);
        }
        stream->state.store(kAAudioStreamStateClosing, std::memory_order_release);
        reg->StopAndJoinStreamWorker(stream, st.tpidr_el0);
        stream->state.store(kAAudioStreamStateClosed, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lk(reg->mu);
            reg->RecyclePcmBufferLocked(stream->guest_pcm_va);
            stream->guest_pcm_va = 0;
        }
        st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
    }, false, 1);

    auto reg_i32_getter = [&](const char* sym, auto fn) {
        (void)thunks.Register(sym, "libaaudio.so", [reg, fn](GuestCpuState& st) {
            auto stream = reg->FindStream(st.x[0]);
            const std::int32_t v = stream ? fn(*stream) : kAAudioErrorInvalidHandle;
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(v));
        }, false, 1);
    };
    reg_i32_getter("AAudioStream_getSampleRate", [](const AAudioStreamObj& s) { return s.sample_rate; });
    reg_i32_getter("AAudioStream_getChannelCount", [](const AAudioStreamObj& s) { return s.channel_count; });
    reg_i32_getter("AAudioStream_getFormat", [](const AAudioStreamObj& s) { return s.format; });
    reg_i32_getter("AAudioStream_getFramesPerBurst", [](const AAudioStreamObj& s) { return s.frames_per_burst; });
    reg_i32_getter("AAudioStream_getBufferCapacityInFrames", [](const AAudioStreamObj& s) { return s.buffer_capacity_frames; });
    reg_i32_getter("AAudioStream_getBufferSizeInFrames", [](const AAudioStreamObj& s) {
        return s.buffer_size_frames.load(std::memory_order_acquire);
    });
    reg_i32_getter("AAudioStream_getState", [](const AAudioStreamObj& s) {
        return s.state.load(std::memory_order_acquire);
    });
    reg_i32_getter("AAudioStream_getXRunCount", [](const AAudioStreamObj& s) {
        return s.xrun_count.load(std::memory_order_acquire);
    });
    reg_i32_getter("AAudioStream_getDeviceId", [](const AAudioStreamObj& s) { return s.device_id; });
    reg_i32_getter("AAudioStream_getDirection", [](const AAudioStreamObj& s) { return s.direction; });

    (void)thunks.Register("AAudioStream_setBufferSizeInFrames", "libaaudio.so", [reg](GuestCpuState& st) {
        auto stream = reg->FindStream(st.x[0]);
        if (!stream) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
            return;
        }
        const auto req = static_cast<std::int32_t>(st.x[1]);
        const std::int32_t clamped = std::clamp(req, stream->frames_per_burst, stream->buffer_capacity_frames);
        stream->buffer_size_frames.store(clamped, std::memory_order_release);
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(clamped));
    }, false, 2);

    (void)thunks.Register("AAudioStream_waitForStateChange", "libaaudio.so", [reg](GuestCpuState& st) {
        auto stream = reg->FindStream(st.x[0]);
        if (!stream) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
            return;
        }
        const std::int32_t cur = stream->state.load(std::memory_order_acquire);
        if (st.x[2] != 0 && reg->thunks.arena().IsWritable(st.x[2], 4)) {
            (void)reg->thunks.arena().WriteBytes(st.x[2], &cur, 4);
        }
        st.x[0] = static_cast<std::uint64_t>(kAAudioOk);
    }, false, 4);

    (void)thunks.Register("AAudioStream_read", "libaaudio.so", [reg](GuestCpuState& st) {
        auto stream = reg->FindStream(st.x[0]);
        if (!stream) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
            return;
        }
        const GuestAddr buf_va = st.x[1];
        const auto frames = static_cast<std::int32_t>(st.x[2]);
        if (frames < 0) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorIllegalArgument));
            return;
        }
        const std::uint64_t bytes = static_cast<std::uint64_t>(frames) *
                                    static_cast<std::uint64_t>(stream->channel_count) *
                                    BytesPerSample(stream->format);
        if (bytes > 0) {
            if (buf_va == 0 || !reg->thunks.arena().IsWritable(buf_va, bytes)) {
                st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorNull));
                return;
            }
            std::memset(reg->thunks.arena().HostPtr(buf_va), 0, static_cast<std::size_t>(bytes));
            stream->PaceBlockingIo(frames, static_cast<std::int64_t>(st.x[3]), &reg->shutdown, reg->thunks.thread_spawner());
        }
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(frames));
    }, false, 4);

    (void)thunks.Register("AAudioStream_write", "libaaudio.so", [reg](GuestCpuState& st) {
        auto stream = reg->FindStream(st.x[0]);
        if (!stream) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorInvalidHandle));
            return;
        }
        const GuestAddr buf_va = st.x[1];
        const auto frames = static_cast<std::int32_t>(st.x[2]);
        if (frames < 0) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorIllegalArgument));
            return;
        }
        const std::uint64_t bytes = static_cast<std::uint64_t>(frames) *
                                    static_cast<std::uint64_t>(stream->channel_count) *
                                    BytesPerSample(stream->format);
        if (bytes > 0 && (buf_va == 0 || !reg->thunks.arena().Contains(buf_va, bytes))) {
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kAAudioErrorNull));
            return;
        }
        if (bytes > 0) {
            stream->PaceBlockingIo(frames, static_cast<std::int64_t>(st.x[3]), &reg->shutdown, reg->thunks.thread_spawner());
        }
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(frames));
    }, false, 4);
}

} // namespace

void StopAllAAudioStreamsForTable(const ThunkTable& thunks) noexcept {
    if (auto reg = AAudioRegistrySlot(thunks, false)) reg->StopAllStreams();
}

AudioStats QueryAudioStats(const ThunkTable& thunks) noexcept {
    if (auto reg = AAudioRegistrySlot(thunks, false)) return reg->SnapshotStats();
    return {};
}

std::uint64_t OpenHostPcmStream(ThunkTable& thunks,
                                std::int32_t sample_rate,
                                std::int32_t channel_count) {
    auto reg = AAudioRegistrySlot(thunks, true, true);
    if (!reg) return 0;
    std::uint64_t id = 0;
    HostPcmStatsSink sink_stats{
        &reg->callbacks_invoked, &reg->non_zero_callbacks, &reg->frames_rendered,
        &reg->wasapi_streams_started, &reg->peak_milli,
    };
    {
        std::lock_guard<std::mutex> lk(reg->mu);
        if (reg->shutdown.load(std::memory_order_acquire)) return 0;
        id = reg->next_pcm_id++;
    }
    auto pcm = std::make_shared<HostPcmOutput>(id, sample_rate, channel_count, reg->silent_sink, thunks, sink_stats);
    bool raced_shutdown = false;
    {
        std::lock_guard<std::mutex> lk(reg->mu);
        if (reg->shutdown.load(std::memory_order_acquire)) {
            raced_shutdown = true;
        } else {
            reg->pcm_streams[id] = pcm;
        }
    }
    if (raced_shutdown) {
        pcm->Close();
        return 0;
    }
    reg->streams_opened.fetch_add(1, std::memory_order_relaxed);
    reg->streams_started.fetch_add(1, std::memory_order_relaxed);
    return id;
}

void WriteHostPcmStreamI16(ThunkTable& thunks,
                           std::uint64_t stream_id,
                           const std::int16_t* samples,
                           std::uint32_t frame_count) {
    auto reg = AAudioRegistrySlot(thunks, false);
    if (!reg || stream_id == 0) return;
    std::shared_ptr<HostPcmOutput> pcm;
    {
        std::lock_guard<std::mutex> lk(reg->mu);
        if (auto it = reg->pcm_streams.find(stream_id); it != reg->pcm_streams.end()) pcm = it->second;
    }
    if (pcm) pcm->WriteI16(samples, frame_count);
}

void CloseHostPcmStream(ThunkTable& thunks, std::uint64_t stream_id) noexcept {
    auto reg = AAudioRegistrySlot(thunks, false);
    if (!reg || stream_id == 0) return;
    std::shared_ptr<HostPcmOutput> pcm;
    {
        std::lock_guard<std::mutex> lk(reg->mu);
        if (auto it = reg->pcm_streams.find(stream_id); it != reg->pcm_streams.end()) {
            pcm = std::move(it->second);
            reg->pcm_streams.erase(it);
        }
    }
    if (pcm) pcm->Close();
}

void RegisterAAudioShims(ThunkTable& thunks, const AndroidShimConfig& cfg) {
    auto reg = AAudioRegistrySlot(thunks, true, cfg.audio_silent_sink);
    reg->silent_sink = cfg.audio_silent_sink;
    reg->pump_entry_va = thunks.Register(
        "__nemc_aaudio_pump_entry", "libaaudio.so",
        [reg](GuestCpuState& st) {
            reg->RunAudioPump(st.x[0]);
            st.x[0] = 0;
        },
        false, 1);
    RegisterBuilderShims(thunks, reg);
    RegisterStreamShims(thunks, reg);
}

} // namespace nemc::thunk::android::audio
