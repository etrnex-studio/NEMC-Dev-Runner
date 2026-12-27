// SPDX-License-Identifier: Apache-2.0
// Live Dynarmic ARM64 AAudio dataCallback and callback-stop restart regression test cases.
#pragma once

#include "test_harness.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <thread>

namespace nemc::test_audio {

inline std::uint64_t InvokeAudioThunk(nemc::thunk::ThunkTable& thunks,
                                      const char* name,
                                      std::uint64_t x0 = 0,
                                      std::uint64_t x1 = 0,
                                      std::uint64_t x2 = 0,
                                      std::uint64_t x3 = 0) {
    const auto id = thunks.FindThunkId(name);
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = x0;
    st.x[1] = x1;
    st.x[2] = x2;
    st.x[3] = x3;
    EXPECT(thunks.Dispatch(id, st));
    return st.x[0];
}

#ifdef NEMC_HAS_DYNARMIC
inline void TestLiveArm64AAudioDataCallbackAndFastShutdown() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .audio_silent_sink = true,
    });
    EXPECT(thunks.Seal().ok());

    auto cpu = nemc::jit::CreateCpuBackend({});
    EXPECT(cpu->Initialize(arena, thunks, {}).ok());
    thunks.SetCallbackInvoker(cpu.get());
    thunks.SetThreadSpawner(cpu.get());

    // Emit ARM64 AAudioStream_dataCallback(x0=stream, x1=userData, x2=audioData, x3=numFrames):
    // writes 0.5f into audioData[0], increments *userData, returns AAUDIO_CALLBACK_RESULT_CONTINUE (0).
    auto code_res = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_res.ok());
    const std::uint32_t cb_insns[] = {
        0x52A7E004U, // movz w4, #0x3f00, lsl #16
        0xB9000044U, // str  w4, [x2]
        0xB9400025U, // ldr  w5, [x1]
        0x110004A5U, // add  w5, w5, #1
        0xB9000025U, // str  w5, [x1]
        0x52800000U, // movz w0, #0
        0xD65F03C0U, // ret
    };
    std::memcpy(arena.HostPtr(code_res.value()), cb_insns, sizeof(cb_insns));
    EXPECT(arena.Protect(code_res.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    auto data_res = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_res.ok());
    const nemc::GuestAddr out_b = data_res.value();
    const nemc::GuestAddr out_s = data_res.value() + 0x10;
    const nemc::GuestAddr user_counter_va = data_res.value() + 0x20;
    std::uint32_t zero = 0;
    std::memcpy(arena.HostPtr(user_counter_va), &zero, 4);

    EXPECT(InvokeAudioThunk(thunks, "AAudio_createStreamBuilder", out_b) == 0ULL);
    nemc::GuestAddr builder = 0;
    std::memcpy(&builder, arena.HostPtr(out_b), 8);
    (void)InvokeAudioThunk(thunks, "AAudioStreamBuilder_setDataCallback", builder, code_res.value(), user_counter_va);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStreamBuilder_openStream", builder, out_s) == 0ULL);
    nemc::GuestAddr stream = 0;
    std::memcpy(&stream, arena.HostPtr(out_s), 8);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStreamBuilder_delete", builder) == 0ULL);

    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_requestStart", stream) == 0ULL);

    const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1000);
    while (std::chrono::steady_clock::now() < wait_deadline) {
        if (nemc::thunk::GetAudioStats(thunks).non_zero_callbacks >= 3ULL) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    const auto t0 = std::chrono::steady_clock::now();
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_requestStop", stream) == 0ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_close", stream) == 0ULL);
    const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    EXPECT(stop_ms < 250);

    std::uint32_t cb_count = 0;
    std::memcpy(&cb_count, arena.HostPtr(user_counter_va), 4);
    const auto stats = nemc::thunk::GetAudioStats(thunks);
    EXPECT(cb_count >= 3U);
    EXPECT(stats.callbacks_invoked >= 3ULL);
    EXPECT(stats.non_zero_callbacks >= 3ULL);
    EXPECT(stats.frames_rendered >= 1440ULL);
    EXPECT(stats.peak_amplitude >= 0.45f && stats.peak_amplitude <= 0.55f);

    cpu->RequestStopAllThreads();
    nemc::thunk::StopAllAndroidAudio(thunks);
    cpu->JoinAllThreads();
    thunks.SetCallbackInvoker(nullptr);
    thunks.SetThreadSpawner(nullptr);
    EXPECT(cpu->ThreadStats().threads_detached_on_shutdown == 0ULL);
}

inline void TestLiveArm64AAudioRestartAfterCallbackStop() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .audio_silent_sink = true,
    });
    EXPECT(thunks.Seal().ok());

    auto cpu = nemc::jit::CreateCpuBackend({});
    EXPECT(cpu->Initialize(arena, thunks, {}).ok());
    thunks.SetCallbackInvoker(cpu.get());
    thunks.SetThreadSpawner(cpu.get());

    // Callback increments *userData and immediately returns AAUDIO_CALLBACK_RESULT_STOP (1).
    auto code_res = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_res.ok());
    const std::uint32_t stop_cb_insns[] = {
        0xB9400025U, // ldr  w5, [x1]
        0x110004A5U, // add  w5, w5, #1
        0xB9000025U, // str  w5, [x1]
        0x52800020U, // movz w0, #1 (AAUDIO_CALLBACK_RESULT_STOP)
        0xD65F03C0U, // ret
    };
    std::memcpy(arena.HostPtr(code_res.value()), stop_cb_insns, sizeof(stop_cb_insns));
    EXPECT(arena.Protect(code_res.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    auto data_res = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_res.ok());
    const nemc::GuestAddr out_b = data_res.value();
    const nemc::GuestAddr out_s = data_res.value() + 0x10;
    const nemc::GuestAddr counter_va = data_res.value() + 0x20;
    std::uint32_t zero = 0;
    std::memcpy(arena.HostPtr(counter_va), &zero, 4);

    EXPECT(InvokeAudioThunk(thunks, "AAudio_createStreamBuilder", out_b) == 0ULL);
    nemc::GuestAddr builder = 0;
    std::memcpy(&builder, arena.HostPtr(out_b), 8);
    (void)InvokeAudioThunk(thunks, "AAudioStreamBuilder_setDataCallback", builder, code_res.value(), counter_va);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStreamBuilder_openStream", builder, out_s) == 0ULL);
    nemc::GuestAddr stream = 0;
    std::memcpy(&stream, arena.HostPtr(out_s), 8);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStreamBuilder_delete", builder) == 0ULL);

    auto wait_stopped = [&](std::uint32_t expected_count) {
        const auto dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(1000);
        while (std::chrono::steady_clock::now() < dl) {
            std::uint32_t cnt = 0;
            std::memcpy(&cnt, arena.HostPtr(counter_va), 4);
            if (cnt >= expected_count && InvokeAudioThunk(thunks, "AAudioStream_getState", stream) == 10ULL) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    };

    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_requestStart", stream) == 0ULL);
    wait_stopped(1U);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getState", stream) == 10ULL); // STOPPED

    // Restarting after callback-initiated STOP must reclaim the prior worker and run again.
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_requestStart", stream) == 0ULL);
    wait_stopped(2U);
    std::uint32_t final_cnt = 0;
    std::memcpy(&final_cnt, arena.HostPtr(counter_va), 4);
    EXPECT(final_cnt >= 2U);

    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_close", stream) == 0ULL);
    cpu->RequestStopAllThreads();
    nemc::thunk::StopAllAndroidAudio(thunks);
    cpu->JoinAllThreads();
    thunks.SetCallbackInvoker(nullptr);
    thunks.SetThreadSpawner(nullptr);
    EXPECT(cpu->ThreadStats().threads_detached_on_shutdown == 0ULL);
}
#endif

} // namespace nemc::test_audio
