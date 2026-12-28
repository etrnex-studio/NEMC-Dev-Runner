// SPDX-License-Identifier: Apache-2.0
// Unit tests for libaaudio.so shims, org/fmod/FMOD & AudioDevice JNI, dlopen, and teardown safety.
#include "test_audio_live_cases.hpp"
#include "test_harness.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

namespace {

using nemc::test_audio::InvokeAudioThunk;

void TestFmodJniAndDlopenAAudio() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .audio_silent_sink = true,
    });
    nemc::elf::Linker linker(arena, thunks);
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize().ok());

    auto scratch_res = arena.AllocateRegion(0x4000, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch_res.ok());
    const nemc::GuestAddr scratch = scratch_res.value();

    // 1. Verify dlopen("libaaudio.so") + dlsym("AAudio_createStreamBuilder") succeed.
    const char* lib_name = "libaaudio.so";
    const char* sym_name = "AAudio_createStreamBuilder";
    std::memcpy(arena.HostPtr(scratch), lib_name, std::strlen(lib_name) + 1);
    std::memcpy(arena.HostPtr(scratch + 0x100), sym_name, std::strlen(sym_name) + 1);
    const std::uint64_t dl_handle = InvokeAudioThunk(thunks, "dlopen", scratch, 2);
    EXPECT(dl_handle != 0);
    const std::uint64_t create_sym = InvokeAudioThunk(thunks, "dlsym", dl_handle, scratch + 0x100);
    EXPECT(create_sym != 0 && create_sym == thunks.FindStubAddr("AAudio_createStreamBuilder"));

    // 2. Verify org/fmod/FMOD JNI methods return realistic Android AAudio capabilities.
    auto jni_call = [&](const char* slot_name, std::uint64_t a1, std::uint64_t a2 = 0, std::uint64_t a3 = 0) {
        return InvokeAudioThunk(thunks, slot_name, jvm.jni_env_ptr(), a1, a2, a3);
    };
    auto put_str = [&](std::size_t off, const char* s) {
        std::memcpy(arena.HostPtr(scratch + off), s, std::strlen(s) + 1);
        return scratch + off;
    };
    const std::uint64_t fmod_cls = jni_call("JNINativeInterface::FindClass", put_str(0x200, "org/fmod/FMOD"));
    EXPECT(fmod_cls != 0);

    auto call_static_prim = [&](const char* method, const char* sig, std::uint64_t arg0 = 0) {
        const std::uint64_t mid = jni_call(
            "JNINativeInterface::GetStaticMethodID", fmod_cls, put_str(0x280, method), put_str(0x300, sig));
        EXPECT(mid != 0);
        return jni_call("JNINativeInterface::CallPrimMethod", fmod_cls, mid, arg0);
    };
    EXPECT(call_static_prim("checkInit", "()Z") == 1ULL);
    EXPECT(call_static_prim("supportsAAudio", "()Z") == 1ULL);
    EXPECT(call_static_prim("supportsLowLatency", "()Z") == 1ULL);
    EXPECT(call_static_prim("lowLatencyFlag", "()Z") == 1ULL);
    EXPECT(call_static_prim("proAudioFlag", "()Z") == 0ULL);
    EXPECT(call_static_prim("isBluetoothOn", "()Z") == 0ULL);
    EXPECT(call_static_prim("getOutputSampleRate", "()I") == 48000ULL);
    EXPECT(call_static_prim("getOutputBlockSize", "()I") == 480ULL);
    EXPECT(call_static_prim("getDeviceType", "(I)I", 1ULL) == 2ULL);
    EXPECT(static_cast<std::int64_t>(call_static_prim("fileDescriptorFromUri", "(Ljava/lang/String;)I", 0ULL)) == -1);

    const std::uint64_t mid_devs = jni_call(
        "JNINativeInterface::GetStaticMethodID", fmod_cls, put_str(0x280, "getDevices"), put_str(0x300, "(I)[I"));
    const std::uint64_t out_arr = jni_call("JNINativeInterface::CallObjectMethod", fmod_cls, mid_devs, 2ULL);
    EXPECT(out_arr != 0 && jni_call("JNINativeInterface::GetArrayLength", out_arr) == 1ULL);
    const std::uint64_t elem_va = jni_call("JNINativeInterface::GetArrayElements", out_arr, 0ULL);
    EXPECT(elem_va != 0);
    std::int32_t dev_id = 0;
    std::memcpy(&dev_id, arena.HostPtr(elem_va), sizeof(dev_id));
    EXPECT(dev_id == 1);

    const std::uint64_t in_arr = jni_call("JNINativeInterface::CallObjectMethod", fmod_cls, mid_devs, 1ULL);
    EXPECT(in_arr != 0 && jni_call("JNINativeInterface::GetArrayLength", in_arr) == 0ULL);

    const std::uint64_t mid_name = jni_call(
        "JNINativeInterface::GetStaticMethodID", fmod_cls,
        put_str(0x280, "getDeviceName"), put_str(0x300, "(I)Ljava/lang/String;"));
    EXPECT(!jvm.ReadStringHandle(jni_call("JNINativeInterface::CallObjectMethod", fmod_cls, mid_name, 1ULL)).empty());

    const std::uint64_t mid_am = jni_call(
        "JNINativeInterface::GetStaticMethodID", fmod_cls,
        put_str(0x280, "getAssetManager"), put_str(0x300, "()Landroid/content/res/AssetManager;"));
    EXPECT(jni_call("JNINativeInterface::CallObjectMethod", fmod_cls, mid_am) != 0);

    // 3. Verify org/fmod/AudioDevice push-mode PCM_I16 lifecycle + bounds/leak regressions.
    const std::uint64_t adev_cls = jni_call("JNINativeInterface::FindClass", put_str(0x200, "org/fmod/AudioDevice"));
    const std::uint64_t adev_obj = jni_call("JNINativeInterface::AllocObject", adev_cls);
    const std::uint64_t mid_init = jni_call(
        "JNINativeInterface::GetMethodID", adev_cls, put_str(0x280, "init"), put_str(0x300, "(IIII)Z"));
    const std::uint64_t mid_write = jni_call(
        "JNINativeInterface::GetMethodID", adev_cls, put_str(0x280, "write"), put_str(0x300, "([SI)V"));
    const std::uint64_t mid_close = jni_call(
        "JNINativeInterface::GetMethodID", adev_cls, put_str(0x280, "close"), put_str(0x300, "()V"));
    EXPECT(adev_cls != 0 && adev_obj != 0 && mid_init != 0 && mid_write != 0 && mid_close != 0);

    auto invoke_init = [&](std::uint64_t obj, std::uint64_t ch, std::uint64_t sr) {
        const auto id = thunks.FindThunkId("JNINativeInterface::CallPrimMethod");
        nemc::thunk::GuestCpuState st{};
        st.x[0] = jvm.jni_env_ptr();
        st.x[1] = obj;
        st.x[2] = mid_init;
        st.x[3] = ch;
        st.x[4] = sr;
        st.x[5] = 1024ULL;
        st.x[6] = 4ULL;
        EXPECT(thunks.Dispatch(id, st));
        return st.x[0];
    };
    auto invoke_write = [&](std::uint64_t arr, std::int64_t len) {
        const auto id = thunks.FindThunkId("JNINativeInterface::CallPrimMethod");
        nemc::thunk::GuestCpuState st{};
        st.x[0] = jvm.jni_env_ptr();
        st.x[1] = adev_obj;
        st.x[2] = mid_write;
        st.x[3] = arr;
        st.x[4] = static_cast<std::uint64_t>(len);
        EXPECT(thunks.Dispatch(id, st));
    };

    EXPECT(invoke_init(adev_obj, 2ULL, 48000ULL) == 1ULL);
    const std::uint64_t short_arr = jni_call("JNINativeInterface::NewPrimArray_3", 64ULL);
    const std::uint64_t short_va = jni_call("JNINativeInterface::GetArrayElements", short_arr, 0ULL);
    EXPECT(short_arr != 0 && short_va != 0);
    const std::int16_t sample_val = 16384;
    std::memcpy(arena.HostPtr(short_va), &sample_val, sizeof(sample_val));
    invoke_write(short_arr, 64);
    (void)jni_call("JNINativeInterface::CallPrimMethod", adev_obj, mid_close);
    const auto astats = nemc::thunk::GetAudioStats(thunks);
    EXPECT(astats.streams_opened >= 1ULL && astats.non_zero_callbacks >= 1ULL &&
           astats.frames_rendered >= 32ULL && astats.peak_amplitude >= 0.45f);

    // Duplicate init replaces prior stream cleanly; channels > 8 clamped; bad arrays ignored.
    EXPECT(invoke_init(adev_obj, 16ULL, 48000ULL) == 1ULL);
    EXPECT(invoke_init(adev_obj, 16ULL, 48000ULL) == 1ULL);
    EXPECT(invoke_init(0x99999999ULL, 2ULL, 48000ULL) == 0ULL);

    const auto before_bad = nemc::thunk::GetAudioStats(thunks).callbacks_invoked;
    const std::uint64_t byte_arr = jni_call("JNINativeInterface::NewPrimArray_1", 16ULL);
    EXPECT(byte_arr != 0);
    invoke_write(byte_arr, 16);
    invoke_write(short_arr, -10);
    invoke_write(short_arr, 0);
    EXPECT(nemc::thunk::GetAudioStats(thunks).callbacks_invoked == before_bad);
    invoke_write(short_arr, 99999);
    EXPECT(nemc::thunk::GetAudioStats(thunks).callbacks_invoked == before_bad + 1ULL);
    (void)jni_call("JNINativeInterface::CallPrimMethod", adev_obj, mid_close);
}

void TestConsecutiveThunkTableAudioLifecycles() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    for (int round = 0; round < 2; ++round) {
        auto thunks = std::make_unique<nemc::thunk::ThunkTable>(arena);
        EXPECT(thunks->Initialize().ok());
        nemc::thunk::RegisterAndroidAndGraphicsShims(*thunks, nemc::thunk::AndroidShimConfig{
            .audio_silent_sink = true,
        });
        const std::uint64_t sid = nemc::thunk::OpenHostAudioOutput(*thunks, 48000, 2);
        EXPECT(sid != 0);
        const std::int16_t pcm[4] = {12000, -12000, 8000, -8000};
        nemc::thunk::WriteHostAudioOutputI16(*thunks, sid, pcm, 2U);
        const auto st = nemc::thunk::GetAudioStats(*thunks);
        EXPECT(st.streams_opened == 1ULL && st.non_zero_callbacks == 1ULL && st.frames_rendered == 2ULL);
        nemc::thunk::StopAllAndroidAudio(*thunks);
        EXPECT(nemc::thunk::OpenHostAudioOutput(*thunks, 48000, 2) == 0ULL);
    }
}

void TestAAudioBuilderStreamLifecycleAndRead() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .audio_silent_sink = true,
    });

    auto mem_res = arena.AllocateRegion(0x4000, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem_res.ok());
    const nemc::GuestAddr out_builder_va = mem_res.value();
    const nemc::GuestAddr out_stream_va = mem_res.value() + 0x10;
    const nemc::GuestAddr pcm_read_va = mem_res.value() + 0x100;

    EXPECT(InvokeAudioThunk(thunks, "AAudio_createStreamBuilder", out_builder_va) == 0ULL);
    nemc::GuestAddr builder = 0;
    std::memcpy(&builder, arena.HostPtr(out_builder_va), 8);
    EXPECT(builder != 0);

    (void)InvokeAudioThunk(thunks, "AAudioStreamBuilder_setDirection", builder, 0ULL);
    (void)InvokeAudioThunk(thunks, "AAudioStreamBuilder_setPerformanceMode", builder, 12ULL);
    (void)InvokeAudioThunk(thunks, "AAudioStreamBuilder_setUsage", builder, 14ULL);
    (void)InvokeAudioThunk(thunks, "AAudioStreamBuilder_setBufferCapacityInFrames", builder, 2048ULL);
    (void)InvokeAudioThunk(thunks, "AAudioStreamBuilder_setDeviceId", builder, 0ULL);

    EXPECT(InvokeAudioThunk(thunks, "AAudioStreamBuilder_openStream", builder, out_stream_va) == 0ULL);
    nemc::GuestAddr stream = 0;
    std::memcpy(&stream, arena.HostPtr(out_stream_va), 8);
    EXPECT(stream != 0);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStreamBuilder_delete", builder) == 0ULL);

    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getSampleRate", stream) == 48000ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getChannelCount", stream) == 2ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getFormat", stream) == 2ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getFramesPerBurst", stream) == 480ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getBufferCapacityInFrames", stream) == 2048ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getDeviceId", stream) == 1ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getState", stream) == 2ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getXRunCount", stream) == 0ULL);

    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_setBufferSizeInFrames", stream, 1440ULL) == 1440ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getBufferSizeInFrames", stream) == 1440ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_setBufferSizeInFrames", stream, 99999ULL) == 2048ULL);

    std::memset(arena.HostPtr(pcm_read_va), 0x5A, 64);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_read", stream, pcm_read_va, 8ULL, 0ULL) == 8ULL);
    for (std::size_t i = 0; i < 64; ++i) EXPECT(arena.HostPtr(pcm_read_va)[i] == 0);
    EXPECT(static_cast<std::int64_t>(InvokeAudioThunk(thunks, "AAudioStream_write", stream, 0ULL, 8ULL, 0ULL)) == -886);

    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_requestStart", stream) == 0ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getState", stream) == 4ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_requestStop", stream) == 0ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_getState", stream) == 10ULL);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_close", stream) == 0ULL);
    EXPECT(static_cast<std::int64_t>(InvokeAudioThunk(thunks, "AAudioStreamBuilder_delete", 0ULL)) == -886);
    EXPECT(static_cast<std::int64_t>(InvokeAudioThunk(thunks, "AAudioStream_read", 0xDEADULL, pcm_read_va, 4ULL, 0ULL)) == -892);
    EXPECT(static_cast<std::int64_t>(InvokeAudioThunk(thunks, "AAudioStream_write", 0xDEADULL, pcm_read_va, 4ULL, 0ULL)) == -892);

    const auto stats = nemc::thunk::GetAudioStats(thunks);
    EXPECT(stats.streams_opened == 1 && stats.streams_started == 1 && stats.silent_sink);
}

void TestSilentSinkRealTimePacingAndImmediateAbort() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .audio_silent_sink = true,
    });

    // 1. Silent-sink HostPcmOutput paces at true real-time cadence (4 * 960 frames @ 24 kHz = 160 ms).
    const std::uint64_t sid1 = nemc::thunk::OpenHostAudioOutput(thunks, 24000, 2);
    EXPECT(sid1 != 0);
    const std::vector<std::int16_t> buf_960(960U * 2U, 0);
    const auto pace_t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 4; ++i) {
        nemc::thunk::WriteHostAudioOutputI16(thunks, sid1, buf_960.data(), 960U);
    }
    const auto pace_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - pace_t0).count();
    EXPECT(pace_ms >= 100 && pace_ms < 800);

    // 2. CloseHostAudioOutput aborts an in-flight 200 ms silent write immediately (< 50 ms).
    const std::vector<std::int16_t> buf_4800(4800U * 2U, 0);
    std::atomic<bool> entered_write{false};
    std::thread writer1([&]() {
        entered_write.store(true, std::memory_order_release);
        nemc::thunk::WriteHostAudioOutputI16(thunks, sid1, buf_4800.data(), 4800U);
    });
    while (!entered_write.load(std::memory_order_acquire)) std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    const auto close_t0 = std::chrono::steady_clock::now();
    nemc::thunk::CloseHostAudioOutput(thunks, sid1);
    writer1.join();
    const auto close_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - close_t0).count();
    EXPECT(close_ms < 50);

    // 3. Blocking AAudioStream_write paces at real-time cadence; non-blocking (timeout=0) stays instant.
    auto mem_res = arena.AllocateRegion(0x4000, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem_res.ok());
    const nemc::GuestAddr out_b = mem_res.value(), out_s = mem_res.value() + 0x10, pcm_va = mem_res.value() + 0x100;
    EXPECT(InvokeAudioThunk(thunks, "AAudio_createStreamBuilder", out_b) == 0ULL);
    nemc::GuestAddr builder = 0, stream = 0;
    std::memcpy(&builder, arena.HostPtr(out_b), 8);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStreamBuilder_openStream", builder, out_s) == 0ULL);
    std::memcpy(&stream, arena.HostPtr(out_s), 8);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStreamBuilder_delete", builder) == 0ULL);
    const auto nb_t0 = std::chrono::steady_clock::now();
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_write", stream, pcm_va, 480ULL, 0ULL) == 480ULL);
    EXPECT(std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - nb_t0).count() < 20);
    const auto blk_t0 = std::chrono::steady_clock::now();
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_write", stream, pcm_va, 1920ULL, 200'000'000ULL) == 1920ULL);
    EXPECT(std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - blk_t0).count() >= 25);
    EXPECT(InvokeAudioThunk(thunks, "AAudioStream_close", stream) == 0ULL);

    // 4. StopAllAndroidAudio aborts an in-flight silent HostPcmOutput write immediately (< 50 ms).
    const std::uint64_t sid2 = nemc::thunk::OpenHostAudioOutput(thunks, 24000, 2);
    EXPECT(sid2 != 0);
    std::atomic<bool> entered_write2{false};
    std::thread writer2([&]() {
        entered_write2.store(true, std::memory_order_release);
        nemc::thunk::WriteHostAudioOutputI16(thunks, sid2, buf_4800.data(), 4800U);
    });
    while (!entered_write2.load(std::memory_order_acquire)) std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    const auto stop_t0 = std::chrono::steady_clock::now();
    nemc::thunk::StopAllAndroidAudio(thunks);
    writer2.join();
    const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - stop_t0).count();
    EXPECT(stop_ms < 50);
}

} // namespace

void RunAudioAAudioTests() {
    TestFmodJniAndDlopenAAudio();
    TestConsecutiveThunkTableAudioLifecycles();
    TestAAudioBuilderStreamLifecycleAndRead();
    TestSilentSinkRealTimePacingAndImmediateAbort();
#ifdef NEMC_HAS_DYNARMIC
    nemc::test_audio::TestLiveArm64AAudioDataCallbackAndFastShutdown();
    nemc::test_audio::TestLiveArm64AAudioRestartAfterCallbackStop();
#endif
}
