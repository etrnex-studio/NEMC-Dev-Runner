// SPDX-License-Identifier: Apache-2.0
// Milestone-7 tests: lock-free ThunkTable concurrency, dense GL handles, on-demand capture,
// interactive close-exit seam, storage-location JNI regression, and Python/JS callback bridge.
#include "test_harness.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

namespace {

nemc::thunk::GuestCpuState CallJniMethod(nemc::mem::FastmemArena& arena,
                                         nemc::thunk::ThunkTable& thunks,
                                         nemc::GuestAddr env, std::size_t slot,
                                         std::uint64_t a1 = 0, std::uint64_t a2 = 0,
                                         std::uint64_t a3 = 0, std::uint64_t a4 = 0,
                                         std::uint64_t a5 = 0) {
    nemc::GuestAddr vtable = 0, fn = 0;
    EXPECT(arena.ReadBytes(env, &vtable, 8));
    EXPECT(arena.ReadBytes(vtable + slot * 8ULL, &fn, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn, &insn, 4));
    const auto id = DecodeStubThunkId(insn);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = env; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3; st.x[4] = a4; st.x[5] = a5;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

void TestSealedLockFreeThunkDispatchConcurrency() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());

    std::atomic<std::uint64_t> call_counter{0};
    std::vector<nemc::GuestAddr> stubs;
    std::vector<nemc::ThunkId> ids;
    for (int i = 0; i < 16; ++i) {
        const std::string sym = "m7_concurrent_thunk_" + std::to_string(i);
        const nemc::GuestAddr stub = thunks.Register(
            sym, "libm7test.so", [i, &call_counter](nemc::thunk::GuestCpuState& st) {
                call_counter.fetch_add(1, std::memory_order_relaxed);
                st.x[0] = st.x[0] + static_cast<std::uint64_t>(i + 1);
            });
        EXPECT(stub != 0);
        std::uint32_t insn = 0;
        EXPECT(arena.ReadBytes(stub, &insn, 4));
        stubs.push_back(stub);
        ids.push_back(DecodeStubThunkId(insn));
    }
    EXPECT(thunks.Seal().ok());
    EXPECT(thunks.is_sealed());

    constexpr int kThreads = 8;
    constexpr int kIters = 20000;
    std::atomic<bool> all_ok{true};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            for (int iter = 0; iter < kIters; ++iter) {
                const std::size_t idx = static_cast<std::size_t>((t + iter) & 15);
                const auto* d1 = thunks.Lookup(ids[idx]);
                const auto* d2 = thunks.LookupByStubAddr(stubs[idx]);
                if (!d1 || !d2 || d1 != d2) {
                    all_ok.store(false, std::memory_order_relaxed);
                    return;
                }
                nemc::thunk::GuestCpuState st{};
                st.x[0] = static_cast<std::uint64_t>(iter);
                if (!thunks.Dispatch(ids[idx], st) ||
                    st.x[0] != static_cast<std::uint64_t>(iter) + idx + 1) {
                    all_ok.store(false, std::memory_order_relaxed);
                    return;
                }
            }
        });
    }
    for (auto& w : workers) w.join();

    EXPECT(all_ok.load());
    EXPECT(call_counter.load() == static_cast<std::uint64_t>(kThreads) * kIters);
}

void TestDenseGlHandlesAndOnDemandCaptureToggle() {
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    EXPECT(!gfx->IsCaptureEnabled());

    const std::uint64_t dpy = gfx->EglGetDisplay(0);
    std::int32_t maj = 0, min = 0;
    EXPECT(gfx->EglInitialize(dpy, &maj, &min));
    const std::uint64_t surf = gfx->EglCreateWindowSurface(dpy, 1, 1);
    const std::uint64_t ctx = gfx->EglCreateContext(dpy, 1, 0, nullptr);
    EXPECT(gfx->EglMakeCurrent(dpy, surf, surf, ctx));

    // Dense GL object allocation, bind, delete, and stats integrity.
    std::vector<std::uint32_t> bufs(128, 0);
    std::vector<std::uint32_t> texs(128, 0);
    std::vector<std::uint32_t> vaos(64, 0);
    gfx->GlGenObjects(nemc::thunk::GlObjectKind::Buffer, 128, bufs.data());
    gfx->GlGenObjects(nemc::thunk::GlObjectKind::Texture, 128, texs.data());
    gfx->GlGenObjects(nemc::thunk::GlObjectKind::VertexArray, 64, vaos.data());
    for (std::size_t i = 0; i < bufs.size(); ++i) {
        EXPECT(bufs[i] != 0 && gfx->GlIsObject(nemc::thunk::GlObjectKind::Buffer, bufs[i]));
        gfx->GlBindObject(nemc::thunk::GlObjectKind::Buffer, 0x8892U, bufs[i]);
    }
    for (std::size_t i = 0; i < texs.size(); ++i) {
        EXPECT(texs[i] != 0 && gfx->GlIsObject(nemc::thunk::GlObjectKind::Texture, texs[i]));
        gfx->GlBindObject(nemc::thunk::GlObjectKind::Texture, 0x0DE1U, texs[i]);
    }
    for (std::size_t i = 0; i < vaos.size(); ++i) {
        EXPECT(vaos[i] != 0 && gfx->GlIsObject(nemc::thunk::GlObjectKind::VertexArray, vaos[i]));
        gfx->GlBindObject(nemc::thunk::GlObjectKind::VertexArray, 0, vaos[i]);
    }
    gfx->GlDeleteObjects(nemc::thunk::GlObjectKind::Buffer, 64, bufs.data());
    EXPECT(!gfx->GlIsObject(nemc::thunk::GlObjectKind::Buffer, bufs[0]));
    EXPECT(gfx->GlIsObject(nemc::thunk::GlObjectKind::Buffer, bufs[64]));

    // On-demand capture toggle: disabled by default -> zero frames captured across swaps.
    gfx->SetCaptureEnabled(false);
    gfx->SetWindowTitle("NEMC-Dev-Runner | 60.0 FPS | Ready");
    for (int i = 0; i < 8; ++i) {
        EXPECT(gfx->EglSwapBuffers(dpy, surf));
    }
    const auto st = gfx->Stats();
    EXPECT(st.egl_swap_buffers_calls == 8);
    EXPECT(st.frames_captured == 0);
    std::vector<std::uint64_t> intervals;
    (void)gfx->ReadRecentSwapIntervalsUs(intervals);
    gfx->RequestSingleFrameCapture();
    EXPECT(gfx->EglSwapBuffers(dpy, surf));
}

void TestStorageLocationJniRegressionAndInteractiveSeam() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());

    const auto paths = nemc::RuntimePaths::FromUserdataRoot(
        std::filesystem::temp_directory_path() / "nemc_m7_storage_test");
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{
        .paths = paths,
        .window_width = 1280,
        .window_height = 720,
    }).ok());
    EXPECT(thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr b = scratch.value();
    const nemc::GuestAddr env = jvm.jni_env_ptr();
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");

    auto lookup_mid = [&](std::uint64_t cls, const char* name, const char* sig) {
        EXPECT(arena.WriteBytes(b + 0x100, name, std::strlen(name) + 1));
        EXPECT(arena.WriteBytes(b + 0x200, sig, std::strlen(sig) + 1));
        return CallJniMethod(arena, thunks, env, 33, cls, b + 0x100, b + 0x200).x[0];
    };
    auto call_str = [&](const char* name, const char* sig, std::uint64_t arg0 = 0) {
        const std::uint64_t mid = lookup_mid(act_cls, name, sig);
        const std::uint64_t str_h = CallJniMethod(arena, thunks, env, 34, act, mid, arg0).x[0];
        EXPECT(str_h != 0);
        return jvm.ReadStringHandle(str_h);
    };

    // Critical M7 regression: getLegacyExternalStoragePath MUST return "" so Bedrock's
    // StorageMigrationDetector_Disk does not raise the blocking storage-migration modal.
    const std::string legacy_dir = call_str("getLegacyExternalStoragePath",
                                            "(Ljava/lang/String;)Ljava/lang/String;",
                                            jvm.CreateString("com.netease"));
    const std::string internal_dir = call_str("getInternalStoragePath", "()Ljava/lang/String;");
    const std::string files_dir = call_str("getFilesStoragePath", "()Ljava/lang/String;");
    const std::string external_dir = call_str("getExternalStoragePath", "()Ljava/lang/String;");
    const std::string sharing_dir = call_str("getFileSharingStoragePath", "()Ljava/lang/String;");
    const std::string gallery_dir = call_str("getGalleryPath", "()Ljava/lang/String;");

    EXPECT(legacy_dir.empty());
    EXPECT(internal_dir == nemc::kGuestInternalDir);
    EXPECT(files_dir == internal_dir);
    EXPECT(external_dir == nemc::kGuestExternalDir && external_dir != internal_dir);
    EXPECT(sharing_dir == nemc::kGuestSharingDir);
    EXPECT(gallery_dir == nemc::kGuestGalleryDir);

    const std::uint64_t perm_mid = lookup_mid(act_cls, "hasWriteExternalStoragePermission", "()Z");
    EXPECT(CallJniMethod(arena, thunks, env, 37, act, perm_mid).x[0] == 1ULL);

    // Interactive close-exit seam: CloseRequested cleanly signals exit.
    nemc::jni::MainActivityBridge bridge(jvm);
    nemc::jni::GameActivitySession session{};
    nemc::DesktopInputEvent close_ev{};
    close_ev.kind = nemc::DesktopInputKind::CloseRequested;
    const auto dispatch = bridge.PrepareInputDispatch(session, close_ev);
    EXPECT(dispatch.close_requested);
}

void TestPythonJsCallCallbackBridge() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize().ok());
    EXPECT(thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr b = scratch.value();
    const nemc::GuestAddr env = jvm.jni_env_ptr();

    const std::uint64_t cb = jvm.CreateJsCallback();
    const std::uint64_t cb_cls = jvm.FindOrCreateClass("com/facebook/react/bridge/Callback");
    EXPECT(arena.WriteBytes(b + 0x100, "Result", 7));
    EXPECT(arena.WriteBytes(b + 0x180, "(ILjava/lang/String;)V", 23));
    const std::uint64_t res_mid = CallJniMethod(arena, thunks, env, 33, cb_cls, b + 0x100, b + 0x180).x[0];
    const std::uint64_t payload = jvm.CreateString("{\"python\":\"2.7\",\"ready\":true}");
    (void)CallJniMethod(arena, thunks, env, 61, cb, res_mid, 0ULL, payload);

    const auto r1 = jvm.ReadJsCallbackResult(cb);
    EXPECT(r1.invoked && !r1.rejected && r1.code == 0);
    EXPECT(r1.payload == "{\"python\":\"2.7\",\"ready\":true}");

    const std::uint64_t cb2 = jvm.CreateJsCallback();
    // Verify NewGlobalRef preserves callback result propagation to original handle.
    const std::uint64_t cb2_global = CallJniMethod(arena, thunks, env, 21, cb2).x[0];
    EXPECT(cb2_global != 0);
    EXPECT(arena.WriteBytes(b + 0x100, "Reject", 7));
    EXPECT(arena.WriteBytes(b + 0x180, "(I)V", 5));
    const std::uint64_t rej_mid = CallJniMethod(arena, thunks, env, 33, cb_cls, b + 0x100, b + 0x180).x[0];
    (void)CallJniMethod(arena, thunks, env, 61, cb2_global, rej_mid, 42ULL);

    const auto r2 = jvm.ReadJsCallbackResult(cb2);
    EXPECT(r2.invoked && r2.rejected && r2.code == 42);

    // Verify RuntimePaths L0 SSOT canonicalization & setRuntimeMsg token tracking.
    const auto rp = nemc::RuntimePaths::FromCacheDir("./cache");
    EXPECT(rp.cache_root.is_absolute() && rp.userdata_root.is_absolute());
    EXPECT(rp.internal_dir == rp.userdata_root / "internal");
    EXPECT(rp.external_dir == rp.userdata_root / "external");
    EXPECT(rp.sharing_dir == rp.external_dir / "sharing");
    EXPECT(rp.gallery_dir == rp.external_dir / "gallery");
    EXPECT(rp.legacy_external_dir.empty());

    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    EXPECT(arena.WriteBytes(b + 0x100, "setRuntimeMsg", 14));
    EXPECT(arena.WriteBytes(b + 0x180, "(Ljava/lang/String;)V", 22));
    const std::uint64_t msg_mid = CallJniMethod(arena, thunks, env, 33, act_cls, b + 0x100, b + 0x180).x[0];
    const std::uint64_t msg_str = jvm.CreateString("{\"mtl_level\":\"2\",\"native_call_rn\":\"event:engineIsReady()\"}");
    (void)CallJniMethod(arena, thunks, env, 61, act, msg_mid, msg_str);
    EXPECT(jvm.HasRuntimeMsgToken("mtl_level"));
    EXPECT(jvm.HasRuntimeMsgToken("engineIsReady"));
}

} // namespace

void RunM7LiveTests() {
    TestSealedLockFreeThunkDispatchConcurrency();
    TestDenseGlHandlesAndOnDemandCaptureToggle();
    TestStorageLocationJniRegressionAndInteractiveSeam();
    TestPythonJsCallCallbackBridge();
}
