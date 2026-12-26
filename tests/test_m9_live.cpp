// SPDX-License-Identifier: Apache-2.0
// Tests sharded cross-thread Guest allocator stress, 0-detached multi-thread shutdown,
// 3D GLES3 terrain thunks (attribI/tex3D/UBO/instancing), hud_screen tracking, and input mapping.
#include "test_harness.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace {

nemc::thunk::GuestCpuState CallThunk(nemc::mem::FastmemArena& arena,
                                     nemc::thunk::ThunkTable& thunks,
                                     const char* sym,
                                     std::uint64_t x0 = 0, std::uint64_t x1 = 0,
                                     std::uint64_t x2 = 0, std::uint64_t x3 = 0,
                                     std::uint64_t x4 = 0, std::uint64_t x5 = 0,
                                     std::uint64_t x6 = 0, std::uint64_t x7 = 0,
                                     nemc::GuestAddr sp = 0) {
    (void)arena;
    const auto id = thunks.FindThunkId(sym);
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3;
    st.x[4] = x4; st.x[5] = x5; st.x[6] = x6; st.x[7] = x7;
    st.sp = sp;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

nemc::thunk::GuestCpuState CallJni(nemc::mem::FastmemArena& arena,
                                   nemc::thunk::ThunkTable& thunks,
                                   nemc::GuestAddr env, std::size_t slot,
                                   std::uint64_t a1 = 0, std::uint64_t a2 = 0,
                                   std::uint64_t a3 = 0) {
    nemc::GuestAddr vtable = 0, fn = 0;
    EXPECT(arena.ReadBytes(env, &vtable, 8));
    EXPECT(arena.ReadBytes(vtable + slot * 8ULL, &fn, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn, &insn, 4));
    const auto id = DecodeStubThunkId(insn);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = env; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

void TestCrossThreadGuestAllocatorStress() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    struct HandoffBlock {
        nemc::GuestAddr ptr = 0;
        std::size_t size = 0;
        std::uint8_t tag = 0;
    };

    constexpr std::size_t kThreads = 8;
    constexpr std::size_t kItersPerThread = 250;
    std::array<std::vector<HandoffBlock>, kThreads> cross_free_queues{};
    std::array<std::mutex, kThreads> queue_mu{};
    std::atomic<bool> failed{false};

    auto run_worker = [&](std::size_t tid) {
        static constexpr std::array<std::size_t, 8> kSizes{16, 48, 96, 256, 768, 2048, 8192, 65536};
        for (std::size_t i = 0; i < kItersPerThread; ++i) {
            const std::size_t sz = kSizes[(tid + i) % kSizes.size()];
            const std::uint8_t tag = static_cast<std::uint8_t>((tid * 31U + i * 7U + 1U) & 0xFFU);

            const auto m = CallThunk(arena, thunks, "malloc", sz);
            if (m.x[0] == 0 || (m.x[0] & 0xFULL) != 0) { failed.store(true); return; }
            const auto usable = CallThunk(arena, thunks, "malloc_usable_size", m.x[0]);
            if (usable.x[0] < sz) { failed.store(true); return; }
            std::memset(arena.HostPtr(m.x[0]), tag, sz);

            const std::size_t new_sz = (i % 2 == 0) ? (sz + 128U) : std::max<std::size_t>(16U, sz / 2U);
            const auto r = CallThunk(arena, thunks, "realloc", m.x[0], new_sz);
            if (r.x[0] == 0 || (r.x[0] & 0xFULL) != 0) { failed.store(true); return; }
            const std::size_t check_n = std::min(sz, new_sz);
            const auto* bytes = arena.HostPtr(r.x[0]);
            for (std::size_t b = 0; b < check_n; ++b) {
                if (bytes[b] != tag) { failed.store(true); return; }
            }
            if (new_sz > sz) std::memset(arena.HostPtr(r.x[0]) + sz, tag, new_sz - sz);

            // Hand off to a DIFFERENT thread to exercise cross-shard free routing.
            const std::size_t target = (tid + 1U + (i % (kThreads - 1U))) % kThreads;
            {
                std::lock_guard lk(queue_mu[target]);
                cross_free_queues[target].push_back(HandoffBlock{r.x[0], new_sz, tag});
            }

            std::vector<HandoffBlock> to_free;
            {
                std::lock_guard lk(queue_mu[tid]);
                to_free.swap(cross_free_queues[tid]);
            }
            for (const auto& blk : to_free) {
                const auto* p = arena.HostPtr(blk.ptr);
                if (!p || p[0] != blk.tag || p[blk.size - 1U] != blk.tag) {
                    failed.store(true);
                    return;
                }
                (void)CallThunk(arena, thunks, "free", blk.ptr);
            }
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (std::size_t t = 0; t < kThreads; ++t) workers.emplace_back(run_worker, t);
    for (auto& w : workers) w.join();
    EXPECT(!failed.load());

    for (std::size_t t = 0; t < kThreads; ++t) {
        for (const auto& blk : cross_free_queues[t]) (void)CallThunk(arena, thunks, "free", blk.ptr);
    }
    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    EXPECT(CallThunk(arena, thunks, "posix_memalign", scratch.value(), 256ULL, 1024ULL).x[0] == 0);
    nemc::GuestAddr aligned_ptr = 0;
    EXPECT(arena.ReadBytes(scratch.value(), &aligned_ptr, 8) && aligned_ptr != 0 && (aligned_ptr % 256ULL) == 0);
    (void)CallThunk(arena, thunks, "free", aligned_ptr);
    const auto c = CallThunk(arena, thunks, "calloc", 64ULL, 16ULL);
    EXPECT(c.x[0] != 0);
    for (std::size_t i = 0; i < 1024; ++i) EXPECT(arena.HostPtr(c.x[0])[i] == 0);
    (void)CallThunk(arena, thunks, "free", c.x[0]);
}

void Test3dGles3TerrainThunks() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .graphics_backend = gfx.get(),
        .window_width = 1280,
        .window_height = 720,
    });
    EXPECT(thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr base = scratch.value();
    const nemc::GuestAddr sp = base + 0x8000ULL;

    // UBO buffer + glBindBufferRange
    (void)CallThunk(arena, thunks, "glGenBuffers", 1ULL, base);
    std::uint32_t ubo = 0;
    EXPECT(arena.ReadBytes(base, &ubo, 4) && ubo != 0);
    (void)CallThunk(arena, thunks, "glBindBuffer", 0x8A11ULL, ubo);
    (void)CallThunk(arena, thunks, "glBufferData", 0x8A11ULL, 64ULL, base + 0x100, 0x88E8ULL);
    (void)CallThunk(arena, thunks, "glBindBufferRange", 0x8A11ULL, 0ULL, ubo, 0ULL, 64ULL);

    // Integer vertex attribute + divisor + instanced draw
    (void)CallThunk(arena, thunks, "glVertexAttribIPointer", 2ULL, 4ULL, 0x1404ULL, 16ULL, 0ULL);
    (void)CallThunk(arena, thunks, "glVertexAttribDivisor", 2ULL, 1ULL);
    (void)CallThunk(arena, thunks, "glDrawArraysInstanced", 0x0004ULL, 0ULL, 6ULL, 16ULL);
    (void)CallThunk(arena, thunks, "glDrawElementsInstanced", 0x0004ULL, 6ULL, 0x1403ULL, 0ULL, 8ULL);

    // GL_TEXTURE_2D_ARRAY: glTexStorage3D, glTexImage3D, glTexSubImage3D, glCompressedTexImage3D
    (void)CallThunk(arena, thunks, "glGenTextures", 1ULL, base + 0x10);
    std::uint32_t tex = 0;
    EXPECT(arena.ReadBytes(base + 0x10, &tex, 4) && tex != 0);
    (void)CallThunk(arena, thunks, "glBindTexture", 0x8C1AULL, tex);
    (void)CallThunk(arena, thunks, "glTexStorage3D", 0x8C1AULL, 1ULL, 0x8058ULL, 4ULL, 4ULL, 2ULL);

    const std::uint64_t stack_img3d[2] = {0x1401ULL, base + 0x1000};
    EXPECT(arena.WriteBytes(sp, stack_img3d, sizeof(stack_img3d)));
    (void)CallThunk(arena, thunks, "glTexImage3D", 0x8C1AULL, 0ULL, 0x8058ULL, 4ULL, 4ULL, 2ULL, 0ULL, 0x1908ULL, sp);

    const std::uint64_t stack_sub3d[3] = {0x1908ULL, 0x1401ULL, base + 0x1000};
    EXPECT(arena.WriteBytes(sp, stack_sub3d, sizeof(stack_sub3d)));
    (void)CallThunk(arena, thunks, "glTexSubImage3D", 0x8C1AULL, 0ULL, 0ULL, 0ULL, 0ULL, 4ULL, 4ULL, 1ULL, sp);

    const nemc::GuestAddr comp_va = base + 0x2000;
    EXPECT(arena.WriteBytes(sp, &comp_va, 8));
    (void)CallThunk(arena, thunks, "glCompressedTexImage3D", 0x8C1AULL, 0ULL, 0x9274ULL, 4ULL, 4ULL, 1ULL, 0ULL, 8ULL, sp);

    // Non-square matrix uniform + eglGetProcAddress suffix-strip lookup
    const float mat3x4[12]{1.0f, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f};
    EXPECT(arena.WriteBytes(base + 0x3000, mat3x4, sizeof(mat3x4)));
    (void)CallThunk(arena, thunks, "glUniformMatrix3x4fv", 1ULL, 1ULL, 0ULL, base + 0x3000);
    EXPECT(arena.WriteBytes(base + 0x3100, "glUniformMatrix3x4fv", 21));
    EXPECT(CallThunk(arena, thunks, "eglGetProcAddress", base + 0x3100).x[0] != 0);
    EXPECT(arena.WriteBytes(base + 0x3140, "glDrawElementsInstancedEXT", 27));
    EXPECT(CallThunk(arena, thunks, "eglGetProcAddress", base + 0x3140).x[0] != 0);

    const auto st = gfx->Stats();
    EXPECT(st.buffers_generated >= 1 && st.textures_generated >= 1 && st.gl_draw_calls >= 2);
    EXPECT(st.egl_get_proc_address_hits >= 2);
}

void TestHudScreenTrackingAndDesktopControls() {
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
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    EXPECT(arena.WriteBytes(b + 0x100, "setRuntimeMsg", 14));
    EXPECT(arena.WriteBytes(b + 0x200, "(Ljava/lang/String;)V", 22));
    const std::uint64_t mid = CallJni(arena, thunks, env, 33, cls, b + 0x100, b + 0x200).x[0];

    (void)CallJni(arena, thunks, env, 61, act, mid, jvm.CreateString("{\"top_screen\":\"world_loading_progress_screen\"}"));
    EXPECT(jvm.LastTopScreen() == "world_loading_progress_screen");
    (void)CallJni(arena, thunks, env, 61, act, mid, jvm.CreateString("{\"top_screen\":\"hud_screen\"}"));
    EXPECT(jvm.LastTopScreen() == "hud_screen");

    // Verify in-world mouse hover vs drag and WASD/Space/Shift/Esc dispatch.
    nemc::jni::MainActivityBridge bridge(jvm);
    nemc::jni::GameActivitySession sess{};
    sess.activity_obj = act; sess.native_handle = 0x1234ULL;
    sess.on_key_down_native = 0x2000ULL; sess.on_key_up_native = 0x2010ULL;
    sess.on_touch_event_native = 0x2020ULL;

    nemc::DesktopInputEvent hover{.kind = nemc::DesktopInputKind::PointerMove, .x = 640.0f, .y = 360.0f};
    auto hc = bridge.PrepareInputDispatch(sess, hover);
    EXPECT(hc.fn_ptr == sess.on_touch_event_native && hc.x_args[7] == 8194ULL &&
           !hc.stack_args.empty() && hc.stack_args[0] == static_cast<std::uint64_t>(nemc::kAndroidMotionActionHoverMove));
    jvm.DeleteLocalRef(hc.temp_jni_ref);

    nemc::DesktopInputEvent drag{.kind = nemc::DesktopInputKind::PointerMove, .x = 660.0f, .y = 355.0f, .button_mask = nemc::kPointerButtonPrimary};
    auto dc = bridge.PrepareInputDispatch(sess, drag);
    EXPECT(dc.stack_args[0] == static_cast<std::uint64_t>(nemc::kAndroidMotionActionMove));
    jvm.DeleteLocalRef(dc.temp_jni_ref);

    for (std::int32_t kc : {51, 29, 47, 32, 62, 59, 111}) { // W, A, S, D, Space, LShift, Esc
        auto kd = bridge.PrepareInputDispatch(sess, nemc::DesktopInputEvent{.kind = nemc::DesktopInputKind::KeyDown, .key_code = kc});
        EXPECT(kd.fn_ptr == sess.on_key_down_native && kd.temp_jni_ref != 0);
        jvm.DeleteLocalRef(kd.temp_jni_ref);
    }
}

void TestCleanMultiThreadShutdownZeroDetached() {
#ifdef NEMC_HAS_DYNARMIC
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.worker_max_ticks = 100'000'000ULL;
    cfg.worker_timeout_ms = 10'000ULL;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    thunks.SetCallbackInvoker(cpu.get());
    thunks.SetThreadSpawner(cpu.get());

    const nemc::GuestAddr fn_lock = thunks.FindStubAddr("pthread_mutex_lock");
    const nemc::GuestAddr fn_wait = thunks.FindStubAddr("pthread_cond_wait");
    const nemc::GuestAddr fn_unlock = thunks.FindStubAddr("pthread_mutex_unlock");
    EXPECT(fn_lock != 0 && fn_wait != 0 && fn_unlock != 0);

    // Data block: [0]=mutex, [64]=cond, [128]=fn_lock, [136]=fn_wait, [144]=fn_unlock
    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_reg.ok());
    const nemc::GuestAddr d = data_reg.value();
    EXPECT(arena.WriteBytes(d + 128, &fn_lock, 8));
    EXPECT(arena.WriteBytes(d + 136, &fn_wait, 8));
    EXPECT(arena.WriteBytes(d + 144, &fn_unlock, 8));

    // ARM64 worker(void* x0 = d):
    //   stp x29, x30, [sp, #-32]!; str x19, [sp, #16]; mov x19, x0
    //   mov x0, x19; ldr x9, [x19, #128]; blr x9           // pthread_mutex_lock(mu)
    //   add x0, x19, #64; mov x1, x19; ldr x9, [x19, #136]; blr x9 // pthread_cond_wait(cv, mu)
    //   mov x0, x19; ldr x9, [x19, #144]; blr x9           // pthread_mutex_unlock(mu)
    //   mov x0, #0; ldr x19, [sp, #16]; ldp x29, x30, [sp], #32; ret
    auto code_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code_reg.ok());
    const std::array<std::uint32_t, 16> insns = {
        0xA9BE7BFDU, 0xF9000BF3U, 0xAA0003F3U,
        0xAA1303E0U, 0xF9404269U, 0xD63F0120U,
        0x91010260U, 0xAA1303E1U, 0xF9404669U, 0xD63F0120U,
        0xAA1303E0U, 0xF9404A69U, 0xD63F0120U,
        0xD2800000U, 0xF9400BF3U, 0xA8C27BFDU,
    };
    const std::uint32_t ret_insn = 0xD65F03C0U;
    EXPECT(arena.WriteBytes(code_reg.value(), insns.data(), sizeof(insns)));
    EXPECT(arena.WriteBytes(code_reg.value() + sizeof(insns), &ret_insn, 4));
    EXPECT(arena.Protect(code_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    constexpr std::size_t kPoolWorkers = 16;
    for (std::size_t i = 0; i < kPoolWorkers; ++i) {
        auto sp_res = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
            .start_routine = code_reg.value(),
            .arg = d,
            .stack_size = 512ULL * 1024,
            .detached = true,
        });
        EXPECT(sp_res.ok());
    }
    // Wait briefly so all 16 workers enter pthread_cond_wait on the shared mutex + condvar.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));

    const auto t0 = std::chrono::steady_clock::now();
    cpu->RequestStopAllThreads();
    nemc::thunk::WakeAllBionicSync(thunks);
    cpu->JoinAllThreads();
    const auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    const auto ts = cpu->ThreadStats();
    EXPECT(ts.threads_spawned == kPoolWorkers);
    EXPECT(ts.threads_completed == kPoolWorkers);
    EXPECT(ts.threads_detached_on_shutdown == 0);
    EXPECT(dt_ms < 5000);
#endif
}

} // namespace

void RunM9LiveTests() {
    TestCrossThreadGuestAllocatorStress();
    Test3dGles3TerrainThunks();
    TestHudScreenTrackingAndDesktopControls();
    TestCleanMultiThreadShutdownZeroDetached();
}
