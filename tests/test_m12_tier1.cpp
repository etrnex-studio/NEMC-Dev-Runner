// SPDX-License-Identifier: Apache-2.0
// Tests M12 Tier-1: Win32 Hybrid 3-tier QoS, Dynarmic cntfrq_el0=1GHz / RSB32 / pool=32,
// flat FastThunkSlot dispatch, and RenderThread TLS+0x180 GlShadowState binding lifecycle.
#include "test_harness.hpp"
#include "test_m12_tier1_crash_sync_cases.hpp"
#include "test_m12_tier1_inline_cases.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/gl_shadow_state.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>

namespace {

void TestHostThreadQosAndTimerRaii() {
    EXPECT(nemc::ClassifyGuestThreadTier("RenderThread") == nemc::ThreadQosTier::CriticalLatency);
    EXPECT(nemc::ClassifyGuestThreadTier("GLThread 123") == nemc::ThreadQosTier::CriticalLatency);
    EXPECT(nemc::ClassifyGuestThreadTier("android_main") == nemc::ThreadQosTier::CriticalLatency);
    EXPECT(nemc::ClassifyGuestThreadTier("GameThread") == nemc::ThreadQosTier::CriticalLatency);
    EXPECT(nemc::ClassifyGuestThreadTier("FMOD mixer thread") == nemc::ThreadQosTier::BackgroundUtility);
    EXPECT(nemc::ClassifyGuestThreadTier("JitWatchdog") == nemc::ThreadQosTier::BackgroundUtility);
    EXPECT(nemc::ClassifyGuestThreadTier("Worker 3") == nemc::ThreadQosTier::NormalWorker);

    const auto topo = nemc::QueryHostCpuTopology();
#ifdef _WIN32
    EXPECT(topo.logical_cores >= 1U && topo.physical_cores >= 1U);
    if (topo.physical_cores > 4U) {
        EXPECT(topo.os_reserved_physical_cores >= 2U);
    }
#else
    (void)topo;
#endif
    EXPECT(nemc::ApplyCurrentThreadQos(nemc::ThreadQosTier::CriticalLatency));
    EXPECT(nemc::ApplyCurrentThreadQos(nemc::ThreadQosTier::BackgroundUtility));
    EXPECT(nemc::ApplyCurrentThreadQos(nemc::ThreadQosTier::NormalWorker));

    {
        nemc::ScopedHighResTimer t1;
        nemc::ScopedHighResTimer t2(std::move(t1));
        EXPECT(!t1.active());
#ifdef _WIN32
        EXPECT(t2.active());
#endif
        nemc::ScopedHighResTimer t3;
        t3 = std::move(t2);
        EXPECT(!t2.active());
    }
}

void TestTier1JitMicroTuningFastThunkAndGlShadowTls() {
    nemc::jit::CpuBackendConfig default_cfg{};
    EXPECT(default_cfg.warm_jit_pool_capacity == 32U);

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());

    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    auto shadow_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(shadow_reg.ok());
    const nemc::GuestAddr shadow_va = shadow_reg.value();
    auto* shadow_host = reinterpret_cast<nemc::thunk::GlShadowState*>(arena.HostPtr(shadow_va));
    shadow_host->Init();
    gfx->BindGlShadowState(shadow_host);

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .graphics_backend = gfx.get(),
        .window_width = 1280,
        .window_height = 720,
    });

    // Register a flat fast-path thunk taking 3 args (no FP) to verify LookupFastSlot + arg_count snapshot.
    std::uint64_t user_bias = 1000ULL;
    const nemc::GuestAddr fast_va = thunks.RegisterFast(
        "m12_fast_sum3", "libm12test.so",
        [](void* user, nemc::thunk::GuestCpuState& st) {
            const auto bias = *static_cast<const std::uint64_t*>(user);
            st.x[0] = bias + st.x[0] + st.x[1] * 10ULL + st.x[2] * 100ULL;
        },
        &user_bias, false, 3);
    EXPECT(fast_va != 0 && thunks.Seal().ok());

    const auto fast_id = thunks.FindThunkId("m12_fast_sum3");
    const auto* slot = thunks.LookupFastSlot(fast_id);
    EXPECT(slot != nullptr && slot->fn != nullptr && !slot->uses_fp && slot->arg_count == 3 && !slot->is_trap);

#ifdef NEMC_HAS_DYNARMIC
    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.call_timeout_ms = 2000;
    cfg.worker_timeout_ms = 2000;
    cfg.gl_shadow_guest_va = shadow_va;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    auto stack = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(stack.ok() && tls.ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);
    const nemc::GuestAddr tls_va = tls.value().tpidr_el0;

    // 1. Verify CNTFRQ_EL0 == 1 GHz (1,000,000,000 Hz) matches GetCNTPCT() ns clock.
    auto code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(code.ok());
    const std::array<std::uint32_t, 2> read_cntfrq = {
        0xD53BE000U, // mrs x0, cntfrq_el0
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(code.value(), read_cntfrq.data(), sizeof(read_cntfrq)));

    // 2. Deep 16-level recursive BL/RET routine to verify 32-entry RSB executes cleanly.
    const nemc::GuestAddr rec_va = code.value() + 0x40;
    const std::array<std::uint32_t, 9> rec_insns = {
        0xB4000100U, // cbz x0, +32 (ret_zero)
        0xA9BF7BFDU, // stp x29, x30, [sp, #-16]!
        0xD1000400U, // sub x0, x0, #1
        0x97FFFFFDU, // bl -12 (recurse)
        0x91000400U, // add x0, x0, #1
        0xA8C17BFDU, // ldp x29, x30, [sp], #16
        0xD65F03C0U, // ret
        0xD2800000U, // ret_zero: mov x0, #0
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(rec_va, rec_insns.data(), sizeof(rec_insns)));

    // 3. Worker routine that reads its own TLS+0x180 (must be 0 on non-RenderThreads).
    const nemc::GuestAddr rd_tls_va = code.value() + 0x100;
    const std::array<std::uint32_t, 3> rd_tls_insns = {
        0xD53BD040U, // mrs x0, tpidr_el0
        0xF940C000U, // ldr x0, [x0, #0x180]
        0xD65F03C0U, // ret
    };
    EXPECT(arena.WriteBytes(rd_tls_va, rd_tls_insns.data(), sizeof(rd_tls_insns)));
    EXPECT(arena.Protect(code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    auto freq_res = cpu->CallGuestFunction(code.value(), sp, tls_va);
    EXPECT(freq_res.ok() && freq_res.value() == 1'000'000'000ULL);

    auto rec_res = cpu->CallGuestFunction(rec_va, sp, tls_va, 16ULL);
    EXPECT(rec_res.ok() && rec_res.value() == 16ULL);

    // 4. Flat FastThunkSlot live ARM64 execution check.
    auto sum_res = cpu->CallGuestFunction(fast_va, sp, tls_va, 7ULL, 5ULL, 3ULL);
    EXPECT(sum_res.ok() && sum_res.value() == 1357ULL);

    // 5. RenderThread TLS+0x180 GlShadowState binding via eglMakeCurrent & unbinding via eglReleaseThread.
    std::uint64_t tls_shadow = 1;
    EXPECT(arena.ReadBytes(tls_va + nemc::thunk::kGlShadowTlsOffset, &tls_shadow, 8) && tls_shadow == 0ULL);

    const std::uint64_t dpy = gfx->EglGetDisplay(0);
    std::int32_t maj = 0, min = 0;
    EXPECT(gfx->EglInitialize(dpy, &maj, &min));
    const std::uint64_t ctx = gfx->EglCreateContext(dpy, 1, 0, nullptr);
    const std::uint64_t surf = gfx->EglCreateWindowSurface(dpy, 1, 1);
    const nemc::GuestAddr mk_cur_va = thunks.FindStubAddr("eglMakeCurrent");
    const nemc::GuestAddr rel_thr_va = thunks.FindStubAddr("eglReleaseThread");
    EXPECT(mk_cur_va != 0 && rel_thr_va != 0);

    EXPECT(!gfx->IsPrimaryLiveContextOnCurrentThread());
    auto bind_res = cpu->CallGuestFunction(mk_cur_va, sp, tls_va, dpy, surf, surf, ctx);
    EXPECT(bind_res.ok() && bind_res.value() == 1ULL);
    EXPECT(gfx->IsPrimaryLiveContextOnCurrentThread());
    EXPECT(arena.ReadBytes(tls_va + nemc::thunk::kGlShadowTlsOffset, &tls_shadow, 8) && tls_shadow == shadow_va);

    // 6. Live T1-B PIC GL shadow elision: first call writes shadow (1 trap), repeat call elides (0 traps!).
    const nemc::GuestAddr act_tex_va = thunks.FindStubAddr("glActiveTexture");
    const nemc::GuestAddr bind_tex_va = thunks.FindStubAddr("glBindTexture");
    const nemc::GuestAddr use_prg_va = thunks.FindStubAddr("glUseProgram");
    const nemc::GuestAddr vp_va = thunks.FindStubAddr("glViewport");
    const nemc::GuestAddr en_va = thunks.FindStubAddr("glEnable");
    EXPECT(act_tex_va && bind_tex_va && use_prg_va && vp_va && en_va);
    EXPECT(cpu->CallGuestFunction(act_tex_va, sp, tls_va, 0x84C1ULL).ok());
    EXPECT(cpu->CallGuestFunction(act_tex_va, sp, tls_va, 0x84C1ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL && shadow_host->elided_active_texture >= 1ULL);
    EXPECT(cpu->CallGuestFunction(bind_tex_va, sp, tls_va, 0x0DE1ULL, 42ULL).ok());
    EXPECT(cpu->CallGuestFunction(bind_tex_va, sp, tls_va, 0x0DE1ULL, 42ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL && shadow_host->elided_bind_texture >= 1ULL);
    const std::uint32_t del_tex = 42U;
    gfx->GlDeleteObjects(nemc::thunk::GlObjectKind::Texture, 1, &del_tex);
    EXPECT(cpu->CallGuestFunction(bind_tex_va, sp, tls_va, 0x0DE1ULL, 42ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls >= 1ULL);
    const std::uint32_t prg = gfx->GlCreateProgram();
    EXPECT(cpu->CallGuestFunction(use_prg_va, sp, tls_va, prg).ok());
    EXPECT(cpu->CallGuestFunction(use_prg_va, sp, tls_va, prg).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL && shadow_host->elided_use_program >= 1ULL);
    EXPECT(cpu->CallGuestFunction(vp_va, sp, tls_va, 0ULL, 0ULL, 1280ULL, 720ULL).ok());
    EXPECT(cpu->CallGuestFunction(vp_va, sp, tls_va, 0ULL, 0ULL, 1280ULL, 720ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL && shadow_host->elided_viewport >= 1ULL);
    EXPECT(cpu->CallGuestFunction(en_va, sp, tls_va, 0x0BE2ULL).ok());
    EXPECT(cpu->CallGuestFunction(en_va, sp, tls_va, 0x0BE2ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL && shadow_host->elided_enable_disable >= 1ULL);

    // 6b. Expanded GlShadowState zero-SVC elision (blend, depth, color_mask, cull, front_face, VAO/FBO/UBO, attribs, uniform ring).
    EXPECT(thunks.LookupFastSlot(thunks.FindThunkId("glDrawElements"))->fn != nullptr);
    EXPECT(thunks.LookupFastSlot(thunks.FindThunkId("glUniform4f"))->fn != nullptr);
    EXPECT(thunks.LookupFastSlot(thunks.FindThunkId("glVertexAttribPointer"))->fn != nullptr);
    EXPECT(thunks.LookupFastSlot(thunks.FindThunkId("eglSwapBuffers"))->fn != nullptr);
    EXPECT(thunks.FindScopedOverride("libc++_shared.so", "_Znwm") != 0ULL);
    EXPECT(thunks.FindScopedOverride("libc++_shared.so", "_ZdlPv") != 0ULL);

    const nemc::GuestAddr bf_va = thunks.FindStubAddr("glBlendFunc");
    const nemc::GuestAddr dm_va = thunks.FindStubAddr("glDepthMask");
    const nemc::GuestAddr cm_va = thunks.FindStubAddr("glColorMask");
    const nemc::GuestAddr df_va = thunks.FindStubAddr("glDepthFunc");
    const nemc::GuestAddr cf_va = thunks.FindStubAddr("glCullFace");
    const nemc::GuestAddr ff_va = thunks.FindStubAddr("glFrontFace");
    const nemc::GuestAddr bind_buf_va = thunks.FindStubAddr("glBindBuffer");
    const nemc::GuestAddr bind_vao_va = thunks.FindStubAddr("glBindVertexArray");
    const nemc::GuestAddr bind_fbo_va = thunks.FindStubAddr("glBindFramebuffer");
    const nemc::GuestAddr bind_smp_va = thunks.FindStubAddr("glBindSampler");
    const nemc::GuestAddr en_va_arr = thunks.FindStubAddr("glEnableVertexAttribArray");
    const nemc::GuestAddr dis_va_arr = thunks.FindStubAddr("glDisableVertexAttribArray");
    const nemc::GuestAddr va_ptr = thunks.FindStubAddr("glVertexAttribPointer");
    const nemc::GuestAddr va_div = thunks.FindStubAddr("glVertexAttribDivisor");
    const nemc::GuestAddr u1i_va = thunks.FindStubAddr("glUniform1i");
    const nemc::GuestAddr u4fv_va = thunks.FindStubAddr("glUniform4fv");
    const nemc::GuestAddr umat4_va = thunks.FindStubAddr("glUniformMatrix4fv");
    const nemc::GuestAddr draw_el_va = thunks.FindStubAddr("glDrawElements");
    EXPECT(bf_va && dm_va && cm_va && df_va && cf_va && ff_va && bind_buf_va && bind_vao_va && bind_fbo_va && bind_smp_va);
    EXPECT(en_va_arr && dis_va_arr && va_ptr && va_div && u1i_va && u4fv_va && umat4_va && draw_el_va);

    EXPECT(cpu->CallGuestFunction(bf_va, sp, tls_va, 0x0302ULL, 0x0303ULL).ok());
    EXPECT(cpu->CallGuestFunction(bf_va, sp, tls_va, 0x0302ULL, 0x0303ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(dm_va, sp, tls_va, 1ULL).ok());
    EXPECT(cpu->CallGuestFunction(dm_va, sp, tls_va, 1ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(cm_va, sp, tls_va, 1ULL, 1ULL, 1ULL, 0ULL).ok());
    EXPECT(cpu->CallGuestFunction(cm_va, sp, tls_va, 1ULL, 1ULL, 1ULL, 0ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(df_va, sp, tls_va, 0x0203ULL).ok());
    EXPECT(cpu->CallGuestFunction(df_va, sp, tls_va, 0x0203ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(cf_va, sp, tls_va, 0x0405ULL).ok());
    EXPECT(cpu->CallGuestFunction(cf_va, sp, tls_va, 0x0405ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(ff_va, sp, tls_va, 0x0901ULL).ok());
    EXPECT(cpu->CallGuestFunction(ff_va, sp, tls_va, 0x0901ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(shadow_host->elided_raster >= 6ULL);

    EXPECT(cpu->CallGuestFunction(bind_buf_va, sp, tls_va, 0x8A11ULL, 11ULL).ok());
    EXPECT(cpu->CallGuestFunction(bind_buf_va, sp, tls_va, 0x8A11ULL, 11ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(bind_vao_va, sp, tls_va, 5ULL).ok());
    EXPECT(cpu->CallGuestFunction(bind_vao_va, sp, tls_va, 5ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(bind_fbo_va, sp, tls_va, 0x8D40ULL, 7ULL).ok());
    EXPECT(cpu->CallGuestFunction(bind_fbo_va, sp, tls_va, 0x8D40ULL, 7ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(bind_smp_va, sp, tls_va, 2ULL, 9ULL).ok());
    EXPECT(cpu->CallGuestFunction(bind_smp_va, sp, tls_va, 2ULL, 9ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    // Defect #2 regression test: dirty upper 32 bits of X0 on glBindSampler must not OOB-read or crash.
    EXPECT(cpu->CallGuestFunction(bind_smp_va, sp, tls_va, 0xDEAD000000000002ULL, 9ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(shadow_host->elided_fbo_vao >= 2ULL && shadow_host->elided_sampler >= 2ULL);

    // Defect #5 regression test: AAPCS64 GLboolean upper bits [63:8] must be ignored by inline & slow paths.
    EXPECT(cpu->CallGuestFunction(dm_va, sp, tls_va, 0x100ULL).ok() && shadow_host->depth_mask == 0U);
    EXPECT(cpu->CallGuestFunction(dm_va, sp, tls_va, 0x200ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(cm_va, sp, tls_va, 0x100ULL, 0x101ULL, 0x200ULL, 0x301ULL).ok() &&
           shadow_host->color_mask == 0xAU);
    EXPECT(cpu->CallGuestFunction(cm_va, sp, tls_va, 0x400ULL, 0x501ULL, 0x600ULL, 0x701ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL);

    // Vertex attrib shadow + VBO change & VBO-0 invalidation (Defect #3) + GLboolean normalized (Defect #5).
    EXPECT(cpu->CallGuestFunction(bind_buf_va, sp, tls_va, 0x8892ULL, 100ULL).ok());
    EXPECT(cpu->CallGuestFunction(en_va_arr, sp, tls_va, 2ULL).ok());
    EXPECT(cpu->CallGuestFunction(en_va_arr, sp, tls_va, 2ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(va_ptr, sp, tls_va, 2ULL, 3ULL, 0x1406ULL, 0x100ULL, 32ULL, 12ULL).ok());
    EXPECT((shadow_host->attrib_ptr_valid & (1U << 2)) != 0U && shadow_host->attrib_ptrs[2].norm_kind == 0U);
    EXPECT(cpu->CallGuestFunction(va_ptr, sp, tls_va, 2ULL, 3ULL, 0x1406ULL, 0x200ULL, 32ULL, 12ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL);
    // Binding VBO 0 + glVertexAttribPointer must clear attrib_ptr_valid so re-binding VBO 100 does not falsely elide.
    EXPECT(cpu->CallGuestFunction(bind_buf_va, sp, tls_va, 0x8892ULL, 0ULL).ok());
    EXPECT(cpu->CallGuestFunction(va_ptr, sp, tls_va, 2ULL, 3ULL, 0x1406ULL, 0ULL, 32ULL, 12ULL).ok() &&
           (shadow_host->attrib_ptr_valid & (1U << 2)) == 0U);
    EXPECT(cpu->CallGuestFunction(bind_buf_va, sp, tls_va, 0x8892ULL, 100ULL).ok());
    EXPECT(cpu->CallGuestFunction(va_ptr, sp, tls_va, 2ULL, 3ULL, 0x1406ULL, 0ULL, 32ULL, 12ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls >= 1ULL);
    // Changing GL_ARRAY_BUFFER must prevent stale glVertexAttribPointer elision!
    EXPECT(cpu->CallGuestFunction(bind_buf_va, sp, tls_va, 0x8892ULL, 101ULL).ok());
    EXPECT(cpu->CallGuestFunction(va_ptr, sp, tls_va, 2ULL, 3ULL, 0x1406ULL, 0ULL, 32ULL, 12ULL).ok() && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(cpu->CallGuestFunction(va_div, sp, tls_va, 2ULL, 1ULL).ok());
    EXPECT(cpu->CallGuestFunction(va_div, sp, tls_va, 2ULL, 1ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    // Switching VAO invalidates attrib shadow.
    EXPECT(cpu->CallGuestFunction(bind_vao_va, sp, tls_va, 6ULL).ok());
    EXPECT(cpu->CallGuestFunction(en_va_arr, sp, tls_va, 2ULL).ok() && cpu->LastExecutionStats().thunk_calls >= 1ULL);
    EXPECT(cpu->CallGuestFunction(dis_va_arr, sp, tls_va, 2ULL).ok());
    EXPECT(cpu->CallGuestFunction(dis_va_arr, sp, tls_va, 2ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);

    // Lock-free Guest uniform ring: 0 SVC to queue, -1 loc elided, drained cleanly on glDrawElements.
    const nemc::GuestAddr udata_va = stack.value() + 0x200ULL;
    const float mat4_data[16] = {1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1};
    EXPECT(arena.WriteBytes(udata_va, mat4_data, sizeof(mat4_data)));
    const std::uint64_t u_before = gfx->Stats().uniform_updates;
    EXPECT(cpu->CallGuestFunction(u1i_va, sp, tls_va, static_cast<std::uint64_t>(-1LL), 3ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL && shadow_host->ring_count == 0U);
    EXPECT(cpu->CallGuestFunction(u1i_va, sp, tls_va, 4ULL, 2ULL).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(u4fv_va, sp, tls_va, 5ULL, 1ULL, udata_va).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(umat4_va, sp, tls_va, 6ULL, 1ULL, 0x100ULL, udata_va).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL && shadow_host->uniform_ring[2].transpose == 0U);
    EXPECT(cpu->CallGuestFunction(umat4_va, sp, tls_va, 6ULL, 1ULL, 0x101ULL, udata_va).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL && shadow_host->uniform_ring[3].transpose == 1U);
    EXPECT(shadow_host->ring_count == 4U && shadow_host->elided_uniform_queued >= 5ULL);
    EXPECT(cpu->CallGuestFunction(draw_el_va, sp, tls_va, 4ULL, 6ULL, 0x1403ULL, 0ULL).ok());
    EXPECT(shadow_host->ring_count == 0U && shadow_host->ring_flushes >= 1ULL &&
           gfx->Stats().uniform_updates >= u_before + 4ULL);

    // Inline zero-SVC __android_log_write early-out below active log level (default Info=4).
    const nemc::GuestAddr log_w_va = thunks.FindStubAddr("__android_log_write");
    EXPECT(log_w_va != 0ULL);
    EXPECT(cpu->CallGuestFunction(log_w_va, sp, tls_va, 3ULL /*DEBUG*/, 0ULL, 0ULL).ok() &&
           cpu->LastExecutionStats().thunk_calls == 0ULL);

    // 7. Live T1-A libc++_shared.so scoped inline steady_clock::now + mutex lock/try_lock(bool)/unlock.
    const nemc::GuestAddr sc_now_va = thunks.FindScopedOverride("libc++_shared.so", "_ZNSt6__ndk16chrono12steady_clock3nowEv");
    const nemc::GuestAddr mx_lock_va = thunks.FindScopedOverride("libc++_shared.so", "_ZNSt6__ndk15mutex4lockEv");
    const nemc::GuestAddr mx_try_va = thunks.FindScopedOverride("libc++_shared.so", "_ZNSt6__ndk15mutex8try_lockEv");
    const nemc::GuestAddr mx_unl_va = thunks.FindScopedOverride("libc++_shared.so", "_ZNSt6__ndk15mutex6unlockEv");
    EXPECT(sc_now_va != 0 && mx_lock_va != 0 && mx_try_va != 0 && mx_unl_va != 0);
    EXPECT(thunks.FindScopedOverride("libother.so", "_ZNSt6__ndk15mutex4lockEv") == 0);
    auto t0 = cpu->CallGuestFunction(sc_now_va, sp, tls_va);
    EXPECT(t0.ok() && t0.value() > 0ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    const nemc::GuestAddr mu_va = stack.value() + 0x100ULL;
    const std::uint64_t zero_mu[5]{};
    EXPECT(arena.WriteBytes(mu_va, zero_mu, sizeof(zero_mu)));
    auto tl1 = cpu->CallGuestFunction(mx_try_va, sp, tls_va, mu_va);
    EXPECT(tl1.ok() && tl1.value() == 1ULL && cpu->LastExecutionStats().thunk_calls == 0ULL);
    auto tl2 = cpu->CallGuestFunction(mx_try_va, sp, tls_va, mu_va);
    EXPECT(tl2.ok() && tl2.value() == 0ULL); // Bool-inverted: 0 == already locked!
    EXPECT(cpu->CallGuestFunction(mx_unl_va, sp, tls_va, mu_va).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(mx_lock_va, sp, tls_va, mu_va).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);
    EXPECT(cpu->CallGuestFunction(mx_unl_va, sp, tls_va, mu_va).ok() && cpu->LastExecutionStats().thunk_calls == 0ULL);

    // Non-RenderThread worker must still observe 0 at tpidr_el0 + 0x180.
    auto wsp = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{.start_routine = rd_tls_va, .stack_size = 512ULL * 1024});
    EXPECT(wsp.ok());
    auto wj = cpu->JoinThread(wsp.value().thread_handle);
    EXPECT(wj.ok() && wj.value() == 0ULL);

    auto unbind_res = cpu->CallGuestFunction(mk_cur_va, sp, tls_va, dpy, 0ULL, 0ULL, 0ULL);
    EXPECT(unbind_res.ok() && unbind_res.value() == 1ULL);
    EXPECT(arena.ReadBytes(tls_va + nemc::thunk::kGlShadowTlsOffset, &tls_shadow, 8) && tls_shadow == 0ULL);

    auto rebind_res = cpu->CallGuestFunction(mk_cur_va, sp, tls_va, dpy, surf, surf, ctx);
    EXPECT(rebind_res.ok() && rebind_res.value() == 1ULL);
    EXPECT(arena.ReadBytes(tls_va + nemc::thunk::kGlShadowTlsOffset, &tls_shadow, 8) && tls_shadow == shadow_va);
    auto rel_res = cpu->CallGuestFunction(rel_thr_va, sp, tls_va);
    EXPECT(rel_res.ok() && rel_res.value() == 1ULL);
    EXPECT(!gfx->IsPrimaryLiveContextOnCurrentThread());
    EXPECT(arena.ReadBytes(tls_va + nemc::thunk::kGlShadowTlsOffset, &tls_shadow, 8) && tls_shadow == 0ULL);
#endif
    gfx->BindGlShadowState(nullptr);
    nemc::thunk::ClearAstcRgbaLruCache();
}

void TestLauncherUpdateUiDismissalAndTargetedReveal() {
    nemc::runtime::EngineOptions default_opts{};
    EXPECT(default_opts.launch_mode == nemc::LaunchMode::Direct && !default_opts.hide_launcher_update_ui);

    const auto tmp_dir = std::filesystem::temp_directory_path() / "nemc_test_dismiss_update_ui";
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    nemc::RuntimePaths paths{};
    paths.internal_dir = tmp_dir;

    const auto read_all = [](const std::filesystem::path& p) {
        std::ifstream ifs(p, std::ios::binary);
        std::ostringstream oss;
        oss << ifs.rdbuf();
        return oss.str();
    };

    const auto dismiss_py = nemc::runtime::StageDismissLauncherUpdateUiScript(paths);
    EXPECT(!dismiss_py.empty() && std::filesystem::exists(dismiss_py));
    const std::string dismiss_src = read_all(dismiss_py);
    EXPECT(dismiss_src.find("MUI.EnableRenderLoadingScreen(False)") != std::string::npos);
    EXPECT(dismiss_src.find("_ll.show_patch_loading_ui = lambda") != std::string::npos);
    EXPECT(dismiss_src.find("_ui.destroy()") != std::string::npos);
    EXPECT(dismiss_src.find("_sc.getName() == 'launcher_scene'") != std::string::npos);

    const auto reveal_py = nemc::runtime::StagePostInGameRevealScript(paths);
    EXPECT(!reveal_py.empty() && std::filesystem::exists(reveal_py));
    const std::string reveal_src = read_all(reveal_py);
    EXPECT(reveal_src.find("_sc.getName() == 'launcher_scene'") != std::string::npos);
    EXPECT(reveal_src.find("if sc is not None:\n        sc.setVisible(False)") == std::string::npos);

    std::filesystem::remove_all(tmp_dir, ec);
}

} // namespace

void RunM12Tier1Tests() {
    TestHostThreadQosAndTimerRaii();
    TestTier1JitMicroTuningFastThunkAndGlShadowTls();
    TestLauncherUpdateUiDismissalAndTargetedReveal();
    nemc::test_m12_inline::TestInlineStrdupAndTlsRecycling();
    nemc::test_m12_inline::TestInlineSemFastPathAndGilPingPong();
    nemc::test_m12_inline::TestGlFlushUniformRingCacheAndArrayUniforms();
    nemc::test_m12_crash_sync::TestOsDiscardWritableRangeConcurrentReaders();
    nemc::test_m12_crash_sync::TestGuestRwlockFastPathAndWriterPreference();
    nemc::test_m12_crash_sync::TestFairSemPostGilConvoyHandoff();
    nemc::test_m12_crash_sync::TestPerStreamStdioConcurrencyAndTargetedEnoent();
}
