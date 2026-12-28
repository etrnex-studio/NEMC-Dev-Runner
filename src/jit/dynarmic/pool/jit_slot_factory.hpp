// SPDX-License-Identifier: Apache-2.0
// Private L3 helpers for creating bounded Dynarmic JIT slots and promoting depth-0 slots to Direct-IR.
// Shared between dynarmic_backend.cpp and dynarmic_threads.cpp to keep each TU concise and cycle-free.
#pragma once
// nemc-size-exempt: Cohesive JIT slot factory, background RenderThread Direct-IR prewarmer, and post-HUD promotion helpers.

#ifdef NEMC_HAS_DYNARMIC

#include "jit/dynarmic/dynarmic_backend_internal.hpp"
#include "jit/dynarmic/dynarmic_fastmem_veh.hpp"
#include "jit/dynarmic/pool/shared_jit_cache.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "nemc/common/log.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#if defined(__linux__)
#include <pthread.h>
#include <time.h>
#endif

namespace nemc::jit::detail {

[[nodiscard]] inline std::uint64_t SteadyNowMs() noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

[[nodiscard]] inline bool QueryNativeThreadCpuUs(
    std::thread::native_handle_type handle, std::uint64_t& out_cpu_us) noexcept {
#ifdef _WIN32
    if (!handle) return false;
    FILETIME ct{}, et{}, kt{}, ut{};
    if (::GetThreadTimes(static_cast<HANDLE>(handle), &ct, &et, &kt, &ut) == 0) return false;
    const std::uint64_t k100ns =
        (static_cast<std::uint64_t>(kt.dwHighDateTime) << 32) | static_cast<std::uint64_t>(kt.dwLowDateTime);
    const std::uint64_t u100ns =
        (static_cast<std::uint64_t>(ut.dwHighDateTime) << 32) | static_cast<std::uint64_t>(ut.dwLowDateTime);
    out_cpu_us = (k100ns + u100ns) / 10ULL;
    return true;
#elif defined(__linux__)
    clockid_t cid{};
    if (::pthread_getcpuclockid(handle, &cid) != 0) return false;
    struct timespec ts{};
    if (::clock_gettime(cid, &ts) != 0) return false;
    out_cpu_us = static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000ULL +
                 static_cast<std::uint64_t>(ts.tv_nsec) / 1000ULL;
    return true;
#else
    (void)handle; (void)out_cpu_us;
    return false;
#endif
}

template <typename ImplT>
inline void InitBoundedJitSlot(ImplT& impl,
                               std::unique_ptr<FastmemCallbacks>& callbacks,
                               std::unique_ptr<Dynarmic::A64::Jit>& jit,
                               std::size_t processor_id,
                               std::uint64_t& tpidr_el0,
                               std::uint64_t& tpidrro_el0,
                               std::uint64_t guest_tid,
                               const std::atomic<bool>* thread_stop,
                               std::size_t depth,
                               bool is_worker,
                               bool direct_ir,
                               bool adaptive_direct_ir = false,
                               bool is_render_thread = false) {
    callbacks = std::make_unique<FastmemCallbacks>(
        *impl.arena, *impl.thunks, *impl.syscalls, impl.sentinel_va, tpidr_el0, tpidrro_el0,
        guest_tid, &impl.global_stop, thread_stop, &impl.symbolizer, impl.cfg.trace_thunks,
        impl.cfg.gl_shadow_guest_va, &impl.active_gl_tls, impl.cfg.graphics_backend,
        &impl.fault_report_sink, &impl.code_invalidation_sink);
    CpuBackendConfig slot_cfg = impl.cfg;
    if (direct_ir && adaptive_direct_ir) {
        slot_cfg.code_cache_bytes = std::min<std::uint64_t>(
            slot_cfg.code_cache_bytes, kAdaptiveDirectIrCodeCacheBytes);
        slot_cfg.worker_code_cache_bytes = std::min<std::uint64_t>(
            slot_cfg.worker_code_cache_bytes, kAdaptiveDirectIrCodeCacheBytes);
    } else if (direct_ir && is_render_thread) {
        slot_cfg.code_cache_bytes = std::max<std::uint64_t>(
            slot_cfg.code_cache_bytes, impl.cfg.render_code_cache_bytes);
        slot_cfg.worker_code_cache_bytes = std::max<std::uint64_t>(
            slot_cfg.worker_code_cache_bytes, impl.cfg.render_code_cache_bytes);
    }
    Dynarmic::A64::UserConfig uc = BuildDynarmicUserConfig(
        slot_cfg, callbacks.get(), processor_id, impl.monitor.get(),
        &tpidr_el0, &tpidrro_el0, depth, (depth == 0 && direct_ir) ? false : is_worker
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        // Direct-IR slots stay 100% detached from SharedCodeCache (no warm lookup or seeding).
        // Keep Burst-Guard enabled for adaptive Direct-IR slots too so mid-UI promotions never stall.
        , (!direct_ir) ? impl.shared_cache : std::shared_ptr<Dynarmic::A64::SharedCodeCache>{}
        , direct_ir
        , true
#endif
    );
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    // Size per-thread private Tier-0 ring (lazily committed per 1 MiB segment) when SharedCodeCache is active.
    // Assign directly because BuildDynarmicUserConfig defaults depth-0 to 16 MiB.
    if (!direct_ir && impl.shared_cache != nullptr) {
        uc.code_cache_size = (depth == 0) ? kSharedCacheWorkerCodeBytes : kSharedCacheNestedCodeBytes;
    }
#endif
    jit = std::make_unique<Dynarmic::A64::Jit>(uc);
    callbacks->BindJit(jit.get());
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (depth == 0) callbacks->SetUsingSharedCache(!direct_ir && impl.shared_cache != nullptr);
#endif
}

inline constexpr std::size_t kRenderBgPrewarmMaxLocations = 2048U;
inline constexpr std::uint64_t kRenderBgPrewarmWallBudgetMs = 250ULL;
inline constexpr std::uint64_t kRenderBgPrewarmSliceUs = 2000ULL;

template <typename ImplT>
inline void MaybeStartRenderDirectIrPrewarm(ImplT& impl,
                                            std::size_t processor_id,
                                            std::uint64_t guest_tid) noexcept {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (!impl.shared_cache || impl.global_stop.load(std::memory_order_acquire) ||
        !impl.loading_phase.load(std::memory_order_acquire) ||
        impl.post_hud_reopt_dispatched.load(std::memory_order_acquire) ||
        impl.hot_prewarm.TotalRebasedCount() == 0U) {
        return;
    }
    if (impl.render_prewarm.started.exchange(true, std::memory_order_acq_rel)) return;
    try {
        std::lock_guard<std::mutex> lk(impl.render_prewarm.mu);
        if (impl.render_prewarm.worker.joinable()) {
            impl.render_prewarm.started.store(false, std::memory_order_release);
            return;
        }
        impl.render_prewarm.target_processor_id = processor_id;
        impl.render_prewarm.target_guest_tid = guest_tid;
        impl.render_prewarm.prewarm_cursor = 0U;
        impl.render_prewarm.prewarmed_blocks = 0U;
        impl.render_prewarm.invalidate_all_pending = false;
        impl.render_prewarm.pending_invalidations.clear();
        impl.render_prewarm.staged_unit.reset();
        impl.render_prewarm.ready.store(false, std::memory_order_release);
        impl.render_prewarm.handoff_requested.store(false, std::memory_order_release);
        impl.render_prewarm.discard_requested.store(false, std::memory_order_release);
        impl.render_prewarm.running.store(true, std::memory_order_release);
        impl.render_prewarm.worker = std::thread([&impl, processor_id, guest_tid]() noexcept {
            (void)ApplyCurrentThreadQos(ThreadQosTier::NormalWorker);
            struct RunningReset {
                std::mutex& mu;
                std::atomic<bool>& flag;
                std::condition_variable& cv;
                ~RunningReset() noexcept {
                    {
                        std::lock_guard<std::mutex> lk(mu);
                        flag.store(false, std::memory_order_release);
                    }
                    cv.notify_all();
                }
            } running_guard{impl.render_prewarm.mu, impl.render_prewarm.running, impl.render_prewarm.done_cv};

            const auto should_discard = [&]() noexcept {
                return impl.render_prewarm.discard_requested.load(std::memory_order_acquire) ||
                       impl.global_stop.load(std::memory_order_acquire);
            };
            if (should_discard()) return;

            std::unique_ptr<PooledJitUnit> unit;
            const auto started_at = std::chrono::steady_clock::now();
            std::atomic<std::size_t> cursor{0U};
            try {
                unit = impl.CreatePooledUnit(processor_id, /*is_worker=*/false,
                                             /*direct_ir=*/true, /*adaptive_direct_ir=*/false,
                                             /*is_render_thread=*/true);
                if (!unit || !unit->jit || !unit->callbacks) return;
                unit->callbacks->SetGuestTid(guest_tid);
                unit->callbacks->SetUsingSharedCache(false);
                if (should_discard()) { unit.reset(); return; }

                const std::size_t target_count = std::min<std::size_t>(
                    impl.hot_prewarm.TotalRebasedCount(), kRenderBgPrewarmMaxLocations);
                while (cursor.load(std::memory_order_relaxed) < target_count) {
                    if (should_discard()) { unit.reset(); return; }
                    if (impl.render_prewarm.handoff_requested.load(std::memory_order_acquire)) break;
                    const auto elapsed_ms = static_cast<std::uint64_t>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - started_at).count());
                    if (elapsed_ms >= kRenderBgPrewarmWallBudgetMs) break;
                    const std::size_t before = cursor.load(std::memory_order_relaxed);
                    (void)impl.hot_prewarm.DrainSlice(*unit->jit, cursor, kRenderBgPrewarmSliceUs);
                    if (cursor.load(std::memory_order_relaxed) == before) break;
                }
                if (should_discard()) { unit.reset(); return; }

                std::uint64_t prewarmed = 0ULL;
                const auto total_ms = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - started_at).count());
                {
                    std::lock_guard<std::mutex> pub_lk(impl.render_prewarm.mu);
                    if (should_discard()) {
                        // Destroy outside lock below.
                    } else {
                        if (impl.render_prewarm.invalidate_all_pending) {
                            unit->jit->ClearCache();
                        } else {
                            for (const auto& [addr, len] : impl.render_prewarm.pending_invalidations) {
                                unit->jit->InvalidateCacheRange(addr, len);
                            }
                        }
                        impl.render_prewarm.pending_invalidations.clear();
                        impl.render_prewarm.invalidate_all_pending = false;
                        prewarmed = unit->jit->GetDirectTierStats().prewarmed_blocks;
                        impl.render_prewarm.prewarm_cursor = cursor.load(std::memory_order_acquire);
                        impl.render_prewarm.prewarmed_blocks = prewarmed;
                        impl.render_prewarm.staged_unit = std::move(unit);
                        impl.render_prewarm.ready.store(true, std::memory_order_release);
                    }
                }
                if (unit) {
                    unit.reset();
                } else {
                    log::Info("JIT", "Background Direct-IR prewarm ready for TID=" + std::to_string(guest_tid) +
                                         " (" + std::to_string(prewarmed) + " blocks in " +
                                         std::to_string(total_ms) + " ms)");
                }
            } catch (const std::exception& e) {
                unit.reset();
                log::Warn("JIT", std::string("Background Direct-IR prewarm aborted: ") + e.what());
            } catch (...) {
                unit.reset();
            }
        });
    } catch (...) {
        impl.render_prewarm.running.store(false, std::memory_order_release);
        impl.render_prewarm.started.store(false, std::memory_order_release);
    }
#else
    (void)impl; (void)processor_id; (void)guest_tid;
#endif
}

template <typename ImplT>
inline void StopAndDiscardRenderDirectIrPrewarm(ImplT& impl) noexcept {
    impl.render_prewarm.discard_requested.store(true, std::memory_order_release);
    impl.render_prewarm.handoff_requested.store(true, std::memory_order_release);
    std::unique_ptr<PooledJitUnit> discarded;
    {
        std::unique_lock<std::mutex> lk(impl.render_prewarm.mu);
        if (impl.render_prewarm.worker.joinable()) {
            std::thread to_join = std::move(impl.render_prewarm.worker);
            lk.unlock();
            to_join.join();
            lk.lock();
        }
        impl.render_prewarm.done_cv.wait(lk, [&]() noexcept {
            return !impl.render_prewarm.running.load(std::memory_order_acquire);
        });
        discarded = std::move(impl.render_prewarm.staged_unit);
        impl.render_prewarm.pending_invalidations.clear();
        impl.render_prewarm.invalidate_all_pending = false;
        impl.render_prewarm.target_processor_id = 0U;
        impl.render_prewarm.target_guest_tid = 0U;
        impl.render_prewarm.prewarm_cursor = 0U;
        impl.render_prewarm.prewarmed_blocks = 0U;
        impl.render_prewarm.ready.store(false, std::memory_order_release);
        impl.render_prewarm.started.store(false, std::memory_order_release);
    }
    discarded.reset();
}

template <typename ImplT>
inline std::unique_ptr<PooledJitUnit> TryTakePrewarmedRenderUnit(ImplT& impl,
                                                                 std::size_t processor_id,
                                                                 std::uint64_t guest_tid,
                                                                 std::size_t& out_cursor,
                                                                 std::uint64_t& out_prewarmed,
                                                                 std::uint64_t& out_invalidation_epoch) noexcept {
    out_cursor = 0U;
    out_prewarmed = 0ULL;
    out_invalidation_epoch = 0ULL;
    if (!impl.render_prewarm.started.load(std::memory_order_acquire)) return nullptr;
    impl.render_prewarm.handoff_requested.store(true, std::memory_order_release);
    std::unique_lock<std::mutex> lk(impl.render_prewarm.mu);
    if (impl.render_prewarm.worker.joinable()) {
        std::thread to_join = std::move(impl.render_prewarm.worker);
        lk.unlock();
        to_join.join();
        lk.lock();
    }
    impl.render_prewarm.done_cv.wait(lk, [&]() noexcept {
        return !impl.render_prewarm.running.load(std::memory_order_acquire);
    });
    if (impl.render_prewarm.discard_requested.load(std::memory_order_acquire) ||
        impl.global_stop.load(std::memory_order_acquire) ||
        !impl.render_prewarm.staged_unit ||
        impl.render_prewarm.target_processor_id != processor_id ||
        impl.render_prewarm.target_guest_tid != guest_tid) {
        return nullptr;
    }
    out_invalidation_epoch = impl.code_invalidation_epoch.load(std::memory_order_seq_cst);
    out_cursor = impl.render_prewarm.prewarm_cursor;
    out_prewarmed = impl.render_prewarm.prewarmed_blocks;
    impl.render_prewarm.ready.store(false, std::memory_order_release);
    return std::move(impl.render_prewarm.staged_unit);
}

inline void PublishLiveTierStats(ThreadExecState& state, const Dynarmic::A64::Jit* jit_ptr) noexcept;

template <typename ImplT>
inline void PromoteDepth0ToDirectIr(ImplT& impl,
                                    ThreadExecState& state,
                                    FastmemCallbacks*& cb,
                                    Dynarmic::A64::Jit*& jit_ptr) {
    if (!state.depth0_unit || !cb) return;
    const bool is_server = state.is_server_thread.load(std::memory_order_acquire);
    const bool is_render_tid =
        (impl.cfg.gl_shadow_guest_va != 0 && state.guest_tid == kVirtualGuestTid + 1) && !is_server;
    const bool is_main = (state.guest_tid == kVirtualGuestTid);
    const bool is_primary = is_server || is_render_tid || is_main;
    const bool is_adaptive = state.adaptive_direct_ir_slot.load(std::memory_order_acquire);
    // Abort non-primary/adaptive promotion if Lobby exit or Save&Quit suppression raced before or during promotion.
    if (!is_primary && (!impl.in_world_active.load(std::memory_order_acquire) ||
                        impl.adaptive_promotion_suppressed.load(std::memory_order_acquire) || !is_adaptive)) {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        if (state.adaptive_direct_ir_slot.exchange(false, std::memory_order_acq_rel)) {
            impl.adaptive_direct_ir_count.fetch_sub(1U, std::memory_order_acq_rel);
        }
        state.promote_requested.store(false, std::memory_order_release);
        state.demote_to_shared_requested.store(false, std::memory_order_release);
        if (jit_ptr) jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined3);
        return;
    }
    const bool was_deferred_primary =
        state.deferred_primary_direct_ir.exchange(false, std::memory_order_acq_rel);

    std::size_t bg_cursor = 0U;
    std::uint64_t bg_prewarmed = 0ULL;
    std::uint64_t bg_inv_epoch = 0ULL;
    std::unique_ptr<PooledJitUnit> prewarmed_unit;
    if (!is_server && !is_adaptive) {
        prewarmed_unit = TryTakePrewarmedRenderUnit(
            impl, state.processor_id, state.guest_tid, bg_cursor, bg_prewarmed, bg_inv_epoch);
    }

    bool post_hud = false;
    bool used_prewarmed_handoff = false;
    if (prewarmed_unit && prewarmed_unit->jit && prewarmed_unit->callbacks) {
        auto* old_jit = state.depth0_unit->jit.get();
        const auto regs = old_jit->GetRegisters();
        const auto vecs = old_jit->GetVectors();
        const auto sp = old_jit->GetSP(), pc = old_jit->GetPC();
        const auto fpcr = old_jit->GetFpcr(), fpsr = old_jit->GetFpsr(), pstate = old_jit->GetPstate();

        prewarmed_unit->tpidr_el0 = state.depth0_unit->tpidr_el0;
        prewarmed_unit->tpidrro_el0 = state.depth0_unit->tpidrro_el0;
        prewarmed_unit->thread_stop.store(
            state.depth0_unit->thread_stop.load(std::memory_order_acquire), std::memory_order_release);
        prewarmed_unit->callbacks->TransferCallStateFrom(*cb);
        auto* new_jit = prewarmed_unit->jit.get();
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        new_jit->ResetCallRegisters();
#else
        new_jit->Reset();
#endif
        new_jit->ClearExclusiveState();
        new_jit->ClearHalt(static_cast<Dynarmic::HaltReason>(
            ~static_cast<std::uint32_t>(Dynarmic::HaltReason::CacheInvalidation)));
        new_jit->SetRegisters(regs);
        new_jit->SetVectors(vecs);
        new_jit->SetSP(sp);
        new_jit->SetPC(pc);
        new_jit->SetFpcr(fpcr);
        new_jit->SetFpsr(fpsr);
        new_jit->SetPstate(pstate);
        prewarmed_unit->callbacks->BindJit(new_jit);
        prewarmed_unit->callbacks->SetUsingSharedCache(false);

        std::unique_ptr<PooledJitUnit> retired_unit;
        {
            std::lock_guard<std::mutex> lk(impl.threads_mu);
            retired_unit = std::move(state.depth0_unit);
            state.depth0_unit = std::move(prewarmed_unit);
            cb = state.depth0_unit->callbacks.get();
            jit_ptr = state.depth0_unit->jit.get();
            // Close the TOCTOU window: if any code invalidation occurred after taking
            // staged_unit under render_prewarm.mu and before installing under threads_mu,
            // invalidate the handed-off cache cleanly.
            if (impl.code_invalidation_epoch.load(std::memory_order_seq_cst) != bg_inv_epoch) {
                jit_ptr->ClearCache();
            }
            state.idle_prewarm_cursor.store(bg_cursor, std::memory_order_release);
            state.prefer_direct_ir.store(true, std::memory_order_release);
            post_hud = impl.post_hud_reopt_dispatched.load(std::memory_order_acquire);
            state.post_hud_active.store(post_hud, std::memory_order_release);
            state.pending_post_hud_reopt.store(false, std::memory_order_release);
        }
        // Immediately destroy & MEM_RELEASE RenderThread's old SharedCodeCache Tier-0 slot outside threads_mu.
        retired_unit.reset();
        used_prewarmed_handoff = true;
        impl.render_prewarm_handoff_count.fetch_add(1U, std::memory_order_acq_rel);
    } else {
        const bool is_render = is_render_tid && !is_adaptive;
        CpuBackendConfig slot_cfg = impl.cfg;
        if (is_adaptive) {
            slot_cfg.code_cache_bytes = std::min<std::uint64_t>(
                slot_cfg.code_cache_bytes, kAdaptiveDirectIrCodeCacheBytes);
            slot_cfg.worker_code_cache_bytes = std::min<std::uint64_t>(
                slot_cfg.worker_code_cache_bytes, kAdaptiveDirectIrCodeCacheBytes);
        } else if (is_render) {
            slot_cfg.code_cache_bytes = std::max<std::uint64_t>(
                slot_cfg.code_cache_bytes, impl.cfg.render_code_cache_bytes);
            slot_cfg.worker_code_cache_bytes = std::max<std::uint64_t>(
                slot_cfg.worker_code_cache_bytes, impl.cfg.render_code_cache_bytes);
        }
        auto fresh = CreateDirectIrJitFromSlot(
            *state.depth0_unit->jit, cb, slot_cfg, state.processor_id, impl.monitor.get(),
            &state.depth0_unit->tpidr_el0, &state.depth0_unit->tpidrro_el0, 0, true);
        std::unique_ptr<Dynarmic::A64::Jit> discarded_or_retired;
        bool aborted_for_lobby = false;
        {
            // Atomically check in_world_active and publish prefer_direct_ir under threads_mu
            // so NotifyBackendWorldExitedToLobby() / MaybeDispatchLobbyAdaptiveDemotion() cannot
            // race into an orphaned un-demotable Direct-IR worker.
            std::lock_guard<std::mutex> lk(impl.threads_mu);
            if (!is_primary && (!impl.in_world_active.load(std::memory_order_acquire) ||
                                impl.adaptive_promotion_suppressed.load(std::memory_order_acquire) ||
                                !state.adaptive_direct_ir_slot.load(std::memory_order_acquire))) {
                aborted_for_lobby = true;
                discarded_or_retired = std::move(fresh);
                if (state.adaptive_direct_ir_slot.exchange(false, std::memory_order_acq_rel)) {
                    impl.adaptive_direct_ir_count.fetch_sub(1U, std::memory_order_acq_rel);
                }
                state.promote_requested.store(false, std::memory_order_release);
                state.demote_to_shared_requested.store(false, std::memory_order_release);
                if (jit_ptr) jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined3);
            } else {
                discarded_or_retired = std::move(state.depth0_unit->jit);
                state.depth0_unit->jit = std::move(fresh);
                jit_ptr = state.depth0_unit->jit.get();
                cb->BindJit(jit_ptr);
                cb->SetUsingSharedCache(false);
                state.prefer_direct_ir.store(true, std::memory_order_release);
                post_hud = impl.post_hud_reopt_dispatched.load(std::memory_order_acquire);
                state.post_hud_active.store(post_hud, std::memory_order_release);
                state.pending_post_hud_reopt.store(false, std::memory_order_release);
            }
        }
        // Destroy retired (or aborted fresh) Jit outside threads_mu.
        discarded_or_retired.reset();
        if (aborted_for_lobby) return;
    }

    if (post_hud) {
        state.post_hud_start_ms.store(SteadyNowMs(), std::memory_order_release);
        state.initial_post_hud_reopt_done.store(true, std::memory_order_release);
        if (was_deferred_primary) impl.post_hud_reopt_count.fetch_add(1U, std::memory_order_acq_rel);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        if (!is_server && !is_adaptive && !used_prewarmed_handoff &&
            impl.hot_prewarm.TotalRebasedCount() > 0U) {
            (void)impl.hot_prewarm.DrainSlice(*jit_ptr, state.idle_prewarm_cursor, 5000ULL);
        }
#endif
    }
    if (is_server || is_adaptive) cb->DisableIdleDrip();
    else cb->SetPrewarmTotal(impl.hot_prewarm.TotalRebasedCount());
    state.has_pending_burst_promotions.store(false, std::memory_order_release);
    state.demote_to_shared_requested.store(false, std::memory_order_release);
    state.last_worker_drip_ms.store(0ULL, std::memory_order_relaxed);
    state.promote_requested.store(false, std::memory_order_release);
    PublishLiveTierStats(state, jit_ptr);
    log::Info("JIT", "Promoted TID=" + std::to_string(state.guest_tid) + " to Direct-Linked Tier-1 IR" +
                         (used_prewarmed_handoff
                              ? (" (pre-warmed handoff, " + std::to_string(bg_prewarmed) + " blocks)")
                              : (is_adaptive ? " (adaptive, 32MiB)"
                                             : (was_deferred_primary ? " (deferred post-HUD primary)" : ""))));
}

template <typename ImplT>
inline void DemoteDepth0ToSharedCache(ImplT& impl,
                                      ThreadExecState& state,
                                      FastmemCallbacks*& cb,
                                      Dynarmic::A64::Jit*& jit_ptr) {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (!impl.HasSharedCodeCache() || !state.depth0_unit || !cb || !jit_ptr || cb->using_shared_cache()) {
        state.demote_to_shared_requested.store(false, std::memory_order_release);
        return;
    }
    impl.hot_prewarm.HarvestFromJit(*jit_ptr, true);
    auto retired_jit = SwapSlotToSharedCacheJit(
        state.depth0_unit->jit, cb, impl.cfg, state.processor_id, impl.monitor.get(),
        &state.depth0_unit->tpidr_el0, &state.depth0_unit->tpidrro_el0, 0,
        impl.shared_cache, kSharedCacheWorkerCodeBytes, &impl.threads_mu);
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        jit_ptr = state.depth0_unit->jit.get();
        cb->BindJit(jit_ptr);
        cb->SetUsingSharedCache(true);
        state.prefer_direct_ir.store(false, std::memory_order_release);
        state.post_hud_active.store(false, std::memory_order_release);
        state.has_pending_burst_promotions.store(false, std::memory_order_release);
        state.demote_to_shared_requested.store(false, std::memory_order_release);
        state.stats_harvested.store(false, std::memory_order_release);
        state.stat_post_hud_compiled.store(0ULL, std::memory_order_relaxed);
        state.stat_prewarmed_blocks.store(0ULL, std::memory_order_relaxed);
        state.stat_full_clears.store(0ULL, std::memory_order_relaxed);
        state.stat_burst_fast.store(0ULL, std::memory_order_relaxed);
        state.stat_burst_promoted.store(0ULL, std::memory_order_relaxed);
        state.post_hud_active_samples.store(0U, std::memory_order_relaxed);
        if (state.adaptive_direct_ir_slot.exchange(false, std::memory_order_acq_rel)) {
            impl.adaptive_direct_ir_count.fetch_sub(1U, std::memory_order_acq_rel);
        }
    }
    // Destroy retired Direct-IR Jit outside threads_mu (VirtualFree MEM_RELEASE + companion tables).
    retired_jit.reset();
    log::Info("JIT", "Demoted adaptive Direct-IR worker TID=" + std::to_string(state.guest_tid) +
                         " back to SharedCodeCache in Lobby");
#else
    (void)impl; (void)state; (void)cb; (void)jit_ptr;
#endif
}

template <typename ImplT>
inline void MaybeDispatchLobbyAdaptiveDemotion(ImplT& impl, std::uint64_t now_ms) noexcept {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (!impl.HasSharedCodeCache() || impl.global_stop.load(std::memory_order_acquire) ||
        impl.in_world_active.load(std::memory_order_acquire)) {
        return;
    }
    const std::uint64_t exited_ms = impl.lobby_exited_ms.load(std::memory_order_acquire);
    const std::uint64_t delay_ms = impl.lobby_demote_delay_ms.load(std::memory_order_acquire);
    if (exited_ms == 0ULL || now_ms < exited_ms || (now_ms - exited_ms) < delay_ms) {
        return;
    }
    if (impl.lobby_demotion_dispatched.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    std::size_t requested = 0U;
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        for (auto& [handle, entry] : impl.threads) {
            (void)handle;
            if (!entry || !entry->exec.depth0_unit || !entry->exec.depth0_unit->jit) continue;
            const bool is_render =
                (impl.cfg.gl_shadow_guest_va != 0 && entry->guest_tid == kVirtualGuestTid + 1);
            if (is_render || entry->exec.is_server_thread.load(std::memory_order_relaxed)) continue;
            if (!entry->exec.prefer_direct_ir.load(std::memory_order_acquire) ||
                !entry->exec.adaptive_direct_ir_slot.load(std::memory_order_acquire)) {
                continue;
            }
            entry->exec.demote_to_shared_requested.store(true, std::memory_order_release);
            entry->exec.depth0_unit->jit->HaltExecution(Dynarmic::HaltReason::UserDefined3);
            ++requested;
        }
    }
    if (requested > 0U) {
        impl.watchdog.Wake();
        log::Info("JIT", "Requested Lobby demotion to SharedCodeCache for " +
                             std::to_string(requested) + " adaptive Direct-IR worker(s)");
    }
#else
    (void)impl; (void)now_ms;
#endif
}

template <typename ImplT>
inline void SuppressPendingAdaptivePromotions(ImplT& impl) noexcept {
    bool woke_pending_adaptive = false;
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        for (auto& [handle, entry] : impl.threads) {
            (void)handle;
            if (!entry) continue;
            entry->exec.post_hud_active_samples.store(0U, std::memory_order_relaxed);
            const bool is_render =
                (impl.cfg.gl_shadow_guest_va != 0 && entry->guest_tid == kVirtualGuestTid + 1);
            if (!is_render && !entry->exec.is_server_thread.load(std::memory_order_relaxed) &&
                entry->exec.adaptive_direct_ir_slot.load(std::memory_order_acquire) &&
                !entry->exec.prefer_direct_ir.load(std::memory_order_acquire)) {
                entry->exec.promote_requested.store(false, std::memory_order_release);
                entry->exec.demote_to_shared_requested.store(true, std::memory_order_release);
                if (entry->exec.depth0_unit && entry->exec.depth0_unit->jit) {
                    entry->exec.depth0_unit->jit->HaltExecution(Dynarmic::HaltReason::UserDefined3);
                }
                woke_pending_adaptive = true;
            }
        }
    }
    if (woke_pending_adaptive) impl.watchdog.Wake();
}

template <typename ImplT>
inline void NotifyBackendWorldExitedToLobby(ImplT& impl) noexcept {
    impl.in_world_active.store(false, std::memory_order_seq_cst);
    impl.adaptive_promotion_suppressed.store(false, std::memory_order_release);
    impl.lobby_exited_ms.store(SteadyNowMs(), std::memory_order_release);
    impl.lobby_demotion_dispatched.store(false, std::memory_order_release);
    // Reset per-world one-shot flags so World #2/3 cleanly re-trigger post-HUD trims & server promotion.
    impl.post_hud_reopt_dispatched.store(false, std::memory_order_release);
    impl.shared_cache_shrunk.store(false, std::memory_order_release);
    impl.hud_reached_ms.store(0ULL, std::memory_order_release);
    impl.main_state.trim_nested_slots_requested.store(true, std::memory_order_release);
    bool woke_pending_adaptive = false;
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        for (auto& [handle, entry] : impl.threads) {
            (void)handle;
            if (!entry) continue;
            entry->exec.trim_nested_slots_requested.store(true, std::memory_order_release);
            entry->exec.post_hud_active_samples.store(0U, std::memory_order_relaxed);
            const bool is_render =
                (impl.cfg.gl_shadow_guest_va != 0 && entry->guest_tid == kVirtualGuestTid + 1);
            if (!is_render && !entry->exec.is_server_thread.load(std::memory_order_relaxed) &&
                entry->exec.adaptive_direct_ir_slot.load(std::memory_order_acquire) &&
                !entry->exec.prefer_direct_ir.load(std::memory_order_acquire)) {
                // Never strip adaptive_direct_ir_slot cross-thread while promotion may be in flight;
                // ask the owning worker to abort promotion & release its slot at its own safepoint.
                entry->exec.promote_requested.store(false, std::memory_order_release);
                entry->exec.demote_to_shared_requested.store(true, std::memory_order_release);
                if (entry->exec.depth0_unit && entry->exec.depth0_unit->jit) {
                    entry->exec.depth0_unit->jit->HaltExecution(Dynarmic::HaltReason::UserDefined3);
                }
                woke_pending_adaptive = true;
            }
        }
    }
    if (woke_pending_adaptive) impl.watchdog.Wake();
}

template <typename ImplT>
inline void NotifyBackendWorldLoadingStarted(ImplT& impl) noexcept {
    impl.in_world_active.store(true, std::memory_order_seq_cst);
    impl.adaptive_promotion_suppressed.store(false, std::memory_order_release);
    impl.lobby_exited_ms.store(0ULL, std::memory_order_release);
    impl.lobby_demotion_dispatched.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        for (auto& [handle, entry] : impl.threads) {
            (void)handle;
            if (!entry) continue;
            // Cancel pending Lobby demotion for already-Direct-IR workers; keep demote flag set for
            // any still-SharedCodeCache worker carrying an aborted pre-Lobby adaptive_direct_ir_slot
            // so it releases that stale slot on its next safepoint.
            if (entry->exec.prefer_direct_ir.load(std::memory_order_acquire) ||
                !entry->exec.adaptive_direct_ir_slot.load(std::memory_order_acquire)) {
                entry->exec.demote_to_shared_requested.store(false, std::memory_order_release);
            }
            entry->exec.post_hud_active_samples.store(0U, std::memory_order_relaxed);
        }
    }
}

template <typename ImplT>
inline void NotifyBackendHudScreenReached(ImplT& impl) noexcept {
    std::uint64_t expected_hud = 0ULL;
    (void)impl.hud_reached_ms.compare_exchange_strong(
        expected_hud, SteadyNowMs(), std::memory_order_release, std::memory_order_relaxed);
    if (impl.post_hud_reopt_dispatched.exchange(true, std::memory_order_acq_rel)) return;
    impl.render_prewarm.handoff_requested.store(true, std::memory_order_release);
    bool woke_any = false;
    if (!impl.cfg.enable_shared_code_cache ||
        impl.main_state.prefer_direct_ir.load(std::memory_order_acquire)) {
        if (!impl.main_state.initial_post_hud_reopt_done.load(std::memory_order_acquire)) {
            impl.main_state.pending_post_hud_reopt.store(true, std::memory_order_release);
            woke_any = true;
        }
        impl.main_state.post_hud_active.store(true, std::memory_order_release);
    }
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        for (auto& [handle, entry] : impl.threads) {
            (void)handle;
            const bool is_direct = entry->exec.prefer_direct_ir.load(std::memory_order_acquire);
            const bool is_deferred = entry->exec.deferred_primary_direct_ir.load(std::memory_order_seq_cst);
            if (is_deferred && !is_direct) {
                entry->exec.promote_requested.store(true, std::memory_order_release);
                if (entry->exec.depth0_unit && entry->exec.depth0_unit->callbacks &&
                    entry->exec.depth0_unit->jit &&
                    entry->exec.depth0_unit->callbacks->using_shared_cache()) {
                    entry->exec.depth0_unit->callbacks->MarkPromoteDirectIrByWatchdog();
                    entry->exec.depth0_unit->jit->HaltExecution(Dynarmic::HaltReason::UserDefined3);
                }
                woke_any = true;
                continue;
            }
            const bool is_render =
                (impl.cfg.gl_shadow_guest_va != 0 && entry->guest_tid == kVirtualGuestTid + 1);
            const bool is_no_shared_direct = !impl.cfg.enable_shared_code_cache;
            if (is_render || is_direct || is_no_shared_direct) {
                // Keep RenderThread's already-warm Direct-IR Superblocks intact across World #2/3
                // re-entries instead of triggering a full ClearCache() UI spike.
                if (!entry->exec.initial_post_hud_reopt_done.load(std::memory_order_acquire)) {
                    entry->exec.pending_post_hud_reopt.store(true, std::memory_order_release);
                    woke_any = true;
                }
                entry->exec.post_hud_active.store(true, std::memory_order_release);
            }
        }
    }
    if (woke_any) impl.watchdog.Wake();
}

inline void PublishLiveTierStats(ThreadExecState& state, const Dynarmic::A64::Jit* jit_ptr) noexcept {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (!jit_ptr) return;
    const auto s = jit_ptr->GetDirectTierStats();
    state.stat_post_hud_compiled.store(s.post_hud_compiled_blocks, std::memory_order_relaxed);
    state.stat_prewarmed_blocks.store(s.prewarmed_blocks, std::memory_order_relaxed);
    state.stat_full_clears.store(s.full_clears, std::memory_order_relaxed);
    state.stat_burst_fast.store(s.burst_fast_blocks, std::memory_order_relaxed);
    state.stat_burst_promoted.store(s.burst_promoted_blocks, std::memory_order_relaxed);
    state.has_pending_burst_promotions.store(jit_ptr->HasPendingBurstPromotions(), std::memory_order_release);
#else
    (void)state; (void)jit_ptr;
#endif
}

inline void ReleaseIdleNestedSlotsOnOwningThread(ThreadExecState& state,
                                                 std::mutex* threads_mu,
                                                 JitWatchdog* watchdog = nullptr) noexcept {
    if (state.active_depth > 1U) return;
    if (!state.trim_nested_slots_requested.exchange(false, std::memory_order_acq_rel)) return;
    // Keep nested_slots[1] warm on main_state and RenderThread so the next InvokeGuestCallback
    // never cold-constructs a Dynarmic::A64::Jit during UI/input handling; trim nested_slots[2..7].
    const bool keep_depth1 =
        (state.guest_tid == kVirtualGuestTid) || (state.guest_tid == kVirtualGuestTid + 1);
    const std::size_t start_depth = keep_depth1 ? 2U : 1U;
    std::array<ThreadExecState::JitSlot, kMaxNestingDepth> retiring{};
    if (threads_mu) {
        std::lock_guard<std::mutex> lk(*threads_mu);
        for (std::size_t d = start_depth; d < kMaxNestingDepth; ++d) {
            retiring[d].jit = std::move(state.nested_slots[d].jit);
            retiring[d].callbacks = std::move(state.nested_slots[d].callbacks);
        }
    } else {
        for (std::size_t d = start_depth; d < kMaxNestingDepth; ++d) {
            retiring[d].jit = std::move(state.nested_slots[d].jit);
            retiring[d].callbacks = std::move(state.nested_slots[d].callbacks);
        }
    }
    for (auto& s : retiring) {
        if (!s.jit && !s.callbacks) continue;
        if (watchdog) {
            watchdog->EnqueueDeferredSlot(std::move(s.jit), std::move(s.callbacks));
        } else {
            s.jit.reset();
            s.callbacks.reset();
        }
    }
}

template <typename ImplT>
inline void HandleDepth0PostHudAndIdleDrip(ImplT& impl,
                                           ThreadExecState& state,
                                           FastmemCallbacks* cb,
                                           Dynarmic::A64::Jit* jit_ptr) {
    ReleaseIdleNestedSlotsOnOwningThread(state, &impl.threads_mu, &impl.watchdog);
    if (!cb || !jit_ptr || cb->using_shared_cache()) return;
    if (state.pending_post_hud_reopt.exchange(false, std::memory_order_acq_rel)) {
        jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined4);
        state.idle_drip_requested.store(false, std::memory_order_release);
        // Restore v0.1.0 one-time post-HUD ClearCache (keeps nested_slots alive per J-A3!)
        // so post-HUD gameplay compiles clean TranslateTrace + PrepareShared* Superblocks.
        jit_ptr->ClearCache();
        state.post_hud_start_ms.store(SteadyNowMs(), std::memory_order_release);
        state.initial_post_hud_reopt_done.store(true, std::memory_order_release);
        state.post_hud_active.store(true, std::memory_order_release);
        impl.post_hud_reopt_count.fetch_add(1U, std::memory_order_acq_rel);
        log::Info("JIT", "Post-HUD Direct-IR superblock ClearCache triggered on TID=" +
                             std::to_string(state.guest_tid));
    } else if (state.idle_drip_requested.exchange(false, std::memory_order_acq_rel)) {
        jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined4);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        if (state.post_hud_active.load(std::memory_order_acquire)) {
            if (jit_ptr->HasPendingBurstPromotions()) {
                const std::uint64_t now_ms = SteadyNowMs();
                const std::uint64_t hud_ms = state.post_hud_start_ms.load(std::memory_order_relaxed);
                const bool is_adaptive = state.adaptive_direct_ir_slot.load(std::memory_order_relaxed);
                const bool in_warmup = (hud_ms != 0 && now_ms >= hud_ms && (now_ms - hud_ms) < 2000ULL);
                const std::uint64_t promo_budget = is_adaptive
                    ? (in_warmup ? 4000ULL : 2000ULL)
                    : (in_warmup ? 2000ULL : 1000ULL);
                (void)jit_ptr->PromoteHotBurstBlocks(promo_budget, now_ms);
            }
            if (!state.is_server_thread.load(std::memory_order_relaxed) &&
                !state.adaptive_direct_ir_slot.load(std::memory_order_relaxed)) {
                const std::uint64_t budget =
                    std::min<std::uint64_t>(state.idle_drip_budget_us.load(std::memory_order_acquire), 1000ULL);
                (void)impl.hot_prewarm.DrainSlice(*jit_ptr, state.idle_prewarm_cursor, budget);
            }
        }
#endif
    }
    PublishLiveTierStats(state, jit_ptr);
}

template <typename ImplT>
inline void TickBackendIdlePrewarm(ImplT& impl, std::uint64_t budget_us) noexcept {
    if (impl.global_stop.load(std::memory_order_acquire)) return;
    const std::uint64_t now_ms = SteadyNowMs();
    MaybeDispatchLobbyAdaptiveDemotion(impl, now_ms);
    if (!impl.in_world_active.load(std::memory_order_acquire)) return;
    if (budget_us == 0ULL || !impl.post_hud_reopt_dispatched.load(std::memory_order_acquire)) return;
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    const bool has_manifest = (impl.hot_prewarm.TotalRebasedCount() > 0U);
    const std::uint64_t capped = std::min<std::uint64_t>(budget_us, 2000ULL);
    ThreadExecState* cur = CurrentThreadExecState();
    if (!cur) cur = &impl.main_state;
    if (cur->depth0_unit && cur->depth0_unit->jit && cur->depth0_unit->callbacks &&
        !cur->depth0_unit->callbacks->using_shared_cache() &&
        !cur->depth0_unit->jit->IsExecuting()) {
        if (cur->pending_post_hud_reopt.exchange(false, std::memory_order_acq_rel)) {
            cur->depth0_unit->jit->ClearCache();
            cur->post_hud_start_ms.store(now_ms, std::memory_order_release);
            cur->initial_post_hud_reopt_done.store(true, std::memory_order_release);
            cur->post_hud_active.store(true, std::memory_order_release);
            impl.post_hud_reopt_count.fetch_add(1U, std::memory_order_acq_rel);
        }
        if (cur->post_hud_active.load(std::memory_order_acquire)) {
            if (cur->depth0_unit->jit->HasPendingBurstPromotions()) {
                try { (void)cur->depth0_unit->jit->PromoteHotBurstBlocks(capped, now_ms); }
                catch (...) {}
            }
            if (has_manifest &&
                impl.hot_prewarm.HasPendingLocations(cur->idle_prewarm_cursor.load(std::memory_order_acquire))) {
                try { (void)impl.hot_prewarm.DrainSlice(*cur->depth0_unit->jit, cur->idle_prewarm_cursor, std::min<std::uint64_t>(budget_us, 1000ULL)); }
                catch (...) {}
            }
            PublishLiveTierStats(*cur, cur->depth0_unit->jit.get());
        }
    }
    const bool in_loading = impl.loading_phase.load(std::memory_order_acquire);
    const bool in_world = impl.in_world_active.load(std::memory_order_acquire);
    const bool promo_suppressed = impl.adaptive_promotion_suppressed.load(std::memory_order_acquire);
    const std::uint64_t hud_ms = impl.hud_reached_ms.load(std::memory_order_acquire);
    if (!in_loading && hud_ms != 0ULL && now_ms >= hud_ms &&
        (now_ms - hud_ms) >= kPostHudSharedCacheShrinkGraceMs &&
        !impl.shared_cache_shrunk.exchange(true, std::memory_order_acq_rel)) {
        if (impl.shared_cache && impl.cfg.shared_code_cache_bytes > kPostHudSharedCacheTargetBytes) {
            ShrinkSharedCodeCache(impl.shared_cache, kPostHudSharedCacheTargetBytes);
        }
        impl.main_state.trim_nested_slots_requested.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lk(impl.threads_mu);
            for (auto& [handle, entry] : impl.threads) {
                (void)handle;
                if (entry) entry->exec.trim_nested_slots_requested.store(true, std::memory_order_release);
            }
        }
        ReleaseIdleNestedSlotsOnOwningThread(*cur, &impl.threads_mu, &impl.watchdog);
    }
    const std::uint32_t max_adaptive = ResolveAdaptiveDirectIrCap();
    bool woke_worker = false;
    bool promoted_this_tick = false;
    constexpr std::size_t kMaxCpuSamplesPerTick = 12U;
    std::vector<std::shared_ptr<ManagedGuestThread>> cpu_candidates;
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        const bool can_sample_adaptive =
            in_world && !in_loading && !promo_suppressed &&
            (impl.adaptive_direct_ir_count.load(std::memory_order_relaxed) < max_adaptive);
        if (can_sample_adaptive) {
            cpu_candidates.reserve(std::min<std::size_t>(impl.threads.size(), kMaxCpuSamplesPerTick));
        }
        std::size_t idx = 0U;
        const std::size_t total_threads = impl.threads.size();
        const std::size_t start_idx = (total_threads > 0U) ? (impl.adaptive_sample_cursor % total_threads) : 0U;
        for (auto& [handle, entry] : impl.threads) {
            (void)handle;
            const std::size_t cur_idx = idx++;
            if (!entry->exec.depth0_unit || !entry->exec.depth0_unit->callbacks) continue;
            if (entry->exec.prefer_direct_ir.load(std::memory_order_acquire)) {
                if (!entry->exec.post_hud_active.load(std::memory_order_acquire)) continue;
                const bool is_swap_self_driven = entry->exec.swap_self_driven.load(std::memory_order_relaxed);
                if (is_swap_self_driven) continue;
                const bool live_burst = entry->exec.depth0_unit->jit &&
                                        entry->exec.depth0_unit->jit->HasPendingBurstPromotions();
                const bool worker_needs_burst =
                    live_burst || entry->exec.has_pending_burst_promotions.load(std::memory_order_acquire);
                const bool worker_needs_prewarm = has_manifest &&
                    !entry->exec.is_server_thread.load(std::memory_order_relaxed) &&
                    !entry->exec.adaptive_direct_ir_slot.load(std::memory_order_relaxed) &&
                    impl.hot_prewarm.HasPendingLocations(entry->exec.idle_prewarm_cursor.load(std::memory_order_acquire));
                if (!worker_needs_burst && !worker_needs_prewarm) continue;
                if (entry->exec.idle_drip_requested.load(std::memory_order_relaxed)) continue;
                const std::uint64_t last_drip = entry->exec.last_worker_drip_ms.load(std::memory_order_relaxed);
                if (last_drip != 0ULL && now_ms >= last_drip && (now_ms - last_drip) < 20ULL) continue;
                entry->exec.last_worker_drip_ms.store(now_ms, std::memory_order_relaxed);
                entry->exec.idle_drip_budget_us.store(std::min<std::uint64_t>(budget_us, 1000ULL), std::memory_order_release);
                entry->exec.idle_drip_requested.store(true, std::memory_order_release);
                woke_worker = true;
                continue;
            }
            if (!can_sample_adaptive || entry->exec.promote_requested.load(std::memory_order_relaxed) ||
                entry->exec.deferred_primary_direct_ir.load(std::memory_order_acquire) ||
                entry->exec.is_server_thread.load(std::memory_order_relaxed) ||
                entry->exec.is_background_utility.load(std::memory_order_relaxed) ||
                !entry->exec.depth0_unit->callbacks->using_shared_cache() ||
                !entry->worker.joinable()) {
                continue;
            }
            const std::uint64_t prev_ms = entry->exec.last_cpu_sample_ms.load(std::memory_order_relaxed);
            const bool sample_due = (prev_ms == 0ULL || now_ms < prev_ms || (now_ms - prev_ms) >= kAdaptiveCpuSampleIntervalMs);
            const std::uint32_t cur_samples = entry->exec.post_hud_active_samples.load(std::memory_order_relaxed);
            if (!sample_due && cur_samples < kAdaptiveActiveSamplesThreshold) continue;
            // Stagger sampling across ticks (at most kMaxCpuSamplesPerTick threads per tick)
            // and execute OS GetThreadTimes() outside threads_mu on Windows via owned query_handle.
#ifdef _WIN32
            if (!entry->query_handle) continue;
            const std::size_t rel_idx = (cur_idx >= start_idx) ? (cur_idx - start_idx) : (total_threads - start_idx + cur_idx);
            if (cpu_candidates.size() < kMaxCpuSamplesPerTick ||
                (rel_idx < kMaxCpuSamplesPerTick && cpu_candidates.size() < kMaxCpuSamplesPerTick * 2U)) {
                cpu_candidates.push_back(entry);
            }
#else
            if (sample_due && cpu_candidates.size() < kMaxCpuSamplesPerTick) {
                std::uint64_t cpu_us = 0ULL;
                if (QueryNativeThreadCpuUs(entry->worker.native_handle(), cpu_us)) {
                    if (prev_ms == 0ULL || now_ms < prev_ms) {
                        entry->exec.last_cpu_sample_ms.store(now_ms, std::memory_order_relaxed);
                        entry->exec.last_thread_cpu_us.store(cpu_us, std::memory_order_relaxed);
                        entry->exec.post_hud_active_samples.store(0U, std::memory_order_relaxed);
                    } else {
                        const std::uint64_t wall_ms = now_ms - prev_ms;
                        const std::uint64_t prev_cpu =
                            entry->exec.last_thread_cpu_us.exchange(cpu_us, std::memory_order_relaxed);
                        entry->exec.last_cpu_sample_ms.store(now_ms, std::memory_order_relaxed);
                        const std::uint64_t cpu_delta_us = (cpu_us >= prev_cpu) ? (cpu_us - prev_cpu) : 0ULL;
                        if (cpu_delta_us >= wall_ms * kAdaptiveCpuUtilThresholdPermille) {
                            (void)entry->exec.post_hud_active_samples.fetch_add(1U, std::memory_order_relaxed);
                        } else {
                            entry->exec.post_hud_active_samples.store(0U, std::memory_order_relaxed);
                        }
                    }
                }
                cpu_candidates.push_back(entry);
            } else if (cur_samples >= kAdaptiveActiveSamplesThreshold) {
                cpu_candidates.push_back(entry);
            }
#endif
        }
        if (total_threads > 0U && !cpu_candidates.empty()) {
            impl.adaptive_sample_cursor = (start_idx + cpu_candidates.size()) % total_threads;
        }
    }
    for (const auto& entry : cpu_candidates) {
        if (!impl.in_world_active.load(std::memory_order_acquire) ||
            impl.adaptive_promotion_suppressed.load(std::memory_order_acquire)) {
            break;
        }
        if (impl.adaptive_direct_ir_count.load(std::memory_order_relaxed) >= max_adaptive) break;
        if (entry->exec.prefer_direct_ir.load(std::memory_order_acquire) ||
            entry->exec.promote_requested.load(std::memory_order_relaxed)) {
            continue;
        }
        std::uint32_t samples = entry->exec.post_hud_active_samples.load(std::memory_order_relaxed);
#ifdef _WIN32
        const std::uint64_t prev_ms = entry->exec.last_cpu_sample_ms.load(std::memory_order_relaxed);
        if (prev_ms == 0ULL || now_ms < prev_ms) {
            std::uint64_t cpu_us = 0ULL;
            if (QueryNativeThreadCpuUs(entry->query_handle, cpu_us)) {
                entry->exec.last_cpu_sample_ms.store(now_ms, std::memory_order_relaxed);
                entry->exec.last_thread_cpu_us.store(cpu_us, std::memory_order_relaxed);
                entry->exec.post_hud_active_samples.store(0U, std::memory_order_relaxed);
            }
            continue;
        }
        if ((now_ms - prev_ms) >= kAdaptiveCpuSampleIntervalMs) {
            std::uint64_t cpu_us = 0ULL;
            if (QueryNativeThreadCpuUs(entry->query_handle, cpu_us)) {
                const std::uint64_t wall_ms = now_ms - prev_ms;
                const std::uint64_t prev_cpu =
                    entry->exec.last_thread_cpu_us.exchange(cpu_us, std::memory_order_relaxed);
                entry->exec.last_cpu_sample_ms.store(now_ms, std::memory_order_relaxed);
                const std::uint64_t cpu_delta_us = (cpu_us >= prev_cpu) ? (cpu_us - prev_cpu) : 0ULL;
                if (cpu_delta_us >= wall_ms * kAdaptiveCpuUtilThresholdPermille) {
                    samples = entry->exec.post_hud_active_samples.fetch_add(1U, std::memory_order_relaxed) + 1U;
                } else {
                    samples = 0U;
                    entry->exec.post_hud_active_samples.store(0U, std::memory_order_relaxed);
                }
            }
        }
#endif
        if (!promoted_this_tick && samples >= kAdaptiveActiveSamplesThreshold &&
            IsPostHudAdaptiveCooldownElapsed(&impl.hud_reached_ms, now_ms) &&
            IsAdaptivePromoteStaggerReady(impl.last_adaptive_promote_ms, now_ms) &&
            TryClaimAdaptiveDirectIrSlot(impl.adaptive_direct_ir_count,
                                         entry->exec.adaptive_direct_ir_slot,
                                         &impl.loading_phase, max_adaptive,
                                         &impl.in_world_active,
                                         &impl.adaptive_promotion_suppressed)) {
            impl.last_adaptive_promote_ms.store(now_ms, std::memory_order_release);
            entry->exec.promote_requested.store(true, std::memory_order_release);
            promoted_this_tick = true;
            woke_worker = true;
        }
    }
    if (woke_worker) impl.watchdog.Wake();
#else
    (void)impl; (void)budget_us;
#endif
}

template <typename ImplT>
inline DirectIrTierStats ReadBackendDirectIrTierStats(const ImplT& impl) noexcept {
    DirectIrTierStats out{};
    out.manifest_entries_loaded = impl.hot_prewarm.LoadedCount();
    out.manifest_entries_saved = impl.hot_prewarm.SavedCount();
    out.post_hud_compiled_blocks = impl.hot_prewarm.HarvestedPostHudCompiled();
    out.prewarmed_blocks = impl.hot_prewarm.HarvestedPrewarmed();
    out.full_clears = impl.hot_prewarm.HarvestedClears();
    out.burst_fast_blocks = impl.hot_prewarm.HarvestedBurstFast();
    out.burst_promoted_blocks = impl.hot_prewarm.HarvestedBurstPromoted();
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (impl.main_state.depth0_unit && impl.main_state.depth0_unit->jit) {
        const auto s = impl.main_state.depth0_unit->jit->GetDirectTierStats();
        out.post_hud_compiled_blocks += s.post_hud_compiled_blocks;
        out.prewarmed_blocks += s.prewarmed_blocks;
        out.full_clears += s.full_clears;
        out.burst_fast_blocks += s.burst_fast_blocks;
        out.burst_promoted_blocks += s.burst_promoted_blocks;
    }
    std::lock_guard<std::mutex> lk(impl.threads_mu);
    for (const auto& [handle, entry] : impl.threads) {
        (void)handle;
        if (!entry->exec.prefer_direct_ir.load(std::memory_order_relaxed)) continue;
        if (entry->exec.stats_harvested.load(std::memory_order_acquire)) continue;
        out.post_hud_compiled_blocks += entry->exec.stat_post_hud_compiled.load(std::memory_order_relaxed);
        out.prewarmed_blocks += entry->exec.stat_prewarmed_blocks.load(std::memory_order_relaxed);
        out.full_clears += entry->exec.stat_full_clears.load(std::memory_order_relaxed);
        out.burst_fast_blocks += entry->exec.stat_burst_fast.load(std::memory_order_relaxed);
        out.burst_promoted_blocks += entry->exec.stat_burst_promoted.load(std::memory_order_relaxed);
    }
#endif
    return out;
}

struct ScopedExecDepthGuard {
    ThreadExecState& state;
    ThreadExecState* prev_tl = nullptr;
    std::uint64_t saved_tpidr = 0;
    std::uint64_t saved_tpidrro = 0;
    bool unbind_depth0 = false;
    std::mutex* threads_mu = nullptr;
    JitWatchdog* watchdog = nullptr;

    ScopedExecDepthGuard(ThreadExecState& st, ThreadExecState* prev,
                         std::uint64_t tpidr, std::uint64_t tpidrro, bool is_depth0,
                         std::mutex* mu = nullptr, JitWatchdog* wd = nullptr) noexcept
        : state(st), prev_tl(prev), saved_tpidr(tpidr), saved_tpidrro(tpidrro),
          unbind_depth0(is_depth0), threads_mu(mu), watchdog(wd) {
        ++state.active_depth;
    }

    ~ScopedExecDepthGuard() noexcept {
        if (unbind_depth0) {
            if (auto* cur_cb = state.ActiveCallbacks(0)) {
                cur_cb->BindThreadPromotion(nullptr, nullptr, nullptr, nullptr);
            }
        }
        --state.active_depth;
        if (state.active_depth == 0U) {
            ReleaseIdleNestedSlotsOnOwningThread(state, threads_mu, watchdog);
        }
        state.tpidr_el0 = saved_tpidr;
        state.tpidrro_el0 = saved_tpidrro;
        CurrentThreadExecState() = prev_tl;
    }

    ScopedExecDepthGuard(const ScopedExecDepthGuard&) = delete;
    ScopedExecDepthGuard& operator=(const ScopedExecDepthGuard&) = delete;
};

} // namespace nemc::jit::detail

#endif // NEMC_HAS_DYNARMIC
