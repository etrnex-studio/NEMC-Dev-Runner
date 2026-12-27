// SPDX-License-Identifier: Apache-2.0
// Private L3 helpers for creating bounded Dynarmic JIT slots and promoting depth-0 slots to Direct-IR.
// Shared between dynarmic_backend.cpp and dynarmic_threads.cpp to keep each TU concise and cycle-free.
#pragma once

#ifdef NEMC_HAS_DYNARMIC

#include "jit/dynarmic/dynarmic_backend_internal.hpp"
#include "jit/dynarmic/dynarmic_fastmem_veh.hpp"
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
                               bool adaptive_direct_ir = false) {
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
    }
    Dynarmic::A64::UserConfig uc = BuildDynarmicUserConfig(
        slot_cfg, callbacks.get(), processor_id, impl.monitor.get(),
        &tpidr_el0, &tpidrro_el0, depth, (depth == 0 && direct_ir) ? false : is_worker
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        // Direct-IR slots stay 100% detached from SharedCodeCache (no warm lookup or seeding).
        , (!direct_ir) ? impl.shared_cache : std::shared_ptr<Dynarmic::A64::SharedCodeCache>{}
        , direct_ir
        , !adaptive_direct_ir
#endif
    );
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    // Cap per-worker private Tier-0 ring (lazily committed per 1 MiB segment) when SharedCodeCache is active.
    if (is_worker && !direct_ir && impl.shared_cache != nullptr) {
        const std::size_t cap = (depth == 0) ? kSharedCacheWorkerCodeBytes : kSharedCacheNestedCodeBytes;
        if (uc.code_cache_size > cap) uc.code_cache_size = cap;
    }
#endif
    jit = std::make_unique<Dynarmic::A64::Jit>(uc);
    callbacks->BindJit(jit.get());
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (depth == 0) callbacks->SetUsingSharedCache(!direct_ir && impl.shared_cache != nullptr);
#endif
}

template <typename ImplT>
inline void PromoteDepth0ToDirectIr(ImplT& impl,
                                    ThreadExecState& state,
                                    FastmemCallbacks* cb,
                                    Dynarmic::A64::Jit*& jit_ptr) {
    if (!state.depth0_unit || !cb) return;
    const bool is_server = state.is_server_thread.load(std::memory_order_relaxed);
    const bool is_adaptive = state.adaptive_direct_ir_slot.load(std::memory_order_relaxed);
    CpuBackendConfig slot_cfg = impl.cfg;
    if (is_adaptive) {
        slot_cfg.code_cache_bytes = std::min<std::uint64_t>(
            slot_cfg.code_cache_bytes, kAdaptiveDirectIrCodeCacheBytes);
        slot_cfg.worker_code_cache_bytes = std::min<std::uint64_t>(
            slot_cfg.worker_code_cache_bytes, kAdaptiveDirectIrCodeCacheBytes);
    }
    SwapSlotToDirectIrJit(state.depth0_unit->jit, cb, slot_cfg, state.processor_id, impl.monitor.get(),
                          &state.depth0_unit->tpidr_el0, &state.depth0_unit->tpidrro_el0, 0, &impl.threads_mu,
                          !is_adaptive);
    jit_ptr = state.depth0_unit->jit.get();
    cb->BindJit(jit_ptr);
    cb->SetUsingSharedCache(false);
    if (is_server || is_adaptive) cb->DisableIdleDrip();
    bool post_hud = false;
    {
        // Synchronize with NotifyBackendHudScreenReached() under threads_mu so concurrent HUD
        // transitions cannot leave a promoted worker with post_hud_active == false.
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        state.prefer_direct_ir.store(true, std::memory_order_release);
        post_hud = impl.post_hud_reopt_dispatched.load(std::memory_order_acquire);
        state.post_hud_active.store(post_hud, std::memory_order_release);
        state.pending_post_hud_reopt.store(false, std::memory_order_release);
    }
    if (post_hud) {
        state.post_hud_start_ms.store(SteadyNowMs(), std::memory_order_release);
    }
    state.has_pending_burst_promotions.store(false, std::memory_order_release);
    state.last_worker_drip_ms.store(0ULL, std::memory_order_relaxed);
    state.promote_requested.store(false, std::memory_order_release);
    log::Info("JIT", "Promoted TID=" + std::to_string(state.guest_tid) + " to Direct-Linked Tier-1 IR" +
                         (is_adaptive ? " (adaptive, 32MiB)" : ""));
}

template <typename ImplT>
inline void NotifyBackendHudScreenReached(ImplT& impl) noexcept {
    if (impl.post_hud_reopt_dispatched.exchange(true, std::memory_order_acq_rel)) return;
    bool woke_any = false;
    if (!impl.cfg.enable_shared_code_cache ||
        impl.main_state.prefer_direct_ir.load(std::memory_order_acquire)) {
        impl.main_state.pending_post_hud_reopt.store(true, std::memory_order_release);
        impl.main_state.post_hud_active.store(true, std::memory_order_release);
        woke_any = true;
    }
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        for (auto& [handle, entry] : impl.threads) {
            (void)handle;
            const bool is_render =
                (impl.cfg.gl_shadow_guest_va != 0 && entry->guest_tid == kVirtualGuestTid + 1);
            const bool is_direct = entry->exec.prefer_direct_ir.load(std::memory_order_acquire);
            const bool is_no_shared_direct = !impl.cfg.enable_shared_code_cache;
            if (is_render || is_direct || is_no_shared_direct) {
                entry->exec.pending_post_hud_reopt.store(true, std::memory_order_release);
                entry->exec.post_hud_active.store(true, std::memory_order_release);
                woke_any = true;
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

template <typename ImplT>
inline void HandleDepth0PostHudAndIdleDrip(ImplT& impl,
                                           ThreadExecState& state,
                                           FastmemCallbacks* cb,
                                           Dynarmic::A64::Jit* jit_ptr) {
    if (!cb || !jit_ptr || cb->using_shared_cache()) return;
    if (state.pending_post_hud_reopt.exchange(false, std::memory_order_acq_rel)) {
        jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined4);
        state.idle_drip_requested.store(false, std::memory_order_release);
        // Restore v0.1.0 one-time post-HUD ClearCache (keeps nested_slots alive per J-A3!)
        // so post-HUD gameplay compiles clean TranslateTrace + PrepareShared* Superblocks.
        jit_ptr->ClearCache();
        state.post_hud_start_ms.store(SteadyNowMs(), std::memory_order_release);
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
    if (budget_us == 0ULL || impl.global_stop.load(std::memory_order_acquire) ||
        !impl.post_hud_reopt_dispatched.load(std::memory_order_acquire)) return;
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
            cur->post_hud_start_ms.store(SteadyNowMs(), std::memory_order_release);
            cur->post_hud_active.store(true, std::memory_order_release);
            impl.post_hud_reopt_count.fetch_add(1U, std::memory_order_acq_rel);
        }
        if (cur->post_hud_active.load(std::memory_order_acquire)) {
            if (cur->depth0_unit->jit->HasPendingBurstPromotions()) {
                try { (void)cur->depth0_unit->jit->PromoteHotBurstBlocks(capped, SteadyNowMs()); }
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
    const std::uint64_t now_ms = SteadyNowMs();
    const bool in_loading = impl.loading_phase.load(std::memory_order_acquire);
    const std::uint32_t max_adaptive = ResolveAdaptiveDirectIrCap();
    bool woke_worker = false;
    bool promoted_this_tick = false;
    {
        std::lock_guard<std::mutex> lk(impl.threads_mu);
        for (auto& [handle, entry] : impl.threads) {
            (void)handle;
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
            if (in_loading || entry->exec.promote_requested.load(std::memory_order_relaxed) ||
                entry->exec.is_background_utility.load(std::memory_order_relaxed) ||
                !entry->exec.depth0_unit->callbacks->using_shared_cache() ||
                !entry->worker.joinable()) {
                continue;
            }
            if (impl.adaptive_direct_ir_count.load(std::memory_order_relaxed) >= max_adaptive) continue;
            const std::uint64_t prev_ms = entry->exec.last_cpu_sample_ms.load(std::memory_order_relaxed);
            std::uint32_t samples = entry->exec.post_hud_active_samples.load(std::memory_order_relaxed);
            if (prev_ms == 0ULL || now_ms < prev_ms) {
                std::uint64_t cpu_us = 0ULL;
                if (QueryNativeThreadCpuUs(entry->worker.native_handle(), cpu_us)) {
                    entry->exec.last_cpu_sample_ms.store(now_ms, std::memory_order_relaxed);
                    entry->exec.last_thread_cpu_us.store(cpu_us, std::memory_order_relaxed);
                    entry->exec.post_hud_active_samples.store(0U, std::memory_order_relaxed);
                }
                continue;
            }
            if ((now_ms - prev_ms) >= kAdaptiveCpuSampleIntervalMs) {
                std::uint64_t cpu_us = 0ULL;
                if (QueryNativeThreadCpuUs(entry->worker.native_handle(), cpu_us)) {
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
            if (!promoted_this_tick && samples >= kAdaptiveActiveSamplesThreshold &&
                IsAdaptivePromoteStaggerReady(impl.last_adaptive_promote_ms, now_ms) &&
                TryClaimAdaptiveDirectIrSlot(impl.adaptive_direct_ir_count,
                                             entry->exec.adaptive_direct_ir_slot,
                                             &impl.loading_phase, max_adaptive)) {
                impl.last_adaptive_promote_ms.store(now_ms, std::memory_order_release);
                entry->exec.promote_requested.store(true, std::memory_order_release);
                promoted_this_tick = true;
                woke_worker = true;
            }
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
    FastmemCallbacks* depth0_cb = nullptr;

    ScopedExecDepthGuard(ThreadExecState& st, ThreadExecState* prev,
                         std::uint64_t tpidr, std::uint64_t tpidrro, FastmemCallbacks* cb) noexcept
        : state(st), prev_tl(prev), saved_tpidr(tpidr), saved_tpidrro(tpidrro), depth0_cb(cb) {
        ++state.active_depth;
    }

    ~ScopedExecDepthGuard() noexcept {
        if (depth0_cb) depth0_cb->BindThreadPromotion(nullptr, nullptr, nullptr, nullptr);
        --state.active_depth;
        state.tpidr_el0 = saved_tpidr;
        state.tpidrro_el0 = saved_tpidrro;
        CurrentThreadExecState() = prev_tl;
    }

    ScopedExecDepthGuard(const ScopedExecDepthGuard&) = delete;
    ScopedExecDepthGuard& operator=(const ScopedExecDepthGuard&) = delete;
};

} // namespace nemc::jit::detail

#endif // NEMC_HAS_DYNARMIC
