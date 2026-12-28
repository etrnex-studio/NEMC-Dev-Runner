// SPDX-License-Identifier: Apache-2.0
// Concrete Dynarmic (0BSD) ARM64 JIT backend with per-thread execution, warm pool, and watchdog.
// Supports both live Dynarmic A64 execution and lightweight stub HLT dispatch.
#include "jit/dynarmic/dynarmic_backend_internal.hpp"
// nemc-size-exempt: Cohesive DynarmicBackend lifecycle, depth execution loop, and telemetry facade.
#include "jit/dynarmic/dynarmic_fastmem_veh.hpp"
#include "jit/dynarmic/dynarmic_fault_diag.hpp"
#include "jit/dynarmic/pool/jit_slot_factory.hpp"
#include "jit/dynarmic/pool/shared_jit_cache.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace nemc::jit {

ThreadExecState*& CurrentThreadExecState() noexcept {
    static thread_local ThreadExecState* current = nullptr;
    return current;
}

#ifdef NEMC_HAS_DYNARMIC

Result<std::uint64_t> DynarmicBackend::Impl::ExecuteAtDepth(
    ThreadExecState& state, std::size_t depth, bool is_worker, GuestAddr entry_pc, GuestAddr stack_top,
    GuestAddr tls_addr, const std::array<std::uint64_t, 8>& args, std::uint64_t max_ticks,
    std::uint64_t timeout_ms, ExecutionStats* out_stats) {
    if (!arena || !thunks) return Result<std::uint64_t>::Err("DynarmicBackend not initialized");
    if (!arena->Contains(entry_pc, 4)) return Result<std::uint64_t>::Err("Guest entry PC outside FastmemArena");
    if (depth >= kMaxNestingDepth) return Result<std::uint64_t>::Err("Guest callback nesting depth limit exceeded");
    const GuestAddr aligned_sp = AlignDown(stack_top, 16ULL);
    if (aligned_sp == 0 || !arena->Contains(aligned_sp - 16ULL, 16)) {
        return Result<std::uint64_t>::Err("Guest stack pointer outside committed FastmemArena");
    }

    EnsureSlot(state, depth, is_worker);
    FastmemCallbacks* cb = state.ActiveCallbacks(depth);
    Dynarmic::A64::Jit* jit_ptr = state.ActiveJit(depth);
    if (!cb || !jit_ptr) return Result<std::uint64_t>::Err("Failed to acquire Dynarmic JIT slot");

    const std::uint64_t saved_tpidr = state.tpidr_el0;
    const std::uint64_t saved_tpidrro = state.tpidrro_el0;
    ThreadExecState* const prev_tl = CurrentThreadExecState();
    CurrentThreadExecState() = &state;
    state.tpidr_el0 = tls_addr;
    state.tpidrro_el0 = tls_addr;
    if (depth == 0) {
        state.last_stack_top = aligned_sp;
        state.depth0_unit->tpidr_el0 = tls_addr;
        state.depth0_unit->tpidrro_el0 = tls_addr;
        state.depth0_unit->thread_stop.store(false, std::memory_order_release);
        cb->SetGuestTid(state.guest_tid);
        const bool skip_prewarm = state.is_server_thread.load(std::memory_order_relaxed) ||
                                  state.adaptive_direct_ir_slot.load(std::memory_order_relaxed);
        cb->BindThreadPromotion(
            &state.promote_requested, is_worker ? &adaptive_direct_ir_count : nullptr,
            &state.adaptive_direct_ir_slot, &state.pending_post_hud_reopt,
            &state.idle_drip_requested, &state.post_hud_active, &state.idle_prewarm_cursor,
            skip_prewarm ? 0U : hot_prewarm.TotalRebasedCount(),
            &state.swap_self_driven, &loading_phase, &state.is_background_utility,
            is_worker ? &last_adaptive_promote_ms : nullptr,
            &state.deferred_primary_direct_ir,
            &hud_reached_ms,
            &in_world_active,
            &state.demote_to_shared_requested,
            &adaptive_promotion_suppressed);
    }
    cb->ResetCallState(max_ticks, timeout_ms);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    jit_ptr->ResetCallRegisters();
#else
    jit_ptr->Reset();
#endif
    jit_ptr->ClearExclusiveState();
    jit_ptr->ClearHalt(static_cast<Dynarmic::HaltReason>(~static_cast<std::uint32_t>(Dynarmic::HaltReason::CacheInvalidation)));
    jit_ptr->SetPC(entry_pc);
    jit_ptr->SetSP(aligned_sp);
    for (std::size_t i = 0; i < 8; ++i) jit_ptr->SetRegister(i, args[i]);
    if (!is_worker && depth == 0 && pending_fp_args) {
        pending_fp_args = false;
        std::uint32_t b0 = 0, b1 = 0;
        std::memcpy(&b0, &pending_s_args[0], 4); std::memcpy(&b1, &pending_s_args[1], 4);
        jit_ptr->SetVector(0, {b0, 0}); jit_ptr->SetVector(1, {b1, 0});
    }
    jit_ptr->SetRegister(30, sentinel_va);

    detail::ScopedExecDepthGuard guard(state, prev_tl, saved_tpidr, saved_tpidrro, depth == 0, &threads_mu, &watchdog);
    if (depth == 0 && state.promote_requested.load(std::memory_order_acquire) && cb->using_shared_cache()) {
        detail::PromoteDepth0ToDirectIr(*this, state, cb, jit_ptr);
    }

    const bool use_wd = (!cfg.enable_cycle_counting || timeout_ms > 0 || is_worker);
    const std::atomic<bool>* pflag = (depth == 0) ? &state.promote_requested : nullptr;
    const std::atomic<bool>* rflag = (depth == 0) ? &state.pending_post_hud_reopt : nullptr;
    const std::atomic<bool>* dflag = (depth == 0) ? &state.idle_drip_requested : nullptr;
    const std::atomic<bool>* demflag = (depth == 0) ? &state.demote_to_shared_requested : nullptr;
    const bool check_ticks = cfg.enable_cycle_counting;
    while (!cb->returned_cleanly() && !cb->exited_via_svc() && !cb->thread_exited() &&
           !cb->cancelled() && !cb->timed_out() && cb->fault_message().empty() &&
           (!check_ticks || cb->ticks_remaining() > 0)) {
        if (depth == 0) detail::HandleDepth0PostHudAndIdleDrip(*this, state, cb, jit_ptr);
        {
            const std::atomic<bool>* tstop = (depth == 0) ? &state.depth0_unit->thread_stop : &state.stop_requested;
            ScopedWatchdogRegistration wd_reg(use_wd ? &watchdog : nullptr, jit_ptr, cb, tstop,
                                              timeout_ms, pflag, rflag, dflag, demflag);
            detail::ScopedJitVehActive veh_scope;
            (void)jit_ptr->Run();
        }
        if (depth == 0) detail::PublishLiveTierStats(state, jit_ptr);
        if (cb->ConsumePromoteDirectIr()) {
            if (depth == 0 && state.depth0_unit &&
                !global_stop.load(std::memory_order_acquire) && !cb->cancelled()) {
                detail::PromoteDepth0ToDirectIr(*this, state, cb, jit_ptr);
            } else {
                jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined3);
            }
        } else if (depth == 0 && state.demote_to_shared_requested.exchange(false, std::memory_order_acq_rel)) {
            if (state.depth0_unit && !global_stop.load(std::memory_order_acquire) && !cb->cancelled()) {
                if (!cb->using_shared_cache() &&
                    state.adaptive_direct_ir_slot.load(std::memory_order_acquire) &&
                    !in_world_active.load(std::memory_order_acquire)) {
                    detail::DemoteDepth0ToSharedCache(*this, state, cb, jit_ptr);
                } else if (cb->using_shared_cache()) {
                    // Owning worker releases an aborted pre-Lobby adaptive slot cleanly.
                    std::lock_guard<std::mutex> lk(threads_mu);
                    if (state.adaptive_direct_ir_slot.exchange(false, std::memory_order_acq_rel)) {
                        adaptive_direct_ir_count.fetch_sub(1U, std::memory_order_acq_rel);
                    }
                    state.promote_requested.store(false, std::memory_order_release);
                    jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined3);
                } else {
                    jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined3);
                }
            } else {
                jit_ptr->ClearHalt(Dynarmic::HaltReason::UserDefined3);
            }
        }
    }

    const auto ticks = cb->ticks_executed(), t_calls = cb->thunk_calls(), s_calls = cb->svc_calls();
    const bool clean = cb->returned_cleanly() || cb->thread_exited();
    if (depth == 0) {
        ExecutionStats st_snap{ticks, t_calls, s_calls, jit_ptr->GetPC(), clean, cb->last_trapped_symbol()};
        if (out_stats) *out_stats = st_snap;
        if (!is_worker) { std::lock_guard<std::mutex> lk(stats_mu); last_stats = std::move(st_snap); }
    } else if (auto* parent_cb = state.ActiveCallbacks(depth - 1)) {
        parent_cb->AccumulateChildStats(ticks, t_calls, s_calls);
    }

    if (!cb->fault_message().empty()) return Result<std::uint64_t>::Err(cb->fault_message());
    if (cb->thread_exited()) return Result<std::uint64_t>::Ok(cb->thread_exit_retval());
    if (cb->returned_cleanly()) return Result<std::uint64_t>::Ok(jit_ptr->GetRegister(0));
    if (cb->exited_via_svc()) return is_worker ? Result<std::uint64_t>::Ok(cb->svc_exit_code())
                                               : Result<std::uint64_t>::Err("Guest exited via SVC with code " + std::to_string(cb->svc_exit_code()));
    if (cb->cancelled()) return Result<std::uint64_t>::Err("Guest thread cancelled by runtime shutdown");
    if (cb->timed_out()) return Result<std::uint64_t>::Err("Wall-clock watchdog tripped after " + std::to_string(timeout_ms) + " ms at " +
        detail::FormatFaultRegs(symbolizer.load(std::memory_order_acquire), jit_ptr->GetPC(), jit_ptr->GetSP(), jit_ptr->GetRegisters(), arena));
    if (cfg.enable_cycle_counting && cb->ticks_remaining() == 0) return Result<std::uint64_t>::Err("Execution watchdog tripped after " + std::to_string(max_ticks) + " ticks at " +
        detail::FormatFaultRegs(symbolizer.load(std::memory_order_acquire), jit_ptr->GetPC(), jit_ptr->GetSP(), jit_ptr->GetRegisters(), arena));
    return Result<std::uint64_t>::Err("Dynarmic halted unexpectedly");
}

#endif // NEMC_HAS_DYNARMIC

DynarmicBackend::DynarmicBackend() : impl_(std::make_unique<Impl>()) {}

DynarmicBackend::~DynarmicBackend() {
    RequestStopAllThreads();
    JoinAllThreads();
    FlushCodeCachePersistence();
    impl_->loading_phase.store(false, std::memory_order_release);
#ifdef NEMC_HAS_DYNARMIC
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (impl_->arena_alive) impl_->arena_alive->store(false, std::memory_order_release);
#endif
    impl_->watchdog.Stop();
    impl_->jit_pool.Clear();
    impl_->main_state.ReleaseAllJitSlots();
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    detail::SetSharedCodeCacheLoadingPhase(nullptr, false);
    impl_->shared_cache.reset();
#endif
#endif
    if (impl_->veh_acquired) {
        detail::FastmemVehRegistry::Instance().Release(impl_->arena);
        impl_->veh_acquired = false;
    }
}

std::string DynarmicBackend::Name() const {
#ifdef NEMC_HAS_DYNARMIC
    return std::string("Dynarmic(0BSD)/") + ExecutionPolicyName(impl_->active_policy);
#else
    return std::string("DynarmicStub(configure -DNEMC_ENABLE_DYNARMIC=ON)/") +
           ExecutionPolicyName(impl_->active_policy);
#endif
}

bool DynarmicBackend::SupportsLiveExecution() const noexcept {
#ifdef NEMC_HAS_DYNARMIC
    return true;
#else
    return false;
#endif
}

ExecutionStats DynarmicBackend::LastExecutionStats() const noexcept {
    std::lock_guard<std::mutex> lk(impl_->stats_mu);
    return impl_->last_stats;
}

FastmemTelemetry DynarmicBackend::GetFastmemTelemetry() const noexcept {
#ifdef NEMC_HAS_DYNARMIC
    return detail::FastmemVehRegistry::Instance().Snapshot(impl_->cfg.enable_fastmem);
#else
    return FastmemTelemetry{.direct_fastmem_enabled = false};
#endif
}

SharedJitCacheStats DynarmicBackend::GetSharedCacheStats() const noexcept {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    return detail::ReadSharedCacheStats(impl_->shared_cache);
#else
    return {};
#endif
}

void DynarmicBackend::RegisterCodeImage(std::string identity, GuestAddr base_va, std::size_t size) {
    impl_->hot_prewarm.RegisterCodeImage(identity, base_va, size);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    detail::RegisterSharedCodeImage(impl_->shared_cache, impl_->arena, impl_->arena_alive,
                                    std::move(identity), base_va, size);
#else
    (void)identity; (void)base_va; (void)size;
#endif
}

void DynarmicBackend::RestoreCodeCachePersistence() {
    if (!impl_->cfg.jit_cache_dir.empty()) (void)impl_->hot_prewarm.LoadManifest(impl_->cfg.jit_cache_dir);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (impl_->shared_cache && !impl_->cfg.jit_cache_dir.empty()) impl_->shared_cache->RestorePersistence();
    if (impl_->hot_prewarm.TotalRebasedCount() > 0U &&
        impl_->loading_phase.load(std::memory_order_acquire) &&
        !impl_->post_hud_reopt_dispatched.load(std::memory_order_acquire)) {
        std::size_t render_proc_id = 0U;
        bool found_deferred_render = false;
        {
            std::lock_guard<std::mutex> lk(impl_->threads_mu);
            for (const auto& [handle, entry] : impl_->threads) {
                (void)handle;
                if (entry && entry->guest_tid == kVirtualGuestTid + 1 &&
                    entry->exec.deferred_primary_direct_ir.load(std::memory_order_acquire) &&
                    !entry->exec.prefer_direct_ir.load(std::memory_order_acquire)) {
                    render_proc_id = entry->processor_id;
                    found_deferred_render = true;
                    break;
                }
            }
        }
        if (found_deferred_render) {
            detail::MaybeStartRenderDirectIrPrewarm(*impl_, render_proc_id, kVirtualGuestTid + 1);
        }
    }
#endif
}

void DynarmicBackend::FlushCodeCachePersistence() {
    const auto ts = ThreadStats();
    const bool clean_shutdown = !impl_->shutdown_persistence_disabled.load(std::memory_order_acquire) &&
                                ts.threads_detached_on_shutdown == 0 && LastWorkerError().empty();
    if (!impl_->cfg.jit_cache_dir.empty() && clean_shutdown) {
#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
        if (impl_->main_state.depth0_unit && impl_->main_state.depth0_unit->jit &&
            !impl_->main_state.depth0_unit->jit->IsExecuting()) {
            impl_->hot_prewarm.HarvestFromJit(*impl_->main_state.depth0_unit->jit);
        }
#endif
        (void)impl_->hot_prewarm.FlushManifest(impl_->cfg.jit_cache_dir);
    }
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    detail::FlushOrDisableSharedCodeCachePersistence(impl_->shared_cache, impl_->cfg.jit_cache_dir, impl_->persistence_flushed, clean_shutdown);
#endif
}

void DynarmicBackend::SetLoadingPhase(bool loading) noexcept {
    impl_->loading_phase.store(loading, std::memory_order_seq_cst);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    detail::SetSharedCodeCacheLoadingPhase(impl_->shared_cache, loading);
#endif
}

bool DynarmicBackend::IsLoadingPhase() const noexcept {
    return impl_->loading_phase.load(std::memory_order_acquire);
}

bool IsAdaptiveDirectIrSuppressedByLoadingPhase(const ICpuBackend& backend) noexcept {
    const auto* dyn = dynamic_cast<const DynarmicBackend*>(&backend);
    return dyn ? dyn->IsLoadingPhase() : false;
}

void DynarmicBackend::NotifyHudScreenReached() noexcept {
    impl_->in_world_active.store(true, std::memory_order_seq_cst);
    impl_->adaptive_promotion_suppressed.store(false, std::memory_order_release);
    impl_->lobby_exited_ms.store(0ULL, std::memory_order_release);
    impl_->lobby_demotion_dispatched.store(false, std::memory_order_release);
    // Store hud_reached_ms BEFORE clearing loading_phase so adaptive cooldown checks
    // never observe loading_phase == false with hud_reached_ms == 0.
    std::uint64_t expected_hud = 0ULL;
    const std::uint64_t now_ms =
#ifdef NEMC_HAS_DYNARMIC
        detail::SteadyNowMs();
#else
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
#endif
    (void)impl_->hud_reached_ms.compare_exchange_strong(
        expected_hud, now_ms, std::memory_order_release, std::memory_order_relaxed);
    SetLoadingPhase(false);
#ifdef NEMC_HAS_DYNARMIC
    detail::NotifyBackendHudScreenReached(*impl_);
#endif
}

void DynarmicBackend::NotifyWorldExitedToLobby() noexcept {
#ifdef NEMC_HAS_DYNARMIC
    detail::NotifyBackendWorldExitedToLobby(*impl_);
#else
    impl_->in_world_active.store(false, std::memory_order_seq_cst);
    impl_->adaptive_promotion_suppressed.store(false, std::memory_order_release);
    impl_->post_hud_reopt_dispatched.store(false, std::memory_order_release);
    impl_->shared_cache_shrunk.store(false, std::memory_order_release);
    impl_->hud_reached_ms.store(0ULL, std::memory_order_release);
#endif
}

void DynarmicBackend::NotifyWorldLoadingStarted() noexcept {
#ifdef NEMC_HAS_DYNARMIC
    detail::NotifyBackendWorldLoadingStarted(*impl_);
#else
    impl_->in_world_active.store(true, std::memory_order_seq_cst);
    impl_->adaptive_promotion_suppressed.store(false, std::memory_order_release);
#endif
    SetLoadingPhase(true);
}

void DynarmicBackend::SetAdaptivePromotionSuppressed(bool suppressed) noexcept {
#ifdef NEMC_HAS_DYNARMIC
    const bool prev = impl_->adaptive_promotion_suppressed.exchange(suppressed, std::memory_order_seq_cst);
    if (suppressed && !prev) {
        detail::SuppressPendingAdaptivePromotions(*impl_);
    }
#else
    impl_->adaptive_promotion_suppressed.store(suppressed, std::memory_order_seq_cst);
#endif
}

void DynarmicBackend::SetThreadExitHook(GuestThreadExitHook hook) {
    std::lock_guard<std::mutex> lk(impl_->exit_hook_mu);
    impl_->thread_exit_hook = std::move(hook);
}

bool DynarmicBackend::IsInWorldActive() const noexcept {
    return impl_->in_world_active.load(std::memory_order_acquire);
}

bool DynarmicBackend::IsAdaptivePromotionSuppressed() const noexcept {
    return impl_->adaptive_promotion_suppressed.load(std::memory_order_acquire);
}

void DynarmicBackend::SetLobbyAdaptiveDemoteDelayMsForTest(std::uint64_t delay_ms) noexcept {
    impl_->lobby_demote_delay_ms.store(delay_ms, std::memory_order_release);
}

std::uint32_t AdaptiveDirectIrActiveCount(const ICpuBackend& backend) noexcept {
    const auto* dyn = dynamic_cast<const DynarmicBackend*>(&backend);
    return dyn ? dyn->AdaptiveDirectIrSlotCount() : 0U;
}

std::uint32_t DynarmicBackend::AdaptiveDirectIrSlotCount() const noexcept {
    return impl_->adaptive_direct_ir_count.load(std::memory_order_acquire);
}

std::uint32_t DynarmicBackend::DeferredPrimaryDirectIrCount() const noexcept {
    std::lock_guard<std::mutex> lk(impl_->threads_mu);
    std::uint32_t count = 0U;
    for (const auto& [handle, entry] : impl_->threads) {
        (void)handle;
        if (entry && entry->exec.deferred_primary_direct_ir.load(std::memory_order_acquire)) ++count;
    }
    return count;
}

bool DynarmicBackend::IsThreadUsingDirectIr(std::uint64_t thread_handle) const noexcept {
    std::lock_guard<std::mutex> lk(impl_->threads_mu);
    if (auto it = impl_->threads.find(thread_handle); it != impl_->threads.end() && it->second) {
        return it->second->exec.prefer_direct_ir.load(std::memory_order_acquire);
    }
    return false;
}

bool DynarmicBackend::IsRenderDirectIrPrewarmReady() const noexcept {
#ifdef NEMC_HAS_DYNARMIC
    return impl_->render_prewarm.ready.load(std::memory_order_acquire);
#else
    return false;
#endif
}

std::uint64_t DynarmicBackend::RenderDirectIrPrewarmHandoffCount() const noexcept {
    return impl_->render_prewarm_handoff_count.load(std::memory_order_acquire);
}

void DynarmicBackend::ShrinkSharedCodeCache(std::size_t target_bytes) noexcept {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    impl_->shared_cache_shrunk.store(true, std::memory_order_release);
    detail::ShrinkSharedCodeCache(impl_->shared_cache, target_bytes);
#else
    (void)target_bytes;
#endif
}

std::size_t DynarmicBackend::MainSlotCacheUsedBytes() const noexcept {
#ifdef NEMC_HAS_DYNARMIC
    if (impl_->main_state.depth0_unit && impl_->main_state.depth0_unit->jit) {
        return impl_->main_state.depth0_unit->jit->GetCacheStatistics().cache_used_bytes;
    }
#endif
    return 0U;
}

std::size_t DynarmicBackend::MainSlotCacheCapacityBytes() const noexcept {
#ifdef NEMC_HAS_DYNARMIC
    if (impl_->main_state.depth0_unit && impl_->main_state.depth0_unit->jit) {
        return impl_->main_state.depth0_unit->jit->GetCacheStatistics().cache_capacity_bytes;
    }
#endif
    return 0U;
}

std::size_t DynarmicBackend::ThreadSlotCacheUsedBytes(std::uint64_t thread_handle) const noexcept {
#ifdef NEMC_HAS_DYNARMIC
    std::lock_guard<std::mutex> lk(impl_->threads_mu);
    if (auto it = impl_->threads.find(thread_handle); it != impl_->threads.end() && it->second &&
        it->second->exec.depth0_unit && it->second->exec.depth0_unit->jit) {
        return it->second->exec.depth0_unit->jit->GetCacheStatistics().cache_used_bytes;
    }
#else
    (void)thread_handle;
#endif
    return 0U;
}

std::size_t DynarmicBackend::ThreadSlotCacheCapacityBytes(std::uint64_t thread_handle) const noexcept {
#ifdef NEMC_HAS_DYNARMIC
    std::lock_guard<std::mutex> lk(impl_->threads_mu);
    if (auto it = impl_->threads.find(thread_handle); it != impl_->threads.end() && it->second &&
        it->second->exec.depth0_unit && it->second->exec.depth0_unit->jit) {
        return it->second->exec.depth0_unit->jit->GetCacheStatistics().cache_capacity_bytes;
    }
#else
    (void)thread_handle;
#endif
    return 0U;
}

std::uint64_t DynarmicBackend::DirectIrPostHudReoptCount() const noexcept {
    return impl_->post_hud_reopt_count.load(std::memory_order_acquire);
}

void DynarmicBackend::TickIdlePrewarm(std::uint64_t budget_us) noexcept {
#ifdef NEMC_HAS_DYNARMIC
    detail::TickBackendIdlePrewarm(*impl_, budget_us);
#else
    (void)budget_us;
#endif
}

DirectIrTierStats DynarmicBackend::GetDirectIrTierStats() const noexcept {
#ifdef NEMC_HAS_DYNARMIC
    return detail::ReadBackendDirectIrTierStats(*impl_);
#else
    DirectIrTierStats out{};
    out.manifest_entries_loaded = impl_->hot_prewarm.LoadedCount();
    out.manifest_entries_saved = impl_->hot_prewarm.SavedCount();
    return out;
#endif
}

void DynarmicBackend::SetAddressSymbolizer(const IAddressSymbolizer* symbolizer) noexcept {
    impl_->symbolizer.store(symbolizer, std::memory_order_release);
}
void DynarmicBackend::SetPendingFloatArgs(float s0, float s1) noexcept {
    impl_->pending_s_args = {s0, s1}; impl_->pending_fp_args = true;
}

Result<void> DynarmicBackend::Initialize(mem::FastmemArena& arena,
                                         thunk::ThunkTable& thunks,
                                         const CpuBackendConfig& cfg) {
    RequestStopAllThreads();
    JoinAllThreads();
#ifdef NEMC_HAS_DYNARMIC
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    if (impl_->arena_alive) impl_->arena_alive->store(false, std::memory_order_release);
#endif
    impl_->watchdog.Stop();
    impl_->jit_pool.Clear();
    impl_->main_state.ReleaseAllJitSlots();
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    impl_->shared_cache.reset();
    impl_->persistence_flushed = false;
#endif
#endif
    if (impl_->veh_acquired) {
        detail::FastmemVehRegistry::Instance().Release(impl_->arena);
        impl_->veh_acquired = false;
    }

    impl_->arena = &arena; impl_->thunks = &thunks; impl_->cfg = cfg;
    impl_->active_policy = (cfg.policy == ExecutionPolicy::Auto) ? SelectDefaultExecutionPolicy() : cfg.policy;
    impl_->global_stop.store(false, std::memory_order_release);
    impl_->loading_phase.store(false, std::memory_order_release);
    impl_->in_world_active.store(true, std::memory_order_release);
    impl_->adaptive_promotion_suppressed.store(false, std::memory_order_release);
    impl_->post_hud_reopt_dispatched.store(false, std::memory_order_release);
    impl_->post_hud_reopt_count.store(0, std::memory_order_release);
    impl_->adaptive_direct_ir_count.store(0, std::memory_order_release);
    impl_->last_adaptive_promote_ms.store(0ULL, std::memory_order_release);
    impl_->hud_reached_ms.store(0ULL, std::memory_order_release);
    impl_->lobby_exited_ms.store(0ULL, std::memory_order_release);
    impl_->lobby_demote_delay_ms.store(kLobbyAdaptiveDemoteDelayMs, std::memory_order_release);
    impl_->lobby_demotion_dispatched.store(false, std::memory_order_release);
    impl_->shared_cache_shrunk.store(false, std::memory_order_release);
    impl_->render_prewarm_handoff_count.store(0ULL, std::memory_order_release);
    impl_->code_invalidation_epoch.store(0ULL, std::memory_order_release);
    impl_->hot_prewarm.Reset(); detail::ResetFaultReportSink(*impl_);
    // Keep main_state on fast Tier-0 baseline so one-shot DT_INIT_ARRAY constructors avoid Tier-1 overhead.
    impl_->main_state.ResetForInit(0, kVirtualGuestTid);
    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        impl_->free_processor_ids.clear();
        for (std::size_t id = kMaxProcessorSlots - 1; id >= 1; --id) impl_->free_processor_ids.push_back(id);
        impl_->free_stacks.clear(); impl_->threads.clear(); impl_->thread_names.clear();
        impl_->next_guest_tid = kVirtualGuestTid + 1; impl_->thread_stats = {}; impl_->last_worker_error.clear();
    }

#ifdef NEMC_HAS_DYNARMIC
    auto sent = arena.AllocateRegion(kPageSize16K, kPageSize16K, mem::Prot::RW);
    if (!sent) return Result<void>::Err("Failed to allocate JIT return sentinel: " + sent.error());
    impl_->sentinel_va = sent.value();
    std::uint8_t* ptr = arena.HostPtr(impl_->sentinel_va);
    const std::uint32_t hlt0 = thunk::ThunkTable::kArm64HltBase, ret = thunk::ThunkTable::kArm64Ret;
    std::memcpy(ptr, &hlt0, 4); std::memcpy(ptr + 4, &ret, 4);
    if (auto prot = arena.Protect(impl_->sentinel_va, kPageSize16K, mem::Prot::RX); !prot) {
        return Result<void>::Err("Failed to W^X-seal JIT return sentinel: " + prot.error());
    }
    impl_->syscalls = detail::CreateSyscallDispatcherWithInvalidation<Impl, LinuxSyscallDispatcher>(*impl_);
    impl_->monitor = std::make_unique<Dynarmic::ExclusiveMonitor>(kMaxProcessorSlots);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    detail::SetSharedCodeCacheLoadingPhase(nullptr, false);
    impl_->arena_alive = std::make_shared<std::atomic<bool>>(true);
    impl_->shared_cache = detail::CreateSharedCodeCache(cfg);
#endif
    impl_->jit_pool.SetCapacity(cfg.warm_jit_pool_capacity);
    impl_->watchdog.Start(&impl_->global_stop);
    if (cfg.enable_fastmem) { detail::FastmemVehRegistry::Instance().Acquire(&arena); impl_->veh_acquired = true; }
    impl_->EnsureSlot(impl_->main_state, 0, false);
#endif

    const char* fastmem_mode =
#ifdef NEMC_HAS_DYNARMIC
        cfg.enable_fastmem ? "0-offset-direct" : "checked-callbacks";
#else
        "stub-checked";
#endif
    log::Info("JIT", "Initialized backend: " + Name() +
                         " (fastmem=" + fastmem_mode +
                         ", cycle_counting=" + (cfg.enable_cycle_counting ? "on" : "off+watchdog") +
                         ", unsafe_fp=" + (cfg.enable_unsafe_fp_optimizations ? "on" : "off") +
                         ", pool=" + std::to_string(cfg.warm_jit_pool_capacity) + ")");
    return Result<void>::Ok();
}

Result<std::uint64_t> DynarmicBackend::CallGuestFunction(
    GuestAddr entry_pc, GuestAddr stack_top, GuestAddr tpidr_el0,
    std::uint64_t x0, std::uint64_t x1, std::uint64_t x2, std::uint64_t x3,
    std::uint64_t x4, std::uint64_t x5, std::uint64_t x6, std::uint64_t x7) {
    if (!impl_->arena || !impl_->thunks) {
        return Result<std::uint64_t>::Err("DynarmicBackend not initialized");
    }
    const std::array<std::uint64_t, 8> args = {x0, x1, x2, x3, x4, x5, x6, x7};
#ifdef NEMC_HAS_DYNARMIC
    return impl_->ExecuteAtDepth(impl_->main_state, impl_->main_state.active_depth, false,
                                 entry_pc, stack_top, tpidr_el0, args,
                                 impl_->cfg.max_ticks_per_call, impl_->cfg.call_timeout_ms);
#else
    return impl_->DispatchStubOnly(entry_pc, stack_top, tpidr_el0, args);
#endif
}

Result<std::uint64_t> DynarmicBackend::InvokeGuestCallback(
    GuestAddr entry_pc, std::uint64_t x0, std::uint64_t x1, std::uint64_t x2,
    std::uint64_t x3, std::uint64_t x4, std::uint64_t x5) {
    return InvokeGuestCallbackEx(entry_pc, {x0, x1, x2, x3, x4, x5, 0, 0});
}

Result<std::uint64_t> DynarmicBackend::InvokeGuestCallbackEx(
    GuestAddr entry_pc, const std::array<std::uint64_t, 8>& args) {
    if (!impl_->arena || !impl_->thunks) {
        return Result<std::uint64_t>::Err("DynarmicBackend not initialized");
    }
#ifdef NEMC_HAS_DYNARMIC
    ThreadExecState* state = CurrentThreadExecState();
    if (!state) state = &impl_->main_state;
    const bool is_worker = (state != &impl_->main_state);
    GuestAddr nested_sp = state->last_stack_top;
    std::uint64_t budget = is_worker ? impl_->cfg.worker_max_ticks : impl_->cfg.max_ticks_per_call;
    if (state->active_depth > 0) {
        auto* parent_jit = state->ActiveJit(state->active_depth - 1);
        auto* parent_cb = state->ActiveCallbacks(state->active_depth - 1);
        if (!parent_jit || !parent_cb) {
            return Result<std::uint64_t>::Err("Missing parent JIT slot on nested callback");
        }
        const GuestAddr parent_sp = parent_jit->GetSP();
        if (parent_sp <= kNestedStackGuardBytes) {
            return Result<std::uint64_t>::Err("Parent Guest SP underflow on nested callback");
        }
        nested_sp = AlignDown(parent_sp - kNestedStackGuardBytes, 16ULL);
        budget = std::max<std::uint64_t>(parent_cb->ticks_remaining(), 100'000ULL);
    }
    return impl_->ExecuteAtDepth(*state, state->active_depth, is_worker,
                                 entry_pc, nested_sp, state->tpidr_el0, args,
                                 budget, is_worker ? impl_->cfg.worker_timeout_ms : impl_->cfg.call_timeout_ms);
#else
    return impl_->DispatchStubOnly(entry_pc, impl_->main_state.last_stack_top, impl_->main_state.tpidr_el0, args);
#endif
}

} // namespace nemc::jit
