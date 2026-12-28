// SPDX-License-Identifier: Apache-2.0
// Implements real multi-threaded Guest execution (IGuestThreadSpawner) for DynarmicBackend.
// Recycles warm Dynarmic::A64::Jit instances across worker threads with cooperative shutdown.
#include "jit/dynarmic/dynarmic_backend_internal.hpp"
// nemc-size-exempt: Multi-threaded Guest thread lifecycle, pooled JIT slots, and deferred Direct-IR promotion.
#include "jit/dynarmic/dynarmic_fastmem_veh.hpp"
#include "jit/dynarmic/pool/jit_slot_factory.hpp"
#include "jit/dynarmic/pool/shared_jit_cache.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "nemc/common/log.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"

#include <algorithm>
#include <chrono>
#include <optional>

namespace nemc::jit {
namespace {
constexpr std::uint64_t kMinWorkerStackBytes = 256ULL * 1024;
constexpr std::uint64_t kDefaultWorkerStackBytes = 2ULL * 1024 * 1024;
constexpr std::uint64_t kMaxWorkerStackBytes = 4ULL * 1024 * 1024;
constexpr std::size_t kMaxSharedIdleWorkerUnits = 2U;
constexpr std::size_t kMaxRecycledWorkerStacks = 4U;

void FinalizeDetachedCleanup(mem::FastmemArena* arena, GuestAddr tls_va, std::thread& worker) noexcept {
    if (arena && tls_va != 0) (void)arena->DecommitRegion(tls_va, kPageSize16K);
    if (worker.joinable()) worker.detach();
}
} // namespace

void CloseNativeQueryHandle(void* handle) noexcept {
#ifdef _WIN32
    if (handle) ::CloseHandle(static_cast<HANDLE>(handle));
#else
    (void)handle;
#endif
}

#ifdef NEMC_HAS_DYNARMIC
std::unique_ptr<PooledJitUnit> DynarmicBackend::Impl::CreatePooledUnit(
    std::size_t processor_id, bool is_worker, bool direct_ir, bool adaptive_direct_ir,
    bool is_render_thread) {
    auto unit = std::make_unique<PooledJitUnit>();
    unit->processor_id = processor_id;
    detail::InitBoundedJitSlot(*this, unit->callbacks, unit->jit, processor_id, unit->tpidr_el0,
                               unit->tpidrro_el0, kVirtualGuestTid, &unit->thread_stop, 0, is_worker,
                               direct_ir, adaptive_direct_ir, is_render_thread);
    return unit;
}

void DynarmicBackend::Impl::EnsureSlot(ThreadExecState& state, std::size_t depth, bool is_worker) {
    const bool promote_pending = state.promote_requested.load(std::memory_order_acquire);
    bool was_deferred_primary = false;
    if (depth == 0 && !state.depth0_unit && promote_pending) {
        was_deferred_primary = state.deferred_primary_direct_ir.exchange(false, std::memory_order_acq_rel);
        state.prefer_direct_ir.store(true, std::memory_order_release);
        state.promote_requested.store(false, std::memory_order_release);
    }
    const bool direct_ir = state.prefer_direct_ir.load(std::memory_order_acquire) || promote_pending;
    const bool adaptive_direct_ir = state.adaptive_direct_ir_slot.load(std::memory_order_relaxed);
    if (depth == 0) {
        if (!state.depth0_unit) {
            std::unique_ptr<PooledJitUnit> unit;
            std::size_t bg_cursor = 0U;
            std::uint64_t bg_prewarmed = 0ULL;
            std::uint64_t bg_inv_epoch = 0ULL;
            bool used_bg = false;
            if (direct_ir && !state.is_server_thread.load(std::memory_order_relaxed) && !adaptive_direct_ir) {
                unit = detail::TryTakePrewarmedRenderUnit(
                    *this, state.processor_id, state.guest_tid, bg_cursor, bg_prewarmed, bg_inv_epoch);
                used_bg = (unit != nullptr);
            }
            if (!unit) {
                const bool is_render_thread =
                    (cfg.gl_shadow_guest_va != 0 && state.guest_tid == kVirtualGuestTid + 1) &&
                    !state.is_server_thread.load(std::memory_order_relaxed) && !adaptive_direct_ir;
                unit = CreatePooledUnit(state.processor_id, is_worker, direct_ir, adaptive_direct_ir,
                                        is_render_thread);
            }
            std::lock_guard<std::mutex> lk(threads_mu);
            state.depth0_unit = std::move(unit);
            if (used_bg) {
                if (code_invalidation_epoch.load(std::memory_order_seq_cst) != bg_inv_epoch) {
                    state.depth0_unit->jit->ClearCache();
                }
                state.idle_prewarm_cursor.store(bg_cursor, std::memory_order_release);
                render_prewarm_handoff_count.fetch_add(1U, std::memory_order_acq_rel);
                detail::PublishLiveTierStats(state, state.depth0_unit->jit.get());
            }
            if (direct_ir && post_hud_reopt_dispatched.load(std::memory_order_acquire)) {
                state.post_hud_active.store(true, std::memory_order_release);
                state.initial_post_hud_reopt_done.store(true, std::memory_order_release);
                state.post_hud_start_ms.store(detail::SteadyNowMs(), std::memory_order_release);
                if (was_deferred_primary) post_hud_reopt_count.fetch_add(1U, std::memory_order_acq_rel);
            }
        }
        return;
    }
    auto& slot = state.nested_slots[depth];
    if (!slot.jit) {
        std::unique_ptr<FastmemCallbacks> cb;
        std::unique_ptr<Dynarmic::A64::Jit> jit;
        detail::InitBoundedJitSlot(*this, cb, jit, state.processor_id, state.tpidr_el0,
                                   state.tpidrro_el0, state.guest_tid, &state.stop_requested, depth,
                                   is_worker, direct_ir, adaptive_direct_ir);
        std::lock_guard<std::mutex> lk(threads_mu);
        slot.callbacks = std::move(cb);
        slot.jit = std::move(jit);
    }
}
#endif

Result<GuestThreadInfo> DynarmicBackend::SpawnThread(const GuestThreadSpawnRequest& req) {
    if (!impl_->arena || !impl_->thunks) return Result<GuestThreadInfo>::Err("DynarmicBackend not initialized");
#ifndef NEMC_HAS_DYNARMIC
    (void)req;
    return Result<GuestThreadInfo>::Err("Live Guest thread execution requires NEMC_ENABLE_DYNARMIC=ON");
#else
    if (impl_->global_stop.load(std::memory_order_acquire)) return Result<GuestThreadInfo>::Err("Runtime is shutting down; refusing new Guest thread");
    if (req.start_routine == 0 || !impl_->arena->Contains(req.start_routine, 4)) return Result<GuestThreadInfo>::Err("pthread_create start_routine outside FastmemArena");

    const std::uint64_t stack_bytes = AlignUp(
        std::clamp<std::uint64_t>(req.stack_size > 0 ? req.stack_size : kDefaultWorkerStackBytes,
                                  kMinWorkerStackBytes, kMaxWorkerStackBytes), kPageSize64K);

    std::unique_ptr<PooledJitUnit> borrowed_unit;
    bool pool_hit = false, prefer_direct_ir = false, deferred_primary = false;
    std::size_t proc_id = 0;
    std::uint64_t guest_tid = 0, actual_stack_size = 0;
    GuestAddr stack_base = 0;
    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        guest_tid = impl_->next_guest_tid++;
        // Primary RenderThread stays on SharedCodeCache during loading_phase (promotes to Direct-IR at HUD);
        // falls back to immediate Direct-IR when SharedCodeCache is disabled or loading_phase is inactive.
        if (impl_->cfg.gl_shadow_guest_va != 0 && guest_tid == kVirtualGuestTid + 1) {
            if (impl_->HasSharedCodeCache() && impl_->loading_phase.load(std::memory_order_acquire)) {
                deferred_primary = true;
            } else {
                prefer_direct_ir = true;
            }
        }
    }
    if (!prefer_direct_ir) {
        borrowed_unit = impl_->jit_pool.Borrow();
        pool_hit = (borrowed_unit != nullptr);
        if (pool_hit) proc_id = borrowed_unit->processor_id;
    }
    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        if (!pool_hit) {
            if (impl_->free_processor_ids.empty()) {
                if (auto ev = impl_->jit_pool.Borrow()) { proc_id = ev->processor_id; }
                else return Result<GuestThreadInfo>::Err("Maximum concurrent Guest threads reached");
            } else {
                proc_id = impl_->free_processor_ids.back(); impl_->free_processor_ids.pop_back();
            }
            ++impl_->thread_stats.jit_pool_misses;
        } else {
            ++impl_->thread_stats.jit_pool_hits;
        }
        for (auto it = impl_->free_stacks.begin(); it != impl_->free_stacks.end(); ++it) {
            if (it->size >= stack_bytes) { stack_base = it->base; actual_stack_size = it->size; impl_->free_stacks.erase(it); break; }
        }
    }

    auto release_resources = [&]() {
        const bool kept = borrowed_unit ? impl_->jit_pool.Return(std::move(borrowed_unit), true) : false;
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        if (!kept) impl_->free_processor_ids.push_back(proc_id);
        if (stack_base != 0) impl_->free_stacks.push_back(RecycledStack{stack_base, actual_stack_size});
    };
    if (stack_base == 0) {
        auto stack_res = impl_->arena->AllocateRegion(stack_bytes, kPageSize64K, mem::Prot::RW);
        if (!stack_res) { release_resources(); return Result<GuestThreadInfo>::Err("Failed to allocate Guest worker stack: " + stack_res.error()); }
        stack_base = stack_res.value(); actual_stack_size = stack_bytes;
    }
    auto tls_res = thunk::AllocateBionicTls(*impl_->arena, guest_tid);
    if (!tls_res) { release_resources(); return Result<GuestThreadInfo>::Err("Failed to allocate Guest worker TLS: " + tls_res.error()); }

    const GuestAddr tls_va = tls_res.value().tpidr_el0;
    auto entry = std::make_shared<ManagedGuestThread>();
    entry->handle = tls_va; entry->guest_tid = guest_tid;
    entry->stack_base = stack_base; entry->stack_size = actual_stack_size;
    entry->stack_top = AlignDown(stack_base + actual_stack_size - 64ULL, 16ULL);
    entry->processor_id = proc_id; entry->detached = req.detached;
    entry->exec.processor_id = proc_id; entry->exec.guest_tid = guest_tid;
    entry->exec.prefer_direct_ir.store(prefer_direct_ir, std::memory_order_relaxed);
    entry->exec.deferred_primary_direct_ir.store(deferred_primary, std::memory_order_relaxed);
    entry->exec.is_server_thread.store(false, std::memory_order_relaxed);
    entry->exec.post_hud_active.store(impl_->post_hud_reopt_dispatched.load(std::memory_order_acquire), std::memory_order_relaxed);
    entry->exec.has_pending_burst_promotions.store(false, std::memory_order_relaxed);
    entry->exec.idle_prewarm_cursor.store(0U, std::memory_order_relaxed);
    entry->exec.tpidr_el0 = tls_va; entry->exec.tpidrro_el0 = tls_va;
    entry->exec.depth0_unit = std::move(borrowed_unit);

    Impl* impl_ptr = impl_.get();
    const GuestAddr start_pc = req.start_routine;
    const std::uint64_t arg = req.arg;

    if (deferred_primary && guest_tid == kVirtualGuestTid + 1) {
        detail::MaybeStartRenderDirectIrPrewarm(*impl_, proc_id, guest_tid);
    }

    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        if (deferred_primary && !impl_->loading_phase.load(std::memory_order_acquire)) {
            entry->exec.promote_requested.store(true, std::memory_order_release);
        }
        impl_->threads[entry->handle] = entry;
        ++impl_->thread_stats.threads_spawned;
        ++impl_->thread_stats.active_threads;
        if (req.detached) ++impl_->thread_stats.threads_detached;
        entry->worker = std::thread([impl_ptr, entry, start_pc, arg]() {
        if (entry->guest_tid == kVirtualGuestTid + 1) (void)ApplyCurrentThreadQos(ThreadQosTier::CriticalLatency);
        ExecutionStats worker_stats{};
        auto res = impl_ptr->ExecuteAtDepth(
            entry->exec, 0, true, start_pc, entry->stack_top, entry->handle,
            {arg, 0, 0, 0, 0, 0, 0, 0}, impl_ptr->cfg.worker_max_ticks, impl_ptr->cfg.worker_timeout_ms, &worker_stats);
        GuestAddr gl_exp = entry->handle;
        (void)impl_ptr->active_gl_tls.compare_exchange_strong(gl_exp, 0ULL, std::memory_order_acq_rel);
        // Publish fatal worker fault / timeout and raise global_stop BEFORE CleanupBionicThreadExit
        // so guest TLS / thread_local destructors never execute (or deadlock) on a faulted worker,
        // while per-thread host maps are still erased cleanly.
        if (!res && !impl_ptr->global_stop.load(std::memory_order_acquire)) {
            std::optional<detail::FaultReportPayload> pending_fault_report;
            {
                std::lock_guard<std::mutex> lk(impl_ptr->threads_mu);
                if (!impl_ptr->global_stop.load(std::memory_order_relaxed)) {
                    if (impl_ptr->last_worker_error.empty()) {
                        impl_ptr->last_worker_error = "Worker TID=" + std::to_string(entry->guest_tid) + ": " + res.error();
                    }
                    const auto name_it = impl_ptr->thread_names.find(entry->handle);
                    detail::FaultReportPayload report{};
                    report.guest_tid = entry->guest_tid;
                    report.thread_name = (name_it != impl_ptr->thread_names.end()) ? name_it->second : std::string{};
                    report.veh = detail::FastmemVehRegistry::Instance().Snapshot(impl_ptr->cfg.enable_fastmem);
                    report.message = impl_ptr->last_worker_error;
                    pending_fault_report = std::move(report);
                    impl_ptr->global_stop.store(true, std::memory_order_release);
                    impl_ptr->watchdog.Wake();
                }
            }
            if (pending_fault_report) (void)impl_ptr->fault_report_sink.WriteOnce(*pending_fault_report);
        }
        if (impl_ptr->thunks && entry->handle != 0) {
            // Keep CurrentThreadExecState bound to this worker while TLS destructors run via InvokeGuestCallback.
            ThreadExecState* const prev_tl = CurrentThreadExecState();
            CurrentThreadExecState() = &entry->exec;
            thunk::CleanupBionicThreadExit(*impl_ptr->thunks, entry->handle);
            CurrentThreadExecState() = prev_tl;
            thunk::CleanupAndroidLooperThreadExit(*impl_ptr->thunks, entry->handle);
            ICpuBackend::GuestThreadExitHook exit_hook;
            {
                std::lock_guard<std::mutex> h_lk(impl_ptr->exit_hook_mu);
                exit_hook = impl_ptr->thread_exit_hook;
            }
            if (exit_hook) {
                try { exit_hook(entry->handle); } catch (...) {}
            }
            thunk::FlushBionicThreadHeapCache(*impl_ptr->thunks, entry->handle);
        }
        // Release any bound secondary WGL/EGL context explicitly on guest worker exit
        // outside Windows Loader Lock (fast no-op when no GL context is bound or headless).
        if (impl_ptr->cfg.graphics_backend) {
            (void)impl_ptr->cfg.graphics_backend->EglReleaseThread();
        }
        entry->exec.deferred_primary_direct_ir.store(false, std::memory_order_release);
        entry->exec.post_hud_active.store(false, std::memory_order_release);
        entry->exec.has_pending_burst_promotions.store(false, std::memory_order_release);
        std::unique_ptr<PooledJitUnit> retiring_unit;
        std::array<ThreadExecState::JitSlot, kMaxNestingDepth> retiring_nested{};
        {
            std::lock_guard<std::mutex> lk(impl_ptr->threads_mu);
            retiring_unit = std::move(entry->exec.depth0_unit);
            for (std::size_t d = 1; d < kMaxNestingDepth; ++d) {
                retiring_nested[d].jit = std::move(entry->exec.nested_slots[d].jit);
                retiring_nested[d].callbacks = std::move(entry->exec.nested_slots[d].callbacks);
            }
            if (entry->exec.adaptive_direct_ir_slot.exchange(false, std::memory_order_acq_rel)) {
                impl_ptr->adaptive_direct_ir_count.fetch_sub(1U, std::memory_order_acq_rel);
            }
        }
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        if (retiring_unit && retiring_unit->jit &&
            entry->exec.prefer_direct_ir.load(std::memory_order_relaxed)) {
            entry->exec.stats_harvested.store(true, std::memory_order_release);
            impl_ptr->hot_prewarm.HarvestFromJit(*retiring_unit->jit, true);
        }
#endif
        for (auto& s : retiring_nested) { s.jit.reset(); s.callbacks.reset(); }
        bool pool_over_cap = impl_ptr->global_stop.load(std::memory_order_acquire);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        if (!pool_over_cap && impl_ptr->shared_cache && impl_ptr->jit_pool.IdleCount() >= kMaxSharedIdleWorkerUnits) pool_over_cap = true;
#endif
        const bool kept_in_pool = entry->exec.prefer_direct_ir.load(std::memory_order_relaxed) ? false
            : impl_ptr->jit_pool.Return(std::move(retiring_unit), pool_over_cap);
        retiring_unit.reset();
        if (entry->guest_tid == kVirtualGuestTid + 1) {
            detail::StopAndDiscardRenderDirectIrPrewarm(*impl_ptr);
        }
        {
            std::lock_guard<std::mutex> d_lk(entry->done_mu);
            if (res) entry->retval = res.value(); else entry->error_msg = res.error();
            entry->finished = true;
        }
        entry->done_cv.notify_all();
        std::thread detached_self;
        bool decommit_tls = false;
        GuestAddr decommit_stack_base = 0;
        std::uint64_t decommit_stack_size = 0;
        {
            std::lock_guard<std::mutex> lk(impl_ptr->threads_mu);
            impl_ptr->thread_stats.total_worker_ticks += worker_stats.executed_ticks;
            impl_ptr->thread_stats.total_worker_thunks += worker_stats.thunk_calls;
            impl_ptr->thread_stats.total_worker_svcs += worker_stats.svc_calls;
            ++impl_ptr->thread_stats.threads_completed;
            if (impl_ptr->thread_stats.active_threads > 0) --impl_ptr->thread_stats.active_threads;
            if (!kept_in_pool) impl_ptr->free_processor_ids.push_back(entry->processor_id);
            if (impl_ptr->free_stacks.size() < kMaxRecycledWorkerStacks) {
                impl_ptr->free_stacks.push_back(RecycledStack{entry->stack_base, entry->stack_size});
            } else {
                decommit_stack_base = entry->stack_base;
                decommit_stack_size = entry->stack_size;
            }
            if (entry->detached && !entry->joined) {
                if (entry->worker.joinable()) detached_self = std::move(entry->worker);
                impl_ptr->threads.erase(entry->handle);
                impl_ptr->thread_names.erase(entry->handle);
                decommit_tls = true;
            }
        }
        if (decommit_stack_base != 0 && impl_ptr->arena) {
            (void)impl_ptr->arena->DecommitRegion(decommit_stack_base, decommit_stack_size);
        }
        FinalizeDetachedCleanup(decommit_tls ? impl_ptr->arena : nullptr, entry->handle, detached_self);
        });
#ifdef _WIN32
        if (entry->worker.joinable()) {
            HANDLE dup = nullptr;
            if (::DuplicateHandle(::GetCurrentProcess(), static_cast<HANDLE>(entry->worker.native_handle()),
                                  ::GetCurrentProcess(), &dup, THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0) != 0) {
                entry->query_handle = static_cast<void*>(dup);
            }
        }
#endif
    }
    return Result<GuestThreadInfo>::Ok(GuestThreadInfo{entry->handle, guest_tid, tls_va});
#endif
}

Result<std::uint64_t> DynarmicBackend::JoinThread(std::uint64_t thread_handle) {
    std::shared_ptr<ManagedGuestThread> entry;
    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        auto it = impl_->threads.find(thread_handle);
        if (it == impl_->threads.end()) return Result<std::uint64_t>::Err("Unknown Guest thread handle");
        entry = it->second;
        if (entry->detached || entry->joined) return Result<std::uint64_t>::Err("Guest thread is detached or already joined");
        // Keep entry->worker inside ManagedGuestThread while waiting on done_cv so concurrent
        // JoinAllThreads() during shutdown still observes and joins the live std::thread.
        entry->joined = true;
    }
    {
        std::unique_lock<std::mutex> d_lk(entry->done_mu);
        while (!entry->finished) {
            if (impl_->global_stop.load(std::memory_order_acquire)) {
                d_lk.unlock();
                std::lock_guard<std::mutex> lk(impl_->threads_mu);
                entry->joined = false;
                return Result<std::uint64_t>::Err("Interrupted by runtime shutdown");
            }
            (void)entry->done_cv.wait_for(d_lk, std::chrono::milliseconds(50));
        }
    }
    std::thread to_join;
    bool joined_here = false;
    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        if (entry->worker.joinable()) {
            to_join = std::move(entry->worker);
            joined_here = true;
        }
    }
    if (to_join.joinable()) {
        to_join.join();
    }
    std::uint64_t retval = 0;
    { std::lock_guard<std::mutex> d_lk(entry->done_mu); retval = entry->retval; }
    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        if (impl_->threads.erase(thread_handle) > 0) {
            impl_->thread_names.erase(thread_handle);
            ++impl_->thread_stats.threads_joined;
        }
    }
    if (joined_here && impl_->arena) (void)impl_->arena->DecommitRegion(thread_handle, kPageSize16K);
    return Result<std::uint64_t>::Ok(retval);
}

Result<void> DynarmicBackend::DetachThread(std::uint64_t thread_handle) {
    std::thread finished_worker;
    bool decommit_tls = false;
    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        auto it = impl_->threads.find(thread_handle);
        if (it == impl_->threads.end()) return Result<void>::Err("Unknown Guest thread handle");
        auto entry = it->second;
        if (!entry->detached && !entry->joined) { entry->detached = true; ++impl_->thread_stats.threads_detached; }
        bool is_finished = false;
        { std::lock_guard<std::mutex> d_lk(entry->done_mu); is_finished = entry->finished; }
        if (entry->detached && is_finished && !entry->joined) {
            if (entry->worker.joinable()) finished_worker = std::move(entry->worker);
            impl_->threads.erase(it); impl_->thread_names.erase(thread_handle); decommit_tls = true;
        }
    }
    FinalizeDetachedCleanup(decommit_tls ? impl_->arena : nullptr, thread_handle, finished_worker);
    return Result<void>::Ok();
}

void DynarmicBackend::ExitCurrentThread(std::uint64_t retval) noexcept {
#ifdef NEMC_HAS_DYNARMIC
    if (ThreadExecState* st = CurrentThreadExecState(); st && st->active_depth > 0) {
        if (auto* cb = st->ActiveCallbacks(st->active_depth - 1)) cb->MarkThreadExited(retval);
    }
#else
    (void)retval;
#endif
}

bool DynarmicBackend::SetThreadName(std::uint64_t thread_handle, std::string_view name) {
    const ThreadQosTier tier = ClassifyGuestThreadTier(name);
    const bool is_server = IsServerThreadName(name);
    const bool is_bg_util = (tier == ThreadQosTier::BackgroundUtility);
    const bool is_compute = !is_server && !is_bg_util && IsComputeWorkerThreadName(name);
    const bool is_active_gl = (thread_handle != 0 &&
                               impl_->active_gl_tls.load(std::memory_order_acquire) == thread_handle);
    auto keep_crit = [&](const ThreadExecState& s) noexcept {
        return is_active_gl || (impl_->cfg.gl_shadow_guest_va != 0 && s.guest_tid == kVirtualGuestTid + 1) ||
               is_server || s.deferred_primary_direct_ir.load(std::memory_order_relaxed) ||
               (s.prefer_direct_ir.load(std::memory_order_relaxed) && !s.adaptive_direct_ir_slot.load(std::memory_order_relaxed));
    };
    ThreadExecState* cur = CurrentThreadExecState();
    const bool is_self = (cur != nullptr && cur->tpidr_el0 == thread_handle);
    if (is_self) (void)ApplyCurrentThreadQos(keep_crit(*cur) ? ThreadQosTier::CriticalLatency : tier);
    bool wake_watchdog = false, promote_self_now = false;
    {
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        impl_->thread_names[thread_handle] = std::string(name);
        if (auto it = impl_->threads.find(thread_handle); it != impl_->threads.end()) {
#ifdef _WIN32
            if (it->second->worker.joinable()) {
                (void)ApplyNativeThreadQos(it->second->worker.native_handle(),
                                           keep_crit(it->second->exec) ? ThreadQosTier::CriticalLatency : tier);
            }
#endif
            wake_watchdog = impl_->ApplyThreadNameFlags(it->second->exec, is_server, is_bg_util, is_compute);
            promote_self_now = (is_self && wake_watchdog);
        } else if (is_self) {
            promote_self_now = impl_->ApplyThreadNameFlags(*cur, is_server, is_bg_util, is_compute);
        }
    }
#ifdef NEMC_HAS_DYNARMIC
    if (promote_self_now && cur) { if (auto* cb = cur->ActiveCallbacks(0)) cb->RequestPromoteDirectIr(); }
    if (wake_watchdog) impl_->watchdog.Wake();
#else
    (void)wake_watchdog; (void)promote_self_now;
#endif
    return true;
}

std::string DynarmicBackend::GetThreadName(std::uint64_t thread_handle) const {
    std::lock_guard<std::mutex> lk(impl_->threads_mu);
    auto it = impl_->thread_names.find(thread_handle);
    return (it != impl_->thread_names.end()) ? it->second : std::string{};
}

std::uint64_t DynarmicBackend::GetGuestTid(std::uint64_t thread_handle) const noexcept {
    if (thread_handle == 0) {
        if (ThreadExecState* st = CurrentThreadExecState()) return st->guest_tid;
        return kVirtualGuestTid;
    }
    std::lock_guard<std::mutex> lk(impl_->threads_mu);
    auto it = impl_->threads.find(thread_handle);
    return (it != impl_->threads.end()) ? it->second->guest_tid : kVirtualGuestTid;
}

void DynarmicBackend::RequestStopAllThreads() noexcept {
    impl_->global_stop.store(true, std::memory_order_release);
#ifdef NEMC_HAS_DYNARMIC
    impl_->render_prewarm.discard_requested.store(true, std::memory_order_release);
    impl_->render_prewarm.handoff_requested.store(true, std::memory_order_release);
    impl_->watchdog.Wake();
#endif
    std::lock_guard<std::mutex> lk(impl_->threads_mu);
    for (auto& [handle, entry] : impl_->threads) {
        entry->exec.stop_requested.store(true, std::memory_order_release);
        // Wake threads blocked in JoinThread() immediately instead of waiting up to 50 ms.
        { std::lock_guard<std::mutex> d_lk(entry->done_mu); }
        entry->done_cv.notify_all();
    }
}

void DynarmicBackend::JoinAllThreads() noexcept {
    RequestStopAllThreads();
#ifdef NEMC_HAS_DYNARMIC
    detail::StopAndDiscardRenderDirectIrPrewarm(*impl_);
#endif
    std::vector<std::shared_ptr<ManagedGuestThread>> remaining;
    { std::lock_guard<std::mutex> lk(impl_->threads_mu); for (auto& [h, e] : impl_->threads) remaining.push_back(e); }
    const auto join_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
    for (auto& entry : remaining) {
        std::thread to_join;
        { std::lock_guard<std::mutex> lk(impl_->threads_mu); if (entry->worker.joinable()) to_join = std::move(entry->worker); }
        if (!to_join.joinable()) continue;
        std::unique_lock<std::mutex> d_lk(entry->done_mu);
        const bool done = entry->done_cv.wait_until(d_lk, join_deadline, [&]() { return entry->finished; });
        d_lk.unlock();
        if (done) { to_join.join(); continue; }
        const std::string tname = GetThreadName(entry->handle);
        log::Warn("JIT", "Detaching unresponsive Guest worker TID=" + std::to_string(entry->guest_tid) +
                             (tname.empty() ? "" : (" (" + tname + ")")) + " during shutdown");
        to_join.detach();
        std::lock_guard<std::mutex> lk(impl_->threads_mu);
        ++impl_->thread_stats.threads_detached_on_shutdown;
    }
    std::lock_guard<std::mutex> lk(impl_->threads_mu);
    impl_->threads.clear();
    impl_->thread_names.clear();
}

bool DynarmicBackend::IsStopRequested() const noexcept { return impl_->global_stop.load(std::memory_order_acquire); }
std::string DynarmicBackend::LastWorkerError() const { std::lock_guard<std::mutex> lk(impl_->threads_mu); return impl_->last_worker_error; }
GuestThreadStats DynarmicBackend::ThreadStats() const noexcept { std::lock_guard<std::mutex> lk(impl_->threads_mu); return impl_->thread_stats; }

void DynarmicBackend::DisableShutdownPersistence() noexcept {
    impl_->shutdown_persistence_disabled.store(true, std::memory_order_release);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    detail::DisableSharedCodeCacheShutdownPersistence(impl_->shared_cache);
#endif
}

void DynarmicBackend::InvalidateGuestCodeRange(GuestAddr addr, std::size_t len) noexcept {
#ifdef NEMC_HAS_DYNARMIC
    detail::InvalidateBackendCodeRange(*impl_, addr, len);
#else
    (void)addr; (void)len;
#endif
}

std::uint32_t MaxAdaptiveDirectIrThreads() noexcept { return ResolveAdaptiveDirectIrCap(); }
std::uint32_t ComputeAdaptiveDirectIrThreadsForHost(std::uint32_t n) noexcept { return ComputeAdaptiveDirectIrCap(n); }
std::size_t ComputeAutoSharedCacheWorkersForHost(std::size_t cap, std::size_t reg, std::size_t hw) noexcept {
    return detail::ComputeAutoSharedCacheWorkers(cap, reg, hw);
}
std::uint32_t DeferredPrimaryDirectIrCount(const ICpuBackend& backend) noexcept {
    const auto* dyn = dynamic_cast<const DynarmicBackend*>(&backend);
    return dyn ? dyn->DeferredPrimaryDirectIrCount() : 0U;
}
bool IsThreadUsingDirectIr(const ICpuBackend& backend, std::uint64_t thread_handle) noexcept {
    const auto* dyn = dynamic_cast<const DynarmicBackend*>(&backend);
    return dyn ? dyn->IsThreadUsingDirectIr(thread_handle) : false;
}
std::size_t ThreadSlotCacheUsedBytes(const ICpuBackend& backend, std::uint64_t thread_handle) noexcept {
    const auto* dyn = dynamic_cast<const DynarmicBackend*>(&backend);
    return dyn ? dyn->ThreadSlotCacheUsedBytes(thread_handle) : 0U;
}
std::size_t ThreadSlotCacheCapacityBytes(const ICpuBackend& backend, std::uint64_t thread_handle) noexcept {
    const auto* dyn = dynamic_cast<const DynarmicBackend*>(&backend);
    return dyn ? dyn->ThreadSlotCacheCapacityBytes(thread_handle) : 0U;
}
bool IsRenderDirectIrPrewarmReady(const ICpuBackend& backend) noexcept {
    const auto* dyn = dynamic_cast<const DynarmicBackend*>(&backend);
    return dyn ? dyn->IsRenderDirectIrPrewarmReady() : false;
}
std::uint64_t RenderDirectIrPrewarmHandoffCount(const ICpuBackend& backend) noexcept {
    const auto* dyn = dynamic_cast<const DynarmicBackend*>(&backend);
    return dyn ? dyn->RenderDirectIrPrewarmHandoffCount() : 0ULL;
}
bool CanAdaptivelyPromoteDirectIr(bool loading, bool already, std::uint32_t cur, bool avail, std::uint64_t reclaimed) noexcept {
    return ShouldPromoteAdaptiveDirectIr(loading, already, cur, avail, reclaimed);
}
std::vector<DirectHotPcEntry> MergeHarvestedDirectHotEntriesForTest(
    std::span<const CodeImageDescriptor> images,
    std::span<const std::vector<std::pair<std::uint64_t, std::uint32_t>>> batches) {
    DirectHotPrewarmState st;
    for (const auto& img : images) {
        st.RegisterCodeImage(img.identity, img.base_va, img.size);
    }
    for (const auto& batch : batches) {
        st.MergeHarvestedEntries(batch);
    }
    return st.SnapshotHarvestedEntries();
}

} // namespace nemc::jit
