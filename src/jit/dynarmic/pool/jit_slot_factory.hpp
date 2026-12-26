// SPDX-License-Identifier: Apache-2.0
// Private L3 helpers for creating bounded Dynarmic JIT slots and promoting depth-0 slots to Direct-IR.
// Shared between dynarmic_backend.cpp and dynarmic_threads.cpp to keep each TU concise and cycle-free.
#pragma once

#ifdef NEMC_HAS_DYNARMIC

#include "jit/dynarmic/dynarmic_backend_internal.hpp"
#include "jit/dynarmic/dynarmic_fastmem_veh.hpp"
#include "nemc/common/log.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace nemc::jit::detail {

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
                               bool direct_ir) {
    callbacks = std::make_unique<FastmemCallbacks>(
        *impl.arena, *impl.thunks, *impl.syscalls, impl.sentinel_va, tpidr_el0, tpidrro_el0,
        guest_tid, &impl.global_stop, thread_stop, &impl.symbolizer, impl.cfg.trace_thunks,
        impl.cfg.gl_shadow_guest_va, &impl.active_gl_tls, impl.cfg.graphics_backend);
    Dynarmic::A64::UserConfig uc = BuildDynarmicUserConfig(
        impl.cfg, callbacks.get(), processor_id, impl.monitor.get(),
        &tpidr_el0, &tpidrro_el0, depth, (depth == 0 && direct_ir) ? false : is_worker
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        // Direct-IR slots stay 100% detached from SharedCodeCache (no warm lookup or seeding).
        , (!direct_ir) ? impl.shared_cache : std::shared_ptr<Dynarmic::A64::SharedCodeCache>{}
        , direct_ir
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
    SwapSlotToDirectIrJit(state.depth0_unit->jit, cb, impl.cfg, state.processor_id, impl.monitor.get(),
                          &state.depth0_unit->tpidr_el0, &state.depth0_unit->tpidrro_el0, 0);
    jit_ptr = state.depth0_unit->jit.get();
    cb->BindJit(jit_ptr);
    cb->SetUsingSharedCache(false);
    state.prefer_direct_ir.store(true, std::memory_order_relaxed);
    state.promote_requested.store(false, std::memory_order_release);
    state.pending_post_hud_reopt.store(false, std::memory_order_release);
    log::Info("JIT", "Promoted TID=" + std::to_string(state.guest_tid) + " to Direct-Linked Tier-1 IR" +
                         (state.adaptive_direct_ir_slot.load(std::memory_order_relaxed) ? " (adaptive)" : ""));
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
