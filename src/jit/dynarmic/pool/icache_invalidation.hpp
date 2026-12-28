// SPDX-License-Identifier: Apache-2.0
// Private L3 coalesced ARM64 IC IVAU -> ISB & cross-thread JIT cache invalidation helpers.
// Keeps dynamic Guest JITs (e.g. V8 Sparkplug/TurboFan) coherent across SharedCodeCache & Direct-IR.
#pragma once

#include "nemc/common/types.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>

#ifdef NEMC_HAS_DYNARMIC
#include <dynarmic/interface/A64/config.h>
#endif

namespace nemc::jit::detail {

class CodeInvalidationSink {
public:
    using RangeFn = void (*)(void*, GuestAddr, std::size_t) noexcept;
    using AllFn = void (*)(void*) noexcept;

    void Bind(void* ctx, RangeFn range_fn, AllFn all_fn) noexcept {
        ctx_ = ctx;
        range_fn_ = range_fn;
        all_fn_ = all_fn;
    }

    void InvalidateRange(GuestAddr addr, std::size_t len) const noexcept {
        if (ctx_ && range_fn_ && len > 0) range_fn_(ctx_, addr, len);
    }

    void InvalidateAll() const noexcept {
        if (ctx_ && all_fn_) all_fn_(ctx_);
    }

private:
    void* ctx_ = nullptr;
    RangeFn range_fn_ = nullptr;
    AllFn all_fn_ = nullptr;
};

#ifdef NEMC_HAS_DYNARMIC
class IcacheInvalidationCoalescer {
public:
    static constexpr std::uint64_t kIcacheLineBytes = 64ULL; // Matches ctr_el0=0x8444c004 (4 << 4)

    void Reset() noexcept {
        pending_start_ = 0;
        pending_end_ = 0;
    }

    void OnInstructionCacheOp(Dynarmic::A64::InstructionCacheOperation op,
                              GuestAddr vaddr,
                              const CodeInvalidationSink* sink) noexcept {
        using Op = Dynarmic::A64::InstructionCacheOperation;
        if (op == Op::InvalidateByVAToPoU) {
            const GuestAddr line_start = vaddr & ~(kIcacheLineBytes - 1ULL);
            const GuestAddr line_end = (line_start <= std::numeric_limits<GuestAddr>::max() - kIcacheLineBytes)
                                           ? (line_start + kIcacheLineBytes)
                                           : std::numeric_limits<GuestAddr>::max();
            if (pending_end_ == 0) {
                pending_start_ = line_start;
                pending_end_ = line_end;
                return;
            }
            if (line_start <= pending_end_ && line_end >= pending_start_) {
                if (line_start < pending_start_) pending_start_ = line_start;
                if (line_end > pending_end_) pending_end_ = line_end;
                return;
            }
            Flush(sink);
            pending_start_ = line_start;
            pending_end_ = line_end;
            return;
        }
        Reset();
        if (sink) sink->InvalidateAll();
    }

    void Flush(const CodeInvalidationSink* sink) noexcept {
        if (pending_end_ > pending_start_) {
            const GuestAddr start = pending_start_;
            const std::size_t len = static_cast<std::size_t>(pending_end_ - pending_start_);
            pending_start_ = 0;
            pending_end_ = 0;
            if (sink) sink->InvalidateRange(start, len);
        }
    }

private:
    GuestAddr pending_start_ = 0;
    GuestAddr pending_end_ = 0;
};

template <typename ImplT>
inline void InvalidateBackendCodeRange(ImplT& impl, GuestAddr addr, std::size_t len) noexcept {
    if (len == 0) return;
    const GuestAddr aligned_start = addr & ~3ULL;
    const std::uint64_t skew = addr - aligned_start;
    const std::uint64_t raw_len = (static_cast<std::uint64_t>(len) <= std::numeric_limits<std::uint64_t>::max() - skew - 4ULL)
                                      ? AlignUp(static_cast<std::uint64_t>(len) + skew, 4ULL)
                                      : static_cast<std::uint64_t>(len);
    const std::size_t aligned_len = static_cast<std::size_t>(raw_len);
    try {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        if (impl.shared_cache) impl.shared_cache->InvalidateRange(aligned_start, aligned_len);
#endif
        impl.render_prewarm.Invalidate(aligned_start, aligned_len, false, &impl.code_invalidation_epoch);
        {
            std::lock_guard<std::mutex> lk(impl.threads_mu);
            auto invalidate_state = [&](auto& st) {
                if (st.depth0_unit && st.depth0_unit->jit) {
                    st.depth0_unit->jit->InvalidateCacheRange(aligned_start, aligned_len);
                }
                for (std::size_t d = 1; d < st.nested_slots.size(); ++d) {
                    if (st.nested_slots[d].jit) {
                        st.nested_slots[d].jit->InvalidateCacheRange(aligned_start, aligned_len);
                    }
                }
            };
            invalidate_state(impl.main_state);
            for (auto& [handle, entry] : impl.threads) {
                (void)handle;
                if (entry) invalidate_state(entry->exec);
            }
        }
        impl.jit_pool.InvalidateRange(aligned_start, aligned_len);
    } catch (...) {}
}

template <typename ImplT>
inline void InvalidateBackendAllCode(ImplT& impl) noexcept {
    try {
#ifdef NEMC_HAS_SHARED_CODE_CACHE
        if (impl.shared_cache) impl.shared_cache->Clear();
#endif
        impl.render_prewarm.Invalidate(0ULL, 0U, true, &impl.code_invalidation_epoch);
        {
            std::lock_guard<std::mutex> lk(impl.threads_mu);
            auto clear_state = [&](auto& st) {
                if (st.depth0_unit && st.depth0_unit->jit) st.depth0_unit->jit->ClearCache();
                for (std::size_t d = 1; d < st.nested_slots.size(); ++d) {
                    if (st.nested_slots[d].jit) st.nested_slots[d].jit->ClearCache();
                }
            };
            clear_state(impl.main_state);
            for (auto& [handle, entry] : impl.threads) {
                (void)handle;
                if (entry) clear_state(entry->exec);
            }
        }
        impl.jit_pool.ClearAllCaches();
    } catch (...) {}
}

template <typename ImplT, typename SyscallT>
inline std::unique_ptr<SyscallT> CreateSyscallDispatcherWithInvalidation(ImplT& impl) {
    impl.code_invalidation_sink.Bind(
        &impl,
        [](void* p, GuestAddr a, std::size_t n) noexcept {
            InvalidateBackendCodeRange(*static_cast<ImplT*>(p), a, n);
        },
        [](void* p) noexcept {
            InvalidateBackendAllCode(*static_cast<ImplT*>(p));
        });
    auto disp = std::make_unique<SyscallT>(*impl.arena);
    disp->SetStopRequestedFlag(&impl.global_stop);
    disp->SetCodeInvalidationCallback([&impl](GuestAddr a, std::size_t n) {
        InvalidateBackendCodeRange(impl, a, n);
    });
    return disp;
}
#endif // NEMC_HAS_DYNARMIC

} // namespace nemc::jit::detail
