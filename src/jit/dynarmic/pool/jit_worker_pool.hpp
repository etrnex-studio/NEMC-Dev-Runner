// SPDX-License-Identifier: Apache-2.0
// Private L3 warm Dynarmic::A64::Jit worker pool preserving compiled code caches across threads.
// Holds fixed-address PooledJitUnit objects so cached tpidr_el0/callback pointers never dangle.
#pragma once

#ifdef NEMC_HAS_DYNARMIC

#include "jit/dynarmic/dynarmic_callbacks.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

#include <dynarmic/interface/A64/a64.h>

namespace nemc::jit {

// Fixed-address heap unit: Dynarmic::A64::Jit caches raw pointers to tpidr_el0, tpidrro_el0,
// callbacks, and processor_id at construction, so all of them live together on the heap.
struct PooledJitUnit {
    std::size_t processor_id = 0;
    std::uint64_t tpidr_el0 = 0;
    std::uint64_t tpidrro_el0 = 0;
    std::atomic<bool> thread_stop{false};
    std::unique_ptr<FastmemCallbacks> callbacks;
    std::unique_ptr<Dynarmic::A64::Jit> jit;

    ~PooledJitUnit() {
        jit.reset();
        callbacks.reset();
    }
};

class JitWorkerPool {
public:
    void SetCapacity(std::size_t capacity) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        capacity_ = capacity;
    }

    [[nodiscard]] std::unique_ptr<PooledJitUnit> Borrow() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        if (idle_.empty()) return nullptr;
        auto unit = std::move(idle_.back());
        idle_.pop_back();
        return unit;
    }

    // Returns true if cached in the warm pool (processor_id remains owned by unit).
    // Returns false if pool is full or shutting down; caller destroys unit and recycles processor_id.
    [[nodiscard]] bool Return(std::unique_ptr<PooledJitUnit> unit, bool shutting_down) noexcept {
        if (!unit || !unit->jit || !unit->callbacks) return false;
        unit->thread_stop.store(false, std::memory_order_release);
        unit->tpidr_el0 = 0;
        unit->tpidrro_el0 = 0;
        unit->jit->ClearExclusiveState();
        std::lock_guard<std::mutex> lk(mu_);
        if (shutting_down || idle_.size() >= capacity_) {
            return false;
        }
        idle_.push_back(std::move(unit));
        return true;
    }

    void Clear() noexcept {
        std::vector<std::unique_ptr<PooledJitUnit>> to_destroy;
        {
            std::lock_guard<std::mutex> lk(mu_);
            to_destroy.swap(idle_);
        }
        to_destroy.clear();
    }

    void InvalidateRange(GuestAddr addr, std::size_t len) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& unit : idle_) {
            if (unit && unit->jit) unit->jit->InvalidateCacheRange(addr, len);
        }
    }

    void ClearAllCaches() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& unit : idle_) {
            if (unit && unit->jit) unit->jit->ClearCache();
        }
    }

    [[nodiscard]] std::size_t IdleCount() const noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return idle_.size();
    }

private:
    mutable std::mutex mu_;
    std::size_t capacity_ = 8;
    std::vector<std::unique_ptr<PooledJitUnit>> idle_;
};

} // namespace nemc::jit

#endif // NEMC_HAS_DYNARMIC
