// SPDX-License-Identifier: Apache-2.0
// Lock-free lookup table of active secondary shared WGL/ANGLE context threads and
// their isolated per-thread Win32GlStateCache instances (never touches primary shadow state).
#pragma once

#ifdef _WIN32

#include "thunk/graphics/win32/gl/win32_gl_state_cache.hpp"

#include <windows.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::detail {

class Win32SecondaryContextTable {
public:
    static constexpr std::size_t kMaxSecondarySlots = 16;

    // Lifetime-safe weak-reference gate letting exiting secondary threads unregister their TID
    // without touching a destroyed Win32SecondaryContextTable.
    struct DetachGate {
        std::mutex mu;
        Win32SecondaryContextTable* table = nullptr;
        explicit DetachGate(Win32SecondaryContextTable* t) noexcept : table(t) {}
        void UnregisterIfAlive(DWORD tid) noexcept {
            std::lock_guard lk(mu);
            if (table) (void)table->Unregister(tid);
        }
        void Detach() noexcept {
            std::lock_guard lk(mu);
            table = nullptr;
        }
    };

    Win32SecondaryContextTable() : gate_(std::make_shared<DetachGate>(this)) {}
    ~Win32SecondaryContextTable() {
        if (gate_) gate_->Detach();
    }
    Win32SecondaryContextTable(const Win32SecondaryContextTable&) = delete;
    Win32SecondaryContextTable& operator=(const Win32SecondaryContextTable&) = delete;

    [[nodiscard]] std::weak_ptr<DetachGate> GetDetachGate() const noexcept { return gate_; }

    [[nodiscard]] bool HasAnyBound() const noexcept {
        return bound_count_.load(std::memory_order_acquire) != 0U;
    }

    [[nodiscard]] std::uint32_t BoundCount() const noexcept {
        return bound_count_.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool Register(DWORD tid) noexcept {
        if (tid == 0) return false;
        std::lock_guard lk(mu_);
        const std::uint64_t cur_epoch = recycle_epoch_.load(std::memory_order_acquire);
        for (auto& slot : slots_) {
            if (slot.tid.load(std::memory_order_relaxed) == tid) {
                slot.state_cache.Reset();
                slot.seen_recycle_epoch = cur_epoch;
                return true;
            }
        }
        for (auto& slot : slots_) {
            if (slot.tid.load(std::memory_order_relaxed) == 0) {
                slot.state_cache.Reset();
                slot.seen_recycle_epoch = cur_epoch;
                slot.tid.store(tid, std::memory_order_release);
                bound_count_.fetch_add(1U, std::memory_order_release);
                return true;
            }
        }
        return false;
    }

    bool Unregister(DWORD tid) noexcept {
        if (tid == 0) return false;
        std::lock_guard lk(mu_);
        for (auto& slot : slots_) {
            if (slot.tid.load(std::memory_order_relaxed) == tid) {
                slot.state_cache.Reset();
                slot.tid.store(0, std::memory_order_release);
                bound_count_.fetch_sub(1U, std::memory_order_release);
                return true;
            }
        }
        return false;
    }

    void ClearAll() noexcept {
        std::lock_guard lk(mu_);
        bound_count_.store(0U, std::memory_order_release);
        for (auto& slot : slots_) slot.tid.store(0, std::memory_order_release);
        for (auto& slot : slots_) slot.state_cache.Reset();
    }

    [[nodiscard]] bool IsBound(DWORD tid) const noexcept {
        if (tid == 0 || !HasAnyBound()) return false;
        for (const auto& slot : slots_) {
            if (slot.tid.load(std::memory_order_acquire) == tid) return true;
        }
        return false;
    }

    void NotifyPrimaryObjectRecycled() noexcept {
        if (HasAnyBound()) {
            recycle_epoch_.fetch_add(1ULL, std::memory_order_release);
        }
    }

    [[nodiscard]] Win32GlStateCache* FindStateCache(DWORD tid) noexcept {
        if (tid == 0 || !HasAnyBound()) return nullptr;
        for (auto& slot : slots_) {
            if (slot.tid.load(std::memory_order_acquire) == tid) {
                SyncSlotRecycleEpoch(slot);
                return &slot.state_cache;
            }
        }
        return nullptr;
    }

    [[nodiscard]] const Win32GlStateCache* FindStateCache(DWORD tid) const noexcept {
        if (tid == 0 || !HasAnyBound()) return nullptr;
        for (auto& slot : slots_) {
            if (slot.tid.load(std::memory_order_acquire) == tid) {
                SyncSlotRecycleEpoch(slot);
                return &slot.state_cache;
            }
        }
        return nullptr;
    }

private:
    struct Slot {
        std::atomic<DWORD> tid{0};
        std::uint64_t seen_recycle_epoch = 0;
        Win32GlStateCache state_cache;
    };

    void SyncSlotRecycleEpoch(Slot& slot) const noexcept {
        const std::uint64_t epoch = recycle_epoch_.load(std::memory_order_acquire);
        if (slot.seen_recycle_epoch != epoch) {
            slot.seen_recycle_epoch = epoch;
            slot.state_cache.InvalidateRecycledObjectCaches();
        }
    }

    std::atomic<std::uint32_t> bound_count_{0};
    std::atomic<std::uint64_t> recycle_epoch_{0};
    mutable std::array<Slot, kMaxSecondarySlots> slots_;
    mutable std::mutex mu_;
    std::shared_ptr<DetachGate> gate_;
};

// Thread-safe guest->host GLsync handle table shared between primary and secondary contexts.
class Win32SyncHandleMap {
public:
    void Set(std::uint64_t g, void* h) { std::lock_guard lk(mu_); map_[g] = h; }
    [[nodiscard]] void* Find(std::uint64_t g) const noexcept {
        std::lock_guard lk(mu_);
        auto it = map_.find(g);
        return (it != map_.end()) ? it->second : nullptr;
    }
    void* Take(std::uint64_t g) noexcept {
        std::lock_guard lk(mu_);
        auto it = map_.find(g);
        if (it == map_.end()) return nullptr;
        void* h = it->second;
        map_.erase(it);
        return h;
    }

private:
    mutable std::mutex mu_;
    std::unordered_map<std::uint64_t, void*> map_;
};

// Thread-safe deferred GL object/shader/program/sync deletion queue drained on primary RenderThread.
struct Win32DeferredDeleteItem {
    enum class Kind : std::uint8_t { Shader = 0, Program = 1, Object = 2, Sync = 3 };
    Kind kind = Kind::Object;
    GlObjectKind obj_kind = GlObjectKind::Buffer;
    std::uint64_t guest_id = 0;
};

class Win32DeferredDeleteQueue {
public:
    [[nodiscard]] bool HasPending() const noexcept { return has_pending_.load(std::memory_order_acquire); }
    [[nodiscard]] std::size_t PendingCount() const noexcept {
        std::lock_guard lk(mu_);
        return items_.size();
    }
    void Push(Win32DeferredDeleteItem item) {
        std::lock_guard lk(mu_);
        items_.push_back(item);
        has_pending_.store(true, std::memory_order_release);
    }
    void PushObjects(GlObjectKind k, std::int32_t n, const std::uint32_t* guest_ids) {
        if (n <= 0 || !guest_ids) return;
        std::lock_guard lk(mu_);
        const std::size_t need = items_.size() + static_cast<std::size_t>(n);
        if (need > items_.capacity()) items_.reserve(need);
        for (std::int32_t i = 0; i < n; ++i) {
            if (guest_ids[i] != 0) {
                items_.push_back({Win32DeferredDeleteItem::Kind::Object, k, guest_ids[i]});
            }
        }
        if (!items_.empty()) has_pending_.store(true, std::memory_order_release);
    }
    void Clear() noexcept {
        std::lock_guard lk(mu_);
        std::vector<Win32DeferredDeleteItem>{}.swap(items_);
        has_pending_.store(false, std::memory_order_release);
    }
    void TakeAll(std::vector<Win32DeferredDeleteItem>& out) {
        std::lock_guard lk(mu_);
        out = std::move(items_);
        items_.clear();
        std::vector<Win32DeferredDeleteItem>{}.swap(items_);
        has_pending_.store(false, std::memory_order_release);
    }

private:
    mutable std::mutex mu_;
    std::vector<Win32DeferredDeleteItem> items_;
    std::atomic<bool> has_pending_{false};
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
