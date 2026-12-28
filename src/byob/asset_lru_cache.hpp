// SPDX-License-Identifier: Apache-2.0
// Sharded thread-safe bounded LRU cache for inflated APK assets (4 shards, 192 MiB boot / 24 MiB post-HUD, <= 16 MiB/entry).
#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace nemc::byob::detail {

class AssetLruCache {
public:
    static constexpr std::size_t kShardCount = 4;
    static constexpr std::size_t kDefaultMaxBytes = 192ULL * 1024 * 1024;
    static constexpr std::size_t kDefaultMaxEntryBytes = 16ULL * 1024 * 1024;

    explicit AssetLruCache(std::size_t max_bytes = kDefaultMaxBytes,
                           std::size_t max_entry_bytes = kDefaultMaxEntryBytes) noexcept
        : max_entry_bytes_(max_entry_bytes) {
        SetMaxBytes(max_bytes);
    }

    void SetMaxBytes(std::size_t max_bytes) noexcept {
        max_bytes_.store(max_bytes, std::memory_order_relaxed);
        const std::size_t per_shard = max_bytes / kShardCount;
        for (auto& s : shards_) {
            std::lock_guard lk(s.mu);
            s.max_bytes = per_shard;
            EvictLocked(s, 0);
        }
    }

    void ShrinkTo(std::size_t max_bytes) noexcept {
        const std::size_t target = std::min(max_bytes, MaxBytes());
        SetMaxBytes(target);
    }

    void Clear() noexcept {
        max_bytes_.store(kDefaultMaxBytes, std::memory_order_relaxed);
        const std::size_t per_shard = kDefaultMaxBytes / kShardCount;
        for (auto& s : shards_) {
            std::lock_guard lk(s.mu);
            s.max_bytes = per_shard;
            s.map.clear();
            s.lru.clear();
            s.current_bytes = 0;
        }
        total_bytes_.store(0, std::memory_order_relaxed);
        hits_.store(0, std::memory_order_relaxed);
        misses_.store(0, std::memory_order_relaxed);
    }

    [[nodiscard]] bool IsCacheableSize(std::uint64_t bytes) const noexcept {
        return bytes > 0 && bytes <= max_entry_bytes_;
    }

    [[nodiscard]] bool Contains(std::uint64_t key) noexcept {
        auto& s = ShardFor(key);
        std::lock_guard lk(s.mu);
        return s.map.find(key) != s.map.end();
    }

    [[nodiscard]] std::shared_ptr<const std::vector<std::uint8_t>> Get(std::uint64_t key) noexcept {
        auto& s = ShardFor(key);
        std::lock_guard lk(s.mu);
        auto it = s.map.find(key);
        if (it == s.map.end()) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            return nullptr;
        }
        s.lru.splice(s.lru.begin(), s.lru, it->second);
        hits_.fetch_add(1, std::memory_order_relaxed);
        return it->second->payload;
    }

    void Put(std::uint64_t key, std::shared_ptr<const std::vector<std::uint8_t>> payload) {
        if (!payload || payload->empty() || payload->size() > max_entry_bytes_) return;
        const std::size_t sz = payload->size();
        auto& s = ShardFor(key);
        std::lock_guard lk(s.mu);
        if (s.max_bytes < sz) return;

        auto it = s.map.find(key);
        if (it != s.map.end()) {
            const std::size_t old_sz = it->second->bytes;
            it->second->payload = std::move(payload);
            it->second->bytes = sz;
            s.lru.splice(s.lru.begin(), s.lru, it->second);
            AdjustBytesLocked(s, old_sz, sz);
            EvictLocked(s, 0);
            return;
        }

        EvictLocked(s, sz);
        s.lru.push_front(Node{key, sz, std::move(payload)});
        s.map.emplace(key, s.lru.begin());
        AdjustBytesLocked(s, 0, sz);
    }

    [[nodiscard]] std::uint64_t Hits() const noexcept { return hits_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::uint64_t Misses() const noexcept { return misses_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::size_t CurrentBytes() const noexcept { return total_bytes_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::size_t MaxBytes() const noexcept { return max_bytes_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::size_t MaxEntryBytes() const noexcept { return max_entry_bytes_; }

private:
    struct Node {
        std::uint64_t key = 0;
        std::size_t bytes = 0;
        std::shared_ptr<const std::vector<std::uint8_t>> payload;
    };

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
    struct alignas(64) Shard {
        std::mutex mu;
        std::size_t max_bytes = kDefaultMaxBytes / kShardCount;
        std::size_t current_bytes = 0;
        std::list<Node> lru;
        std::unordered_map<std::uint64_t, std::list<Node>::iterator> map;
    };
#ifdef _MSC_VER
#pragma warning(pop)
#endif

    Shard& ShardFor(std::uint64_t key) noexcept {
        // Mix key bits so sequential ZIP local header offsets distribute evenly across shards.
        const std::uint64_t h = (key ^ (key >> 17)) * 0x9E3779B97F4A7C15ULL;
        return shards_[static_cast<std::size_t>((h >> 62) & (kShardCount - 1U))];
    }

    void AdjustBytesLocked(Shard& s, std::size_t sub, std::size_t add) noexcept {
        if (sub > 0) {
            s.current_bytes -= sub;
            total_bytes_.fetch_sub(sub, std::memory_order_relaxed);
        }
        if (add > 0) {
            s.current_bytes += add;
            total_bytes_.fetch_add(add, std::memory_order_relaxed);
        }
    }

    void EvictLocked(Shard& s, std::size_t incoming_bytes) noexcept {
        while (!s.lru.empty() && s.current_bytes + incoming_bytes > s.max_bytes) {
            const auto& victim = s.lru.back();
            const std::size_t vbytes = victim.bytes;
            s.map.erase(victim.key);
            s.lru.pop_back();
            AdjustBytesLocked(s, vbytes, 0);
        }
    }

    std::size_t max_entry_bytes_ = kDefaultMaxEntryBytes;
    std::atomic<std::size_t> max_bytes_{kDefaultMaxBytes};
    std::array<Shard, kShardCount> shards_{};
    std::atomic<std::size_t> total_bytes_{0};
    std::atomic<std::uint64_t> hits_{0};
    std::atomic<std::uint64_t> misses_{0};
};

} // namespace nemc::byob::detail
