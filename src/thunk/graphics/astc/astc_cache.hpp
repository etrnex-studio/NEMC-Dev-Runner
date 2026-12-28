// SPDX-License-Identifier: Apache-2.0
// Bounded row-parallel ASTC worker pool (max 4), 64 MiB boot / 24 MiB post-HUD RGBA8/BC7 RAM LRU & async disk cache.
// All worker threads join deterministically on Shutdown() / destruction (zero detached threads).
#pragma once

#include "thunk/graphics/astc/astc_disk_cache.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::astc {

struct AstcCacheKey {
    std::uint64_t hash1 = 0;
    std::uint64_t hash2 = 0;
    std::uint32_t ifmt = 0;
    std::int32_t width = 0;
    std::int32_t height = 0;
    std::int32_t image_size = 0;

    bool operator==(const AstcCacheKey& o) const noexcept {
        return hash1 == o.hash1 && hash2 == o.hash2 && ifmt == o.ifmt &&
               width == o.width && height == o.height && image_size == o.image_size;
    }
};

struct AstcCacheKeyHash {
    [[nodiscard]] std::size_t operator()(const AstcCacheKey& k) const noexcept {
        const std::uint64_t h = k.hash1 ^ (k.hash2 * 0x9E3779B97F4A7C15ULL) ^
                                (static_cast<std::uint64_t>(k.ifmt) << 16) ^
                                (static_cast<std::uint64_t>(k.width) << 32) ^
                                static_cast<std::uint64_t>(k.height);
        return static_cast<std::size_t>(h ^ (h >> 33));
    }
};

inline AstcCacheKey MakeAstcCacheKey(std::uint32_t ifmt, std::int32_t w, std::int32_t h,
                                     const std::uint8_t* data, std::int32_t image_size) noexcept {
    constexpr std::uint64_t kP1 = 0x9E3779B185EBCA87ULL;
    constexpr std::uint64_t kP2 = 0xC2B2AE3D27D4EB4FULL;
    std::uint64_t h1 = 0xCBF29CE484222325ULL ^ static_cast<std::uint64_t>(image_size);
    std::uint64_t h2 = 0xD6E8FEB86659FD93ULL ^ (static_cast<std::uint64_t>(ifmt) << 32);
    const std::size_t n = static_cast<std::size_t>(image_size);
    std::size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        std::uint64_t word = 0;
        std::memcpy(&word, data + i, 8);
        h1 = (h1 ^ word) * kP1;
        h1 ^= h1 >> 31;
        h2 = (h2 + word) * kP2;
        h2 ^= h2 >> 29;
    }
    if (i < n) {
        std::uint64_t tail = 0;
        std::memcpy(&tail, data + i, n - i);
        h1 = (h1 ^ tail) * kP1;
        h1 ^= h1 >> 31;
        h2 = (h2 + tail) * kP2;
        h2 ^= h2 >> 29;
    }
    h1 ^= h1 >> 33;
    h1 *= 0xFF51AFD7ED558CCDULL;
    h2 ^= h2 >> 33;
    h2 *= 0xC4CEB9FE1A85EC53ULL;
    return AstcCacheKey{h1, h2, ifmt, w, h, image_size};
}

struct AstcCachedEntry {
    std::shared_ptr<const std::vector<std::uint8_t>> bytes;
    std::uint32_t host_gl_fmt = 0x8058U;
    bool is_bc7 = false;
};

class AstcRgbaLruCache {
public:
    static constexpr std::size_t kDefaultMaxBytes = 64ULL * 1024 * 1024;
    static constexpr std::size_t kPostHudMaxBytes = 24ULL * 1024 * 1024;
    static constexpr std::size_t kMaxSingleEntryBytes = 16ULL * 1024 * 1024;

    void Clear() noexcept {
        std::lock_guard lk(mu_);
        map_.clear();
        lru_.clear();
        current_bytes_ = 0;
    }

    void SetMaxBytes(std::size_t max_bytes) noexcept {
        std::lock_guard lk(mu_);
        max_bytes_ = max_bytes;
        EvictLocked(0);
    }

    void ShrinkTo(std::size_t max_bytes) noexcept {
        std::lock_guard lk(mu_);
        max_bytes_ = std::min(max_bytes_, max_bytes);
        EvictLocked(0);
        if (lru_.empty()) {
            std::unordered_map<AstcCacheKey, std::list<Node>::iterator, AstcCacheKeyHash>{}.swap(map_);
        }
    }

    // Evicts uncompressed RGBA8 entries and trims retained BC7 RAM LRU to kPostHudMaxBytes (24 MiB).
    void TrimAfterHud() noexcept {
        std::lock_guard lk(mu_);
        for (auto it = lru_.begin(); it != lru_.end(); ) {
            if (!it->entry.is_bc7) {
                current_bytes_ -= it->bytes;
                map_.erase(it->key);
                it = lru_.erase(it);
            } else {
                ++it;
            }
        }
        max_bytes_ = std::min(max_bytes_, kPostHudMaxBytes);
        EvictLocked(0);
        if (lru_.empty()) {
            std::unordered_map<AstcCacheKey, std::list<Node>::iterator, AstcCacheKeyHash>{}.swap(map_);
        }
    }

    // Evicts only uncompressed RGBA8 entries so compact 4:1 BC7 entries stay resident across HUD.
    void ClearRgbaOnly() noexcept {
        std::lock_guard lk(mu_);
        for (auto it = lru_.begin(); it != lru_.end(); ) {
            if (!it->entry.is_bc7) {
                current_bytes_ -= it->bytes;
                map_.erase(it->key);
                it = lru_.erase(it);
            } else {
                ++it;
            }
        }
    }

    [[nodiscard]] std::size_t CurrentBytes() const noexcept {
        std::lock_guard lk(mu_);
        return current_bytes_;
    }

    [[nodiscard]] std::size_t MaxBytes() const noexcept {
        std::lock_guard lk(mu_);
        return max_bytes_;
    }

    [[nodiscard]] std::shared_ptr<const std::vector<std::uint8_t>> Get(const AstcCacheKey& key) noexcept {
        std::lock_guard lk(mu_);
        auto it = map_.find(key);
        if (it == map_.end() || it->second->entry.is_bc7) return nullptr;
        lru_.splice(lru_.begin(), lru_, it->second);
        return it->second->entry.bytes;
    }

    [[nodiscard]] bool GetAny(const AstcCacheKey& key, AstcCachedEntry& out) noexcept {
        std::lock_guard lk(mu_);
        auto it = map_.find(key);
        if (it == map_.end()) return false;
        lru_.splice(lru_.begin(), lru_, it->second);
        out = it->second->entry;
        return true;
    }

    void Put(const AstcCacheKey& key, std::shared_ptr<const std::vector<std::uint8_t>> payload,
             std::uint32_t host_gl_fmt = 0x8058U, bool is_bc7 = false) {
        if (!payload || payload->empty() || payload->size() > kMaxSingleEntryBytes) return;
        const std::size_t sz = payload->size();
        std::lock_guard lk(mu_);
        if (max_bytes_ < sz) return;
        if (auto it = map_.find(key); it != map_.end()) {
            // Do not downgrade an existing compact BC7 entry back to RGBA8.
            if (it->second->entry.is_bc7 && !is_bc7) return;
            current_bytes_ -= it->second->bytes;
            it->second->entry = AstcCachedEntry{std::move(payload), host_gl_fmt, is_bc7};
            it->second->bytes = sz;
            current_bytes_ += sz;
            lru_.splice(lru_.begin(), lru_, it->second);
            EvictLocked(0);
            return;
        }
        EvictLocked(sz);
        lru_.push_front(Node{key, sz, AstcCachedEntry{std::move(payload), host_gl_fmt, is_bc7}});
        map_.emplace(key, lru_.begin());
        current_bytes_ += sz;
    }

private:
    struct Node {
        AstcCacheKey key;
        std::size_t bytes = 0;
        AstcCachedEntry entry;
    };

    void EvictLocked(std::size_t incoming) noexcept {
        while (!lru_.empty() && current_bytes_ + incoming > max_bytes_) {
            current_bytes_ -= lru_.back().bytes;
            map_.erase(lru_.back().key);
            lru_.pop_back();
        }
    }

    mutable std::mutex mu_;
    std::size_t max_bytes_ = kDefaultMaxBytes;
    std::size_t current_bytes_ = 0;
    std::list<Node> lru_;
    std::unordered_map<AstcCacheKey, std::list<Node>::iterator, AstcCacheKeyHash> map_;
};

class AstcRowWorkerPool {
public:
    static constexpr std::size_t kMaxWorkers = 4;

    AstcRowWorkerPool() = default;
    ~AstcRowWorkerPool() { Shutdown(); }

    AstcRowWorkerPool(const AstcRowWorkerPool&) = delete;
    AstcRowWorkerPool& operator=(const AstcRowWorkerPool&) = delete;

    template <typename RowRangeFn>
    void ParallelForRows(std::size_t total_rows, std::size_t chunk_rows, RowRangeFn&& fn) {
        std::lock_guard dispatch_lk(dispatch_mu_);
        EnsureStartedLocked();
        if (workers_.empty() || total_rows <= chunk_rows) {
            fn(0, total_rows);
            return;
        }
        std::function<void(std::size_t, std::size_t)> job = [&](std::size_t r0, std::size_t r1) { fn(r0, r1); };
        {
            std::lock_guard lk(mu_);
            job_fn_ = &job;
            job_total_rows_ = total_rows;
            job_chunk_rows_ = std::max<std::size_t>(1, chunk_rows);
            job_next_row_.store(0, std::memory_order_relaxed);
            active_workers_ = workers_.size();
            ++job_epoch_;
        }
        cv_work_.notify_all();
        RunJobLoop(job, total_rows, std::max<std::size_t>(1, chunk_rows));
        std::unique_lock lk(mu_);
        cv_done_.wait(lk, [this]() { return active_workers_ == 0; });
        job_fn_ = nullptr;
    }

    void Shutdown() noexcept {
        std::lock_guard dispatch_lk(dispatch_mu_);
        {
            std::lock_guard lk(mu_);
            if (workers_.empty()) return;
            stopping_ = true;
        }
        cv_work_.notify_all();
        for (auto& w : workers_) {
            if (w.joinable()) w.join();
        }
        workers_.clear();
        std::lock_guard lk(mu_);
        stopping_ = false;
        job_epoch_ = 0;
        active_workers_ = 0;
        job_fn_ = nullptr;
    }

private:
    void EnsureStartedLocked() {
        if (!workers_.empty()) return;
        const unsigned hw = std::thread::hardware_concurrency();
        const std::size_t count = std::clamp<std::size_t>(hw / 2U, 2U, kMaxWorkers);
        std::uint64_t init_epoch = 0;
        {
            std::lock_guard lk(mu_);
            stopping_ = false;
            init_epoch = job_epoch_;
        }
        workers_.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            workers_.emplace_back([this, init_epoch]() { WorkerMain(init_epoch); });
        }
    }

    void RunJobLoop(const std::function<void(std::size_t, std::size_t)>& fn,
                    std::size_t total_rows, std::size_t chunk_rows) {
        while (true) {
            const std::size_t r0 = job_next_row_.fetch_add(chunk_rows, std::memory_order_relaxed);
            if (r0 >= total_rows) break;
            fn(r0, std::min<std::size_t>(r0 + chunk_rows, total_rows));
        }
    }

    void WorkerMain(std::uint64_t seen_epoch) {
#ifdef _WIN32
        (void)::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
#endif
        while (true) {
            const std::function<void(std::size_t, std::size_t)>* fn = nullptr;
            std::size_t total = 0, chunk = 1;
            {
                std::unique_lock lk(mu_);
                cv_work_.wait(lk, [this, seen_epoch]() { return stopping_ || job_epoch_ != seen_epoch; });
                if (stopping_) return;
                seen_epoch = job_epoch_;
                fn = job_fn_;
                total = job_total_rows_;
                chunk = job_chunk_rows_;
            }
            if (fn) RunJobLoop(*fn, total, chunk);
            {
                std::lock_guard lk(mu_);
                if (--active_workers_ == 0) cv_done_.notify_one();
            }
        }
    }

    std::mutex dispatch_mu_;
    std::mutex mu_;
    std::condition_variable cv_work_;
    std::condition_variable cv_done_;
    bool stopping_ = false;
    std::uint64_t job_epoch_ = 0;
    std::size_t active_workers_ = 0;
    std::size_t job_total_rows_ = 0;
    std::size_t job_chunk_rows_ = 1;
    std::atomic<std::size_t> job_next_row_{0};
    const std::function<void(std::size_t, std::size_t)>* job_fn_ = nullptr;
    std::vector<std::thread> workers_;
};

struct AstcDecodeRuntime {
    // cache declared before disk_cache so reverse destruction joins disk_cache before cache dies.
    AstcRgbaLruCache cache;
    AstcDiskCache disk_cache;
    AstcRowWorkerPool pool;

    ~AstcDecodeRuntime() {
        disk_cache.Shutdown();
        pool.Shutdown();
        cache.Clear();
    }
};

inline AstcDecodeRuntime& GlobalAstcRuntime() {
    static AstcDecodeRuntime rt;
    return rt;
}

inline void SetAstcDiskCacheDir(const std::filesystem::path& dir) {
    auto& rt = GlobalAstcRuntime();
    rt.cache.SetMaxBytes(AstcRgbaLruCache::kDefaultMaxBytes);
    rt.disk_cache.SetCacheDir(dir);
}

inline void ClearAstcRgbaLruCache() noexcept {
    // Retain bounded BC7 entries across HUD while releasing bulky RGBA8 entries.
    GlobalAstcRuntime().cache.ClearRgbaOnly();
}

inline void TrimAstcLruCacheAfterHud() noexcept {
    GlobalAstcRuntime().cache.TrimAfterHud();
}

inline void ShutdownAstcDecodeRuntime() noexcept {
    auto& rt = GlobalAstcRuntime();
    rt.disk_cache.Shutdown();
    rt.pool.Shutdown();
}

} // namespace nemc::thunk::graphics::astc
