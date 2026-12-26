// SPDX-License-Identifier: Apache-2.0
// Bounded background parallel pre-inflate pool for small DEFLATE APK assets (generic size/LRU policy).
// All worker threads are joined deterministically on Stop() / destruction (zero detached threads).
#pragma once

#include "nemc/byob/apk_extractor.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace nemc::byob::detail {

class AssetPrewarmPool {
public:
    static constexpr std::size_t kDefaultMaxPrewarmBytes = 64ULL * 1024 * 1024;
    static constexpr std::size_t kDefaultMaxPrewarmEntryBytes = 256ULL * 1024;
    static constexpr std::size_t kMaxWorkerThreads = 3;

    AssetPrewarmPool() = default;
    ~AssetPrewarmPool() { Stop(); }

    AssetPrewarmPool(const AssetPrewarmPool&) = delete;
    AssetPrewarmPool& operator=(const AssetPrewarmPool&) = delete;

    [[nodiscard]] static bool IsPrewarmCandidate(std::uint16_t compression_method,
                                                 std::uint64_t uncompressed_size,
                                                 std::size_t max_entry_bytes = kDefaultMaxPrewarmEntryBytes) noexcept {
        return compression_method == 8 && uncompressed_size > 0 && uncompressed_size <= max_entry_bytes;
    }

    template <typename EntryMap, typename InflateFn>
    void Start(const EntryMap& entries,
               std::size_t max_entry_bytes,
               std::size_t max_total_bytes,
               std::size_t requested_threads,
               InflateFn inflate_and_cache) {
        std::lock_guard lk(lifecycle_mu_);
        if (running_) return;

        const std::size_t prewarm_entry_cap = std::min<std::size_t>(max_entry_bytes, kDefaultMaxPrewarmEntryBytes);
        queue_.clear();
        std::vector<const ZipEntryInfo*> candidates;
        candidates.reserve(entries.size() / 4 + 16);
        for (const auto& [rel, info] : entries) {
            (void)rel;
            if (!IsPrewarmCandidate(info.compression_method, info.uncompressed_size, prewarm_entry_cap)) continue;
            candidates.push_back(&info);
        }
        if (candidates.empty()) return;

        // Sort by ZIP offset ascending so mmap page faults stream sequentially forward.
        std::sort(candidates.begin(), candidates.end(), [](const ZipEntryInfo* a, const ZipEntryInfo* b) noexcept {
            return a->local_header_offset < b->local_header_offset;
        });

        std::size_t budget_acc = 0;
        for (const ZipEntryInfo* e : candidates) {
            if (budget_acc + e->uncompressed_size > max_total_bytes) continue;
            queue_.push_back(e);
            budget_acc += static_cast<std::size_t>(e->uncompressed_size);
        }
        if (queue_.empty()) return;

        std::size_t n_threads = requested_threads;
        if (n_threads == 0) {
            const unsigned hw = std::thread::hardware_concurrency();
            const std::size_t min_workers = (hw >= 4U) ? 2U : 1U;
            n_threads = std::clamp<std::size_t>(hw / 4U, min_workers, kMaxWorkerThreads);
        }
        n_threads = std::min<std::size_t>({n_threads, kMaxWorkerThreads, queue_.size()});
        if (n_threads == 0) return;

        stop_requested_.store(false, std::memory_order_release);
        next_index_.store(0, std::memory_order_relaxed);
        inflated_count_.store(0, std::memory_order_relaxed);
        inflated_bytes_.store(0, std::memory_order_relaxed);
        running_ = true;

        workers_.reserve(n_threads);
        for (std::size_t t = 0; t < n_threads; ++t) {
            workers_.emplace_back([this, inflate_and_cache]() {
#ifdef _WIN32
                (void)::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
#endif
                while (!stop_requested_.load(std::memory_order_acquire)) {
                    const std::size_t idx = next_index_.fetch_add(1, std::memory_order_relaxed);
                    if (idx >= queue_.size()) break;
                    const ZipEntryInfo* entry = queue_[idx];
                    if (inflate_and_cache(*entry)) {
                        inflated_count_.fetch_add(1, std::memory_order_relaxed);
                        inflated_bytes_.fetch_add(entry->uncompressed_size, std::memory_order_relaxed);
                    }
                }
            });
        }
    }

    void Stop() noexcept {
        std::lock_guard lk(lifecycle_mu_);
        stop_requested_.store(true, std::memory_order_release);
        for (auto& w : workers_) {
            if (w.joinable()) w.join();
        }
        workers_.clear();
        queue_.clear();
        running_ = false;
    }

    [[nodiscard]] std::uint64_t InflatedCount() const noexcept {
        return inflated_count_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t InflatedBytes() const noexcept {
        return inflated_bytes_.load(std::memory_order_relaxed);
    }

private:
    std::mutex lifecycle_mu_;
    bool running_ = false;
    std::atomic<bool> stop_requested_{false};
    std::atomic<std::size_t> next_index_{0};
    std::atomic<std::uint64_t> inflated_count_{0};
    std::atomic<std::uint64_t> inflated_bytes_{0};
    std::vector<const ZipEntryInfo*> queue_;
    std::vector<std::thread> workers_;
};

} // namespace nemc::byob::detail
