// SPDX-License-Identifier: Apache-2.0
// Private L3 SharedCodeCache creation, safe image registration, and persistence helpers.
// Compiled only on x86_64 when NEMC_HAS_SHARED_CODE_CACHE is enabled; preserves macOS Oaknut.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <thread>

#ifdef NEMC_HAS_SHARED_CODE_CACHE
#include <dynarmic/interface/A64/shared_code_cache.h>
#endif

namespace nemc::jit::detail {

inline std::size_t ComputeAutoSharedCacheWorkers(std::size_t capacity_bytes,
                                                 std::size_t region_size,
                                                 std::size_t hardware_threads) noexcept {
    const std::size_t region_slots = (region_size > 0U) ? (capacity_bytes / region_size) : 2U;
    const std::size_t max_workers_for_cap =
        (region_slots > 1U) ? (region_slots - 1U) : std::size_t{1};
    // Keep compact <=64 MiB caches at 3 workers so live/retired regions retain >=5 slots;
    // larger caches scale up to clamp(hw_threads >= 4 ? hw_threads - 2 : 2, 3, 8) workers.
    if (capacity_bytes <= 64U * 1024U * 1024U) {
        return std::min(std::size_t{3}, max_workers_for_cap);
    }
    const std::size_t desired = (hardware_threads >= 4U) ? (hardware_threads - 2U) : std::size_t{2};
    const std::size_t scaled = std::clamp<std::size_t>(desired, std::size_t{3}, std::size_t{8});
    return std::min(scaled, max_workers_for_cap);
}

#ifdef NEMC_HAS_SHARED_CODE_CACHE
inline std::size_t RoundDownPow2(std::size_t v) noexcept {
    std::size_t p = 1;
    while ((p << 1) != 0 && (p << 1) <= v) p <<= 1;
    return p;
}

inline std::shared_ptr<Dynarmic::A64::SharedCodeCache> CreateSharedCodeCache(
    const CpuBackendConfig& cfg) {
    if (!cfg.enable_shared_code_cache) return {};
    try {
        Dynarmic::A64::SharedCodeCacheConfig sc{};
        sc.capacity_bytes = std::clamp<std::size_t>(
            static_cast<std::size_t>(cfg.shared_code_cache_bytes),
            64U * 1024U * 1024U, 1024U * 1024U * 1024U);
        sc.region_size = std::clamp<std::size_t>(
            static_cast<std::size_t>(cfg.shared_region_bytes),
            8U * 1024U * 1024U, 32U * 1024U * 1024U);
        if (sc.region_size * 2U > sc.capacity_bytes) {
            sc.region_size = sc.capacity_bytes / 2U;
        }
        sc.max_pending_jobs = 32768U;
        const std::size_t max_workers_for_cap =
            std::max<std::size_t>(1U, (sc.capacity_bytes / sc.region_size) - 1U);
        sc.worker_count = (cfg.shared_worker_count > 0U)
            ? std::min(std::clamp<std::size_t>(cfg.shared_worker_count, 1U, 8U), max_workers_for_cap)
            : ComputeAutoSharedCacheWorkers(
                  sc.capacity_bytes, sc.region_size,
                  static_cast<std::size_t>(std::thread::hardware_concurrency()));
        const std::size_t req_blocks = std::clamp<std::size_t>(cfg.shared_max_blocks, 65536U, 4194304U);
        sc.max_blocks = RoundDownPow2(req_blocks);
        if (!cfg.jit_cache_dir.empty()) {
            const auto versioned_dir = ResolvePersistentCacheDir(cfg.jit_cache_dir);
            std::error_code ec;
            std::filesystem::create_directories(versioned_dir, ec);
            if (!ec) {
                sc.persistent_directory = versioned_dir;
                // Serialized .a64c files include source words, relocations, and block indices
                // (~1.25x raw code bytes), so 5/4 capacity (640 MiB on 512 MiB) preserves all
                // restorable regions on disk while MaxRestoreBytesLocked() keeps RAM <= 80%.
                sc.persistent_capacity_bytes = std::min<std::uint64_t>(
                    640ULL * 1024ULL * 1024ULL,
                    (static_cast<std::uint64_t>(sc.capacity_bytes) * 5ULL) / 4ULL);
            } else {
                log::Warn("JIT", "Failed to create --jit-cache directory: " + ec.message());
            }
        }
        auto cache = std::make_shared<Dynarmic::A64::SharedCodeCache>(sc);
        log::Info("JIT", "Enabled SharedCodeCache (capacity=" +
                             std::to_string(sc.capacity_bytes / (1024U * 1024U)) + " MiB, region=" +
                             std::to_string(sc.region_size / (1024U * 1024U)) + " MiB, slots=" +
                             std::to_string(sc.max_blocks) + ", workers=" +
                             std::to_string(sc.worker_count) +
                             (sc.persistent_directory.empty() ? ")"
                                                              : (", disk=" + HostPathToGenericUtf8(sc.persistent_directory) + ")")));
        return cache;
    } catch (const std::exception& e) {
        log::Warn("JIT", std::string("SharedCodeCache init failed (falling back to private JIT): ") + e.what());
        return {};
    }
}

inline void SetSharedCodeCacheLoadingPhase(
    const std::shared_ptr<Dynarmic::A64::SharedCodeCache>& cache, bool loading) noexcept {
    Dynarmic::A64::SharedCodeCache::SetGlobalLoadingPhase(loading);
    if (!cache) return;
    try {
        cache->SetLoadingPhase(loading);
    } catch (...) {}
}

inline void ShrinkSharedCodeCache(
    const std::shared_ptr<Dynarmic::A64::SharedCodeCache>& cache,
    std::size_t target_bytes) noexcept {
    if (!cache || target_bytes == 0U) return;
    try {
        cache->ShrinkCapacity(target_bytes);
        log::Info("JIT", "Requested post-HUD SharedCodeCache contraction to " +
                             std::to_string(target_bytes / (1024U * 1024U)) + " MiB");
    } catch (const std::exception& e) {
        log::Warn("JIT", std::string("SharedCodeCache::ShrinkCapacity skipped: ") + e.what());
    } catch (...) {}
}

inline void RegisterSharedCodeImage(const std::shared_ptr<Dynarmic::A64::SharedCodeCache>& cache,
                                    mem::FastmemArena* arena,
                                    const std::shared_ptr<std::atomic<bool>>& alive,
                                    std::string identity,
                                    GuestAddr base_va,
                                    std::size_t size) {
    if (!cache || !arena || !alive || identity.empty() || base_va == 0 || size == 0) return;
    try {
        cache->RegisterImage(
            std::move(identity), base_va, size,
            [arena, alive](std::uint64_t va) -> std::optional<std::uint32_t> {
                if (!alive->load(std::memory_order_acquire) || !arena->IsCommitted(va, 4)) {
                    return std::nullopt;
                }
                std::uint32_t insn = 0;
                std::memcpy(&insn, reinterpret_cast<const void*>(va), 4);
                return insn;
            },
            false);
    } catch (const std::exception& e) {
        log::Warn("JIT", std::string("SharedCodeCache::RegisterImage skipped: ") + e.what());
    }
}

inline void DisableSharedCodeCacheShutdownPersistence(
    const std::shared_ptr<Dynarmic::A64::SharedCodeCache>& cache) noexcept {
    if (!cache) return;
    cache->DisableShutdownPersistence();
}

inline void FlushOrDisableSharedCodeCachePersistence(
    const std::shared_ptr<Dynarmic::A64::SharedCodeCache>& cache,
    const std::filesystem::path& jit_cache_dir,
    bool& persistence_flushed,
    bool clean_shutdown) noexcept {
    if (!cache || jit_cache_dir.empty()) return;
    if (!clean_shutdown) {
        cache->DisableShutdownPersistence();
        persistence_flushed = true;
        return;
    }
    if (persistence_flushed) return;
    persistence_flushed = true;
    try { cache->FlushPersistence(); } catch (...) {}
}

inline SharedJitCacheStats ReadSharedCacheStats(
    const std::shared_ptr<Dynarmic::A64::SharedCodeCache>& cache) noexcept {
    SharedJitCacheStats out{};
    if (!cache) return out;
    out.enabled = true;
    const auto st = cache->GetStatistics();
    out.compiled_blocks = st.compiled_blocks;
    out.live_blocks = st.live_blocks;
    out.restored_blocks = st.restored_blocks;
    out.persisted_regions = st.persisted_regions;
    out.allocated_bytes = st.allocated_bytes;
    out.retired_bytes = st.retired_bytes;
    out.dropped_jobs = st.dropped_jobs;
    out.persistence_failures = st.persistence_failures;
    out.persistent_bytes = st.persistent_bytes;
    out.worker_count = cache->WorkerCount();
    out.loading_phase = cache->IsLoadingPhase();
    out.worker_thread_priority = cache->WorkerThreadPriority();
    return out;
}
#endif // NEMC_HAS_SHARED_CODE_CACHE

} // namespace nemc::jit::detail
