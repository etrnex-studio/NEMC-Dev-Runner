// SPDX-License-Identifier: Apache-2.0
// Startup-priority parallel pre-inflate pool for small DEFLATE APK assets (tiered + ZIP-offset order).
// All worker threads are joined deterministically on Stop() / destruction (zero detached threads).
#pragma once

#include "nemc/byob/apk_extractor.hpp"
#include "nemc/common/atomic_file.hpp"
#include "byob/zip/zip_reader.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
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

inline constexpr std::string_view kPgoManifestMagic = "# nemc_boot_assets_pgo v1";
inline constexpr std::string_view kPgoManifestFpPrefix = "# apk_fp=";
inline constexpr std::size_t kMaxPgoBootAssets = 2000U;
inline constexpr std::size_t kMaxPgoPrewarmEntryBytes = 2ULL * 1024 * 1024;

[[nodiscard]] inline bool IsSafePgoManifestPath(std::string_view p) noexcept {
    if (p.empty() || p.front() == '#' || p.front() == ' ' || p.back() == ' ') return false;
    for (const char c : p) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20U || uc == 0x7FU) return false;
    }
    return IsSafeZipRelativePath(p);
}

[[nodiscard]] inline std::string FormatApkFingerprintHex(std::uint64_t fp) {
    char buf[20]{};
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(fp));
    return std::string(buf);
}

[[nodiscard]] inline std::vector<std::string> LoadPgoBootManifest(
    const std::filesystem::path& path,
    std::uint64_t expected_fp,
    std::size_t max_entries = kMaxPgoBootAssets) {
    if (path.empty() || expected_fp == 0ULL || max_entries == 0U) return {};
    auto text_res = ReadFileText(path, 2ULL * 1024ULL * 1024ULL);
    if (!text_res) return {};

    const std::string& text = text_res.value();
    std::vector<std::string> out;
    std::unordered_set<std::string_view> seen;
    bool magic_ok = false;
    bool fp_ok = false;
    const std::string expected_fp_hex = FormatApkFingerprintHex(expected_fp);

    std::size_t pos = 0;
    while (pos < text.size() && out.size() < max_entries) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) nl = text.size();
        std::string_view line(text.data() + pos, nl - pos);
        pos = (nl < text.size()) ? (nl + 1U) : text.size();
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
            line.remove_suffix(1);
        }
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
            line.remove_prefix(1);
        }
        if (line.empty()) continue;
        if (!magic_ok) {
            if (line != kPgoManifestMagic) return {};
            magic_ok = true;
            continue;
        }
        if (!fp_ok) {
            if (!line.starts_with(kPgoManifestFpPrefix)) return {};
            if (line.substr(kPgoManifestFpPrefix.size()) != expected_fp_hex) return {};
            fp_ok = true;
            continue;
        }
        if (line.front() == '#') continue;
        if (line.starts_with("assets/")) line.remove_prefix(7);
        if (!IsSafePgoManifestPath(line)) continue;
        if (!seen.insert(line).second) continue;
        out.emplace_back(line);
    }
    return (magic_ok && fp_ok) ? out : std::vector<std::string>{};
}

[[nodiscard]] inline Result<std::size_t> SavePgoBootManifest(
    const std::filesystem::path& path,
    std::uint64_t apk_fp,
    const std::vector<std::string>& paths) {
    if (path.empty() || apk_fp == 0ULL) return Result<std::size_t>::Ok(0U);
    if (paths.empty()) return Result<std::size_t>::Ok(0U);

    std::string body;
    body.reserve(paths.size() * 48U + 64U);
    body.append(kPgoManifestMagic).push_back('\n');
    body.append(kPgoManifestFpPrefix).append(FormatApkFingerprintHex(apk_fp)).push_back('\n');
    std::size_t written = 0;
    for (const auto& p : paths) {
        if (written >= kMaxPgoBootAssets) break;
        if (!IsSafePgoManifestPath(p)) continue;
        body.append(p).push_back('\n');
        ++written;
    }
    if (written == 0U) return Result<std::size_t>::Ok(0U);
    if (auto wr = AtomicWriteFile(path, body); !wr) return Result<std::size_t>::Err(wr.error());
    return Result<std::size_t>::Ok(written);
}

class AssetPrewarmPool {
public:
    static constexpr std::size_t kDefaultMaxPrewarmBytes = 96ULL * 1024 * 1024;
    static constexpr std::size_t kDefaultMaxPrewarmEntryBytes = 256ULL * 1024;
    static constexpr std::size_t kMaxWorkerThreads = 3;

    static constexpr std::uint8_t kTierCriticalBoot = 0;
    static constexpr std::uint8_t kTierWorldDefs = 1;
    static constexpr std::uint8_t kTierVanillaSecondary = 2;
    static constexpr std::uint8_t kTierBulk = 3;

    AssetPrewarmPool() = default;
    ~AssetPrewarmPool() { Stop(); }

    AssetPrewarmPool(const AssetPrewarmPool&) = delete;
    AssetPrewarmPool& operator=(const AssetPrewarmPool&) = delete;

    [[nodiscard]] static bool IsPrewarmCandidate(std::uint16_t compression_method,
                                                 std::uint64_t uncompressed_size,
                                                 std::size_t max_entry_bytes = kDefaultMaxPrewarmEntryBytes) noexcept {
        return compression_method == 8 && uncompressed_size > 0 && uncompressed_size <= max_entry_bytes;
    }

    // Classifies an APK asset path into startup-priority tiers while remaining zero-alloc.
    [[nodiscard]] static std::uint8_t ClassifyPriority(std::string_view raw_path) noexcept {
        while (!raw_path.empty() && (raw_path.front() == '/' || raw_path.front() == '\\')) {
            raw_path.remove_prefix(1);
        }
        while (raw_path.starts_with("assets/")) {
            raw_path.remove_prefix(7);
        }
        if (raw_path.empty()) return kTierBulk;

        // Tier 0: Critical boot UI, fonts, UI textures, Python scripts/bytecode, and materials.
        if (raw_path.starts_with("resource_packs/vanilla/ui/") ||
            raw_path.starts_with("resource_packs/vanilla/font/") ||
            raw_path.starts_with("resource_packs/vanilla/textures/ui/") ||
            raw_path.starts_with("scripts/") ||
            raw_path.starts_with("materials/") ||
            raw_path.find("/materials/") != std::string_view::npos ||
            raw_path.ends_with(".pyc") ||
            raw_path.ends_with(".fontdata") ||
            raw_path.ends_with(".material")) {
            return kTierCriticalBoot;
        }
        if (raw_path.starts_with("resource_packs/") &&
            (raw_path.find("/ui/") != std::string_view::npos ||
             raw_path.find("/font/") != std::string_view::npos ||
             raw_path.find("/textures/ui/") != std::string_view::npos)) {
            return kTierCriticalBoot;
        }

        // Tier 1: Critical world-open definitions, behavior packs, and JSON descriptors.
        if (raw_path.starts_with("definitions/") ||
            raw_path.find("/definitions/") != std::string_view::npos ||
            raw_path.starts_with("behavior_packs/") ||
            raw_path.ends_with(".json")) {
            return kTierWorldDefs;
        }

        // Tier 2: Remaining vanilla resource pack, shaders, and renderer metadata.
        if (raw_path.starts_with("resource_packs/vanilla/") ||
            raw_path.starts_with("shaders/") ||
            raw_path.starts_with("renderer/")) {
            return kTierVanillaSecondary;
        }

        return kTierBulk;
    }

    template <typename EntryMap, typename InflateFn>
    void Start(const EntryMap& entries,
               std::size_t max_entry_bytes,
               std::size_t max_total_bytes,
               std::size_t requested_threads,
               InflateFn inflate_and_cache,
               const std::vector<std::string>* pgo_boot_paths = nullptr,
               std::size_t pgo_max_entry_bytes = kMaxPgoPrewarmEntryBytes) {
        std::lock_guard lk(lifecycle_mu_);
        if (running_) return;

        struct PrioritizedEntry {
            const ZipEntryInfo* entry = nullptr;
            std::uint8_t tier = kTierBulk + 1U; // 0 = PGO boot trajectory, 1..4 = static heuristic tiers
            std::uint8_t wave = 0U;             // Staged boot waves within PGO Tier 0
        };

        std::unordered_map<std::string_view, std::uint16_t> pgo_rank;
        if (pgo_boot_paths && !pgo_boot_paths->empty()) {
            pgo_rank.reserve(pgo_boot_paths->size());
            std::uint16_t rank = 0;
            for (const auto& p : *pgo_boot_paths) {
                if (rank >= kMaxPgoBootAssets) break;
                pgo_rank.emplace(std::string_view(p), rank++);
            }
        }

        const std::size_t static_entry_cap = std::min<std::size_t>(max_entry_bytes, kDefaultMaxPrewarmEntryBytes);
        const std::size_t pgo_entry_cap = std::min<std::size_t>(max_entry_bytes, pgo_max_entry_bytes);
        queue_.clear();
        pgo_queued_count_.store(0, std::memory_order_relaxed);
        std::vector<PrioritizedEntry> candidates;
        candidates.reserve(entries.size() / 4 + 16);
        for (const auto& [rel, info] : entries) {
            if (!pgo_rank.empty()) {
                if (auto it = pgo_rank.find(std::string_view(rel)); it != pgo_rank.end()) {
                    if (IsPrewarmCandidate(info.compression_method, info.uncompressed_size, pgo_entry_cap)) {
                        const std::uint8_t wave = (it->second < 256U) ? 0U : ((it->second < 768U) ? 1U : 2U);
                        candidates.push_back(PrioritizedEntry{&info, 0U, wave});
                    }
                    continue;
                }
            }
            if (!IsPrewarmCandidate(info.compression_method, info.uncompressed_size, static_entry_cap)) continue;
            candidates.push_back(PrioritizedEntry{
                &info, static_cast<std::uint8_t>(ClassifyPriority(rel) + 1U), 0U});
        }
        if (candidates.empty()) return;

        // Sort by effective tier (0 = PGO, 1..4 = static), then boot wave, then ascending ZIP-offset locality.
        std::sort(candidates.begin(), candidates.end(), [](const PrioritizedEntry& a,
                                                           const PrioritizedEntry& b) noexcept {
            if (a.tier != b.tier) return a.tier < b.tier;
            if (a.wave != b.wave) return a.wave < b.wave;
            return a.entry->local_header_offset < b.entry->local_header_offset;
        });

        std::size_t budget_acc = 0;
        std::size_t pgo_queued = 0;
        for (const auto& item : candidates) {
            if (budget_acc + item.entry->uncompressed_size > max_total_bytes) continue;
            queue_.push_back(item.entry);
            budget_acc += static_cast<std::size_t>(item.entry->uncompressed_size);
            if (item.tier == 0U) ++pgo_queued;
        }
        pgo_queued_count_.store(pgo_queued, std::memory_order_relaxed);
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
    [[nodiscard]] std::size_t PgoQueuedCount() const noexcept {
        return pgo_queued_count_.load(std::memory_order_relaxed);
    }

private:
    std::mutex lifecycle_mu_;
    bool running_ = false;
    std::atomic<bool> stop_requested_{false};
    std::atomic<std::size_t> next_index_{0};
    std::atomic<std::uint64_t> inflated_count_{0};
    std::atomic<std::uint64_t> inflated_bytes_{0};
    std::atomic<std::size_t> pgo_queued_count_{0};
    std::vector<const ZipEntryInfo*> queue_;
    std::vector<std::thread> workers_;
};

} // namespace nemc::byob::detail
