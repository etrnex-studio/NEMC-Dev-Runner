// SPDX-License-Identifier: Apache-2.0
// Private L3 generic PGO hot-PC manifest manager and post-HUD idle-drip coordinator (J-B1b).
// Maps runtime LocationDescriptors to ASLR-independent image RVAs and drips post-HUD Superblocks.
#pragma once

#include "nemc/common/log.hpp"
#include "nemc/jit/cpu_backend.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <span>
#include <string>
#include <tuple>
#include <vector>

#ifdef NEMC_HAS_DYNARMIC
#include <dynarmic/interface/A64/a64.h>
#endif

namespace nemc::jit {

class DirectHotPrewarmState {
public:
    static constexpr const char* kManifestFileName = "direct_hot_pcs.bin";
    static constexpr std::uint64_t kPcMask56 = 0x00FF'FFFF'FFFF'FFFFULL;

    void Reset() {
        std::lock_guard<std::mutex> lk(mu_);
        images_.clear();
        loaded_entries_.clear();
        harvested_entries_.clear();
        rebased_locations_.clear();
        fingerprint_ = 0;
        manifest_loaded_ = false;
        manifest_saved_ = false;
        loaded_count_.store(0U, std::memory_order_release);
        saved_count_.store(0U, std::memory_order_release);
        total_rebased_.store(0U, std::memory_order_release);
        harvested_post_hud_.store(0U, std::memory_order_release);
        harvested_prewarmed_.store(0U, std::memory_order_release);
        harvested_clears_.store(0U, std::memory_order_release);
        harvested_burst_fast_.store(0U, std::memory_order_release);
        harvested_burst_promoted_.store(0U, std::memory_order_release);
    }

    void RegisterCodeImage(std::string identity, GuestAddr base_va, std::size_t size) {
        if (identity.empty() || base_va == 0 || size == 0) return;
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& img : images_) {
            if (img.identity == identity && img.base_va == base_va && img.size == size) return;
        }
        images_.push_back(CodeImageDescriptor{std::move(identity), base_va, size});
        std::sort(images_.begin(), images_.end(), [](const CodeImageDescriptor& a, const CodeImageDescriptor& b) {
            return std::tie(a.identity, a.size, a.base_va) < std::tie(b.identity, b.size, b.base_va);
        });
        fingerprint_ = ComputeCodeImageFingerprint(images_);
    }

    std::size_t LoadManifest(const std::filesystem::path& jit_cache_dir) {
        if (jit_cache_dir.empty()) return 0U;
        std::lock_guard<std::mutex> lk(mu_);
        if (manifest_loaded_ || fingerprint_ == 0ULL || images_.empty()) return rebased_locations_.size();
        const auto dir = ResolvePersistentCacheDir(jit_cache_dir);
        auto entries = LoadDirectHotManifest(dir / kManifestFileName, fingerprint_);
        manifest_loaded_ = true;
        loaded_entries_ = std::move(entries);
        rebased_locations_.clear();
        rebased_locations_.reserve(loaded_entries_.size());
        for (const auto& e : loaded_entries_) {
            if (e.image_index >= images_.size()) continue;
            const auto& img = images_[e.image_index];
            if ((e.rva_offset & 3ULL) != 0ULL || e.rva_offset + 4ULL > img.size) continue;
            const std::uint64_t pc = img.base_va + e.rva_offset;
            const std::uint64_t flags = static_cast<std::uint64_t>(e.flags_hi & 0xFDU) << 56;
            rebased_locations_.push_back((pc & kPcMask56) | flags);
        }
        loaded_count_.store(loaded_entries_.size(), std::memory_order_release);
        total_rebased_.store(rebased_locations_.size(), std::memory_order_release);
        if (!rebased_locations_.empty()) {
            log::Info("JIT", "Loaded PGO hot-PC manifest (" + std::to_string(rebased_locations_.size()) +
                                 " entries queued for post-HUD idle-drip)");
        }
        return rebased_locations_.size();
    }

    void MergeHarvestedEntries(std::span<const std::pair<std::uint64_t, std::uint32_t>> raw) {
        if (raw.empty()) return;
        std::lock_guard<std::mutex> lk(mu_);
        if (images_.empty()) return;
        harvested_entries_.reserve(harvested_entries_.size() + raw.size());
        for (const auto& [loc, hits] : raw) {
            const std::uint64_t pc = loc & kPcMask56;
            if ((pc & 3ULL) != 0ULL) continue;
            const std::uint16_t flags_hi = static_cast<std::uint16_t>((loc >> 56) & 0xFDU);
            for (std::size_t idx = 0; idx < images_.size(); ++idx) {
                const auto& img = images_[idx];
                if (pc >= img.base_va && (pc - img.base_va) + 4ULL <= img.size) {
                    harvested_entries_.push_back(DirectHotPcEntry{
                        .rva_offset = pc - img.base_va,
                        .hit_count = std::max<std::uint32_t>(hits, 1U),
                        .image_index = static_cast<std::uint16_t>(idx),
                        .flags_hi = flags_hi,
                    });
                    break;
                }
            }
        }
        CompactHarvestedEntriesLocked();
    }

    [[nodiscard]] std::size_t HarvestedEntryCount() const noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return harvested_entries_.size();
    }

    [[nodiscard]] std::vector<DirectHotPcEntry> SnapshotHarvestedEntries() const {
        std::lock_guard<std::mutex> lk(mu_);
        return harvested_entries_;
    }

#if defined(NEMC_HAS_DYNARMIC) && defined(NEMC_HAS_SHARED_CODE_CACHE)
    void HarvestFromJit(const Dynarmic::A64::Jit& jit, bool accumulate_retired_stats = false) {
        if (accumulate_retired_stats) {
            const auto st = jit.GetDirectTierStats();
            harvested_post_hud_.fetch_add(st.post_hud_compiled_blocks, std::memory_order_relaxed);
            harvested_prewarmed_.fetch_add(st.prewarmed_blocks, std::memory_order_relaxed);
            harvested_clears_.fetch_add(st.full_clears, std::memory_order_relaxed);
            harvested_burst_fast_.fetch_add(st.burst_fast_blocks, std::memory_order_relaxed);
            harvested_burst_promoted_.fetch_add(st.burst_promoted_blocks, std::memory_order_relaxed);
        }
        const auto raw = jit.SnapshotHotLocations();
        MergeHarvestedEntries(raw);
    }

    std::size_t DrainSlice(Dynarmic::A64::Jit& jit,
                           std::atomic<std::size_t>& cursor,
                           std::uint64_t budget_us) const {
        if (budget_us == 0ULL) return 0U;
        const std::size_t total = total_rebased_.load(std::memory_order_acquire);
        const std::size_t cur = cursor.load(std::memory_order_acquire);
        if (cur >= total) return 0U;
        // Cap background prewarm and post-HUD idle-drip at 50% of Direct-IR code_cache_bytes
        // so live UI & gameplay never overflow the code cache into a full ClearCache().
        const auto before_stats = jit.GetCacheStatistics();
        if (before_stats.cache_capacity_bytes > 0U &&
            before_stats.cache_used_bytes * 2U >= before_stats.cache_capacity_bytes) {
            cursor.store(total, std::memory_order_release);
            return 0U;
        }
        std::vector<std::uint64_t> batch;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (cur >= rebased_locations_.size()) {
                cursor.store(rebased_locations_.size(), std::memory_order_release);
                return 0U;
            }
            const std::size_t count = std::min<std::size_t>(256U, rebased_locations_.size() - cur);
            batch.assign(rebased_locations_.begin() + static_cast<std::ptrdiff_t>(cur),
                         rebased_locations_.begin() + static_cast<std::ptrdiff_t>(cur + count));
        }
        const std::size_t consumed = jit.PrewarmHotBlocks(batch, budget_us);
        const auto after_stats = jit.GetCacheStatistics();
        if (after_stats.cache_capacity_bytes > 0U &&
            after_stats.cache_used_bytes * 2U >= after_stats.cache_capacity_bytes) {
            cursor.store(total, std::memory_order_release);
        } else {
            cursor.store(cur + consumed, std::memory_order_release);
        }
        return consumed;
    }
#endif

    std::size_t FlushManifest(const std::filesystem::path& jit_cache_dir) {
        if (jit_cache_dir.empty()) return 0U;
        std::lock_guard<std::mutex> lk(mu_);
        if (manifest_saved_ || fingerprint_ == 0ULL || images_.empty()) return 0U;
        std::vector<DirectHotPcEntry> combined;
        combined.reserve(loaded_entries_.size() + harvested_entries_.size());
        // Carry over prior manifest entries with decayed weight so un-drained or prewarmed
        // warm-session blocks are never wiped out; freshly proven hot blocks still rank above them.
        const std::uint32_t carry_cap = (harvested_entries_.size() < 256U) ? UINT32_MAX : 64U;
        for (auto e : loaded_entries_) {
            const std::uint32_t decayed = (harvested_entries_.size() < 256U)
                ? std::max<std::uint32_t>(e.hit_count / 2U, 1U)
                : std::min<std::uint32_t>(std::max<std::uint32_t>(e.hit_count / 4U, 1U), carry_cap);
            e.hit_count = decayed;
            combined.push_back(e);
        }
        combined.insert(combined.end(), harvested_entries_.begin(), harvested_entries_.end());
        if (combined.empty()) return 0U;
        manifest_saved_ = true;
        const auto dir = ResolvePersistentCacheDir(jit_cache_dir);
        auto res = SaveDirectHotManifest(dir / kManifestFileName, fingerprint_, std::move(combined));
        if (!res) {
            log::Warn("JIT", "Failed to persist direct_hot_pcs.bin: " + res.error());
            return 0U;
        }
        saved_count_.store(res.value(), std::memory_order_release);
        log::Info("JIT", "Persisted PGO hot-PC manifest (" + std::to_string(res.value()) + " entries)");
        return res.value();
    }

    [[nodiscard]] bool HasPendingLocations(std::size_t cursor) const noexcept {
        return cursor < total_rebased_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::size_t TotalRebasedCount() const noexcept {
        return total_rebased_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::size_t LoadedCount() const noexcept {
        return loaded_count_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::size_t SavedCount() const noexcept {
        return saved_count_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::uint64_t HarvestedPostHudCompiled() const noexcept {
        return harvested_post_hud_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t HarvestedPrewarmed() const noexcept {
        return harvested_prewarmed_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t HarvestedClears() const noexcept {
        return harvested_clears_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t HarvestedBurstFast() const noexcept {
        return harvested_burst_fast_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t HarvestedBurstPromoted() const noexcept {
        return harvested_burst_promoted_.load(std::memory_order_relaxed);
    }

private:
    void CompactHarvestedEntriesLocked() {
        if (harvested_entries_.empty()) return;
        std::sort(harvested_entries_.begin(), harvested_entries_.end(),
                  [](const DirectHotPcEntry& a, const DirectHotPcEntry& b) {
                      return std::tie(a.image_index, a.rva_offset, a.flags_hi) <
                             std::tie(b.image_index, b.rva_offset, b.flags_hi);
                  });
        std::size_t write = 0U;
        for (const auto& entry : harvested_entries_) {
            if (write > 0U &&
                harvested_entries_[write - 1U].image_index == entry.image_index &&
                harvested_entries_[write - 1U].rva_offset == entry.rva_offset &&
                harvested_entries_[write - 1U].flags_hi == entry.flags_hi) {
                harvested_entries_[write - 1U].hit_count =
                    std::max(harvested_entries_[write - 1U].hit_count, entry.hit_count);
            } else {
                harvested_entries_[write++] = entry;
            }
        }
        harvested_entries_.resize(write);
        if (harvested_entries_.size() > kMaxDirectHotPcEntries) {
            std::nth_element(
                harvested_entries_.begin(),
                harvested_entries_.begin() + static_cast<std::ptrdiff_t>(kMaxDirectHotPcEntries),
                harvested_entries_.end(),
                [](const DirectHotPcEntry& a, const DirectHotPcEntry& b) {
                    if (a.hit_count != b.hit_count) return a.hit_count > b.hit_count;
                    return std::tie(a.image_index, a.rva_offset, a.flags_hi) <
                           std::tie(b.image_index, b.rva_offset, b.flags_hi);
                });
            harvested_entries_.resize(kMaxDirectHotPcEntries);
        }
        if (harvested_entries_.capacity() > kMaxDirectHotPcEntries * 2U) {
            harvested_entries_.shrink_to_fit();
        }
    }

    mutable std::mutex mu_;
    std::vector<CodeImageDescriptor> images_;
    std::vector<DirectHotPcEntry> loaded_entries_;
    std::vector<DirectHotPcEntry> harvested_entries_;
    std::vector<std::uint64_t> rebased_locations_;
    std::uint64_t fingerprint_ = 0;
    bool manifest_loaded_ = false;
    bool manifest_saved_ = false;
    std::atomic<std::size_t> loaded_count_{0};
    std::atomic<std::size_t> saved_count_{0};
    std::atomic<std::size_t> total_rebased_{0};
    std::atomic<std::uint64_t> harvested_post_hud_{0};
    std::atomic<std::uint64_t> harvested_prewarmed_{0};
    std::atomic<std::uint64_t> harvested_clears_{0};
    std::atomic<std::uint64_t> harvested_burst_fast_{0};
    std::atomic<std::uint64_t> harvested_burst_promoted_{0};
};

} // namespace nemc::jit
