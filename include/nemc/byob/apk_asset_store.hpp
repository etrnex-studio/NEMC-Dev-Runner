// SPDX-License-Identifier: Apache-2.0
// On-demand ZIP/ZIP64 APK assets/ store implementing nemc::IAssetProvider without disk extraction.
#pragma once

#include "nemc/byob/apk_extractor.hpp"
#include "nemc/common/asset_provider.hpp"
#include "nemc/common/types.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace nemc::byob {

namespace detail {
class AssetLruCache;
class AssetPrewarmPool;
} // namespace detail

struct TransparentStringHash {
    using is_transparent = void;
    [[nodiscard]] std::size_t operator()(std::string_view sv) const noexcept {
        return std::hash<std::string_view>{}(sv);
    }
};

struct TransparentStringEqual {
    using is_transparent = void;
    [[nodiscard]] bool operator()(std::string_view a, std::string_view b) const noexcept {
        return a == b;
    }
};

class ApkAssetStore final : public IAssetProvider {
public:
    ApkAssetStore();
    ~ApkAssetStore() override;

    ApkAssetStore(const ApkAssetStore&) = delete;
    ApkAssetStore& operator=(const ApkAssetStore&) = delete;

    // Scans the APK ZIP/ZIP64 Central Directory and indexes all `assets/` entries in memory.
    [[nodiscard]] Result<void> Open(const std::filesystem::path& apk_path);
    // Indexes `assets/` from a pre-parsed ApkZipIndex without re-parsing the ZIP Central Directory.
    [[nodiscard]] Result<void> Open(ApkZipIndex&& zip_index, bool auto_prewarm = true);
    [[nodiscard]] Result<void> Open(const ApkZipIndex& zip_index, bool auto_prewarm = true);
    void Close() noexcept;

    // Returns startup prewarm priority tier (0 = highest boot/UI/scripts, 3 = bulk background).
    [[nodiscard]] static std::uint8_t ClassifyPrewarmPriority(std::string_view asset_path) noexcept;

    [[nodiscard]] bool HasAsset(std::string_view relative_path) const override;
    [[nodiscard]] std::optional<std::uint64_t> GetAssetSize(std::string_view relative_path) const override;
    [[nodiscard]] Result<std::vector<std::uint8_t>> ReadAsset(std::string_view relative_path) const override;
    [[nodiscard]] Result<std::shared_ptr<const std::vector<std::uint8_t>>> ReadAssetShared(
        std::string_view relative_path) const override;
    [[nodiscard]] std::vector<std::string> ListDirectory(std::string_view relative_dir) const override;

    void SetSilentAudio(bool enabled) noexcept;
    [[nodiscard]] bool silent_audio() const noexcept { return silent_audio_.load(std::memory_order_acquire); }
    [[nodiscard]] std::uint64_t silent_audio_overrides() const noexcept { return silent_audio_overrides_.load(std::memory_order_relaxed); }
    static constexpr std::size_t kPostHudCacheMaxBytes = 64ULL * 1024 * 1024;
    static constexpr std::size_t kMaxPgoBootAssets = 2000U;
    static constexpr std::size_t kMaxPgoPrewarmEntryBytes = 2ULL * 1024 * 1024;

    void SetPgoManifestPath(const std::filesystem::path& manifest_path);
    void StopPgoRecording() noexcept;
    [[nodiscard]] Result<std::size_t> SavePgoManifest() const;
    [[nodiscard]] std::uint64_t apk_fingerprint() const noexcept { return apk_fingerprint_; }
    [[nodiscard]] std::size_t pgo_loaded_count() const noexcept { return pgo_loaded_count_; }
    [[nodiscard]] std::size_t pgo_recorded_count() const noexcept;
    [[nodiscard]] std::size_t pgo_queued_count() const noexcept;
    [[nodiscard]] bool pgo_saved_at_hud() const noexcept { return pgo_saved_at_hud_.load(std::memory_order_acquire); }
    [[nodiscard]] const std::filesystem::path& pgo_manifest_path() const noexcept { return pgo_manifest_path_; }

    void StartBackgroundPrewarm(std::size_t max_threads = 0);
    void StopBackgroundPrewarm() noexcept;
    void ShrinkCacheTo(std::size_t max_bytes) noexcept;
    void TrimAfterHud() noexcept;
    void ReleaseMappedView() noexcept;
    [[nodiscard]] std::uint64_t prewarm_inflated_count() const noexcept;
    [[nodiscard]] std::uint64_t cache_hits() const noexcept;
    [[nodiscard]] std::uint64_t cache_misses() const noexcept;
    [[nodiscard]] std::size_t cache_bytes() const noexcept;
    [[nodiscard]] std::size_t cache_max_bytes() const noexcept;
    [[nodiscard]] bool is_mapped() const noexcept { return mapped_active_.load(std::memory_order_acquire); }

    [[nodiscard]] bool is_open() const noexcept { return is_open_; }
    [[nodiscard]] const std::filesystem::path& apk_path() const noexcept { return apk_path_; }
    [[nodiscard]] std::size_t asset_count() const noexcept { return entries_.size(); }
    [[nodiscard]] std::uint64_t total_asset_bytes() const noexcept { return total_asset_bytes_; }

private:
    using EntryMap = std::unordered_map<std::string, ZipEntryInfo, TransparentStringHash, TransparentStringEqual>;
    using DirMap = std::unordered_map<std::string, std::vector<std::string>, TransparentStringHash, TransparentStringEqual>;

    static std::string_view TryNormalizeAssetPath(std::string_view raw_path,
                                                  char* stack_buf,
                                                  std::size_t stack_cap,
                                                  std::string& heap_fallback);
    [[nodiscard]] const ZipEntryInfo* FindEntry(std::string_view relative_path) const;
    [[nodiscard]] bool ReadFileSlice(std::uint64_t offset, std::uint8_t* dst, std::size_t len) const noexcept;
    [[nodiscard]] Result<std::vector<std::uint8_t>> ReadEntryFast(const ZipEntryInfo& entry) const;
    void UnmapApkViewLocked() noexcept;
    void LoadPgoManifestIfConfigured();
    void RecordPgoAccess(const ZipEntryInfo& entry) const;
    void ClearPgoRecordingBuffer() noexcept;

    bool is_open_ = false;
    bool has_nested_assets_prefix_ = false;
    std::filesystem::path apk_path_;
    std::filesystem::path pgo_manifest_path_;
    std::uint64_t apk_file_size_ = 0;
    std::uint64_t apk_fingerprint_ = 0;
    std::uint64_t total_asset_bytes_ = 0;
    void* os_file_handle_ = nullptr;
    void* os_map_handle_ = nullptr;
    const std::uint8_t* mapped_view_ = nullptr;
    std::atomic<bool> mapped_active_{false};
    mutable std::shared_mutex map_mu_;
    int posix_fd_ = -1;
    EntryMap entries_;
    DirMap dir_files_;
    std::vector<std::string> pgo_loaded_paths_;
    std::size_t pgo_loaded_count_ = 0;
    std::atomic<bool> silent_audio_{false};
    mutable std::atomic<std::uint64_t> silent_audio_overrides_{0};
    mutable std::atomic<bool> pgo_recording_active_{false};
    std::atomic<bool> pgo_saved_at_hud_{false};
    mutable std::mutex pgo_mu_;
    mutable std::vector<std::string> pgo_recorded_paths_;
    mutable std::unordered_set<std::uint64_t> pgo_recorded_offsets_;
    std::unique_ptr<detail::AssetLruCache> lru_cache_;
    std::unique_ptr<detail::AssetPrewarmPool> prewarm_pool_;
};

} // namespace nemc::byob
