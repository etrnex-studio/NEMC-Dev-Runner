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
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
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
    void Close() noexcept;

    [[nodiscard]] bool HasAsset(std::string_view relative_path) const override;
    [[nodiscard]] std::optional<std::uint64_t> GetAssetSize(std::string_view relative_path) const override;
    [[nodiscard]] Result<std::vector<std::uint8_t>> ReadAsset(std::string_view relative_path) const override;
    [[nodiscard]] Result<std::shared_ptr<const std::vector<std::uint8_t>>> ReadAssetShared(
        std::string_view relative_path) const override;
    [[nodiscard]] std::vector<std::string> ListDirectory(std::string_view relative_dir) const override;

    void SetSilentAudio(bool enabled) noexcept;
    [[nodiscard]] bool silent_audio() const noexcept { return silent_audio_.load(std::memory_order_acquire); }
    [[nodiscard]] std::uint64_t silent_audio_overrides() const noexcept { return silent_audio_overrides_.load(std::memory_order_relaxed); }
    static constexpr std::size_t kPostHudCacheMaxBytes = 128ULL * 1024 * 1024;

    void StartBackgroundPrewarm(std::size_t max_threads = 0);
    void StopBackgroundPrewarm() noexcept;
    void ShrinkCacheTo(std::size_t max_bytes) noexcept;
    void TrimAfterHud() noexcept;
    [[nodiscard]] std::uint64_t prewarm_inflated_count() const noexcept;
    [[nodiscard]] std::uint64_t cache_hits() const noexcept;
    [[nodiscard]] std::uint64_t cache_misses() const noexcept;
    [[nodiscard]] std::size_t cache_bytes() const noexcept;
    [[nodiscard]] std::size_t cache_max_bytes() const noexcept;
    [[nodiscard]] bool is_mapped() const noexcept { return mapped_view_ != nullptr; }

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

    bool is_open_ = false;
    bool has_nested_assets_prefix_ = false;
    std::filesystem::path apk_path_;
    std::uint64_t apk_file_size_ = 0;
    std::uint64_t total_asset_bytes_ = 0;
    void* os_file_handle_ = nullptr;
    void* os_map_handle_ = nullptr;
    const std::uint8_t* mapped_view_ = nullptr;
    int posix_fd_ = -1;
    EntryMap entries_;
    DirMap dir_files_;
    std::atomic<bool> silent_audio_{false};
    mutable std::atomic<std::uint64_t> silent_audio_overrides_{0};
    std::unique_ptr<detail::AssetLruCache> lru_cache_;
    std::unique_ptr<detail::AssetPrewarmPool> prewarm_pool_;
};

} // namespace nemc::byob
