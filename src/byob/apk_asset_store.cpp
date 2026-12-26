// SPDX-License-Identifier: Apache-2.0
// Implements zero-alloc lookup, read-only mmap I/O, bounded LRU cache & parallel pre-warm for APK assets/.
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/common/atomic_file.hpp"
#include "byob/asset_lru_cache.hpp"
#include "byob/asset_prewarm.hpp"
#include "byob/silent_audio.hpp"
#include "byob/zip/inflate.hpp"
#include "byob/zip/zip_reader.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace nemc::byob {

ApkAssetStore::ApkAssetStore()
    : lru_cache_(std::make_unique<detail::AssetLruCache>()),
      prewarm_pool_(std::make_unique<detail::AssetPrewarmPool>()) {}

ApkAssetStore::~ApkAssetStore() { Close(); }

void ApkAssetStore::Close() noexcept {
    // Join all background pre-warm workers BEFORE unmapping or clearing entry tables.
    if (prewarm_pool_) prewarm_pool_->Stop();
#ifdef _WIN32
    if (mapped_view_) {
        ::UnmapViewOfFile(mapped_view_);
        mapped_view_ = nullptr;
    }
    if (os_map_handle_) {
        ::CloseHandle(static_cast<HANDLE>(os_map_handle_));
        os_map_handle_ = nullptr;
    }
    if (os_file_handle_) {
        ::CloseHandle(static_cast<HANDLE>(os_file_handle_));
        os_file_handle_ = nullptr;
    }
#else
    if (mapped_view_ && apk_file_size_ > 0) {
        ::munmap(const_cast<std::uint8_t*>(mapped_view_), static_cast<std::size_t>(apk_file_size_));
        mapped_view_ = nullptr;
    }
    if (posix_fd_ >= 0) {
        ::close(posix_fd_);
        posix_fd_ = -1;
    }
#endif
    if (lru_cache_) lru_cache_->Clear();
    entries_.clear();
    dir_files_.clear();
    apk_file_size_ = 0;
    total_asset_bytes_ = 0;
    has_nested_assets_prefix_ = false;
    is_open_ = false;
}

std::string_view ApkAssetStore::TryNormalizeAssetPath(std::string_view raw_path, char* stack_buf,
                                                      std::size_t stack_cap, std::string& heap_fallback) {
    return detail::NormalizeZipAssetPathView(raw_path, stack_buf, stack_cap, heap_fallback);
}

const ZipEntryInfo* ApkAssetStore::FindEntry(std::string_view relative_path) const {
    char stack_buf[512];
    std::string heap_fallback;
    const std::string_view norm = TryNormalizeAssetPath(relative_path, stack_buf, sizeof(stack_buf), heap_fallback);
    if (norm.empty()) return nullptr;

    if (norm.starts_with("assets/")) {
        if (has_nested_assets_prefix_) {
            if (auto it = entries_.find(norm); it != entries_.end()) return &it->second;
        }
        if (auto it = entries_.find(norm.substr(7)); it != entries_.end()) return &it->second;
        return nullptr;
    }
    if (auto it = entries_.find(norm); it != entries_.end()) return &it->second;
    if (has_nested_assets_prefix_) {
        constexpr std::string_view kPrefix = "assets/";
        char pref_buf[520];
        if (kPrefix.size() + norm.size() <= sizeof(pref_buf)) {
            std::memcpy(pref_buf, kPrefix.data(), kPrefix.size());
            std::memcpy(pref_buf + kPrefix.size(), norm.data(), norm.size());
            if (auto it = entries_.find(std::string_view(pref_buf, kPrefix.size() + norm.size())); it != entries_.end()) return &it->second;
        } else {
            std::string prefixed;
            prefixed.reserve(kPrefix.size() + norm.size());
            prefixed.append(kPrefix).append(norm);
            if (auto it = entries_.find(prefixed); it != entries_.end()) return &it->second;
        }
    }
    return nullptr;
}

Result<void> ApkAssetStore::Open(const std::filesystem::path& apk_path) {
    Close();
    auto entries_res = detail::ParseZipCentralDirectory(apk_path);
    if (!entries_res) return Result<void>::Err(entries_res.error());

    std::error_code ec;
    apk_file_size_ = std::filesystem::file_size(apk_path, ec);
    if (ec) return Result<void>::Err("Failed to stat APK: " + HostPathToUtf8(apk_path));

#ifdef _WIN32
    HANDLE hfile = ::CreateFileW(apk_path.c_str(), GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (hfile != INVALID_HANDLE_VALUE) {
        os_file_handle_ = hfile;
        if (apk_file_size_ > 0) {
            if (HANDLE hmap = ::CreateFileMappingW(hfile, nullptr, PAGE_READONLY, 0, 0, nullptr)) {
                if (void* view = ::MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0)) {
                    os_map_handle_ = hmap;
                    mapped_view_ = static_cast<const std::uint8_t*>(view);
                } else {
                    ::CloseHandle(hmap);
                }
            }
        }
    }
#else
    if (const int fd = ::open(apk_path.c_str(), O_RDONLY); fd >= 0) {
        posix_fd_ = fd;
        if (apk_file_size_ > 0) {
            void* view = ::mmap(nullptr, static_cast<std::size_t>(apk_file_size_), PROT_READ, MAP_PRIVATE, fd, 0);
            if (view != MAP_FAILED) mapped_view_ = static_cast<const std::uint8_t*>(view);
        }
    }
#endif

    apk_path_ = apk_path;
    std::size_t prewarm_candidate_count = 0;
    for (auto& e : entries_res.value()) {
        if (e.name.rfind("assets/", 0) != 0 || e.name.ends_with("/")) continue;
        if (!detail::IsSafeZipRelativePath(e.name)) continue;
        const std::string rel = e.name.substr(7);
        if (rel.empty()) continue;
        if (rel.starts_with("assets/")) has_nested_assets_prefix_ = true;
        if (detail::AssetPrewarmPool::IsPrewarmCandidate(e.compression_method, e.uncompressed_size)) {
            ++prewarm_candidate_count;
        }
        total_asset_bytes_ += e.uncompressed_size;
        const std::size_t slash = rel.find_last_of('/');
        const std::string parent = (slash == std::string::npos) ? std::string{} : rel.substr(0, slash);
        const std::string child  = (slash == std::string::npos) ? rel : rel.substr(slash + 1);
        if (!child.empty()) dir_files_[parent].push_back(child);
        entries_.emplace(rel, std::move(e));
    }
    for (auto& [dir, files] : dir_files_) {
        std::sort(files.begin(), files.end());
        files.erase(std::unique(files.begin(), files.end()), files.end());
    }

    is_open_ = true;
    if (prewarm_candidate_count >= 16) StartBackgroundPrewarm();

    log::Info("AssetStore", "Indexed " + std::to_string(entries_.size()) + " APK assets (" +
                                std::to_string(total_asset_bytes_ / (1024 * 1024)) + " MiB logical, " +
                                std::string(mapped_view_ ? "mmap" : "handle") + " I/O + " +
                                std::to_string((lru_cache_ ? lru_cache_->MaxBytes() : 0) / (1024 * 1024)) + "MiB LRU)");
    return Result<void>::Ok();
}

void ApkAssetStore::StartBackgroundPrewarm(std::size_t max_threads) {
    if (!is_open_ || !prewarm_pool_ || !lru_cache_) return;
    const std::size_t budget = std::min<std::size_t>(detail::AssetPrewarmPool::kDefaultMaxPrewarmBytes, lru_cache_->MaxBytes() / 2U);
    if (budget == 0) return;
    prewarm_pool_->Start(entries_, lru_cache_->MaxEntryBytes(), budget, max_threads,
                         [this](const ZipEntryInfo& entry) -> bool {
                             if (silent_audio_.load(std::memory_order_acquire) &&
                                 detail::ClassifySilentAudioPath(entry.name) != detail::SilentAudioKind::None) return false;
                             if (lru_cache_->Contains(entry.local_header_offset)) return false;
                             auto res = (mapped_view_ || os_file_handle_ || posix_fd_ >= 0) ? ReadEntryFast(entry) : ApkExtractor::ReadEntry(apk_path_, entry);
                             if (!res) return false;
                             lru_cache_->Put(entry.local_header_offset, std::make_shared<const std::vector<std::uint8_t>>(std::move(res.value())));
                             return true;
                         });
}

void ApkAssetStore::StopBackgroundPrewarm() noexcept {
    if (prewarm_pool_) prewarm_pool_->Stop();
}

void ApkAssetStore::ShrinkCacheTo(std::size_t max_bytes) noexcept {
    if (lru_cache_) lru_cache_->ShrinkTo(max_bytes);
}

void ApkAssetStore::TrimAfterHud() noexcept {
    StopBackgroundPrewarm();
    ShrinkCacheTo(kPostHudCacheMaxBytes);
}

std::uint64_t ApkAssetStore::prewarm_inflated_count() const noexcept {
    return prewarm_pool_ ? prewarm_pool_->InflatedCount() : 0ULL;
}

bool ApkAssetStore::ReadFileSlice(std::uint64_t offset, std::uint8_t* dst, std::size_t len) const noexcept {
    if (len == 0) return true;
    if (!dst || !detail::RangeWithin(offset, len, apk_file_size_)) return false;
    if (mapped_view_) {
        std::memcpy(dst, mapped_view_ + offset, len);
        return true;
    }
#ifdef _WIN32
    if (!os_file_handle_) return false;
    for (std::size_t done = 0; done < len;) {
        const std::uint64_t cur_off = offset + done;
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(len - done, 0x40000000ULL));
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(cur_off & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>(cur_off >> 32);
        DWORD got = 0;
        if (!::ReadFile(static_cast<HANDLE>(os_file_handle_), dst + done, chunk, &got, &ov) || got == 0) return false;
        done += got;
    }
    return true;
#else
    if (posix_fd_ < 0) return false;
    for (std::size_t done = 0; done < len;) {
        const ssize_t got = ::pread(posix_fd_, dst + done, len - done, static_cast<off_t>(offset + done));
        if (got <= 0) return false;
        done += static_cast<std::size_t>(got);
    }
    return true;
#endif
}

Result<std::vector<std::uint8_t>> ApkAssetStore::ReadEntryFast(const ZipEntryInfo& entry) const {
    constexpr std::uint64_t kMaxEntryBytes = 1024ULL * 1024 * 1024;
    if (!detail::RangeWithin(entry.local_header_offset, 30, apk_file_size_) ||
        entry.compressed_size > kMaxEntryBytes || entry.uncompressed_size > kMaxEntryBytes) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP payload range invalid for: " + entry.name);
    }

    thread_local std::vector<std::uint8_t> tls_buf;
    std::uint8_t lfh_stack[30]{};
    const std::uint8_t* lfh = nullptr;
    std::size_t prefetched = 0;
    if (mapped_view_) {
        lfh = mapped_view_ + entry.local_header_offset;
    } else if (entry.compressed_size <= 256ULL * 1024) {
        const std::uint64_t est = 30ULL + entry.name.size() + 256ULL + entry.compressed_size;
        prefetched = static_cast<std::size_t>(std::min<std::uint64_t>(est, apk_file_size_ - entry.local_header_offset));
        if (tls_buf.size() < prefetched) tls_buf.resize(prefetched);
        if (!ReadFileSlice(entry.local_header_offset, tls_buf.data(), prefetched)) {
            return Result<std::vector<std::uint8_t>>::Err("Failed to read ZIP entry: " + entry.name);
        }
        lfh = tls_buf.data();
    } else {
        if (!ReadFileSlice(entry.local_header_offset, lfh_stack, 30)) {
            return Result<std::vector<std::uint8_t>>::Err("Failed to read ZIP local header for: " + entry.name);
        }
        lfh = lfh_stack;
    }

    if (detail::ReadU32LE(lfh) != detail::kSigLocalHeader) {
        return Result<std::vector<std::uint8_t>>::Err("Invalid ZIP local file header for: " + entry.name);
    }
    const std::uint64_t hdr_total = 30ULL + detail::ReadU16LE(lfh + 26) + detail::ReadU16LE(lfh + 28);
    if (!detail::RangeWithin(entry.local_header_offset, hdr_total, apk_file_size_)) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP local header overflow for: " + entry.name);
    }
    const std::uint64_t data_off = entry.local_header_offset + hdr_total;
    if (!detail::RangeWithin(data_off, entry.compressed_size, apk_file_size_)) {
        return Result<std::vector<std::uint8_t>>::Err("ZIP payload range invalid for: " + entry.name);
    }

    const bool in_combined = (prefetched > 0 && hdr_total + entry.compressed_size <= prefetched);
    if (entry.compression_method == 0) {
        const auto sz = static_cast<std::size_t>(entry.compressed_size);
        if (sz == 0) return Result<std::vector<std::uint8_t>>::Ok(std::vector<std::uint8_t>{});
        if (mapped_view_) {
            const std::uint8_t* p = mapped_view_ + data_off;
            return Result<std::vector<std::uint8_t>>::Ok(std::vector<std::uint8_t>(p, p + sz));
        }
        if (in_combined) {
            const std::uint8_t* p = tls_buf.data() + hdr_total;
            return Result<std::vector<std::uint8_t>>::Ok(std::vector<std::uint8_t>(p, p + sz));
        }
        std::vector<std::uint8_t> raw(sz);
        if (!ReadFileSlice(data_off, raw.data(), raw.size())) {
            return Result<std::vector<std::uint8_t>>::Err("Failed to read stored payload for: " + entry.name);
        }
        return Result<std::vector<std::uint8_t>>::Ok(std::move(raw));
    }
    if (entry.compression_method != 8) {
        return Result<std::vector<std::uint8_t>>::Err("Unsupported ZIP method for: " + entry.name);
    }

    const std::uint8_t* comp_ptr = nullptr;
    std::vector<std::uint8_t> comp_buf;
    if (mapped_view_) {
        comp_ptr = mapped_view_ + data_off;
    } else if (in_combined) {
        comp_ptr = tls_buf.data() + hdr_total;
    } else {
        comp_buf.resize(static_cast<std::size_t>(entry.compressed_size));
        if (!comp_buf.empty() && !ReadFileSlice(data_off, comp_buf.data(), comp_buf.size())) {
            return Result<std::vector<std::uint8_t>>::Err("Failed to read compressed payload for: " + entry.name);
        }
        comp_ptr = comp_buf.data();
    }

    auto inf = detail::InflateRaw(
        comp_ptr,
        static_cast<std::size_t>(entry.compressed_size),
        static_cast<std::size_t>(entry.uncompressed_size));
    if (!inf) return Result<std::vector<std::uint8_t>>::Err("DEFLATE failed for " + entry.name + ": " + inf.error());
    if (inf.value().size() != entry.uncompressed_size) {
        return Result<std::vector<std::uint8_t>>::Err("Size mismatch for " + entry.name);
    }
    return inf;
}

bool ApkAssetStore::HasAsset(std::string_view relative_path) const { return is_open_ && FindEntry(relative_path) != nullptr; }

std::optional<std::uint64_t> ApkAssetStore::GetAssetSize(std::string_view relative_path) const {
    if (!is_open_) return std::nullopt;
    const ZipEntryInfo* e = FindEntry(relative_path);
    if (!e) return std::nullopt;
    if (silent_audio_.load(std::memory_order_acquire)) {
        const auto kind = detail::ClassifySilentAudioPath(e->name);
        if (kind == detail::SilentAudioKind::EmptyJson) return 2ULL;
        if (kind == detail::SilentAudioKind::EmptyStub) return 0ULL;
    }
    return e->uncompressed_size;
}

Result<std::shared_ptr<const std::vector<std::uint8_t>>> ApkAssetStore::ReadAssetShared(std::string_view relative_path) const {
    if (!is_open_) return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Err("ApkAssetStore is not open");
    const ZipEntryInfo* entry = FindEntry(relative_path);
    if (!entry) return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Err("Asset not found in APK: " + std::string(relative_path));

    if (silent_audio_.load(std::memory_order_acquire)) {
        const auto kind = detail::ClassifySilentAudioPath(entry->name);
        if (kind == detail::SilentAudioKind::EmptyJson) {
            silent_audio_overrides_.fetch_add(1, std::memory_order_relaxed);
            return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Ok(detail::SilentEmptyJsonPayload());
        }
        if (kind == detail::SilentAudioKind::EmptyStub) {
            silent_audio_overrides_.fetch_add(1, std::memory_order_relaxed);
            return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Ok(detail::SilentEmptyStubPayload());
        }
    }

    const bool use_lru = lru_cache_ && lru_cache_->IsCacheableSize(entry->uncompressed_size);
    if (use_lru) {
        if (auto hit = lru_cache_->Get(entry->local_header_offset)) return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Ok(std::move(hit));
    }
    auto data_res = (mapped_view_ || os_file_handle_ || posix_fd_ >= 0) ? ReadEntryFast(*entry) : ApkExtractor::ReadEntry(apk_path_, *entry);
    if (!data_res) return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Err(data_res.error());
    auto shared = std::make_shared<const std::vector<std::uint8_t>>(std::move(data_res.value()));
    if (use_lru) lru_cache_->Put(entry->local_header_offset, shared);
    return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Ok(std::move(shared));
}

Result<std::vector<std::uint8_t>> ApkAssetStore::ReadAsset(std::string_view relative_path) const {
    auto shared_res = ReadAssetShared(relative_path);
    if (!shared_res) return Result<std::vector<std::uint8_t>>::Err(shared_res.error());
    return Result<std::vector<std::uint8_t>>::Ok(*shared_res.value());
}

std::vector<std::string> ApkAssetStore::ListDirectory(std::string_view relative_dir) const {
    if (!is_open_) return {};
    char stack_buf[512];
    std::string heap_fallback;
    std::string_view norm;
    if (!relative_dir.empty() && relative_dir != "." && relative_dir != "/") {
        norm = TryNormalizeAssetPath(relative_dir, stack_buf, sizeof(stack_buf), heap_fallback);
        if (norm.empty()) return {};
    }
    if (auto it = dir_files_.find(norm); it != dir_files_.end()) return it->second;
    if (norm == "assets") {
        if (auto it = dir_files_.find(std::string_view{}); it != dir_files_.end()) return it->second;
    } else if (norm.starts_with("assets/")) {
        if (auto it = dir_files_.find(norm.substr(7)); it != dir_files_.end()) return it->second;
    }
    return {};
}

void ApkAssetStore::SetSilentAudio(bool enabled) noexcept { silent_audio_.store(enabled, std::memory_order_release); }
std::uint64_t ApkAssetStore::cache_hits() const noexcept { return lru_cache_ ? lru_cache_->Hits() : 0; }
std::uint64_t ApkAssetStore::cache_misses() const noexcept { return lru_cache_ ? lru_cache_->Misses() : 0; }
std::size_t ApkAssetStore::cache_bytes() const noexcept { return lru_cache_ ? lru_cache_->CurrentBytes() : 0; }
std::size_t ApkAssetStore::cache_max_bytes() const noexcept { return lru_cache_ ? lru_cache_->MaxBytes() : 0; }

} // namespace nemc::byob
