// SPDX-License-Identifier: Apache-2.0
// Private AssetManagerState and Guest scratch-pool allocator for asset_manager_shim.cpp.
#pragma once

#include "nemc/common/log.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::android::detail {

inline constexpr GuestAddr kAssetManagerHandle = 0xAA550001ULL;
inline constexpr GuestAddr kAssetHandleBase    = 0xAA560000ULL;
inline constexpr GuestAddr kAssetDirHandleBase = 0xAA570000ULL;
inline constexpr std::uint64_t kDirNameBufSize = 512ULL;

struct OpenAsset {
    std::string path;
    std::uint64_t size = 0;
    std::uint64_t offset = 0;
    bool loaded = false;
    std::shared_ptr<const std::vector<std::uint8_t>> shared_bytes;
    GuestAddr guest_buf_va = 0;
    std::uint64_t guest_buf_cap = 0;
    bool guest_buf_in_pool = false;
};

struct OpenAssetDir {
    std::vector<std::string> entries;
    std::size_t cursor = 0;
    GuestAddr name_buf_va = 0;
    std::uint64_t name_buf_cap = 0;
    bool name_buf_in_pool = false;
};

struct AssetManagerState {
    mem::FastmemArena& arena;
    const IAssetProvider* provider = nullptr;
    std::filesystem::path fallback_dir;

    std::mutex mu;
    std::uint64_t next_asset_id = 1;
    std::uint64_t next_dir_id = 1;
    std::unordered_map<GuestAddr, OpenAsset> open_assets;
    std::unordered_map<GuestAddr, OpenAssetDir> open_dirs;
    std::atomic<std::uint64_t> from_java_calls{0};
    std::atomic<std::uint64_t> open_calls{0};
    std::atomic<std::uint64_t> open_hits{0};
    std::atomic<std::uint64_t> open_misses{0};
    std::atomic<std::uint64_t> read_calls{0};
    std::atomic<std::uint64_t> get_buffer_calls{0};
    std::atomic<std::uint64_t> open_dir_calls{0};
    std::atomic<std::uint64_t> bytes_read{0};

    [[nodiscard]] AssetManagerStats SnapshotStats() const noexcept {
        return AssetManagerStats{
            .from_java_calls = from_java_calls.load(std::memory_order_relaxed),
            .open_calls = open_calls.load(std::memory_order_relaxed),
            .open_hits = open_hits.load(std::memory_order_relaxed),
            .open_misses = open_misses.load(std::memory_order_relaxed),
            .read_calls = read_calls.load(std::memory_order_relaxed),
            .bytes_read = bytes_read.load(std::memory_order_relaxed),
            .get_buffer_calls = get_buffer_calls.load(std::memory_order_relaxed),
            .open_dir_calls = open_dir_calls.load(std::memory_order_relaxed),
        };
    }

    // Zero-alloc path read into a stack buffer for common (<1024B) asset paths.
    [[nodiscard]] std::string_view ReadGuestPathFast(GuestAddr va,
                                                     char* stack_buf,
                                                     std::size_t stack_cap,
                                                     std::string& fallback) const {
        if (va == 0 || stack_cap == 0) return {};
        const std::uint64_t avail = arena.ContiguousReadableBytes(va, stack_cap);
        if (avail > 0) {
            const char* p = reinterpret_cast<const char*>(va);
            if (const void* nul = std::memchr(p, '\0', static_cast<std::size_t>(avail))) {
                const std::size_t len = static_cast<std::size_t>(static_cast<const char*>(nul) - p);
                if (len < stack_cap) {
                    std::memcpy(stack_buf, p, len);
                    stack_buf[len] = '\0';
                    return std::string_view(stack_buf, len);
                }
            }
        }
        fallback = arena.ReadCString(va, 4096);
        return fallback;
    }

    static constexpr std::uint64_t kPoolBytes = 16ULL * 1024 * 1024;

    GuestAddr scratch_base = 0;
    std::uint64_t scratch_size = 0;
    std::map<GuestAddr, std::uint64_t> free_spans;

    AssetManagerState(mem::FastmemArena& a, const AndroidShimConfig& cfg)
        : arena(a),
          provider(cfg.asset_provider),
          fallback_dir(!cfg.paths.assets_dir.empty() ? cfg.paths.assets_dir : cfg.extracted_assets_dir) {}

    ~AssetManagerState() noexcept {
        std::lock_guard<std::mutex> lk(mu);
        for (const auto& [handle, asset] : open_assets) {
            (void)handle;
            if (!asset.guest_buf_in_pool && asset.guest_buf_va != 0 && asset.guest_buf_cap != 0) {
                (void)arena.DecommitRegion(asset.guest_buf_va, asset.guest_buf_cap);
            }
        }
        open_assets.clear();
        for (const auto& [handle, dir] : open_dirs) {
            (void)handle;
            if (!dir.name_buf_in_pool && dir.name_buf_va != 0 && dir.name_buf_cap != 0) {
                (void)arena.DecommitRegion(dir.name_buf_va, dir.name_buf_cap);
            }
        }
        open_dirs.clear();
        if (scratch_base != 0 && scratch_size != 0) {
            (void)arena.DecommitRegion(scratch_base, scratch_size);
            scratch_base = 0;
            scratch_size = 0;
        }
        free_spans.clear();
    }

    bool EnsureScratchLocked() {
        if (scratch_base != 0) return true;
        auto res = arena.AllocateRegion(kPoolBytes, kPageSize64K, mem::Prot::RW);
        if (!res) return false;
        scratch_base = res.value();
        scratch_size = kPoolBytes;
        free_spans[scratch_base] = kPoolBytes;
        return true;
    }

    GuestAddr AllocGuestBufferLocked(std::uint64_t size, std::uint64_t& out_cap, bool& in_pool) {
        const std::uint64_t req = std::max<std::uint64_t>(16, AlignUp(size, 16));
        if (EnsureScratchLocked()) {
            for (auto it = free_spans.begin(); it != free_spans.end(); ++it) {
                if (it->second >= req) {
                    const GuestAddr va = it->first;
                    const std::uint64_t rem = it->second - req;
                    free_spans.erase(it);
                    if (rem >= 16) free_spans[va + req] = rem;
                    out_cap = req;
                    in_pool = true;
                    return va;
                }
            }
        }
        auto reg = arena.AllocateRegion(req, kPageSize16K, mem::Prot::RW);
        if (!reg) return 0;
        out_cap = AlignUp(req, kPageSize16K);
        in_pool = false;
        return reg.value();
    }

    void FreeGuestBufferLocked(GuestAddr va, std::uint64_t cap, bool in_pool) {
        if (va == 0 || cap == 0) return;
        if (!in_pool) {
            (void)arena.DecommitRegion(va, cap);
            return;
        }
        auto [it, inserted] = free_spans.emplace(va, cap);
        if (!inserted) return;
        auto next = std::next(it);
        if (next != free_spans.end() && it->first + it->second == next->first) {
            it->second += next->second;
            free_spans.erase(next);
        }
        if (it != free_spans.begin()) {
            auto prev = std::prev(it);
            if (prev->first + prev->second == it->first) {
                prev->second += it->second;
                free_spans.erase(it);
            }
        }
    }

    bool IsSafeRelPath(std::string_view p) const noexcept {
        if (p.empty() || p[0] == '/' || p[0] == '\\') return false;
        return p.find("..") == std::string_view::npos && p.find('\\') == std::string_view::npos;
    }

    bool ReadAssetBytesUnlocked(const std::string& path,
                                std::shared_ptr<const std::vector<std::uint8_t>>& out) const {
        if (provider) {
            auto res = provider->ReadAssetShared(path);
            if (!res) {
                log::Warn("AAsset", "Failed reading APK asset " + path + ": " + res.error());
                return false;
            }
            out = std::move(res.value());
            return static_cast<bool>(out);
        }
        if (!fallback_dir.empty() && IsSafeRelPath(path)) {
            const auto disk = fallback_dir / path;
            std::ifstream f(disk, std::ios::binary | std::ios::ate);
            if (!f) return false;
            const auto sz = f.tellg();
            if (sz < 0) return false;
            auto vec = std::make_shared<std::vector<std::uint8_t>>(static_cast<std::size_t>(sz));
            f.seekg(0, std::ios::beg);
            if (sz > 0) f.read(reinterpret_cast<char*>(vec->data()), sz);
            out = std::move(vec);
            return true;
        }
        return false;
    }

    bool EnsureAssetLoadedUnlocking(GuestAddr handle, std::unique_lock<std::mutex>& lk) {
        auto it = open_assets.find(handle);
        if (it == open_assets.end()) return false;
        if (it->second.loaded) return true;
        const std::string path = it->second.path;
        lk.unlock();
        std::shared_ptr<const std::vector<std::uint8_t>> loaded_bytes;
        const bool ok = ReadAssetBytesUnlocked(path, loaded_bytes);
        lk.lock();
        if (!ok || !loaded_bytes) return false;
        auto it2 = open_assets.find(handle);
        if (it2 == open_assets.end()) return false;
        if (!it2->second.loaded) {
            it2->second.size = loaded_bytes->size();
            it2->second.shared_bytes = std::move(loaded_bytes);
            it2->second.loaded = true;
        }
        return true;
    }
};

} // namespace nemc::thunk::android::detail
