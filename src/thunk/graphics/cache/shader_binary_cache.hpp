// SPDX-License-Identifier: Apache-2.0
// Async persistent shader program binary cache with RAM preload, 128-bit key hashing & CRC32.
// Bounded background EcoQoS writer queue deduplicates keys and flushes cleanly on Shutdown().
// nemc-size-exempt: Cohesive async shader binary cache with RAM preload, CRC32 & post-HUD RAM eviction.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/host_thread_qos.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::detail {

struct ShaderCacheKeyPart {
    std::uint32_t shader_type = 0;
    std::string_view source;
};

class ShaderBinaryCache {
public:
    static constexpr std::uint32_t kFormatVersion = 1;
    static constexpr std::size_t kMaxBinaryBytes = 32ULL * 1024 * 1024;
    static constexpr std::size_t kMaxQueuedWrites = 512U;
    static constexpr std::size_t kMaxRamPreloadBytes = 32ULL * 1024 * 1024;

    ShaderBinaryCache() = default;
    ~ShaderBinaryCache() { Shutdown(); }

    ShaderBinaryCache(const ShaderBinaryCache&) = delete;
    ShaderBinaryCache& operator=(const ShaderBinaryCache&) = delete;

    void SetCacheDir(const std::filesystem::path& dir) {
        Shutdown();
        std::lock_guard lk(mu_);
        cache_dir_ = dir;
        has_warm_entries_ = false;
        preload_complete_ = false;
        ram_cache_overflowed_ = false;
        ram_evicted_post_hud_ = false;
        ram_cache_.clear(); ram_bytes_ = 0;
        disk_fallback_reads_.store(0, std::memory_order_relaxed);
        if (cache_dir_.empty()) return;
        std::error_code ec;
        std::filesystem::create_directories(cache_dir_, ec);
        if (ec) { cache_dir_.clear(); return; }
        for (const auto& entry : std::filesystem::directory_iterator(cache_dir_, ec)) {
            if (ec) break;
            if (entry.is_regular_file(ec) && entry.path().extension() == ".bin") { has_warm_entries_ = true; break; }
        }
    }

    // Asynchronously preloads cached shader binaries into RAM (typically ~8.6 MiB) at EcoQoS.
    void PreloadAllAsync() {
        std::lock_guard lifecycle_lk(lifecycle_mu_);
        std::thread old_preloader;
        {
            std::lock_guard lk(mu_);
            if (cache_dir_.empty() || preload_started_) return;
            preload_started_ = true;
            preload_cancel_.store(false, std::memory_order_release);
            old_preloader = std::move(preloader_);
            const std::filesystem::path dir = cache_dir_;
            preloader_ = std::thread([this, dir]() {
                (void)nemc::ApplyCurrentThreadQos(nemc::ThreadQosTier::BackgroundUtility);
                PreloadDirectory(dir);
            });
        }
        if (old_preloader.joinable()) old_preloader.join();
    }

    // Synchronously preloads cached shader binaries into RAM (for blocking prewarm or tests).
    void PreloadAllSync() {
        std::filesystem::path dir;
        {
            std::lock_guard lk(mu_);
            if (cache_dir_.empty()) return;
            preload_started_ = true;
            preload_cancel_.store(false, std::memory_order_release);
            dir = cache_dir_;
        }
        PreloadDirectory(dir);
    }

    void Flush() noexcept {
        std::unique_lock lk(mu_);
        cv_idle_.wait(lk, [this]() { return pending_.empty() && !writing_active_; });
    }

    void Shutdown() noexcept {
        std::lock_guard lifecycle_lk(lifecycle_mu_);
        preload_cancel_.store(true, std::memory_order_release);
        std::thread to_join_writer;
        std::thread to_join_preloader;
        {
            std::lock_guard lk(mu_);
            stopping_ = true;
            to_join_writer = std::move(writer_);
            to_join_preloader = std::move(preloader_);
        }
        cv_.notify_all();
        cv_space_.notify_all();
        if (to_join_preloader.joinable()) to_join_preloader.join();
        if (to_join_writer.joinable()) to_join_writer.join();
        {
            std::lock_guard lk(mu_);
            stopping_ = false;
            preload_started_ = false;
            preload_complete_ = false;
            preload_cancel_.store(false, std::memory_order_release);
        }
    }

    // Evicts preloaded RAM copies post-HUD; rare late lookups fall back cleanly to disk files.
    void ClearRamCache() noexcept {
        preload_cancel_.store(true, std::memory_order_release);
        std::lock_guard lk(mu_);
        preload_complete_ = false;
        ram_cache_overflowed_ = false;
        ram_evicted_post_hud_ = true;
        if (pending_.empty() && active_write_key_.empty()) {
            RamCacheMap{}.swap(ram_cache_);
            ram_bytes_ = 0;
            return;
        }
        auto is_in_flight = [&](const std::string& k) noexcept {
            if (!active_write_key_.empty() && active_write_key_ == k) return true;
            for (const auto& j : pending_) {
                if (j.key == k) return true;
            }
            return false;
        };
        for (auto it = ram_cache_.begin(); it != ram_cache_.end(); ) {
            if (is_in_flight(it->first)) {
                ++it;
            } else {
                ram_bytes_ -= it->second.bytes.size();
                it = ram_cache_.erase(it);
            }
        }
        if (ram_cache_.empty()) {
            RamCacheMap{}.swap(ram_cache_);
            ram_bytes_ = 0;
        }
    }

    [[nodiscard]] bool IsEnabled() const noexcept { std::lock_guard lk(mu_); return !cache_dir_.empty(); }
    [[nodiscard]] bool IsWarm() const noexcept { std::lock_guard lk(mu_); return !cache_dir_.empty() && has_warm_entries_; }
    [[nodiscard]] bool IsPreloadComplete() const noexcept { std::lock_guard lk(mu_); return preload_complete_; }
    [[nodiscard]] std::uint64_t DiskFallbackReads() const noexcept { return disk_fallback_reads_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::filesystem::path CacheDir() const { std::lock_guard lk(mu_); return cache_dir_; }
    [[nodiscard]] std::size_t RamCachedCount() const noexcept { std::lock_guard lk(mu_); return ram_cache_.size(); }
    [[nodiscard]] std::size_t RamCachedBytes() const noexcept { std::lock_guard lk(mu_); return ram_bytes_; }

    [[nodiscard]] bool HasKey(std::string_view key) const {
        if (key.size() != 32) return false;
        std::filesystem::path dir;
        {
            std::lock_guard lk(mu_);
            if (ram_cache_.find(key) != ram_cache_.end()) return true;
            if (preload_complete_ || cache_dir_.empty()) return false;
            dir = cache_dir_;
        }
        std::error_code ec;
        return std::filesystem::is_regular_file(dir / (std::string(key) + ".bin"), ec) && !ec;
    }

    // Computes a collision-resistant 128-bit hex key from driver fingerprint, shaders & attrib bindings.
    [[nodiscard]] static std::string ComputeKey(
        std::string_view driver_fingerprint,
        const std::vector<ShaderCacheKeyPart>& sorted_shaders,
        const std::vector<std::pair<std::uint32_t, std::string>>& sorted_attribs) {
        std::uint64_t h1 = 0xCBF29CE484222325ULL;
        std::uint64_t h2 = 0x84222325CBF29CE4ULL;
        auto mix_bytes = [&](const void* data, std::size_t len) noexcept {
            const auto* p = static_cast<const std::uint8_t*>(data);
            for (std::size_t i = 0; i < len; ++i) {
                h1 ^= p[i];
                h1 *= 0x100000001B3ULL;
                h2 ^= static_cast<std::uint64_t>(p[i]) + 0x9E3779B97F4A7C15ULL + (h2 << 6) + (h2 >> 2);
                h2 *= 0xBF58476D1CE4E5B9ULL;
            }
            h1 ^= 0xFFULL; h1 *= 0x100000001B3ULL;
            h2 ^= 0x55ULL; h2 *= 0x94D049BB133111EBULL;
        };
        auto mix_u32 = [&](std::uint32_t v) noexcept { mix_bytes(&v, sizeof(v)); };

        mix_bytes(driver_fingerprint.data(), driver_fingerprint.size());
        mix_u32(static_cast<std::uint32_t>(sorted_shaders.size()));
        for (const auto& s : sorted_shaders) {
            mix_u32(s.shader_type);
            mix_u32(static_cast<std::uint32_t>(s.source.size()));
            mix_bytes(s.source.data(), s.source.size());
        }
        mix_u32(static_cast<std::uint32_t>(sorted_attribs.size()));
        for (const auto& [idx, name] : sorted_attribs) {
            mix_u32(idx);
            mix_bytes(name.data(), name.size());
        }

        static constexpr char kHex[] = "0123456789abcdef";
        std::string out(32, '0');
        for (int i = 0; i < 16; ++i) {
            out[static_cast<std::size_t>(i)]      = kHex[(h1 >> ((15 - i) * 4)) & 0xFU];
            out[static_cast<std::size_t>(16 + i)] = kHex[(h2 >> ((15 - i) * 4)) & 0xFU];
        }
        return out;
    }

    [[nodiscard]] bool Load(std::string_view key,
                            std::uint32_t& out_format,
                            std::vector<std::uint8_t>& out_binary) const {
        if (key.size() != 32) return false;
        std::filesystem::path dir;
        {
            std::lock_guard lk(mu_);
            if (auto it = ram_cache_.find(key); it != ram_cache_.end()) {
                out_format = it->second.format;
                out_binary = it->second.bytes;
                return true;
            }
            if (preload_complete_ || cache_dir_.empty()) return false;
            dir = cache_dir_;
        }
        disk_fallback_reads_.fetch_add(1, std::memory_order_relaxed);
        return ReadBinaryFile(dir / (std::string(key) + ".bin"), out_format, out_binary);
    }

    // Enqueues onto bounded background writer queue + immediate RAM cache insertion.
    // Set wait_if_full=true for background pre-compilers so bulk prewarm (>64) never drops writes.
    bool Store(std::string_view key,
               std::uint32_t binary_format,
               const std::uint8_t* data,
               std::size_t size,
               bool wait_if_full = false) {
        if (key.size() != 32 || !data || size == 0 || size > kMaxBinaryBytes) return false;
        std::vector<std::uint8_t> bytes(data, data + size);
        std::string key_str(key);

        {
            std::unique_lock lk(mu_);
            if (cache_dir_.empty() || stopping_) return false;
            for (auto& j : pending_) {
                if (j.key == key_str) {
                    InsertRamCacheLocked(key_str, binary_format, bytes);
                    has_warm_entries_ = true;
                    j.binary_format = binary_format;
                    j.data = std::move(bytes);
                    return true;
                }
            }
            // Check capacity BEFORE inserting into ram_cache_ so dropped post-HUD writes never leak in RAM.
            if (pending_.size() >= kMaxQueuedWrites) {
                if (!wait_if_full) return false;
                cv_space_.wait(lk, [this]() { return stopping_ || pending_.size() < kMaxQueuedWrites; });
                if (stopping_ || cache_dir_.empty()) return false;
                for (auto& j : pending_) {
                    if (j.key == key_str) {
                        InsertRamCacheLocked(key_str, binary_format, bytes);
                        has_warm_entries_ = true;
                        j.binary_format = binary_format;
                        j.data = std::move(bytes);
                        return true;
                    }
                }
            }
            InsertRamCacheLocked(key_str, binary_format, bytes);
            has_warm_entries_ = true;
            if (!writer_.joinable()) {
                writer_ = std::thread([this]() { WriterMain(); });
            }
            pending_.push_back(WriteJob{cache_dir_, std::move(key_str), binary_format, std::move(bytes)});
        }
        cv_.notify_one();
        return true;
    }

    void Remove(std::string_view key) noexcept {
        if (key.size() != 32) return;
        std::filesystem::path dir;
        {
            std::lock_guard lk(mu_);
            if (auto it = ram_cache_.find(key); it != ram_cache_.end()) {
                ram_bytes_ -= it->second.bytes.size();
                ram_cache_.erase(it);
            }
            for (auto it = pending_.begin(); it != pending_.end(); ) {
                if (it->key == key) it = pending_.erase(it);
                else ++it;
            }
            cv_space_.notify_all();
            dir = cache_dir_;
        }
        if (dir.empty()) return;
        std::error_code ec;
        std::filesystem::remove(dir / (std::string(key) + ".bin"), ec);
    }

private:
    static constexpr char kMagic[8] = {'N', 'E', 'M', 'C', 'S', 'H', 'B', '1'};

    struct Header {
        char magic[8]{};
        std::uint32_t version = 0;
        std::uint32_t binary_format = 0;
        std::uint32_t binary_size = 0;
        std::uint32_t crc32 = 0;
    };
    static_assert(sizeof(Header) == 24);

    struct RamBlob {
        std::uint32_t format = 0;
        std::vector<std::uint8_t> bytes;
    };

    struct SvHash {
        using is_transparent = void;
        [[nodiscard]] std::size_t operator()(std::string_view sv) const noexcept {
            return std::hash<std::string_view>{}(sv);
        }
    };
    struct SvEqual {
        using is_transparent = void;
        [[nodiscard]] bool operator()(std::string_view a, std::string_view b) const noexcept {
            return a == b;
        }
    };
    using RamCacheMap = std::unordered_map<std::string, RamBlob, SvHash, SvEqual>;

    struct WriteJob {
        std::filesystem::path dir;
        std::string key;
        std::uint32_t binary_format = 0;
        std::vector<std::uint8_t> data;
    };

    void InsertRamCacheLocked(const std::string& key, std::uint32_t fmt,
                              const std::vector<std::uint8_t>& bytes) {
        if (auto it = ram_cache_.find(key); it != ram_cache_.end()) {
            ram_bytes_ -= it->second.bytes.size();
            it->second.format = fmt;
            it->second.bytes = bytes;
            ram_bytes_ += it->second.bytes.size();
            return;
        }
        if (ram_bytes_ + bytes.size() > kMaxRamPreloadBytes) {
            ram_cache_overflowed_ = true; preload_complete_ = false; return;
        }
        ram_bytes_ += bytes.size();
        ram_cache_.emplace(key, RamBlob{fmt, bytes});
    }

    void PreloadDirectory(const std::filesystem::path& dir) {
        try {
            std::error_code ec;
            bool full_scan = true;
            for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
                if (ec || preload_cancel_.load(std::memory_order_acquire)) { full_scan = false; break; }
                if (!entry.is_regular_file(ec) || entry.path().extension() != ".bin") continue;
                const std::string stem = entry.path().stem().string();
                if (stem.size() != 32) continue;
                std::uint32_t fmt = 0; std::vector<std::uint8_t> bytes;
                if (!ReadBinaryFile(entry.path(), fmt, bytes)) continue;
                std::lock_guard lk(mu_);
                if (preload_cancel_.load(std::memory_order_acquire) || ram_evicted_post_hud_) { full_scan = false; break; }
                if (ram_bytes_ + bytes.size() > kMaxRamPreloadBytes) { ram_cache_overflowed_ = true; full_scan = false; break; }
                if (ram_cache_.find(stem) == ram_cache_.end()) {
                    ram_bytes_ += bytes.size();
                    ram_cache_.emplace(stem, RamBlob{fmt, std::move(bytes)});
                    has_warm_entries_ = true;
                }
            }
            if (full_scan && !ec && !preload_cancel_.load(std::memory_order_acquire)) {
                std::lock_guard lk(mu_);
                if (cache_dir_ == dir && !stopping_ && !ram_cache_overflowed_ &&
                    !ram_evicted_post_hud_ && !preload_cancel_.load(std::memory_order_acquire)) {
                    preload_complete_ = true;
                }
            }
        } catch (...) {}
    }

    void WriterMain() {
        (void)nemc::ApplyCurrentThreadQos(nemc::ThreadQosTier::BackgroundUtility);
        while (true) {
            WriteJob job{};
            {
                std::unique_lock lk(mu_);
                cv_.wait(lk, [this]() { return stopping_ || !pending_.empty(); });
                if (pending_.empty()) {
                    if (stopping_) return;
                    continue;
                }
                job = std::move(pending_.front());
                pending_.pop_front();
                active_write_key_ = job.key;
                writing_active_ = true;
            }
            cv_space_.notify_one();
            WriteJobToDisk(job);
            {
                std::lock_guard lk(mu_);
                const std::string done_key = std::move(active_write_key_);
                active_write_key_.clear();
                writing_active_ = false;
                if (ram_evicted_post_hud_ && !done_key.empty()) {
                    bool requeued = false;
                    for (const auto& j : pending_) {
                        if (j.key == done_key) { requeued = true; break; }
                    }
                    if (!requeued) {
                        if (auto it = ram_cache_.find(done_key); it != ram_cache_.end()) {
                            ram_bytes_ -= it->second.bytes.size();
                            ram_cache_.erase(it);
                            if (ram_cache_.empty()) {
                                RamCacheMap{}.swap(ram_cache_);
                                ram_bytes_ = 0;
                            }
                        }
                    }
                }
                if (pending_.empty()) cv_idle_.notify_all();
            }
        }
    }

    void WriteJobToDisk(const WriteJob& job) noexcept {
        try {
            if (job.dir.empty() || job.data.empty()) return;
            Header hdr{};
            std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
            hdr.version = kFormatVersion;
            hdr.binary_format = job.binary_format;
            hdr.binary_size = static_cast<std::uint32_t>(job.data.size());
            hdr.crc32 = ComputeCrc32(job.data.data(), job.data.size());

            const std::uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
            const std::filesystem::path final_path = job.dir / (job.key + ".bin");
            const std::filesystem::path tmp_path = job.dir / (job.key + ".tmp." + std::to_string(seq));
            std::error_code ec;
            {
                std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
                if (!out) return;
                out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
                out.write(reinterpret_cast<const char*>(job.data.data()), static_cast<std::streamsize>(job.data.size()));
                if (!out) { std::filesystem::remove(tmp_path, ec); return; }
            }
            if (!nemc::RenameFileAtomic(tmp_path, final_path)) {
                std::filesystem::remove(tmp_path, ec);
            }
        } catch (...) {}
    }

    static bool ReadBinaryFile(const std::filesystem::path& path,
                               std::uint32_t& out_format,
                               std::vector<std::uint8_t>& out_binary) {
        std::error_code ec;
        const auto fsz = std::filesystem::file_size(path, ec);
        if (ec || fsz < sizeof(Header) || fsz > sizeof(Header) + kMaxBinaryBytes) return false;
        std::ifstream in(path, std::ios::binary);
        if (!in) return false;
        Header hdr{};
        in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
        if (in.gcount() != static_cast<std::streamsize>(sizeof(hdr))) return false;
        if (std::memcmp(hdr.magic, kMagic, sizeof(kMagic)) != 0 || hdr.version != kFormatVersion) return false;
        if (hdr.binary_size == 0 || hdr.binary_size > kMaxBinaryBytes ||
            static_cast<std::uint64_t>(hdr.binary_size) + sizeof(Header) != fsz) {
            return false;
        }
        out_binary.resize(hdr.binary_size);
        in.read(reinterpret_cast<char*>(out_binary.data()), static_cast<std::streamsize>(hdr.binary_size));
        if (in.gcount() != static_cast<std::streamsize>(hdr.binary_size) ||
            ComputeCrc32(out_binary.data(), out_binary.size()) != hdr.crc32) {
            out_binary.clear();
            return false;
        }
        out_format = hdr.binary_format;
        return true;
    }

    static std::uint32_t ComputeCrc32(const std::uint8_t* data, std::size_t size) noexcept {
        static const auto kTable = []() {
            std::array<std::uint32_t, 256> tbl{};
            for (std::uint32_t i = 0; i < 256; ++i) {
                std::uint32_t c = i;
                for (int k = 0; k < 8; ++k) c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
                tbl[i] = c;
            }
            return tbl;
        }();
        std::uint32_t crc = 0xFFFFFFFFU;
        for (std::size_t i = 0; i < size; ++i) crc = kTable[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
        return crc ^ 0xFFFFFFFFU;
    }

    std::mutex lifecycle_mu_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable cv_idle_;
    std::condition_variable cv_space_;
    std::filesystem::path cache_dir_;
    bool has_warm_entries_ = false;
    bool stopping_ = false;
    bool writing_active_ = false;
    bool preload_started_ = false;
    bool preload_complete_ = false;
    bool ram_cache_overflowed_ = false;
    bool ram_evicted_post_hud_ = false;
    std::atomic<bool> preload_cancel_{false};
    mutable std::atomic<std::uint64_t> disk_fallback_reads_{0};
    std::string active_write_key_;
    std::deque<WriteJob> pending_;
    std::thread writer_;
    std::thread preloader_;
    RamCacheMap ram_cache_;
    std::size_t ram_bytes_ = 0;
    std::atomic<std::uint64_t> tmp_seq_{0};
};

} // namespace nemc::thunk::graphics::detail
