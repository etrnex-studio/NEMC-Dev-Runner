// SPDX-License-Identifier: Apache-2.0
// Async persistent ASTC disk cache: legacy v1 RGBA8 (.astcbin) and v2 BC7 (.astcbc7) via MapViewOfFile.
// Transcodes decoded ASTC RGBA8 to BC7 asynchronously on a background EcoQoS worker with atomic rename.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/host_thread_qos.hpp"
#include "thunk/graphics/astc/astc_mmap_view.hpp"
#include "thunk/graphics/astc/bc7_encoder.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::astc {

class AstcDiskCache {
public:
    static constexpr std::uint32_t kFormatVersion = 1U;
    static constexpr std::uint32_t kFormatVersionV2 = 2U;
    static constexpr std::size_t kMinPixelsToCache = 16ULL;
    static constexpr std::size_t kMaxEntryBytes = 16ULL * 1024 * 1024;
    static constexpr std::uint32_t kMaxDiskEntries = 4096U;
    static constexpr std::size_t kMaxQueuedWrites = 256U;
    static constexpr std::size_t kWriterCount = 2U;

    using Bc7EncodedCallback = std::function<void(std::vector<std::uint8_t>&&, std::uint32_t)>;

    AstcDiskCache() = default;
    ~AstcDiskCache() { Shutdown(); }

    AstcDiskCache(const AstcDiskCache&) = delete;
    AstcDiskCache& operator=(const AstcDiskCache&) = delete;

    void SetCacheDir(const std::filesystem::path& dir) {
        Shutdown();
        std::lock_guard lk(mu_);
        cache_dir_.clear();
        entry_count_.store(0, std::memory_order_relaxed);
        if (dir.empty()) return;
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec) return;
        std::uint32_t existing = 0;
        for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
            if (ec) break;
            if (!entry.is_regular_file(ec)) continue;
            const auto ext = entry.path().extension();
            if (ext == ".astcbin" || ext == ".astcbc7") ++existing;
        }
        cache_dir_ = dir;
        entry_count_.store(existing, std::memory_order_relaxed);
    }

    void Flush() noexcept {
        std::unique_lock lk(mu_);
        cv_idle_.wait(lk, [this]() { return stopping_ || (pending_.empty() && active_writers_ == 0U); });
    }

    void Shutdown() noexcept {
        std::lock_guard lifecycle_lk(lifecycle_mu_);
        std::array<std::thread, kWriterCount> to_join{};
        {
            std::lock_guard lk(mu_);
            stopping_ = true;
            pending_.clear();
            for (std::size_t i = 0; i < kWriterCount; ++i) to_join[i] = std::move(writers_[i]);
        }
        cv_.notify_all();
        cv_idle_.notify_all();
        for (auto& t : to_join) {
            if (t.joinable()) t.join();
        }
        {
            std::lock_guard lk(mu_);
            stopping_ = false;
        }
    }

    [[nodiscard]] bool IsEnabled() const noexcept {
        std::lock_guard lk(mu_);
        return !cache_dir_.empty();
    }

    [[nodiscard]] MappedBc7View LoadBc7Mapped(std::uint64_t h1, std::uint64_t h2,
                                              std::uint32_t ifmt, std::int32_t w,
                                              std::int32_t h, std::int32_t image_size,
                                              std::uint32_t expected_gl_fmt) const {
        if (w <= 0 || h <= 0) return {};
        const std::size_t expected_bytes = ComputeBc7ImageBytes(w, h);
        if (expected_bytes == 0 || expected_bytes > kMaxEntryBytes) return {};

        std::filesystem::path dir;
        {
            std::lock_guard lk(mu_);
            if (cache_dir_.empty()) return {};
            dir = cache_dir_;
        }
        const std::filesystem::path path = dir / MakeFileName(h1, h2, ".astcbc7");
        return MappedBc7View::OpenFile(
            path, expected_bytes,
            [&](const AstcDiskHeaderV2& hdr, const std::uint8_t* payload, std::size_t sz) noexcept {
                return std::memcmp(hdr.magic, kMagic, sizeof(kMagic)) == 0 &&
                       hdr.version == kFormatVersionV2 && hdr.ifmt == ifmt &&
                       hdr.width == w && hdr.height == h && hdr.image_size == image_size &&
                       hdr.payload_bytes == static_cast<std::uint32_t>(sz) &&
                       hdr.host_gl_fmt == expected_gl_fmt && (hdr.flags & 1U) != 0U &&
                       FastHash64(payload, sz) == hdr.payload_hash;
            });
    }

    [[nodiscard]] std::shared_ptr<const std::vector<std::uint8_t>> Load(
        std::uint64_t h1, std::uint64_t h2, std::uint32_t ifmt,
        std::int32_t w, std::int32_t h, std::int32_t image_size) const {
        if (w <= 0 || h <= 0) return nullptr;
        const std::size_t pixels = static_cast<std::size_t>(w) * static_cast<std::size_t>(h);
        if (pixels < kMinPixelsToCache) return nullptr;
        const std::size_t expected_bytes = pixels * 4ULL;
        if (expected_bytes > kMaxEntryBytes) return nullptr;

        std::filesystem::path dir;
        {
            std::lock_guard lk(mu_);
            if (cache_dir_.empty()) return nullptr;
            dir = cache_dir_;
        }
        const std::filesystem::path path = dir / MakeFileName(h1, h2, ".astcbin");
        std::error_code ec;
        const auto fsz = std::filesystem::file_size(path, ec);
        if (ec || fsz != sizeof(HeaderV1) + expected_bytes) return nullptr;

        std::ifstream in(path, std::ios::binary);
        if (!in) return nullptr;
        HeaderV1 hdr{};
        in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
        if (in.gcount() != static_cast<std::streamsize>(sizeof(hdr))) return nullptr;
        if (std::memcmp(hdr.magic, kMagic, sizeof(kMagic)) != 0 || hdr.version != kFormatVersion ||
            hdr.ifmt != ifmt || hdr.width != w || hdr.height != h || hdr.image_size != image_size ||
            hdr.rgba_bytes != static_cast<std::uint32_t>(expected_bytes)) {
            return nullptr;
        }
        auto buf = std::make_shared<std::vector<std::uint8_t>>(expected_bytes);
        in.read(reinterpret_cast<char*>(buf->data()), static_cast<std::streamsize>(expected_bytes));
        if (in.gcount() != static_cast<std::streamsize>(expected_bytes)) return nullptr;
        if (FastHash64(buf->data(), buf->size()) != hdr.payload_hash) return nullptr;
        return buf;
    }

    void Store(std::uint64_t h1, std::uint64_t h2, std::uint32_t ifmt,
               std::int32_t w, std::int32_t h, std::int32_t image_size,
               std::shared_ptr<const std::vector<std::uint8_t>> rgba) {
        EnqueueWrite(h1, h2, ifmt, w, h, image_size, std::move(rgba), false, 0U, {}, kMinPixelsToCache);
    }

    void StoreBc7Async(std::uint64_t h1, std::uint64_t h2, std::uint32_t ifmt,
                       std::int32_t w, std::int32_t h, std::int32_t image_size,
                       std::shared_ptr<const std::vector<std::uint8_t>> rgba,
                       std::uint32_t host_gl_fmt,
                       Bc7EncodedCallback on_encoded = {},
                       std::size_t min_pixels = kMinPixelsToCache) {
        EnqueueWrite(h1, h2, ifmt, w, h, image_size, std::move(rgba), true, host_gl_fmt,
                     std::move(on_encoded), min_pixels);
    }

private:
    static constexpr char kMagic[8] = {'N', 'E', 'M', 'C', 'A', 'S', 'T', 'C'};

    struct HeaderV1 {
        char magic[8]{};
        std::uint32_t version = 0;
        std::uint32_t ifmt = 0;
        std::int32_t width = 0;
        std::int32_t height = 0;
        std::int32_t image_size = 0;
        std::uint32_t rgba_bytes = 0;
        std::uint64_t payload_hash = 0;
    };
    static_assert(sizeof(HeaderV1) == 40);

    struct WriteJob {
        std::filesystem::path dir;
        std::uint64_t h1 = 0;
        std::uint64_t h2 = 0;
        std::uint32_t ifmt = 0;
        std::int32_t width = 0;
        std::int32_t height = 0;
        std::int32_t image_size = 0;
        bool encode_bc7 = false;
        std::uint32_t host_gl_fmt = 0;
        std::shared_ptr<const std::vector<std::uint8_t>> rgba;
        Bc7EncodedCallback on_encoded;
    };

    struct InFlightKey {
        std::uint64_t h1 = 0;
        std::uint64_t h2 = 0;
        bool encode_bc7 = false;
    };

    void EnqueueWrite(std::uint64_t h1, std::uint64_t h2, std::uint32_t ifmt,
                      std::int32_t w, std::int32_t h, std::int32_t image_size,
                      std::shared_ptr<const std::vector<std::uint8_t>> rgba,
                      bool encode_bc7, std::uint32_t host_gl_fmt,
                      Bc7EncodedCallback on_encoded, std::size_t min_pixels) {
        if (!rgba || w <= 0 || h <= 0) return;
        const std::size_t pixels = static_cast<std::size_t>(w) * static_cast<std::size_t>(h);
        if (pixels < min_pixels || rgba->size() != pixels * 4ULL || rgba->size() > kMaxEntryBytes) return;
        if (entry_count_.load(std::memory_order_relaxed) >= kMaxDiskEntries) return;
        {
            std::lock_guard lk(mu_);
            if (cache_dir_.empty() || stopping_ || pending_.size() >= kMaxQueuedWrites) return;
            for (const auto& j : pending_) {
                if (j.h1 == h1 && j.h2 == h2 && j.encode_bc7 == encode_bc7) return;
            }
            for (const auto& f : in_flight_) {
                if (f.h1 == h1 && f.h2 == h2 && f.encode_bc7 == encode_bc7) return;
            }
            for (std::size_t i = 0; i < kWriterCount; ++i) {
                if (!writers_[i].joinable()) writers_[i] = std::thread([this]() { WriterMain(); });
            }
            pending_.push_back(WriteJob{cache_dir_, h1, h2, ifmt, w, h, image_size, encode_bc7,
                                        host_gl_fmt, std::move(rgba), std::move(on_encoded)});
        }
        cv_.notify_one();
    }

    void WriterMain() {
        (void)nemc::ApplyCurrentThreadQos(nemc::ThreadQosTier::BackgroundUtility);
        while (true) {
            WriteJob job{};
            {
                std::unique_lock lk(mu_);
                cv_.wait(lk, [this]() { return stopping_ || !pending_.empty(); });
                if (stopping_) return;
                if (pending_.empty()) continue;
                job = std::move(pending_.front());
                pending_.pop_front();
                in_flight_.push_back(InFlightKey{job.h1, job.h2, job.encode_bc7});
                ++active_writers_;
            }
            if (job.encode_bc7) WriteBc7JobToDisk(job);
            else WriteRgbaJobToDisk(job);
            {
                std::lock_guard lk(mu_);
                for (auto it = in_flight_.begin(); it != in_flight_.end(); ++it) {
                    if (it->h1 == job.h1 && it->h2 == job.h2 && it->encode_bc7 == job.encode_bc7) {
                        in_flight_.erase(it);
                        break;
                    }
                }
                if (active_writers_ > 0U) --active_writers_;
                if (pending_.empty() && active_writers_ == 0U) cv_idle_.notify_all();
            }
        }
    }

    void WriteBc7JobToDisk(WriteJob& job) noexcept {
        try {
            if (!job.rgba || entry_count_.load(std::memory_order_relaxed) >= kMaxDiskEntries) return;
            const std::string fname = MakeFileName(job.h1, job.h2, ".astcbc7");
            std::error_code ec;
            if (std::filesystem::exists(job.dir / fname, ec)) return;

            std::vector<std::uint8_t> bc7;
            EncodeRgba8ToBc7(job.rgba->data(), job.width, job.height, bc7);
            if (bc7.empty()) return;

            AstcDiskHeaderV2 hdr{};
            std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
            hdr.version = kFormatVersionV2;
            hdr.ifmt = job.ifmt;
            hdr.width = job.width;
            hdr.height = job.height;
            hdr.image_size = job.image_size;
            hdr.payload_bytes = static_cast<std::uint32_t>(bc7.size());
            hdr.host_gl_fmt = job.host_gl_fmt;
            hdr.flags = 1U;
            hdr.payload_hash = FastHash64(bc7.data(), bc7.size());

            if (WriteAtomicFile(job.dir, fname, &hdr, sizeof(hdr), bc7.data(), bc7.size())) {
                entry_count_.fetch_add(1, std::memory_order_relaxed);
                if (job.on_encoded) job.on_encoded(std::move(bc7), job.host_gl_fmt);
            }
        } catch (...) {}
    }

    void WriteRgbaJobToDisk(const WriteJob& job) noexcept {
        try {
            if (!job.rgba || entry_count_.load(std::memory_order_relaxed) >= kMaxDiskEntries) return;
            const std::string fname = MakeFileName(job.h1, job.h2, ".astcbin");
            std::error_code ec;
            if (std::filesystem::exists(job.dir / fname, ec)) return;

            HeaderV1 hdr{};
            std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
            hdr.version = kFormatVersion;
            hdr.ifmt = job.ifmt;
            hdr.width = job.width;
            hdr.height = job.height;
            hdr.image_size = job.image_size;
            hdr.rgba_bytes = static_cast<std::uint32_t>(job.rgba->size());
            hdr.payload_hash = FastHash64(job.rgba->data(), job.rgba->size());

            if (WriteAtomicFile(job.dir, fname, &hdr, sizeof(hdr), job.rgba->data(), job.rgba->size())) {
                entry_count_.fetch_add(1, std::memory_order_relaxed);
            }
        } catch (...) {}
    }

    bool WriteAtomicFile(const std::filesystem::path& dir, const std::string& fname,
                         const void* hdr, std::size_t hdr_bytes,
                         const std::uint8_t* payload, std::size_t payload_bytes) noexcept {
        try {
            const std::uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
            const std::filesystem::path final_path = dir / fname;
            const std::filesystem::path tmp_path = dir / (fname + ".tmp." + std::to_string(seq));
            std::error_code ec;
            {
                std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
                if (!out) return false;
                out.write(static_cast<const char*>(hdr), static_cast<std::streamsize>(hdr_bytes));
                out.write(reinterpret_cast<const char*>(payload), static_cast<std::streamsize>(payload_bytes));
                if (!out) { std::filesystem::remove(tmp_path, ec); return false; }
            }
            if (!nemc::RenameFileAtomic(tmp_path, final_path)) {
                std::filesystem::remove(tmp_path, ec);
                return false;
            }
            return true;
        } catch (...) {
            return false;
        }
    }

    static std::string MakeFileName(std::uint64_t h1, std::uint64_t h2, const char* ext) {
        static constexpr char kHex[] = "0123456789abcdef";
        const std::size_t ext_len = std::strlen(ext);
        std::string s(32 + ext_len, '0');
        for (int i = 0; i < 16; ++i) {
            s[static_cast<std::size_t>(i)]      = kHex[(h1 >> ((15 - i) * 4)) & 0xFU];
            s[static_cast<std::size_t>(16 + i)] = kHex[(h2 >> ((15 - i) * 4)) & 0xFU];
        }
        std::memcpy(s.data() + 32, ext, ext_len);
        return s;
    }

    static std::uint64_t FastHash64(const std::uint8_t* data, std::size_t n) noexcept {
        constexpr std::uint64_t kP = 0x9E3779B185EBCA87ULL;
        std::uint64_t h = 0xCBF29CE484222325ULL ^ static_cast<std::uint64_t>(n);
        std::size_t i = 0;
        for (; i + 8 <= n; i += 8) {
            std::uint64_t w = 0;
            std::memcpy(&w, data + i, 8);
            h = (h ^ w) * kP;
            h ^= h >> 31;
        }
        if (i < n) {
            std::uint64_t tail = 0;
            std::memcpy(&tail, data + i, n - i);
            h = (h ^ tail) * kP;
        }
        return h ^ (h >> 33);
    }

    std::mutex lifecycle_mu_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable cv_idle_;
    std::filesystem::path cache_dir_;
    std::deque<WriteJob> pending_;
    std::vector<InFlightKey> in_flight_;
    std::array<std::thread, kWriterCount> writers_{};
    bool stopping_ = false;
    std::size_t active_writers_ = 0U;
    std::atomic<std::uint32_t> entry_count_{0};
    std::atomic<std::uint64_t> tmp_seq_{0};
};

} // namespace nemc::thunk::graphics::astc
