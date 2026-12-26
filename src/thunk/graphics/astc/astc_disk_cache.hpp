// SPDX-License-Identifier: Apache-2.0
// Async persistent disk cache for software-decoded ASTC RGBA8 textures with 128-bit hash & atomic write.
#pragma once

#include "nemc/common/host_thread_qos.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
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
    static constexpr std::size_t kMinPixelsToCache = 64ULL * 64ULL;
    static constexpr std::size_t kMaxEntryBytes = 16ULL * 1024 * 1024;
    static constexpr std::uint32_t kMaxDiskEntries = 512U;
    static constexpr std::size_t kMaxQueuedWrites = 16U;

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
            if (entry.is_regular_file(ec) && entry.path().extension() == ".astcbin") ++existing;
        }
        cache_dir_ = dir;
        entry_count_.store(existing, std::memory_order_relaxed);
    }

    void Shutdown() noexcept {
        std::lock_guard lifecycle_lk(lifecycle_mu_);
        std::thread to_join;
        {
            std::lock_guard lk(mu_);
            stopping_ = true;
            to_join = std::move(writer_);
        }
        cv_.notify_all();
        if (to_join.joinable()) to_join.join();
        {
            std::lock_guard lk(mu_);
            stopping_ = false;
        }
    }

    [[nodiscard]] bool IsEnabled() const noexcept {
        std::lock_guard lk(mu_);
        return !cache_dir_.empty();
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
        const std::filesystem::path path = dir / MakeFileName(h1, h2);
        std::error_code ec;
        const auto fsz = std::filesystem::file_size(path, ec);
        if (ec || fsz != sizeof(Header) + expected_bytes) return nullptr;

        std::ifstream in(path, std::ios::binary);
        if (!in) return nullptr;
        Header hdr{};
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

    // Non-blocking enqueue for background EcoQoS/BELOW_NORMAL persistence (drops if queue is full).
    void Store(std::uint64_t h1, std::uint64_t h2, std::uint32_t ifmt,
               std::int32_t w, std::int32_t h, std::int32_t image_size,
               std::shared_ptr<const std::vector<std::uint8_t>> rgba) {
        if (!rgba || w <= 0 || h <= 0) return;
        const std::size_t pixels = static_cast<std::size_t>(w) * static_cast<std::size_t>(h);
        if (pixels < kMinPixelsToCache || rgba->size() != pixels * 4ULL || rgba->size() > kMaxEntryBytes) return;
        if (entry_count_.load(std::memory_order_relaxed) >= kMaxDiskEntries) return;

        {
            std::lock_guard lk(mu_);
            if (cache_dir_.empty() || stopping_ || pending_.size() >= kMaxQueuedWrites) return;
            for (const auto& j : pending_) {
                if (j.h1 == h1 && j.h2 == h2) return;
            }
            if (!writer_.joinable()) {
                writer_ = std::thread([this]() { WriterMain(); });
            }
            pending_.push_back(WriteJob{cache_dir_, h1, h2, ifmt, w, h, image_size, std::move(rgba)});
        }
        cv_.notify_one();
    }

private:
    static constexpr char kMagic[8] = {'N', 'E', 'M', 'C', 'A', 'S', 'T', 'C'};

    struct Header {
        char magic[8]{};
        std::uint32_t version = 0;
        std::uint32_t ifmt = 0;
        std::int32_t width = 0;
        std::int32_t height = 0;
        std::int32_t image_size = 0;
        std::uint32_t rgba_bytes = 0;
        std::uint64_t payload_hash = 0;
    };
    static_assert(sizeof(Header) == 40);

    struct WriteJob {
        std::filesystem::path dir;
        std::uint64_t h1 = 0;
        std::uint64_t h2 = 0;
        std::uint32_t ifmt = 0;
        std::int32_t width = 0;
        std::int32_t height = 0;
        std::int32_t image_size = 0;
        std::shared_ptr<const std::vector<std::uint8_t>> rgba;
    };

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
            }
            WriteJobToDisk(job);
        }
    }

    void WriteJobToDisk(const WriteJob& job) noexcept {
        if (!job.rgba || entry_count_.load(std::memory_order_relaxed) >= kMaxDiskEntries) return;
        const std::string fname = MakeFileName(job.h1, job.h2);
        const std::filesystem::path final_path = job.dir / fname;
        std::error_code ec;
        if (std::filesystem::exists(final_path, ec)) return;

        Header hdr{};
        std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
        hdr.version = kFormatVersion;
        hdr.ifmt = job.ifmt;
        hdr.width = job.width;
        hdr.height = job.height;
        hdr.image_size = job.image_size;
        hdr.rgba_bytes = static_cast<std::uint32_t>(job.rgba->size());
        hdr.payload_hash = FastHash64(job.rgba->data(), job.rgba->size());

        const std::uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
        const std::filesystem::path tmp_path = job.dir / (fname + ".tmp." + std::to_string(seq));
        {
            std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
            if (!out) return;
            out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
            out.write(reinterpret_cast<const char*>(job.rgba->data()), static_cast<std::streamsize>(job.rgba->size()));
            if (!out) {
                std::filesystem::remove(tmp_path, ec);
                return;
            }
        }
        std::filesystem::rename(tmp_path, final_path, ec);
        if (ec) {
            std::filesystem::remove(tmp_path, ec);
            return;
        }
        entry_count_.fetch_add(1, std::memory_order_relaxed);
    }

    static std::string MakeFileName(std::uint64_t h1, std::uint64_t h2) {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string s(32 + 8, '0');
        for (int i = 0; i < 16; ++i) {
            s[static_cast<std::size_t>(i)]      = kHex[(h1 >> ((15 - i) * 4)) & 0xFU];
            s[static_cast<std::size_t>(16 + i)] = kHex[(h2 >> ((15 - i) * 4)) & 0xFU];
        }
        std::memcpy(s.data() + 32, ".astcbin", 8);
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
    std::filesystem::path cache_dir_;
    std::deque<WriteJob> pending_;
    std::thread writer_;
    bool stopping_ = false;
    std::atomic<std::uint32_t> entry_count_{0};
    std::atomic<std::uint64_t> tmp_seq_{0};
};

} // namespace nemc::thunk::graphics::astc
