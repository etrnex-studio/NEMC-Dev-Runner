// SPDX-License-Identifier: Apache-2.0
// Persistent disk shader program binary cache with 128-bit key hashing, CRC32 check & atomic write.
#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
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

    void SetCacheDir(const std::filesystem::path& dir) {
        cache_dir_ = dir;
        has_warm_entries_ = false;
        if (cache_dir_.empty()) return;
        std::error_code ec;
        std::filesystem::create_directories(cache_dir_, ec);
        if (ec) {
            cache_dir_.clear();
            return;
        }
        for (const auto& entry : std::filesystem::directory_iterator(cache_dir_, ec)) {
            if (ec) break;
            if (entry.is_regular_file(ec) && entry.path().extension() == ".bin") {
                has_warm_entries_ = true;
                break;
            }
        }
    }

    [[nodiscard]] bool IsEnabled() const noexcept { return !cache_dir_.empty(); }
    [[nodiscard]] bool IsWarm() const noexcept { return !cache_dir_.empty() && has_warm_entries_; }
    [[nodiscard]] const std::filesystem::path& CacheDir() const noexcept { return cache_dir_; }

    // Computes a collision-resistant 128-bit hex key from driver fingerprint, shaders & attrib bindings.
    [[nodiscard]] static std::string ComputeKey(
        std::string_view driver_fingerprint,
        const std::vector<ShaderCacheKeyPart>& sorted_shaders,
        const std::vector<std::pair<std::uint32_t, std::string>>& sorted_attribs) {
        // Two independent 64-bit FNV-1a / splitmix streams with distinct seeds & primes.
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
            // Domain separator.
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
        if (cache_dir_.empty() || key.size() != 32) return false;
        const std::filesystem::path path = cache_dir_ / (std::string(key) + ".bin");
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
        if (in.gcount() != static_cast<std::streamsize>(hdr.binary_size)) {
            out_binary.clear();
            return false;
        }
        if (ComputeCrc32(out_binary.data(), out_binary.size()) != hdr.crc32) {
            out_binary.clear();
            return false;
        }
        out_format = hdr.binary_format;
        return true;
    }

    bool Store(std::string_view key,
               std::uint32_t binary_format,
               const std::uint8_t* data,
               std::size_t size) {
        if (cache_dir_.empty() || key.size() != 32 || !data || size == 0 || size > kMaxBinaryBytes) return false;

        Header hdr{};
        std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
        hdr.version = kFormatVersion;
        hdr.binary_format = binary_format;
        hdr.binary_size = static_cast<std::uint32_t>(size);
        hdr.crc32 = ComputeCrc32(data, size);

        const std::uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
        const std::filesystem::path final_path = cache_dir_ / (std::string(key) + ".bin");
        const std::filesystem::path tmp_path = cache_dir_ / (std::string(key) + ".tmp." + std::to_string(seq));
        {
            std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
            if (!out) return false;
            out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
            out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
            if (!out) {
                std::error_code rm_ec;
                std::filesystem::remove(tmp_path, rm_ec);
                return false;
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmp_path, final_path, ec);
        if (ec) {
            // Windows rename may fail if destination exists concurrently; remove & retry once.
            std::error_code rm_ec;
            std::filesystem::remove(final_path, rm_ec);
            ec.clear();
            std::filesystem::rename(tmp_path, final_path, ec);
            if (ec) {
                std::filesystem::remove(tmp_path, rm_ec);
                return false;
            }
        }
        has_warm_entries_ = true;
        return true;
    }

    void Remove(std::string_view key) noexcept {
        if (cache_dir_.empty() || key.size() != 32) return;
        std::error_code ec;
        std::filesystem::remove(cache_dir_ / (std::string(key) + ".bin"), ec);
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

    std::filesystem::path cache_dir_;
    bool has_warm_entries_ = false;
    std::atomic<std::uint64_t> tmp_seq_{0};
};

} // namespace nemc::thunk::graphics::detail
