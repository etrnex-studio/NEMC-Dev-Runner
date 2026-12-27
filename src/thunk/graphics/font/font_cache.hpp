// SPDX-License-Identifier: Apache-2.0
// Generic font-name normalizer, 8-bit grayscale coverage LRU cache (8 MiB), and bounded Measure cache.
#pragma once

#include "nemc/thunk/font_rasterizer.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::font::detail {

enum class GenericFontAlias : std::uint8_t {
    None = 0,
    Sans = 1,
    Serif = 2,
    Monospace = 3,
};

[[nodiscard]] inline char AsciiToLower(char ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : ch;
}

[[nodiscard]] inline bool AsciiEqualsIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (AsciiToLower(a[i]) != AsciiToLower(b[i])) return false;
    }
    return true;
}

[[nodiscard]] inline std::string_view StripFontPathAndExt(std::string_view font_name) noexcept {
    const std::size_t slash = font_name.find_last_of("/\\");
    std::string_view base = (slash == std::string_view::npos) ? font_name : font_name.substr(slash + 1);
    if (const std::size_t dot = base.find_last_of('.'); dot != std::string_view::npos) {
        const std::string_view ext = base.substr(dot);
        if (AsciiEqualsIgnoreCase(ext, ".ttf") ||
            AsciiEqualsIgnoreCase(ext, ".otf") ||
            AsciiEqualsIgnoreCase(ext, ".ttc")) {
            base = base.substr(0, dot);
        }
    }
    return base;
}

[[nodiscard]] inline std::string NormalizeFontFamilyKey(std::string_view font_name) {
    const std::string_view base = StripFontPathAndExt(font_name);
    std::string key;
    key.reserve(base.size());
    for (char ch : base) {
        key.push_back(AsciiToLower(ch));
    }
    return key;
}

// Pure CSS/system generic aliases only (zero hardcoded APK/game font allowlists).
[[nodiscard]] inline GenericFontAlias ClassifyGenericFontAlias(std::string_view lower_key) noexcept {
    if (lower_key.empty() || lower_key == "default" || lower_key == "sans-serif") {
        return GenericFontAlias::Sans;
    }
    if (lower_key == "serif") {
        return GenericFontAlias::Serif;
    }
    if (lower_key == "monospace") {
        return GenericFontAlias::Monospace;
    }
    return GenericFontAlias::None;
}

// Keyed strictly on geometry/rasterization parameters (excludes color_rgba, stroke_rgba,
// premultiply_alpha, and flip_y so hover/fade tint changes hit the 8-bit coverage LRU at 100%).
struct GlyphCoverageCacheKey {
    std::wstring face;
    std::string text;
    std::int32_t px_tenths = 0;
    std::int32_t max_width = 0;
    std::int32_t max_height = 0;
    std::int32_t stroke_tenths = 0;
    std::uint16_t flags = 0;

    bool operator==(const GlyphCoverageCacheKey& o) const noexcept = default;
};

struct GlyphCoverageCacheHash {
    [[nodiscard]] std::size_t operator()(const GlyphCoverageCacheKey& k) const noexcept {
        std::size_t h = std::hash<std::wstring>{}(k.face);
        auto mix = [&](std::size_t v) noexcept {
            h ^= v + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
        };
        mix(std::hash<std::string>{}(k.text));
        mix(static_cast<std::size_t>(static_cast<std::uint32_t>(k.px_tenths)));
        mix(static_cast<std::size_t>(static_cast<std::uint32_t>(k.max_width)));
        mix(static_cast<std::size_t>(static_cast<std::uint32_t>(k.max_height)));
        mix(static_cast<std::size_t>(static_cast<std::uint32_t>(k.stroke_tenths)));
        mix(static_cast<std::size_t>(k.flags));
        return h;
    }
};

inline constexpr std::uint16_t kCoverageFlagVAlignMask = static_cast<std::uint16_t>(0x3U << 7);

[[nodiscard]] inline GlyphCoverageCacheKey MakeGlyphCoverageCacheKey(std::wstring face,
                                                                     const FontRasterizeRequest& req,
                                                                     float clamped_px,
                                                                     bool include_v_align = true) {
    GlyphCoverageCacheKey key{};
    key.face = std::move(face);
    key.text = req.text;
    key.px_tenths = static_cast<std::int32_t>(std::lround(clamped_px * 10.0f));
    key.max_width = req.max_width;
    key.max_height = req.max_height;
    key.stroke_tenths = req.stroke_enabled
        ? static_cast<std::int32_t>(std::lround(std::clamp(req.stroke_size, 0.0f, 32.0f) * 10.0f))
        : 0;
    std::uint16_t flags = 0U;
    if (req.bold) flags |= 1U << 0;
    if (req.italic) flags |= 1U << 1;
    if (req.underline) flags |= 1U << 2;
    if (req.stroke_enabled) flags |= 1U << 3;
    if (req.tight_glyph_metrics) flags |= 1U << 4;
    flags |= static_cast<std::uint16_t>((static_cast<std::uint16_t>(req.h_align) & 0x3U) << 5);
    if (include_v_align) {
        flags |= static_cast<std::uint16_t>((static_cast<std::uint16_t>(req.v_align) & 0x3U) << 7);
    }
    key.flags = flags;
    return key;
}

[[nodiscard]] inline GlyphCoverageCacheKey MakeFontMeasureCacheKey(std::wstring face,
                                                                   const FontRasterizeRequest& req,
                                                                   float clamped_px) {
    return MakeGlyphCoverageCacheKey(std::move(face), req, clamped_px, /*include_v_align=*/false);
}

[[nodiscard]] inline GlyphCoverageCacheKey ToMeasureCacheKey(GlyphCoverageCacheKey key) noexcept {
    key.flags = static_cast<std::uint16_t>(key.flags & ~kCoverageFlagVAlignMask);
    return key;
}

struct CachedCoverageMask {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    bool used_host_font = true;
    std::vector<std::uint8_t> coverage; // 1 byte per pixel (4x denser than RGBA8888)
};

class GlyphCoverageLruCache {
public:
    static constexpr std::size_t kDefaultMaxBytes = 8ULL * 1024 * 1024;
    static constexpr std::size_t kDefaultMaxEntryBytes = 1ULL * 1024 * 1024;

    explicit GlyphCoverageLruCache(std::size_t max_bytes = kDefaultMaxBytes,
                                   std::size_t max_entry_bytes = kDefaultMaxEntryBytes) noexcept
        : max_bytes_(max_bytes), max_entry_bytes_(max_entry_bytes) {}

    [[nodiscard]] std::shared_ptr<const CachedCoverageMask> Get(const GlyphCoverageCacheKey& key) const {
        std::lock_guard lk(mu_);
        auto it = map_.find(key);
        if (it == map_.end()) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            return nullptr;
        }
        lru_.splice(lru_.begin(), lru_, it->second);
        hits_.fetch_add(1, std::memory_order_relaxed);
        return it->second->mask;
    }

    void Put(GlyphCoverageCacheKey key, std::shared_ptr<const CachedCoverageMask> mask) const {
        if (!mask) return;
        const std::size_t bytes = mask->coverage.size();
        if (bytes == 0 || bytes > max_entry_bytes_ || bytes > max_bytes_) return;

        std::lock_guard lk(mu_);
        if (auto it = map_.find(key); it != map_.end()) {
            current_bytes_ -= it->second->bytes;
            it->second->mask = std::move(mask);
            it->second->bytes = bytes;
            current_bytes_ += bytes;
            lru_.splice(lru_.begin(), lru_, it->second);
            EvictLocked(0);
            return;
        }

        EvictLocked(bytes);
        lru_.push_front(Entry{std::move(key), bytes, std::move(mask)});
        auto front_it = lru_.begin();
        map_.emplace(front_it->key, front_it);
        current_bytes_ += bytes;
    }

    void Clear() noexcept {
        std::lock_guard lk(mu_);
        map_.clear();
        lru_.clear();
        current_bytes_ = 0;
    }

    [[nodiscard]] std::uint64_t Hits() const noexcept { return hits_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::uint64_t Misses() const noexcept { return misses_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::size_t CurrentBytes() const noexcept {
        std::lock_guard lk(mu_);
        return current_bytes_;
    }
    [[nodiscard]] std::size_t MaxBytes() const noexcept { return max_bytes_; }

private:
    struct Entry {
        GlyphCoverageCacheKey key;
        std::size_t bytes = 0;
        std::shared_ptr<const CachedCoverageMask> mask;
    };

    void EvictLocked(std::size_t incoming_bytes) const noexcept {
        while (!lru_.empty() && current_bytes_ + incoming_bytes > max_bytes_) {
            const auto& victim = lru_.back();
            current_bytes_ -= victim.bytes;
            map_.erase(victim.key);
            lru_.pop_back();
        }
    }

    std::size_t max_bytes_ = kDefaultMaxBytes;
    std::size_t max_entry_bytes_ = kDefaultMaxEntryBytes;
    mutable std::mutex mu_;
    mutable std::size_t current_bytes_ = 0;
    mutable std::list<Entry> lru_;
    mutable std::unordered_map<GlyphCoverageCacheKey, std::list<Entry>::iterator, GlyphCoverageCacheHash> map_;
    mutable std::atomic<std::uint64_t> hits_{0};
    mutable std::atomic<std::uint64_t> misses_{0};
};

class FontMeasureLruCache {
public:
    static constexpr std::size_t kDefaultMaxEntries = 2048U;

    explicit FontMeasureLruCache(std::size_t max_entries = kDefaultMaxEntries) noexcept
        : max_entries_(max_entries) {}

    [[nodiscard]] bool Get(const GlyphCoverageCacheKey& key,
                           std::uint32_t& out_width,
                           std::uint32_t& out_height) const noexcept {
        std::lock_guard lk(mu_);
        auto it = map_.find(key);
        if (it == map_.end()) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        lru_.splice(lru_.begin(), lru_, it->second);
        out_width = it->second->width;
        out_height = it->second->height;
        hits_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    void Put(GlyphCoverageCacheKey key, std::uint32_t width, std::uint32_t height) const {
        if (max_entries_ == 0U) return;
        std::lock_guard lk(mu_);
        if (auto it = map_.find(key); it != map_.end()) {
            it->second->width = width;
            it->second->height = height;
            lru_.splice(lru_.begin(), lru_, it->second);
            return;
        }
        while (lru_.size() >= max_entries_) {
            map_.erase(lru_.back().key);
            lru_.pop_back();
        }
        lru_.push_front(Entry{std::move(key), width, height});
        auto front_it = lru_.begin();
        map_.emplace(front_it->key, front_it);
    }

    void Clear() noexcept {
        std::lock_guard lk(mu_);
        map_.clear();
        lru_.clear();
    }

    [[nodiscard]] std::uint64_t Hits() const noexcept { return hits_.load(std::memory_order_relaxed); }
    [[nodiscard]] std::uint64_t Misses() const noexcept { return misses_.load(std::memory_order_relaxed); }

private:
    struct Entry {
        GlyphCoverageCacheKey key;
        std::uint32_t width = 0;
        std::uint32_t height = 0;
    };

    std::size_t max_entries_ = kDefaultMaxEntries;
    mutable std::mutex mu_;
    mutable std::list<Entry> lru_;
    mutable std::unordered_map<GlyphCoverageCacheKey, std::list<Entry>::iterator, GlyphCoverageCacheHash> map_;
    mutable std::atomic<std::uint64_t> hits_{0};
    mutable std::atomic<std::uint64_t> misses_{0};
};

} // namespace nemc::thunk::graphics::font::detail
