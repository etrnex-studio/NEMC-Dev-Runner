// SPDX-License-Identifier: Apache-2.0
// Generic font-name normalizer and bounded 8 MiB thread-safe glyph bitmap LRU cache.
#pragma once

#include "nemc/thunk/font_rasterizer.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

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

struct GlyphBitmapCacheKey {
    std::wstring face;
    std::string text;
    std::int32_t px_tenths = 0;
    std::int32_t max_width = 0;
    std::int32_t max_height = 0;
    std::int32_t stroke_tenths = 0;
    std::uint32_t color_rgba = 0;
    std::uint32_t stroke_rgba = 0;
    std::uint16_t flags = 0;

    bool operator==(const GlyphBitmapCacheKey& o) const noexcept = default;
};

struct GlyphBitmapCacheHash {
    [[nodiscard]] std::size_t operator()(const GlyphBitmapCacheKey& k) const noexcept {
        std::size_t h = std::hash<std::wstring>{}(k.face);
        auto mix = [&](std::size_t v) noexcept {
            h ^= v + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
        };
        mix(std::hash<std::string>{}(k.text));
        mix(static_cast<std::size_t>(static_cast<std::uint32_t>(k.px_tenths)));
        mix(static_cast<std::size_t>(static_cast<std::uint32_t>(k.max_width)));
        mix(static_cast<std::size_t>(static_cast<std::uint32_t>(k.max_height)));
        mix(static_cast<std::size_t>(static_cast<std::uint32_t>(k.stroke_tenths)));
        mix(static_cast<std::size_t>(k.color_rgba));
        mix(static_cast<std::size_t>(k.stroke_rgba));
        mix(static_cast<std::size_t>(k.flags));
        return h;
    }
};

[[nodiscard]] inline GlyphBitmapCacheKey MakeGlyphBitmapCacheKey(std::wstring face,
                                                                 const FontRasterizeRequest& req,
                                                                 float clamped_px) {
    GlyphBitmapCacheKey key{};
    key.face = std::move(face);
    key.text = req.text;
    key.px_tenths = static_cast<std::int32_t>(std::lround(clamped_px * 10.0f));
    key.max_width = req.max_width;
    key.max_height = req.max_height;
    key.stroke_tenths = req.stroke_enabled
        ? static_cast<std::int32_t>(std::lround(std::clamp(req.stroke_size, 0.0f, 32.0f) * 10.0f))
        : 0;
    key.color_rgba = (static_cast<std::uint32_t>(req.color_r) << 24) |
                     (static_cast<std::uint32_t>(req.color_g) << 16) |
                     (static_cast<std::uint32_t>(req.color_b) << 8) |
                     static_cast<std::uint32_t>(req.color_a);
    key.stroke_rgba = req.stroke_enabled
        ? ((static_cast<std::uint32_t>(req.stroke_r) << 24) |
           (static_cast<std::uint32_t>(req.stroke_g) << 16) |
           (static_cast<std::uint32_t>(req.stroke_b) << 8) |
           static_cast<std::uint32_t>(req.stroke_a))
        : 0U;
    std::uint16_t flags = 0U;
    if (req.bold) flags |= 1U << 0;
    if (req.italic) flags |= 1U << 1;
    if (req.underline) flags |= 1U << 2;
    if (req.stroke_enabled) flags |= 1U << 3;
    if (req.premultiply_alpha) flags |= 1U << 4;
    if (req.flip_y) flags |= 1U << 5;
    if (req.tight_glyph_metrics) flags |= 1U << 6;
    flags |= static_cast<std::uint16_t>((static_cast<std::uint16_t>(req.h_align) & 0x3U) << 7);
    flags |= static_cast<std::uint16_t>((static_cast<std::uint16_t>(req.v_align) & 0x3U) << 9);
    key.flags = flags;
    return key;
}

class GlyphBitmapLruCache {
public:
    static constexpr std::size_t kDefaultMaxBytes = 8ULL * 1024 * 1024;
    static constexpr std::size_t kDefaultMaxEntryBytes = 1ULL * 1024 * 1024;

    explicit GlyphBitmapLruCache(std::size_t max_bytes = kDefaultMaxBytes,
                                 std::size_t max_entry_bytes = kDefaultMaxEntryBytes) noexcept
        : max_bytes_(max_bytes), max_entry_bytes_(max_entry_bytes) {}

    [[nodiscard]] bool Get(const GlyphBitmapCacheKey& key, FontBitmap& out) const {
        std::lock_guard lk(mu_);
        auto it = map_.find(key);
        if (it == map_.end()) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        lru_.splice(lru_.begin(), lru_, it->second);
        out = it->second->bitmap;
        hits_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    void Put(GlyphBitmapCacheKey key, const FontBitmap& bitmap) const {
        const std::size_t bytes = bitmap.rgba.size();
        if (bytes == 0 || bytes > max_entry_bytes_ || bytes > max_bytes_) return;

        std::lock_guard lk(mu_);
        if (auto it = map_.find(key); it != map_.end()) {
            current_bytes_ -= it->second->bytes;
            it->second->bitmap = bitmap;
            it->second->bytes = bytes;
            current_bytes_ += bytes;
            lru_.splice(lru_.begin(), lru_, it->second);
            EvictLocked(0);
            return;
        }

        EvictLocked(bytes);
        lru_.push_front(Entry{std::move(key), bytes, bitmap});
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
        GlyphBitmapCacheKey key;
        std::size_t bytes = 0;
        FontBitmap bitmap;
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
    mutable std::unordered_map<GlyphBitmapCacheKey, std::list<Entry>::iterator, GlyphBitmapCacheHash> map_;
    mutable std::atomic<std::uint64_t> hits_{0};
    mutable std::atomic<std::uint64_t> misses_{0};
};

} // namespace nemc::thunk::graphics::font::detail
