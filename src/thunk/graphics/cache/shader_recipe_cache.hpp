// SPDX-License-Identifier: Apache-2.0
// Generic runtime GLSL shader recipe store (shader_recipes.bin) deduplicated by content hash.
// Covers all 3D, OreUI, Cocos & mod shaders automatically and survives GPU driver updates.
// nemc-size-exempt: Cohesive GLSL shader recipe store with stage dedup, async checkpoint & post-HUD trim.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/host_thread_qos.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::detail {

struct ShaderRecipeStage {
    std::uint32_t shader_type = 0;
    std::string source;
};

struct ShaderRecipeEntry {
    std::uint64_t hash1 = 0;
    std::uint64_t hash2 = 0;
    std::vector<ShaderRecipeStage> stages;
    std::vector<std::pair<std::uint32_t, std::string>> attribs;
};

class ShaderRecipeCache {
public:
    static constexpr std::uint32_t kFormatVersion = 1U;
    static constexpr std::size_t kMaxFileBytes = 32ULL * 1024 * 1024;
    static constexpr std::size_t kMaxRecipes = 4096U;
    static constexpr std::size_t kMaxStageBytes = 512ULL * 1024;

    ShaderRecipeCache() = default;
    ~ShaderRecipeCache() { ShutdownAsync(); }

    ShaderRecipeCache(const ShaderRecipeCache&) = delete;
    ShaderRecipeCache& operator=(const ShaderRecipeCache&) = delete;

    void Clear() {
        std::lock_guard lk(mu_);
        std::vector<ShaderRecipeEntry>{}.swap(recipes_);
        seen_keys_.clear();
        dirty_ = false;
        pruned_saved_recipes_ = false;
        ++record_gen_;
        dirty_flag_.store(false, std::memory_order_release);
    }

    // Persists any dirty recipes to disk and releases in-memory GLSL source strings post-HUD.
    // Keeps seen_keys_ so already-saved recipes are not re-recorded; late new recipes merge on SaveToFile().
    void TrimAfterHud(const std::filesystem::path& path) {
        ShutdownAsync();
        if (!path.empty() && IsDirty()) {
            (void)SaveToFile(path, true);
        }
        std::lock_guard save_lk(save_mu_);
        std::lock_guard lk(mu_);
        if (!dirty_ || path.empty()) {
            if (!recipes_.empty() && !path.empty()) {
                pruned_saved_recipes_ = true;
            }
            std::vector<ShaderRecipeEntry>{}.swap(recipes_);
        }
    }

    [[nodiscard]] bool IsDirty() const noexcept { return dirty_flag_.load(std::memory_order_acquire); }

    void RequestAsyncCheckpoint(const std::filesystem::path& path) {
        if (path.empty() || !IsDirty()) return;
        {
            std::lock_guard lk(async_mu_);
            if (async_stopping_) return;
            ckpt_path_ = path;
            ckpt_requested_ = true;
            if (!ckpt_thread_.joinable()) {
                ckpt_thread_ = std::thread([this]() { CheckpointWorkerMain(); });
            }
        }
        async_cv_.notify_one();
    }

    void ShutdownAsync() noexcept {
        std::lock_guard lifecycle_lk(lifecycle_mu_);
        std::thread to_join;
        {
            std::lock_guard lk(async_mu_);
            async_stopping_ = true;
            to_join = std::move(ckpt_thread_);
        }
        async_cv_.notify_all();
        if (to_join.joinable()) to_join.join();
        std::lock_guard lk(async_mu_);
        async_stopping_ = false;
        ckpt_requested_ = false;
    }

    [[nodiscard]] std::size_t Count() const noexcept {
        std::lock_guard lk(mu_);
        return recipes_.size();
    }

    [[nodiscard]] std::size_t KnownKeyCount() const noexcept {
        std::lock_guard lk(mu_);
        return seen_keys_.size();
    }

    [[nodiscard]] bool Record(std::vector<ShaderRecipeStage> stages,
                              std::vector<std::pair<std::uint32_t, std::string>> attribs) {
        if (stages.empty()) return false;
        for (const auto& s : stages) {
            if (s.source.empty() || s.source.size() > kMaxStageBytes) return false;
        }
        std::sort(stages.begin(), stages.end(), [](const ShaderRecipeStage& a, const ShaderRecipeStage& b) {
            return (a.shader_type != b.shader_type) ? (a.shader_type < b.shader_type) : (a.source < b.source);
        });
        std::sort(attribs.begin(), attribs.end());

        std::uint64_t h1 = 0, h2 = 0;
        ComputeRecipeHash(stages, attribs, h1, h2);
        const RecipeKey rk{h1, h2};

        std::lock_guard lk(mu_);
        if (seen_keys_.size() >= kMaxRecipes || seen_keys_.find(rk) != seen_keys_.end()) return false;
        seen_keys_.insert(rk);
        recipes_.push_back(ShaderRecipeEntry{h1, h2, std::move(stages), std::move(attribs)});
        dirty_ = true;
        ++record_gen_;
        dirty_flag_.store(true, std::memory_order_release);
        return true;
    }

    [[nodiscard]] std::vector<ShaderRecipeEntry> Snapshot() const {
        std::lock_guard lk(mu_);
        return recipes_;
    }

    [[nodiscard]] bool LoadFromFile(const std::filesystem::path& path) {
        std::vector<ShaderRecipeEntry> loaded;
        std::unordered_set<RecipeKey, RecipeKeyHash> keys;
        if (!ReadEntriesFromFile(path, loaded, keys)) return false;

        std::lock_guard lk(mu_);
        recipes_ = std::move(loaded);
        seen_keys_ = std::move(keys);
        dirty_ = false;
        pruned_saved_recipes_ = false;
        ++record_gen_;
        dirty_flag_.store(false, std::memory_order_release);
        return true;
    }

    [[nodiscard]] bool SaveToFile(const std::filesystem::path& path, bool only_if_dirty = true) {
        std::lock_guard save_lk(save_mu_);
        std::vector<ShaderRecipeEntry> snap;
        std::uint64_t snap_gen = 0;
        bool merge_from_disk = false;
        {
            std::lock_guard lk(mu_);
            if (only_if_dirty && !dirty_) return true;
            if (recipes_.empty()) return true;
            snap = recipes_;
            snap_gen = record_gen_;
            merge_from_disk = pruned_saved_recipes_;
        }
        if (merge_from_disk) {
            std::error_code exist_ec;
            const bool exists = std::filesystem::exists(path, exist_ec);
            if (exist_ec) return false;
            if (exists) {
                std::vector<ShaderRecipeEntry> base_entries;
                std::unordered_set<RecipeKey, RecipeKeyHash> base_keys;
                if (!ReadEntriesFromFile(path, base_entries, base_keys)) {
                    return false;
                }
                for (auto& ent : snap) {
                    if (base_entries.size() >= kMaxRecipes) break;
                    if (base_keys.insert(RecipeKey{ent.hash1, ent.hash2}).second) {
                        base_entries.push_back(std::move(ent));
                    }
                }
                snap = std::move(base_entries);
            }
        }

        // Deduplicate shader stages across programs to keep shader_recipes.bin compact (~300 KB).
        std::vector<const ShaderRecipeStage*> unique_stages;
        std::unordered_map<std::uint64_t, std::vector<std::uint32_t>> stage_buckets;
        auto intern_stage = [&](const ShaderRecipeStage& st) -> std::uint32_t {
            const std::uint64_t h = HashStage(st);
            auto& bucket = stage_buckets[h];
            for (std::uint32_t idx : bucket) {
                if (unique_stages[idx]->shader_type == st.shader_type && unique_stages[idx]->source == st.source) {
                    return idx;
                }
            }
            const std::uint32_t idx = static_cast<std::uint32_t>(unique_stages.size());
            unique_stages.push_back(&st);
            bucket.push_back(idx);
            return idx;
        };

        std::vector<std::vector<std::uint32_t>> recipe_stage_ids(snap.size());
        for (std::size_t i = 0; i < snap.size(); ++i) {
            recipe_stage_ids[i].reserve(snap[i].stages.size());
            for (const auto& st : snap[i].stages) recipe_stage_ids[i].push_back(intern_stage(st));
        }

        std::vector<std::uint8_t> body;
        body.reserve(64ULL * 1024);
        auto push_u32 = [&](std::uint32_t v) {
            const auto* p = reinterpret_cast<const std::uint8_t*>(&v);
            body.insert(body.end(), p, p + 4);
        };
        auto push_u64 = [&](std::uint64_t v) {
            const auto* p = reinterpret_cast<const std::uint8_t*>(&v);
            body.insert(body.end(), p, p + 8);
        };
        auto push_str = [&](std::string_view s) {
            push_u32(static_cast<std::uint32_t>(s.size()));
            body.insert(body.end(), reinterpret_cast<const std::uint8_t*>(s.data()),
                        reinterpret_cast<const std::uint8_t*>(s.data()) + s.size());
        };

        for (const auto* st : unique_stages) {
            push_u32(st->shader_type);
            push_str(st->source);
        }
        for (std::size_t i = 0; i < snap.size(); ++i) {
            push_u64(snap[i].hash1);
            push_u64(snap[i].hash2);
            push_u32(static_cast<std::uint32_t>(recipe_stage_ids[i].size()));
            for (std::uint32_t sid : recipe_stage_ids[i]) push_u32(sid);
            push_u32(static_cast<std::uint32_t>(snap[i].attribs.size()));
            for (const auto& [loc, name] : snap[i].attribs) {
                push_u32(loc);
                push_str(name);
            }
        }

        Header hdr{};
        std::memcpy(hdr.magic, kMagic, sizeof(kMagic));
        hdr.version = kFormatVersion;
        hdr.stage_count = static_cast<std::uint32_t>(unique_stages.size());
        hdr.recipe_count = static_cast<std::uint32_t>(snap.size());
        hdr.crc32 = ComputeCrc32(body.data(), body.size());

        std::error_code ec;
        if (path.has_parent_path()) std::filesystem::create_directories(path.parent_path(), ec);
        const std::uint64_t seq = tmp_seq_.fetch_add(1, std::memory_order_relaxed);
        std::filesystem::path tmp_path = path;
        tmp_path += ".tmp." + std::to_string(seq);
        {
            std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
            if (!out) return false;
            out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
            out.write(reinterpret_cast<const char*>(body.data()), static_cast<std::streamsize>(body.size()));
            if (!out) { std::filesystem::remove(tmp_path, ec); return false; }
        }
        if (!nemc::RenameFileAtomic(tmp_path, path)) {
            std::filesystem::remove(tmp_path, ec);
            return false;
        }
        std::lock_guard lk(mu_);
        if (record_gen_ == snap_gen) {
            dirty_ = false;
            dirty_flag_.store(false, std::memory_order_release);
            if (pruned_saved_recipes_) {
                std::vector<ShaderRecipeEntry>{}.swap(recipes_);
            }
        }
        return true;
    }

private:
    struct RecipeKey {
        std::uint64_t h1 = 0;
        std::uint64_t h2 = 0;
        bool operator==(const RecipeKey& o) const noexcept { return h1 == o.h1 && h2 == o.h2; }
    };
    struct RecipeKeyHash {
        [[nodiscard]] std::size_t operator()(const RecipeKey& k) const noexcept {
            const std::uint64_t h = k.h1 ^ (k.h2 * 0x9E3779B97F4A7C15ULL);
            return static_cast<std::size_t>(h ^ (h >> 33));
        }
    };

    [[nodiscard]] static bool ReadEntriesFromFile(
        const std::filesystem::path& path,
        std::vector<ShaderRecipeEntry>& out_loaded,
        std::unordered_set<RecipeKey, RecipeKeyHash>& out_keys) {
        std::error_code ec;
        const auto fsz = std::filesystem::file_size(path, ec);
        if (ec || fsz < sizeof(Header) || fsz > kMaxFileBytes) return false;

        std::ifstream in(path, std::ios::binary);
        if (!in) return false;
        std::vector<std::uint8_t> raw(static_cast<std::size_t>(fsz));
        in.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
        if (in.gcount() != static_cast<std::streamsize>(raw.size())) return false;

        Header hdr{};
        std::memcpy(&hdr, raw.data(), sizeof(hdr));
        if (std::memcmp(hdr.magic, kMagic, sizeof(kMagic)) != 0 ||
            hdr.version != kFormatVersion ||
            hdr.recipe_count > kMaxRecipes ||
            hdr.stage_count > kMaxRecipes * 4U) {
            return false;
        }
        const std::uint8_t* body = raw.data() + sizeof(hdr);
        const std::size_t body_len = raw.size() - sizeof(hdr);
        if (ComputeCrc32(body, body_len) != hdr.crc32) return false;

        std::size_t off = 0;
        auto read_u32 = [&](std::uint32_t& out) noexcept -> bool {
            if (off + 4 > body_len) return false;
            std::memcpy(&out, body + off, 4);
            off += 4;
            return true;
        };
        auto read_u64 = [&](std::uint64_t& out) noexcept -> bool {
            if (off + 8 > body_len) return false;
            std::memcpy(&out, body + off, 8);
            off += 8;
            return true;
        };
        auto read_str = [&](std::string& out, std::size_t max_len) -> bool {
            std::uint32_t len = 0;
            if (!read_u32(len) || len > max_len || off + len > body_len) return false;
            out.assign(reinterpret_cast<const char*>(body + off), len);
            off += len;
            return true;
        };

        std::vector<ShaderRecipeStage> stage_table;
        stage_table.reserve(hdr.stage_count);
        for (std::uint32_t i = 0; i < hdr.stage_count; ++i) {
            ShaderRecipeStage st;
            if (!read_u32(st.shader_type) || !read_str(st.source, kMaxStageBytes) || st.source.empty()) return false;
            stage_table.push_back(std::move(st));
        }

        out_loaded.clear();
        out_keys.clear();
        out_loaded.reserve(hdr.recipe_count);
        for (std::uint32_t i = 0; i < hdr.recipe_count; ++i) {
            ShaderRecipeEntry ent;
            std::uint32_t st_n = 0, attr_n = 0;
            if (!read_u64(ent.hash1) || !read_u64(ent.hash2) || !read_u32(st_n) || st_n == 0 || st_n > 8U) return false;
            ent.stages.reserve(st_n);
            for (std::uint32_t s = 0; s < st_n; ++s) {
                std::uint32_t idx = 0;
                if (!read_u32(idx) || idx >= stage_table.size()) return false;
                ent.stages.push_back(stage_table[idx]);
            }
            if (!read_u32(attr_n) || attr_n > 64U) return false;
            ent.attribs.reserve(attr_n);
            for (std::uint32_t a = 0; a < attr_n; ++a) {
                std::uint32_t loc = 0;
                std::string name;
                if (!read_u32(loc) || !read_str(name, 256U)) return false;
                ent.attribs.emplace_back(loc, std::move(name));
            }
            const RecipeKey rk{ent.hash1, ent.hash2};
            if (out_keys.insert(rk).second) out_loaded.push_back(std::move(ent));
        }
        return off == body_len;
    }

    void CheckpointWorkerMain() noexcept {
        (void)nemc::ApplyCurrentThreadQos(nemc::ThreadQosTier::BackgroundUtility);
        while (true) {
            std::filesystem::path path;
            {
                std::unique_lock lk(async_mu_);
                async_cv_.wait(lk, [this]() { return async_stopping_ || ckpt_requested_; });
                if (async_stopping_ && !ckpt_requested_) return;
                if (!ckpt_requested_) continue;
                ckpt_requested_ = false;
                path = ckpt_path_;
            }
            try { (void)SaveToFile(path, true); } catch (...) {}
            std::lock_guard lk(async_mu_);
            if (async_stopping_ && !ckpt_requested_) return;
        }
    }
    static constexpr char kMagic[8] = {'N', 'E', 'M', 'C', 'S', 'H', 'R', '1'};

    struct Header {
        char magic[8]{};
        std::uint32_t version = 0;
        std::uint32_t stage_count = 0;
        std::uint32_t recipe_count = 0;
        std::uint32_t crc32 = 0;
    };
    static_assert(sizeof(Header) == 24);

    static std::uint64_t HashStage(const ShaderRecipeStage& st) noexcept {
        std::uint64_t h = 0xCBF29CE484222325ULL ^ (static_cast<std::uint64_t>(st.shader_type) << 32);
        for (const char ch : st.source) {
            h ^= static_cast<std::uint8_t>(ch);
            h *= 0x100000001B3ULL;
        }
        return h ^ (h >> 33);
    }

    static void ComputeRecipeHash(const std::vector<ShaderRecipeStage>& stages,
                                  const std::vector<std::pair<std::uint32_t, std::string>>& attribs,
                                  std::uint64_t& h1, std::uint64_t& h2) noexcept {
        h1 = 0xCBF29CE484222325ULL;
        h2 = 0x84222325CBF29CE4ULL;
        auto mix = [&](const void* data, std::size_t len) noexcept {
            const auto* p = static_cast<const std::uint8_t*>(data);
            for (std::size_t i = 0; i < len; ++i) {
                h1 ^= p[i]; h1 *= 0x100000001B3ULL;
                h2 ^= static_cast<std::uint64_t>(p[i]) + 0x9E3779B97F4A7C15ULL + (h2 << 6) + (h2 >> 2);
                h2 *= 0xBF58476D1CE4E5B9ULL;
            }
            h1 ^= 0xFFULL; h1 *= 0x100000001B3ULL;
            h2 ^= 0x55ULL; h2 *= 0x94D049BB133111EBULL;
        };
        auto mix_u32 = [&](std::uint32_t v) noexcept { mix(&v, sizeof(v)); };
        mix_u32(static_cast<std::uint32_t>(stages.size()));
        for (const auto& s : stages) {
            mix_u32(s.shader_type);
            mix_u32(static_cast<std::uint32_t>(s.source.size()));
            mix(s.source.data(), s.source.size());
        }
        mix_u32(static_cast<std::uint32_t>(attribs.size()));
        for (const auto& [idx, name] : attribs) {
            mix_u32(idx);
            mix(name.data(), name.size());
        }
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

    mutable std::mutex mu_;
    std::mutex save_mu_;
    std::vector<ShaderRecipeEntry> recipes_;
    std::unordered_set<RecipeKey, RecipeKeyHash> seen_keys_;
    bool dirty_ = false;
    bool pruned_saved_recipes_ = false;
    std::uint64_t record_gen_ = 0;
    std::atomic<bool> dirty_flag_{false};
    std::atomic<std::uint64_t> tmp_seq_{0};
    std::mutex lifecycle_mu_;
    std::mutex async_mu_;
    std::condition_variable async_cv_;
    std::filesystem::path ckpt_path_;
    bool ckpt_requested_ = false;
    bool async_stopping_ = false;
    std::thread ckpt_thread_;
};

} // namespace nemc::thunk::graphics::detail
