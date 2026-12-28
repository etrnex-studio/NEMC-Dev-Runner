// SPDX-License-Identifier: Apache-2.0
// O(1) dense GPU handle/flag tables, per-program location cache & extended raster state cache.
#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace nemc::thunk::graphics::detail {

// Lock-free 2-level paged dense handle table (concurrent reads/writes safe across shared contexts).
class DenseHandleTable {
public:
    static constexpr std::uint32_t kPageShift = 12U;
    static constexpr std::size_t kPageSize = std::size_t{1U} << kPageShift; // 4096 entries (16 KiB)
    static constexpr std::uint32_t kPageMask = static_cast<std::uint32_t>(kPageSize - 1U);
    static constexpr std::size_t kPageCount = 256U;
    static constexpr std::uint32_t kDenseLimit = static_cast<std::uint32_t>(kPageCount * kPageSize); // 1M

    DenseHandleTable() noexcept {
        for (auto& p : pages_) p.store(nullptr, std::memory_order_relaxed);
    }
    DenseHandleTable(const DenseHandleTable&) = delete;
    DenseHandleTable& operator=(const DenseHandleTable&) = delete;

    void Set(std::uint32_t guest_id, std::uint32_t host_id) {
        if (guest_id == 0) return;
        if (guest_id < kDenseLimit) {
            const std::size_t pi = static_cast<std::size_t>(guest_id >> kPageShift);
            auto* page = pages_[pi].load(std::memory_order_acquire);
            if (!page) {
                std::lock_guard lk(alloc_mu_);
                page = pages_[pi].load(std::memory_order_relaxed);
                if (!page) {
                    auto owned = std::make_unique<std::atomic<std::uint32_t>[]>(kPageSize);
                    for (std::size_t i = 0; i < kPageSize; ++i) owned[i].store(0U, std::memory_order_relaxed);
                    page = owned.get();
                    owned_pages_.push_back(std::move(owned));
                    pages_[pi].store(page, std::memory_order_release);
                }
            }
            page[guest_id & kPageMask].store(host_id, std::memory_order_release);
            return;
        }
        std::lock_guard lk(alloc_mu_);
        if (host_id == 0) overflow_.erase(guest_id);
        else overflow_[guest_id] = host_id;
        has_overflow_.store(!overflow_.empty(), std::memory_order_release);
    }

    std::uint32_t Take(std::uint32_t guest_id) noexcept {
        if (guest_id == 0) return 0U;
        if (guest_id < kDenseLimit) {
            auto* page = pages_[static_cast<std::size_t>(guest_id >> kPageShift)].load(std::memory_order_acquire);
            return page ? page[guest_id & kPageMask].exchange(0U, std::memory_order_acq_rel) : 0U;
        }
        if (!has_overflow_.load(std::memory_order_acquire)) return 0U;
        std::lock_guard lk(alloc_mu_);
        if (auto it = overflow_.find(guest_id); it != overflow_.end()) {
            const std::uint32_t prev = it->second;
            overflow_.erase(it);
            has_overflow_.store(!overflow_.empty(), std::memory_order_release);
            return prev;
        }
        return 0U;
    }

    void Erase(std::uint32_t guest_id) noexcept { (void)Take(guest_id); }

    void Clear() noexcept {
        std::lock_guard lk(alloc_mu_);
        for (auto& p : pages_) {
            if (auto* page = p.load(std::memory_order_relaxed)) {
                for (std::size_t i = 0; i < kPageSize; ++i) page[i].store(0U, std::memory_order_relaxed);
            }
        }
        overflow_.clear();
        has_overflow_.store(false, std::memory_order_release);
    }

    [[nodiscard]] std::uint32_t Find(std::uint32_t guest_id) const noexcept {
        if (guest_id == 0) return 0U;
        if (guest_id < kDenseLimit) {
            const auto* page = pages_[static_cast<std::size_t>(guest_id >> kPageShift)].load(std::memory_order_acquire);
            return page ? page[guest_id & kPageMask].load(std::memory_order_acquire) : 0U;
        }
        if (!has_overflow_.load(std::memory_order_acquire)) return 0U;
        std::lock_guard lk(alloc_mu_);
        auto it = overflow_.find(guest_id);
        return (it != overflow_.end()) ? it->second : 0U;
    }

private:
    std::array<std::atomic<std::atomic<std::uint32_t>*>, kPageCount> pages_;
    mutable std::mutex alloc_mu_;
    std::vector<std::unique_ptr<std::atomic<std::uint32_t>[]>> owned_pages_;
    std::unordered_map<std::uint32_t, std::uint32_t> overflow_;
    std::atomic<bool> has_overflow_{false};
};

// O(1) flat boolean flag set indexed by guest GL handle (zero hash on hot FBO/tex checks).
class DenseFlagSet {
public:
    static constexpr std::uint32_t kDenseLimit = 1U << 20;

    void Set(std::uint32_t id, bool val) {
        if (id == 0) return;
        if (id < kDenseLimit) {
            if (!val) {
                if (id < dense_.size() && dense_[id] != 0) { dense_[id] = 0; --active_count_; }
                return;
            }
            if (id >= dense_.size()) {
                std::size_t next_sz = std::max<std::size_t>(dense_.size() * 2U, 64U);
                while (next_sz <= id) next_sz *= 2U;
                if (next_sz > kDenseLimit) next_sz = kDenseLimit;
                dense_.resize(next_sz, 0U);
            }
            if (dense_[id] == 0) { dense_[id] = 1U; ++active_count_; }
            return;
        }
        if (val) { if (overflow_.insert(id).second) ++active_count_; }
        else { if (overflow_.erase(id) > 0) --active_count_; }
    }

    void Erase(std::uint32_t id) noexcept {
        if (active_count_ == 0 || id == 0) return;
        if (id < dense_.size()) {
            if (dense_[id] != 0) { dense_[id] = 0; --active_count_; }
            return;
        }
        if (!overflow_.empty() && overflow_.erase(id) > 0) --active_count_;
    }

    void Clear() noexcept {
        dense_.clear();
        overflow_.clear();
        active_count_ = 0;
    }

    [[nodiscard]] bool Contains(std::uint32_t id) const noexcept {
        if (active_count_ == 0 || id == 0) return false;
        if (id < dense_.size()) return dense_[id] != 0;
        return !overflow_.empty() && overflow_.contains(id);
    }

private:
    std::vector<std::uint8_t> dense_;
    std::unordered_set<std::uint32_t> overflow_;
    std::size_t active_count_ = 0;
};

// Per-program transparent string_view cache for glGetUniformLocation / Attrib / UniformBlockIndex.
class ProgramLocationCache {
public:
    struct SvHash {
        using is_transparent = void;
        std::size_t operator()(std::string_view sv) const noexcept { return std::hash<std::string_view>{}(sv); }
    };
    struct SvEq {
        using is_transparent = void;
        bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
    };
    using LocMap = std::unordered_map<std::string, std::int32_t, SvHash, SvEq>;
    using BlockMap = std::unordered_map<std::string, std::uint32_t, SvHash, SvEq>;

    struct Entry {
        LocMap uniforms;
        LocMap attribs;
        BlockMap blocks;
    };

    void Clear() noexcept { programs_.clear(); }
    void InvalidateProgram(std::uint32_t prog_id) noexcept { programs_.erase(prog_id); }

    [[nodiscard]] bool TryFindUniform(std::uint32_t prog_id, std::string_view name, std::int32_t& out) const noexcept {
        return TryFindLoc(prog_id, name, true, out);
    }
    [[nodiscard]] bool TryFindAttrib(std::uint32_t prog_id, std::string_view name, std::int32_t& out) const noexcept {
        return TryFindLoc(prog_id, name, false, out);
    }
    void StoreUniform(std::uint32_t prog_id, std::string_view name, std::int32_t loc) {
        programs_[prog_id].uniforms.emplace(std::string(name), loc);
    }
    void StoreAttrib(std::uint32_t prog_id, std::string_view name, std::int32_t loc) {
        programs_[prog_id].attribs.emplace(std::string(name), loc);
    }
    [[nodiscard]] bool TryFindBlock(std::uint32_t prog_id, std::string_view name, std::uint32_t& out) const noexcept {
        auto pit = programs_.find(prog_id);
        if (pit == programs_.end()) return false;
        auto it = pit->second.blocks.find(name);
        if (it == pit->second.blocks.end()) return false;
        out = it->second;
        return true;
    }
    void StoreBlock(std::uint32_t prog_id, std::string_view name, std::uint32_t idx) {
        programs_[prog_id].blocks.emplace(std::string(name), idx);
    }

    // Copies name into a null-terminated stack buffer (heap fallback only for >255B names).
    template <typename Fn>
    static auto WithCStr(std::string_view name, Fn&& fn) {
        if (name.size() < 256) {
            char buf[256];
            std::memcpy(buf, name.data(), name.size());
            buf[name.size()] = '\0';
            return fn(buf);
        }
        std::string tmp(name);
        return fn(tmp.c_str());
    }

private:
    bool TryFindLoc(std::uint32_t prog_id, std::string_view name, bool is_uniform, std::int32_t& out) const noexcept {
        auto pit = programs_.find(prog_id);
        if (pit == programs_.end()) return false;
        const auto& m = is_uniform ? pit->second.uniforms : pit->second.attribs;
        auto it = m.find(name);
        if (it == m.end()) return false;
        out = it->second;
        return true;
    }

    std::unordered_map<std::uint32_t, Entry> programs_;
};

// Extended GLES3 raster state redundancy filter (stencil, clear, pixel store, blend color, depth range).
class GlExtRasterStateCache {
public:
    void Reset() noexcept {
        known_clear_color_ = known_clear_depth_ = known_clear_stencil_ = false;
        known_depth_range_ = known_blend_color_ = known_poly_offset_ = false;
        known_stencil_func_[0] = known_stencil_func_[1] = false;
        known_stencil_op_[0] = known_stencil_op_[1] = false;
        known_stencil_mask_[0] = known_stencil_mask_[1] = false;
        known_pixel_store_.fill(false);
    }

    [[nodiscard]] bool ShouldSetClearColor(float r, float g, float b, float a) noexcept {
        return Update(known_clear_color_, clear_color_, {Bits(r), Bits(g), Bits(b), Bits(a)});
    }
    [[nodiscard]] bool ShouldSetClearDepthf(float d) noexcept { return Update(known_clear_depth_, clear_depth_, Bits(d)); }
    [[nodiscard]] bool ShouldSetClearStencil(std::int32_t s) noexcept { return Update(known_clear_stencil_, clear_stencil_, s); }
    [[nodiscard]] bool ShouldSetDepthRangef(float n, float f) noexcept { return Update(known_depth_range_, depth_range_, {Bits(n), Bits(f)}); }
    [[nodiscard]] bool ShouldSetBlendColor(float r, float g, float b, float a) noexcept {
        return Update(known_blend_color_, blend_color_, {Bits(r), Bits(g), Bits(b), Bits(a)});
    }
    [[nodiscard]] bool ShouldSetPolygonOffset(float fa, float u) noexcept { return Update(known_poly_offset_, poly_offset_, {Bits(fa), Bits(u)}); }

    [[nodiscard]] bool ShouldSetStencilFunc(std::uint32_t face, std::uint32_t fn, std::int32_t ref, std::uint32_t mask) noexcept {
        const std::array<std::uint32_t, 3> v{fn, static_cast<std::uint32_t>(ref), mask};
        return UpdateFace(face, known_stencil_func_, stencil_func_, v);
    }
    [[nodiscard]] bool ShouldSetStencilOp(std::uint32_t face, std::uint32_t a, std::uint32_t b, std::uint32_t c) noexcept {
        return UpdateFace(face, known_stencil_op_, stencil_op_, std::array<std::uint32_t, 3>{a, b, c});
    }
    [[nodiscard]] bool ShouldSetStencilMask(std::uint32_t face, std::uint32_t mask) noexcept {
        return UpdateFace(face, known_stencil_mask_, stencil_mask_, mask);
    }

    [[nodiscard]] bool ShouldSetPixelStorei(std::uint32_t pname, std::int32_t val) noexcept {
        const int idx = PixelStoreIdx(pname);
        if (idx < 0) return true;
        return Update(known_pixel_store_[static_cast<std::size_t>(idx)], pixel_store_[static_cast<std::size_t>(idx)], val);
    }

    [[nodiscard]] bool TryGetPixelStorei(std::uint32_t pname, std::int32_t& out) const noexcept {
        const int idx = PixelStoreIdx(pname);
        if (idx < 0 || !known_pixel_store_[static_cast<std::size_t>(idx)]) return false;
        out = pixel_store_[static_cast<std::size_t>(idx)];
        return true;
    }

    [[nodiscard]] std::uint64_t ElidedCalls() const noexcept { return elided_; }

private:
    static std::uint32_t Bits(float f) noexcept { return std::bit_cast<std::uint32_t>(f); }
    static constexpr int PixelStoreIdx(std::uint32_t pname) noexcept {
        switch (pname) {
            case 0x0CF5U: return 0; // GL_UNPACK_ALIGNMENT
            case 0x0D05U: return 1; // GL_PACK_ALIGNMENT
            case 0x0CF2U: return 2; // GL_UNPACK_ROW_LENGTH
            case 0x0CF3U: return 3; // GL_UNPACK_SKIP_ROWS
            case 0x0CF4U: return 4; // GL_UNPACK_SKIP_PIXELS
            default: return -1;
        }
    }

    template <typename T>
    bool Update(bool& known, T& slot, const T& next) noexcept {
        if (known && slot == next) { ++elided_; return false; }
        known = true;
        slot = next;
        return true;
    }

    template <typename T>
    bool UpdateFace(std::uint32_t face, std::array<bool, 2>& known, std::array<T, 2>& slots, const T& v) noexcept {
        if (face == 0x0404U /*GL_FRONT*/) return Update(known[0], slots[0], v);
        if (face == 0x0405U /*GL_BACK*/) return Update(known[1], slots[1], v);
        if (face == 0x0408U /*GL_FRONT_AND_BACK*/) {
            if (known[0] && known[1] && slots[0] == v && slots[1] == v) { ++elided_; return false; }
            known[0] = known[1] = true;
            slots[0] = slots[1] = v;
            return true;
        }
        return true;
    }

    bool known_clear_color_ = false, known_clear_depth_ = false, known_clear_stencil_ = false;
    bool known_depth_range_ = false, known_blend_color_ = false, known_poly_offset_ = false;
    std::array<std::uint32_t, 4> clear_color_{}, blend_color_{};
    std::uint32_t clear_depth_ = 0;
    std::int32_t clear_stencil_ = 0;
    std::array<std::uint32_t, 2> depth_range_{}, poly_offset_{};
    std::array<bool, 2> known_stencil_func_{}, known_stencil_op_{}, known_stencil_mask_{};
    std::array<std::array<std::uint32_t, 3>, 2> stencil_func_{}, stencil_op_{};
    std::array<std::uint32_t, 2> stencil_mask_{};
    std::array<bool, 5> known_pixel_store_{};
    std::array<std::int32_t, 5> pixel_store_{};
    std::uint64_t elided_ = 0;
};

// O(1) dense per-texture cache for common integer & float glTexParameter{i,f} states.
class DenseTexParamCache {
public:
    static constexpr std::uint32_t kDenseLimit = 1U << 20;
    static constexpr std::size_t kSlotCount = 12U;

    static constexpr int IntParamSlot(std::uint32_t pname) noexcept {
        switch (pname) {
            case 0x2801U: return 0; // GL_TEXTURE_MIN_FILTER
            case 0x2800U: return 1; // GL_TEXTURE_MAG_FILTER
            case 0x2802U: return 2; // GL_TEXTURE_WRAP_S
            case 0x2803U: return 3; // GL_TEXTURE_WRAP_T
            case 0x8072U: return 4; // GL_TEXTURE_WRAP_R
            case 0x813CU: return 5; // GL_TEXTURE_BASE_LEVEL
            case 0x813DU: return 6; // GL_TEXTURE_MAX_LEVEL
            case 0x884CU: return 7; // GL_TEXTURE_COMPARE_MODE
            case 0x884DU: return 8; // GL_TEXTURE_COMPARE_FUNC
            default: return -1;
        }
    }

    static constexpr int FloatParamSlot(std::uint32_t pname) noexcept {
        switch (pname) {
            case 0x813AU: return 9;  // GL_TEXTURE_MIN_LOD
            case 0x813BU: return 10; // GL_TEXTURE_MAX_LOD
            case 0x84FEU: return 11; // GL_TEXTURE_MAX_ANISOTROPY_EXT
            default: return -1;
        }
    }

    void Clear() noexcept { dense_.clear(); }
    void Erase(std::uint32_t id) noexcept {
        if (id != 0 && id < dense_.size()) dense_[id].mask = 0;
    }

    [[nodiscard]] bool ShouldSet(std::uint32_t id, std::uint32_t pname, std::int32_t val) {
        if (id == 0 || id >= kDenseLimit) return true;
        const int slot = IntParamSlot(pname);
        if (slot < 0) {
            if (const int fslot = FloatParamSlot(pname); fslot >= 0 && id < dense_.size()) {
                dense_[id].mask &= static_cast<std::uint16_t>(~(1U << fslot));
            }
            return true;
        }
        return UpdateSlot(id, slot, static_cast<std::uint32_t>(val));
    }

    [[nodiscard]] bool ShouldSetFloat(std::uint32_t id, std::uint32_t pname, float val) {
        if (id == 0 || id >= kDenseLimit) return true;
        const int slot = FloatParamSlot(pname);
        if (slot < 0) {
            if (const int islot = IntParamSlot(pname); islot >= 0 && id < dense_.size()) {
                dense_[id].mask &= static_cast<std::uint16_t>(~(1U << islot));
            }
            return true;
        }
        return UpdateSlot(id, slot, std::bit_cast<std::uint32_t>(val));
    }

private:
    bool UpdateSlot(std::uint32_t id, int slot, std::uint32_t bits) {
        if (id >= dense_.size()) {
            std::size_t next_sz = std::max<std::size_t>(dense_.size() * 2U, 64U);
            while (next_sz <= id) next_sz *= 2U;
            if (next_sz > kDenseLimit) next_sz = kDenseLimit;
            dense_.resize(next_sz);
        }
        auto& e = dense_[id];
        const std::uint16_t bit = static_cast<std::uint16_t>(1U << slot);
        if ((e.mask & bit) != 0 && e.vals[slot] == bits) return false;
        e.mask |= bit;
        e.vals[slot] = bits;
        return true;
    }

    struct Entry {
        std::uint16_t mask = 0;
        std::uint32_t vals[kSlotCount]{};
    };
    std::vector<Entry> dense_;
};

} // namespace nemc::thunk::graphics::detail
