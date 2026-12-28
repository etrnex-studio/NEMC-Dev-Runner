// SPDX-License-Identifier: Apache-2.0
// Per-program Host uniform value deduplication cache (bitwise exact, invalidated on link/delete).
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::detail {

class Win32UniformCache {
public:
    static constexpr std::uint32_t kDenseProgLimit = 65536U;
    static constexpr std::int32_t kMaxCachedLocation = 1024;
    static constexpr std::uint32_t kMaxCachedArrayWords = 64U; // <=64 floats, <=16 vec4s, <=4 mat4s

    enum Tag : std::uint8_t {
        kTagNone = 0,
        kTagInt = 1,
        kTagUint = 2,
        kTagFloat = 3,
        kTagMatrix = 4,
    };

    struct Slot {
        std::uint8_t tag = kTagNone;
        std::uint8_t words_count = 0;
        std::uint8_t transpose = 0;
        // 1 for single-element call; for count>1 array: head stores count (2..64), tail i stores (0x80 | i).
        std::uint8_t array_tag = 0;
        std::uint32_t words[16]{};
    };

    void Reset() noexcept {
        std::vector<std::vector<Slot>>{}.swap(dense_);
        overflow_.clear();
    }

    void InvalidateProgram(std::uint32_t guest_prog) noexcept {
        if (guest_prog == 0) return;
        if (guest_prog < dense_.size()) {
            std::vector<Slot>{}.swap(dense_[guest_prog]);
            return;
        }
        overflow_.erase(guest_prog);
    }

    [[nodiscard]] std::size_t SlotCapacity(std::uint32_t guest_prog) const noexcept {
        if (guest_prog == 0) return 0U;
        if (guest_prog < dense_.size()) return dense_[guest_prog].capacity();
        auto it = overflow_.find(guest_prog);
        return (it != overflow_.end()) ? it->second.capacity() : 0U;
    }

    [[nodiscard]] bool ShouldSet(std::uint32_t guest_prog,
                                 bool prog_known,
                                 std::int32_t loc,
                                 Tag tag,
                                 std::uint8_t words_per_elem,
                                 bool transpose,
                                 std::int32_t count,
                                 const void* data) {
        if (loc == -1) {
            ++elided_;
            return false; // GLES3 spec: location == -1 is a silent no-op.
        }
        if (loc < 0 || !prog_known || guest_prog == 0 || count <= 0 || !data ||
            loc >= kMaxCachedLocation || words_per_elem == 0 || words_per_elem > 16U) {
            return true;
        }
        auto& slots = GetOrCreateSlots(guest_prog);
        const std::size_t idx = static_cast<std::size_t>(loc);
        const std::uint8_t tr = transpose ? 1U : 0U;
        const std::size_t elem_bytes = static_cast<std::size_t>(words_per_elem) * 4ULL;
        if (count > 1) {
            const std::size_t n = static_cast<std::size_t>(count);
            if (n > kMaxCachedArrayWords || (n * words_per_elem) > kMaxCachedArrayWords ||
                idx + n > static_cast<std::size_t>(kMaxCachedLocation)) {
                const std::size_t end = std::min<std::size_t>(slots.size(), idx + n);
                for (std::size_t i = idx; i < end; ++i) slots[i].tag = kTagNone;
                return true;
            }
            EnsureSlotCapacity(slots, idx + n);
            const auto* src = static_cast<const std::uint8_t*>(data);
            bool all_match = true;
            for (std::size_t i = 0; i < n; ++i) {
                const auto& s = slots[idx + i];
                const std::uint8_t want_atag = (i == 0)
                    ? static_cast<std::uint8_t>(n) : static_cast<std::uint8_t>(0x80U | i);
                if (s.tag != tag || s.words_count != words_per_elem || s.transpose != tr ||
                    s.array_tag != want_atag || std::memcmp(s.words, src + i * elem_bytes, elem_bytes) != 0) {
                    all_match = false;
                    break;
                }
            }
            if (all_match) {
                ++elided_;
                return false;
            }
            for (std::size_t i = 0; i < n; ++i) {
                auto& s = slots[idx + i];
                s.tag = tag;
                s.words_count = words_per_elem;
                s.transpose = tr;
                s.array_tag = (i == 0)
                    ? static_cast<std::uint8_t>(n) : static_cast<std::uint8_t>(0x80U | i);
                std::memcpy(s.words, src + i * elem_bytes, elem_bytes);
            }
            return true;
        }
        EnsureSlotCapacity(slots, idx + 1U);
        auto& s = slots[idx];
        if (s.tag == tag && s.words_count == words_per_elem && s.transpose == tr &&
            s.array_tag == 1U && std::memcmp(s.words, data, elem_bytes) == 0) {
            ++elided_;
            return false;
        }
        s.tag = tag;
        s.words_count = words_per_elem;
        s.transpose = tr;
        s.array_tag = 1U;
        std::memcpy(s.words, data, elem_bytes);
        return true;
    }

    [[nodiscard]] std::uint64_t ElidedCalls() const noexcept { return elided_; }

private:
    static void EnsureSlotCapacity(std::vector<Slot>& slots, std::size_t need) {
        if (need <= slots.size()) return;
        std::size_t next_sz = std::max<std::size_t>(slots.size() * 2U, 32U);
        while (next_sz < need) next_sz *= 2U;
        if (next_sz > static_cast<std::size_t>(kMaxCachedLocation)) {
            next_sz = static_cast<std::size_t>(kMaxCachedLocation);
        }
        slots.resize(next_sz);
    }
    std::vector<Slot>& GetOrCreateSlots(std::uint32_t guest_prog) {
        if (guest_prog < kDenseProgLimit) {
            if (guest_prog >= dense_.size()) {
                std::size_t next_sz = std::max<std::size_t>(dense_.size() * 2U, 64U);
                while (next_sz <= guest_prog) next_sz *= 2U;
                if (next_sz > kDenseProgLimit) next_sz = kDenseProgLimit;
                dense_.resize(next_sz);
            }
            return dense_[guest_prog];
        }
        return overflow_[guest_prog];
    }

    std::vector<std::vector<Slot>> dense_;
    std::unordered_map<std::uint32_t, std::vector<Slot>> overflow_;
    std::uint64_t elided_ = 0;
};

} // namespace nemc::thunk::graphics::detail
