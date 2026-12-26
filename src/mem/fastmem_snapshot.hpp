// SPDX-License-Identifier: Apache-2.0
// Lock-free immutable mapping snapshot helpers for FastmemArena hot-path range queries.
#pragma once

#include "nemc/mem/fastmem_arena.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <vector>

namespace nemc::mem::detail {

struct MruRegionCache {
    struct Entry {
        std::uint64_t snapshot_id = 0;
        GuestAddr base = 0;
        GuestAddr end = 0;
        Prot prot = Prot::None;
    };
    static constexpr std::size_t kSlots = 4;
    std::array<Entry, kSlots> slots{};
    std::size_t next_evict = 0;
};

inline bool ContainsReserved(GuestAddr base, std::uint64_t reserved_size,
                             GuestAddr addr, std::uint64_t size) noexcept {
    if (base == 0 || addr < base) return false;
    const std::uint64_t off = addr - base;
    return off <= reserved_size && size <= (reserved_size - off);
}

inline bool CheckRangeInMappings(std::uint64_t snapshot_id,
                                 GuestAddr base,
                                 std::uint64_t reserved_size,
                                 const std::vector<MappingRecord>& mappings,
                                 GuestAddr addr,
                                 std::uint64_t size,
                                 bool require_committed,
                                 bool require_write) noexcept {
    if (!ContainsReserved(base, reserved_size, addr, size)) return false;
    if (size == 0) return true;
    const GuestAddr end = addr + size;

    if (snapshot_id != 0) {
        thread_local MruRegionCache tls_mru{};
        for (const auto& e : tls_mru.slots) {
            if (e.snapshot_id == snapshot_id && addr >= e.base && end <= e.end) {
                if (require_write && !HasProt(e.prot, Prot::Write)) return false;
                if (require_committed && e.prot == Prot::None) return false;
                return true;
            }
        }
        auto it = std::upper_bound(
            mappings.begin(), mappings.end(), addr,
            [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
        if (it == mappings.begin()) return false;
        --it;
        if (it->base <= addr && end <= it->base + it->size) {
            tls_mru.slots[tls_mru.next_evict] = MruRegionCache::Entry{
                snapshot_id, it->base, it->base + it->size, it->prot};
            tls_mru.next_evict = (tls_mru.next_evict + 1U) & (MruRegionCache::kSlots - 1U);
            if (require_write && !HasProt(it->prot, Prot::Write)) return false;
            if (require_committed && it->prot == Prot::None) return false;
            return true;
        }
        GuestAddr covered = addr;
        while (it != mappings.end() && covered < end) {
            if (it->base > covered) return false;
            const GuestAddr rec_end = it->base + it->size;
            if (rec_end <= covered) { ++it; continue; }
            if (require_write && !HasProt(it->prot, Prot::Write)) return false;
            if (require_committed && it->prot == Prot::None) return false;
            covered = std::min(rec_end, end);
            ++it;
        }
        return covered >= end;
    }

    auto it = std::upper_bound(
        mappings.begin(), mappings.end(), addr,
        [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
    if (it == mappings.begin()) return false;
    --it;
    GuestAddr covered = addr;
    while (it != mappings.end() && covered < end) {
        if (it->base > covered) return false;
        const GuestAddr rec_end = it->base + it->size;
        if (rec_end <= covered) { ++it; continue; }
        if (require_write && !HasProt(it->prot, Prot::Write)) return false;
        if (require_committed && it->prot == Prot::None) return false;
        covered = std::min(rec_end, end);
        ++it;
    }
    return covered >= end;
}

inline std::string ReadCStringFromMappings(GuestAddr base,
                                           std::uint64_t reserved_size,
                                           const std::vector<MappingRecord>& mappings,
                                           GuestAddr addr,
                                           std::size_t max_len) {
    if (addr == 0 || max_len == 0 || !ContainsReserved(base, reserved_size, addr, 1)) return {};
    auto it = std::upper_bound(
        mappings.begin(), mappings.end(), addr,
        [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
    if (it == mappings.begin()) return {};
    --it;

    std::string out;
    GuestAddr cur = addr;
    std::size_t remaining = max_len;
    while (it != mappings.end() && remaining > 0) {
        if (it->base > cur || it->prot == Prot::None) break;
        const GuestAddr rec_end = it->base + it->size;
        if (rec_end <= cur) { ++it; continue; }
        const std::size_t chunk = static_cast<std::size_t>(
            std::min<std::uint64_t>(rec_end - cur, static_cast<std::uint64_t>(remaining)));
        const char* ptr = reinterpret_cast<const char*>(cur);
        const void* nul = std::memchr(ptr, '\0', chunk);
        if (nul) {
            out.append(ptr, static_cast<std::size_t>(static_cast<const char*>(nul) - ptr));
            break;
        }
        out.append(ptr, chunk);
        cur += chunk;
        remaining -= chunk;
        ++it;
    }
    return out;
}

inline std::size_t BoundedStringLengthInMappings(GuestAddr base,
                                                 std::uint64_t reserved_size,
                                                 const std::vector<MappingRecord>& mappings,
                                                 GuestAddr addr,
                                                 std::size_t max_len) noexcept {
    if (addr == 0 || max_len == 0 || !ContainsReserved(base, reserved_size, addr, 1)) return 0;
    auto it = std::upper_bound(
        mappings.begin(), mappings.end(), addr,
        [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
    if (it == mappings.begin()) return 0;
    --it;

    std::size_t total = 0;
    GuestAddr cur = addr;
    std::size_t remaining = max_len;
    while (it != mappings.end() && remaining > 0) {
        if (it->base > cur || it->prot == Prot::None) break;
        const GuestAddr rec_end = it->base + it->size;
        if (rec_end <= cur) { ++it; continue; }
        const std::size_t chunk = static_cast<std::size_t>(
            std::min<std::uint64_t>(rec_end - cur, static_cast<std::uint64_t>(remaining)));
        const char* ptr = reinterpret_cast<const char*>(cur);
        if (const void* nul = std::memchr(ptr, '\0', chunk)) {
            return total + static_cast<std::size_t>(static_cast<const char*>(nul) - ptr);
        }
        total += chunk;
        cur += chunk;
        remaining -= chunk;
        ++it;
    }
    return total;
}

inline std::uint64_t ContiguousReadableInMappings(GuestAddr base,
                                                  std::uint64_t reserved_size,
                                                  const std::vector<MappingRecord>& mappings,
                                                  GuestAddr addr,
                                                  std::uint64_t max_len) noexcept {
    if (addr == 0 || max_len == 0 || !ContainsReserved(base, reserved_size, addr, 1)) return 0;
    auto it = std::upper_bound(
        mappings.begin(), mappings.end(), addr,
        [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
    if (it == mappings.begin()) return 0;
    --it;

    std::uint64_t covered = 0;
    GuestAddr cur = addr;
    while (it != mappings.end() && covered < max_len) {
        if (it->base > cur || it->prot == Prot::None) break;
        const GuestAddr rec_end = it->base + it->size;
        if (rec_end <= cur) { ++it; continue; }
        const std::uint64_t step = std::min<std::uint64_t>(rec_end - cur, max_len - covered);
        covered += step;
        cur += step;
        ++it;
    }
    return covered;
}

inline bool IsRangeUniformProt(const std::vector<MappingRecord>& mappings,
                               GuestAddr start,
                               GuestAddr end,
                               Prot prot) noexcept {
    if (end <= start) return true;
    auto it = std::upper_bound(
        mappings.begin(), mappings.end(), start,
        [](GuestAddr target, const MappingRecord& rec) { return target < rec.base; });
    if (it == mappings.begin()) return false;
    --it;
    GuestAddr covered = start;
    while (it != mappings.end() && covered < end) {
        if (it->base > covered || it->prot != prot) return false;
        const GuestAddr rec_end = it->base + it->size;
        if (rec_end <= covered) { ++it; continue; }
        covered = std::min(rec_end, end);
        ++it;
    }
    return covered >= end;
}

inline void UpdateMappingsRange(std::vector<MappingRecord>& mappings,
                                GuestAddr start,
                                GuestAddr end,
                                Prot prot) {
    std::vector<MappingRecord> updated;
    updated.reserve(mappings.size() + 2);
    auto append_coalesced = [&updated](const MappingRecord& rec) {
        if (rec.size == 0) return;
        if (!updated.empty()) {
            auto& back = updated.back();
            if (back.prot == rec.prot && back.base + back.size == rec.base) {
                back.size += rec.size;
                return;
            }
        }
        updated.push_back(rec);
    };
    for (const auto& rec : mappings) {
        const GuestAddr rec_end = rec.base + rec.size;
        if (rec_end <= start || rec.base >= end) {
            append_coalesced(rec);
            continue;
        }
        if (rec.base < start) append_coalesced(MappingRecord{rec.base, start - rec.base, rec.prot});
        const GuestAddr ov_start = std::max(rec.base, start);
        const GuestAddr ov_end = std::min(rec_end, end);
        append_coalesced(MappingRecord{ov_start, ov_end - ov_start, prot});
        if (rec_end > end) append_coalesced(MappingRecord{end, rec_end - end, rec.prot});
    }
    mappings = std::move(updated);
}

} // namespace nemc::mem::detail
