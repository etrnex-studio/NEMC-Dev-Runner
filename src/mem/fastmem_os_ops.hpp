// SPDX-License-Identifier: Apache-2.0
// Cross-platform OS virtual memory reserve/commit/protect/decommit/discard helpers for FastmemArena.
#pragma once

#include "nemc/mem/fastmem_arena.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace nemc::mem::detail {

#ifdef _WIN32
inline DWORD ToWinProtect(Prot p) noexcept {
    const bool r = HasProt(p, Prot::Read);
    const bool w = HasProt(p, Prot::Write);
    const bool x = HasProt(p, Prot::Exec);
    if (x && r) return PAGE_EXECUTE_READ;
    if (x)      return PAGE_EXECUTE;
    if (r && w) return PAGE_READWRITE;
    if (r)      return PAGE_READONLY;
    return PAGE_NOACCESS;
}
#else
inline int ToPosixProtect(Prot p) noexcept {
    int out = PROT_NONE;
    if (HasProt(p, Prot::Read))  out |= PROT_READ;
    if (HasProt(p, Prot::Write)) out |= PROT_WRITE;
    if (HasProt(p, Prot::Exec))  out |= PROT_EXEC;
    return out;
}
#endif

[[nodiscard]] inline Result<GuestAddr> OsReserveArena(std::uint64_t reserve_bytes) {
#ifdef _WIN32
    void* ptr = ::VirtualAlloc(nullptr, static_cast<SIZE_T>(reserve_bytes), MEM_RESERVE, PAGE_NOACCESS);
    if (!ptr) return Result<GuestAddr>::Err("VirtualAlloc(MEM_RESERVE) failed for FastmemArena");
    return Result<GuestAddr>::Ok(reinterpret_cast<GuestAddr>(ptr));
#else
    void* ptr = ::mmap(nullptr, static_cast<std::size_t>(reserve_bytes),
                       PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) return Result<GuestAddr>::Err("mmap(MAP_ANONYMOUS) failed for FastmemArena");
    return Result<GuestAddr>::Ok(reinterpret_cast<GuestAddr>(ptr));
#endif
}

inline void OsReleaseArena(GuestAddr base, std::uint64_t reserve_bytes) noexcept {
#ifdef _WIN32
    (void)reserve_bytes;
    ::VirtualFree(reinterpret_cast<void*>(base), 0, MEM_RELEASE);
#else
    ::munmap(reinterpret_cast<void*>(base), static_cast<std::size_t>(reserve_bytes));
#endif
}

[[nodiscard]] inline Result<void> OsCommitOrProtect(GuestAddr addr, std::uint64_t len, Prot prot) {
#ifdef _WIN32
    if (!::VirtualAlloc(reinterpret_cast<void*>(addr), static_cast<SIZE_T>(len),
                        MEM_COMMIT, ToWinProtect(prot))) {
        return Result<void>::Err("VirtualAlloc(MEM_COMMIT) failed in FastmemArena");
    }
#else
    if (::mprotect(reinterpret_cast<void*>(addr), static_cast<std::size_t>(len),
                   ToPosixProtect(prot)) != 0) {
        return Result<void>::Err("mprotect failed in FastmemArena");
    }
#endif
    return Result<void>::Ok();
}

[[nodiscard]] inline Result<void> OsProtectNoAccess(GuestAddr start,
                                                    GuestAddr end,
                                                    const std::vector<MappingRecord>& mappings) {
#ifdef _WIN32
    for (const auto& rec : mappings) {
        const GuestAddr rec_end = rec.base + rec.size;
        if (rec_end <= start || rec.base >= end || rec.prot == Prot::None) continue;
        const GuestAddr ov_s = std::max(rec.base, start);
        const GuestAddr ov_e = std::min(rec_end, end);
        DWORD old_prot = 0;
        if (!::VirtualProtect(reinterpret_cast<void*>(ov_s), static_cast<SIZE_T>(ov_e - ov_s),
                              PAGE_NOACCESS, &old_prot)) {
            return Result<void>::Err("VirtualProtect(PAGE_NOACCESS) failed in FastmemArena");
        }
    }
#else
    (void)mappings;
    if (::mprotect(reinterpret_cast<void*>(start), static_cast<std::size_t>(end - start), PROT_NONE) != 0) {
        return Result<void>::Err("mprotect(PROT_NONE) failed in FastmemArena");
    }
#endif
    return Result<void>::Ok();
}

[[nodiscard]] inline Result<void> OsDecommitRange(GuestAddr start, std::uint64_t len) {
#ifdef _WIN32
    if (!::VirtualFree(reinterpret_cast<void*>(start), static_cast<SIZE_T>(len), MEM_DECOMMIT)) {
        return Result<void>::Err("VirtualFree(MEM_DECOMMIT) failed in FastmemArena");
    }
#else
    if (::mprotect(reinterpret_cast<void*>(start), static_cast<std::size_t>(len), PROT_NONE) != 0) {
        return Result<void>::Err("mprotect(PROT_NONE) failed in FastmemArena::DecommitRegion");
    }
    (void)::madvise(reinterpret_cast<void*>(start), static_cast<std::size_t>(len), MADV_DONTNEED);
#endif
    return Result<void>::Ok();
}

#ifdef _WIN32
using DiscardVirtualMemoryFn = DWORD(WINAPI*)(PVOID, SIZE_T);

inline DiscardVirtualMemoryFn ResolveDiscardVirtualMemory() noexcept {
    static const DiscardVirtualMemoryFn fn = []() noexcept -> DiscardVirtualMemoryFn {
        HMODULE k32 = ::GetModuleHandleW(L"kernel32.dll");
        if (!k32) return nullptr;
        return reinterpret_cast<DiscardVirtualMemoryFn>(
            reinterpret_cast<void*>(::GetProcAddress(k32, "DiscardVirtualMemory")));
    }();
    return fn;
}

inline bool PageHasNonZeroBytes(const std::uint8_t* page, std::size_t len) noexcept {
    const auto* words = reinterpret_cast<const std::uint64_t*>(page);
    const std::size_t word_count = len / sizeof(std::uint64_t);
    for (std::size_t i = 0; i < word_count; ++i) {
        if (words[i] != 0ULL) return true;
    }
    for (std::size_t i = word_count * sizeof(std::uint64_t); i < len; ++i) {
        if (page[i] != 0U) return true;
    }
    return false;
}

inline void DiscardAndEvictWorkingSetWin32(void* ptr, std::size_t len) noexcept {
    const auto discard_fn = ResolveDiscardVirtualMemory();
    if (!discard_fn || discard_fn(ptr, static_cast<SIZE_T>(len)) != ERROR_SUCCESS) {
        (void)::VirtualAlloc(ptr, static_cast<SIZE_T>(len), MEM_RESET, PAGE_READWRITE);
    }
    // VirtualUnlock on unlocked pages immediately trims them from the process Working Set
    // while keeping MEM_COMMIT | PAGE_READWRITE intact (zero faults for concurrent readers).
    (void)::VirtualUnlock(ptr, static_cast<SIZE_T>(len));
}
#endif

[[nodiscard]] inline Result<void> OsDiscardWritableRange(GuestAddr start, std::uint64_t len) {
#ifdef _WIN32
    // Keep live RW mappings permanently committed so concurrent readers never fault on a transient
    // uncommitted hole: zero only dirty pages in 256 KiB chunks, then discard and evict Working Set.
    constexpr std::uint64_t kChunkBytes = 256ULL * 1024;
    std::uint64_t off = 0;
    while (off < len) {
        const std::uint64_t chunk_len = std::min<std::uint64_t>(kChunkBytes, len - off);
        auto* chunk_ptr = reinterpret_cast<std::uint8_t*>(start + off);
        for (std::uint64_t p = 0; p < chunk_len; p += kPageSize4K) {
            const std::size_t page_len = static_cast<std::size_t>(
                std::min<std::uint64_t>(kPageSize4K, chunk_len - p));
            if (PageHasNonZeroBytes(chunk_ptr + p, page_len)) {
                std::memset(chunk_ptr + p, 0, page_len);
            }
        }
        DiscardAndEvictWorkingSetWin32(chunk_ptr, static_cast<std::size_t>(chunk_len));
        off += chunk_len;
    }
#else
    (void)::madvise(reinterpret_cast<void*>(start), static_cast<std::size_t>(len), MADV_DONTNEED);
#endif
    return Result<void>::Ok();
}

[[nodiscard]] inline Result<void> OsDiscardWritableRangeLazy(GuestAddr start, std::uint64_t len) {
#ifdef _WIN32
    // MADV_FREE does not require zero-fill: discard and evict Working Set without faulting cold pages.
    DiscardAndEvictWorkingSetWin32(reinterpret_cast<void*>(start), static_cast<std::size_t>(len));
#elif defined(MADV_FREE)
    (void)::madvise(reinterpret_cast<void*>(start), static_cast<std::size_t>(len), MADV_FREE);
#else
    (void)start;
    (void)len;
#endif
    return Result<void>::Ok();
}

} // namespace nemc::mem::detail
