// SPDX-License-Identifier: Apache-2.0
// Implements ELF64 RELA (with race-free parallel R_AARCH64_RELATIVE), COPY, IRELATIVE, and RELR appliers.
#include "elf/linker_reloc.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <limits>
#include <thread>
#include <vector>

namespace nemc::elf::detail {

namespace {

constexpr std::size_t kParallelRelaThreshold = 4096U;
constexpr std::size_t kMaxRelocWorkers = 4U;

enum class RelativeParallelMode : int {
    Pending = 0,
    ContiguousChunks = 1,
    PageStriped = 2,
    SerialFallback = 3,
};

struct SliceCheck {
    bool in_bounds = true;
    bool aligned8 = true;
    bool strictly_increasing = true;
    std::uint64_t first_off = 0;
    std::uint64_t last_off = 0;
};

// Applies a contiguous run of R_AARCH64_RELATIVE entries in parallel across up to 4 threads.
// Uses disjoint contiguous chunks when offsets are strictly increasing by >= 8, or 4 KiB page-striped
// ownership when unsorted/duplicated (guaranteed zero data races and bit-exact last-writer-wins).
bool TryApplyRelativeRunParallel(const std::vector<RelaEntry>& relas,
                                 std::size_t run_start,
                                 std::size_t run_end,
                                 GuestAddr load_bias,
                                 GuestAddr mod_lo,
                                 GuestAddr mod_hi,
                                 std::uint8_t* mod_host) {
    const std::size_t run_len = run_end - run_start;
    if (!mod_host || run_len < kParallelRelaThreshold) return false;

    const std::size_t hw = std::max<std::size_t>(1U, std::thread::hardware_concurrency());
    const std::size_t num_threads = std::min<std::size_t>({kMaxRelocWorkers, hw, run_len / 1024U});
    if (num_threads < 2U) return false;

    std::array<SliceCheck, kMaxRelocWorkers> checks{};
    std::atomic<std::size_t> phase1_done{0};
    std::atomic<int> mode_atomic{static_cast<int>(RelativeParallelMode::Pending)};

    auto run_worker = [&](std::size_t tid) noexcept {
        bool phase1_signaled = false;
        try {
            const std::size_t slice_begin = run_start + (run_len * tid) / num_threads;
            const std::size_t slice_end = run_start + (run_len * (tid + 1U)) / num_threads;

            SliceCheck sc{};
            if (slice_begin < slice_end) {
                sc.first_off = relas[slice_begin].offset;
                sc.last_off = relas[slice_end - 1U].offset;
                std::uint64_t prev_off = 0;
                for (std::size_t k = slice_begin; k < slice_end; ++k) {
                    const std::uint64_t off = relas[k].offset;
                    const GuestAddr target_va = load_bias + off;
                    if (target_va < mod_lo || target_va > mod_hi) {
                        sc.in_bounds = false;
                        break;
                    }
                    if ((off & 7ULL) != 0ULL) sc.aligned8 = false;
                    if (k > slice_begin) {
                        if (prev_off > std::numeric_limits<std::uint64_t>::max() - 8ULL || off < prev_off + 8ULL) {
                            sc.strictly_increasing = false;
                        }
                    }
                    prev_off = off;
                }
            }
            checks[tid] = sc;
            phase1_signaled = true;
            phase1_done.fetch_add(1U, std::memory_order_acq_rel);

            if (tid == 0U) {
                while (phase1_done.load(std::memory_order_acquire) < num_threads) {
                    std::this_thread::yield();
                }
                bool all_in_bounds = true;
                bool all_aligned8 = true;
                bool all_strict_inc = true;
                for (std::size_t t = 0; t < num_threads; ++t) {
                    all_in_bounds = all_in_bounds && checks[t].in_bounds;
                    all_aligned8 = all_aligned8 && checks[t].aligned8;
                    all_strict_inc = all_strict_inc && checks[t].strictly_increasing;
                    if (t > 0U && all_strict_inc) {
                        const std::uint64_t prev_last = checks[t - 1U].last_off;
                        if (prev_last > std::numeric_limits<std::uint64_t>::max() - 8ULL ||
                            checks[t].first_off < prev_last + 8ULL) {
                            all_strict_inc = false;
                        }
                    }
                }
                RelativeParallelMode chosen = RelativeParallelMode::SerialFallback;
                if (all_in_bounds) {
                    if (all_strict_inc) chosen = RelativeParallelMode::ContiguousChunks;
                    else if (all_aligned8) chosen = RelativeParallelMode::PageStriped;
                }
                int expected = static_cast<int>(RelativeParallelMode::Pending);
                (void)mode_atomic.compare_exchange_strong(
                    expected, static_cast<int>(chosen), std::memory_order_acq_rel);
            } else {
                while (mode_atomic.load(std::memory_order_acquire) == static_cast<int>(RelativeParallelMode::Pending)) {
                    std::this_thread::yield();
                }
            }

            const auto mode = static_cast<RelativeParallelMode>(mode_atomic.load(std::memory_order_acquire));
            if (mode == RelativeParallelMode::ContiguousChunks) {
                for (std::size_t k = slice_begin; k < slice_end; ++k) {
                    const auto& r = relas[k];
                    const std::uint64_t value = static_cast<std::uint64_t>(
                        static_cast<std::int64_t>(load_bias) + r.addend);
                    std::memcpy(mod_host + ((load_bias + r.offset) - mod_lo), &value, sizeof(value));
                }
            } else if (mode == RelativeParallelMode::PageStriped) {
                // Every 8-byte aligned entry stays inside one 4 KiB page; owning (page % num_threads)
                // preserves exact sequential last-writer-wins for any duplicate r.offset with zero races.
                for (std::size_t k = run_start; k < run_end; ++k) {
                    const auto& r = relas[k];
                    if (((r.offset >> 12) % num_threads) != tid) continue;
                    const std::uint64_t value = static_cast<std::uint64_t>(
                        static_cast<std::int64_t>(load_bias) + r.addend);
                    std::memcpy(mod_host + ((load_bias + r.offset) - mod_lo), &value, sizeof(value));
                }
            }
        } catch (...) {
            mode_atomic.store(static_cast<int>(RelativeParallelMode::SerialFallback), std::memory_order_release);
            if (!phase1_signaled) phase1_done.fetch_add(1U, std::memory_order_acq_rel);
        }
    };

    std::vector<std::thread> workers;
    struct WorkerPoolJoiner {
        std::vector<std::thread>& threads;
        std::atomic<int>& mode;
        ~WorkerPoolJoiner() noexcept {
            int expected = static_cast<int>(RelativeParallelMode::Pending);
            (void)mode.compare_exchange_strong(
                expected, static_cast<int>(RelativeParallelMode::SerialFallback), std::memory_order_acq_rel);
            for (auto& w : threads) {
                if (w.joinable()) w.join();
            }
        }
    } joiner{workers, mode_atomic};

    try {
        workers.reserve(num_threads - 1U);
        for (std::size_t t = 1U; t < num_threads; ++t) {
            workers.emplace_back(run_worker, t);
        }
    } catch (...) {
        mode_atomic.store(static_cast<int>(RelativeParallelMode::SerialFallback), std::memory_order_release);
        return false;
    }

    run_worker(0U);
    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    const auto final_mode = static_cast<RelativeParallelMode>(mode_atomic.load(std::memory_order_acquire));
    return final_mode == RelativeParallelMode::ContiguousChunks ||
           final_mode == RelativeParallelMode::PageStriped;
}

} // namespace

Result<void> ApplyRelaVector(mem::FastmemArena& arena,
                             thunk::ThunkTable& thunks,
                             const Elf64Image& img,
                             GuestAddr load_bias,
                             LoadedModule& mod,
                             const std::vector<RelaEntry>& relas,
                             const SymbolResolveFn& resolve_fn,
                             std::vector<CachedRelocSym>& sym_cache) {
    const GuestAddr mod_lo = mod.base_addr;
    const GuestAddr mod_hi = (mod.mapped_size >= 8ULL) ? (mod_lo + mod.mapped_size - 8ULL) : 0ULL;
    std::uint8_t* const mod_host = (mod_hi >= mod_lo) ? arena.HostPtr(mod_lo) : nullptr;

    auto resolve_cached = [&](std::uint32_t sym_idx, const DynSymbol& sym,
                              bool& is_thunked, bool& is_weak_zero) -> Result<GuestAddr> {
        auto& entry = sym_cache[sym_idx];
        if (entry.state != 0U) {
            is_thunked = (entry.state == 2U);
            is_weak_zero = (entry.state == 3U);
            return Result<GuestAddr>::Ok(entry.addr);
        }
        auto res = resolve_fn(sym, is_thunked, is_weak_zero);
        if (!res) return res;
        entry.addr = res.value();
        entry.state = is_thunked ? 2U : (is_weak_zero ? 3U : 1U);
        return res;
    };

    for (std::size_t idx = 0; idx < relas.size();) {
        if (mod_host && relas[idx].type == kRAArch64Relative) {
            std::size_t run_end = idx + 1U;
            while (run_end < relas.size() && relas[run_end].type == kRAArch64Relative) {
                ++run_end;
            }
            const std::size_t run_len = run_end - idx;
            if (run_len >= kParallelRelaThreshold &&
                TryApplyRelativeRunParallel(relas, idx, run_end, load_bias, mod_lo, mod_hi, mod_host)) {
                mod.relocations_applied += run_len;
                idx = run_end;
                continue;
            }
            // Apply short or fallback run serially without re-scanning run_end per entry.
            for (std::size_t k = idx; k < run_end; ++k) {
                const auto& r = relas[k];
                const GuestAddr target_va = load_bias + r.offset;
                std::uint8_t* slot = nullptr;
                if (target_va >= mod_lo && target_va <= mod_hi) {
                    slot = mod_host + (target_va - mod_lo);
                } else {
                    slot = arena.HostPtr(target_va);
                    if (!slot || !arena.IsWritable(target_va, 8)) {
                        return Result<void>::Err("Relocation target out of bounds");
                    }
                }
                const std::uint64_t value = static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(load_bias) + r.addend);
                std::memcpy(slot, &value, sizeof(value));
                ++mod.relocations_applied;
            }
            idx = run_end;
            continue;
        }

        const auto& r = relas[idx++];
        const GuestAddr target_va = load_bias + r.offset;
        std::uint8_t* slot = nullptr;
        if (mod_host && target_va >= mod_lo && target_va <= mod_hi) {
            slot = mod_host + (target_va - mod_lo);
        } else {
            slot = arena.HostPtr(target_va);
            if (!slot || !arena.IsWritable(target_va, 8)) {
                return Result<void>::Err("Relocation target out of bounds");
            }
        }
        if (r.type == kRAArch64None) continue;
        if (r.type == kRAArch64Copy) {
            if (r.sym_index >= img.dynsyms.size()) {
                return Result<void>::Err("COPY symbol index out of range");
            }
            const auto& sym = img.dynsyms[r.sym_index];
            bool is_thunked = false;
            bool is_weak_zero = false;
            auto res = resolve_cached(r.sym_index, sym, is_thunked, is_weak_zero);
            if (!res) return Result<void>::Err(res.error());
            if (is_thunked) ++mod.thunked_symbols;
            if (sym.size > 0 && res.value() != 0 && arena.Contains(res.value(), sym.size) &&
                arena.IsWritable(target_va, sym.size)) {
                std::memcpy(slot, arena.HostPtr(res.value()), static_cast<std::size_t>(sym.size));
            }
            ++mod.relocations_applied;
            continue;
        }

        std::uint64_t value = 0;
        if (r.type == kRAArch64Relative) {
            value = static_cast<std::uint64_t>(static_cast<std::int64_t>(load_bias) + r.addend);
        } else if (r.type == kRAArch64IRelative) {
            const GuestAddr resolver = static_cast<GuestAddr>(
                static_cast<std::int64_t>(load_bias) + r.addend);
            if (auto* inv = thunks.callback_invoker()) {
                if (auto resolved = inv->InvokeGuestCallback(resolver); resolved) {
                    value = resolved.value();
                } else {
                    log::Warn("Linker", "IRELATIVE resolver failed in " + mod.name + ": " + resolved.error());
                    value = resolver;
                }
            } else {
                log::Warn("Linker", "R_AARCH64_IRELATIVE deferred (no JIT invoker yet) in " + mod.name);
                value = resolver;
            }
        } else if (r.type == kRAArch64Abs64 || r.type == kRAArch64GlobDat || r.type == kRAArch64JumpSlot) {
            if (r.sym_index >= img.dynsyms.size()) {
                return Result<void>::Err("Relocation symbol index out of range");
            }
            const auto& sym = img.dynsyms[r.sym_index];
            GuestAddr sym_addr = 0;
            if (!sym.IsUndefined()) {
                sym_addr = load_bias + sym.value;
            } else {
                bool is_thunked = false;
                bool is_weak_zero = false;
                auto res = resolve_cached(r.sym_index, sym, is_thunked, is_weak_zero);
                if (!res) return Result<void>::Err(res.error());
                sym_addr = res.value();
                if (is_thunked) ++mod.thunked_symbols;
                if (is_weak_zero) ++mod.unresolved_weak_symbols;
            }
            value = static_cast<std::uint64_t>(static_cast<std::int64_t>(sym_addr) + r.addend);
        } else {
            continue;
        }
        std::memcpy(slot, &value, sizeof(value));
        ++mod.relocations_applied;
    }
    return Result<void>::Ok();
}

void ApplyRelrTable(mem::FastmemArena& arena,
                    const Elf64Image& img,
                    GuestAddr load_bias,
                    LoadedModule& mod) {
    if (img.relr_vaddr == 0 || img.relr_size < 8) return;
    const GuestAddr table_va = load_bias + img.relr_vaddr;
    if (!arena.Contains(table_va, img.relr_size)) return;
    const std::uint8_t* relr_ptr = arena.HostPtr(table_va);
    const std::size_t entries = static_cast<std::size_t>(img.relr_size / 8ULL);
    const GuestAddr mod_lo = mod.base_addr;
    const GuestAddr mod_hi = (mod.mapped_size >= 8ULL) ? (mod_lo + mod.mapped_size - 8ULL) : 0ULL;
    std::uint8_t* const mod_host = (mod_hi >= mod_lo) ? arena.HostPtr(mod_lo) : nullptr;

    auto add_relr = [&](GuestAddr addr) {
        std::uint8_t* p = nullptr;
        if (mod_host && addr >= mod_lo && addr <= mod_hi) {
            p = mod_host + (addr - mod_lo);
        } else if (arena.IsWritable(addr, 8)) {
            p = arena.HostPtr(addr);
        }
        if (p) {
            std::uint64_t cur = 0;
            std::memcpy(&cur, p, 8);
            cur += load_bias;
            std::memcpy(p, &cur, 8);
            ++mod.relocations_applied;
        }
    };

    GuestAddr where = 0;
    for (std::size_t i = 0; i < entries; ++i) {
        std::uint64_t entry = 0;
        std::memcpy(&entry, relr_ptr + i * 8ULL, 8);
        if ((entry & 1ULL) == 0) {
            where = load_bias + entry;
            add_relr(where);
            where += 8;
        } else {
            const std::uint64_t bitmap = entry >> 1;
            for (std::uint64_t bit = 0; bit < 63; ++bit) {
                if (bitmap & (1ULL << bit)) add_relr(where + bit * 8ULL);
            }
            where += 63ULL * 8ULL;
        }
    }
}

} // namespace nemc::elf::detail
