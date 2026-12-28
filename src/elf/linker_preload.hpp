// SPDX-License-Identifier: Apache-2.0
// Private L2:elf header-only DT_NEEDED discovery and parallel read-only mmap ELF64 preload.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/elf/linker.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace nemc::elf::detail {

template <typename T>
[[nodiscard]] inline T ReadLEUnaligned(const std::uint8_t* p) noexcept {
    T val{};
    std::memcpy(&val, p, sizeof(T));
    return val;
}

[[nodiscard]] inline bool ReadStreamAt(std::ifstream& f,
                                       std::uint64_t offset,
                                       std::uint8_t* dst,
                                       std::size_t len) {
    f.clear();
    f.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!f) return false;
    f.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
    return f.gcount() == static_cast<std::streamsize>(len);
}

// Reads only ELF64 header + PT_DYNAMIC + DT_STRTAB to discover DT_NEEDED names in < 0.1 ms.
[[nodiscard]] inline std::vector<std::string> ScanElfDtNeededFast(const std::filesystem::path& p) {
    std::error_code ec;
    const auto io_path = ToExtendedHostPath(p);
    const auto& use_path = io_path.empty() ? p : io_path;
    const auto file_size = std::filesystem::file_size(use_path, ec);
    if (ec || file_size < 64ULL) return {};

    std::ifstream f(use_path, std::ios::binary);
    if (!f) return {};

    std::uint8_t ehdr[64]{};
    if (!ReadStreamAt(f, 0, ehdr, sizeof(ehdr))) return {};
    if (ehdr[0] != 0x7F || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F') return {};
    if (ehdr[4] != 2 || ehdr[5] != 1) return {};

    const std::uint64_t e_phoff = ReadLEUnaligned<std::uint64_t>(ehdr + 32);
    const std::uint16_t e_phentsize = ReadLEUnaligned<std::uint16_t>(ehdr + 54);
    const std::uint16_t e_phnum = ReadLEUnaligned<std::uint16_t>(ehdr + 56);
    if (e_phentsize < 56 || e_phnum == 0 || e_phnum > 512) return {};
    const std::uint64_t ph_bytes = static_cast<std::uint64_t>(e_phentsize) * e_phnum;
    if (e_phoff > file_size || ph_bytes > file_size - e_phoff) return {};

    std::vector<std::uint8_t> phbuf(static_cast<std::size_t>(ph_bytes));
    if (!ReadStreamAt(f, e_phoff, phbuf.data(), phbuf.size())) return {};

    struct LoadSeg { std::uint64_t vaddr; std::uint64_t offset; std::uint64_t filesz; };
    std::vector<LoadSeg> loads;
    std::uint64_t dyn_off = 0, dyn_filesz = 0;
    for (std::uint16_t i = 0; i < e_phnum; ++i) {
        const std::uint8_t* ph = phbuf.data() + static_cast<std::size_t>(i) * e_phentsize;
        const std::uint32_t type = ReadLEUnaligned<std::uint32_t>(ph);
        const std::uint64_t off = ReadLEUnaligned<std::uint64_t>(ph + 8);
        const std::uint64_t va = ReadLEUnaligned<std::uint64_t>(ph + 16);
        const std::uint64_t fsz = ReadLEUnaligned<std::uint64_t>(ph + 32);
        if (type == kPtLoad) {
            loads.push_back(LoadSeg{va, off, fsz});
        } else if (type == kPtDynamic) {
            dyn_off = off;
            dyn_filesz = fsz;
        }
    }
    if (dyn_filesz < 16 || dyn_filesz > 16ULL * 1024 * 1024 ||
        dyn_off > file_size || dyn_filesz > file_size - dyn_off) {
        return {};
    }

    std::vector<std::uint8_t> dynbuf(static_cast<std::size_t>(dyn_filesz));
    if (!ReadStreamAt(f, dyn_off, dynbuf.data(), dynbuf.size())) return {};

    std::uint64_t strtab_va = 0, strsz = 0;
    std::vector<std::uint64_t> needed_offsets;
    for (std::size_t pos = 0; pos + 16 <= dynbuf.size(); pos += 16) {
        const std::int64_t tag = ReadLEUnaligned<std::int64_t>(dynbuf.data() + pos);
        const std::uint64_t val = ReadLEUnaligned<std::uint64_t>(dynbuf.data() + pos + 8);
        if (tag == kDtNull) break;
        if (tag == kDtNeeded) needed_offsets.push_back(val);
        else if (tag == kDtStrtab) strtab_va = val;
        else if (tag == kDtStrSz) strsz = val;
    }
    if (needed_offsets.empty() || strtab_va == 0 || strsz == 0 || strsz > 32ULL * 1024 * 1024) {
        return {};
    }

    std::uint64_t strtab_off = 0;
    bool found_strtab = false;
    for (const auto& seg : loads) {
        if (strtab_va >= seg.vaddr && (strtab_va - seg.vaddr) < seg.filesz) {
            const std::uint64_t delta = strtab_va - seg.vaddr;
            if (seg.offset > std::numeric_limits<std::uint64_t>::max() - delta) return {};
            strtab_off = seg.offset + delta;
            found_strtab = true;
            break;
        }
    }
    if (!found_strtab || strtab_off > file_size || strsz > file_size - strtab_off) return {};

    std::vector<char> strtab(static_cast<std::size_t>(strsz));
    if (!ReadStreamAt(f, strtab_off, reinterpret_cast<std::uint8_t*>(strtab.data()), strtab.size())) {
        return {};
    }

    std::vector<std::string> out;
    out.reserve(needed_offsets.size());
    for (const std::uint64_t off : needed_offsets) {
        if (off >= strtab.size()) continue;
        std::size_t end = static_cast<std::size_t>(off);
        while (end < strtab.size() && strtab[end] != '\0') ++end;
        if (end > off) out.emplace_back(strtab.data() + off, end - static_cast<std::size_t>(off));
    }
    return out;
}

[[nodiscard]] inline Result<PreloadedElfClosure> PreloadElfClosureParallel(
    const std::filesystem::path& lib_dir,
    const std::string& root_lib_name) {
    std::error_code root_ec;
    const std::filesystem::path root_path = lib_dir / root_lib_name;
    if (!std::filesystem::exists(ToExtendedHostPath(root_path), root_ec) || root_ec) {
        return Result<PreloadedElfClosure>::Err("Root library not found in cache: " + HostPathToUtf8(root_path));
    }

    std::unordered_set<std::string> visiting;
    std::unordered_set<std::string> visited;
    std::vector<std::string> topo_order;
    std::vector<std::uint64_t> file_sizes;

    std::function<void(const std::string&)> dfs = [&](const std::string& name) {
        if (visited.contains(name) || visiting.contains(name)) return;
        const std::filesystem::path candidate = lib_dir / name;
        std::error_code ec;
        const auto ext_path = ToExtendedHostPath(candidate);
        if (ext_path.empty() || !std::filesystem::exists(ext_path, ec) || ec) return;
        const auto fsz = std::filesystem::file_size(ext_path, ec);
        visiting.insert(name);
        for (const std::string& dep : ScanElfDtNeededFast(candidate)) {
            dfs(dep);
        }
        visiting.erase(name);
        visited.insert(name);
        topo_order.push_back(name);
        file_sizes.push_back(ec ? 0ULL : fsz);
    };
    dfs(root_lib_name);

    const std::size_t count = topo_order.size();
    if (count == 0U) {
        return Result<PreloadedElfClosure>::Err("Root library not found in cache: " + HostPathToUtf8(root_path));
    }
    std::vector<std::size_t> job_order(count);
    for (std::size_t i = 0; i < count; ++i) job_order[i] = i;
    // Schedule largest ELF files first (LPT) so libminecraftpe.so overlaps with all smaller .so files.
    std::sort(job_order.begin(), job_order.end(), [&](std::size_t a, std::size_t b) noexcept {
        return file_sizes[a] > file_sizes[b];
    });

    struct ParseSlot {
        Result<Elf64Image> result = Result<Elf64Image>::Err("uninitialized");
        MappedBinaryFile mapped_file;
    };
    std::vector<ParseSlot> slots(count);

    const std::size_t hw = std::max<std::size_t>(1U, std::thread::hardware_concurrency());
    const std::size_t worker_count = std::min<std::size_t>({count, 4U, hw});
    std::atomic<std::size_t> next_job{0};
    std::atomic<bool> stop_requested{false};

    auto run_worker = [&]() noexcept {
        while (!stop_requested.load(std::memory_order_acquire)) {
            const std::size_t j = next_job.fetch_add(1, std::memory_order_relaxed);
            if (j >= count) break;
            const std::size_t idx = job_order[j];
            const std::string& name = topo_order[idx];
            try {
                const std::filesystem::path candidate = lib_dir / name;
                auto mapped_res = MappedBinaryFile::Open(candidate);
                if (!mapped_res) {
                    slots[idx].result = Result<Elf64Image>::Err(mapped_res.error());
                    continue;
                }
                auto parsed = ParseElf64(name, mapped_res.value().data(), mapped_res.value().size());
                if (!parsed) {
                    slots[idx].result = std::move(parsed);
                    continue;
                }
                slots[idx].mapped_file = std::move(mapped_res.value());
                slots[idx].result = std::move(parsed);
            } catch (const std::exception& e) {
                try {
                    slots[idx].result = Result<Elf64Image>::Err("Exception preloading " + name + ": " + e.what());
                } catch (...) {
                }
            } catch (...) {
                try {
                    slots[idx].result = Result<Elf64Image>::Err("Unknown exception preloading " + name);
                } catch (...) {
                }
            }
        }
    };

    std::vector<std::thread> workers;
    struct WorkerPoolJoiner {
        std::vector<std::thread>& threads;
        std::atomic<bool>& stop;
        ~WorkerPoolJoiner() noexcept {
            stop.store(true, std::memory_order_release);
            for (auto& w : threads) {
                if (w.joinable()) w.join();
            }
        }
    } joiner{workers, stop_requested};

    try {
        workers.reserve(worker_count > 1U ? worker_count - 1U : 0U);
        for (std::size_t t = 1; t < worker_count; ++t) {
            workers.emplace_back(run_worker);
        }
    } catch (const std::exception& e) {
        stop_requested.store(true, std::memory_order_release);
        return Result<PreloadedElfClosure>::Err(std::string("Failed to spawn ELF preload worker: ") + e.what());
    } catch (...) {
        stop_requested.store(true, std::memory_order_release);
        return Result<PreloadedElfClosure>::Err("Failed to spawn ELF preload worker");
    }

    run_worker();
    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    PreloadedElfClosure out{};
    out.topo_order = std::move(topo_order);
    out.images.reserve(count);
    out.mapped_files.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (!slots[i].result) return Result<PreloadedElfClosure>::Err(slots[i].result.error());
        out.images.emplace(out.topo_order[i], std::move(slots[i].result.value()));
        out.mapped_files.emplace(out.topo_order[i], std::move(slots[i].mapped_file));
    }
    return Result<PreloadedElfClosure>::Ok(std::move(out));
}

} // namespace nemc::elf::detail
