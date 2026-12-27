// SPDX-License-Identifier: Apache-2.0
// Tests native x64 SSE4.2/scalar CRC32C, linker scoped interposition, and OVERLAPPED pwrite.
#pragma once

#include "test_harness.hpp"
#include "nemc/elf/elf64.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

namespace m11_crc_pwrite {

inline nemc::thunk::GuestCpuState CallSym(nemc::thunk::ThunkTable& thunks, const char* sym,
                                          std::uint64_t x0 = 0, std::uint64_t x1 = 0,
                                          std::uint64_t x2 = 0, std::uint64_t x3 = 0) {
    const auto id = thunks.FindThunkId(sym);
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

inline std::int32_t ReadGuestErrno(nemc::mem::FastmemArena& arena, nemc::thunk::ThunkTable& thunks) {
    const auto va = CallSym(thunks, "__errno").x[0];
    std::int32_t err = 0;
    EXPECT(va != 0 && arena.ReadBytes(va, &err, sizeof(err)));
    return err;
}

inline void TestNativeCrc32cAndZlibHashThunks() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto mem = arena.AllocateRegion(64ULL * 1024, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem.ok());
    const nemc::GuestAddr base = mem.value();

    // 1. Standard RFC 3720 / LevelDB Castagnoli CRC32C test vectors across SSE4.2 & scalar fallback.
    const char* digits = "123456789";
    EXPECT(arena.WriteBytes(base, digits, 9));
    static constexpr const char* kExtendSyms[] = {
        "_ZN7leveldb6crc32c6ExtendEjPKcm",
        "_ZN6crc32c6ExtendEjPKhm",
        "_ZN6crc32c11ExtendArm64EjPKhm",
        "_ZN6crc32c14ExtendPortableEjPKhm",
        "crc32c_extend",
    };
    for (const char* sym : kExtendSyms) {
        EXPECT(CallSym(thunks, sym, 0ULL, base, 9ULL).x[0] == 0xE3069283ULL);
        // Zero-length & null-pointer safety must preserve init_crc.
        EXPECT(CallSym(thunks, sym, 0x12345678ULL, base, 0ULL).x[0] == 0x12345678ULL);
        EXPECT(CallSym(thunks, sym, 0x12345678ULL, 0ULL, 0ULL).x[0] == 0x12345678ULL);
        EXPECT(CallSym(thunks, sym, 0x12345678ULL, 0ULL, 16ULL).x[0] == 0x12345678ULL);
    }
    EXPECT(CallSym(thunks, "crc32c_value", base, 9ULL).x[0] == 0xE3069283ULL);
    EXPECT(CallSym(thunks, "crc32c_value", 0ULL, 0ULL).x[0] == 0ULL);

    // Additional RFC 3720 32-byte vectors: 0x00*32, 0xFF*32, 0x00..0x1F, 0x1F..0x00.
    std::vector<std::uint8_t> zeros(32, 0x00U), ones(32, 0xFFU), inc(32), dec(32);
    for (std::size_t i = 0; i < 32; ++i) {
        inc[i] = static_cast<std::uint8_t>(i);
        dec[i] = static_cast<std::uint8_t>(31U - i);
    }
    auto check_vec = [&](const std::vector<std::uint8_t>& v, std::uint32_t want) {
        EXPECT(arena.WriteBytes(base + 64, v.data(), v.size()));
        EXPECT(CallSym(thunks, "_ZN7leveldb6crc32c6ExtendEjPKcm", 0ULL, base + 64, v.size()).x[0] == want);
        EXPECT(CallSym(thunks, "_ZN6crc32c14ExtendPortableEjPKhm", 0ULL, base + 64, v.size()).x[0] == want);
    };
    check_vec(zeros, 0x8A9136AAU);
    check_vec(ones, 0x62A8AB43U);
    check_vec(inc, 0x46DD794EU);
    check_vec(dec, 0x113FDB5CU);

    // 2. Multi-block (>64B), unaligned offsets (0..7), and incremental Extend: HW vs scalar must match bit-for-bit.
    constexpr std::size_t kPayloadLen = 4129U;
    std::vector<std::uint8_t> payload(kPayloadLen);
    for (std::size_t i = 0; i < kPayloadLen; ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 173U + (i >> 5) * 29U + 7U) & 0xFFU);
    }
    for (std::size_t align_off = 0; align_off < 8U; ++align_off) {
        const nemc::GuestAddr va = base + 256ULL + align_off;
        EXPECT(arena.WriteBytes(va, payload.data(), payload.size()));
        const auto hw_full = CallSym(thunks, "_ZN7leveldb6crc32c6ExtendEjPKcm", 0xCAFEBABEULL, va, payload.size()).x[0];
        const auto sw_full = CallSym(thunks, "_ZN6crc32c14ExtendPortableEjPKhm", 0xCAFEBABEULL, va, payload.size()).x[0];
        EXPECT(hw_full == sw_full);

        std::uint64_t hw_inc = 0xCAFEBABEULL;
        std::uint64_t sw_inc = 0xCAFEBABEULL;
        static constexpr std::size_t kSplits[] = {1U, 3U, 7U, 15U, 31U, 63U, 129U, 513U, 1024U};
        std::size_t pos = 0;
        std::size_t si = 0;
        while (pos < payload.size()) {
            const std::size_t take = std::min<std::size_t>(kSplits[si++ % 9U], payload.size() - pos);
            hw_inc = CallSym(thunks, "_ZN6crc32c6ExtendEjPKhm", hw_inc, va + pos, take).x[0];
            sw_inc = CallSym(thunks, "_ZN6crc32c14ExtendPortableEjPKhm", sw_inc, va + pos, take).x[0];
            pos += take;
        }
        EXPECT(hw_inc == hw_full && sw_inc == sw_full);
    }

    // 3. Pure-C zlib crc32 / crc32_z / adler32 / adler32_z exact RFC outputs + uInt 32-bit length semantics.
    EXPECT(CallSym(thunks, "crc32", 0ULL, base, 9ULL).x[0] == 0xCBF43926ULL);
    EXPECT(CallSym(thunks, "crc32_z", 0ULL, base, 9ULL).x[0] == 0xCBF43926ULL);
    EXPECT(CallSym(thunks, "crc32", 0ULL, base, 0x100000009ULL).x[0] == 0xCBF43926ULL); // uInt truncates high bits
    EXPECT(CallSym(thunks, "crc32_z", 0x99ULL, 0ULL, 0ULL).x[0] == 0ULL);
    EXPECT(CallSym(thunks, "adler32", 1ULL, base, 9ULL).x[0] == 0x091E01DEULL);
    EXPECT(CallSym(thunks, "adler32_z", 1ULL, base, 9ULL).x[0] == 0x091E01DEULL);
    EXPECT(CallSym(thunks, "adler32", 1ULL, base, 0x200000009ULL).x[0] == 0x091E01DEULL);
    EXPECT(CallSym(thunks, "adler32_z", 0ULL, 0ULL, 0ULL).x[0] == 1ULL);

    // 4. Linker scoped override + 8B prologue interposition for libminecraftpe.so (leaves 4B symbols intact).
    nemc::elf::Linker linker(arena, thunks);
    nemc::elf::Elf64Image mc{};
    mc.filename = "libminecraftpe.so";
    mc.soname = "libminecraftpe.so";
    mc.min_vaddr = 0;
    mc.max_vaddr = nemc::kPageSize64K;
    mc.min_pt_load_align = nemc::kPageSize64K;
    mc.raw_bytes.resize(nemc::kPageSize16K, 0);
    const std::uint32_t sentinel_insn = 0xD503201FU; // NOP
    for (std::size_t off = 0; off < 64; off += 4) std::memcpy(mc.raw_bytes.data() + off, &sentinel_insn, 4);
    mc.phdrs.push_back(nemc::elf::ProgramHeader{
        nemc::elf::kPtLoad, nemc::elf::kPfR | nemc::elf::kPfX, 0, 0, 0, nemc::kPageSize16K, nemc::kPageSize16K, nemc::kPageSize64K
    });
    mc.dynsyms.push_back(nemc::elf::DynSymbol{"_ZN7leveldb6crc32c6ExtendEjPKcm", nemc::elf::kStbGlobal, 2, 1, 0x00, 16});
    mc.dynsyms.push_back(nemc::elf::DynSymbol{"crc32c_extend", nemc::elf::kStbGlobal, 2, 1, 0x10, 4});
    mc.dynsyms.push_back(nemc::elf::DynSymbol{"crc32", nemc::elf::kStbGlobal, 2, 1, 0x14, 8});
    auto mc_res = linker.LoadImage(mc);
    EXPECT(mc_res.ok());
    const auto mc_base = mc_res.value().base_addr;
    std::uint32_t patched[2]{0, 0};
    EXPECT(arena.ReadBytes(mc_base + 0x00, patched, sizeof(patched)));
    const auto lvl_id = thunks.FindThunkId("_ZN7leveldb6crc32c6ExtendEjPKcm");
    EXPECT(patched[0] == nemc::thunk::ThunkTable::EncodeSvcThunk(lvl_id) &&
           patched[1] == nemc::thunk::ThunkTable::kArm64Ret);
    std::uint32_t short_sym = 0;
    EXPECT(arena.ReadBytes(mc_base + 0x10, &short_sym, 4) && short_sym == sentinel_insn); // 4B symbol not patched
    EXPECT(arena.ReadBytes(mc_base + 0x14, patched, sizeof(patched)));
    EXPECT(patched[0] == nemc::thunk::ThunkTable::EncodeSvcThunk(thunks.FindThunkId("crc32")) &&
           patched[1] == nemc::thunk::ThunkTable::kArm64Ret);

    // Cross-DSO import from libminecraftpe.so resolves to ThunkTable stub via scoped override.
    nemc::elf::Elf64Image caller{};
    caller.filename = "libcaller.so";
    caller.soname = "libcaller.so";
    caller.min_vaddr = 0;
    caller.max_vaddr = nemc::kPageSize64K;
    caller.min_pt_load_align = nemc::kPageSize64K;
    caller.raw_bytes.resize(nemc::kPageSize16K, 0);
    caller.phdrs.push_back(nemc::elf::ProgramHeader{
        nemc::elf::kPtLoad, nemc::elf::kPfR | nemc::elf::kPfW, 0, 0, 0, nemc::kPageSize16K, nemc::kPageSize16K, nemc::kPageSize64K
    });
    caller.dynsyms.push_back(nemc::elf::DynSymbol{"", 0, 0, 0, 0, 0});
    caller.dynsyms.push_back(nemc::elf::DynSymbol{"_ZN7leveldb6crc32c6ExtendEjPKcm", nemc::elf::kStbGlobal, 2, 0, 0, 0});
    caller.dynsyms.push_back(nemc::elf::DynSymbol{"crc32", nemc::elf::kStbGlobal, 2, 0, 0, 0});
    caller.rela_plt.push_back(nemc::elf::RelaEntry{0x100, 1, nemc::elf::kRAArch64JumpSlot, 0});
    caller.rela_plt.push_back(nemc::elf::RelaEntry{0x108, 2, nemc::elf::kRAArch64JumpSlot, 0});
    auto c_res = linker.LoadImage(caller);
    EXPECT(c_res.ok() && c_res.value().thunked_symbols == 2ULL);
    std::uint64_t got0 = 0, got1 = 0;
    EXPECT(arena.ReadBytes(c_res.value().base_addr + 0x100, &got0, 8) &&
           arena.ReadBytes(c_res.value().base_addr + 0x108, &got1, 8));
    EXPECT(got0 == thunks.FindStubAddr("_ZN7leveldb6crc32c6ExtendEjPKcm") &&
           got1 == thunks.FindStubAddr("crc32"));
}

inline void TestConcurrentOverlappedPwriteAndPread() {
    const auto tmp_root = std::filesystem::temp_directory_path() / "nemc_m11_overlapped_pwrite_test";
    std::error_code ec;
    std::filesystem::remove_all(tmp_root, ec);
    std::filesystem::create_directories(tmp_root, ec);

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::SetBionicSandboxRoot(thunks, tmp_root);
    EXPECT(thunks.Seal().ok());

    auto mem = arena.AllocateRegion(256ULL * 1024, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem.ok());
    const nemc::GuestAddr path_va = mem.value();
    const nemc::GuestAddr io_va = mem.value() + 4096ULL;

    const std::string gpath = "/data/user/0/com.netease.x19/files/overlapped_rw.ldb";
    EXPECT(arena.WriteBytes(path_va, gpath.c_str(), gpath.size() + 1));
    // O_RDWR(2) | O_CREAT(0x40) | O_TRUNC(0x200) = 0x242
    const auto fd = static_cast<std::int64_t>(CallSym(thunks, "open", path_va, 0x242ULL, 0644ULL).x[0]);
    EXPECT(fd >= 0);

    // 1. Negative offset MUST return -1 with EINVAL (22), even when count == 0 and buf == nullptr.
    EXPECT(static_cast<std::int64_t>(CallSym(thunks, "pwrite", static_cast<std::uint64_t>(fd), 0ULL, 0ULL,
                                             static_cast<std::uint64_t>(-1LL)).x[0]) == -1LL);
    EXPECT(ReadGuestErrno(arena, thunks) == 22);
    EXPECT(static_cast<std::int64_t>(CallSym(thunks, "pwrite64", static_cast<std::uint64_t>(fd), io_va, 16ULL,
                                             static_cast<std::uint64_t>(-128LL)).x[0]) == -1LL);
    EXPECT(ReadGuestErrno(arena, thunks) == 22);
    // count == 0 with valid offset succeeds with 0.
    EXPECT(CallSym(thunks, "pwrite", static_cast<std::uint64_t>(fd), 0ULL, 0ULL, 512ULL).x[0] == 0ULL);

    // 2. Buffered stdio write -> OVERLAPPED pwrite -> cursor preserved & no buffered data lost.
    const std::string head_a(100U, 'A');
    const std::string mid_b(50U, 'B');
    const std::string patch_c(64U, 'C');
    EXPECT(arena.WriteBytes(io_va, head_a.data(), head_a.size()));
    EXPECT(CallSym(thunks, "write", static_cast<std::uint64_t>(fd), io_va, head_a.size()).x[0] == head_a.size());
    EXPECT(arena.WriteBytes(io_va + 256, patch_c.data(), patch_c.size()));
    EXPECT(CallSym(thunks, "pwrite", static_cast<std::uint64_t>(fd), io_va + 256, patch_c.size(), 200ULL).x[0] == patch_c.size());
    EXPECT(CallSym(thunks, "lseek", static_cast<std::uint64_t>(fd), 0ULL, 1ULL).x[0] == 100ULL);
    EXPECT(arena.WriteBytes(io_va + 512, mid_b.data(), mid_b.size()));
    EXPECT(CallSym(thunks, "write", static_cast<std::uint64_t>(fd), io_va + 512, mid_b.size()).x[0] == mid_b.size());
    EXPECT(CallSym(thunks, "lseek", static_cast<std::uint64_t>(fd), 0ULL, 1ULL).x[0] == 150ULL);

    // Buffered stdio read -> OVERLAPPED pwrite ahead of cursor -> next read sees fresh bytes, cursor untouched.
    EXPECT(CallSym(thunks, "lseek", static_cast<std::uint64_t>(fd), 0ULL, 0ULL).x[0] == 0ULL);
    EXPECT(CallSym(thunks, "read", static_cast<std::uint64_t>(fd), io_va + 1024, 64ULL).x[0] == 64ULL);
    const std::string fresh_d(16U, 'D');
    EXPECT(arena.WriteBytes(io_va + 768, fresh_d.data(), fresh_d.size()));
    EXPECT(CallSym(thunks, "pwrite64", static_cast<std::uint64_t>(fd), io_va + 768, fresh_d.size(), 64ULL).x[0] == fresh_d.size());
    EXPECT(CallSym(thunks, "lseek", static_cast<std::uint64_t>(fd), 0ULL, 1ULL).x[0] == 64ULL);
    std::string got_d(16U, '\0');
    EXPECT(CallSym(thunks, "read", static_cast<std::uint64_t>(fd), io_va + 1280, 16ULL).x[0] == 16ULL &&
           arena.ReadBytes(io_va + 1280, got_d.data(), 16U) && got_d == fresh_d);

    // 3. Concurrent multi-threaded OVERLAPPED pwrite/pwrite64 + pread/pread64 on the same O_RDWR fd.
    constexpr int kThreads = 6;
    constexpr int kBlocksPerThread = 48;
    constexpr std::size_t kBlockSize = 1024U;
    constexpr std::uint64_t kRegionBase = 4096ULL;
    const std::uint64_t saved_cursor = CallSym(thunks, "lseek", static_cast<std::uint64_t>(fd), 0ULL, 1ULL).x[0];
    EXPECT(saved_cursor == 80ULL);

    std::atomic<int> failures{0};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            const nemc::GuestAddr wbuf = io_va + 4096ULL + static_cast<std::uint64_t>(t) * 4096ULL;
            const nemc::GuestAddr rbuf = wbuf + 2048ULL;
            std::vector<std::uint8_t> expect_blk(kBlockSize), got_blk(kBlockSize);
            for (int b = 0; b < kBlocksPerThread; ++b) {
                const std::uint64_t off = kRegionBase +
                    static_cast<std::uint64_t>(b * kThreads + t) * kBlockSize;
                for (std::size_t i = 0; i < kBlockSize; ++i) {
                    expect_blk[i] = static_cast<std::uint8_t>(((t + 1) * 31 + b * 17 + i) & 0xFFU);
                }
                if (!arena.WriteBytes(wbuf, expect_blk.data(), kBlockSize)) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                const char* wfn = ((b & 1) == 0) ? "pwrite" : "pwrite64";
                const char* rfn = ((b & 1) == 0) ? "pread64" : "pread";
                const auto wr = static_cast<std::int64_t>(
                    CallSym(thunks, wfn, static_cast<std::uint64_t>(fd), wbuf, kBlockSize, off).x[0]);
                const auto rd = static_cast<std::int64_t>(
                    CallSym(thunks, rfn, static_cast<std::uint64_t>(fd), rbuf, kBlockSize, off).x[0]);
                if (wr != static_cast<std::int64_t>(kBlockSize) || rd != static_cast<std::int64_t>(kBlockSize) ||
                    !arena.ReadBytes(rbuf, got_blk.data(), kBlockSize) ||
                    std::memcmp(got_blk.data(), expect_blk.data(), kBlockSize) != 0) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
            }
        });
    }
    for (auto& w : workers) w.join();
    EXPECT(failures.load() == 0);
    EXPECT(CallSym(thunks, "lseek", static_cast<std::uint64_t>(fd), 0ULL, 1ULL).x[0] == saved_cursor);
    EXPECT(CallSym(thunks, "fsync", static_cast<std::uint64_t>(fd)).x[0] == 0ULL);
    EXPECT(CallSym(thunks, "close", static_cast<std::uint64_t>(fd)).x[0] == 0ULL);

    // 4. Re-open O_RDONLY: verify persisted stripes AND verify pwrite on O_RDONLY fd fails cleanly.
    const auto rfd = static_cast<std::int64_t>(CallSym(thunks, "open", path_va, 0ULL).x[0]);
    EXPECT(rfd >= 0);
    EXPECT(static_cast<std::int64_t>(CallSym(thunks, "pwrite", static_cast<std::uint64_t>(rfd), io_va, 16ULL, 0ULL).x[0]) == -1LL);
    std::vector<std::uint8_t> got_tail(kBlockSize);
    const std::uint64_t last_off = kRegionBase + static_cast<std::uint64_t>((kBlocksPerThread - 1) * kThreads + (kThreads - 1)) * kBlockSize;
    EXPECT(CallSym(thunks, "pread", static_cast<std::uint64_t>(rfd), io_va + 4096, kBlockSize, last_off).x[0] == kBlockSize &&
           arena.ReadBytes(io_va + 4096, got_tail.data(), kBlockSize));
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        const std::uint8_t want = static_cast<std::uint8_t>((kThreads * 31 + (kBlocksPerThread - 1) * 17 + i) & 0xFFU);
        EXPECT(got_tail[i] == want);
    }
    EXPECT(CallSym(thunks, "close", static_cast<std::uint64_t>(rfd)).x[0] == 0ULL);
    std::filesystem::remove_all(tmp_root, ec);
}

} // namespace m11_crc_pwrite
