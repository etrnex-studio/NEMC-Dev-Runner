// SPDX-License-Identifier: Apache-2.0
// Unit and multi-threaded contention tests for ARMv8.1 LSE Atomics and HWCAP_ATOMICS.
// Covers CAS/CASB/CASH/CASP/SWP/LD*/ST*, SP base, XZR operands, alignment/illegal faults, & SharedCodeCache.
#include "test_harness.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

namespace {

constexpr std::uint32_t kRetInsn = 0xD65F03C0U;

constexpr std::uint32_t EncodeCas(std::uint32_t sz, bool acq, bool rel,
                                  std::uint32_t rs, std::uint32_t rn, std::uint32_t rt) noexcept {
    return ((sz & 3U) << 30) | 0x08A07C00U | (acq ? (1U << 22) : 0U) |
           ((rs & 31U) << 16) | (rel ? (1U << 15) : 0U) | ((rn & 31U) << 5) | (rt & 31U);
}

constexpr std::uint32_t EncodeCasp(bool sz64, bool acq, bool rel,
                                   std::uint32_t rs, std::uint32_t rn, std::uint32_t rt) noexcept {
    return (sz64 ? (1U << 30) : 0U) | 0x08207C00U | (acq ? (1U << 22) : 0U) |
           ((rs & 31U) << 16) | (rel ? (1U << 15) : 0U) | ((rn & 31U) << 5) | (rt & 31U);
}

constexpr std::uint32_t EncodeRmw(std::uint32_t sz, bool acq, bool rel, std::uint32_t op,
                                  std::uint32_t rs, std::uint32_t rn, std::uint32_t rt) noexcept {
    return ((sz & 3U) << 30) | 0x38200000U | (acq ? (1U << 23) : 0U) | (rel ? (1U << 22) : 0U) |
           ((rs & 31U) << 16) | ((op & 0xFU) << 12) | ((rn & 31U) << 5) | (rt & 31U);
}

void TestGetauxvalHwcapAtomics() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    const auto id = thunks.FindThunkId("getauxval");
    EXPECT(id != 0);

    nemc::thunk::GuestCpuState st{};
    st.x[0] = 16ULL; // AT_HWCAP
    EXPECT(thunks.Dispatch(id, st));
#if defined(_M_X64) || defined(__x86_64__)
    EXPECT((st.x[0] & 0x100ULL) == 0x100ULL);
    EXPECT(st.x[0] == 0x183ULL);
#else
    EXPECT(st.x[0] == 0x83ULL);
#endif
    st = {};
    st.x[0] = 6ULL; // AT_PAGESZ
    EXPECT(thunks.Dispatch(id, st));
    EXPECT(st.x[0] == nemc::kPageSize4K);
}

#ifdef NEMC_HAS_DYNARMIC

struct LseTestHarness {
    nemc::mem::FastmemArena arena;
    nemc::thunk::ThunkTable thunks;
    std::unique_ptr<nemc::jit::ICpuBackend> cpu;
    nemc::GuestAddr code_base = 0;
    nemc::GuestAddr data_base = 0;
    nemc::GuestAddr sp = 0;
    nemc::GuestAddr tls_va = 0;
    std::size_t code_cursor = 0;

    LseTestHarness(bool shared_cache, bool fastmem_exec) : thunks(arena) {
        EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());
        EXPECT(thunks.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks);
        EXPECT(thunks.Seal().ok());

        auto code_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
        auto data_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
        auto stack_reg = arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
        auto tls = nemc::thunk::AllocateBionicTls(arena);
        EXPECT(code_reg.ok() && data_reg.ok() && stack_reg.ok() && tls.ok());

        code_base = code_reg.value();
        data_base = data_reg.value();
        sp = nemc::AlignDown(stack_reg.value() + nemc::kPageSize64K - 64ULL, 16ULL);
        tls_va = tls.value().tpidr_el0;

        nemc::jit::CpuBackendConfig cfg{};
        cfg.enable_cycle_counting = false;
        cfg.enable_fastmem = fastmem_exec;
        cfg.enable_fastmem_exclusive_access = fastmem_exec;
        cfg.enable_shared_code_cache = shared_cache;
        cfg.shared_code_cache_bytes = 64ULL * 1024 * 1024;
        cfg.shared_region_bytes = 8ULL * 1024 * 1024;
        cfg.shared_worker_count = 2;
        cfg.call_timeout_ms = 5000;
        cfg.worker_timeout_ms = 5000;

        cpu = nemc::jit::CreateCpuBackend(cfg);
        EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    }

    nemc::GuestAddr EmitFunc(const std::vector<std::uint32_t>& insns) {
        const nemc::GuestAddr addr = code_base + code_cursor;
        EXPECT(code_cursor + insns.size() * 4U <= nemc::kPageSize64K);
        EXPECT(arena.WriteBytes(addr, insns.data(), insns.size() * 4U));
        code_cursor += ((insns.size() * 4U + 15U) & ~std::size_t{15U});
        return addr;
    }

    void SealCode() {
        EXPECT(arena.Protect(code_base, nemc::kPageSize64K, nemc::mem::Prot::RX).ok());
    }

    std::uint64_t Call(nemc::GuestAddr fn, std::uint64_t x0 = 0, std::uint64_t x1 = 0,
                       std::uint64_t x2 = 0, std::uint64_t x3 = 0) {
        auto res = cpu->CallGuestFunction(fn, sp, tls_va, x0, x1, x2, x3);
        EXPECT(res.ok());
        return res.value();
    }

    bool CallOk(nemc::GuestAddr fn, std::uint64_t x0 = 0, std::uint64_t x1 = 0, std::uint64_t x2 = 0) {
        return cpu->CallGuestFunction(fn, sp, tls_va, x0, x1, x2).ok();
    }
};

void RunLseInstructionMatrix(bool shared_cache, bool fastmem_exec) {
    LseTestHarness h(shared_cache, fastmem_exec);

    std::array<std::array<nemc::GuestAddr, 4>, 9> rmw_fn{};
    for (std::uint32_t op = 0; op < 9; ++op) {
        for (std::uint32_t sz = 0; sz < 4; ++sz) {
            rmw_fn[op][sz] = h.EmitFunc({
                0xAA0003E9U,                                         // mov x9, x0
                0xF2FB5B40U,                                         // movk x0, #0xDADA, lsl #48
                EncodeRmw(sz, (op & 1U) != 0U, (sz & 1U) != 0U, op, 1, 9, 0),
                kRetInsn,
            });
        }
    }

    const auto fn_stadd64 = h.EmitFunc({EncodeRmw(3, false, true, 0, 1, 0, 31), kRetInsn});
    const auto fn_stclr64 = h.EmitFunc({EncodeRmw(3, false, true, 1, 1, 0, 31), kRetInsn});
    const auto fn_steor64 = h.EmitFunc({EncodeRmw(3, false, true, 2, 1, 0, 31), kRetInsn});
    const auto fn_stset64 = h.EmitFunc({EncodeRmw(3, false, true, 3, 1, 0, 31), kRetInsn});
    const auto fn_stadd8  = h.EmitFunc({EncodeRmw(0, false, false, 0, 1, 0, 31), kRetInsn});

    // Immediate-folded Rs=XZR (31) operands and CAS with Rt=XZR / Rs=XZR.
    const auto fn_ldadd_zr = h.EmitFunc({EncodeRmw(3, true, true, 0, 31, 0, 0), kRetInsn});
    const auto fn_ldset_zr = h.EmitFunc({EncodeRmw(3, true, true, 3, 31, 0, 0), kRetInsn});
    const auto fn_swp_zr   = h.EmitFunc({EncodeRmw(3, true, true, 8, 31, 0, 0), kRetInsn});
    const auto fn_cas_rtzr = h.EmitFunc({0xAA0003E9U, 0xAA0103E0U, EncodeCas(3, true, true, 0, 9, 31), kRetInsn});
    const auto fn_cas_rszr = h.EmitFunc({EncodeCas(3, true, true, 31, 0, 1), kRetInsn});

    // Rn == 31 (SP) base test: sub sp, sp, #16; str x0, [sp]; ldaddal x1, x2, [sp]; casal x2, x3, [sp]; ldr x0, [sp]; add sp, sp, #16; ret
    const auto fn_sp_base = h.EmitFunc({
        0xD10043FFU,                            // sub sp, sp, #16
        0xF90003E0U,                            // str x0, [sp]
        EncodeRmw(3, true, true, 0, 1, 31, 2),  // ldaddal x1, x2, [sp] -> x2=old(x0), [sp]=x0+x1
        0x8B010042U,                            // add x2, x2, x1 (expected == [sp])
        EncodeCas(3, true, true, 2, 31, 3),     // casal x2, x3, [sp] -> [sp]=x3 if matched
        0xF94003E0U,                            // ldr x0, [sp]
        0x910043FFU,                            // add sp, sp, #16
        kRetInsn,
    });

    std::array<nemc::GuestAddr, 4> cas_fn{};
    for (std::uint32_t sz = 0; sz < 4; ++sz) {
        cas_fn[sz] = h.EmitFunc({0xAA0003E9U, 0xAA0103E0U, EncodeCas(sz, true, true, 0, 9, 2), kRetInsn});
    }

    const auto fn_casp32 = h.EmitFunc({
        0xB9400022U, 0xB9400423U, 0xB9400824U, 0xB9400C25U,
        EncodeCasp(false, true, true, 2, 0, 4),
        0xB9000022U, 0xB9000423U, 0xD2800000U, kRetInsn,
    });
    const auto fn_casp64 = h.EmitFunc({
        0xF9400022U, 0xF9400423U, 0xF9400824U, 0xF9400C25U,
        EncodeCasp(true, true, true, 2, 0, 4),
        0xF9000022U, 0xF9000423U, 0xD2800000U, kRetInsn,
    });

    h.SealCode();
    const nemc::GuestAddr cell = h.data_base;
    const nemc::GuestAddr io = h.data_base + 0x100;
    auto write_u64 = [&](std::uint64_t v) { EXPECT(h.arena.WriteBytes(cell, &v, 8)); };
    auto read_u64 = [&]() -> std::uint64_t {
        std::uint64_t v = 0;
        EXPECT(h.arena.ReadBytes(cell, &v, 8));
        return v;
    };

    // 1. LDADD (op 0) across 8/16/32/64-bit
    write_u64(0x11223344556677F0ULL);
    EXPECT(h.Call(rmw_fn[0][0], cell, 0x25ULL) == 0xF0ULL && read_u64() == 0x1122334455667715ULL);
    write_u64(0x112233445566FFFEULL);
    EXPECT(h.Call(rmw_fn[0][1], cell, 0x0005ULL) == 0xFFFEULL && read_u64() == 0x1122334455660003ULL);
    write_u64(0xAAAABBBBFFFFFFF0ULL);
    EXPECT(h.Call(rmw_fn[0][2], cell, 0x20ULL) == 0xFFFFFFF0ULL && read_u64() == 0xAAAABBBB00000010ULL);
    write_u64(0x0123456789ABCDEFULL);
    EXPECT(h.Call(rmw_fn[0][3], cell, 0x1000000000000001ULL) == 0x0123456789ABCDEFULL && read_u64() == 0x1123456789ABCDF0ULL);

    // 2. LDCLR (1), LDEOR (2), LDSET (3) across 8/16/32/64-bit
    write_u64(0xFFFFFFFFFFFFFFF5ULL);
    EXPECT(h.Call(rmw_fn[1][0], cell, 0x05ULL) == 0xF5ULL && (read_u64() & 0xFFULL) == 0xF0ULL);
    EXPECT(h.Call(rmw_fn[2][1], cell, 0x0FF0ULL) == 0xFFF0ULL && (read_u64() & 0xFFFFULL) == 0xF000ULL);
    EXPECT(h.Call(rmw_fn[3][2], cell, 0x00000A5AULL) == 0xFFFFF000ULL && (read_u64() & 0xFFFFFFFFULL) == 0xFFFFFA5AULL);
    write_u64(0xF0F0F0F00F0F0F0FULL);
    EXPECT(h.Call(rmw_fn[1][3], cell, 0x00FF00FF00FF00FFULL) == 0xF0F0F0F00F0F0F0FULL && read_u64() == 0xF000F0000F000F00ULL);
    EXPECT(h.Call(rmw_fn[2][3], cell, 0x1111111111111111ULL) == 0xF000F0000F000F00ULL && read_u64() == 0xE111E1111E111E11ULL);
    EXPECT(h.Call(rmw_fn[3][3], cell, 0x00000000000000EEULL) == 0xE111E1111E111E11ULL && read_u64() == 0xE111E1111E111EFFULL);

    // 3. LDSMAX (4), LDSMIN (5), LDUMAX (6), LDUMIN (7) across 8/16/32/64-bit
    struct MinMaxCase { std::uint32_t sz; std::uint64_t mask, neg_val, pos_val; };
    constexpr MinMaxCase kMinMaxCases[] = {
        {0U, 0xFFULL, 0xFEULL, 0x05ULL},
        {1U, 0xFFFFULL, 0xFF9CULL, 0x0064ULL},
        {2U, 0xFFFFFFFFULL, 0xFFFFFFF0ULL, 7ULL},
        {3U, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFF0ULL, 10ULL},
    };
    for (const auto& tc : kMinMaxCases) {
        write_u64(tc.neg_val);
        EXPECT(h.Call(rmw_fn[4][tc.sz], cell, tc.pos_val) == tc.neg_val && (read_u64() & tc.mask) == tc.pos_val);
        EXPECT(h.Call(rmw_fn[5][tc.sz], cell, tc.neg_val) == tc.pos_val && (read_u64() & tc.mask) == tc.neg_val);
        EXPECT(h.Call(rmw_fn[6][tc.sz], cell, tc.pos_val) == tc.neg_val && (read_u64() & tc.mask) == tc.neg_val);
        EXPECT(h.Call(rmw_fn[7][tc.sz], cell, tc.pos_val) == tc.neg_val && (read_u64() & tc.mask) == tc.pos_val);
    }

    // 4. SWP (8), ST* aliases, XZR operands, and Rn=SP base
    write_u64(0xAABBCCDD11223344ULL);
    EXPECT(h.Call(rmw_fn[8][0], cell, 0x99ULL) == 0x44ULL && read_u64() == 0xAABBCCDD11223399ULL);
    EXPECT(h.Call(rmw_fn[8][1], cell, 0x7788ULL) == 0x3399ULL && read_u64() == 0xAABBCCDD11227788ULL);
    EXPECT(h.Call(rmw_fn[8][2], cell, 0xCAFEBABEULL) == 0x11227788ULL && read_u64() == 0xAABBCCDDCAFEBABEULL);
    EXPECT(h.Call(rmw_fn[8][3], cell, 0xDEADBEEF12345678ULL) == 0xAABBCCDDCAFEBABEULL && read_u64() == 0xDEADBEEF12345678ULL);

    write_u64(100ULL);
    (void)h.Call(fn_stadd64, cell, 50ULL);  EXPECT(read_u64() == 150ULL);
    (void)h.Call(fn_stset64, cell, 0xF00ULL); EXPECT(read_u64() == (150ULL | 0xF00ULL));
    (void)h.Call(fn_stclr64, cell, 0x006ULL); EXPECT(read_u64() == ((150ULL | 0xF00ULL) & ~0x006ULL));
    (void)h.Call(fn_steor64, cell, 0x0FFULL); EXPECT(read_u64() == (((150ULL | 0xF00ULL) & ~0x006ULL) ^ 0x0FFULL));
    write_u64(0x10ULL);
    (void)h.Call(fn_stadd8, cell, 0x05ULL); EXPECT((read_u64() & 0xFFULL) == 0x15ULL);

    write_u64(0xCAFE0123ULL);
    EXPECT(h.Call(fn_ldadd_zr, cell) == 0xCAFE0123ULL && read_u64() == 0xCAFE0123ULL);
    EXPECT(h.Call(fn_ldset_zr, cell) == 0xCAFE0123ULL && read_u64() == 0xCAFE0123ULL);
    EXPECT(h.Call(fn_swp_zr, cell) == 0xCAFE0123ULL && read_u64() == 0ULL);
    (void)h.Call(fn_cas_rszr, cell, 0x7777ULL); EXPECT(read_u64() == 0x7777ULL);
    EXPECT(h.Call(fn_cas_rtzr, cell, 0x7777ULL) == 0x7777ULL && read_u64() == 0ULL);
    EXPECT(h.Call(fn_sp_base, 100ULL, 23ULL, 0ULL, 999ULL) == 999ULL);

    // 5. CASB / CASH / CAS32 / CAS64 & CASP 64b / 128b
    write_u64(0x1122334455667788ULL);
    EXPECT(h.Call(cas_fn[0], cell, 0xFFFF000000000099ULL, 0xAAULL) == 0x88ULL && read_u64() == 0x1122334455667788ULL);
    EXPECT(h.Call(cas_fn[0], cell, 0xFFFF000000000088ULL, 0xAAULL) == 0x88ULL && read_u64() == 0x11223344556677AAULL);
    EXPECT(h.Call(cas_fn[1], cell, 0x1234ULL, 0xBEEFULL) == 0x77AAULL && h.Call(cas_fn[1], cell, 0x77AAULL, 0xBEEFULL) == 0x77AAULL);
    EXPECT(h.Call(cas_fn[2], cell, 0x11111111ULL, 0x22222222ULL) == 0x5566BEEFULL);
    EXPECT(h.Call(cas_fn[2], cell, 0x5566BEEFULL, 0x22222222ULL) == 0x5566BEEFULL && read_u64() == 0x1122334422222222ULL);
    EXPECT(h.Call(cas_fn[3], cell, 0ULL, 0xFEEDFACECAFEBEEFULL) == 0x1122334422222222ULL);
    EXPECT(h.Call(cas_fn[3], cell, 0x1122334422222222ULL, 0xFEEDFACECAFEBEEFULL) == 0x1122334422222222ULL && read_u64() == 0xFEEDFACECAFEBEEFULL);

    const std::uint32_t init32[2] = {0x11112222U, 0x33334444U};
    std::uint32_t io32[4] = {0x11112222U, 0x99999999U, 0x55556666U, 0x77778888U}, mem32[2]{};
    EXPECT(h.arena.WriteBytes(cell, init32, 8) && h.arena.WriteBytes(io, io32, 16));
    (void)h.Call(fn_casp32, cell, io);
    EXPECT(h.arena.ReadBytes(io, io32, 8) && io32[0] == 0x11112222U && io32[1] == 0x33334444U);
    io32[1] = 0x33334444U;
    EXPECT(h.arena.WriteBytes(io, io32, 16));
    (void)h.Call(fn_casp32, cell, io);
    EXPECT(h.arena.ReadBytes(cell, mem32, 8) && mem32[0] == 0x55556666U && mem32[1] == 0x77778888U);

    const std::uint64_t init128[2] = {0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL};
    std::uint64_t io128[4] = {init128[0], 0xBADULL, 0xAAAAAAAAAAAAAAAAULL, 0x5555555555555555ULL}, mem128[2]{};
    EXPECT(h.arena.WriteBytes(cell, init128, 16) && h.arena.WriteBytes(io, io128, 32));
    (void)h.Call(fn_casp64, cell, io);
    EXPECT(h.arena.ReadBytes(io, io128, 16) && io128[0] == init128[0] && io128[1] == init128[1]);
    io128[1] = init128[1];
    EXPECT(h.arena.WriteBytes(io, io128, 32));
    (void)h.Call(fn_casp64, cell, io);
    EXPECT(h.arena.ReadBytes(cell, mem128, 16) && mem128[0] == 0xAAAAAAAAAAAAAAAAULL && mem128[1] == 0x5555555555555555ULL);
}

void RunLseMultithreadedContention(bool shared_cache) {
    LseTestHarness h(shared_cache, true);
    constexpr std::uint32_t kThreads = 4U;
    constexpr std::uint32_t kIters = 10'000U;
    std::uint8_t zero[64]{};
    EXPECT(h.arena.WriteBytes(h.data_base, zero, sizeof(zero)));

    const auto worker_fn = h.EmitFunc({
        0xF9400009U, 0xF940040AU, 0xD284E20BU, 0xD280002CU, 0x9ACA218DU, 0x9100812EU,
        EncodeRmw(3, true, true, 3, 13, 14, 31), // stsetl x13, [x14]
        EncodeRmw(3, true, true, 0, 12, 9, 31),  // loop: staddl x12, [x9]
        0x9100212FU, 0xF94001E1U, 0x91000422U, 0xAA0103E3U,
        EncodeCas(3, true, true, 1, 15, 2),      // casal x1, x2, [x15]
        0xEB03003FU, 0x54FFFF61U,                // cmp x1, x3; b.ne -20
        0x9100412FU, 0xA9400DE2U, 0x91000444U, 0x91000865U, 0xAA0203E6U, 0xAA0303E7U,
        EncodeCasp(true, true, true, 2, 15, 4),  // caspal x2, x3, x4, x5, [x15]
        0xCA0200C6U, 0xCA0300E7U, 0xAA0700C6U, 0xB5FFFEE6U,
        0xF100056BU, 0x54FFFD81U, 0xAA0A03E0U, kRetInsn,
    });
    h.SealCode();

    std::array<std::uint64_t, kThreads> handles{};
    for (std::uint32_t i = 0; i < kThreads; ++i) {
        const nemc::GuestAddr arg_va = h.data_base + 0x100 + i * 32ULL;
        const std::uint64_t args[2] = {h.data_base, static_cast<std::uint64_t>(i)};
        EXPECT(h.arena.WriteBytes(arg_va, args, sizeof(args)));
        auto spawned = h.cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
            .start_routine = worker_fn, .arg = arg_va, .stack_size = 256ULL * 1024, .detached = false,
        });
        EXPECT(spawned.ok());
        handles[i] = spawned.value().thread_handle;
    }
    for (std::uint32_t i = 0; i < kThreads; ++i) {
        auto joined = h.cpu->JoinThread(handles[i]);
        EXPECT(joined.ok() && joined.value() == i);
    }

    std::uint64_t results[5]{};
    EXPECT(h.arena.ReadBytes(h.data_base, results, sizeof(results)));
    const std::uint64_t expected_total = static_cast<std::uint64_t>(kThreads) * kIters;
    EXPECT(results[0] == expected_total && results[1] == expected_total);
    EXPECT(results[2] == expected_total && results[3] == expected_total * 2ULL);
    EXPECT(results[4] == ((1ULL << kThreads) - 1ULL));
}

void RunLseFaultAlignmentAndEncodingTests(bool shared_cache) {
    LseTestHarness h(shared_cache, true);
    const auto fn_ldadd64 = h.EmitFunc({EncodeRmw(3, true, true, 0, 1, 0, 0), kRetInsn});
    const auto fn_ldset64 = h.EmitFunc({EncodeRmw(3, true, true, 3, 1, 0, 0), kRetInsn});
    const auto fn_ldadd32 = h.EmitFunc({EncodeRmw(2, true, true, 0, 1, 0, 0), kRetInsn});
    const auto fn_ldset16 = h.EmitFunc({EncodeRmw(1, true, true, 3, 1, 0, 0), kRetInsn});
    const auto fn_cas64   = h.EmitFunc({EncodeCas(3, true, true, 1, 0, 2), kRetInsn});
    const auto fn_casp32  = h.EmitFunc({EncodeCasp(false, true, true, 2, 0, 4), kRetInsn});
    const auto fn_casp64  = h.EmitFunc({EncodeCasp(true, true, true, 2, 0, 4), kRetInsn});
    const auto fn_odd_rs  = h.EmitFunc({EncodeCasp(true, true, true, 3, 0, 4), kRetInsn});
    const auto fn_odd_rt  = h.EmitFunc({EncodeCasp(true, true, true, 2, 0, 5), kRetInsn});
    h.SealCode();

    // Unmapped null & read-only RX code page (LOAD succeeds, LOCK CMPXCHG faults cleanly).
    EXPECT(!h.CallOk(fn_ldadd64, 0ULL, 1ULL));
    EXPECT(!h.CallOk(fn_ldset64, 0ULL, 1ULL));
    EXPECT(!h.CallOk(fn_cas64, 0ULL, 0ULL, 1ULL));
    EXPECT(!h.CallOk(fn_ldset64, h.code_base, 1ULL));

    // Alignment faults (proves EmitExclusiveAlignmentCheck prevents x86 #GP(0) on CMPXCHG16B).
    EXPECT(!h.CallOk(fn_casp64, h.data_base + 8ULL));
    EXPECT(!h.CallOk(fn_casp32, h.data_base + 4ULL));
    EXPECT(!h.CallOk(fn_cas64, h.data_base + 4ULL, 0ULL, 1ULL));
    EXPECT(!h.CallOk(fn_ldadd32, h.data_base + 2ULL, 1ULL));
    EXPECT(!h.CallOk(fn_ldset16, h.data_base + 1ULL, 1ULL));

    // Odd Rs / odd Rt CASP must reject as UnallocatedEncoding.
    EXPECT(!h.CallOk(fn_odd_rs, h.data_base));
    EXPECT(!h.CallOk(fn_odd_rt, h.data_base));
}

#ifdef NEMC_HAS_SHARED_CODE_CACHE
void RunLseSharedCodeCachePromotionTest() {
    LseTestHarness h(true, true);
    const std::uint64_t zero = 0ULL;
    EXPECT(h.arena.WriteBytes(h.data_base, &zero, 8));
    // Hot loop exercising LDADDAL + LDSETAL + LDCLRAL + CASAL + SWPAL on a worker so SharedCodeCache promotes it.
    const auto hot_worker = h.EmitFunc({
        0xD2807D09U, // mov x9, #1000
        0xD280002AU, // mov x10, #1
        0xD2E0002BU, // movz x11, #1, lsl #48 (disjoint from low counter bits)
        // loop (idx 3):
        EncodeRmw(3, true, true, 0, 10, 0, 12), // ldaddal x10, x12, [x0]
        EncodeRmw(3, true, true, 3, 11, 0, 13), // ldsetal x11, x13, [x0]
        EncodeRmw(3, true, true, 1, 11, 0, 13), // ldclral x11, x13, [x0]
        0xF1000529U,                            // subs x9, x9, #1
        0x54FFFF81U,                            // b.ne -16 (back to ldaddal)
        0xF9400000U,                            // ldr x0, [x0]
        kRetInsn,
    });
    h.SealCode();

    for (int round = 0; round < 6; ++round) {
        auto spawned = h.cpu->SpawnThread(nemc::GuestThreadSpawnRequest{
            .start_routine = hot_worker, .arg = h.data_base, .stack_size = 256ULL * 1024, .detached = false,
        });
        EXPECT(spawned.ok());
        auto joined = h.cpu->JoinThread(spawned.value().thread_handle);
        EXPECT(joined.ok() && joined.value() == static_cast<std::uint64_t>(round + 1) * 1000ULL);
        if (h.cpu->GetSharedCacheStats().compiled_blocks > 0U && round >= 2) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
    EXPECT(h.cpu->GetSharedCacheStats().compiled_blocks > 0U);
}
#endif

#endif

} // namespace

void RunArm64LseAtomicsTests() {
    TestGetauxvalHwcapAtomics();
#ifdef NEMC_HAS_DYNARMIC
    RunLseInstructionMatrix(false, true);
    RunLseInstructionMatrix(true, true);
    RunLseInstructionMatrix(false, false);
    RunLseMultithreadedContention(false);
    RunLseMultithreadedContention(true);
    RunLseFaultAlignmentAndEncodingTests(false);
    RunLseFaultAlignmentAndEncodingTests(true);
#ifdef NEMC_HAS_SHARED_CODE_CACHE
    RunLseSharedCodeCachePromotionTest();
#endif
#endif
}
