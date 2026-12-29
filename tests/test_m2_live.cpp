// SPDX-License-Identifier: Apache-2.0
// Live Dynarmic ARM64 JIT tests for V0-V31 FP sync, re-entrant callbacks, and FakeJVM RegisterNatives.
// Compiles to a no-op when NEMC_HAS_DYNARMIC is disabled.
#include "test_harness.hpp"

#ifdef NEMC_HAS_DYNARMIC

#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <bit>
#include <cmath>
#include <cstring>

namespace {

nemc::GuestAddr EmitCodePage(nemc::mem::FastmemArena& arena, const std::uint32_t* insns, std::size_t count) {
    auto reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(reg.ok());
    std::memcpy(arena.HostPtr(reg.value()), insns, count * sizeof(std::uint32_t));
    EXPECT(arena.Protect(reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    return reg.value();
}

void TestDynarmicBasicTlsAndSvc() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .window_width = 1920,
        .window_height = 1080,
    });
    EXPECT(thunks.Seal().ok());

    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(tls.ok());
    const nemc::GuestAddr width_stub = thunks.FindStubAddr("ANativeWindow_getWidth");
    EXPECT(width_stub != 0);

    const std::array<std::uint32_t, 15> code = {
        0xA9BD7BFDU, // stp x29, x30, [sp, #-48]!
        0xA90153F3U, // stp x19, x20, [sp, #16]
        0xF90013F5U, // str x21, [sp, #32]
        0xD53BD053U, // mrs x19, tpidr_el0
        0xF9401673U, // ldr x19, [x19, #0x28]
        0xD63F0000U, // blr x0
        0xAA0003F4U, // mov x20, x0
        0xD2801588U, // movz x8, #172 (SYS_getpid)
        0xD4000001U, // svc #0
        0x8B140000U, // add x0, x0, x20
        0x8B130000U, // add x0, x0, x19
        0xF94013F5U, // ldr x21, [sp, #32]
        0xA94153F3U, // ldp x19, x20, [sp, #16]
        0xA8C37BFDU, // ldp x29, x30, [sp], #48
        0xD65F03C0U, // ret
    };
    const nemc::GuestAddr code_va = EmitCodePage(arena, code.data(), code.size());

    auto stack_region = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack_region.ok());
    const nemc::GuestAddr stack_top = nemc::AlignDown(stack_region.value() + 0x10000 - 64, 16);

    nemc::jit::CpuBackendConfig cfg{};
    cfg.code_cache_bytes = 16ULL * 1024 * 1024;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->SupportsLiveExecution());
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    auto res = cpu->CallGuestFunction(code_va, stack_top, tls.value().tpidr_el0, width_stub);
    EXPECT(res.ok());
    EXPECT(res.value() == tls.value().stack_guard + 1920ULL + static_cast<std::uint64_t>(nemc::HostProcessId()));
    const auto stats = cpu->LastExecutionStats();
    EXPECT(stats.exited_cleanly && stats.thunk_calls == 1 && stats.svc_calls == 1);
}

void TestDynarmicFpNeonThunkSync() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    const nemc::GuestAddr custom_fp_stub = thunks.Register("test_fma_fp", "libtest.so",
        [](nemc::thunk::GuestCpuState& st) {
            st.SetD(0, st.GetD(0) * 2.5 + st.GetD(1));
        });
    EXPECT(thunks.Seal().ok());

    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(tls.ok());

    // Harness: x0=double_a_bits, x1=double_b_bits, x2=fp_thunk_stub -> returns double_result_bits in x0.
    const std::array<std::uint32_t, 7> code = {
        0xA9BF7BFDU, // stp x29, x30, [sp, #-16]!
        0x9E670000U, // fmov d0, x0
        0x9E670021U, // fmov d1, x1
        0xD63F0040U, // blr x2
        0x9E660000U, // fmov x0, d0
        0xA8C17BFDU, // ldp x29, x30, [sp], #16
        0xD65F03C0U, // ret
    };
    const nemc::GuestAddr code_va = EmitCodePage(arena, code.data(), code.size());

    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr stack_top = nemc::AlignDown(stack.value() + 0x10000 - 64, 16);

    nemc::jit::CpuBackendConfig cfg{};
    cfg.code_cache_bytes = 16ULL * 1024 * 1024;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    auto r1 = cpu->CallGuestFunction(code_va, stack_top, tls.value().tpidr_el0,
                                     std::bit_cast<std::uint64_t>(4.0),
                                     std::bit_cast<std::uint64_t>(1.5),
                                     custom_fp_stub);
    EXPECT(r1.ok());
    EXPECT(std::fabs(std::bit_cast<double>(r1.value()) - 11.5) < 1e-9);

    const nemc::GuestAddr sqrt_stub = thunks.FindStubAddr("sqrt");
    EXPECT(sqrt_stub != 0);
    auto r2 = cpu->CallGuestFunction(code_va, stack_top, tls.value().tpidr_el0,
                                     std::bit_cast<std::uint64_t>(81.0), 0, sqrt_stub);
    EXPECT(r2.ok());
    EXPECT(std::fabs(std::bit_cast<double>(r2.value()) - 9.0) < 1e-9);
}

void TestDynarmicReentrantPthreadOnce() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(tls.ok());
    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_reg.ok());
    const nemc::GuestAddr once_va = data_reg.value();
    const nemc::GuestAddr counter_va = data_reg.value() + 0x40;
    std::memset(arena.HostPtr(once_va), 0, 0x80);

    // Nested Guest init_routine(): increments *(uint64_t*)counter_va and returns.
    auto init_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(init_reg.ok());
    const std::array<std::uint32_t, 6> init_code = {
        0x580000C9U, // ldr x9, [pc, #24] (literal counter_va)
        0xF940012AU, // ldr x10, [x9]
        0x9100054AU, // add x10, x10, #1
        0xF900012AU, // str x10, [x9]
        0xD65F03C0U, // ret
        0xD503201FU, // nop (align literal to 8B)
    };
    std::memcpy(arena.HostPtr(init_reg.value()), init_code.data(), init_code.size() * 4);
    std::memcpy(arena.HostPtr(init_reg.value() + 24), &counter_va, 8);
    EXPECT(arena.Protect(init_reg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    // Outer Guest function(once_va, init_fn_va, pthread_once_stub, marker): calls pthread_once and returns marker.
    const std::array<std::uint32_t, 8> outer_code = {
        0xA9BE7BFDU, // stp x29, x30, [sp, #-32]!
        0xF9000BF3U, // str x19, [sp, #16]
        0xAA0303F3U, // mov x19, x3
        0xD63F0040U, // blr x2
        0xAA1303E0U, // mov x0, x19
        0xF9400BF3U, // ldr x19, [sp, #16]
        0xA8C27BFDU, // ldp x29, x30, [sp], #32
        0xD65F03C0U, // ret
    };
    const nemc::GuestAddr outer_va = EmitCodePage(arena, outer_code.data(), outer_code.size());

    auto stack = arena.AllocateRegion(0x20000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr stack_top = nemc::AlignDown(stack.value() + 0x20000 - 64, 16);

    nemc::jit::CpuBackendConfig cfg{};
    cfg.code_cache_bytes = 16ULL * 1024 * 1024;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    thunks.SetCallbackInvoker(cpu.get());

    const nemc::GuestAddr once_stub = thunks.FindStubAddr("pthread_once");
    EXPECT(once_stub != 0);
    constexpr std::uint64_t kMarker = 0x1122334455667788ULL;

    auto first = cpu->CallGuestFunction(outer_va, stack_top, tls.value().tpidr_el0,
                                        once_va, init_reg.value(), once_stub, kMarker);
    EXPECT(first.ok() && first.value() == kMarker);
    std::uint64_t cnt = 0;
    std::memcpy(&cnt, arena.HostPtr(counter_va), 8);
    EXPECT(cnt == 1);

    auto second = cpu->CallGuestFunction(outer_va, stack_top, tls.value().tpidr_el0,
                                         once_va, init_reg.value(), once_stub, kMarker);
    EXPECT(second.ok() && second.value() == kMarker);
    std::memcpy(&cnt, arena.HostPtr(counter_va), 8);
    EXPECT(cnt == 1);
}

void TestDynarmicLiveJniRegisterNatives() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(128ULL * 1024 * 1024).ok());

    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize().ok());
    EXPECT(thunks.Seal().ok());

    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(tls.ok());
    auto data_reg = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(data_reg.ok());
    const nemc::GuestAddr base = data_reg.value();
    const nemc::GuestAddr cls_va = base + 0x000;
    const nemc::GuestAddr nm0_va = base + 0x080;
    const nemc::GuestAddr sg0_va = base + 0x0C0;
    const nemc::GuestAddr nm1_va = base + 0x100;
    const nemc::GuestAddr sg1_va = base + 0x140;
    const nemc::GuestAddr methods_va = base + 0x200;
    const nemc::GuestAddr env_slot_va = base + 0x300;

    std::memcpy(arena.HostPtr(cls_va), "com/mojang/minecraftpe/MainActivity", 36);
    std::memcpy(arena.HostPtr(nm0_va), "nativeInit", 11);
    std::memcpy(arena.HostPtr(sg0_va), "()V", 4);
    std::memcpy(arena.HostPtr(nm1_va), "nativeTick", 11);
    std::memcpy(arena.HostPtr(sg1_va), "(J)I", 5);

    const std::uint64_t entries[6] = {nm0_va, sg0_va, 0x12340000ULL, nm1_va, sg1_va, 0x12340040ULL};
    std::memcpy(arena.HostPtr(methods_va), entries, sizeof(entries));

    const std::array<std::uint32_t, 32> jni_code = {
        0xA9BD7BFDU, 0xA90153F3U, 0xA9025BF5U, // prologue saving x19..x22
        0xAA0103F3U, 0xAA0203F4U, 0xAA0303F5U, // x19=cls, x20=methods, x21=env_slot
        0xF9400009U, 0xF9401929U, 0xAA1503E1U, 0xD28000C2U, 0xD63F0120U, // (*vm)->GetEnv
        0xF94002B6U,                           // x22 = *env_slot
        0xF94002C9U, 0xF9401929U, 0xAA1603E0U, 0xAA1303E1U, 0xD63F0120U, // (*env)->FindClass
        0xAA0003E1U, 0xAA1603E0U, 0xAA1403E2U, 0xD2800043U,              // args for RegisterNatives(env, cls, methods, 2)
        0xF94002C9U, 0xF9435D29U, 0xD63F0120U,                           // (*env)->RegisterNatives
        0xAA1603E0U, 0xF94002C9U, 0xF9401129U, 0xD63F0120U,              // (*env)->GetVersion
        0xA9425BF5U, 0xA94153F3U, 0xA8C37BFDU, 0xD65F03C0U,              // epilogue & ret
    };
    const nemc::GuestAddr code_va = EmitCodePage(arena, jni_code.data(), jni_code.size());

    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    EXPECT(stack.ok());
    const nemc::GuestAddr stack_top = nemc::AlignDown(stack.value() + 0x10000 - 64, 16);

    nemc::jit::CpuBackendConfig cfg{};
    cfg.code_cache_bytes = 16ULL * 1024 * 1024;
    auto cpu = nemc::jit::CreateCpuBackend(cfg);
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());

    auto res = cpu->CallGuestFunction(code_va, stack_top, tls.value().tpidr_el0,
                                      jvm.java_vm_ptr(), cls_va, methods_va, env_slot_va);
    EXPECT(res.ok() && res.value() == nemc::jni::kJniVersion16);

    const auto natives = jvm.registered_natives();
    EXPECT(natives.size() == 2);
    EXPECT(natives[0].class_name == "com/mojang/minecraftpe/MainActivity");
    EXPECT(natives[0].method_name == "nativeInit" && natives[0].signature == "()V" && natives[0].fn_ptr == 0x12340000ULL);
    EXPECT(natives[1].method_name == "nativeTick" && natives[1].signature == "(J)I" && natives[1].fn_ptr == 0x12340040ULL);
}

} // namespace

void RunM2LiveArm64Tests() {
    TestDynarmicBasicTlsAndSvc();
    TestDynarmicFpNeonThunkSync();
    TestDynarmicReentrantPthreadOnce();
    TestDynarmicLiveJniRegisterNatives();
}

#else

void RunM2LiveArm64Tests() {}

#endif
