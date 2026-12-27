// SPDX-License-Identifier: Apache-2.0
// Zero-trap uncontended atomic AArch64 pthread_mutex_lock/trylock/unlock fast-paths.
// Uses Guest pthread_mutex_t word 0 (`0 = unlocked`, `0x40000000|tid = fast-locked`, bit 31 = slow).
#pragma once

#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"

#include <cstdint>

namespace nemc::thunk::arm64_inline {

inline void RegisterInlineSync(ThunkTable& t) {
    // pthread_mutex_lock(x0 = mu): 10-insn LL/SC fast-path; slow HLT on contention/recursion/no-TLS.
    if (const ThunkId slow_id = t.FindThunkId("pthread_mutex_lock"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_einval, retry, slow_clrex, slow;
        e.CbzX(0, ret_einval);
        e.MrsTpidrEl0(1);
        e.CbzX(1, slow);
        e.LdrWImm(1, 1, static_cast<std::uint32_t>(kTlsSlotTidValueOffset));
        e.CbzW(1, slow);
        e.AndW30Bits(1, 1);
        e.OrrWBit30(1, 1); // W1 = 0x40000000 | (tid & 0x3FFFFFFF)
        e.Bind(retry);
        e.LdaxrW(2, 0);
        e.CbnzW(2, slow_clrex);
        e.StxrW(3, 1, 0);
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(ret_einval);
        e.MovzX(0, 22);
        e.Ret();
        e.Bind(slow_clrex);
        e.Clrex();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        const GuestAddr lock_va = t.RegisterInlineArm64("pthread_mutex_lock", "libc.so", e.Code());
        if (lock_va != 0) {
            (void)t.RegisterInlineAlias("_ZNSt6__ndk15mutex4lockEv", "libc++_shared.so", lock_va);
            (void)t.RegisterInlineAlias("_ZNSt6__ndk115recursive_mutex4lockEv", "libc++_shared.so", lock_va);
        }
    }

    // pthread_mutex_trylock(x0 = mu): zero-trap on BOTH acquire AND EBUSY by another thread!
    if (const ThunkId slow_id = t.FindThunkId("pthread_mutex_trylock"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_einval, retry, not_free, ret_ebusy, slow;
        e.CbzX(0, ret_einval);
        e.MrsTpidrEl0(1);
        e.CbzX(1, slow);
        e.LdrWImm(1, 1, static_cast<std::uint32_t>(kTlsSlotTidValueOffset));
        e.CbzW(1, slow);
        e.AndW30Bits(1, 1);
        e.OrrWBit30(1, 1);
        e.Bind(retry);
        e.LdaxrW(2, 0);
        e.CbnzW(2, not_free);
        e.StxrW(3, 1, 0);
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(not_free);
        e.Clrex();
        // Static-init magic (0x4000/0x8000, bit 30 == 0) traps to Host slow-path.
        e.Tbz(2, 30, slow);
        // Only recursive mutexes (word[1] != 0) re-enter on same-thread trylock; normal mutexes return EBUSY.
        e.LdrWImm(5, 0, 4);
        e.CbzW(5, ret_ebusy);
        e.AndW31Bits(4, 2);
        e.CmpWReg(4, 1);
        e.BCond(Cond::EQ, slow);
        e.Bind(ret_ebusy);
        e.MovzX(0, 16);     // EBUSY
        e.Ret();
        e.Bind(ret_einval);
        e.MovzX(0, 22);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_mutex_trylock", "libc.so", e.Code());

        // std::__ndk1::{mutex,recursive_mutex}::try_lock(): bool-inverted ABI (1=locked, 0=EBUSY).
        Arm64Emitter lc;
        Label lc_ret_false, lc_retry, lc_not_free, lc_slow;
        lc.CbzX(0, lc_ret_false);
        lc.MrsTpidrEl0(1);
        lc.CbzX(1, lc_slow);
        lc.LdrWImm(1, 1, static_cast<std::uint32_t>(kTlsSlotTidValueOffset));
        lc.CbzW(1, lc_slow);
        lc.AndW30Bits(1, 1);
        lc.OrrWBit30(1, 1);
        lc.Bind(lc_retry);
        lc.LdaxrW(2, 0);
        lc.CbnzW(2, lc_not_free);
        lc.StxrW(3, 1, 0);
        lc.CbnzW(3, lc_retry);
        lc.MovzX(0, 1); // true (acquired)
        lc.Ret();
        lc.Bind(lc_not_free);
        lc.Clrex();
        lc.Tbz(2, 30, lc_slow);
        lc.LdrWImm(5, 0, 4);
        lc.CbzW(5, lc_ret_false);
        lc.AndW31Bits(4, 2);
        lc.CmpWReg(4, 1);
        lc.BCond(Cond::EQ, lc_slow);
        lc.Bind(lc_ret_false);
        lc.MovX(0, 31); // false (EBUSY)
        lc.Ret();
        lc.Bind(lc_slow);
        lc.SvcThunk(slow_id);
        lc.CmpWImm(0, 0);
        lc.CsetX(0, Cond::EQ); // 0 -> true(1), EBUSY/err -> false(0)
        lc.Ret();
        const GuestAddr tl_va = t.RegisterInlineArm64("_ZNSt6__ndk15mutex8try_lockEv", "libc++_shared.so", lc.Code());
        if (tl_va != 0) {
            (void)t.RegisterInlineAlias("_ZNSt6__ndk115recursive_mutex8try_lockEv", "libc++_shared.so", tl_va);
        }
    }

    // pthread_mutex_unlock(x0 = mu): 11-insn release LL/SC fast-path; slow HLT if waiters/recursive.
    if (const ThunkId slow_id = t.FindThunkId("pthread_mutex_unlock"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_einval, retry, slow_clrex, slow;
        e.CbzX(0, ret_einval);
        e.MrsTpidrEl0(1);
        e.CbzX(1, slow);
        e.LdrWImm(1, 1, static_cast<std::uint32_t>(kTlsSlotTidValueOffset));
        e.CbzW(1, slow);
        e.AndW30Bits(1, 1);
        e.OrrWBit30(1, 1);
        e.Bind(retry);
        e.LdxrW(2, 0);
        e.CmpWReg(2, 1);
        e.BCond(Cond::NE, slow_clrex);
        e.StlxrW(3, 31, 0); // release-store 0 (WZR)
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(ret_einval);
        e.MovzX(0, 22);
        e.Ret();
        e.Bind(slow_clrex);
        e.Clrex();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        const GuestAddr unlock_va = t.RegisterInlineArm64("pthread_mutex_unlock", "libc.so", e.Code());
        if (unlock_va != 0) {
            (void)t.RegisterInlineAlias("_ZNSt6__ndk15mutex6unlockEv", "libc++_shared.so", unlock_va);
            (void)t.RegisterInlineAlias("_ZNSt6__ndk115recursive_mutex6unlockEv", "libc++_shared.so", unlock_va);
        }
    }

    // pthread_cond_signal / pthread_cond_broadcast + libc++ condition_variable::notify_{one,all}.
    struct CondPair { const char* bionic; const char* libcxx; };
    for (const auto& cp : {
             CondPair{"pthread_cond_signal", "_ZNSt6__ndk118condition_variable10notify_oneEv"},
             CondPair{"pthread_cond_broadcast", "_ZNSt6__ndk118condition_variable10notify_allEv"},
         }) {
        if (const ThunkId slow_id = t.FindThunkId(cp.bionic); slow_id != 0) {
            Arm64Emitter e;
            Label ok, slow;
            e.CbzX(0, ok);
            e.DmbIsh();
            e.LdrWImm(1, 0, 8);
            e.CbnzW(1, slow);
            e.Bind(ok);
            e.MovX(0, 31);
            e.Ret();
            e.Bind(slow);
            e.SvcThunk(slow_id);
            e.Ret();
            const GuestAddr va = t.RegisterInlineArm64(cp.bionic, "libc.so", e.Code());
            if (va != 0) (void)t.RegisterInlineAlias(cp.libcxx, "libc++_shared.so", va);
        }
    }

    // POSIX sem_wait / sem_trywait / sem_post: zero-trap atomic fast paths on Guest 16B sem_t
    // Layout: [+0] magic=0x53454D31 ('SEM1'), [+4] int32 count, [+8] int32 waiters, [+12] reserved.
    constexpr std::uint16_t kSemMagicLo = 0x4D31U;
    constexpr std::uint16_t kSemMagicHi = 0x5345U;
    for (const char* sym : {"sem_wait", "sem_trywait"}) {
        if (const ThunkId slow_id = t.FindThunkId(sym); slow_id != 0) {
            Arm64Emitter e;
            Label retry, slow_clrex, slow;
            e.CmpXImm(0, 16, true); // reject NULL and bogus pointers < 0x10000
            e.BCond(Cond::LO, slow);
            e.Tbnz(0, 0, slow);     // require 4-byte alignment
            e.Tbnz(0, 1, slow);
            e.LdrWImm(1, 0, 0);     // magic
            e.MovzW(2, kSemMagicLo, 0);
            e.MovkW(2, kSemMagicHi, 1);
            e.CmpWReg(1, 2);
            e.BCond(Cond::NE, slow);
            e.AddXImm(4, 0, 4);     // X4 = &sem->count
            e.Bind(retry);
            e.LdaxrW(1, 4);
            e.CmpWImm(1, 0);
            e.BCond(Cond::LE, slow_clrex);
            e.SubWImm(2, 1, 1);
            e.StlxrW(3, 2, 4);
            e.CbnzW(3, retry);
            e.MovX(0, 31);          // return 0
            e.Ret();
            e.Bind(slow_clrex);
            e.Clrex();
            e.Bind(slow);
            e.SvcThunk(slow_id);
            e.Ret();
            (void)t.RegisterInlineArm64(sym, "libc.so", e.Code());
        }
    }

    if (const ThunkId slow_id = t.FindThunkId("sem_post"),
        wake_id = t.FindThunkId("__nemc_sem_post_wake");
        slow_id != 0 && wake_id != 0) {
        Arm64Emitter e;
        Label retry, slow_clrex, slow, slow_wake;
        e.CmpXImm(0, 16, true);     // reject NULL and bogus pointers < 0x10000
        e.BCond(Cond::LO, slow);
        e.Tbnz(0, 0, slow);         // require 4-byte alignment
        e.Tbnz(0, 1, slow);
        e.LdrWImm(1, 0, 0);         // magic
        e.MovzW(2, kSemMagicLo, 0);
        e.MovkW(2, kSemMagicHi, 1);
        e.CmpWReg(1, 2);
        e.BCond(Cond::NE, slow);
        // Waiter-aware Fair GIL direct-ticket handoff: if waiters > 0, trap to Host sem_post
        // without exposing count > 0 to barging threads.
        e.LdrWImm(2, 0, 8);         // W2 = sem->waiters
        e.CbnzW(2, slow);
        e.AddXImm(4, 0, 4);         // X4 = &sem->count
        e.Bind(retry);
        e.LdaxrW(1, 4);
        e.Tbnz(1, 31, slow_clrex);  // reject negative count
        e.AddWImm(2, 1, 1);
        e.Tbnz(2, 31, slow_clrex);  // INT32_MAX overflow -> Host EOVERFLOW
        e.StlxrW(3, 2, 4);
        e.CbnzW(3, retry);
        // Dekker barrier: order count store strictly before waiters load to prevent missed wakeups.
        e.DmbIsh();
        e.LdrWImm(2, 0, 8);         // W2 = sem->waiters
        e.CbnzW(2, slow_wake);
        e.MovX(0, 31);              // 0 waiters -> return 0 with zero Host SVC!
        e.Ret();
        e.Bind(slow_wake);
        e.SvcThunk(wake_id);        // wakes waiter(s) without double-incrementing count
        e.Ret();
        e.Bind(slow_clrex);
        e.Clrex();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("sem_post", "libc.so", e.Code());
    }

    // POSIX pthread_rwlock_{rdlock,tryrdlock,wrlock,trywrlock,unlock}: zero-trap atomic fast-paths.
    // Word 0 layout (0 == PTHREAD_RWLOCK_INITIALIZER): [0..29] readers, bit 30 writer, bit 31 waiters.
    if (const ThunkId slow_id = t.FindThunkId("pthread_rwlock_rdlock"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_einval, retry, slow_clrex, slow;
        e.CbzX(0, ret_einval);
        e.CmpXImm(0, 16, true);
        e.BCond(Cond::LO, slow);
        e.Tbnz(0, 0, slow);
        e.Tbnz(0, 1, slow);
        e.Bind(retry);
        e.LdaxrW(1, 0);
        e.Tbnz(1, 30, slow_clrex);
        e.Tbnz(1, 31, slow_clrex);
        e.AddWImm(2, 1, 1);
        e.Tbnz(2, 30, slow_clrex);
        e.StxrW(3, 2, 0);
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(ret_einval);
        e.MovzX(0, 22);
        e.Ret();
        e.Bind(slow_clrex);
        e.Clrex();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_rwlock_rdlock", "libc.so", e.Code());
    }
    if (const ThunkId slow_id = t.FindThunkId("pthread_rwlock_tryrdlock"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_einval, retry, ret_ebusy_clrex, slow_clrex, slow;
        e.CbzX(0, ret_einval);
        e.CmpXImm(0, 16, true);
        e.BCond(Cond::LO, slow);
        e.Tbnz(0, 0, slow);
        e.Tbnz(0, 1, slow);
        e.Bind(retry);
        e.LdaxrW(1, 0);
        e.Tbnz(1, 30, ret_ebusy_clrex);
        e.Tbnz(1, 31, slow_clrex);
        e.AddWImm(2, 1, 1);
        e.Tbnz(2, 30, slow_clrex);
        e.StxrW(3, 2, 0);
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(ret_ebusy_clrex);
        e.Clrex();
        e.MovzX(0, 16);
        e.Ret();
        e.Bind(ret_einval);
        e.MovzX(0, 22);
        e.Ret();
        e.Bind(slow_clrex);
        e.Clrex();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_rwlock_tryrdlock", "libc.so", e.Code());
    }
    if (const ThunkId slow_id = t.FindThunkId("pthread_rwlock_wrlock"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_einval, retry, slow_clrex, slow;
        e.CbzX(0, ret_einval);
        e.CmpXImm(0, 16, true);
        e.BCond(Cond::LO, slow);
        e.Tbnz(0, 0, slow);
        e.Tbnz(0, 1, slow);
        e.MovzW(2, 0x4000U, 1);
        e.Bind(retry);
        e.LdaxrW(1, 0);
        e.CbnzW(1, slow_clrex);
        e.StxrW(3, 2, 0);
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(ret_einval);
        e.MovzX(0, 22);
        e.Ret();
        e.Bind(slow_clrex);
        e.Clrex();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_rwlock_wrlock", "libc.so", e.Code());
    }
    if (const ThunkId slow_id = t.FindThunkId("pthread_rwlock_trywrlock"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_einval, retry, not_free, slow;
        e.CbzX(0, ret_einval);
        e.CmpXImm(0, 16, true);
        e.BCond(Cond::LO, slow);
        e.Tbnz(0, 0, slow);
        e.Tbnz(0, 1, slow);
        e.MovzW(2, 0x4000U, 1);
        e.Bind(retry);
        e.LdaxrW(1, 0);
        e.CbnzW(1, not_free);
        e.StxrW(3, 2, 0);
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(not_free);
        e.Clrex();
        e.Tbnz(1, 31, slow);
        e.MovzX(0, 16);
        e.Ret();
        e.Bind(ret_einval);
        e.MovzX(0, 22);
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_rwlock_trywrlock", "libc.so", e.Code());
    }
    if (const ThunkId slow_id = t.FindThunkId("pthread_rwlock_unlock"); slow_id != 0) {
        Arm64Emitter e;
        Label ret_einval, retry, unlock_writer, slow_clrex, slow;
        e.CbzX(0, ret_einval);
        e.CmpXImm(0, 16, true);
        e.BCond(Cond::LO, slow);
        e.Tbnz(0, 0, slow);
        e.Tbnz(0, 1, slow);
        e.Bind(retry);
        e.LdxrW(1, 0);
        e.CbzW(1, slow_clrex);
        e.Tbnz(1, 31, slow_clrex);
        e.Tbnz(1, 30, unlock_writer);
        e.SubWImm(2, 1, 1);
        e.StlxrW(3, 2, 0);
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(unlock_writer);
        e.StlxrW(3, 31, 0);
        e.CbnzW(3, retry);
        e.MovX(0, 31);
        e.Ret();
        e.Bind(ret_einval);
        e.MovzX(0, 22);
        e.Ret();
        e.Bind(slow_clrex);
        e.Clrex();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64("pthread_rwlock_unlock", "libc.so", e.Code());
    }
}

} // namespace nemc::thunk::arm64_inline
