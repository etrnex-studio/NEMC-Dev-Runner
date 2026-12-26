// SPDX-License-Identifier: Apache-2.0
// Zero-SVC PIC ARM64 early-out for dropped __android_log_{write,print,vprint} below active log level.
#pragma once

#include "nemc/common/log.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"

#include <cstdint>

namespace nemc::thunk::arm64_inline {

inline void RegisterInlineLog(ThunkTable& t) {
    const log::Level lvl = log::GetLevel();
    if (lvl <= log::Level::Debug) return; // Debug verbosity passes all priorities through.

    // Matches AndroidPrioToLogLevel: <=3 Debug, 4 Info, 5 Warn, >=6 Error.
    const std::uint32_t min_prio = (lvl == log::Level::Info) ? 4U
                                 : (lvl == log::Level::Warn) ? 5U : 6U;

    for (const char* sym : {"__android_log_write", "__android_log_print", "__android_log_vprint"}) {
        const ThunkId slow_id = t.FindThunkId(sym);
        if (slow_id == 0) continue;
        Arm64Emitter e;
        Label slow;
        e.CmpWImm(0, min_prio);
        e.BCond(Cond::GE, slow); // signed prio >= min_prio -> forward to Host thunk
        e.MovX(0, 31);           // suppressed: return 0 with 0 SVC & 0 printf formatting
        e.Ret();
        e.Bind(slow);
        e.SvcThunk(slow_id);
        e.Ret();
        (void)t.RegisterInlineArm64(sym, "liblog.so", e.Code());
    }
}

} // namespace nemc::thunk::arm64_inline
