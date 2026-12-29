// SPDX-License-Identifier: Apache-2.0
// Implements Bionic errno, clocks, sysconf, env, C++ ABI guards/atexit, libdl, and fail-safe net.
#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/arm64_inline/arm64_asm.hpp"
#include "thunk/bionic/net/bionic_net.hpp"
#include "thunk/bionic/net/bionic_sysprop.hpp"
#include "thunk/bionic/sys/bionic_cxa.hpp"
#include "thunk/bionic/sys/bionic_dl.hpp"
#include "thunk/bionic/sys/bionic_syscall.hpp"
#include "thunk/bionic/sys/bionic_time.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <thread>

namespace nemc::thunk::bionic {

namespace {

bool HostToTm(std::time_t t, bool utc, std::tm& out) noexcept {
#ifdef _WIN32
    return (utc ? gmtime_s(&out, &t) : localtime_s(&out, &t)) == 0;
#else
    return (utc ? gmtime_r(&t, &out) : localtime_r(&t, &out)) != nullptr;
#endif
}

void WriteGuestTm(const BionicContext& ctx, GuestAddr dst, const std::tm& src) {
    if (dst == 0 || !ctx.arena.IsWritable(dst, 56)) return;
    std::uint8_t buf[56]{};
    const std::int32_t fields[9] = {
        src.tm_sec, src.tm_min, src.tm_hour, src.tm_mday, src.tm_mon,
        src.tm_year, src.tm_wday, src.tm_yday, src.tm_isdst,
    };
    std::memcpy(buf, fields, sizeof(fields));
    (void)ctx.WriteGuestBytes(dst, buf, sizeof(buf));
}

void RegisterTimeAndIdentity(const std::shared_ptr<BionicContext>& ctx,
                             const std::shared_ptr<detail::InterruptibleSleepState>& sleep_state) {
    auto& t = ctx->thunks;
    (void)t.RegisterFast("__errno", "libc.so", [](void* p, GuestCpuState& st) { st.x[0] = static_cast<BionicContext*>(p)->GetErrnoSlot(st); }, ctx.get(), false, 0);
    (void)t.RegisterFast("__get_h_errno", "libc.so", [](void* p, GuestCpuState& st) { st.x[0] = static_cast<BionicContext*>(p)->GetHErrnoSlot(st); }, ctx.get(), false, 0);
    (void)t.RegisterFast("clock_gettime", "libc.so", [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const GuestAddr ts_va = st.x[1];
        if (ts_va == 0 || !c->arena.IsWritable(ts_va, 16)) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        const std::int64_t ns = (static_cast<int>(st.x[0]) == 0)
            ? std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count()
            : std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
        const std::int64_t ts[2] = {ns / 1000000000LL, ns % 1000000000LL};
        std::memcpy(reinterpret_cast<void*>(ts_va), ts, sizeof(ts));
        st.x[0] = 0;
    }, ctx.get(), false, 2);
    (void)t.RegisterFast("gettimeofday", "libc.so", [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count();
        const std::int64_t tv[2] = {us / 1000000LL, us % 1000000LL};
        if (st.x[0] != 0) (void)c->WriteGuestBytes(st.x[0], tv, sizeof(tv));
        st.x[0] = 0;
    }, ctx.get(), false, 2);
    (void)t.RegisterFast("time", "libc.so", [](void* p, GuestCpuState& st) {
        auto* c = static_cast<BionicContext*>(p);
        const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
        if (st.x[0] != 0) (void)c->WriteGuestBytes(st.x[0], &now, sizeof(now));
        st.x[0] = static_cast<std::uint64_t>(now);
    }, ctx.get(), false, 1);
    (void)t.RegisterFast("clock", "libc.so", [](void*, GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }, nullptr, false, 0);
    auto do_tm = [ctx](GuestCpuState& st, bool utc, bool reentrant) {
        std::int64_t tsec = 0;
        if (st.x[0] != 0 && ctx->arena.Contains(st.x[0], 8)) std::memcpy(&tsec, ctx->arena.HostPtr(st.x[0]), 8);
        std::tm tm_val{};
        if (!HostToTm(static_cast<std::time_t>(tsec), utc, tm_val)) { st.x[0] = 0; return; }
        const GuestAddr dst = reentrant ? st.x[1] : ctx->data.static_tm_va;
        WriteGuestTm(*ctx, dst, tm_val);
        st.x[0] = dst;
    };
    (void)t.Register("gmtime", "libc.so", [do_tm](GuestCpuState& st) { do_tm(st, true, false); }, false, 1);
    (void)t.Register("gmtime_r", "libc.so", [do_tm](GuestCpuState& st) { do_tm(st, true, true); }, false, 2);
    (void)t.Register("localtime", "libc.so", [do_tm](GuestCpuState& st) { do_tm(st, false, false); }, false, 1);
    (void)t.Register("localtime_r", "libc.so", [do_tm](GuestCpuState& st) { do_tm(st, false, true); }, false, 2);
    detail::RegisterTimeFormatThunks(ctx);
    (void)t.Register("nanosleep", "libc.so", [ctx, sleep_state](GuestCpuState& st) {
        detail::HandleGuestNanosleep(*ctx, *sleep_state, st, st.x[0], st.x[1]);
    }, false, 2);
    (void)t.Register("usleep", "libc.so", [ctx, sleep_state](GuestCpuState& st) {
        const auto us = std::min<std::uint64_t>(
            st.x[0], static_cast<std::uint64_t>(detail::kMaxInterruptibleSleepSec) * 1000000ULL);
        std::chrono::nanoseconds rem{};
        if (!detail::InterruptibleWaitNs(*ctx, *sleep_state, std::chrono::microseconds(us), rem)) {
            ctx->SetGuestErrno(st, 4); // EINTR
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("sleep", "libc.so", [ctx, sleep_state](GuestCpuState& st) {
        const auto secs = static_cast<std::uint32_t>(st.x[0]);
        if (secs == 0) { st.x[0] = 0; return; }
        const auto clamped = std::min<std::uint64_t>(secs, static_cast<std::uint64_t>(detail::kMaxInterruptibleSleepSec));
        std::chrono::nanoseconds rem{};
        if (!detail::InterruptibleWaitNs(*ctx, *sleep_state, std::chrono::seconds(clamped), rem)) {
            const auto rem_sec = static_cast<std::uint64_t>((rem.count() + 999999999LL) / 1000000000LL);
            st.x[0] = std::clamp<std::uint64_t>(rem_sec, 1ULL, static_cast<std::uint64_t>(secs));
            return;
        }
        st.x[0] = 0;
    }, false, 1);

    // Real host OS PID for getpid() (distinct per process for multi-instance Tracy), virtual TIDs for gettid().
    (void)t.RegisterFast("getpid", "libc.so", [](void*, GuestCpuState& st) { st.x[0] = HostProcessId(); }, nullptr, false, 0);
    (void)t.RegisterFast("getppid", "libc.so", [](void*, GuestCpuState& st) { st.x[0] = 1; }, nullptr, false, 0);
    (void)t.RegisterFast("gettid", "libc.so", [](void* p, GuestCpuState& st) {
        st.x[0] = detail::ResolveCurrentGuestTid(*static_cast<BionicContext*>(p), st);
    }, ctx.get(), false, 0);
    for (const char* s : {"getuid", "geteuid", "getgid", "getegid"}) {
        (void)t.Register(s, "libc.so", [](GuestCpuState& st) { st.x[0] = 10000; }, false);
    }
    (void)t.Register("getpagesize", "libc.so", [](GuestCpuState& st) { st.x[0] = kPageSize4K; }, false);
    (void)t.Register("getprogname", "libc.so", [ctx](GuestCpuState& st) { st.x[0] = ctx->data.progname_va; }, false);
    (void)t.Register("getauxval", "libc.so", [](GuestCpuState& st) {
#if defined(_M_X64) || defined(__x86_64__)
        // AT_PAGESZ (6) = 4 KiB; AT_HWCAP (16) = FP (0x1) | ASIMD (0x2) | CRC32 (0x80) | ATOMICS (0x100).
        constexpr std::uint64_t kHwcap = 0x183ULL;
#else
        // AT_PAGESZ (6) = 4 KiB; AT_HWCAP (16) = FP (0x1) | ASIMD (0x2) | CRC32 (0x80).
        constexpr std::uint64_t kHwcap = 0x83ULL;
#endif
        st.x[0] = (st.x[0] == 6) ? kPageSize4K : ((st.x[0] == 16) ? kHwcap : 0ULL);
    }, false);
    (void)t.Register("sysconf", "libc.so", [ctx](GuestCpuState& st) {
        const std::uint64_t cores = ctx->ReportedCpuCores();
        switch (static_cast<int>(st.x[0])) {
            case 6:  st.x[0] = 100; break;
            case 30:
            case 39: st.x[0] = kPageSize4K; break;
            case 96:
            case 97: st.x[0] = cores; break;
            case 98: st.x[0] = 2097152; break; // _SC_PHYS_PAGES: 8 GiB / 4 KiB
            case 99: st.x[0] = 1572864; break; // _SC_AVPHYS_PAGES: 6 GiB / 4 KiB
            default: st.x[0] = static_cast<std::uint64_t>(-1LL); break;
        }
    }, false);
    (void)t.Register("uname", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0 || !ctx->arena.IsWritable(st.x[0], 390)) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::uint8_t u[390]{};
        std::memcpy(u + 0,   "Linux", 6);
        std::memcpy(u + 65,  "nemc-dev-runner", 16);
        std::memcpy(u + 130, "5.15.0-android", 15);
        std::memcpy(u + 195, "#1 SMP PREEMPT", 15);
        std::memcpy(u + 260, "aarch64", 8);
        (void)ctx->WriteGuestBytes(st.x[0], u, sizeof(u));
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("gethostname", "libc.so", [ctx](GuestCpuState& st) {
        static constexpr const char kHost[] = "nemc-dev-runner";
        const std::size_t n = std::min<std::size_t>(sizeof(kHost), static_cast<std::size_t>(st.x[1]));
        if (n > 0) (void)ctx->WriteGuestBytes(st.x[0], kHost, n);
        st.x[0] = 0;
    }, false, 2);
    (void)t.RegisterFast("__libc_current_sigrtmin", "libc.so", [](void*, GuestCpuState& st) { st.x[0] = 35; }, nullptr, false, 0);
    (void)t.RegisterFast("__libc_current_sigrtmax", "libc.so", [](void*, GuestCpuState& st) { st.x[0] = 64; }, nullptr, false, 0);
}

void RegisterSetjmpLongjmpInline(ThunkTable& t) {
    using arm64_inline::Arm64Emitter;
    using arm64_inline::Cond;
    using arm64_inline::Label;
    auto emit_pair = [](Arm64Emitter& e, std::uint32_t op, std::uint32_t r1, std::uint32_t r2, std::uint32_t off) {
        e.Emit(op | (((off >> 3) & 0x7FU) << 15) | (r2 << 10) | r1); // Rn=x0 (0)
    };
    // Layout inside Android Bionic AArch64 jmp_buf (24 words = 192B <= 32-word _JBLEN):
    // [0x00]=sigflag, [0x08]=sigmask(0), [0x10..0x68]=x19..x30, [0x70]=sp, [0x80..0xB8]=d8..d15.
    auto build_setjmp = [&](bool save_sigflag) {
        Arm64Emitter e;
        Label done;
        e.CbzX(0, done);
        if (save_sigflag) { e.CmpWImm(1, 0); e.CsetX(9, Cond::NE); emit_pair(e, 0xA9000000U, 9, 31, 0x00); }
        else { emit_pair(e, 0xA9000000U, 31, 31, 0x00); }
        for (std::uint32_t i = 0; i < 6; ++i) emit_pair(e, 0xA9000000U, 19U + i * 2U, 20U + i * 2U, 0x10U + i * 16U);
        e.AddXImm(9, 31, 0); // mov x9, sp
        emit_pair(e, 0xA9000000U, 9, 31, 0x70);
        for (std::uint32_t i = 0; i < 4; ++i) emit_pair(e, 0x6D000000U, 8U + i * 2U, 9U + i * 2U, 0x80U + i * 16U);
        e.Bind(done);
        e.MovzX(0, 0);
        e.Ret();
        return e;
    };

    Arm64Emitter sj = build_setjmp(false), ssj = build_setjmp(true), lj;
    Label null_env, non_zero;
    lj.CbzX(0, null_env);
    for (std::uint32_t i = 0; i < 6; ++i) emit_pair(lj, 0xA9400000U, 19U + i * 2U, 20U + i * 2U, 0x10U + i * 16U);
    lj.LdrXImm(9, 0, 0x70);
    lj.AddXImm(31, 9, 0); // mov sp, x9
    for (std::uint32_t i = 0; i < 4; ++i) emit_pair(lj, 0x6D400000U, 8U + i * 2U, 9U + i * 2U, 0x80U + i * 16U);
    lj.Bind(null_env);
    lj.CmpWImm(1, 0);
    lj.SxtwX(0, 1);
    lj.BCond(Cond::NE, non_zero);
    lj.MovzX(0, 1);
    lj.Bind(non_zero);
    lj.Ret();

    if (const GuestAddr va = t.RegisterInlineArm64("setjmp", "libc.so", sj.Code()); va != 0)
        (void)t.RegisterInlineAlias("_setjmp", "libc.so", va);
    if (const GuestAddr va = t.RegisterInlineArm64("sigsetjmp", "libc.so", ssj.Code()); va != 0)
        (void)t.RegisterInlineAlias("__sigsetjmp", "libc.so", va);
    if (const GuestAddr va = t.RegisterInlineArm64("longjmp", "libc.so", lj.Code()); va != 0) {
        (void)t.RegisterInlineAlias("_longjmp", "libc.so", va);
        (void)t.RegisterInlineAlias("siglongjmp", "libc.so", va);
    }
}

void RegisterEnvCxaDlAndNet(const std::shared_ptr<BionicContext>& ctx,
                            const std::shared_ptr<detail::InterruptibleSleepState>& sleep_state) {
    auto& t = ctx->thunks;
    (void)t.Register("getenv", "libc.so", [ctx](GuestCpuState& st) {
        const std::string key = ctx->ReadGuestCString(st.x[0], 256);
        std::lock_guard<std::mutex> lock(ctx->env_mu);
        auto it = ctx->env_vars.find(key);
        if (it == ctx->env_vars.end()) { st.x[0] = 0; return; }
        auto& cached = ctx->env_guest_ptrs[key];
        if (cached == 0) cached = ctx->AllocGuestCString(it->second);
        st.x[0] = cached;
    }, false, 1);
    (void)t.Register("setenv", "libc.so", [ctx](GuestCpuState& st) {
        const std::string key = ctx->ReadGuestCString(st.x[0], 256);
        const std::string val = ctx->ReadGuestCString(st.x[1], 4096);
        std::lock_guard<std::mutex> lock(ctx->env_mu);
        if (static_cast<int>(st.x[2]) != 0 || !ctx->env_vars.contains(key)) {
            ctx->env_vars[key] = val;
            ctx->env_guest_ptrs[key] = ctx->AllocGuestCString(val);
            ctx->SyncEnvironArrayLocked();
        }
        st.x[0] = 0;
    }, false, 3);
    (void)t.Register("unsetenv", "libc.so", [ctx](GuestCpuState& st) {
        const std::string key = ctx->ReadGuestCString(st.x[0], 256);
        std::lock_guard<std::mutex> lock(ctx->env_mu);
        ctx->env_vars.erase(key);
        ctx->env_guest_ptrs.erase(key);
        ctx->SyncEnvironArrayLocked();
        st.x[0] = 0;
    }, false, 1);
    (void)t.Register("putenv", "libc.so", [ctx](GuestCpuState& st) {
        const std::string kv = ctx->ReadGuestCString(st.x[0], 4096);
        if (const std::size_t eq = kv.find('='); eq != std::string::npos) {
            std::lock_guard<std::mutex> lock(ctx->env_mu);
            const std::string k = kv.substr(0, eq), v = kv.substr(eq + 1);
            ctx->env_vars[k] = v;
            ctx->env_guest_ptrs[k] = ctx->AllocGuestCString(v);
            ctx->SyncEnvironArrayLocked();
        }
        st.x[0] = 0;
    }, false, 1);

    detail::RegisterCxaAbiThunks(ctx);
    detail::RegisterSystemPropertyThunks(ctx);

    // Thread-safe atomic PRNG helpers.
    (void)t.Register("srand", "libc.so", [ctx](GuestCpuState& st) {
        ctx->rand_state.store(static_cast<std::uint32_t>(st.x[0]), std::memory_order_relaxed);
        st.x[0] = 0;
    }, false);
    (void)t.Register("rand", "libc.so", [ctx](GuestCpuState& st) {
        std::uint32_t cur = ctx->rand_state.load(std::memory_order_relaxed);
        std::uint32_t nxt = 0;
        do { nxt = cur * 1103515245U + 12345U; }
        while (!ctx->rand_state.compare_exchange_weak(cur, nxt, std::memory_order_relaxed));
        st.x[0] = (nxt >> 16) & 0x7FFFU;
    }, false);
    (void)t.Register("arc4random_buf", "libc.so", [ctx](GuestCpuState& st) {
        const std::size_t n = static_cast<std::size_t>(st.x[1]);
        if (n > 0 && n <= (16ULL * 1024 * 1024)) {
            std::vector<std::uint8_t> tmp(n);
            std::uint32_t s = ctx->rand_state.fetch_add(0x9E3779B9U, std::memory_order_relaxed);
            for (std::size_t i = 0; i < n; ++i) {
                s = s * 1664525U + 1013904223U;
                tmp[i] = static_cast<std::uint8_t>(s >> 24);
            }
            (void)ctx->WriteGuestBytes(st.x[0], tmp.data(), n);
        }
        st.x[0] = 0;
    }, false);

    // libdl.so, decoupled net/mock-proxy shims, & Linux AArch64 libc.so!syscall() dispatch.
    detail::RegisterLibdlShims(ctx);
    detail::RegisterBionicNetThunks(ctx);
    detail::RegisterSyscallShim(ctx, sleep_state);

    // Fatal/diagnostic runtime traps log Error loudly and halt worker thread cleanly.
    for (const char* s : {"__assert2", "__stack_chk_fail", "__cxa_pure_virtual", "abort", "exit", "_exit"}) {
        (void)t.Register(s, "libc.so", [ctx, s](GuestCpuState& st) {
            log::Error("BionicFatal", std::string("Guest invoked fatal symbol: ") + s);
            if (auto* sp = ctx->thunks.thread_spawner()) sp->ExitCurrentThread(0xDEAD0000ULL);
            st.x[0] = 0;
        });
    }
    static constexpr const char* kFailProc[] = { "fork", "execl", "waitpid", "kill" };
    for (const char* s : kFailProc) {
        (void)t.Register(s, "libc.so", [ctx, s](GuestCpuState& st) {
            log::Debug("BionicSys", std::string("Unsupported process thunk returning -1: ") + s);
            ctx->SetGuestErrno(st, 38); // ENOSYS
            st.x[0] = static_cast<std::uint64_t>(-1LL);
        }, false);
    }
    RegisterSetjmpLongjmpInline(t);

    (void)t.Register("prctl", "libc.so", [ctx](GuestCpuState& st) {
        detail::HandleGuestPrctl(*ctx, st, st.x[0], st.x[1]);
    }, false, 5);
    (void)t.Register("sysinfo", "libc.so", [ctx](GuestCpuState& st) {
        constexpr std::size_t kSysinfoBytes = 112U;
        if (st.x[0] == 0 || !ctx->arena.IsWritable(st.x[0], kSysinfoBytes)) {
            ctx->SetGuestErrno(st, 14); // EFAULT
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::uint8_t buf[kSysinfoBytes]{};
        const std::uint64_t total_ram = 8ULL * 1024 * 1024 * 1024;
        const std::uint64_t free_ram = 6ULL * 1024 * 1024 * 1024;
        const std::uint16_t procs = 16;
        const std::uint32_t mem_unit = 1;
        std::memcpy(buf + 32, &total_ram, sizeof(total_ram));
        std::memcpy(buf + 40, &free_ram, sizeof(free_ram));
        std::memcpy(buf + 80, &procs, sizeof(procs));
        std::memcpy(buf + 104, &mem_unit, sizeof(mem_unit));
        (void)ctx->WriteGuestBytes(st.x[0], buf, sizeof(buf));
        st.x[0] = 0;
    }, false, 1);

    static constexpr const char* kBenignSys[] = {
        "pause", "sigaction", "signal", "sigemptyset", "sigaddset",
        "sigfillset", "getlogin", "getpwuid", "getpwuid_r", "getrlimit", "getrusage",
    };
    for (const char* s : kBenignSys) {
        (void)t.Register(s, "libc.so", [s](GuestCpuState& st) {
            log::Debug("BionicSys", std::string("Thunk invoked: ") + s);
            st.x[0] = 0;
        }, false, 4);
    }
}

} // namespace

void RegisterBionicSysSubmodule(const std::shared_ptr<BionicContext>& ctx) {
    auto sleep_state = std::make_shared<detail::InterruptibleSleepState>();
    {
        std::lock_guard wlk(ctx->wakers_mu);
        ctx->extra_wakers.push_back([sleep_state]() {
            { std::lock_guard lk(sleep_state->mu); sleep_state->stop = true; }
            sleep_state->cv.notify_all();
        });
    }
    RegisterTimeAndIdentity(ctx, sleep_state);
    RegisterEnvCxaDlAndNet(ctx, sleep_state);
}

} // namespace nemc::thunk::bionic
