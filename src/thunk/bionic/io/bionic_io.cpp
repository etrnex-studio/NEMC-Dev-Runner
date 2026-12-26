// SPDX-License-Identifier: Apache-2.0
// Implements Android liblog, AAPCS64 printf/va_list formatting, and delegates POSIX fd/pipe I/O.
#include "thunk/bionic/io/bionic_epoll.hpp"
#include "thunk/bionic/io/fs/bionic_fd_io.hpp"
#include "thunk/bionic/io/bionic_poll_select.hpp"
#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/string/bionic_printf.hpp"
#include "thunk/bionic/string/bionic_scanf.hpp"
#include "thunk/bionic/io/fs/bionic_stdio_dir.hpp"
#include "nemc/common/log.hpp"

#include <memory>
#include <string>

namespace nemc::thunk::bionic {

namespace {

log::Level AndroidPrioToLogLevel(int prio) noexcept {
    if (prio >= 6) return log::Level::Error;
    if (prio == 5) return log::Level::Warn;
    if (prio <= 3) return log::Level::Debug;
    return log::Level::Info;
}

} // namespace

void RegisterBionicIoSubmodule(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    detail::RegisterPosixFdAndPipeIo(ctx);

    (void)t.Register("__android_log_write", "liblog.so", [ctx](GuestCpuState& st) {
        const std::string tag = ctx->ReadGuestCString(st.x[1], 128);
        const std::string msg = ctx->ReadGuestCString(st.x[2], 4096);
        log::Write(AndroidPrioToLogLevel(static_cast<int>(st.x[0])), tag.empty() ? "GuestLog" : ("Guest:" + tag), msg);
        st.x[0] = msg.size();
    });
    (void)t.Register("__android_log_print", "liblog.so", [ctx](GuestCpuState& st) {
        const std::string tag = ctx->ReadGuestCString(st.x[1], 128);
        const std::string msg = detail::FormatGuestPrintf(*ctx, st, ctx->ReadGuestCString(st.x[2], 2048), 3);
        log::Write(AndroidPrioToLogLevel(static_cast<int>(st.x[0])), tag.empty() ? "GuestLog" : ("Guest:" + tag), msg);
        st.x[0] = msg.size();
    });
    (void)t.Register("__android_log_vprint", "liblog.so", [ctx](GuestCpuState& st) {
        const std::string tag = ctx->ReadGuestCString(st.x[1], 128);
        const std::string msg = detail::FormatGuestVPrintf(*ctx, ctx->ReadGuestCString(st.x[2], 2048), st.x[3]);
        log::Write(AndroidPrioToLogLevel(static_cast<int>(st.x[0])), tag.empty() ? "GuestLog" : ("Guest:" + tag), msg);
        st.x[0] = msg.size();
    });
    (void)t.Register("__android_log_assert", "liblog.so", [ctx](GuestCpuState& st) {
        const std::string cond = ctx->ReadGuestCString(st.x[0], 512);
        const std::string tag  = ctx->ReadGuestCString(st.x[1], 128);
        const std::string fmt  = ctx->ReadGuestCString(st.x[2], 2048);
        log::Error(tag.empty() ? "GuestAssert" : ("GuestAssert:" + tag),
                   fmt.empty() ? cond : detail::FormatGuestPrintf(*ctx, st, fmt, 3));
        if (auto* sp = ctx->thunks.thread_spawner()) sp->ExitCurrentThread(0xDEAD0001ULL);
        st.x[0] = 0;
    });
    (void)t.Register("android_set_abort_message", "libc.so", [ctx](GuestCpuState& st) {
        log::Error("GuestAbortMsg", ctx->ReadGuestCString(st.x[0], 1024));
        st.x[0] = 0;
    });

    (void)t.Register("snprintf", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = detail::FormatGuestPrintfToGuest(*ctx, st, st.x[2], 3, st.x[0], static_cast<std::size_t>(st.x[1]));
    });
    (void)t.Register("__snprintf_chk", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = detail::FormatGuestPrintfToGuest(*ctx, st, st.x[4], 5, st.x[0], static_cast<std::size_t>(st.x[1]));
    });
    (void)t.Register("vsnprintf", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = detail::FormatGuestVPrintfToGuest(*ctx, st.x[2], st.x[3], st.x[0], static_cast<std::size_t>(st.x[1]));
    }, false, 4);
    (void)t.Register("__vsnprintf_chk", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = detail::FormatGuestVPrintfToGuest(*ctx, st.x[4], st.x[5], st.x[0], static_cast<std::size_t>(st.x[1]));
    }, false, 6);
    (void)t.Register("sprintf", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = detail::FormatGuestPrintfToGuest(*ctx, st, st.x[1], 2, st.x[0], 0, true);
    });
    (void)t.Register("vsprintf", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = detail::FormatGuestVPrintfToGuest(*ctx, st.x[1], st.x[2], st.x[0], 0, true);
    }, false, 3);
    (void)t.Register("__vsprintf_chk", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = detail::FormatGuestVPrintfToGuest(*ctx, st.x[3], st.x[4], st.x[0], 0, true);
    }, false, 5);
    (void)t.Register("vasprintf", "libc.so", [ctx](GuestCpuState& st) {
        const std::string out = detail::FormatGuestVPrintf(*ctx, ctx->ReadGuestCString(st.x[1], 2048), st.x[2]);
        const GuestAddr p = ctx->AllocGuestCString(out, st.tpidr_el0);
        st.x[0] = (p != 0 && ctx->WriteGuestBytes(st.x[0], &p, sizeof(p))) ? out.size() : static_cast<std::uint64_t>(-1LL);
    });
    (void)t.Register("printf", "libc.so", [ctx](GuestCpuState& st) {
        const std::string out = detail::FormatGuestPrintf(*ctx, st, ctx->ReadGuestCString(st.x[0], 2048), 1);
        log::Info("GuestStdout", out);
        st.x[0] = out.size();
    });
    (void)t.Register("fprintf", "libc.so", [ctx](GuestCpuState& st) {
        const std::string out = detail::FormatGuestPrintf(*ctx, st, ctx->ReadGuestCString(st.x[1], 2048), 2);
        log::Info("GuestStdio", out);
        st.x[0] = out.size();
    });
    (void)t.Register("vfprintf", "libc.so", [ctx](GuestCpuState& st) {
        const std::string out = detail::FormatGuestVPrintf(*ctx, ctx->ReadGuestCString(st.x[1], 2048), st.x[2]);
        log::Info("GuestStdio", out);
        st.x[0] = out.size();
    });
    (void)t.Register("puts", "libc.so", [ctx](GuestCpuState& st) {
        const std::string s = ctx->ReadGuestCString(st.x[0], 2048);
        log::Info("GuestStdout", s);
        st.x[0] = s.size() + 1;
    });
    (void)t.Register("syslog", "libc.so", [ctx](GuestCpuState& st) {
        log::Info("GuestSyslog", detail::FormatGuestPrintf(*ctx, st, ctx->ReadGuestCString(st.x[1], 1024), 2));
        st.x[0] = 0;
    });
    (void)t.Register("perror", "libc.so", [ctx](GuestCpuState& st) {
        log::Warn("GuestPerror", ctx->ReadGuestCString(st.x[0], 512));
        st.x[0] = 0;
    });
    (void)t.Register("isatty", "libc.so", [](GuestCpuState& st) { st.x[0] = 0; });
    (void)t.Register("getcwd", "libc.so", [ctx](GuestCpuState& st) {
        const std::string_view cwd = detail::kGuestDefaultCwd;
        if (st.x[0] != 0 && static_cast<std::size_t>(st.x[1]) > cwd.size() &&
            ctx->WriteGuestBytes(st.x[0], cwd.data(), cwd.size()) &&
            ctx->WriteGuestBytes(st.x[0] + cwd.size(), "\0", 1)) return;
        st.x[0] = 0;
    });

    static constexpr const char* kFailIntIo[] = {
        "link", "symlink", "readlink", "chdir", "chmod", "fchmod", "fchmodat",
        "fchown", "utime", "utimes", "utimensat", "sendfile", "dup2", "pathconf",
    };
    for (const char* s : kFailIntIo) {
        (void)t.Register(s, "libc.so", [ctx, s](GuestCpuState& st) {
            log::Debug("BionicIo", std::string("Unsupported POSIX I/O returning -1: ") + s);
            detail::FailPosixInt(*ctx, st, 2);
        });
    }
    (void)t.Register("ioctl", "libc.so", [ctx](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const unsigned long req = static_cast<unsigned long>(st.x[1]);
        auto socks = detail::GetOrCreateSocketTable(ctx->thunks);
        if (req == 0x5421UL && socks->Has(fd) && st.x[2] != 0 && ctx->arena.Contains(st.x[2], 4)) { // FIONBIO
            int nb = 0;
            (void)ctx->arena.ReadBytes(st.x[2], &nb, 4);
            st.x[0] = socks->SetNonBlocking(fd, nb != 0) ? 0ULL : static_cast<std::uint64_t>(-1LL);
            return;
        }
        detail::FailPosixInt(*ctx, st, 25); // ENOTTY
    }, false);
    static constexpr const char* kFailPtrIo[] = {
        "freopen", "fdopen", "tmpfile", "fdopendir", "ttyname", "setmntent", "getmntent",
    };
    for (const char* s : kFailPtrIo) {
        (void)t.Register(s, "libc.so", [ctx, s](GuestCpuState& st) {
            log::Debug("BionicIo", std::string("Unsupported pointer I/O returning NULL: ") + s);
            detail::FailPosixPtr(*ctx, st, 2);
        });
    }
    static constexpr const char* kBenignIo[] = {
        "setbuf", "setvbuf", "fscanf", "openlog", "closelog", "endmntent", "__umask_chk",
    };
    for (const char* s : kBenignIo) {
        (void)t.Register(s, "libc.so", [s](GuestCpuState& st) {
            log::Debug("BionicIo", std::string("Thunk invoked: ") + s);
            st.x[0] = 0;
        });
    }
    (void)t.Register("sscanf", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(detail::ScanGuestSscanf(*ctx, st)));
    }, false);
    (void)t.Register("vsscanf", "libc.so", [ctx](GuestCpuState& st) {
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(detail::ScanGuestVsscanf(*ctx, st)));
    }, false);
    detail::RegisterPollAndSelectThunks(ctx);
    detail::RegisterEpollAndEventFdThunks(ctx);
    // Sandboxed stdio (fopen/fread/fwrite/fseek/ftell/fgets/fclose), opendir/readdir & POSIX fs.
    detail::RegisterStdioAndDirThunks(ctx);
}

} // namespace nemc::thunk::bionic
