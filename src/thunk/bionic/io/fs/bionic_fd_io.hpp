// SPDX-License-Identifier: Apache-2.0
// Private POSIX pipe(), /dev/* virtual fds, and LevelDB-hardened sandboxed file I/O thunks.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_epoll.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"
#include "thunk/bionic/io/bionic_vfd.hpp"
#include "thunk/bionic/net/bionic_socket_table.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>

namespace nemc::thunk::bionic::detail {

inline void RegisterPosixFdAndPipeIo(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto vfds = std::make_shared<VirtualFdTable>();
    auto hub = GetOrCreateFdHub(ctx->thunks);
    auto socks = GetOrCreateSocketTable(ctx->thunks);
    auto ep = GetOrCreateEpollHub(ctx->thunks);

    auto do_pipe = [ctx, hub](GuestCpuState& st, std::uint64_t flags) {
        int fds[2]{-1, -1};
        if (st.x[0] == 0 || !hub->CreatePipe(fds[0], fds[1]) || !ctx->arena.WriteBytes(st.x[0], fds, sizeof(fds))) {
            FailPosixInt(*ctx, st, 14);
            return;
        }
        if ((flags & 0x800ULL) != 0) {
            hub->SetPipeNonBlocking(fds[0], true);
            hub->SetPipeNonBlocking(fds[1], true);
        }
        st.x[0] = 0;
    };
    (void)t.Register("pipe", "libc.so", [do_pipe](GuestCpuState& st) { do_pipe(st, 0); });
    (void)t.Register("pipe2", "libc.so", [do_pipe](GuestCpuState& st) { do_pipe(st, st.x[1]); });

    auto do_open = [ctx, vfds, hub](GuestCpuState& st, int dirfd, GuestAddr path_va, int flags) {
        const std::string path = ctx->ReadGuestCString(path_va, 4096);
        const auto kind = ClassifyVirtualPath(path);
        if (kind != VirtualDevKind::None) { st.x[0] = static_cast<std::uint64_t>(vfds->Open(kind)); return; }
        if (auto txt = ResolveVirtualTextFile(path, ctx.get()); txt.has_value()) {
            st.x[0] = static_cast<std::uint64_t>(vfds->OpenText(std::move(*txt)));
            return;
        }
        ResolvedFsPath res;
        if (hub->fs().ResolveAtDetailed(dirfd, path, res)) {
            int err = 2;
            const int fd = hub->fs().OpenResolved(res, flags, err);
            if (fd >= 0) { st.x[0] = static_cast<std::uint64_t>(fd); return; }
            FailPosixInt(*ctx, st, err);
            return;
        }
        log::Debug("BionicIo", "open/openat unsupported path returning ENOENT: " + path);
        FailPosixInt(*ctx, st, 2);
    };
    (void)t.Register("open", "libc.so", [do_open](GuestCpuState& st) { do_open(st, -100, st.x[0], static_cast<int>(st.x[1])); });
    (void)t.Register("__open_2", "libc.so", [do_open](GuestCpuState& st) { do_open(st, -100, st.x[0], static_cast<int>(st.x[1])); });
    (void)t.Register("openat", "libc.so", [do_open](GuestCpuState& st) { do_open(st, static_cast<int>(st.x[0]), st.x[1], static_cast<int>(st.x[2])); });
    (void)t.Register("creat", "libc.so", [do_open](GuestCpuState& st) { do_open(st, -100, st.x[0], 0x241); });

    auto do_read = [ctx, vfds, hub, socks, ep](GuestCpuState& st, bool is_pread) {
        const int fd = static_cast<int>(st.x[0]);
        const GuestAddr buf_va = st.x[1];
        const std::size_t count = static_cast<std::size_t>(st.x[2]);
        const std::int64_t off = is_pread ? static_cast<std::int64_t>(st.x[3]) : -1;
        if (is_pread && off < 0) { FailPosixInt(*ctx, st, 22); return; }
        if (count == 0) { st.x[0] = 0; return; }
        if (!ctx->arena.IsWritable(buf_va, count)) { FailPosixInt(*ctx, st, 14); return; }
        std::uint8_t* dst = ctx->arena.HostPtr(buf_va);
        // Dispatch directly by disjoint FD range so regular file I/O (>=4000) never touches FdHub::mu_.
        if (fd >= SandboxFs::kMinSandboxFd) {
            std::int64_t got = -1;
            if (hub->fs().TryRead(fd, dst, count, off, got)) {
                st.x[0] = (got >= 0) ? static_cast<std::uint64_t>(got) : static_cast<std::uint64_t>(-1LL);
                return;
            }
            FailPosixInt(*ctx, st, 9);
            return;
        }
        if (fd >= VirtualFdTable::kMinVirtualFd && fd <= VirtualFdTable::kMaxVirtualFd) {
            const auto kind = vfds->Lookup(fd);
            if (kind == VirtualDevKind::None) { FailPosixInt(*ctx, st, 9); return; }
            if (kind == VirtualDevKind::Null) { st.x[0] = 0; return; }
            if (kind == VirtualDevKind::TextBuffer) {
                st.x[0] = vfds->ReadText(fd, dst, count, off);
                return;
            }
            if (kind == VirtualDevKind::Urandom) vfds->FillRandom(dst, count);
            else std::memset(dst, 0, count);
            st.x[0] = count;
            return;
        }
        if (fd >= FdHub::kPipeFdMin && fd <= FdHub::kPipeFdMax && hub->IsPipeFd(fd)) {
            int err = 0;
            const auto got = hub->ReadPipe(fd, dst, count, err);
            if (got < 0) { FailPosixInt(*ctx, st, err); return; }
            st.x[0] = static_cast<std::uint64_t>(got);
            return;
        }
        if (!is_pread && fd >= EpollHub::kMinEventFd && fd <= EpollHub::kMaxEventFd && ep->IsEventFd(fd)) {
            int err = 11;
            const auto got = ep->ReadEventFd(fd, dst, count, err);
            if (got < 0) { FailPosixInt(*ctx, st, err); return; }
            st.x[0] = static_cast<std::uint64_t>(got);
            return;
        }
        if (!is_pread && fd >= SocketTable::kMinSocketFd && fd <= SocketTable::kMaxSocketFd && socks->Has(fd)) {
            int err = 5;
            const auto got = socks->Recv(fd, dst, count, err);
            if (got < 0) { FailPosixInt(*ctx, st, err); return; }
            st.x[0] = static_cast<std::uint64_t>(got);
            return;
        }
        FailPosixInt(*ctx, st, 9);
    };
    (void)t.Register("read", "libc.so", [do_read](GuestCpuState& st) { do_read(st, false); }, false);
    (void)t.Register("__read_chk", "libc.so", [do_read](GuestCpuState& st) { do_read(st, false); }, false);
    (void)t.Register("pread", "libc.so", [do_read](GuestCpuState& st) { do_read(st, true); }, false);
    (void)t.Register("pread64", "libc.so", [do_read](GuestCpuState& st) { do_read(st, true); }, false);
    (void)t.Register("__pread64_chk", "libc.so", [do_read](GuestCpuState& st) { do_read(st, true); }, false);

    auto do_write = [ctx, vfds, hub, socks, ep](GuestCpuState& st, bool is_pwrite) {
        const int fd = static_cast<int>(st.x[0]);
        const std::size_t count = static_cast<std::size_t>(st.x[2]);
        const std::int64_t off = is_pwrite ? static_cast<std::int64_t>(st.x[3]) : -1;
        if (is_pwrite && off < 0) { FailPosixInt(*ctx, st, 22); return; }
        if ((fd == 1 || fd == 2) && !is_pwrite && count > 0 && ctx->arena.Contains(st.x[1], count)) {
            const std::size_t preview = std::min<std::size_t>(count, 2048);
            std::string s(reinterpret_cast<const char*>(ctx->arena.HostPtr(st.x[1])), preview);
            log::Write(fd == 2 ? log::Level::Warn : log::Level::Info, "GuestFd", s);
            st.x[0] = count;
            return;
        }
        if (fd >= SandboxFs::kMinSandboxFd) {
            if (count > 0 && !ctx->arena.Contains(st.x[1], count)) { FailPosixInt(*ctx, st, 14); return; }
            std::int64_t put = -1;
            bool read_only = false;
            const std::uint8_t* src = (count > 0) ? ctx->arena.HostPtr(st.x[1]) : nullptr;
            if (hub->fs().TryWrite(fd, src, count, off, put, read_only)) {
                if (read_only) { FailPosixInt(*ctx, st, kPosixErofs); return; }
                if (put < 0) { FailPosixInt(*ctx, st, 9); return; }
                st.x[0] = static_cast<std::uint64_t>(put);
                return;
            }
            FailPosixInt(*ctx, st, 9);
            return;
        }
        if (!is_pwrite && fd >= FdHub::kPipeFdMin && fd <= FdHub::kPipeFdMax && hub->IsPipeFd(fd)) {
            if (count > 0 && !ctx->arena.Contains(st.x[1], count)) { FailPosixInt(*ctx, st, 14); return; }
            int err = 0;
            const auto put = hub->WritePipe(fd, ctx->arena.HostPtr(st.x[1]), count, err);
            if (put < 0) { FailPosixInt(*ctx, st, err); return; }
            st.x[0] = static_cast<std::uint64_t>(put);
            return;
        }
        if (!is_pwrite && fd >= SocketTable::kMinSocketFd && fd <= SocketTable::kMaxSocketFd && socks->Has(fd)) {
            if (count > 0 && !ctx->arena.Contains(st.x[1], count)) { FailPosixInt(*ctx, st, 14); return; }
            int err = 5;
            const auto put = socks->Send(fd, ctx->arena.HostPtr(st.x[1]), count, err);
            if (put < 0) { FailPosixInt(*ctx, st, err); return; }
            st.x[0] = static_cast<std::uint64_t>(put);
            return;
        }
        if (!is_pwrite && fd >= EpollHub::kMinEventFd && fd <= EpollHub::kMaxEventFd && ep->IsEventFd(fd)) {
            if (count > 0 && !ctx->arena.Contains(st.x[1], count)) { FailPosixInt(*ctx, st, 14); return; }
            int err = 22;
            const auto put = ep->WriteEventFd(fd, ctx->arena.HostPtr(st.x[1]), count, err);
            if (put < 0) { FailPosixInt(*ctx, st, err); return; }
            st.x[0] = static_cast<std::uint64_t>(put);
            return;
        }
        if (fd >= VirtualFdTable::kMinVirtualFd && fd <= VirtualFdTable::kMaxVirtualFd) {
            if (count > 0 && !ctx->arena.Contains(st.x[1], count)) { FailPosixInt(*ctx, st, 14); return; }
            if (vfds->Lookup(fd) != VirtualDevKind::None) { st.x[0] = count; return; }
        }
        FailPosixInt(*ctx, st, 9);
    };
    (void)t.Register("write", "libc.so", [do_write](GuestCpuState& st) { do_write(st, false); }, false);
    (void)t.Register("pwrite", "libc.so", [do_write](GuestCpuState& st) { do_write(st, true); }, false);
    (void)t.Register("pwrite64", "libc.so", [do_write](GuestCpuState& st) { do_write(st, true); }, false);
    (void)t.Register("__pwrite64_chk", "libc.so", [do_write](GuestCpuState& st) { do_write(st, true); }, false);

    auto do_lseek = [ctx, hub](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        std::int64_t pos = -1;
        if (hub->fs().TrySeek(fd, static_cast<std::int64_t>(st.x[1]), static_cast<int>(st.x[2]), pos)) {
            st.x[0] = (pos >= 0) ? static_cast<std::uint64_t>(pos) : static_cast<std::uint64_t>(-1LL);
            return;
        }
        FailPosixInt(*ctx, st, 29);
    };
    (void)t.Register("lseek", "libc.so", do_lseek, false);
    (void)t.Register("lseek64", "libc.so", do_lseek, false);

    auto do_ftruncate = [ctx, hub](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        if (hub->fs().IsReadOnlyFd(fd)) { FailPosixInt(*ctx, st, kPosixErofs); return; }
        if (hub->fs().TruncateFd(fd, static_cast<std::int64_t>(st.x[1]))) { st.x[0] = 0; return; }
        FailPosixInt(*ctx, st, hub->fs().Has(fd) ? 22 : 9);
    };
    (void)t.Register("ftruncate", "libc.so", do_ftruncate);
    (void)t.Register("ftruncate64", "libc.so", do_ftruncate);
    auto do_truncate = [ctx, hub](GuestCpuState& st) {
        ResolvedFsPath res;
        std::error_code ec;
        const std::int64_t len = static_cast<std::int64_t>(st.x[1]);
        if (hub->fs().ResolvePathDetailed(ctx->ReadGuestCString(st.x[0], 4096), res)) {
            if (res.read_only) { FailPosixInt(*ctx, st, kPosixErofs); return; }
            if (len >= 0 && !res.host_path.empty()) {
                std::filesystem::resize_file(ToHostIoPath(res.host_path), static_cast<std::uintmax_t>(len), ec);
                if (!ec) { st.x[0] = 0; return; }
            }
        }
        FailPosixInt(*ctx, st, 2);
    };
    (void)t.Register("truncate", "libc.so", do_truncate);
    (void)t.Register("truncate64", "libc.so", do_truncate);

    auto do_fsync = [hub](GuestCpuState& st) { (void)hub->fs().Sync(static_cast<int>(st.x[0])); st.x[0] = 0; };
    (void)t.Register("fsync", "libc.so", do_fsync);
    (void)t.Register("fdatasync", "libc.so", do_fsync);
    (void)t.Register("flock", "libc.so", [](GuestCpuState& st) { st.x[0] = 0; });

    (void)t.Register("close", "libc.so", [vfds, hub, socks, ep](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        if (fd >= SandboxFs::kMinSandboxFd) {
            (void)hub->fs().Close(fd);
        } else {
            if (fd >= SocketTable::kMinSocketFd && fd <= EpollHub::kMaxEventFd) {
                (void)ep->Close(fd);
            }
            if (fd >= SocketTable::kMinSocketFd && fd <= SocketTable::kMaxSocketFd) {
                (void)socks->Close(fd);
            } else if (fd >= VirtualFdTable::kMinVirtualFd && fd <= VirtualFdTable::kMaxVirtualFd) {
                (void)vfds->Close(fd);
            } else if (fd >= FdHub::kPipeFdMin && fd <= FdHub::kPipeFdMax) {
                (void)hub->ClosePipe(fd);
            }
        }
        st.x[0] = 0;
    }, false);
    (void)t.Register("dup", "libc.so", [ctx, hub](GuestCpuState& st) {
        int err = 9;
        const int nfd = hub->fs().DuplicateFd(static_cast<int>(st.x[0]), err);
        if (nfd >= 0) { st.x[0] = static_cast<std::uint64_t>(nfd); return; }
        FailPosixInt(*ctx, st, err);
    });

    auto do_fstat = [ctx, vfds, hub](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        if (fd >= SandboxFs::kMinSandboxFd) {
            std::filesystem::path host_p;
            bool is_synthetic = false;
            std::uint32_t syn_mode = 0;
            std::string gkey;
            if (hub->fs().StatFdDetailed(fd, host_p, is_synthetic, syn_mode, gkey)) {
                const bool ok = is_synthetic ? WriteSyntheticDirStat(*ctx, st.x[1], gkey, syn_mode)
                                             : WriteHostPathStat(*ctx, st.x[1], host_p);
                st.x[0] = ok ? 0ULL : static_cast<std::uint64_t>(-1LL);
                return;
            }
            ctx->SetGuestErrno(st, 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        if (fd <= 2 || (fd >= FdHub::kPipeFdMin && fd <= FdHub::kPipeFdMax && hub->IsPipeFd(fd))) {
            st.x[0] = WriteCharDevStat(*ctx, st.x[1], 0ULL) ? 0ULL : static_cast<std::uint64_t>(-1LL);
            return;
        }
        if (fd >= VirtualFdTable::kMinVirtualFd && fd <= VirtualFdTable::kMaxVirtualFd) {
            const auto kind = vfds->Lookup(fd);
            if (kind != VirtualDevKind::None) {
                const std::uint64_t sz = (kind == VirtualDevKind::TextBuffer) ? vfds->GetTextSize(fd) : 0ULL;
                st.x[0] = WriteCharDevStat(*ctx, st.x[1], sz) ? 0ULL : static_cast<std::uint64_t>(-1LL);
                return;
            }
        }
        ctx->SetGuestErrno(st, 9);
        st.x[0] = static_cast<std::uint64_t>(-1LL);
    };
    (void)t.Register("fstat", "libc.so", do_fstat, false, 2);
    (void)t.Register("fstat64", "libc.so", do_fstat, false, 2);

    auto do_stat_at = [ctx, hub](GuestCpuState& st, int dirfd, GuestAddr path_va, GuestAddr stat_va) {
        if (stat_va == 0 || !ctx->arena.IsWritable(stat_va, 128)) { FailPosixInt(*ctx, st, 14); return; }
        const std::string path = ctx->ReadGuestCString(path_va, 4096);
        if (ClassifyVirtualPath(path) != VirtualDevKind::None) { st.x[0] = WriteCharDevStat(*ctx, stat_va) ? 0ULL : static_cast<std::uint64_t>(-1LL); return; }
        if (auto txt = ResolveVirtualTextFile(path, ctx.get()); txt.has_value()) { st.x[0] = WriteCharDevStat(*ctx, stat_va, txt->size()) ? 0ULL : static_cast<std::uint64_t>(-1LL); return; }
        if (IsVirtualCaCertsDir(path) && ctx->HasMockCaCert()) {
            GuestStatFields df{}; df.mode = 0040755U; df.size = 4096ULL;
            st.x[0] = WriteGuestStatStruct(*ctx, stat_va, df) ? 0ULL : static_cast<std::uint64_t>(-1LL);
            return;
        }
        ResolvedFsPath res;
        if (hub->fs().ResolveAtDetailed(dirfd, path, res) &&
            WriteResolvedFsStat(*ctx, stat_va, res, hub->fs().enoent_cache())) {
            st.x[0] = 0;
            return;
        }
        ctx->SetGuestErrno(st, 2);
        st.x[0] = static_cast<std::uint64_t>(-1LL);
    };
    (void)t.Register("stat", "libc.so", [do_stat_at](GuestCpuState& st) { do_stat_at(st, -100, st.x[0], st.x[1]); }, false, 2);
    (void)t.Register("stat64", "libc.so", [do_stat_at](GuestCpuState& st) { do_stat_at(st, -100, st.x[0], st.x[1]); }, false, 2);
    (void)t.Register("lstat", "libc.so", [do_stat_at](GuestCpuState& st) { do_stat_at(st, -100, st.x[0], st.x[1]); }, false, 2);
    (void)t.Register("lstat64", "libc.so", [do_stat_at](GuestCpuState& st) { do_stat_at(st, -100, st.x[0], st.x[1]); }, false, 2);
    (void)t.Register("fstatat", "libc.so", [do_stat_at](GuestCpuState& st) { do_stat_at(st, static_cast<int>(st.x[0]), st.x[1], st.x[2]); }, false, 4);
    (void)t.Register("fstatat64", "libc.so", [do_stat_at](GuestCpuState& st) { do_stat_at(st, static_cast<int>(st.x[0]), st.x[1], st.x[2]); }, false, 4);

    auto do_access = [ctx, hub](GuestCpuState& st, int dirfd, GuestAddr path_va, int mode) {
        const std::string path = ctx->ReadGuestCString(path_va, 4096);
        if (ClassifyVirtualPath(path) != VirtualDevKind::None || ResolveVirtualTextFile(path, ctx.get()).has_value() ||
            (IsVirtualCaCertsDir(path) && ctx->HasMockCaCert())) {
            st.x[0] = 0; return;
        }
        ResolvedFsPath res;
        if (hub->fs().ResolveAtDetailed(dirfd, path, res)) {
            if (res.read_only && (mode & 2) != 0) { FailPosixInt(*ctx, st, kPosixErofs); return; }
            if (res.kind == ResolvedPathKind::SyntheticReadOnlyDir || res.kind == ResolvedPathKind::VirtualAncestorDir) {
                st.x[0] = 0; return;
            }
            if (res.kind == ResolvedPathKind::OverlayFileOrDir) {
                if (res.read_only && res.has_cached_stat) {
                    if (res.cached_stat.exists) { st.x[0] = 0; return; }
                    hub->fs().enoent_cache().NoteMissing(res.host_path);
                    FailPosixInt(*ctx, st, 2); return;
                }
                if (res.read_only && hub->fs().enoent_cache().IsMissing(res.host_path)) {
                    FailPosixInt(*ctx, st, 2); return;
                }
                if (StatHostPath(res.host_path).exists) { st.x[0] = 0; return; }
                if (res.read_only) hub->fs().enoent_cache().NoteMissing(res.host_path);
            } else if (!hub->fs().enoent_cache().IsMissing(res.host_path)) {
                if (StatHostPath(res.host_path).exists) { st.x[0] = 0; return; }
                hub->fs().enoent_cache().NoteMissing(res.host_path);
            }
        }
        FailPosixInt(*ctx, st, 2);
    };
    (void)t.Register("access", "libc.so", [do_access](GuestCpuState& st) { do_access(st, -100, st.x[0], static_cast<int>(st.x[1])); }, false, 2);
    (void)t.Register("faccessat", "libc.so", [do_access](GuestCpuState& st) { do_access(st, static_cast<int>(st.x[0]), st.x[1], static_cast<int>(st.x[2])); }, false, 4);

    auto do_mkdir = [ctx, hub](GuestCpuState& st, int dirfd, GuestAddr path_va) {
        ResolvedFsPath res;
        std::error_code ec;
        if (hub->fs().ResolveAtDetailed(dirfd, ctx->ReadGuestCString(path_va, 4096), res)) {
            if (res.read_only) { FailPosixInt(*ctx, st, kPosixErofs); return; }
            if (res.host_path.empty()) { FailPosixInt(*ctx, st, 13); return; }
            const auto io_p = ToHostIoPath(res.host_path);
            if (std::filesystem::is_regular_file(io_p, ec) && !ec) { FailPosixInt(*ctx, st, 17); return; }
            std::filesystem::create_directories(io_p, ec);
            hub->fs().InvalidateEnoentPath(res.host_path);
            st.x[0] = ec ? static_cast<std::uint64_t>(-1LL) : 0ULL;
            return;
        }
        FailPosixInt(*ctx, st, 13);
    };
    (void)t.Register("mkdir", "libc.so", [do_mkdir](GuestCpuState& st) { do_mkdir(st, -100, st.x[0]); });
    (void)t.Register("mkdirat", "libc.so", [do_mkdir](GuestCpuState& st) { do_mkdir(st, static_cast<int>(st.x[0]), st.x[1]); });

    (void)t.Register("fcntl", "libc.so", [ctx, vfds, hub, socks, ep](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const int cmd = static_cast<int>(st.x[1]);
        if (fd >= SandboxFs::kMinSandboxFd) {
            if (cmd == 0 || cmd == 1030) { // F_DUPFD / F_DUPFD_CLOEXEC
                int err = 9;
                const int nfd = hub->fs().DuplicateFd(fd, err);
                if (nfd >= 0) { st.x[0] = static_cast<std::uint64_t>(nfd); return; }
            }
            if (cmd == 5 && st.x[2] != 0 && ctx->arena.IsWritable(st.x[2], 2)) { // F_GETLK -> F_UNLCK (2)
                const std::int16_t unlck = 2;
                (void)ctx->WriteGuestBytes(st.x[2], &unlck, 2);
                st.x[0] = 0;
                return;
            }
            if (hub->fs().Has(fd)) { st.x[0] = 0; return; }
            ctx->SetGuestErrno(st, 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        if (fd >= EpollHub::kMinEpollFd && fd <= EpollHub::kMaxEventFd &&
            (ep->IsEventFd(fd) || ep->IsEpollFd(fd))) {
            if (cmd == 3) { st.x[0] = ep->IsEventFdNonBlocking(fd) ? 0x800ULL : 0ULL; return; }
            if (cmd == 4 && ep->IsEventFd(fd)) { ep->SetEventFdNonBlocking(fd, (st.x[2] & 0x800ULL) != 0); }
            st.x[0] = 0;
            return;
        }
        if (fd >= SocketTable::kMinSocketFd && fd <= SocketTable::kMaxSocketFd && socks->Has(fd)) {
            if (cmd == 3) { st.x[0] = socks->IsNonBlocking(fd) ? 0x800ULL : 0ULL; return; }
            if (cmd == 4) { (void)socks->SetNonBlocking(fd, (st.x[2] & 0x800ULL) != 0); st.x[0] = 0; return; }
            st.x[0] = 0;
            return;
        }
        if (fd >= FdHub::kPipeFdMin && fd <= FdHub::kPipeFdMax && hub->IsPipeFd(fd)) {
            if (cmd == 4) hub->SetPipeNonBlocking(fd, (st.x[2] & 0x800ULL) != 0);
            st.x[0] = 0;
            return;
        }
        if (cmd == 5 && st.x[2] != 0 && ctx->arena.IsWritable(st.x[2], 2)) {
            const std::int16_t unlck = 2;
            (void)ctx->WriteGuestBytes(st.x[2], &unlck, 2);
            st.x[0] = 0;
            return;
        }
        if (fd <= 2 || (fd >= VirtualFdTable::kMinVirtualFd && fd <= VirtualFdTable::kMaxVirtualFd &&
                        vfds->Lookup(fd) != VirtualDevKind::None)) {
            st.x[0] = 0;
            return;
        }
        ctx->SetGuestErrno(st, 9);
        st.x[0] = static_cast<std::uint64_t>(-1LL);
    });
}

} // namespace nemc::thunk::bionic::detail
