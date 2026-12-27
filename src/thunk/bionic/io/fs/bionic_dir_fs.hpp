// SPDX-License-Identifier: Apache-2.0
// Private sandboxed directory (opendir/readdir) and POSIX fs (unlink/rename/statvfs/realpath) thunks.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace nemc::thunk::bionic::detail {

struct GuestDirEntry {
    std::string name;
    std::uint8_t d_type = 8; // DT_REG=8, DT_DIR=4
};

struct GuestDirStream {
    std::vector<GuestDirEntry> entries;
    std::size_t cursor = 0;
    GuestAddr dirent_va = 0;
};

struct DirState {
    std::mutex mu;
    std::uint64_t next_dir_id = 1;
    std::unordered_map<GuestAddr, GuestDirStream> dirs;
};

inline bool RenameHostFileAtomic(const std::filesystem::path& old_p,
                                 const std::filesystem::path& new_p) noexcept {
    std::error_code ec;
    if (new_p.has_parent_path()) std::filesystem::create_directories(ToHostIoPath(new_p.parent_path()), ec);
    const auto old_io = ToHostIoPath(old_p);
    const auto new_io = ToHostIoPath(new_p);
#ifdef _WIN32
    if (::MoveFileExW(old_io.c_str(), new_io.c_str(),
                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE) {
        return true;
    }
#endif
    std::filesystem::rename(old_io, new_io, ec);
    return !ec;
}

inline void RegisterDirAndPosixFsThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto hub = GetOrCreateFdHub(ctx->thunks);
    auto dstate = std::make_shared<DirState>();

    // Sandboxed opendir / readdir / readdir64 / rewinddir / closedir (ARM64 Bionic struct dirent = 280B).
    (void)t.Register("opendir", "libc.so", [ctx, hub, dstate](GuestCpuState& st) {
        const std::string gpath = ctx->ReadGuestCString(st.x[0], 4096);
        if (IsVirtualCaCertsDir(gpath) && ctx->HasMockCaCert()) {
            GuestDirStream ds{};
            ds.dirent_va = ctx->GuestMalloc(280);
            if (ds.dirent_va == 0) { st.x[0] = 0; return; }
            const bool is_android_dir = gpath.rfind(kSystemCaCertsDir, 0) == 0;
            ds.entries.push_back(GuestDirEntry{is_android_dir ? "nemc-mock-ca.pem" : "ca-certificates.crt", 8});
            std::lock_guard lk(dstate->mu);
            const GuestAddr h = 0xD1120000ULL + dstate->next_dir_id++;
            dstate->dirs.emplace(h, std::move(ds));
            st.x[0] = h;
            return;
        }
        ResolvedFsPath res;
        std::error_code ec;
        if (!hub->fs().ResolvePathDetailed(gpath, res, /*need_guest_posix=*/true)) { FailPosixPtr(*ctx, st, 2); return; }
        GuestDirStream ds{};
        if (res.kind != ResolvedPathKind::SyntheticReadOnlyDir) {
            const bool is_virtual_ancestor = (res.kind == ResolvedPathKind::VirtualAncestorDir);
            const auto io_p = res.host_path.empty() ? std::filesystem::path{} : ToHostIoPath(res.host_path);
            const bool real_dir_ok = !io_p.empty() && std::filesystem::is_directory(io_p, ec) && !ec;
            if (!real_dir_ok && !is_virtual_ancestor) { FailPosixPtr(*ctx, st, 2); return; }
            std::unordered_set<std::string> seen;
            if (real_dir_ok) {
                for (const auto& entry : std::filesystem::directory_iterator(io_p, ec)) {
                    if (ec) break;
                    std::error_code dec;
                    const bool is_dir = entry.is_directory(dec) && !dec;
                    std::string name = HostFilenameToUtf8(entry.path());
                    if (seen.insert(name).second) {
                        ds.entries.push_back(GuestDirEntry{std::move(name), is_dir ? std::uint8_t{4} : std::uint8_t{8}});
                    }
                }
            }
            if (res.synthesize_entities_child && seen.insert("entities").second) {
                ds.entries.push_back(GuestDirEntry{"entities", 4});
            }
            if (!res.canonical_guest_path.empty()) {
                for (auto& child : hub->fs().CollectVirtualChildDirs(res.canonical_guest_path)) {
                    if (seen.insert(child).second) ds.entries.push_back(GuestDirEntry{std::move(child), 4});
                }
            }
        }
        ds.dirent_va = ctx->GuestMalloc(280);
        if (ds.dirent_va == 0) { st.x[0] = 0; return; }
        std::lock_guard lk(dstate->mu);
        const GuestAddr h = 0xD1120000ULL + dstate->next_dir_id++;
        dstate->dirs.emplace(h, std::move(ds));
        st.x[0] = h;
    });
    auto do_readdir = [ctx, dstate](GuestCpuState& st) {
        std::lock_guard lk(dstate->mu);
        auto it = dstate->dirs.find(st.x[0]);
        if (it == dstate->dirs.end() || it->second.cursor >= it->second.entries.size()) { st.x[0] = 0; return; }
        const auto& e = it->second.entries[it->second.cursor++];
        std::uint8_t buf[280]{};
        const std::uint64_t ino = static_cast<std::uint64_t>(it->second.cursor);
        const std::uint16_t reclen = 280;
        std::memcpy(buf + 0, &ino, 8);
        std::memcpy(buf + 8, &ino, 8);
        std::memcpy(buf + 16, &reclen, 2);
        buf[18] = e.d_type;
        const std::size_t n = std::min<std::size_t>(e.name.size(), 255);
        std::memcpy(buf + 19, e.name.data(), n);
        buf[19 + n] = '\0';
        (void)ctx->WriteGuestBytes(it->second.dirent_va, buf, sizeof(buf));
        st.x[0] = it->second.dirent_va;
    };
    (void)t.Register("readdir", "libc.so", do_readdir);
    (void)t.Register("readdir64", "libc.so", do_readdir);
    (void)t.Register("rewinddir", "libc.so", [dstate](GuestCpuState& st) {
        std::lock_guard lk(dstate->mu);
        if (auto it = dstate->dirs.find(st.x[0]); it != dstate->dirs.end()) it->second.cursor = 0;
    });
    (void)t.Register("closedir", "libc.so", [ctx, dstate](GuestCpuState& st) {
        GuestAddr to_free = 0;
        {
            std::lock_guard lk(dstate->mu);
            if (auto it = dstate->dirs.find(st.x[0]); it != dstate->dirs.end()) {
                to_free = it->second.dirent_va;
                dstate->dirs.erase(it);
            }
        }
        if (to_free != 0) ctx->GuestFree(to_free);
        st.x[0] = 0;
    });

    // Sandboxed unlink / unlinkat / remove / rename / renameat / rmdir / statvfs / realpath.
    auto do_unlink_at = [ctx, hub](GuestCpuState& st, int dirfd, GuestAddr path_va) {
        ResolvedFsPath res;
        std::error_code ec;
        if (hub->fs().ResolveAtDetailed(dirfd, ctx->ReadGuestCString(path_va, 4096), res)) {
            if (res.read_only) { FailPosixInt(*ctx, st, kPosixErofs); return; }
            if (res.kind == ResolvedPathKind::VirtualAncestorDir) { FailPosixInt(*ctx, st, 39); return; }
            if (!res.host_path.empty() && std::filesystem::remove(ToHostIoPath(res.host_path), ec) && !ec) {
                hub->fs().enoent_cache().Invalidate(res.host_path);
                st.x[0] = 0;
                return;
            }
        }
        FailPosixInt(*ctx, st, 2);
    };
    (void)t.Register("unlink", "libc.so", [do_unlink_at](GuestCpuState& st) { do_unlink_at(st, -100, st.x[0]); });
    (void)t.Register("remove", "libc.so", [do_unlink_at](GuestCpuState& st) { do_unlink_at(st, -100, st.x[0]); });
    (void)t.Register("rmdir", "libc.so", [do_unlink_at](GuestCpuState& st) { do_unlink_at(st, -100, st.x[0]); });
    (void)t.Register("unlinkat", "libc.so", [do_unlink_at](GuestCpuState& st) { do_unlink_at(st, static_cast<int>(st.x[0]), st.x[1]); });

    auto do_rename_at = [ctx, hub](GuestCpuState& st, int old_dfd, GuestAddr old_va, int new_dfd, GuestAddr new_va) {
        ResolvedFsPath old_res, new_res;
        const bool old_ok = hub->fs().ResolveAtDetailed(old_dfd, ctx->ReadGuestCString(old_va, 4096), old_res);
        const bool new_ok = hub->fs().ResolveAtDetailed(new_dfd, ctx->ReadGuestCString(new_va, 4096), new_res);
        if ((old_ok && (old_res.read_only || old_res.kind == ResolvedPathKind::VirtualAncestorDir)) ||
            (new_ok && (new_res.read_only || new_res.kind == ResolvedPathKind::VirtualAncestorDir))) {
            FailPosixInt(*ctx, st, kPosixErofs);
            return;
        }
        if (old_ok && new_ok && !old_res.host_path.empty() && !new_res.host_path.empty() &&
            RenameHostFileAtomic(old_res.host_path, new_res.host_path)) {
            if (StatHostPath(new_res.host_path).is_dir) {
                hub->fs().enoent_cache().Clear();
            } else {
                hub->fs().enoent_cache().Invalidate(old_res.host_path);
                hub->fs().InvalidateEnoentPath(new_res.host_path);
            }
            st.x[0] = 0;
            return;
        }
        FailPosixInt(*ctx, st, 2);
    };
    (void)t.Register("rename", "libc.so", [do_rename_at](GuestCpuState& st) { do_rename_at(st, -100, st.x[0], -100, st.x[1]); });
    (void)t.Register("renameat", "libc.so", [do_rename_at](GuestCpuState& st) {
        do_rename_at(st, static_cast<int>(st.x[0]), st.x[1], static_cast<int>(st.x[2]), st.x[3]);
    });

    (void)t.Register("statvfs", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[1] == 0 || !ctx->arena.IsWritable(st.x[1], 112)) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::uint64_t sv[14]{};
        sv[0] = 4096;               // f_bsize
        sv[1] = 4096;               // f_frsize
        sv[2] = 16ULL * 1024 * 256; // f_blocks (16 GiB)
        sv[3] = 8ULL * 1024 * 256;  // f_bfree  (8 GiB)
        sv[4] = 8ULL * 1024 * 256;  // f_bavail (8 GiB)
        sv[5] = 1048576;            // f_files
        sv[6] = 524288;             // f_ffree
        sv[7] = 524288;             // f_favail
        sv[10] = 255;               // f_namemax
        (void)ctx->WriteGuestBytes(st.x[1], sv, 112);
        st.x[0] = 0;
    });
    (void)t.Register("realpath", "libc.so", [ctx, hub](GuestCpuState& st) {
        const std::string p = ctx->ReadGuestCString(st.x[0], 4096);
        std::string resolved;
        if (!hub->fs().ResolveRealpathGuest(p, resolved)) { ctx->SetGuestErrno(st, 2); st.x[0] = 0; return; }
        GuestAddr dst = st.x[1];
        if (dst == 0) dst = ctx->AllocGuestCString(resolved, st.tpidr_el0);
        else (void)ctx->WriteGuestBytes(dst, resolved.c_str(), std::min<std::size_t>(resolved.size(), 4095) + 1);
        st.x[0] = dst;
    });
}

} // namespace nemc::thunk::bionic::detail
