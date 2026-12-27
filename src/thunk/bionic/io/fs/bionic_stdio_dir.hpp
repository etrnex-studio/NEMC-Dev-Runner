// SPDX-License-Identifier: Apache-2.0
// Private sandboxed stdio (FILE*) thunks supporting virtual /proc|/sys, 64-bit seek & fileno.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"
#include "thunk/bionic/io/bionic_vfd.hpp"
#include "thunk/bionic/io/fs/bionic_dir_fs.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

namespace nemc::thunk::bionic::detail {

struct GuestStdioStream {
    mutable std::mutex io_mu;
    std::FILE* fp = nullptr;
    std::filesystem::path host_path;
    int linked_fd = -1;
    std::string virtual_text;
    std::size_t virtual_pos = 0;
    bool is_virtual = false;
    bool read_only = false;
    bool eof_flag = false;
    bool err_flag = false;

    ~GuestStdioStream() {
        if (fp) {
            std::fclose(fp);
            fp = nullptr;
        }
    }
};

struct StdioState {
    std::mutex mu;
    std::uint64_t next_file_id = 1;
    std::unordered_map<GuestAddr, std::shared_ptr<GuestStdioStream>> files;

    [[nodiscard]] std::shared_ptr<GuestStdioStream> Lookup(GuestAddr h) {
        std::lock_guard lk(mu);
        auto it = files.find(h);
        return (it != files.end()) ? it->second : nullptr;
    }

    ~StdioState() {
        std::unordered_map<GuestAddr, std::shared_ptr<GuestStdioStream>> local;
        {
            std::lock_guard lk(mu);
            local.swap(files);
        }
    }
};

inline void RegisterStdioAndDirThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto hub = GetOrCreateFdHub(ctx->thunks);
    auto st_state = std::make_shared<StdioState>();

    auto is_std_stream = [ctx](GuestAddr fp) -> int {
        constexpr std::uint64_t kBionicFileStride = 152ULL;
        const GuestAddr sf = ctx->data.sf_array_va;
        if (sf != 0) {
            if (fp == sf + 0ULL * kBionicFileStride) return 0;
            if (fp == sf + 1ULL * kBionicFileStride) return 1;
            if (fp == sf + 2ULL * kBionicFileStride) return 2;
        }
        if (fp == ctx->data.stdin_ptr_va) return 0;
        if (fp == ctx->data.stdout_ptr_va) return 1;
        if (fp == ctx->data.stderr_ptr_va) return 2;
        return -1;
    };

    (void)t.Register("fopen", "libc.so", [ctx, hub, st_state](GuestCpuState& st) {
        const std::string path = ctx->ReadGuestCString(st.x[0], 4096);
        const std::string mode = ctx->ReadGuestCString(st.x[1], 32);
        if (auto vtxt = ResolveVirtualTextFile(path, ctx.get()); vtxt.has_value()) {
            auto stream = std::make_shared<GuestStdioStream>();
            stream->virtual_text = std::move(*vtxt);
            stream->is_virtual = true;
            stream->read_only = true;
            std::lock_guard lk(st_state->mu);
            const GuestAddr h = 0xF11E0000ULL + st_state->next_file_id++;
            st_state->files.emplace(h, std::move(stream));
            st.x[0] = h;
            return;
        }
        ResolvedFsPath res;
        if (!hub->fs().ResolvePathDetailed(path, res)) { FailPosixPtr(*ctx, st, 2); return; }
        const char base_ch = mode.empty() ? 'r' : mode[0];
        if (base_ch != 'r' && base_ch != 'w' && base_ch != 'a') { FailPosixPtr(*ctx, st, 22); return; }
        if (res.read_only && StdioModeRequestsWrite(mode)) { FailPosixPtr(*ctx, st, kPosixErofs); return; }
        if (res.kind == ResolvedPathKind::SyntheticReadOnlyDir || res.host_path.empty()) {
            FailPosixPtr(*ctx, st, 21); return;
        }
        const bool has_plus = (mode.find('+') != std::string::npos);
        const bool has_excl = (mode.find('x') != std::string::npos);
        const bool creates = (base_ch == 'w' || base_ch == 'a');
        const bool use_cache = (res.kind == ResolvedPathKind::SandboxPath) ||
                               (res.kind == ResolvedPathKind::OverlayFileOrDir && res.read_only);
        const std::filesystem::path& host_p = res.host_path;
        if (use_cache && !creates && hub->fs().enoent_cache().IsMissing(host_p)) { FailPosixPtr(*ctx, st, 2); return; }
        std::error_code ec;
        if (has_excl && creates && StatHostPath(host_p).exists) { FailPosixPtr(*ctx, st, 17); return; }
        if (creates && host_p.has_parent_path()) std::filesystem::create_directories(ToHostIoPath(host_p.parent_path()), ec);
        const char* bin_mode = (base_ch == 'r') ? (has_plus ? "r+b" : "rb")
                             : ((base_ch == 'w') ? (has_plus ? "w+b" : "wb") : (has_plus ? "a+b" : "ab"));
        std::FILE* fp = SandboxFs::OpenHostFile(host_p, bin_mode);
        if (!fp) {
            if (use_cache && !creates && !StatHostPath(host_p).exists) hub->fs().enoent_cache().NoteMissing(host_p);
            FailPosixPtr(*ctx, st, 2);
            return;
        }
        if (creates) hub->fs().InvalidateEnoentPath(host_p);
        auto stream = std::make_shared<GuestStdioStream>();
        stream->fp = fp;
        stream->host_path = host_p;
        stream->read_only = res.read_only;
        std::lock_guard lk(st_state->mu);
        const GuestAddr h = 0xF11E0000ULL + st_state->next_file_id++;
        st_state->files.emplace(h, std::move(stream));
        st.x[0] = h;
    });

    (void)t.Register("fclose", "libc.so", [hub, st_state](GuestCpuState& st) {
        std::shared_ptr<GuestStdioStream> stream;
        {
            std::lock_guard lk(st_state->mu);
            if (auto it = st_state->files.find(st.x[0]); it != st_state->files.end()) {
                stream = std::move(it->second);
                st_state->files.erase(it);
            }
        }
        if (stream) {
            std::lock_guard iolk(stream->io_mu);
            const int linked_fd = stream->linked_fd;
            stream->linked_fd = -1;
            if (linked_fd >= 0) (void)hub->fs().Close(linked_fd);
            if (stream->fp) {
                std::fclose(stream->fp);
                stream->fp = nullptr;
            }
        }
        st.x[0] = 0;
    });

    (void)t.Register("fileno", "libc.so", [hub, st_state, is_std_stream](GuestCpuState& st) {
        if (const int std_fd = is_std_stream(st.x[0]); std_fd >= 0) { st.x[0] = static_cast<std::uint64_t>(std_fd); return; }
        auto s = st_state->Lookup(st.x[0]);
        if (!s) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::lock_guard iolk(s->io_mu);
        if (!s->fp) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (s->linked_fd < 0) {
            s->linked_fd = hub->fs().RegisterBorrowedStream(s->fp, s->host_path, s->read_only);
        }
        st.x[0] = static_cast<std::uint64_t>(s->linked_fd);
    });

    (void)t.Register("fread", "libc.so", [ctx, st_state](GuestCpuState& st) {
        const GuestAddr dst = st.x[0];
        const std::size_t elem = static_cast<std::size_t>(st.x[1]);
        const std::size_t cnt = static_cast<std::size_t>(st.x[2]);
        const std::size_t total = (elem > 0 && cnt <= (64ULL * 1024 * 1024) / elem) ? elem * cnt : 0;
        if (total == 0 || !ctx->arena.IsWritable(dst, total)) { st.x[0] = 0; return; }
        auto s = st_state->Lookup(st.x[3]);
        if (!s) { st.x[0] = 0; return; }
        std::lock_guard iolk(s->io_mu);
        if (s->is_virtual) {
            const std::size_t rem = (s->virtual_pos < s->virtual_text.size()) ? (s->virtual_text.size() - s->virtual_pos) : 0;
            const std::size_t nbytes = std::min(total, rem);
            if (nbytes > 0) std::memcpy(ctx->arena.HostPtr(dst), s->virtual_text.data() + s->virtual_pos, nbytes);
            s->virtual_pos += nbytes;
            if (nbytes < total) s->eof_flag = true;
            st.x[0] = nbytes / elem;
            return;
        }
        st.x[0] = s->fp ? std::fread(ctx->arena.HostPtr(dst), elem, cnt, s->fp) : 0ULL;
    }, false);

    (void)t.Register("fwrite", "libc.so", [ctx, st_state, is_std_stream](GuestCpuState& st) {
        const GuestAddr src = st.x[0];
        const std::size_t elem = static_cast<std::size_t>(st.x[1]);
        const std::size_t cnt = static_cast<std::size_t>(st.x[2]);
        const std::size_t total = (elem > 0 && cnt <= (64ULL * 1024 * 1024) / elem) ? elem * cnt : 0;
        if (total == 0 || !ctx->arena.Contains(src, total)) { st.x[0] = 0; return; }
        const int std_fd = is_std_stream(st.x[3]);
        if (std_fd == 1 || std_fd == 2) {
            const std::size_t preview = std::min<std::size_t>(total, 2048);
            std::string msg(reinterpret_cast<const char*>(ctx->arena.HostPtr(src)), preview);
            log::Write(std_fd == 2 ? log::Level::Warn : log::Level::Info, "GuestStdio", msg);
            st.x[0] = cnt;
            return;
        }
        auto s = st_state->Lookup(st.x[3]);
        if (!s) { st.x[0] = 0; return; }
        std::lock_guard iolk(s->io_mu);
        if (!s->fp) { st.x[0] = 0; return; }
        if (s->read_only) { s->err_flag = true; ctx->SetGuestErrno(st, kPosixErofs); st.x[0] = 0; return; }
        st.x[0] = std::fwrite(ctx->arena.HostPtr(src), elem, cnt, s->fp);
    }, false);

    (void)t.Register("fgets", "libc.so", [ctx, st_state](GuestCpuState& st) {
        const GuestAddr dst = st.x[0];
        const int max_n = static_cast<int>(st.x[1]);
        if (max_n <= 0 || !ctx->arena.IsWritable(dst, static_cast<std::size_t>(max_n))) { st.x[0] = 0; return; }
        auto s = st_state->Lookup(st.x[2]);
        if (!s) { st.x[0] = 0; return; }
        std::lock_guard iolk(s->io_mu);
        char* out = reinterpret_cast<char*>(ctx->arena.HostPtr(dst));
        if (s->is_virtual) {
            if (s->virtual_pos >= s->virtual_text.size()) { s->eof_flag = true; st.x[0] = 0; return; }
            int i = 0;
            while (i + 1 < max_n && s->virtual_pos < s->virtual_text.size()) {
                const char c = s->virtual_text[s->virtual_pos++];
                out[i++] = c;
                if (c == '\n') break;
            }
            out[i] = '\0';
            st.x[0] = dst;
            return;
        }
        st.x[0] = (s->fp && std::fgets(out, max_n, s->fp) != nullptr) ? dst : 0ULL;
    });

    auto do_fseek = [st_state](GuestCpuState& st) {
        auto s = st_state->Lookup(st.x[0]);
        if (!s) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        const std::int64_t off = static_cast<std::int64_t>(st.x[1]);
        const int whence = static_cast<int>(st.x[2]);
        if (whence < 0 || whence > 2) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::lock_guard iolk(s->io_mu);
        if (s->is_virtual) {
            const std::int64_t base = (whence == 0) ? 0 : (whence == 1 ? static_cast<std::int64_t>(s->virtual_pos)
                                                                       : static_cast<std::int64_t>(s->virtual_text.size()));
            const std::int64_t target = base + off;
            if (target < 0) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
            s->virtual_pos = static_cast<std::size_t>(target);
            s->eof_flag = false;
            st.x[0] = 0;
            return;
        }
        st.x[0] = (s->fp && SandboxFs::Seek64(s->fp, off, whence)) ? 0ULL : static_cast<std::uint64_t>(-1LL);
    };
    (void)t.Register("fseek", "libc.so", do_fseek, false);
    (void)t.Register("fseeko", "libc.so", do_fseek, false);
    (void)t.Register("fseeko64", "libc.so", do_fseek, false);

    auto do_ftell = [st_state](GuestCpuState& st) {
        auto s = st_state->Lookup(st.x[0]);
        if (!s) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::lock_guard iolk(s->io_mu);
        if (s->is_virtual) { st.x[0] = s->virtual_pos; return; }
        st.x[0] = s->fp ? static_cast<std::uint64_t>(SandboxFs::Tell64(s->fp)) : static_cast<std::uint64_t>(-1LL);
    };
    (void)t.Register("ftell", "libc.so", do_ftell, false);
    (void)t.Register("ftello", "libc.so", do_ftell, false);
    (void)t.Register("ftello64", "libc.so", do_ftell, false);

    (void)t.Register("fflush", "libc.so", [st_state](GuestCpuState& st) {
        if (st.x[0] != 0) {
            if (auto s = st_state->Lookup(st.x[0])) {
                std::lock_guard iolk(s->io_mu);
                if (s->fp) std::fflush(s->fp);
            }
        }
        st.x[0] = 0;
    });
    (void)t.Register("feof", "libc.so", [st_state](GuestCpuState& st) {
        auto s = st_state->Lookup(st.x[0]);
        if (!s) { st.x[0] = 1; return; }
        std::lock_guard iolk(s->io_mu);
        st.x[0] = s->is_virtual ? (s->eof_flag ? 1ULL : 0ULL)
                                : ((s->fp && std::feof(s->fp) != 0) ? 1ULL : 0ULL);
    });
    (void)t.Register("ferror", "libc.so", [st_state](GuestCpuState& st) {
        auto s = st_state->Lookup(st.x[0]);
        if (!s) { st.x[0] = 0; return; }
        std::lock_guard iolk(s->io_mu);
        const bool failed = s->err_flag || (!s->is_virtual && s->fp && std::ferror(s->fp) != 0);
        st.x[0] = failed ? 1ULL : 0ULL;
    });
    (void)t.Register("rewind", "libc.so", [st_state](GuestCpuState& st) {
        if (auto s = st_state->Lookup(st.x[0])) {
            std::lock_guard iolk(s->io_mu);
            s->virtual_pos = 0;
            s->eof_flag = false;
            s->err_flag = false;
            if (s->fp) std::rewind(s->fp);
        }
    });
    (void)t.Register("clearerr", "libc.so", [st_state](GuestCpuState& st) {
        if (auto s = st_state->Lookup(st.x[0])) {
            std::lock_guard iolk(s->io_mu);
            s->eof_flag = false;
            s->err_flag = false;
            if (s->fp) std::clearerr(s->fp);
        }
        st.x[0] = 0;
    });
    auto do_getc = [st_state](GuestCpuState& st) {
        auto s = st_state->Lookup(st.x[0]);
        if (!s) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::lock_guard iolk(s->io_mu);
        if (s->is_virtual) {
            if (s->virtual_pos >= s->virtual_text.size()) { s->eof_flag = true; st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
            st.x[0] = static_cast<std::uint8_t>(s->virtual_text[s->virtual_pos++]);
            return;
        }
        const int ch = s->fp ? std::fgetc(s->fp) : EOF;
        st.x[0] = (ch == EOF) ? static_cast<std::uint64_t>(-1LL) : static_cast<std::uint64_t>(static_cast<std::uint8_t>(ch));
    };
    (void)t.Register("getc", "libc.so", do_getc, false);
    (void)t.Register("fgetc", "libc.so", do_getc, false);
    (void)t.Register("ungetc", "libc.so", [st_state](GuestCpuState& st) {
        const int ch = static_cast<int>(static_cast<std::int32_t>(st.x[0]));
        if (ch == EOF) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        auto s = st_state->Lookup(st.x[1]);
        if (!s) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::lock_guard iolk(s->io_mu);
        if (s->is_virtual) {
            if (s->virtual_pos > 0) { --s->virtual_pos; s->eof_flag = false; st.x[0] = static_cast<std::uint8_t>(ch); return; }
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        const int rc = s->fp ? std::ungetc(ch, s->fp) : EOF;
        st.x[0] = (rc == EOF) ? static_cast<std::uint64_t>(-1LL) : static_cast<std::uint64_t>(static_cast<std::uint8_t>(rc));
    });
    auto do_putc = [ctx, st_state, is_std_stream](GuestCpuState& st) {
        const int ch = static_cast<int>(st.x[0] & 0xFFU);
        if (is_std_stream(st.x[1]) >= 1) { st.x[0] = static_cast<std::uint64_t>(ch); return; }
        auto s = st_state->Lookup(st.x[1]);
        if (!s) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::lock_guard iolk(s->io_mu);
        if (!s->fp) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (s->read_only) { s->err_flag = true; FailPosixInt(*ctx, st, kPosixErofs); return; }
        const int rc = std::fputc(ch, s->fp);
        st.x[0] = (rc == EOF) ? static_cast<std::uint64_t>(-1LL) : static_cast<std::uint64_t>(static_cast<std::uint8_t>(rc));
    };
    (void)t.Register("fputc", "libc.so", do_putc);
    (void)t.Register("putc", "libc.so", do_putc);
    (void)t.Register("fputs", "libc.so", [ctx, st_state, is_std_stream](GuestCpuState& st) {
        const std::string text = ctx->ReadGuestCString(st.x[0], 65536);
        if (const int sfd = is_std_stream(st.x[1]); sfd >= 1) {
            log::Write(sfd == 2 ? log::Level::Warn : log::Level::Info, "GuestStdio", text);
            st.x[0] = text.size();
            return;
        }
        auto s = st_state->Lookup(st.x[1]);
        if (!s) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::lock_guard iolk(s->io_mu);
        if (!s->fp) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (s->read_only) { s->err_flag = true; FailPosixInt(*ctx, st, kPosixErofs); return; }
        const int rc = std::fputs(text.c_str(), s->fp);
        st.x[0] = (rc == EOF) ? static_cast<std::uint64_t>(-1LL) : static_cast<std::uint64_t>(text.size());
    });

    RegisterDirAndPosixFsThunks(ctx);
}

} // namespace nemc::thunk::bionic::detail
