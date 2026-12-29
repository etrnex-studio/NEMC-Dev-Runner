// SPDX-License-Identifier: Apache-2.0
// Policy-aware Bionic POSIX network thunks: Direct OS passthrough, Fail-Closed Proxy, offline SkipLobby.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/net/bionic_net_addr.hpp"
#include "thunk/bionic/net/bionic_net_msg.hpp"
#include "thunk/bionic/net/bionic_socket_table.hpp"
#include "nemc/common/log.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline void RegisterBionicNetThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto socks = GetOrCreateSocketTable(ctx->thunks);
    RegisterBionicNetAddrThunks(ctx);

    // 3-mode getaddrinfo: Direct -> OS DNS; Proxy -> proxy/loopback/tunnel; SkipLobby -> offline or --safaia loopback.
    (void)t.Register("getaddrinfo", "libc.so", [ctx, socks](GuestCpuState& st) {
        const std::string node = ctx->ReadGuestCString(st.x[0], 256);
        const std::string service = ctx->ReadGuestCString(st.x[1], 64);
        const GuestAddr out_res_va = st.x[3];
        if (out_res_va == 0 || !ctx->arena.IsWritable(out_res_va, 8)) {
            st.x[0] = static_cast<std::uint64_t>(-10LL);
            return;
        }
        int hint_family = 0, hint_socktype = 1, hint_protocol = 6;
        if (st.x[2] != 0 && ctx->arena.Contains(st.x[2], 16)) {
            std::int32_t h[4]{};
            (void)ctx->arena.ReadBytes(st.x[2], h, sizeof(h));
            hint_family = h[1];
            if (h[2] == 2) { hint_socktype = 2; hint_protocol = 17; }
            if (h[3] == 17) hint_protocol = 17;
        }
        static constexpr std::uint8_t kLo4[4]{127, 0, 0, 1};
        static constexpr std::uint8_t kLo6[16]{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        const LaunchMode mode = ctx->SnapshotNetMode();
        const SafaiaTargetPolicy safaia = socks->SnapshotSafaiaPolicy();
        const TracySocketPolicy tracy = socks->SnapshotTracyPolicy();
        const bool tracy_only = (mode == LaunchMode::SkipLobby && !safaia.enable_loopback_ipc && tracy.enabled);
        if (tracy.enabled) {
            int taf = 2, tst = 1, tpr = 6;
            std::array<std::uint8_t, 16> tip{};
            std::uint16_t tport = 0;
            const int td = DecideTracyAddrInfo(tracy, tracy_only, mode, node, ParsePortNumber(service, 0U),
                                               hint_family, hint_socktype, hint_protocol,
                                               taf, tst, tpr, tip, tport);
            if (td == 1) {
                st.x[0] = static_cast<std::uint64_t>(
                    WriteSingleGuestAddrInfo(*ctx, taf, tst, tpr, tip.data(), tport, out_res_va));
                return;
            }
            if (td < 0) {
                socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
                st.x[0] = static_cast<std::uint64_t>(-2LL);
                return;
            }
        }
        if (mode == LaunchMode::Direct) {
            st.x[0] = static_cast<std::uint64_t>(
                ResolveDirectOsAddrInfo(*ctx, node, service, st.x[2], out_res_va));
            return;
        }
        if (mode == LaunchMode::SkipLobby) {
            if (!safaia.enable_loopback_ipc) {
                socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
                st.x[0] = static_cast<std::uint64_t>(-2LL);
                return;
            }
            if (IsLocalLoopbackHostname(node)) {
                if (hint_family == 10 && node == "127.0.0.1") { st.x[0] = static_cast<std::uint64_t>(-2LL); return; }
                const std::uint16_t port = ParsePortNumber(service, 0U);
                const bool want6 = (hint_family == 10);
                st.x[0] = static_cast<std::uint64_t>(WriteSingleGuestAddrInfo(
                    *ctx, want6 ? 10 : 2, hint_socktype, hint_protocol, want6 ? kLo6 : kLo4, port, out_res_va));
                return;
            }
            if (node == "::1" && hint_family != 2) {
                st.x[0] = static_cast<std::uint64_t>(WriteSingleGuestAddrInfo(
                    *ctx, 10, hint_socktype, hint_protocol, kLo6, ParsePortNumber(service, 0U), out_res_va));
                return;
            }
            if (safaia.has_explicit_target && EqualsIgnoreCaseAscii(node, safaia.target_host)) {
                const int af = safaia.target_is_ipv6 ? 10 : 2;
                if (hint_family != 0 && hint_family != af) { st.x[0] = static_cast<std::uint64_t>(-2LL); return; }
                st.x[0] = static_cast<std::uint64_t>(WriteSingleGuestAddrInfo(
                    *ctx, af, hint_socktype, hint_protocol,
                    safaia.target_is_ipv6 ? kLo6 : safaia.target_ipv4.data(),
                    ParsePortNumber(service, safaia.target_port), out_res_va));
                return;
            }
            socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
            st.x[0] = static_cast<std::uint64_t>(-2LL); // EAI_NONAME
            return;
        }
        const MockProxyConfig cfg = ctx->SnapshotMockProxyConfig();
        if (!cfg.enabled || !ValidateMockProxyConfig(cfg).ok()) {
            socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
            st.x[0] = static_cast<std::uint64_t>(-2LL);
            return;
        }
        if (node == "::1" || (hint_family == 10 && IsLocalLoopbackHostname(node) && node != "127.0.0.1")) {
            if (hint_family == 2) { st.x[0] = static_cast<std::uint64_t>(-2LL); return; }
            const std::uint16_t port = ParsePortNumber(service, (node == cfg.host) ? cfg.port : 0U);
            st.x[0] = static_cast<std::uint64_t>(WriteSingleGuestAddrInfo(
                *ctx, 10, hint_socktype, hint_protocol, kLo6, port, out_res_va));
            return;
        }
        if (hint_family == 10) { st.x[0] = static_cast<std::uint64_t>(-2LL); return; }
        std::array<std::uint8_t, 4> ip{127, 0, 0, 1};
        const bool is_local = IsLocalLoopbackHostname(node);
        const bool is_proxy = (!cfg.host.empty() && node == cfg.host);
        const bool is_safaia = (safaia.has_explicit_target && !safaia.target_is_ipv6 &&
                                EqualsIgnoreCaseAscii(node, safaia.target_host));
        bool is_virtual_tunnel = false;
        if (is_local || is_proxy) {
            if (is_proxy && !ParseIpv4Octets(cfg.host, ip)) ip = {127, 0, 0, 1};
        } else if (is_safaia) {
            ip = safaia.target_ipv4;
        } else if (IsValidVirtualTunnelHostname(node)) {
            ip = socks->ResolveVirtualTunnelIp(node);
            is_virtual_tunnel = true;
        } else {
            socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
            st.x[0] = static_cast<std::uint64_t>(-2LL);
            return;
        }
        const std::uint16_t fallback_port = is_virtual_tunnel ? 443U
            : (is_proxy ? cfg.port : (is_safaia ? safaia.target_port : 0U));
        st.x[0] = static_cast<std::uint64_t>(WriteSingleGuestAddrInfo(
            *ctx, 2, hint_socktype, hint_protocol, ip.data(), ParsePortNumber(service, fallback_port), out_res_va));
    }, false);

    (void)t.Register("freeaddrinfo", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) ctx->GuestFree(st.x[0]);
        st.x[0] = 0;
    }, false);

    (void)t.Register("socket", "libc.so", [ctx, socks](GuestCpuState& st) {
        const LaunchMode mode = ctx->SnapshotNetMode();
        const MockProxyConfig cfg = ctx->SnapshotMockProxyConfig();
        const int domain = static_cast<int>(st.x[0]);
        const int type = static_cast<int>(st.x[1]);
        const int base_type = type & 0xFF;
        const bool general_allowed = (mode == LaunchMode::Direct) ||
            (mode == LaunchMode::Proxy && cfg.enabled && ValidateMockProxyConfig(cfg).ok()) ||
            (mode == LaunchMode::SkipLobby && socks->IsLoopbackIpcEnabled());
        if (!general_allowed) {
            const TracySocketPolicy tracy = socks->SnapshotTracyPolicy();
            const bool af_ok = (domain == 2 || domain == 10);
            const bool tracy_ok = tracy.enabled && af_ok &&
                (base_type == 1 || (base_type == 2 && tracy.allow_lan));
            if (!tracy_ok) {
                ctx->SetGuestErrno(st, (tracy.enabled && af_ok && base_type == 2) ? 13 : 97);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
        }
        int err = 97;
        const int fd = socks->Create(domain, type, static_cast<int>(st.x[2]), err);
        if (fd < 0) { ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        st.x[0] = static_cast<std::uint64_t>(fd);
    }, false);

    (void)t.Register("connect", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const std::size_t len = static_cast<std::size_t>(st.x[2]);
        if (!socks->Has(fd) || len == 0 || len > 128 || !ctx->arena.Contains(st.x[1], len)) {
            ctx->SetGuestErrno(st, socks->Has(fd) ? 14 : 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::uint8_t sa[128]{};
        (void)ctx->arena.ReadBytes(st.x[1], sa, len);
        const LaunchMode mode = ctx->SnapshotNetMode();
        int err = 13;
        const int rc = socks->Connect(fd, mode, ctx->SnapshotMockProxyConfig(), sa, len, err);
        if (rc < 0) {
            if (err == 13 && mode != LaunchMode::Direct) {
                socks->BackoffFailClosedRetry(ctx->thunks.thread_spawner());
            }
            ctx->SetGuestErrno(st, err);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        st.x[0] = 0;
    }, false);

    (void)t.Register("setsockopt", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]), level = static_cast<int>(st.x[1]), opt = static_cast<int>(st.x[2]);
        if (!socks->Has(fd)) { ctx->SetGuestErrno(st, 9); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        int err = 0;
        if (level == 6 && opt == 1 && st.x[3] != 0 && ctx->arena.Contains(st.x[3], 4)) { // TCP_NODELAY
            int v = 0; (void)ctx->arena.ReadBytes(st.x[3], &v, 4);
            (void)socks->SetTcpNoDelay(fd, v, err);
        } else if (level == 1 && (opt == 20 || opt == 21) && st.x[3] != 0 && ctx->arena.Contains(st.x[3], 16)) {
            // SOL_SOCKET, SO_RCVTIMEO(20) / SO_SNDTIMEO(21): ARM64 struct timeval {int64 sec, int64 usec}.
            std::int64_t tv[2]{};
            (void)ctx->arena.ReadBytes(st.x[3], tv, sizeof(tv));
            const std::int64_t ms = std::clamp<std::int64_t>(tv[0] * 1000LL + tv[1] / 1000LL, 0LL, 300000LL);
            (void)socks->SetSockTimeoutMs(fd, opt == 20, static_cast<std::uint32_t>(ms), err);
        } else if (level == 1 && (opt == 2 || opt == 9) && st.x[3] != 0 && ctx->arena.Contains(st.x[3], 4)) {
            // SOL_SOCKET, SO_REUSEADDR(2) / SO_KEEPALIVE(9).
            int v = 0; (void)ctx->arena.ReadBytes(st.x[3], &v, 4);
            (void)socks->SetBoolOpt(fd, SOL_SOCKET, opt == 2 ? SO_REUSEADDR : SO_KEEPALIVE, v, err);
        } else if (level == 41 && opt == 26 && st.x[3] != 0 && ctx->arena.Contains(st.x[3], 4)) {
            // IPPROTO_IPV6(41), IPV6_V6ONLY(26): dual-stack listener compatibility on WinSock2.
            int v = 0; (void)ctx->arena.ReadBytes(st.x[3], &v, 4);
            (void)socks->SetBoolOpt(fd, IPPROTO_IPV6, IPV6_V6ONLY, v, err);
        } else if (level == 1 && opt == 6 && st.x[3] != 0 && ctx->arena.Contains(st.x[3], 4)) {
            // SOL_SOCKET(1), SO_BROADCAST(6): forward strictly when Tracy LAN broadcast is enabled.
            const TracySocketPolicy tracy = socks->SnapshotTracyPolicy();
            if (tracy.enabled && tracy.allow_lan) {
                int v = 0; (void)ctx->arena.ReadBytes(st.x[3], &v, 4);
                (void)socks->SetBoolOpt(fd, SOL_SOCKET, SO_BROADCAST, v, err);
            }
        }
        st.x[0] = 0;
    }, false);

    (void)t.Register("getsockopt", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]), level = static_cast<int>(st.x[1]), opt = static_cast<int>(st.x[2]);
        if (!socks->Has(fd)) { ctx->SetGuestErrno(st, 9); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (level == 1 && (opt == 4 || opt == 3) && st.x[3] != 0) { // SO_ERROR(4), SO_TYPE(3)
            int val = 0, err = 0;
            if (opt == 4) {
                if (socks->GetSockError(fd, val, err) != 0) {
                    ctx->SetGuestErrno(st, err);
                    st.x[0] = static_cast<std::uint64_t>(-1LL);
                    return;
                }
            } else {
                val = socks->GetSockType(fd);
            }
            (void)ctx->WriteGuestBytes(st.x[3], &val, sizeof(val));
            const std::uint32_t sz = sizeof(val);
            if (st.x[4] != 0) (void)ctx->WriteGuestBytes(st.x[4], &sz, sizeof(sz));
            st.x[0] = 0;
            return;
        }
        st.x[0] = 0;
    }, false);

    auto do_name = [ctx, socks](GuestCpuState& st, bool peer) {
        const int fd = static_cast<int>(st.x[0]);
        if (!socks->Has(fd) || st.x[1] == 0 || st.x[2] == 0) {
            ctx->SetGuestErrno(st, socks->Has(fd) ? 14 : 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::uint32_t cap = 0;
        (void)ctx->arena.ReadBytes(st.x[2], &cap, 4);
        std::size_t io_len = std::min<std::size_t>(cap, 128U);
        std::uint8_t buf[128]{};
        int err = 5;
        if (socks->GetName(fd, peer, buf, io_len, err) != 0) {
            ctx->SetGuestErrno(st, err);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        const std::size_t wr = std::min<std::size_t>(cap, io_len);
        if (wr > 0) (void)ctx->WriteGuestBytes(st.x[1], buf, wr);
        const std::uint32_t out_sz = static_cast<std::uint32_t>(io_len);
        (void)ctx->WriteGuestBytes(st.x[2], &out_sz, 4);
        st.x[0] = 0;
    };
    (void)t.Register("getsockname", "libc.so", [do_name](GuestCpuState& st) { do_name(st, false); }, false);
    (void)t.Register("getpeername", "libc.so", [do_name](GuestCpuState& st) { do_name(st, true); }, false);

    (void)t.Register("shutdown", "libc.so", [ctx, socks](GuestCpuState& st) {
        int err = 9;
        if (socks->Shutdown(static_cast<int>(st.x[0]), static_cast<int>(st.x[1]), err) != 0) {
            ctx->SetGuestErrno(st, err);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        st.x[0] = 0;
    }, false);

    (void)t.Register("socketpair", "libc.so", [ctx, socks](GuestCpuState& st) {
        if (st.x[3] == 0 || !ctx->arena.IsWritable(st.x[3], 8)) {
            ctx->SetGuestErrno(st, 14);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        int sv[2]{-1, -1}, err = 97;
        if (socks->CreatePair(static_cast<int>(st.x[0]), static_cast<int>(st.x[1]), sv, err) != 0) {
            ctx->SetGuestErrno(st, err);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        (void)ctx->WriteGuestBytes(st.x[3], sv, sizeof(sv));
        st.x[0] = 0;
    }, false);

    RegisterBionicNetMsgThunks(ctx, socks);

    (void)t.Register("bind", "libc.so", [ctx, socks](GuestCpuState& st) {
        const int fd = static_cast<int>(st.x[0]);
        const std::size_t len = static_cast<std::size_t>(st.x[2]);
        if (!socks->Has(fd) || len == 0 || len > 128 || !ctx->arena.Contains(st.x[1], len)) {
            ctx->SetGuestErrno(st, socks->Has(fd) ? 14 : 9);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        std::uint8_t sa[128]{};
        (void)ctx->arena.ReadBytes(st.x[1], sa, len);
        int err = 13;
        if (socks->BindLoopback(fd, sa, len, err, ctx->SnapshotNetMode()) != 0) {
            ctx->SetGuestErrno(st, err);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        st.x[0] = 0;
    }, false);

    (void)t.Register("listen", "libc.so", [ctx, socks](GuestCpuState& st) {
        int err = 13;
        if (socks->Listen(static_cast<int>(st.x[0]), static_cast<int>(st.x[1]), err) != 0) {
            ctx->SetGuestErrno(st, err);
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return;
        }
        st.x[0] = 0;
    }, false);

    auto do_accept = [ctx, socks](GuestCpuState& st, int flags) {
        const int fd = static_cast<int>(st.x[0]);
        const GuestAddr sa_va = st.x[1], len_va = st.x[2];
        std::uint32_t cap = 0;
        std::uint8_t sa[128]{};
        std::size_t io_len = 0;
        const bool want_sa = (sa_va != 0);
        if (want_sa) {
            if (len_va == 0 || !ctx->arena.IsWritable(len_va, 4)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
            (void)ctx->arena.ReadBytes(len_va, &cap, 4);
            io_len = std::min<std::size_t>(cap, sizeof(sa));
            if (io_len > 0 && !ctx->arena.IsWritable(sa_va, io_len)) {
                ctx->SetGuestErrno(st, 14);
                st.x[0] = static_cast<std::uint64_t>(-1LL);
                return;
            }
        }
        int err = 22;
        const int cfd = socks->Accept(fd, want_sa ? sa : nullptr, want_sa ? &io_len : nullptr, flags, err);
        if (cfd < 0) { ctx->SetGuestErrno(st, err); st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        if (want_sa) {
            const std::size_t wr = std::min<std::size_t>(cap, io_len);
            if (wr > 0) (void)ctx->WriteGuestBytes(sa_va, sa, wr);
            const std::uint32_t out_sz = static_cast<std::uint32_t>(io_len);
            (void)ctx->WriteGuestBytes(len_va, &out_sz, 4);
        }
        st.x[0] = static_cast<std::uint64_t>(cfd);
    };
    (void)t.Register("accept", "libc.so", [do_accept](GuestCpuState& st) { do_accept(st, 0); }, false);
    (void)t.Register("accept4", "libc.so", [do_accept](GuestCpuState& st) { do_accept(st, static_cast<int>(st.x[3])); }, false);

    static constexpr const char* kBenignNet[] = {
        "gethostbyname", "gethostbyaddr",
        "getprotobyname", "getservbyname", "getservbyport",
        "if_indextoname", "if_nametoindex", "__cmsg_nxthdr",
    };
    for (const char* s : kBenignNet) {
        (void)t.Register(s, "libc.so", [s](GuestCpuState& st) {
            log::Debug("BionicNet", std::string("Thunk invoked: ") + s);
            st.x[0] = 0;
        }, false);
    }
}

} // namespace nemc::thunk::bionic::detail
