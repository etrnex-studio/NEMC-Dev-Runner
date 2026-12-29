// SPDX-License-Identifier: Apache-2.0
// Fail-Closed Safaia loopback IPC policy and native socket connect/sendto/accept/recvfrom helpers.
// Enforces zero public internet leaks in Proxy and loopback-only isolation in SkipLobby --safaia.
#pragma once

#include "nemc/common/launch_mode.hpp"
#include "nemc/common/log.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "thunk/bionic/net/bionic_socket_platform.hpp"
#include "thunk/bionic/net/tracy/bionic_tracy_policy.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace nemc::thunk::bionic::detail {

struct SafaiaTargetPolicy {
    bool enable_loopback_ipc = false;
    bool has_explicit_target = false;
    bool target_is_ipv6 = false;
    bool target_is_lan = false;
    std::string target_host;
    std::array<std::uint8_t, 4> target_ipv4{127, 0, 0, 1};
    std::uint16_t target_port = 0;
};

inline SafaiaTargetPolicy BuildSafaiaTargetPolicy(std::string_view raw_host,
                                                  std::uint16_t port,
                                                  bool enable_loopback_ipc,
                                                  bool allow_lan) {
    SafaiaTargetPolicy pol{};
    pol.enable_loopback_ipc = enable_loopback_ipc;
    std::size_t b = 0, e = raw_host.size();
    while (b < e && std::isspace(static_cast<unsigned char>(raw_host[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(raw_host[e - 1]))) --e;
    std::string host;
    host.reserve(e - b);
    for (std::size_t i = b; i < e; ++i) {
        host.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(raw_host[i]))));
    }
    if (host.size() >= 2U && host.front() == '[' && host.back() == ']') {
        host = host.substr(1U, host.size() - 2U);
    }
    if (host.empty()) {
        if (port != 0) { pol.has_explicit_target = true; pol.target_host = "127.0.0.1"; pol.target_port = port; }
        return pol;
    }
    MockProxyConfig probe{};
    probe.enabled = true;
    probe.scheme = "http";
    probe.host = host;
    probe.port = (port != 0) ? port : kLoopbackSafaiaPort;
    probe.allow_lan = allow_lan;
    if (!ValidateMockProxyConfig(probe).ok()) {
        log::Warn("BionicNet", "Fail-Closed rejected unsafe Safaia target host: " + host);
        return pol;
    }
    pol.has_explicit_target = true;
    pol.target_port = port;
    if (host == "::1" || host == "0:0:0:0:0:0:0:1") {
        pol.target_is_ipv6 = true;
        pol.target_host = "::1";
    } else if (host == "localhost" || host == "127.0.0.1") {
        pol.target_host = "127.0.0.1";
    } else if (ParseIpv4Octets(host, pol.target_ipv4)) {
        if (pol.target_ipv4[0] == 127U && pol.target_ipv4[1] == 254U) {
            log::Warn("BionicNet", "Fail-Closed rejected reserved tunnel subnet Safaia target: " + host);
            pol.has_explicit_target = false;
            return pol;
        }
        pol.target_host = host;
        pol.target_is_lan = (pol.target_ipv4[0] != 127U);
    } else {
        pol.has_explicit_target = false;
    }
    return pol;
}

inline bool IsAllowedSafaiaLoopbackOrLan(const SafaiaTargetPolicy& safaia,
                                         int linux_af,
                                         const std::uint8_t* ip_bytes,
                                         std::uint16_t port) noexcept {
    const bool port_ok = (port == kLoopbackSafaiaPort) || (port >= 1024U) ||
                         (safaia.has_explicit_target && safaia.target_port != 0 && port == safaia.target_port);
    if (linux_af == 2) {
        if (IsLoopbackIpv4(ip_bytes)) return port_ok;
        if (safaia.has_explicit_target && !safaia.target_is_ipv6) {
            const std::uint16_t allowed_port = (safaia.target_port != 0) ? safaia.target_port : kLoopbackSafaiaPort;
            return port == allowed_port && std::memcmp(ip_bytes, safaia.target_ipv4.data(), 4) == 0;
        }
        return false;
    }
    return (linux_af == 10) && IsLoopbackIpv6(ip_bytes) && port_ok;
}

inline bool IsAllowedPolicyTarget(LaunchMode mode,
                                  const MockProxyConfig& cfg,
                                  const SafaiaTargetPolicy& safaia,
                                  int linux_af,
                                  const std::uint8_t* ip_bytes,
                                  std::uint16_t port) noexcept {
    if (mode == LaunchMode::Direct) return true;
    if (mode == LaunchMode::SkipLobby) {
        return safaia.enable_loopback_ipc && IsAllowedSafaiaLoopbackOrLan(safaia, linux_af, ip_bytes, port);
    }
    if (!cfg.enabled || !ValidateMockProxyConfig(cfg).ok()) return false;
    if (IsAllowedSafaiaLoopbackOrLan(safaia, linux_af, ip_bytes, port)) return true;
    if (linux_af == 2) {
        std::array<std::uint8_t, 4> allowed{127, 0, 0, 1};
        if (cfg.host != "localhost" && cfg.host != "127.0.0.1" && !ParseIpv4Octets(cfg.host, allowed)) return false;
        if (std::memcmp(ip_bytes, allowed.data(), 4) != 0) return false;
        if (port == cfg.port) return true;
        return !safaia.has_explicit_target && cfg.allow_lan && allowed[0] != 127U && port == kLoopbackSafaiaPort;
    }
    if (port != cfg.port) return false;
    return (linux_af == 10) && (cfg.host == "::1" || cfg.host == "localhost") && IsLoopbackIpv6(ip_bytes);
}

inline int ConnectDirectPolicyNativeSocket(NativeSocket s,
                                           LaunchMode mode,
                                           const MockProxyConfig& cfg,
                                           const SafaiaTargetPolicy& safaia,
                                           std::uint16_t linux_af,
                                           const std::uint8_t* sa,
                                           std::size_t len,
                                           int& out_errno) noexcept {
    sockaddr_storage ss{};
    socklen_t slen = 0;
    const std::uint8_t* ip = nullptr;
    std::uint16_t port = 0;
    if (!BuildHostSockAddr(linux_af, sa, len, ss, slen, ip, port)) { out_errno = 97; return -1; }
    if (!IsAllowedPolicyTarget(mode, cfg, safaia, linux_af, ip, port)) {
        log::Warn("BionicNet", "Fail-Closed blocked connect to disallowed endpoint port=" + std::to_string(port));
        out_errno = 13; // EACCES
        return -1;
    }
    if (::connect(s, reinterpret_cast<const sockaddr*>(&ss), slen) == 0) return 0;
    out_errno = TranslateSockErr(LastHostSockErr(), true);
    return -1;
}

inline std::int64_t SendToPolicyNativeSocket(NativeSocket s,
                                             LaunchMode mode,
                                             const MockProxyConfig& cfg,
                                             const SafaiaTargetPolicy& safaia,
                                             const TracySocketPolicy& tracy,
                                             int sock_type,
                                             const void* buf,
                                             std::size_t len,
                                             const std::uint8_t* sa,
                                             std::size_t sa_len,
                                             int& out_errno) noexcept {
    if (!sa || sa_len < 8) { out_errno = 22; return -1; }
    std::uint16_t linux_af = 0;
    std::memcpy(&linux_af, sa, 2);
    sockaddr_storage ss{};
    socklen_t slen = 0;
    const std::uint8_t* ip = nullptr;
    std::uint16_t port = 0;
    if (!BuildHostSockAddr(linux_af, sa, sa_len, ss, slen, ip, port)) { out_errno = 97; return -1; }
    const bool is_tracy_bcast = (sock_type == 2 && IsTracyBroadcastTarget(linux_af, ip, port));
    if (is_tracy_bcast && !(tracy.enabled && tracy.allow_lan)) {
        out_errno = 13; // EACCES
        return -1;
    }
    const bool tracy_bcast_ok = is_tracy_bcast && tracy.enabled && tracy.allow_lan;
    if (!tracy_bcast_ok && !IsAllowedPolicyTarget(mode, cfg, safaia, linux_af, ip, port)) {
        log::Warn("BionicNet", "Fail-Closed blocked sendto to disallowed endpoint port=" + std::to_string(port));
        out_errno = 13; // EACCES
        return -1;
    }
    const int n = static_cast<int>(std::min<std::size_t>(len, 1024U * 1024U));
    const int rc = static_cast<int>(::sendto(s, reinterpret_cast<const char*>(buf), n, 0,
                                             reinterpret_cast<const sockaddr*>(&ss), slen));
    if (rc < 0) { out_errno = TranslateSockErr(LastHostSockErr()); return -1; }
    return rc;
}

inline NativeSocket AcceptLoopbackNativeSocket(NativeSocket listen_sock,
                                               bool nonblock,
                                               sockaddr_storage& out_peer,
                                               int& out_errno,
                                               bool allow_private_lan = false) noexcept {
    socklen_t peer_len = sizeof(out_peer);
    std::memset(&out_peer, 0, sizeof(out_peer));
    NativeSocket cli = ::accept(listen_sock, reinterpret_cast<sockaddr*>(&out_peer), &peer_len);
    if (cli == kInvalidNativeSocket) {
        out_errno = TranslateSockErr(LastHostSockErr());
        return kInvalidNativeSocket;
    }
    const bool peer_ok = allow_private_lan
        ? IsLoopbackOrPrivateLanNativePeer(out_peer)
        : IsLoopbackNativePeer(out_peer);
    if (!peer_ok) {
        CloseNativeSocket(cli);
        out_errno = 13; // EACCES
        return kInvalidNativeSocket;
    }
    (void)ApplyNativeNonBlocking(cli, nonblock);
    return cli;
}

inline int SetNativeSockTimeoutMs(NativeSocket s, bool is_recv, std::uint32_t ms, int& out_errno) noexcept {
    const int opt = is_recv ? SO_RCVTIMEO : SO_SNDTIMEO;
#ifdef _WIN32
    const DWORD val = static_cast<DWORD>(ms);
    const int rc = ::setsockopt(s, SOL_SOCKET, opt, reinterpret_cast<const char*>(&val), sizeof(val));
#else
    timeval tv{static_cast<time_t>(ms / 1000U), static_cast<suseconds_t>((ms % 1000U) * 1000U)};
    const int rc = ::setsockopt(s, SOL_SOCKET, opt, &tv, sizeof(tv));
#endif
    if (rc != 0) { out_errno = TranslateSockErr(LastHostSockErr()); return -1; }
    return 0;
}

inline int SetNativeBoolOpt(NativeSocket s, int host_level, int host_opt, int val, int& out_errno) noexcept {
    if (::setsockopt(s, host_level, host_opt, reinterpret_cast<const char*>(&val), sizeof(val)) != 0) {
        out_errno = TranslateSockErr(LastHostSockErr());
        return -1;
    }
    return 0;
}

inline int GetNativeSockError(NativeSocket s, int& out_so_err, int& out_errno) noexcept {
    int host_err = 0;
    socklen_t len = sizeof(host_err);
    if (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&host_err), &len) != 0) {
        out_errno = TranslateSockErr(LastHostSockErr());
        return -1;
    }
    out_so_err = TranslateSockErr(host_err);
    return 0;
}

inline std::int64_t RecvFromNativeSocket(NativeSocket s,
                                         void* buf,
                                         std::size_t len,
                                         int linux_flags,
                                         std::uint8_t* out_sa,
                                         std::size_t* io_sa_len,
                                         bool& out_had_peer_sa,
                                         int& out_errno) noexcept {
    const int n = static_cast<int>(std::min<std::size_t>(len, 1024U * 1024U));
    const int host_flags = ((linux_flags & 0x2) != 0) ? MSG_PEEK : 0;
    out_had_peer_sa = false;
    int rc = -1;
    if (out_sa && io_sa_len) {
        sockaddr_storage ss{};
        socklen_t ss_len = sizeof(ss);
        rc = static_cast<int>(::recvfrom(s, reinterpret_cast<char*>(buf), n, host_flags,
                                         reinterpret_cast<sockaddr*>(&ss), &ss_len));
        if (rc >= 0 && ss_len > 0 && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
            ConvertNativeSockAddrToLinux(ss, out_sa, *io_sa_len);
            out_had_peer_sa = true;
        }
    } else {
        rc = static_cast<int>(::recv(s, reinterpret_cast<char*>(buf), n, host_flags));
    }
    if (rc < 0) { out_errno = TranslateSockErr(LastHostSockErr()); return -1; }
    return rc;
}

inline NativeSocket CreateNativeSocketForLinux(int linux_domain,
                                               int linux_type,
                                               int protocol,
                                               int& out_base_type,
                                               bool& out_nonblock,
                                               int& out_errno) noexcept {
    EnsureSocketRuntimeReady();
    out_base_type = linux_type & 0xFF;
    out_nonblock = (linux_type & 0x800) != 0;
    const int host_af = (linux_domain == 2) ? AF_INET : ((linux_domain == 10) ? AF_INET6 : -1);
    if (host_af < 0) { out_errno = 97; return kInvalidNativeSocket; }
    const int host_type = (out_base_type == 1) ? SOCK_STREAM : ((out_base_type == 2) ? SOCK_DGRAM : -1);
    if (host_type < 0) { out_errno = 94; return kInvalidNativeSocket; }
    const NativeSocket s = ::socket(host_af, host_type, protocol);
    if (s == kInvalidNativeSocket) { out_errno = TranslateSockErr(LastHostSockErr()); return kInvalidNativeSocket; }
    if (out_nonblock) (void)ApplyNativeNonBlocking(s, true);
    return s;
}

inline std::int64_t SendNativeSocket(NativeSocket s, const void* buf, std::size_t len, int& out_errno) noexcept {
    const int n = static_cast<int>(std::min<std::size_t>(len, 1024U * 1024U));
    const int rc = static_cast<int>(::send(s, reinterpret_cast<const char*>(buf), n, 0));
    if (rc < 0) { out_errno = TranslateSockErr(LastHostSockErr()); return -1; }
    return rc;
}

inline void WriteLinuxIpv4SockAddr(const std::array<std::uint8_t, 4>& ip,
                                   std::uint16_t port,
                                   std::uint8_t* out_sa,
                                   std::size_t& io_len) noexcept {
    std::uint8_t linux_sa[16]{};
    linux_sa[0] = 2;
    linux_sa[2] = static_cast<std::uint8_t>((port >> 8) & 0xFFU);
    linux_sa[3] = static_cast<std::uint8_t>(port & 0xFFU);
    std::memcpy(linux_sa + 4, ip.data(), 4);
    const std::size_t cp = std::min<std::size_t>(io_len, sizeof(linux_sa));
    if (out_sa && cp > 0) std::memcpy(out_sa, linux_sa, cp);
    io_len = sizeof(linux_sa);
}

inline int ShutdownNativeSocket(NativeSocket s, int how, int& out_errno) noexcept {
    if (::shutdown(s, how) != 0) { out_errno = TranslateSockErr(LastHostSockErr()); return -1; }
    return 0;
}

inline int ListenNativeSocket(NativeSocket s, int backlog, int& out_errno) noexcept {
    if (::listen(s, std::clamp(backlog, 1, 128)) != 0) {
        out_errno = TranslateSockErr(LastHostSockErr());
        return -1;
    }
    return 0;
}

} // namespace nemc::thunk::bionic::detail
