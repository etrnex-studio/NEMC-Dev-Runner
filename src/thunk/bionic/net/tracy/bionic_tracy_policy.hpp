// SPDX-License-Identifier: Apache-2.0
// Fail-Closed Tracy Profiler socket policy for TCP port window [base, base+19] and LAN UDP 8086.
// Enforces loopback or private LAN bind rules, single active listener slot, and zero outbound connect.
#pragma once

#include "nemc/common/launch_mode.hpp"
#include "nemc/common/log.hpp"
#include "nemc/common/tracy_config.hpp"
#include "thunk/bionic/net/bionic_socket_platform.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

namespace nemc::thunk::bionic::detail {

struct TracySocketPolicy {
    bool enabled = false;
    bool allow_lan = false;
    bool bind_is_ipv6 = false;
    bool has_concrete_lan_ip = false;
    std::uint16_t base_port = kDefaultTracyPort;
    std::string bind_host = "127.0.0.1";
    std::array<std::uint8_t, 4> bind_ipv4{127, 0, 0, 1};
    std::array<std::uint8_t, 16> bind_ipv6{};

    [[nodiscard]] bool IsPortInWindow(std::uint16_t port) const noexcept {
        return enabled && base_port >= kMinTracyPort && base_port <= kMaxTracyPort &&
               port >= base_port &&
               static_cast<std::uint32_t>(port) < static_cast<std::uint32_t>(base_port) + kTracyPortSpan;
    }
};

inline TracySocketPolicy BuildTracySocketPolicy(const TracyConfig& cfg) {
    TracySocketPolicy pol{};
    if (!cfg.enabled || !ValidateTracyConfig(cfg).ok()) return pol;
    pol.enabled = true;
    pol.allow_lan = cfg.allow_lan;
    pol.base_port = cfg.port;
    pol.bind_host = tracy_detail::ToLowerTrimAscii(cfg.bind_host);
    if (pol.bind_host.empty() || pol.bind_host == "localhost") pol.bind_host = "127.0.0.1";
    if (pol.bind_host == "lan") pol.bind_host = "0.0.0.0";
    pol.bind_is_ipv6 = (pol.bind_host.find(':') != std::string::npos);
    if (pol.bind_is_ipv6) {
        (void)tracy_detail::ParseStrictIpv6(pol.bind_host, pol.bind_ipv6);
        pol.has_concrete_lan_ip = pol.allow_lan && !tracy_detail::IsIpv6ZeroBytes(pol.bind_ipv6) &&
                                  !tracy_detail::IsIpv6LoopbackBytes(pol.bind_ipv6);
    } else {
        (void)tracy_detail::ParseStrictIpv4(pol.bind_host, pol.bind_ipv4);
        pol.has_concrete_lan_ip = pol.allow_lan &&
                                  pol.bind_ipv4 != std::array<std::uint8_t, 4>{0U, 0U, 0U, 0U} &&
                                  pol.bind_ipv4 != std::array<std::uint8_t, 4>{127U, 0U, 0U, 1U};
    }
    return pol;
}

inline bool IsTracyBroadcastTarget(int linux_af,
                                   const std::uint8_t* ip_bytes,
                                   std::uint16_t port) noexcept {
    return linux_af == 2 && ip_bytes != nullptr && port == kTracyBroadcastPort &&
           ip_bytes[0] == 255U && ip_bytes[1] == 255U &&
           ip_bytes[2] == 255U && ip_bytes[3] == 255U;
}

inline bool FormatNativeBoundAddr(const sockaddr_storage& ss,
                                  std::string& out_addr,
                                  std::uint16_t& out_port) noexcept {
    if (ss.ss_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
        std::uint8_t b[4]{};
        std::memcpy(b, &s4->sin_addr, 4);
        char buf[32]{};
        (void)std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        out_addr = buf;
        out_port = ntohs(s4->sin_port);
        return true;
    }
    if (ss.ss_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        char buf[64]{};
        if (::inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof(buf)) == nullptr) return false;
        out_addr = std::string("[") + buf + "]";
        out_port = ntohs(s6->sin6_port);
        return true;
    }
    return false;
}

inline void ApplyTracyBindSocketOpts(NativeSocket s) noexcept {
#ifdef _WIN32
    // Disable SO_REUSEADDR and enable SO_EXCLUSIVEADDRUSE on Windows so both same-address
    // and cross-address (0.0.0.0 <-> 127.0.0.1) collisions fail instead of silently hijacking.
    const int reuse_off = 0;
    (void)::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse_off), sizeof(reuse_off));
    const int excl_on = 1;
    (void)::setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&excl_on), sizeof(excl_on));
#else
    (void)s;
#endif
}

inline int TranslateTracyBindErr(int host_err) noexcept {
#ifdef _WIN32
    // WinSock returns WSAEACCES when colliding with an existing SO_EXCLUSIVEADDRUSE socket;
    // translate to EADDRINUSE (98) so Tracy's retry loop advances cleanly to port + 1.
    if (host_err == WSAEACCES) return 98;
#endif
    return TranslateSockErr(host_err);
}

inline std::uint16_t SelectAvailableTracyPort(const TracySocketPolicy& tracy) noexcept {
    if (!tracy.enabled) return tracy.base_port;
    EnsureSocketRuntimeReady();
    const int host_af = tracy.bind_is_ipv6 ? AF_INET6 : AF_INET;
    for (std::uint16_t off = 0U; off < kTracyPortSpan; ++off) {
        const std::uint16_t cand = static_cast<std::uint16_t>(tracy.base_port + off);
        NativeSocket probe = ::socket(host_af, SOCK_STREAM, IPPROTO_TCP);
        if (probe == kInvalidNativeSocket) break;
        if (tracy.bind_is_ipv6 && !tracy.has_concrete_lan_ip) {
            const int v6only = 0;
            (void)::setsockopt(probe, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
        }
        ApplyTracyBindSocketOpts(probe);
        sockaddr_storage ss{};
        socklen_t slen = 0;
        if (tracy.bind_is_ipv6) {
            auto* dst = reinterpret_cast<sockaddr_in6*>(&ss);
            dst->sin6_family = AF_INET6;
            dst->sin6_port = htons(cand);
            std::memcpy(&dst->sin6_addr, tracy.bind_ipv6.data(), 16);
            slen = sizeof(sockaddr_in6);
        } else {
            auto* dst = reinterpret_cast<sockaddr_in*>(&ss);
            dst->sin_family = AF_INET;
            dst->sin_port = htons(cand);
            std::memcpy(&dst->sin_addr, tracy.bind_ipv4.data(), 4);
            slen = sizeof(sockaddr_in);
        }
        if (::bind(probe, reinterpret_cast<const sockaddr*>(&ss), slen) == 0) {
            CloseNativeSocket(probe);
            return cand;
        }
        const int err = TranslateTracyBindErr(LastHostSockErr());
        CloseNativeSocket(probe);
        if (err != 98) break; // Stop probing on non-conflict errors (e.g. EADDRNOTAVAIL).
    }
    return tracy.base_port;
}

inline int BindTracyNativeSocket(NativeSocket s,
                                 int sock_type,
                                 const std::uint8_t* sa,
                                 std::size_t len,
                                 const TracySocketPolicy& tracy,
                                 std::string& out_addr,
                                 std::uint16_t& out_port,
                                 bool& out_is_tracy_tcp,
                                 int& out_errno) noexcept {
    out_is_tracy_tcp = false;
    if (!tracy.enabled || !sa || len < 8U) { out_errno = 13; return -1; }
    std::uint16_t linux_af = 0;
    std::memcpy(&linux_af, sa, 2);
    const std::uint16_t port = static_cast<std::uint16_t>((static_cast<std::uint16_t>(sa[2]) << 8U) | sa[3]);

    if (sock_type == 2) {
        if (!tracy.allow_lan || (port != 0U && port != kTracyBroadcastPort)) {
            out_errno = 13;
            return -1;
        }
        sockaddr_storage ss{};
        socklen_t slen = 0;
        if (linux_af == 2 && len >= 16U) {
            std::array<std::uint8_t, 4> ip{};
            std::memcpy(ip.data(), sa + 4, 4);
            const bool is_any = (ip == std::array<std::uint8_t, 4>{0, 0, 0, 0});
            const bool is_lo = (ip == std::array<std::uint8_t, 4>{127, 0, 0, 1});
            const bool is_lan = tracy_detail::IsPrivateLanIpv4(ip);
            if (!is_any && !is_lo && !is_lan) { out_errno = 13; return -1; }
            auto* dst = reinterpret_cast<sockaddr_in*>(&ss);
            dst->sin_family = AF_INET;
            dst->sin_port = htons(port);
            if (is_any && tracy.has_concrete_lan_ip && !tracy.bind_is_ipv6) {
                std::memcpy(&dst->sin_addr, tracy.bind_ipv4.data(), 4);
            } else {
                std::memcpy(&dst->sin_addr, ip.data(), 4);
            }
            slen = sizeof(sockaddr_in);
        } else if (linux_af == 10 && len >= 28U) {
            std::array<std::uint8_t, 16> ip6{};
            std::memcpy(ip6.data(), sa + 8, 16);
            if (!tracy_detail::IsIpv6ZeroBytes(ip6) && !tracy_detail::IsIpv6LoopbackBytes(ip6) &&
                !tracy_detail::IsIpv6UlaBytes(ip6)) {
                out_errno = 13;
                return -1;
            }
            auto* dst = reinterpret_cast<sockaddr_in6*>(&ss);
            dst->sin6_family = AF_INET6;
            dst->sin6_port = htons(port);
            std::memcpy(&dst->sin6_addr, ip6.data(), 16);
            slen = sizeof(sockaddr_in6);
        } else {
            out_errno = 97;
            return -1;
        }
        if (::bind(s, reinterpret_cast<const sockaddr*>(&ss), slen) != 0) {
            out_errno = TranslateSockErr(LastHostSockErr());
            return -1;
        }
        return 0;
    }

    if (sock_type != 1 || !tracy.IsPortInWindow(port)) {
        out_errno = 13; // EACCES
        return -1;
    }

    sockaddr_storage ss{};
    socklen_t slen = 0;
    if (linux_af == 2 && len >= 16U) {
        std::array<std::uint8_t, 4> ip{};
        std::memcpy(ip.data(), sa + 4, 4);
        const bool is_any = (ip == std::array<std::uint8_t, 4>{0, 0, 0, 0});
        const bool is_lo = (ip == std::array<std::uint8_t, 4>{127, 0, 0, 1});
        auto* dst = reinterpret_cast<sockaddr_in*>(&ss);
        dst->sin_family = AF_INET;
        dst->sin_port = htons(port);
        if (!tracy.allow_lan) {
            if (!is_any && !is_lo) { out_errno = 13; return -1; }
            dst->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        } else if (tracy.has_concrete_lan_ip) {
            if (tracy.bind_is_ipv6) { out_errno = 13; return -1; }
            if (!is_any && !is_lo && ip != tracy.bind_ipv4) { out_errno = 13; return -1; }
            const auto& chosen = is_any ? tracy.bind_ipv4 : ip;
            std::memcpy(&dst->sin_addr, chosen.data(), 4);
        } else {
            if (!is_any && !is_lo && !tracy_detail::IsPrivateLanIpv4(ip)) { out_errno = 13; return -1; }
            std::memcpy(&dst->sin_addr, ip.data(), 4);
        }
        slen = sizeof(sockaddr_in);
    } else if (linux_af == 10 && len >= 28U) {
        std::array<std::uint8_t, 16> ip6{};
        std::memcpy(ip6.data(), sa + 8, 16);
        const bool is_any = tracy_detail::IsIpv6ZeroBytes(ip6);
        const bool is_lo = tracy_detail::IsIpv6LoopbackBytes(ip6);
        const bool is_ll = (ip6[0] == 0xFEU && (ip6[1] & 0xC0U) == 0x80U);
        auto* dst = reinterpret_cast<sockaddr_in6*>(&ss);
        dst->sin6_family = AF_INET6;
        dst->sin6_port = htons(port);
        if (!tracy.allow_lan) {
            if (!is_any && !is_lo) { out_errno = 13; return -1; }
            dst->sin6_addr.s6_addr[15] = 1U;
        } else if (tracy.has_concrete_lan_ip) {
            if (!tracy.bind_is_ipv6) { out_errno = 13; return -1; }
            if (!is_any && !is_lo && ip6 != tracy.bind_ipv6) { out_errno = 13; return -1; }
            const auto& chosen = is_any ? tracy.bind_ipv6 : ip6;
            std::memcpy(&dst->sin6_addr, chosen.data(), 16);
        } else {
            if (!is_any && !is_lo && !tracy_detail::IsIpv6UlaBytes(ip6) && !is_ll) { out_errno = 13; return -1; }
            std::memcpy(&dst->sin6_addr, ip6.data(), 16);
        }
        slen = sizeof(sockaddr_in6);
    } else {
        out_errno = 97;
        return -1;
    }

    ApplyTracyBindSocketOpts(s);
    if (::bind(s, reinterpret_cast<const sockaddr*>(&ss), slen) != 0) {
        out_errno = TranslateTracyBindErr(LastHostSockErr());
        return -1;
    }
    sockaddr_storage actual{};
    socklen_t alen = sizeof(actual);
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&actual), &alen) == 0) {
        (void)FormatNativeBoundAddr(actual, out_addr, out_port);
    } else {
        (void)FormatNativeBoundAddr(ss, out_addr, out_port);
    }
    out_is_tracy_tcp = true;
    return 0;
}

inline void LogTracyListening(const std::string& bind_addr, std::uint16_t port, bool allow_lan) {
    log::Info("Tracy",
              "Listening on " + bind_addr + ":" + std::to_string(port) +
              " (pid=" + std::to_string(HostProcessId()) +
              ", protocol=83, lan=" + (allow_lan ? "1" : "0") + ")");
}

// Returns 1 if resolved into (out_af, out_socktype, out_proto, out_ip, out_port), 0 if unhandled, -2 if denied.
inline int DecideTracyAddrInfo(const TracySocketPolicy& tracy,
                               bool tracy_only_mode,
                               LaunchMode mode,
                               std::string_view node,
                               std::uint16_t port,
                               int hint_family,
                               int hint_socktype,
                               int hint_protocol,
                               int& out_af,
                               int& out_socktype,
                               int& out_proto,
                               std::array<std::uint8_t, 16>& out_ip,
                               std::uint16_t& out_port) noexcept {
    if (!tracy.enabled) return 0;
    const bool is_udp = (hint_socktype == 2 || hint_protocol == 17);
    if (is_udp) {
        if (tracy.allow_lan && node == "255.255.255.255" && port == kTracyBroadcastPort && hint_family != 10) {
            out_af = 2; out_socktype = 2; out_proto = 17; out_port = kTracyBroadcastPort;
            out_ip.fill(0U);
            out_ip[0] = 255U; out_ip[1] = 255U; out_ip[2] = 255U; out_ip[3] = 255U;
            return 1;
        }
        return tracy_only_mode ? -2 : 0;
    }
    if (!tracy.IsPortInWindow(port)) return tracy_only_mode ? -2 : 0;

    const std::string lower = tracy_detail::ToLowerTrimAscii(node);
    const bool is_passive = lower.empty() || lower == "0.0.0.0" || lower == "::";
    const bool is_lo = (lower == "127.0.0.1" || lower == "localhost" || lower == "nemc-dev-runner" || lower == "::1");
    const bool matches_bind = (!lower.empty() && lower == tracy.bind_host);

    if (!tracy_only_mode) {
        if (!tracy.allow_lan) return 0;
        if (tracy.has_concrete_lan_ip && (is_passive || matches_bind)) {
            if (tracy.bind_is_ipv6) {
                if (hint_family == 2) return -2;
                out_af = 10; out_socktype = 1; out_proto = 6; out_port = port; out_ip = tracy.bind_ipv6;
                return 1;
            }
            if (hint_family == 10) return -2;
            out_af = 2; out_socktype = 1; out_proto = 6; out_port = port; out_ip.fill(0U);
            std::memcpy(out_ip.data(), tracy.bind_ipv4.data(), 4);
            return 1;
        }
        if (mode != LaunchMode::Direct && (is_passive || matches_bind)) {
            const bool want6 = (hint_family == 10) || (hint_family == 0 && (tracy.bind_is_ipv6 || lower == "::"));
            out_af = want6 ? 10 : 2; out_socktype = 1; out_proto = 6; out_port = port; out_ip.fill(0U);
            return 1;
        }
        return 0;
    }

    if (!is_passive && !is_lo && !matches_bind) return -2;
    out_socktype = 1; out_proto = 6; out_port = port; out_ip.fill(0U);
    if (!tracy.allow_lan) {
        if (hint_family == 10 && lower == "127.0.0.1") return -2;
        if (hint_family == 2 && lower == "::1") return -2;
        const bool want6 = (hint_family == 10) || (lower == "::1") || (hint_family == 0 && tracy.bind_is_ipv6);
        out_af = want6 ? 10 : 2;
        if (want6) out_ip[15] = 1U;
        else { out_ip[0] = 127U; out_ip[3] = 1U; }
        return 1;
    }
    if (tracy.has_concrete_lan_ip) {
        if (tracy.bind_is_ipv6) {
            if (hint_family == 2) return -2;
            out_af = 10; out_ip = tracy.bind_ipv6;
            return 1;
        }
        if (hint_family == 10) return -2;
        out_af = 2; std::memcpy(out_ip.data(), tracy.bind_ipv4.data(), 4);
        return 1;
    }
    if (is_lo) {
        const bool want6 = (hint_family == 10) || (lower == "::1");
        if (hint_family == 2 && lower == "::1") return -2;
        if (hint_family == 10 && lower == "127.0.0.1") return -2;
        out_af = want6 ? 10 : 2;
        if (want6) out_ip[15] = 1U;
        else { out_ip[0] = 127U; out_ip[3] = 1U; }
        return 1;
    }
    const bool want6 = (hint_family == 10) || (hint_family == 0 && (tracy.bind_is_ipv6 || lower == "::"));
    out_af = want6 ? 10 : 2;
    return 1;
}

} // namespace nemc::thunk::bionic::detail
