// SPDX-License-Identifier: Apache-2.0
// Fail-Closed transparent local-proxy tunnel (CONNECT) and synthetic loopback IP registry.
// Guarantees zero public internet DNS or TCP connections; routes ONLY to validated MockProxyConfig.
#pragma once

#include "nemc/common/log.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "thunk/bionic/net/bionic_safaia_policy.hpp"
#include "thunk/bionic/net/bionic_socket_platform.hpp"

#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace nemc::thunk::bionic::detail {

inline bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

inline bool IsGuestRunnerHostname(std::string_view node) noexcept {
    return EqualsIgnoreCaseAscii(node, "nemc-dev-runner");
}

inline bool IsLocalLoopbackHostname(std::string_view node) noexcept {
    return node.empty() || node == "127.0.0.1" ||
           EqualsIgnoreCaseAscii(node, "localhost") || IsGuestRunnerHostname(node);
}

inline std::uint16_t ParsePortNumber(std::string_view svc, std::uint16_t fallback) noexcept {
    if (svc.empty()) return fallback;
    if (svc == "http") return 80;
    if (svc == "https") return 443;
    std::uint32_t v = 0;
    for (char c : svc) {
        if (c < '0' || c > '9') return fallback;
        v = v * 10U + static_cast<std::uint32_t>(c - '0');
        if (v > 65535U) return fallback;
    }
    return static_cast<std::uint16_t>(v);
}

inline bool IsValidVirtualTunnelHostname(std::string_view host) noexcept {
    if (host.empty() || host.size() > 253U) return false;
    if (host.front() == '.' || host.back() == '.' || host.front() == '-' || host.back() == '-') return false;
    bool has_alpha = false;
    for (char c : host) {
        const bool is_alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        const bool is_digit = (c >= '0' && c <= '9');
        if (is_alpha) { has_alpha = true; continue; }
        if (is_digit || c == '.' || c == '-') continue;
        return false;
    }
    return has_alpha;
}

class ProxyTunnelMap {
public:
    // Allocates or reuses a synthetic loopback IPv4 address in 127.254.0.1 .. 127.254.255.254.
    std::array<std::uint8_t, 4> AssignIp(std::string_view host) {
        std::lock_guard lk(mu_);
        const std::string key(host);
        if (auto it = host_to_slot_.find(key); it != host_to_slot_.end()) {
            return SlotToIp(it->second);
        }
        const std::uint16_t slot = next_slot_;
        next_slot_ = (next_slot_ >= kMaxSlots) ? 1U : static_cast<std::uint16_t>(next_slot_ + 1U);
        if (auto old = slot_to_host_.find(slot); old != slot_to_host_.end()) {
            host_to_slot_.erase(old->second);
        }
        slot_to_host_[slot] = key;
        host_to_slot_[key] = slot;
        return SlotToIp(slot);
    }

    bool LookupHost(const std::uint8_t ip[4], std::string& out_host) const {
        if (!ip || ip[0] != 127U || ip[1] != 254U) return false;
        const std::uint16_t slot = static_cast<std::uint16_t>((static_cast<std::uint16_t>(ip[2]) << 8) | ip[3]);
        if (slot == 0U || slot > kMaxSlots) return false;
        std::lock_guard lk(mu_);
        auto it = slot_to_host_.find(slot);
        if (it == slot_to_host_.end()) return false;
        out_host = it->second;
        return true;
    }

private:
    static constexpr std::uint16_t kMaxSlots = 512U;
    static std::array<std::uint8_t, 4> SlotToIp(std::uint16_t slot) noexcept {
        return {127U, 254U, static_cast<std::uint8_t>((slot >> 8) & 0xFFU), static_cast<std::uint8_t>(slot & 0xFFU)};
    }

    mutable std::mutex mu_;
    std::uint16_t next_slot_ = 1U;
    std::unordered_map<std::string, std::uint16_t> host_to_slot_;
    std::unordered_map<std::uint16_t, std::string> slot_to_host_;
};

// Connects `s` strictly to validated `cfg.host:cfg.port` and executes an HTTP CONNECT tunnel handshake.
inline int PerformLocalProxyConnect(NativeSocket s,
                                    bool was_nonblocking,
                                    const MockProxyConfig& cfg,
                                    std::string_view target_host,
                                    std::uint16_t target_port,
                                    int& out_errno) {
    if (!cfg.enabled || !ValidateMockProxyConfig(cfg).ok() || target_port == 0 ||
        !IsValidVirtualTunnelHostname(target_host)) {
        out_errno = 13; // EACCES
        return -1;
    }

    struct HandshakeSockGuard {
        NativeSocket sock;
        bool restore_nb;
#ifdef _WIN32
        DWORD prev_rcv = 0, prev_snd = 0;
#else
        timeval prev_rcv{0, 0}, prev_snd{0, 0};
#endif
        bool had_rcv = false, had_snd = false;
        ~HandshakeSockGuard() {
            if (had_rcv) (void)::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&prev_rcv), sizeof(prev_rcv));
            if (had_snd) (void)::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&prev_snd), sizeof(prev_snd));
            if (restore_nb) (void)ApplyNativeNonBlocking(sock, true);
        }
    } guard{s, was_nonblocking};

    socklen_t opt_len = sizeof(guard.prev_rcv);
    guard.had_rcv = (::getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char*>(&guard.prev_rcv), &opt_len) == 0);
    opt_len = sizeof(guard.prev_snd);
    guard.had_snd = (::getsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&guard.prev_snd), &opt_len) == 0);

    if (was_nonblocking) (void)ApplyNativeNonBlocking(s, false);
#ifdef _WIN32
    const DWORD hs_ms = 3000U;
    (void)::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&hs_ms), sizeof(hs_ms));
    (void)::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&hs_ms), sizeof(hs_ms));
#else
    const timeval hs_tv{3, 0};
    (void)::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &hs_tv, sizeof(hs_tv));
    (void)::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &hs_tv, sizeof(hs_tv));
#endif

    // Resolve local mock proxy address strictly without host DNS.
    int conn_rc = -1;
    if (cfg.host == "::1") {
        sockaddr_in6 dst6{};
        dst6.sin6_family = AF_INET6;
        dst6.sin6_port = htons(cfg.port);
        dst6.sin6_addr.s6_addr[15] = 1;
        conn_rc = ::connect(s, reinterpret_cast<const sockaddr*>(&dst6), sizeof(dst6));
    } else {
        std::array<std::uint8_t, 4> proxy_ip{127, 0, 0, 1};
        if (cfg.host != "localhost" && cfg.host != "127.0.0.1" && !ParseIpv4Octets(cfg.host, proxy_ip)) {
            out_errno = 13;
            return -1;
        }
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(cfg.port);
        std::memcpy(&dst.sin_addr, proxy_ip.data(), 4);
        conn_rc = ::connect(s, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    }
    if (conn_rc != 0) {
        out_errno = TranslateSockErr(LastHostSockErr(), false);
        return -1;
    }

    const std::string authority = std::string(target_host) + ":" + std::to_string(target_port);
    const std::string req = "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
    std::size_t sent = 0;
    while (sent < req.size()) {
        const int n = static_cast<int>(::send(s, req.data() + sent, static_cast<int>(req.size() - sent), 0));
        if (n <= 0) {
            out_errno = TranslateSockErr(LastHostSockErr());
            return -1;
        }
        sent += static_cast<std::size_t>(n);
    }

    // Read response header byte-by-byte until CRLFCRLF so zero tunneled payload bytes are consumed.
    std::string hdr;
    hdr.reserve(128);
    char ch = 0;
    bool got_eoh = false;
    while (hdr.size() < 4096U) {
        const int n = static_cast<int>(::recv(s, &ch, 1, 0));
        if (n <= 0) {
            out_errno = (n == 0) ? 111 : TranslateSockErr(LastHostSockErr());
            return -1;
        }
        hdr.push_back(ch);
        if (hdr.size() >= 4U && hdr.compare(hdr.size() - 4U, 4U, "\r\n\r\n") == 0) {
            got_eoh = true;
            break;
        }
    }
    const std::size_t eol = hdr.find("\r\n");
    const std::string_view status_line = (eol != std::string::npos) ? std::string_view(hdr).substr(0, eol) : std::string_view{};
    const bool ok_200 = status_line.rfind("HTTP/1.", 0) == 0 && status_line.find(" 200") != std::string_view::npos;
    if (!got_eoh || !ok_200) {
        log::Debug("BionicNet", "Local proxy CONNECT rejected for " + authority);
        out_errno = 111; // ECONNREFUSED
        return -1;
    }
    return 0;
}

// Permits loopback-only bind() in Proxy/SkipLobby (127.0.0.1 / ::1; INADDR_ANY / :: clamped strictly
// to loopback), while LaunchMode::Direct passes the requested local interface sockaddr to OS bind().
inline int BindLoopbackNativeSocket(NativeSocket s,
                                    const std::uint8_t* sa,
                                    std::size_t len,
                                    int& out_errno,
                                    LaunchMode mode = LaunchMode::Proxy) noexcept {
    if (!sa || len < 8) { out_errno = 22; return -1; }
    std::uint16_t linux_af = 0;
    std::memcpy(&linux_af, sa, 2);
    if (mode == LaunchMode::Direct) {
        sockaddr_storage ss{};
        socklen_t slen = 0;
        const std::uint8_t* ip = nullptr;
        std::uint16_t parsed_port = 0;
        if (!BuildHostSockAddr(linux_af, sa, len, ss, slen, ip, parsed_port)) {
            out_errno = 97; // EAFNOSUPPORT
            return -1;
        }
        if (::bind(s, reinterpret_cast<const sockaddr*>(&ss), slen) == 0) return 0;
        out_errno = TranslateSockErr(LastHostSockErr());
        return -1;
    }
    const std::uint16_t port = static_cast<std::uint16_t>((static_cast<std::uint16_t>(sa[2]) << 8) | sa[3]);
    if (linux_af == 2 && len >= 16) {
        static constexpr std::array<std::uint8_t, 4> kLo{127, 0, 0, 1};
        static constexpr std::array<std::uint8_t, 4> kAny{0, 0, 0, 0};
        if (std::memcmp(sa + 4, kLo.data(), 4) != 0 && std::memcmp(sa + 4, kAny.data(), 4) != 0) {
            out_errno = 13; // EACCES
            return -1;
        }
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_port = htons(port);
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(s, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0) return 0;
        out_errno = TranslateSockErr(LastHostSockErr());
        return -1;
    }
    if (linux_af == 10 && len >= 28) {
        static constexpr std::array<std::uint8_t, 16> kLo6{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        static constexpr std::array<std::uint8_t, 16> kAny6{};
        if (std::memcmp(sa + 8, kLo6.data(), 16) != 0 && std::memcmp(sa + 8, kAny6.data(), 16) != 0) {
            out_errno = 13; // EACCES
            return -1;
        }
        sockaddr_in6 sin6{};
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(port);
        sin6.sin6_addr.s6_addr[15] = 1;
        if (::bind(s, reinterpret_cast<const sockaddr*>(&sin6), sizeof(sin6)) == 0) return 0;
        out_errno = TranslateSockErr(LastHostSockErr());
        return -1;
    }
    out_errno = 97; // EAFNOSUPPORT
    return -1;
}

inline int ConnectViaTunnelOrPolicy(NativeSocket s,
                                    bool was_nonblocking,
                                    LaunchMode mode,
                                    const MockProxyConfig& cfg,
                                    const SafaiaTargetPolicy& safaia,
                                    const ProxyTunnelMap& tunnel_map,
                                    const std::uint8_t* sa,
                                    std::size_t len,
                                    bool& out_virtual_peer,
                                    std::array<std::uint8_t, 4>& out_vp_ip,
                                    std::uint16_t& out_vp_port,
                                    int& out_errno) {
    out_virtual_peer = false;
    if (mode == LaunchMode::SkipLobby && !safaia.enable_loopback_ipc) { out_errno = 13; return -1; }
    if (!sa || len < 8) { out_errno = 22; return -1; }
    std::uint16_t linux_af = 0;
    std::memcpy(&linux_af, sa, 2);
    const std::uint16_t port = static_cast<std::uint16_t>((static_cast<std::uint16_t>(sa[2]) << 8) | sa[3]);
    if (mode == LaunchMode::Direct) {
        return ConnectDirectOsNativeSocket(s, linux_af, sa, len, port, out_errno);
    }
    if (mode == LaunchMode::Proxy && linux_af == 2 && len >= 16) {
        std::string virtual_host;
        if (tunnel_map.LookupHost(sa + 4, virtual_host)) {
            const int rc = PerformLocalProxyConnect(s, was_nonblocking, cfg, virtual_host, port, out_errno);
            if (rc == 0) {
                out_virtual_peer = true;
                std::memcpy(out_vp_ip.data(), sa + 4, 4);
                out_vp_port = port;
            }
            return rc;
        }
    }
    return ConnectDirectPolicyNativeSocket(s, mode, cfg, safaia, linux_af, sa, len, out_errno);
}

} // namespace nemc::thunk::bionic::detail
