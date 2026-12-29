// SPDX-License-Identifier: Apache-2.0
// Cross-platform WinSock2/POSIX socket primitives, errno translation, and Fail-Closed target guard.
#pragma once

#include "nemc/common/mock_proxy_config.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string_view>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace nemc::thunk::bionic::detail {

inline bool ParseIpv4Octets(std::string_view text, std::array<std::uint8_t, 4>& out) noexcept {
    if (text.empty()) return false;
    std::size_t pos = 0;
    for (std::size_t part = 0; part < 4; ++part) {
        if (pos >= text.size()) return false;
        std::uint32_t val = 0;
        std::size_t digits = 0;
        while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
            val = val * 10U + static_cast<std::uint32_t>(text[pos] - '0');
            if (val > 255U) return false;
            ++pos;
            ++digits;
        }
        if (digits == 0) return false;
        out[part] = static_cast<std::uint8_t>(val);
        if (part < 3) {
            if (pos >= text.size() || text[pos] != '.') return false;
            ++pos;
        }
    }
    return pos == text.size();
}

#ifdef _WIN32
using NativeSocket = SOCKET;
inline constexpr NativeSocket kInvalidNativeSocket = INVALID_SOCKET;

inline void EnsureSocketRuntimeReady() {
    static std::once_flag once;
    std::call_once(once, [] {
        WSADATA wsa{};
        (void)::WSAStartup(MAKEWORD(2, 2), &wsa);
    });
}

inline int LastHostSockErr() noexcept { return ::WSAGetLastError(); }

inline int TranslateSockErr(int wsa_err, bool is_connect = false) noexcept {
    switch (wsa_err) {
        case 0:               return 0;
        case WSAEWOULDBLOCK:  return is_connect ? 115 : 11; // EINPROGRESS / EAGAIN
        case WSAEINPROGRESS:  return 115; // EINPROGRESS
        case WSAEALREADY:     return 114; // EALREADY
        case WSAEISCONN:      return 106; // EISCONN
        case WSAENOTCONN:     return 107; // ENOTCONN
        case WSAECONNREFUSED: return 111; // ECONNREFUSED
        case WSAECONNRESET:   return 104; // ECONNRESET
        case WSAETIMEDOUT:    return 110; // ETIMEDOUT
        case WSAENETUNREACH:  return 101; // ENETUNREACH
        case WSAEHOSTUNREACH: return 113; // EHOSTUNREACH
        case WSAEACCES:       return 13;  // EACCES
        case WSAEADDRINUSE:   return 98;  // EADDRINUSE
        case WSAEADDRNOTAVAIL: return 99; // EADDRNOTAVAIL
        case WSAEINVAL:       return 22;  // EINVAL
        case WSAEBADF:
        case WSAENOTSOCK:     return 9;   // EBADF
        case WSAESHUTDOWN:    return 32;  // EPIPE
        case WSAEAFNOSUPPORT: return 97;  // EAFNOSUPPORT
        default:              return 5;   // EIO
    }
}

inline void CloseNativeSocket(NativeSocket s) noexcept {
    if (s != kInvalidNativeSocket) ::closesocket(s);
}

inline bool ApplyNativeNonBlocking(NativeSocket s, bool nb) noexcept {
    u_long mode = nb ? 1UL : 0UL;
    return ::ioctlsocket(s, FIONBIO, &mode) == 0;
}
#else
using NativeSocket = int;
inline constexpr NativeSocket kInvalidNativeSocket = -1;
inline void EnsureSocketRuntimeReady() {}
inline int LastHostSockErr() noexcept { return errno; }
inline int TranslateSockErr(int err, bool) noexcept { return err; }
inline void CloseNativeSocket(NativeSocket s) noexcept { if (s >= 0) ::close(s); }
inline bool ApplyNativeNonBlocking(NativeSocket s, bool nb) noexcept {
    const int cur = ::fcntl(s, F_GETFL, 0);
    if (cur < 0) return false;
    return ::fcntl(s, F_SETFL, nb ? (cur | O_NONBLOCK) : (cur & ~O_NONBLOCK)) == 0;
}
#endif

// Loopback IPC port used by MCSSafaia local bridge inside proxy, direct, and --safaia modes.
inline constexpr std::uint16_t kLoopbackSafaiaPort = 26600U;

inline bool IsLoopbackIpv4(const std::uint8_t* ip) noexcept {
    return ip && ip[0] == 127U && ip[1] == 0U && ip[2] == 0U && ip[3] == 1U;
}

inline bool IsLoopbackIpv6(const std::uint8_t* ip) noexcept {
    if (!ip) return false;
    for (int i = 0; i < 15; ++i) if (ip[i] != 0U) return false;
    return ip[15] == 1U;
}

inline bool IsIpv4MappedIpv6(const std::uint8_t* ip6) noexcept {
    if (!ip6) return false;
    for (int i = 0; i < 10; ++i) if (ip6[i] != 0U) return false;
    return ip6[10] == 0xFFU && ip6[11] == 0xFFU;
}

inline bool IsPrivateLanIpv4Bytes(const std::uint8_t* ip) noexcept {
    if (!ip) return false;
    if (ip[0] == 10U) return true;
    if (ip[0] == 172U && ip[1] >= 16U && ip[1] <= 31U) return true;
    if (ip[0] == 192U && ip[1] == 168U) return true;
    if (ip[0] == 169U && ip[1] == 254U) return true;
    return false;
}

inline bool IsLoopbackNativePeer(const sockaddr_storage& ss) noexcept {
    if (ss.ss_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
        const std::uint32_t host_ip = ntohl(s4->sin_addr.s_addr);
        return (host_ip >> 24) == 127U;
    }
    if (ss.ss_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (IsLoopbackIpv6(s6->sin6_addr.s6_addr)) return true;
        return IsIpv4MappedIpv6(s6->sin6_addr.s6_addr) && s6->sin6_addr.s6_addr[12] == 127U;
    }
    return false;
}

inline bool IsLoopbackOrPrivateLanNativePeer(const sockaddr_storage& ss) noexcept {
    if (IsLoopbackNativePeer(ss)) return true;
    if (ss.ss_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
        std::uint8_t ip[4]{};
        std::memcpy(ip, &s4->sin_addr, 4);
        return IsPrivateLanIpv4Bytes(ip);
    }
    if (ss.ss_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        const std::uint8_t* b = s6->sin6_addr.s6_addr;
        if (IsIpv4MappedIpv6(b)) return b[12] == 127U || IsPrivateLanIpv4Bytes(b + 12);
        if ((b[0] & 0xFEU) == 0xFCU) return true;                          // ULA fc00::/7
        if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) return true;         // Link-local fe80::/10
    }
    return false;
}

inline bool CreateLoopbackNativePair(NativeSocket& out0, NativeSocket& out1, bool nonblock, int& out_errno) noexcept {
    EnsureSocketRuntimeReady();
    NativeSocket lst = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lst == kInvalidNativeSocket) { out_errno = TranslateSockErr(LastHostSockErr()); return false; }
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    socklen_t slen = sizeof(sin);
    if (::bind(lst, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0 ||
        ::listen(lst, 1) != 0 ||
        ::getsockname(lst, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) {
        out_errno = TranslateSockErr(LastHostSockErr());
        CloseNativeSocket(lst);
        return false;
    }
    NativeSocket s0 = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s0 == kInvalidNativeSocket || ::connect(s0, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
        out_errno = TranslateSockErr(LastHostSockErr());
        CloseNativeSocket(s0);
        CloseNativeSocket(lst);
        return false;
    }
    NativeSocket s1 = ::accept(lst, nullptr, nullptr);
    CloseNativeSocket(lst);
    if (s1 == kInvalidNativeSocket) {
        out_errno = TranslateSockErr(LastHostSockErr());
        CloseNativeSocket(s0);
        return false;
    }
    const int nodelay = 1;
    (void)::setsockopt(s0, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    (void)::setsockopt(s1, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    if (nonblock) { (void)ApplyNativeNonBlocking(s0, true); (void)ApplyNativeNonBlocking(s1, true); }
    out0 = s0;
    out1 = s1;
    return true;
}

inline bool BuildHostSockAddr(std::uint16_t linux_af,
                              const std::uint8_t* sa,
                              std::size_t len,
                              sockaddr_storage& out_ss,
                              socklen_t& out_len,
                              const std::uint8_t*& out_ip,
                              std::uint16_t& out_port) noexcept {
    if (!sa || len < 8) return false;
    out_port = static_cast<std::uint16_t>((static_cast<std::uint16_t>(sa[2]) << 8) | sa[3]);
    std::memset(&out_ss, 0, sizeof(out_ss));
    if (linux_af == 2 && len >= 16) {
        auto* dst = reinterpret_cast<sockaddr_in*>(&out_ss);
        dst->sin_family = AF_INET;
        dst->sin_port = htons(out_port);
        std::memcpy(&dst->sin_addr, sa + 4, 4);
        out_len = sizeof(sockaddr_in);
        out_ip = sa + 4;
        return true;
    }
    if (linux_af == 10 && len >= 28) {
        auto* dst = reinterpret_cast<sockaddr_in6*>(&out_ss);
        dst->sin6_family = AF_INET6;
        dst->sin6_port = htons(out_port);
        std::memcpy(&dst->sin6_addr, sa + 8, 16);
        out_len = sizeof(sockaddr_in6);
        out_ip = sa + 8;
        return true;
    }
    return false;
}

inline int ConnectDirectOsNativeSocket(NativeSocket s,
                                       std::uint16_t linux_af,
                                       const std::uint8_t* sa,
                                       std::size_t len,
                                       std::uint16_t,
                                       int& out_errno) noexcept {
    sockaddr_storage ss{};
    socklen_t slen = 0;
    const std::uint8_t* ip = nullptr;
    std::uint16_t port = 0;
    if (!BuildHostSockAddr(linux_af, sa, len, ss, slen, ip, port)) { out_errno = 97; return -1; }
    if (::connect(s, reinterpret_cast<const sockaddr*>(&ss), slen) == 0) return 0;
    out_errno = TranslateSockErr(LastHostSockErr(), true);
    return -1;
}

struct PollNativeSocketReq {
    NativeSocket sock = kInvalidNativeSocket;
    std::int16_t events = 0;
    std::int16_t revents = 0;
    bool is_stream = true;
    bool is_listening = false;
};

inline int PollNativeSocketsBlocking(PollNativeSocketReq* reqs,
                                     std::size_t count,
                                     std::uint32_t wait_ms) noexcept {
    if (!reqs || count == 0U) return 0;
    fd_set rfds, wfds, efds;
    FD_ZERO(&rfds); FD_ZERO(&wfds); FD_ZERO(&efds);
    int ready = 0;
    std::size_t valid_count = 0;
#ifndef _WIN32
    NativeSocket max_s = -1;
#endif
    for (std::size_t i = 0; i < count; ++i) {
        reqs[i].revents = 0;
        if (reqs[i].sock == kInvalidNativeSocket) { reqs[i].revents = 0x20; ++ready; continue; }
#ifndef _WIN32
        if (reqs[i].sock < 0 || reqs[i].sock >= FD_SETSIZE) return -1;
#endif
        const bool want_in = (reqs[i].events & (0x001 | 0x040)) != 0;
        const bool want_rdhup = (reqs[i].events & 0x2000) != 0;
        const bool want_out = (reqs[i].events & (0x004 | 0x100)) != 0;
        if (want_in || want_rdhup) FD_SET(reqs[i].sock, &rfds);
        if (want_out) FD_SET(reqs[i].sock, &wfds);
        FD_SET(reqs[i].sock, &efds);
        ++valid_count;
#ifndef _WIN32
        if (reqs[i].sock > max_s) max_s = reqs[i].sock;
#endif
    }
    if (ready > 0 || valid_count == 0U) return ready;
    timeval tv{static_cast<long>(wait_ms / 1000U), static_cast<long>((wait_ms % 1000U) * 1000U)};
#ifdef _WIN32
    const int rc = ::select(0, &rfds, &wfds, &efds, &tv);
#else
    const int rc = ::select(max_s + 1, &rfds, &wfds, &efds, &tv);
#endif
    if (rc <= 0) return 0;
    for (std::size_t i = 0; i < count; ++i) {
        const NativeSocket s = reqs[i].sock;
        if (s == kInvalidNativeSocket) continue;
        const bool want_in = (reqs[i].events & (0x001 | 0x040)) != 0;
        const bool want_rdhup = (reqs[i].events & 0x2000) != 0;
        const bool want_out = (reqs[i].events & (0x004 | 0x100)) != 0;
        std::int16_t rev = 0;
        if ((want_in || want_rdhup) && FD_ISSET(s, &rfds)) {
            if (reqs[i].is_stream && !reqs[i].is_listening) {
                char peek = 0;
                const int prc = static_cast<int>(::recv(s, &peek, 1, MSG_PEEK));
                if (prc > 0) { if (want_in) rev |= 0x001; }
                else if (prc == 0) { if (want_in) rev |= 0x001; if (want_rdhup) rev |= 0x2000; }
                else {
                    const int err = LastHostSockErr();
#ifdef _WIN32
                    if (err == WSAEMSGSIZE) { if (want_in) rev |= 0x001; }
                    else if (err != WSAEWOULDBLOCK) { rev |= 0x018; if (want_in) rev |= 0x001; if (want_rdhup) rev |= 0x2000; }
#else
                    if (err != EAGAIN && err != EWOULDBLOCK) { rev |= 0x018; if (want_in) rev |= 0x001; if (want_rdhup) rev |= 0x2000; }
#endif
                }
            } else if (want_in) {
                rev |= 0x001;
            }
        }
        if (want_out && FD_ISSET(s, &wfds)) rev |= 0x004;
        if (FD_ISSET(s, &efds)) { rev |= 0x008; if (want_out) rev |= 0x004; }
        reqs[i].revents = rev;
        if (rev != 0) ++ready;
    }
    return ready;
}

inline std::int16_t PollNativeSocketStatus(NativeSocket s,
                                           std::int16_t req_events,
                                           bool is_stream = true,
                                           bool is_listening = false) noexcept {
    PollNativeSocketReq req{s, req_events, 0, is_stream, is_listening};
    (void)PollNativeSocketsBlocking(&req, 1U, 0U);
    return req.revents;
}

inline void ConvertNativeSockAddrToLinux(const sockaddr_storage& ss,
                                         std::uint8_t* out_sa,
                                         std::size_t& io_len) noexcept {
    std::uint8_t buf[28]{};
    std::size_t native_len = 16;
    if (ss.ss_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        const std::uint16_t af = 10;
        std::memcpy(buf + 0, &af, 2);
        std::memcpy(buf + 2, &s6->sin6_port, 2);
        std::memcpy(buf + 4, &s6->sin6_flowinfo, 4);
        std::memcpy(buf + 8, &s6->sin6_addr, 16);
        std::memcpy(buf + 24, &s6->sin6_scope_id, 4);
        native_len = 28;
    } else {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(&ss);
        const std::uint16_t af = 2;
        std::memcpy(buf + 0, &af, 2);
        std::memcpy(buf + 2, &s4->sin_port, 2);
        std::memcpy(buf + 4, &s4->sin_addr, 4);
        native_len = 16;
    }
    const std::size_t cp = std::min<std::size_t>(io_len, native_len);
    if (out_sa && cp > 0) std::memcpy(out_sa, buf, cp);
    io_len = native_len;
}

inline int QueryLinuxSockAddrFromNative(NativeSocket s, bool peer,
                                        std::uint8_t* out_sa, std::size_t& io_len,
                                        int& out_errno) noexcept {
    sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    const int rc = peer ? ::getpeername(s, reinterpret_cast<sockaddr*>(&ss), &slen)
                        : ::getsockname(s, reinterpret_cast<sockaddr*>(&ss), &slen);
    if (rc != 0) { out_errno = TranslateSockErr(LastHostSockErr()); return -1; }
    ConvertNativeSockAddrToLinux(ss, out_sa, io_len);
    return 0;
}

} // namespace nemc::thunk::bionic::detail
