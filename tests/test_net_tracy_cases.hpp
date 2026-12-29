// SPDX-License-Identifier: Apache-2.0
// Unit tests for Tracy guest env injection, Fail-Closed TracySocketPolicy in all launch modes,
// EADDRINUSE port+1 fallback, single-slot lock, LAN broadcast policy, and IPV6_V6ONLY forwarding.
// nemc-size-exempt: cohesive Tracy networking, PID & Direct/Proxy fail-closed test cases.
#pragma once

#include "nemc/common/tracy_config.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/thunk/bionic_shim.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <string>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace nemc_test_net {

namespace tracy_test_detail {

#ifdef _WIN32
using RawSock = SOCKET;
inline constexpr RawSock kBadRawSock = INVALID_SOCKET;
inline void CloseRawSock(RawSock s) { if (s != INVALID_SOCKET) ::closesocket(s); }
inline void EnsureWsa() { WSADATA wsa{}; (void)::WSAStartup(MAKEWORD(2, 2), &wsa); }
#else
using RawSock = int;
inline constexpr RawSock kBadRawSock = -1;
inline void CloseRawSock(RawSock s) { if (s >= 0) ::close(s); }
inline void EnsureWsa() {}
#endif

inline void MakeLinuxSa4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
                         std::uint16_t port, std::uint8_t out[16]) noexcept {
    std::memset(out, 0, 16);
    out[0] = 2;
    out[2] = static_cast<std::uint8_t>((port >> 8U) & 0xFFU);
    out[3] = static_cast<std::uint8_t>(port & 0xFFU);
    out[4] = a; out[5] = b; out[6] = c; out[7] = d;
}

inline void MakeLinuxSa6(const std::array<std::uint8_t, 16>& ip6,
                         std::uint16_t port, std::uint8_t out[28]) noexcept {
    std::memset(out, 0, 28);
    out[0] = 10;
    out[2] = static_cast<std::uint8_t>((port >> 8U) & 0xFFU);
    out[3] = static_cast<std::uint8_t>(port & 0xFFU);
    std::memcpy(out + 8, ip6.data(), 16);
}

inline std::uint16_t ReserveLoopbackPortPair(RawSock& out_blocker) {
    EnsureWsa();
    out_blocker = kBadRawSock;
    for (int tries = 0; tries < 32; ++tries) {
        RawSock s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == kBadRawSock) break;
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        socklen_t slen = sizeof(sin);
        if (::bind(s, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0 ||
            ::listen(s, 2) != 0 ||
            ::getsockname(s, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) {
            CloseRawSock(s);
            continue;
        }
        const std::uint16_t port = ntohs(sin.sin_port);
        if (port < 1024U || port > 65500U) { CloseRawSock(s); continue; }
        out_blocker = s;
        return port;
    }
    return 0U;
}

template <typename EnvT>
inline std::string GuestGetEnv(EnvT& te, const char* key, nemc::GuestAddr scratch_va) {
    EXPECT(te.arena.WriteBytes(scratch_va, key, std::strlen(key) + 1U));
    const nemc::GuestAddr val_va = te.Call("getenv", scratch_va);
    if (val_va == 0) return {};
    return ReadGuestStr(te, val_va);
}

} // namespace tracy_test_detail

template <typename EnvT>
inline void TestTracyEnvAndSocketPolicy() {
    using namespace tracy_test_detail;
    EnsureWsa();

    // 1. Guest environment variable injection across disabled, loopback IPv4/IPv6, and LAN IPv4/IPv6.
    {
        EnvT te(4201);
        const nemc::GuestAddr kb = te.scratch;
        EXPECT(GuestGetEnv(te, "TRACY_NO_SYS_TRACE", kb) == "1");
        EXPECT(GuestGetEnv(te, "TRACY_PORT", kb).empty());
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_LOCALHOST", kb).empty());
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_IPV4", kb).empty());

        nemc::TracyConfig lo_def{.enabled = true, .bind_host = "127.0.0.1", .port = 8086, .allow_lan = false};
        nemc::thunk::SetBionicTracyConfig(te.thunks, lo_def);
        EXPECT(GuestGetEnv(te, "TRACY_NO_SYS_TRACE", kb) == "1");
        EXPECT(GuestGetEnv(te, "TRACY_PORT", kb).empty()); // Default 8086 omits TRACY_PORT for native 8086..8105 retry.
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_LOCALHOST", kb) == "1");
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_IPV4", kb) == "1");

        // Occupied custom port (!= 8086) auto-selects next free port (base + 1) in TRACY_PORT!
        RawSock env_blocker = kBadRawSock;
        const std::uint16_t custom_base = ReserveLoopbackPortPair(env_blocker);
        EXPECT(custom_base >= 1024U && custom_base != 8086U && env_blocker != kBadRawSock);
        nemc::TracyConfig custom_lo{.enabled = true, .bind_host = "127.0.0.1", .port = custom_base, .allow_lan = false};
        nemc::thunk::SetBionicTracyConfig(te.thunks, custom_lo);
        const std::string picked = GuestGetEnv(te, "TRACY_PORT", kb);
        EXPECT(!picked.empty() && std::stoi(picked) > static_cast<int>(custom_base) &&
               std::stoi(picked) < static_cast<int>(custom_base + nemc::kTracyPortSpan));
        CloseRawSock(env_blocker);

        nemc::TracyConfig lo6{.enabled = true, .bind_host = "::1", .port = custom_base, .allow_lan = false};
        nemc::thunk::SetBionicTracyConfig(te.thunks, lo6);
        EXPECT(GuestGetEnv(te, "TRACY_PORT", kb) == std::to_string(custom_base));
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_LOCALHOST", kb) == "1");
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_IPV4", kb).empty());

        nemc::TracyConfig lan4{.enabled = true, .bind_host = "0.0.0.0", .port = 8086, .allow_lan = true};
        nemc::thunk::SetBionicTracyConfig(te.thunks, lan4);
        EXPECT(GuestGetEnv(te, "TRACY_PORT", kb).empty());
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_LOCALHOST", kb).empty());
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_IPV4", kb) == "1");

        nemc::TracyConfig lan6{.enabled = true, .bind_host = "::", .port = 8086, .allow_lan = true};
        nemc::thunk::SetBionicTracyConfig(te.thunks, lan6);
        EXPECT(GuestGetEnv(te, "TRACY_PORT", kb).empty());
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_LOCALHOST", kb).empty());
        EXPECT(GuestGetEnv(te, "TRACY_ONLY_IPV4", kb).empty());

        nemc::thunk::SetBionicTracyConfig(te.thunks, nemc::TracyConfig{});
        EXPECT(GuestGetEnv(te, "TRACY_NO_SYS_TRACE", kb) == "1" && GuestGetEnv(te, "TRACY_PORT", kb).empty() &&
               GuestGetEnv(te, "TRACY_ONLY_LOCALHOST", kb).empty() && GuestGetEnv(te, "TRACY_ONLY_IPV4", kb).empty());
    }

    // 2. Pure SkipLobby (no --safaia) + loopback --tracy: port window, EADDRINUSE fallback,
    //    single-slot lock, pure-socket blocking poll + accept, denied outbound connect, denied UDP.
    {
        RawSock blocker = kBadRawSock;
        const std::uint16_t base = ReserveLoopbackPortPair(blocker);
        EXPECT(base >= 1024U && blocker != kBadRawSock);
        struct BlockerGuard { RawSock& s; ~BlockerGuard() { CloseRawSock(s); } } bg{blocker};

        EnvT te(4202);
        const nemc::GuestAddr buf = te.scratch;
        nemc::thunk::SetBionicNetMode(te.thunks, nemc::LaunchMode::SkipLobby);
        nemc::thunk::SetBionicTracyConfig(
            te.thunks, nemc::TracyConfig{.enabled = true, .bind_host = "127.0.0.1", .port = base, .allow_lan = false});

        // UDP socket MUST be denied when !allow_lan.
        EXPECT(static_cast<std::int64_t>(te.Call("socket", 2, 2, 17)) == -1LL && te.Errno() == 13);

        // Ports outside [base, base+19] denied in getaddrinfo and bind.
        const std::string out_port = std::to_string(base + 20U);
        EXPECT(te.arena.WriteBytes(buf, "127.0.0.1", 10) &&
               te.arena.WriteBytes(buf + 32, out_port.c_str(), out_port.size() + 1U));
        EXPECT(static_cast<std::int64_t>(te.Call("getaddrinfo", buf, buf + 32, 0, buf + 64)) == -2LL);

        const int fd1 = static_cast<int>(te.Call("socket", 2, 1, 6));
        EXPECT(fd1 >= 500);
        std::uint8_t sa_out[16]{};
        MakeLinuxSa4(127, 0, 0, 1, static_cast<std::uint16_t>(base + 20U), sa_out);
        EXPECT(te.arena.WriteBytes(buf + 128, sa_out, 16));
        EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(fd1), buf + 128, 16)) == -1LL &&
               te.Errno() == 13);

        // Outbound connect() MUST stay 100% denied even to loopback Tracy port!
        std::uint8_t sa_base[16]{};
        MakeLinuxSa4(127, 0, 0, 1, base, sa_base);
        EXPECT(te.arena.WriteBytes(buf + 128, sa_base, 16));
        EXPECT(static_cast<std::int64_t>(te.Call("connect", static_cast<std::uint64_t>(fd1), buf + 128, 16)) == -1LL &&
               te.Errno() == 13);

        // Occupied `base` port returns EADDRINUSE (98) even after Guest sets SO_REUSEADDR=1 -> fallback to base+1!
        const int one = 1;
        EXPECT(te.arena.WriteBytes(buf + 160, &one, 4));
        EXPECT(te.Call("setsockopt", static_cast<std::uint64_t>(fd1), 1, 2, buf + 160, 4) == 0ULL);
        EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(fd1), buf + 128, 16)) == -1LL &&
               te.Errno() == 98);

        std::uint16_t chosen_port = 0;
        for (std::uint16_t off = 1U; off < 10U; ++off) {
            std::uint8_t sa_try[16]{};
            MakeLinuxSa4(0, 0, 0, 0, static_cast<std::uint16_t>(base + off), sa_try); // 0.0.0.0 clamped to 127.0.0.1!
            EXPECT(te.arena.WriteBytes(buf + 128, sa_try, 16));
            if (te.Call("bind", static_cast<std::uint64_t>(fd1), buf + 128, 16) == 0ULL) {
                chosen_port = static_cast<std::uint16_t>(base + off);
                break;
            }
        }
        EXPECT(chosen_port > base && te.Call("listen", static_cast<std::uint64_t>(fd1), 4) == 0ULL);

        // Verify getsockname was clamped to 127.0.0.1 (not 0.0.0.0).
        std::uint32_t slen = 16;
        EXPECT(te.arena.WriteBytes(buf + 192, &slen, 4));
        EXPECT(te.Call("getsockname", static_cast<std::uint64_t>(fd1), buf + 208, buf + 192) == 0ULL);
        std::uint8_t bound_sa[16]{};
        EXPECT(te.arena.ReadBytes(buf + 208, bound_sa, 16) && bound_sa[4] == 127 && bound_sa[7] == 1);

        // Single-slot lock: second simultaneous bind in window MUST be rejected (EACCES=13).
        const int fd2 = static_cast<int>(te.Call("socket", 2, 1, 6));
        EXPECT(fd2 >= 500);
        std::uint8_t sa_next[16]{};
        MakeLinuxSa4(127, 0, 0, 1, static_cast<std::uint16_t>(chosen_port + 1U), sa_next);
        EXPECT(te.arena.WriteBytes(buf + 256, sa_next, 16));
        EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(fd2), buf + 256, 16)) == -1LL &&
               te.Errno() == 13);

        // Native loopback client connects -> pure-socket blocking poll wakes & accept succeeds!
        RawSock cli = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        EXPECT(cli != kBadRawSock);
        sockaddr_in dst{}; dst.sin_family = AF_INET; dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK); dst.sin_port = htons(chosen_port);
        EXPECT(::connect(cli, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) == 0);
        struct PollFd { std::int32_t fd; std::int16_t events; std::int16_t revents; };
        PollFd pfd{fd1, 1, 0};
        EXPECT(te.arena.WriteBytes(buf + 288, &pfd, sizeof(pfd)));
        EXPECT(te.Call("poll", buf + 288, 1, 200) == 1ULL);
        const int afd = static_cast<int>(te.Call("accept", static_cast<std::uint64_t>(fd1), 0, 0));
        EXPECT(afd >= 500);
        CloseRawSock(cli);
        (void)te.Call("close", static_cast<std::uint64_t>(afd));

        // Closing fd1 frees the Tracy single-slot lock so fd2 can now bind!
        (void)te.Call("close", static_cast<std::uint64_t>(fd1));
        EXPECT(te.Call("bind", static_cast<std::uint64_t>(fd2), buf + 256, 16) == 0ULL);
        (void)te.Call("close", static_cast<std::uint64_t>(fd2));

#ifdef _WIN32
        // Win32 cross-address exclusivity: 0.0.0.0 <-> 127.0.0.1 MUST return EADDRINUSE (98), never silently hijack!
        RawSock any_blocker = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        EXPECT(any_blocker != kBadRawSock);
        const int reuse_off = 0, excl_on = 1;
        (void)::setsockopt(any_blocker, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse_off), sizeof(reuse_off));
        (void)::setsockopt(any_blocker, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&excl_on), sizeof(excl_on));
        sockaddr_in any_sin{}; any_sin.sin_family = AF_INET; any_sin.sin_addr.s_addr = htonl(INADDR_ANY); any_sin.sin_port = 0;
        socklen_t any_len = sizeof(any_sin);
        EXPECT(::bind(any_blocker, reinterpret_cast<const sockaddr*>(&any_sin), sizeof(any_sin)) == 0 &&
               ::listen(any_blocker, 2) == 0 &&
               ::getsockname(any_blocker, reinterpret_cast<sockaddr*>(&any_sin), &any_len) == 0);
        const std::uint16_t any_port = ntohs(any_sin.sin_port);
        if (any_port >= 1024U && any_port <= 65500U) {
            nemc::thunk::SetBionicTracyConfig(
                te.thunks, nemc::TracyConfig{.enabled = true, .bind_host = "127.0.0.1", .port = any_port, .allow_lan = false});
            const int xfd1 = static_cast<int>(te.Call("socket", 2, 1, 6));
            std::uint8_t sa_lo[16]{}; MakeLinuxSa4(127, 0, 0, 1, any_port, sa_lo);
            EXPECT(xfd1 >= 500 && te.arena.WriteBytes(buf + 320, sa_lo, 16));
            EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(xfd1), buf + 320, 16)) == -1LL &&
                   te.Errno() == 98);
            (void)te.Call("close", static_cast<std::uint64_t>(xfd1));
        }
        CloseRawSock(any_blocker);

        // Reverse direction: host 127.0.0.1 blocker vs Guest Tracy 0.0.0.0 bind -> MUST fail with EADDRINUSE (98)!
        nemc::thunk::SetBionicTracyConfig(
            te.thunks, nemc::TracyConfig{.enabled = true, .bind_host = "0.0.0.0", .port = base, .allow_lan = true});
        const int xfd2 = static_cast<int>(te.Call("socket", 2, 1, 6));
        std::uint8_t sa_any[16]{}; MakeLinuxSa4(0, 0, 0, 0, base, sa_any);
        EXPECT(xfd2 >= 500 && te.arena.WriteBytes(buf + 320, sa_any, 16));
        EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(xfd2), buf + 320, 16)) == -1LL &&
               te.Errno() == 98);
        (void)te.Call("close", static_cast<std::uint64_t>(xfd2));
#endif
    }

    // 3. LAN mode: concrete LAN IP passive getaddrinfo, UDP SO_BROADCAST + 255.255.255.255:8086,
    //    and blocking all other UDP destinations.
    {
        EnvT te(4203);
        const nemc::GuestAddr buf = te.scratch;
        nemc::thunk::SetBionicNetMode(te.thunks, nemc::LaunchMode::SkipLobby);
        nemc::thunk::SetBionicTracyConfig(
            te.thunks, nemc::TracyConfig{.enabled = true, .bind_host = "192.168.1.10", .port = 8086, .allow_lan = true});

        // Passive node="" with service="8086" returns exact concrete LAN IP 192.168.1.10!
        EXPECT(te.arena.WriteBytes(buf, "", 1) && te.arena.WriteBytes(buf + 32, "8086", 5));
        EXPECT(te.Call("getaddrinfo", buf, buf + 32, 0, buf + 64) == 0ULL);
        nemc::GuestAddr ai_va = 0, sa_va = 0;
        std::uint8_t sa[16]{};
        EXPECT(te.arena.ReadBytes(buf + 64, &ai_va, 8) && te.arena.ReadBytes(ai_va + 32ULL, &sa_va, 8) &&
               te.arena.ReadBytes(sa_va, sa, 16));
        EXPECT(sa[0] == 2 && sa[4] == 192 && sa[5] == 168 && sa[6] == 1 && sa[7] == 10);
        (void)te.Call("freeaddrinfo", ai_va);

        // UDP 255.255.255.255:8086 getaddrinfo + SO_BROADCAST + sendto allowed; non-8086/non-bcast blocked.
        const std::int32_t hints_udp[4]{0, 2, 2, 17};
        EXPECT(te.arena.WriteBytes(buf + 96, hints_udp, sizeof(hints_udp)) &&
               te.arena.WriteBytes(buf, "255.255.255.255", 16));
        EXPECT(te.Call("getaddrinfo", buf, buf + 32, buf + 96, buf + 64) == 0ULL);
        EXPECT(te.arena.ReadBytes(buf + 64, &ai_va, 8) && ai_va != 0);
        (void)te.Call("freeaddrinfo", ai_va);

        const int ufd = static_cast<int>(te.Call("socket", 2, 2, 17));
        EXPECT(ufd >= 500);
        const int one = 1;
        EXPECT(te.arena.WriteBytes(buf + 128, &one, 4));
        EXPECT(te.Call("setsockopt", static_cast<std::uint64_t>(ufd), 1, 6, buf + 128, 4) == 0ULL);

        std::uint8_t sa_eph[16]{}; MakeLinuxSa4(0, 0, 0, 0, 0, sa_eph);
        EXPECT(te.arena.WriteBytes(buf + 144, sa_eph, 16));
        // Concrete LAN IP not bound on host interface; re-configure wildcard 0.0.0.0 for local bind/sendto check.
        nemc::thunk::SetBionicTracyConfig(
            te.thunks, nemc::TracyConfig{.enabled = true, .bind_host = "0.0.0.0", .port = 8086, .allow_lan = true});
        EXPECT(te.Call("bind", static_cast<std::uint64_t>(ufd), buf + 144, 16) == 0ULL);
        EXPECT(te.arena.WriteBytes(buf + 160, "TRACY", 5));

        std::uint8_t sa_bcast[16]{}; MakeLinuxSa4(255, 255, 255, 255, 8086, sa_bcast);
        EXPECT(te.arena.WriteBytes(buf + 176, sa_bcast, 16));
        const auto bc_rc = static_cast<std::int64_t>(
            te.Call("sendto", static_cast<std::uint64_t>(ufd), buf + 160, 5, 0, buf + 176, 16));
        EXPECT(bc_rc == 5LL || te.Errno() != 13);

        for (const auto& [a, b, c, d, p] : std::array<std::array<int, 5>, 3>{{
                 {8, 8, 8, 8, 8086}, {255, 255, 255, 255, 7551}, {192, 168, 1, 5, 8086}}}) {
            std::uint8_t bad_sa[16]{};
            MakeLinuxSa4(static_cast<std::uint8_t>(a), static_cast<std::uint8_t>(b),
                         static_cast<std::uint8_t>(c), static_cast<std::uint8_t>(d),
                         static_cast<std::uint16_t>(p), bad_sa);
            EXPECT(te.arena.WriteBytes(buf + 176, bad_sa, 16));
            EXPECT(static_cast<std::int64_t>(
                       te.Call("sendto", static_cast<std::uint64_t>(ufd), buf + 160, 5, 0, buf + 176, 16)) == -1LL &&
                   te.Errno() == 13);
        }
        (void)te.Call("close", static_cast<std::uint64_t>(ufd));
    }

    // 4. setsockopt(IPPROTO_IPV6=41, IPV6_V6ONLY=26, 0) forwarding: AF_INET6 [::] accepts IPv4 127.0.0.1!
    {
        RawSock probe = kBadRawSock;
        const std::uint16_t base = ReserveLoopbackPortPair(probe);
        CloseRawSock(probe);
        EXPECT(base >= 1024U);

        EnvT te(4204);
        const nemc::GuestAddr buf = te.scratch;
        nemc::thunk::SetBionicNetMode(te.thunks, nemc::LaunchMode::SkipLobby);
        nemc::thunk::SetBionicTracyConfig(
            te.thunks, nemc::TracyConfig{.enabled = true, .bind_host = "::", .port = base, .allow_lan = true});

        const int v6fd = static_cast<int>(te.Call("socket", 10, 1, 6));
        if (v6fd >= 500) {
            const int v6only_off = 0;
            EXPECT(te.arena.WriteBytes(buf, &v6only_off, 4));
            EXPECT(te.Call("setsockopt", static_cast<std::uint64_t>(v6fd), 41, 26, buf, 4) == 0ULL);
            std::uint8_t sa6_any[28]{};
            MakeLinuxSa6(std::array<std::uint8_t, 16>{}, base, sa6_any);
            EXPECT(te.arena.WriteBytes(buf + 32, sa6_any, 28));
            if (te.Call("bind", static_cast<std::uint64_t>(v6fd), buf + 32, 28) == 0ULL &&
                te.Call("listen", static_cast<std::uint64_t>(v6fd), 4) == 0ULL) {
                RawSock cli4 = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                EXPECT(cli4 != kBadRawSock);
                sockaddr_in dst4{};
                dst4.sin_family = AF_INET;
                dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                dst4.sin_port = htons(base);
                EXPECT(::connect(cli4, reinterpret_cast<const sockaddr*>(&dst4), sizeof(dst4)) == 0);
                const int afd = static_cast<int>(te.Call("accept", static_cast<std::uint64_t>(v6fd), 0, 0));
                EXPECT(afd >= 500);
                CloseRawSock(cli4);
                (void)te.Call("close", static_cast<std::uint64_t>(afd));
            }
            (void)te.Call("close", static_cast<std::uint64_t>(v6fd));
        }
    }
    // 5. Real host OS PID across getpid fast thunk, syscall(SYS_getpid=172), and 32-bit inline ARM64 MOVZ/MOVK W0.
    {
        EnvT te(4205);
        const std::uint32_t expected_pid = nemc::HostProcessId();
        EXPECT(expected_pid != 0U);

        // Fast thunk getpid()
        const auto getpid_id = te.thunks.FindThunkId("getpid");
        const auto* slot = te.thunks.LookupFastSlot(getpid_id);
        EXPECT(getpid_id != 0 && slot != nullptr && slot->fn != nullptr);
        nemc::thunk::GuestCpuState fst{};
        fst.tpidr_el0 = te.tls_va;
        slot->fn(slot->user, fst);
        EXPECT(fst.x[0] == static_cast<std::uint64_t>(expected_pid));

        // libc syscall(SYS_getpid = 172)
        EXPECT(te.Call("syscall", 172ULL) == static_cast<std::uint64_t>(expected_pid));

        // Inline ARM64 stub encodes 32-bit MOVZ W0, #lo16; MOVK W0, #hi16, LSL #16; RET.
        const nemc::GuestAddr inline_va = te.thunks.FindStubAddr("getpid");
        EXPECT(inline_va != 0 && inline_va != te.thunks.FindHltStubAddr("getpid"));
        std::uint32_t code[3]{};
        EXPECT(te.arena.ReadBytes(inline_va, code, sizeof(code)));
        const std::uint32_t exp_movz = 0x52800000U | ((expected_pid & 0xFFFFU) << 5U);
        const std::uint32_t exp_movk = 0x72A00000U | (((expected_pid >> 16U) & 0xFFFFU) << 5U);
        EXPECT(code[0] == exp_movz && code[1] == exp_movk && code[2] == 0xD65F03C0U);

#ifdef NEMC_HAS_DYNARMIC
        auto cpu = nemc::jit::CreateCpuBackend({});
        EXPECT(cpu->Initialize(te.arena, te.thunks, {}).ok());
        auto stk = te.arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
        auto pg = te.arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(stk.ok() && pg.ok());
        const nemc::GuestAddr sp = nemc::AlignDown(stk.value() + nemc::kPageSize64K - 64ULL, 16ULL);
        auto live_pid = cpu->CallGuestFunction(inline_va, sp, te.tls_va);
        EXPECT(live_pid.ok() && live_pid.value() == static_cast<std::uint64_t>(expected_pid));

        // Verify >65535 PID (0x00123456 = 1193046) decodes accurately via MOVZ W0 + MOVK W0, LSL #16.
        constexpr std::uint32_t kBigPid = 0x00123456U;
        const std::uint32_t big_stub[3] = {
            0x52800000U | ((kBigPid & 0xFFFFU) << 5U),
            0x72A00000U | (((kBigPid >> 16U) & 0xFFFFU) << 5U),
            0xD65F03C0U,
        };
        EXPECT(te.arena.WriteBytes(pg.value(), big_stub, sizeof(big_stub)) &&
               te.arena.Protect(pg.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
        auto big_res = cpu->CallGuestFunction(pg.value(), sp, te.tls_va);
        EXPECT(big_res.ok() && big_res.value() == static_cast<std::uint64_t>(kBigPid));
#endif
    }
    // 6. Fail-Closed Tracy guard in Direct/Proxy/SkipLobby+--safaia + uint16_t max port 65516 boundary.
    {
        // Max port 65516..65535 window MUST NOT wrap uint16_t (verified on both TracyConfig and live TracySocketPolicy)!
        const nemc::TracyConfig max_cfg{.enabled = true, .bind_host = "127.0.0.1", .port = nemc::kMaxTracyPort, .allow_lan = false};
        EXPECT(max_cfg.IsPortInWindow(65516U) && max_cfg.IsPortInWindow(65535U) && !max_cfg.IsPortInWindow(65515U));
        {
            EnvT mte(4207);
            const nemc::GuestAddr mbuf = mte.scratch;
            nemc::thunk::SetBionicNetMode(mte.thunks, nemc::LaunchMode::SkipLobby);
            nemc::thunk::SetBionicTracyConfig(mte.thunks, max_cfg);
            EXPECT(mte.arena.WriteBytes(mbuf, "127.0.0.1", 10) &&
                   mte.arena.WriteBytes(mbuf + 16, "65516", 6) &&
                   mte.arena.WriteBytes(mbuf + 32, "65535", 6) &&
                   mte.arena.WriteBytes(mbuf + 48, "65515", 6));
            EXPECT(mte.Call("getaddrinfo", mbuf, mbuf + 16, 0, mbuf + 64) == 0ULL);
            EXPECT(mte.Call("getaddrinfo", mbuf, mbuf + 32, 0, mbuf + 72) == 0ULL);
            EXPECT(static_cast<std::int64_t>(mte.Call("getaddrinfo", mbuf, mbuf + 48, 0, mbuf + 80)) == -2LL);
        }

        for (const auto mode : {nemc::LaunchMode::Direct, nemc::LaunchMode::Proxy}) {
            EnvT te(4206);
            const nemc::GuestAddr buf = te.scratch;
            if (mode == nemc::LaunchMode::Proxy) {
                nemc::thunk::SetBionicMockProxyConfig(
                    te.thunks, nemc::MockProxyConfig{.enabled = true, .host = "127.0.0.1", .port = 18888U});
            } else {
                nemc::thunk::SetBionicNetMode(te.thunks, mode);
            }
            nemc::thunk::SetBionicTracyConfig(te.thunks, nemc::TracyConfig{.enabled = false});

            const int tfd = static_cast<int>(te.Call("socket", 2, 1, 6));
            const int ufd = static_cast<int>(te.Call("socket", 2, 2, 17));
            EXPECT(tfd >= 500 && ufd >= 500);
            std::uint8_t sa_tcp[16]{}, sa_bcast[16]{};
            MakeLinuxSa4(0, 0, 0, 0, nemc::kDefaultTracyPort, sa_tcp);
            MakeLinuxSa4(255, 255, 255, 255, nemc::kTracyBroadcastPort, sa_bcast);
            const int one = 1;
            EXPECT(te.arena.WriteBytes(buf, sa_tcp, 16) && te.arena.WriteBytes(buf + 32, sa_bcast, 16) &&
                   te.arena.WriteBytes(buf + 64, "ping", 4) && te.arena.WriteBytes(buf + 80, &one, 4));
            // Default no-tracy MUST reject TCP 8086 bind, UDP 8086 bind, and UDP 255.255.255.255:8086 sendto.
            EXPECT(te.Call("setsockopt", static_cast<std::uint64_t>(ufd), 1, 6, buf + 80, 4) == 0ULL);
            EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(tfd), buf, 16)) == -1LL && te.Errno() == 13);
            EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(ufd), buf, 16)) == -1LL && te.Errno() == 13);
            EXPECT(static_cast<std::int64_t>(te.Call("sendto", static_cast<std::uint64_t>(ufd), buf + 64, 4, 0, buf + 32, 16)) == -1LL && te.Errno() == 13);
            // Loopback-only --tracy MUST still reject UDP 8086 bind & broadcast even in Direct mode.
            nemc::thunk::SetBionicTracyConfig(te.thunks, nemc::TracyConfig{.enabled = true, .bind_host = "127.0.0.1", .port = 8086U, .allow_lan = false});
            EXPECT(te.Call("setsockopt", static_cast<std::uint64_t>(ufd), 1, 6, buf + 80, 4) == 0ULL);
            EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(ufd), buf, 16)) == -1LL && te.Errno() == 13);
            EXPECT(static_cast<std::int64_t>(te.Call("sendto", static_cast<std::uint64_t>(ufd), buf + 64, 4, 0, buf + 32, 16)) == -1LL && te.Errno() == 13);
            (void)te.Call("close", static_cast<std::uint64_t>(tfd));
            (void)te.Call("close", static_cast<std::uint64_t>(ufd));
        }
    }
}

} // namespace nemc_test_net
