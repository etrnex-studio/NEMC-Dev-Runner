// SPDX-License-Identifier: Apache-2.0
// Unit tests for POSIX getnameinfo/inet_ntoa/gai_strerror, loopback listen/accept/poll,
// UDP sendto/recvfrom Fail-Closed guards, SkipLobby --safaia isolation, and Direct TLS CA/NetworkMonitor.
#pragma once

#include "nemc/jni/fake_jvm.hpp"
#include "nemc/runtime/lobby_mock_bridge.hpp"
#include "nemc/thunk/bionic_shim.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

namespace nemc_test_net {

template <typename EnvT>
inline std::string ReadGuestStr(EnvT& te, nemc::GuestAddr va, std::size_t max_len = 256) {
    if (va == 0) return {};
    std::string out;
    for (std::size_t i = 0; i < max_len; ++i) {
        char c = 0;
        if (!te.arena.ReadBytes(va + i, &c, 1) || c == '\0') break;
        out.push_back(c);
    }
    return out;
}

template <typename EnvT>
inline void TestGetNameInfoInetNtoaGaiStrerror() {
    EnvT te(4101);
    const nemc::GuestAddr buf = te.scratch;
    // IPv4 127.0.0.1:26600 (also verify 32-bit socklen_t upper-bits masking on ARM64).
    std::uint8_t sa4[16]{};
    sa4[0] = 2; sa4[2] = static_cast<std::uint8_t>(26600 >> 8); sa4[3] = static_cast<std::uint8_t>(26600 & 0xFF);
    sa4[4] = 127; sa4[7] = 1;
    EXPECT(te.arena.WriteBytes(buf, sa4, sizeof(sa4)));
    constexpr std::uint64_t kHiJunk = 0xDEAD00000000ULL;
    EXPECT(te.Call("getnameinfo", buf, kHiJunk | 16ULL, buf + 64, kHiJunk | 64ULL, buf + 128, kHiJunk | 32ULL, 0) == 0ULL);
    EXPECT(ReadGuestStr(te, buf + 64) == "127.0.0.1" && ReadGuestStr(te, buf + 128) == "26600");
    // serv == NULL (CPython makeipaddr pattern)
    EXPECT(te.Call("getnameinfo", buf, 16, buf + 64, 64, 0, 0, 2) == 0ULL);
    EXPECT(ReadGuestStr(te, buf + 64) == "127.0.0.1");
    // Buffer overflow -> EAI_OVERFLOW (-12)
    EXPECT(static_cast<std::int64_t>(te.Call("getnameinfo", buf, 16, buf + 64, 4, 0, 0, 0)) == -12LL);

    // IPv6 ::1:26600
    std::uint8_t sa6[28]{};
    sa6[0] = 10; sa6[2] = static_cast<std::uint8_t>(26600 >> 8); sa6[3] = static_cast<std::uint8_t>(26600 & 0xFF);
    sa6[23] = 1;
    EXPECT(te.arena.WriteBytes(buf + 256, sa6, sizeof(sa6)));
    EXPECT(te.Call("getnameinfo", buf + 256, 28, buf + 320, 64, buf + 384, 32, 0) == 0ULL);
    EXPECT(ReadGuestStr(te, buf + 320) == "::1" && ReadGuestStr(te, buf + 384) == "26600");

    // Unsupported family -> EAI_FAMILY (-6)
    std::uint8_t sa_bad[16]{}; sa_bad[0] = 99;
    EXPECT(te.arena.WriteBytes(buf + 512, sa_bad, sizeof(sa_bad)));
    EXPECT(static_cast<std::int64_t>(te.Call("getnameinfo", buf + 512, 16, buf + 64, 64, 0, 0, 0)) == -6LL);

    // inet_ntoa
    std::uint8_t ip_bytes[4]{192, 168, 1, 42};
    std::uint32_t net_ip = 0;
    std::memcpy(&net_ip, ip_bytes, 4);
    const nemc::GuestAddr ntoa_va = te.Call("inet_ntoa", net_ip);
    EXPECT(ntoa_va != 0 && ReadGuestStr(te, ntoa_va) == "192.168.1.42");

    // gai_strerror returns non-null human-readable message for every code
    for (int code : {0, -2, -6, -10, -12, 999}) {
        const nemc::GuestAddr s_va = te.Call("gai_strerror", static_cast<std::uint64_t>(static_cast<std::int64_t>(code)));
        EXPECT(s_va != 0 && !ReadGuestStr(te, s_va).empty());
    }
}

template <typename EnvT>
inline void TestRunnerHostnameAndLoopbackListenAccept() {
    EnvT te(4102);
    const nemc::GuestAddr buf = te.scratch;
    nemc::MockProxyConfig mock_cfg{}; mock_cfg.enabled = true; mock_cfg.host = "127.0.0.1"; mock_cfg.port = 18888;
    nemc::thunk::SetBionicMockProxyConfig(te.thunks, mock_cfg);

    // "nemc-dev-runner" -> 127.0.0.1 in Proxy (never 127.254.0.1!) and Direct.
    const char* host_name = "nemc-dev-runner";
    EXPECT(te.arena.WriteBytes(buf, host_name, std::strlen(host_name) + 1) && te.arena.WriteBytes(buf + 32, "26600", 6));
    auto verify_runner_ip = [&]() {
        EXPECT(te.Call("getaddrinfo", buf, buf + 32, 0, buf + 64) == 0ULL);
        nemc::GuestAddr ai_va = 0, sa_va = 0;
        std::uint8_t sa[16]{};
        EXPECT(te.arena.ReadBytes(buf + 64, &ai_va, 8) && te.arena.ReadBytes(ai_va + 32ULL, &sa_va, 8) &&
               te.arena.ReadBytes(sa_va, sa, sizeof(sa)));
        EXPECT(sa[0] == 2 && sa[4] == 127 && sa[5] == 0 && sa[6] == 0 && sa[7] == 1);
        (void)te.Call("freeaddrinfo", ai_va);
    };
    verify_runner_ip();
    nemc::thunk::SetBionicNetMode(te.thunks, nemc::LaunchMode::Direct);
    verify_runner_ip();
    nemc::thunk::SetBionicMockProxyConfig(te.thunks, mock_cfg);

    // Loopback bind + listen + poll(POLLIN) + accept + send/recv roundtrip.
    const int sfd = static_cast<int>(te.Call("socket", 2, 1, 6));
    EXPECT(sfd >= 500);
    // Unbound listen MUST be rejected (EACCES=13).
    EXPECT(static_cast<std::int64_t>(te.Call("listen", static_cast<std::uint64_t>(sfd), 4)) == -1LL && te.Errno() == 13);

    std::uint8_t lo_sa[16]{}; lo_sa[0] = 2; lo_sa[4] = 127; lo_sa[7] = 1;
    EXPECT(te.arena.WriteBytes(buf + 128, lo_sa, sizeof(lo_sa)));
    EXPECT(te.Call("bind", static_cast<std::uint64_t>(sfd), buf + 128, 16) == 0ULL);
    EXPECT(te.Call("listen", static_cast<std::uint64_t>(sfd), 4) == 0ULL);

    std::uint32_t slen = 16;
    EXPECT(te.arena.WriteBytes(buf + 160, &slen, 4));
    EXPECT(te.Call("getsockname", static_cast<std::uint64_t>(sfd), buf + 128, buf + 160) == 0ULL);
    std::uint8_t bound_sa[16]{};
    EXPECT(te.arena.ReadBytes(buf + 128, bound_sa, sizeof(bound_sa)));
    const std::uint16_t bound_port = static_cast<std::uint16_t>((static_cast<std::uint16_t>(bound_sa[2]) << 8) | bound_sa[3]);
    EXPECT(bound_port >= 1024U);

    // Idle listening socket poll(POLLIN) MUST return 0 (never bogus POLLERR|POLLHUP from MSG_PEEK).
    struct PollFd { std::int32_t fd; std::int16_t events; std::int16_t revents; };
    PollFd pfd{sfd, 1, 0};
    EXPECT(te.arena.WriteBytes(buf + 192, &pfd, sizeof(pfd)));
    EXPECT(te.Call("poll", buf + 192, 1, 10) == 0ULL);

    // Connect client -> listening socket poll returns clean POLLIN (0x001, zero POLLERR|POLLHUP).
    const int cfd = static_cast<int>(te.Call("socket", 2, 1, 6));
    EXPECT(cfd >= 500 && te.Call("connect", static_cast<std::uint64_t>(cfd), buf + 128, 16) == 0ULL);
    EXPECT(te.arena.WriteBytes(buf + 192, &pfd, sizeof(pfd)));
    EXPECT(te.Call("poll", buf + 192, 1, 500) == 1ULL);
    EXPECT(te.arena.ReadBytes(buf + 192, &pfd, sizeof(pfd)) && (pfd.revents & 1) != 0 && (pfd.revents & 0x018) == 0);

    std::uint32_t peer_len = 16;
    EXPECT(te.arena.WriteBytes(buf + 256, &peer_len, 4));
    const int afd = static_cast<int>(te.Call("accept", static_cast<std::uint64_t>(sfd), buf + 224, buf + 256));
    EXPECT(afd >= 500);
    std::uint8_t peer_sa[16]{};
    EXPECT(te.arena.ReadBytes(buf + 224, peer_sa, sizeof(peer_sa)) && peer_sa[0] == 2 && peer_sa[4] == 127 && peer_sa[7] == 1);

    EXPECT(te.arena.WriteBytes(buf + 320, "SAFAIA_HI", 9));
    EXPECT(static_cast<std::int64_t>(te.Call("send", static_cast<std::uint64_t>(cfd), buf + 320, 9, 0)) == 9LL);
    EXPECT(static_cast<std::int64_t>(te.Call("recv", static_cast<std::uint64_t>(afd), buf + 352, 32, 0)) == 9LL);
    char rx[16]{};
    EXPECT(te.arena.ReadBytes(buf + 352, rx, 9) && std::memcmp(rx, "SAFAIA_HI", 9) == 0);
    for (int fd : {afd, cfd, sfd}) (void)te.Call("close", static_cast<std::uint64_t>(fd));

    // Non-blocking listen socket: accept() MUST yield blocking client (clear WinSock2 inherited FIONBIO),
    // while accept4(..., SOCK_NONBLOCK) MUST yield non-blocking client.
    const int nbs = static_cast<int>(te.Call("socket", 2, 1 | 0x800, 6));
    EXPECT(nbs >= 500 && te.arena.WriteBytes(buf + 128, lo_sa, sizeof(lo_sa)));
    EXPECT(te.Call("bind", static_cast<std::uint64_t>(nbs), buf + 128, 16) == 0ULL);
    EXPECT(te.Call("listen", static_cast<std::uint64_t>(nbs), 4) == 0ULL);
    slen = 16; EXPECT(te.arena.WriteBytes(buf + 160, &slen, 4));
    EXPECT(te.Call("getsockname", static_cast<std::uint64_t>(nbs), buf + 128, buf + 160) == 0ULL);

    const int c1 = static_cast<int>(te.Call("socket", 2, 1, 6));
    EXPECT(c1 >= 500 && te.Call("connect", static_cast<std::uint64_t>(c1), buf + 128, 16) == 0ULL);
    PollFd nb_pfd{nbs, 1, 0};
    EXPECT(te.arena.WriteBytes(buf + 192, &nb_pfd, sizeof(nb_pfd)) && te.Call("poll", buf + 192, 1, 500) == 1ULL);
    const int a1 = static_cast<int>(te.Call("accept", static_cast<std::uint64_t>(nbs), 0, 0));
    EXPECT(a1 >= 500 && te.Call("fcntl", static_cast<std::uint64_t>(a1), 3, 0) == 0ULL);
    const std::int64_t rcv_tv[2]{0, 25000};
    EXPECT(te.arena.WriteBytes(buf + 384, rcv_tv, sizeof(rcv_tv)));
    EXPECT(te.Call("setsockopt", static_cast<std::uint64_t>(a1), 1, 20, buf + 384, 16) == 0ULL);
    EXPECT(static_cast<std::int64_t>(te.Call("recv", static_cast<std::uint64_t>(a1), buf + 352, 8, 0)) == -1LL &&
           te.Errno() == 110); // ETIMEDOUT (proves blocking native socket, not inherited EAGAIN=11)

    const int c2 = static_cast<int>(te.Call("socket", 2, 1, 6));
    EXPECT(c2 >= 500 && te.Call("connect", static_cast<std::uint64_t>(c2), buf + 128, 16) == 0ULL);
    EXPECT(te.arena.WriteBytes(buf + 192, &nb_pfd, sizeof(nb_pfd)) && te.Call("poll", buf + 192, 1, 500) == 1ULL);
    const int a2 = static_cast<int>(te.Call("accept4", static_cast<std::uint64_t>(nbs), 0, 0, 0x800));
    EXPECT(a2 >= 500 && te.Call("fcntl", static_cast<std::uint64_t>(a2), 3, 0) == 0x800ULL);
    EXPECT(static_cast<std::int64_t>(te.Call("recv", static_cast<std::uint64_t>(a2), buf + 352, 8, 0)) == -1LL &&
           te.Errno() == 11); // EAGAIN (proves non-blocking accept4 socket)
    for (int fd : {a1, c1, a2, c2, nbs}) (void)te.Call("close", static_cast<std::uint64_t>(fd));
}

template <typename EnvT>
inline void TestUdpSendtoRecvfromAndSkipLobbySafaiaIsolation() {
    EnvT te(4103);
    const nemc::GuestAddr buf = te.scratch;
    nemc::MockProxyConfig mock_cfg{}; mock_cfg.enabled = true; mock_cfg.host = "127.0.0.1"; mock_cfg.port = 18888;
    nemc::thunk::SetBionicMockProxyConfig(te.thunks, mock_cfg);

    // UDP bind + sendto/recvfrom sockaddr roundtrip + Fail-Closed external sendto block.
    const int u1 = static_cast<int>(te.Call("socket", 2, 2, 17));
    const int u2 = static_cast<int>(te.Call("socket", 2, 2, 17));
    EXPECT(u1 >= 500 && u2 >= 500);
    std::uint8_t lo_sa[16]{}; lo_sa[0] = 2; lo_sa[4] = 127; lo_sa[7] = 1;
    std::uint32_t sz = 16;
    EXPECT(te.arena.WriteBytes(buf, lo_sa, 16) && te.arena.WriteBytes(buf + 64, &sz, 4));
    EXPECT(te.Call("bind", static_cast<std::uint64_t>(u1), buf, 16) == 0ULL);
    EXPECT(te.Call("getsockname", static_cast<std::uint64_t>(u1), buf + 16, buf + 64) == 0ULL);
    sz = 16; EXPECT(te.arena.WriteBytes(buf + 64, &sz, 4));
    EXPECT(te.Call("bind", static_cast<std::uint64_t>(u2), buf, 16) == 0ULL);
    EXPECT(te.Call("getsockname", static_cast<std::uint64_t>(u2), buf + 32, buf + 64) == 0ULL);

    EXPECT(te.arena.WriteBytes(buf + 128, "BEACON", 6));
    EXPECT(static_cast<std::int64_t>(te.Call("sendto", static_cast<std::uint64_t>(u1), buf + 128, 6, 0, buf + 32, 16)) == 6LL);
    sz = 16; EXPECT(te.arena.WriteBytes(buf + 224, &sz, 4));
    EXPECT(static_cast<std::int64_t>(te.Call("recvfrom", static_cast<std::uint64_t>(u2), buf + 160, 32, 0, buf + 192, buf + 224)) == 6LL);
    char dgram[8]{};
    std::uint8_t u1_sa[16]{}, src_sa[16]{};
    EXPECT(te.arena.ReadBytes(buf + 160, dgram, 6) && std::memcmp(dgram, "BEACON", 6) == 0);
    EXPECT(te.arena.ReadBytes(buf + 16, u1_sa, 16) && te.arena.ReadBytes(buf + 192, src_sa, 16));
    EXPECT(src_sa[0] == 2 && src_sa[2] == u1_sa[2] && src_sa[3] == u1_sa[3] && src_sa[4] == 127 && src_sa[7] == 1);

    // Fail-Closed: external UDP sendto (8.8.8.8:53) blocked with EACCES (13).
    std::uint8_t pub_sa[16]{}; pub_sa[0] = 2; pub_sa[3] = 53; pub_sa[4] = 8; pub_sa[5] = 8; pub_sa[6] = 8; pub_sa[7] = 8;
    EXPECT(te.arena.WriteBytes(buf + 256, pub_sa, 16));
    EXPECT(static_cast<std::int64_t>(te.Call("sendto", static_cast<std::uint64_t>(u1), buf + 128, 6, 0, buf + 256, 16)) == -1LL && te.Errno() == 13);
    (void)te.Call("close", static_cast<std::uint64_t>(u1));
    (void)te.Call("close", static_cast<std::uint64_t>(u2));

    // SkipLobby --safaia loopback IPC isolation: offline by default, loopback-only when enabled.
    nemc::thunk::SetBionicNetMode(te.thunks, nemc::LaunchMode::SkipLobby);
    EXPECT(static_cast<std::int64_t>(te.Call("socket", 2, 1, 6)) == -1LL && te.Errno() == 97);

    nemc::thunk::SetBionicSafaiaTarget(te.thunks, "127.0.0.1", 26605, true);
    EXPECT(te.arena.WriteBytes(buf + 320, "nemc-dev-runner", 16) && te.arena.WriteBytes(buf + 352, "26605", 6));
    EXPECT(te.Call("getaddrinfo", buf + 320, buf + 352, 0, buf + 384) == 0ULL);
    nemc::GuestAddr ai_va = 0;
    EXPECT(te.arena.ReadBytes(buf + 384, &ai_va, 8) && ai_va != 0);
    (void)te.Call("freeaddrinfo", ai_va);
    // External DNS and external IP connect/sendto STILL blocked!
    EXPECT(te.arena.WriteBytes(buf + 320, "example.com", 12));
    EXPECT(static_cast<std::int64_t>(te.Call("getaddrinfo", buf + 320, buf + 352, 0, buf + 384)) == -2LL);
    const int c_sock = static_cast<int>(te.Call("socket", 2, 2, 17));
    EXPECT(c_sock >= 500);
    EXPECT(static_cast<std::int64_t>(te.Call("sendto", static_cast<std::uint64_t>(c_sock), buf + 128, 6, 0, buf + 256, 16)) == -1LL && te.Errno() == 13);
    // Unsafe public --safaia target rejected Fail-Closed; LAN requires allow_lan=true.
    nemc::thunk::SetBionicSafaiaTarget(te.thunks, "8.8.8.8", 26600, true, true);
    EXPECT(static_cast<std::int64_t>(te.Call("sendto", static_cast<std::uint64_t>(c_sock), buf + 128, 6, 0, buf + 256, 16)) == -1LL && te.Errno() == 13);
    nemc::thunk::SetBionicSafaiaTarget(te.thunks, "192.168.1.50", 26600, true, false);
    EXPECT(te.arena.WriteBytes(buf + 320, "192.168.1.50", 13));
    EXPECT(static_cast<std::int64_t>(te.Call("getaddrinfo", buf + 320, buf + 352, 0, buf + 384)) == -2LL);
    nemc::thunk::SetBionicSafaiaTarget(te.thunks, "192.168.1.50", 26600, true, true);
    EXPECT(te.Call("getaddrinfo", buf + 320, buf + 352, 0, buf + 384) == 0ULL);
    EXPECT(te.arena.ReadBytes(buf + 384, &ai_va, 8) && ai_va != 0);
    (void)te.Call("freeaddrinfo", ai_va);
    // Proxy / SkipLobby MUST keep rejecting non-loopback bind() with EACCES (13).
    std::uint8_t lan_sa[16]{}; lan_sa[0] = 2; lan_sa[4] = 192; lan_sa[5] = 0; lan_sa[6] = 2; lan_sa[7] = 10;
    EXPECT(te.arena.WriteBytes(buf + 400, lan_sa, 16));
    EXPECT(static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(c_sock), buf + 400, 16)) == -1LL && te.Errno() == 13);
    (void)te.Call("close", static_cast<std::uint64_t>(c_sock));

    // Cross-machine LAN Proxy Safaia: --proxy <LAN_IP>:18888 --allow-lan allows <LAN_IP>:26600
    // (fail-closed to other LAN hosts/ports), explicit --safaia overrides, and without --allow-lan fail-closes.
    nemc::MockProxyConfig lan_cfg{};
    lan_cfg.enabled = true; lan_cfg.host = "192.168.1.50"; lan_cfg.port = 18888; lan_cfg.allow_lan = true;
    nemc::thunk::SetBionicNetMode(te.thunks, nemc::LaunchMode::Proxy);
    nemc::thunk::SetBionicMockProxyConfig(te.thunks, lan_cfg);
    nemc::thunk::SetBionicSafaiaTarget(te.thunks, "", 0, false, false);
    EXPECT(te.arena.WriteBytes(buf + 320, "192.168.1.50", 13) && te.arena.WriteBytes(buf + 352, "26600", 6));
    EXPECT(te.Call("getaddrinfo", buf + 320, buf + 352, 0, buf + 384) == 0ULL);
    EXPECT(te.arena.ReadBytes(buf + 384, &ai_va, 8) && ai_va != 0);
    (void)te.Call("freeaddrinfo", ai_va);
    auto make_sa4 = [](std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
                       std::uint16_t port, std::uint8_t out[16]) {
        std::memset(out, 0, 16);
        out[0] = 2; out[2] = static_cast<std::uint8_t>(port >> 8); out[3] = static_cast<std::uint8_t>(port & 0xFFU);
        out[4] = a; out[5] = b; out[6] = c; out[7] = d;
    };
    auto try_nb_tcp = [&](std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
                          std::uint16_t port, bool expect_allowed) {
        const int fd = static_cast<int>(te.Call("socket", 2, 1 | 0x800, 6));
        EXPECT(fd >= 500);
        std::uint8_t sa[16]{}; make_sa4(a, b, c, d, port, sa);
        EXPECT(te.arena.WriteBytes(buf + 448, sa, 16));
        const auto rc = static_cast<std::int64_t>(te.Call("connect", static_cast<std::uint64_t>(fd), buf + 448, 16));
        if (expect_allowed) { EXPECT(rc == 0LL || te.Errno() != 13); }
        else { EXPECT(rc == -1LL && te.Errno() == 13); }
        (void)te.Call("close", static_cast<std::uint64_t>(fd));
    };
    try_nb_tcp(192, 168, 1, 50, 26600, true);
    try_nb_tcp(192, 168, 1, 50, 26601, false);
    try_nb_tcp(192, 168, 1, 51, 26600, false);
    try_nb_tcp(8, 8, 8, 8, 26600, false);
    nemc::thunk::SetBionicSafaiaTarget(te.thunks, "192.168.1.99", 26605, true, true);
    try_nb_tcp(192, 168, 1, 99, 26605, true);
    try_nb_tcp(192, 168, 1, 50, 26600, false);
    nemc::thunk::SetBionicSafaiaTarget(te.thunks, "", 0, false, false);
    const int pre_fd = static_cast<int>(te.Call("socket", 2, 1 | 0x800, 6));
    EXPECT(pre_fd >= 500);
    lan_cfg.allow_lan = false;
    nemc::thunk::SetBionicMockProxyConfig(te.thunks, lan_cfg);
    EXPECT(static_cast<std::int64_t>(te.Call("socket", 2, 1, 6)) == -1LL && te.Errno() == 97);
    EXPECT(static_cast<std::int64_t>(te.Call("getaddrinfo", buf + 320, buf + 352, 0, buf + 384)) == -2LL);
    std::uint8_t lan_sf_sa[16]{}; make_sa4(192, 168, 1, 50, 26600, lan_sf_sa);
    EXPECT(te.arena.WriteBytes(buf + 448, lan_sf_sa, 16));
    EXPECT(static_cast<std::int64_t>(te.Call("connect", static_cast<std::uint64_t>(pre_fd), buf + 448, 16)) == -1LL && te.Errno() == 13);
    (void)te.Call("close", static_cast<std::uint64_t>(pre_fd));

    // LaunchMode::Direct allows OS-level bind() (0.0.0.0 not clamped to 127.0.0.1; non-loopback never EACCES).
    nemc::thunk::SetBionicNetMode(te.thunks, nemc::LaunchMode::Direct);
    const int d_udp = static_cast<int>(te.Call("socket", 2, 2, 17));
    EXPECT(d_udp >= 500);
    std::uint8_t any_sa[16]{}; any_sa[0] = 2;
    EXPECT(te.arena.WriteBytes(buf + 416, any_sa, 16));
    EXPECT(te.Call("bind", static_cast<std::uint64_t>(d_udp), buf + 416, 16) == 0ULL);
    sz = 16; EXPECT(te.arena.WriteBytes(buf + 64, &sz, 4));
    EXPECT(te.Call("getsockname", static_cast<std::uint64_t>(d_udp), buf + 432, buf + 64) == 0ULL);
    std::uint8_t bound_any[16]{};
    EXPECT(te.arena.ReadBytes(buf + 432, bound_any, 16));
    EXPECT(bound_any[0] == 2 && bound_any[4] == 0 && bound_any[5] == 0 && bound_any[6] == 0 && bound_any[7] == 0);
    (void)te.Call("close", static_cast<std::uint64_t>(d_udp));

    const int d_udp2 = static_cast<int>(te.Call("socket", 2, 2, 17));
    EXPECT(d_udp2 >= 500);
    const auto lan_rc = static_cast<std::int64_t>(te.Call("bind", static_cast<std::uint64_t>(d_udp2), buf + 400, 16));
    EXPECT(lan_rc == 0LL || te.Errno() != 13);
    (void)te.Call("close", static_cast<std::uint64_t>(d_udp2));
}

template <typename EnvT>
inline void TestVirtualCaPathsAndDirectBridgePolish() {
    EnvT te(4104);
    const nemc::GuestAddr buf = te.scratch;
    const auto tmp_ca = std::filesystem::temp_directory_path() / "nemc_test_win_root_ca.pem";
    std::error_code ec;
    std::filesystem::remove(tmp_ca, ec);

    auto exp_res = nemc::thunk::ExportWindowsRootCaBundle(tmp_ca);
#ifdef _WIN32
    EXPECT(exp_res.ok() && exp_res.value() > 0 && std::filesystem::exists(tmp_ca));
#else
    if (!exp_res.ok()) {
        std::ofstream ofs(tmp_ca, std::ios::binary);
        ofs << "-----BEGIN CERTIFICATE-----\nMIIBTESTROOTCA==\n-----END CERTIFICATE-----\n";
    }
#endif
    nemc::thunk::SetBionicMockCaCertPath(te.thunks, tmp_ca);

    for (const char* dir_path : {"/system/etc/security/cacerts", "/system/etc/ssl/certs", "/etc/ssl/certs"}) {
        EXPECT(te.arena.WriteBytes(buf, dir_path, std::strlen(dir_path) + 1));
        EXPECT(te.Call("access", buf, 0) == 0ULL && te.Call("stat", buf, buf + 128) == 0ULL);
        const nemc::GuestAddr dh = te.Call("opendir", buf);
        EXPECT(dh != 0);
        const nemc::GuestAddr ent = te.Call("readdir", dh);
        EXPECT(ent != 0 && !ReadGuestStr(te, ent + 19ULL).empty());
        EXPECT(te.Call("closedir", dh) == 0ULL);
    }
    for (const char* file_path : {"/system/etc/security/cacerts/nemc-mock-ca.pem",
                                  "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"}) {
        EXPECT(te.arena.WriteBytes(buf, file_path, std::strlen(file_path) + 1));
        EXPECT(te.Call("access", buf, 0) == 0ULL);
        const int fd = static_cast<int>(te.Call("open", buf, 0));
        EXPECT(fd >= 1000);
        const auto got = static_cast<std::int64_t>(te.Call("read", static_cast<std::uint64_t>(fd), buf + 256, 64));
        EXPECT(got >= 27LL);
        char hdr[32]{};
        EXPECT(te.arena.ReadBytes(buf + 256, hdr, 27) && std::memcmp(hdr, "-----BEGIN CERTIFICATE-----", 27) == 0);
        (void)te.Call("close", static_cast<std::uint64_t>(fd));
    }
    std::filesystem::remove(tmp_ca, ec);

    // Direct mode: NetworkMonitor notified on Engine Ready without auth spoofing; honest ART diagnostic on login.
    nemc::mem::FastmemArena jarena;
    nemc::thunk::ThunkTable jthunks(jarena);
    EXPECT(jarena.Initialize(32ULL * 1024 * 1024).ok() && jthunks.Initialize().ok());
    nemc::jni::FakeJvm jvm(jarena, jthunks);
    EXPECT(jvm.Initialize({}).ok());
    jvm.SetLobbyNativeCallbacks(nemc::jni::LobbyNativeCallbacks{.network_monitor_update_status = 0x12345000ULL});
    auto direct = nemc::runtime::LobbyMockBridge::CreateDirect(
        nemc::DeviceProfile::DeriveDeterministic("direct-nm-test"), &jvm, 2000);
    direct->OnGameCoreReady();
    EXPECT(!jvm.GetLobbyStats().login_completed && jvm.GetUnisdkProp("LOGIN_STAT") != "1");
    auto login_res = direct->PerformGuestLogin();
    EXPECT(!login_res.ok() && login_res.error().find("ART") != std::string::npos &&
           login_res.error().find("--skip-lobby") != std::string::npos &&
           login_res.error().find("--proxy") != std::string::npos);
}

} // namespace nemc_test_net
