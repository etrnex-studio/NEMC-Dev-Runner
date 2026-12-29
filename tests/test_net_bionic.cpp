// SPDX-License-Identifier: Apache-2.0
// Tests AArch64 setjmp/longjmp/sigsetjmp unwinding, EPOLLET/EPOLLRDHUP readiness,
// 3-mode network boundaries (Direct/Proxy/SkipLobby), loopback 26600, and /ca.crt fetch.
#include "test_harness.hpp"
#include "test_net_safaia_cases.hpp"
#include "test_net_tracy_cases.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/lobby_mock_bridge.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

#ifdef _WIN32
using TestSock = SOCKET;
constexpr TestSock kBadTestSock = INVALID_SOCKET;
void CloseTestSock(TestSock s) { if (s != INVALID_SOCKET) ::closesocket(s); }
void InitTestWsa() { WSADATA wsa{}; EXPECT(::WSAStartup(MAKEWORD(2, 2), &wsa) == 0); }
#else
using TestSock = int;
constexpr TestSock kBadTestSock = -1;
void CloseTestSock(TestSock s) { if (s >= 0) ::close(s); }
void InitTestWsa() {}
#endif

struct BionicTestEnv {
    nemc::mem::FastmemArena arena;
    nemc::thunk::ThunkTable thunks;
    nemc::GuestAddr tls_va = 0;
    nemc::GuestAddr scratch = 0;

    explicit BionicTestEnv(std::uint64_t tid) : thunks(arena) {
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok() && thunks.Initialize().ok());
        nemc::thunk::RegisterBionicShims(thunks);
        EXPECT(thunks.Seal().ok());
        auto tls = nemc::thunk::AllocateBionicTls(arena, tid);
        auto sc = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(tls.ok() && sc.ok());
        tls_va = tls.value().tpidr_el0;
        scratch = sc.value();
    }

    std::uint64_t Call(const char* sym, std::uint64_t x0 = 0, std::uint64_t x1 = 0,
                       std::uint64_t x2 = 0, std::uint64_t x3 = 0,
                       std::uint64_t x4 = 0, std::uint64_t x5 = 0, std::uint64_t x6 = 0) {
        const nemc::GuestAddr stub = thunks.FindStubAddr(sym);
        EXPECT(stub != 0);
        std::uint32_t insn = 0;
        EXPECT(arena.ReadBytes(stub, &insn, 4));
        nemc::thunk::GuestCpuState st{};
        st.tpidr_el0 = tls_va; st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3;
        st.x[4] = x4; st.x[5] = x5; st.x[6] = x6;
        EXPECT(thunks.Dispatch(DecodeStubThunkId(insn), st));
        return st.x[0];
    }

    int Errno() {
        int err = 0;
        EXPECT(arena.ReadBytes(tls_va + nemc::thunk::kTlsSlotErrnoOffset, &err, sizeof(err)));
        return err;
    }
};

void TestSetjmpLongjmpAArch64() {
    BionicTestEnv te(4001);
    const nemc::GuestAddr sj_va = te.thunks.FindStubAddr("setjmp");
    const nemc::GuestAddr ssj_va = te.thunks.FindStubAddr("sigsetjmp");
    const nemc::GuestAddr lj_va = te.thunks.FindStubAddr("longjmp");
    const nemc::GuestAddr slj_va = te.thunks.FindStubAddr("siglongjmp");
    EXPECT(sj_va != 0 && ssj_va != 0 && lj_va != 0 && slj_va == lj_va);
    EXPECT(te.thunks.FindStubAddr("_setjmp") == sj_va && te.thunks.FindStubAddr("_longjmp") == lj_va);

#ifdef NEMC_HAS_DYNARMIC
    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.call_timeout_ms = 2000;
    EXPECT(cpu->Initialize(te.arena, te.thunks, cfg).ok());

    auto stack = te.arena.AllocateRegion(nemc::kPageSize64K, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto code = te.arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(stack.ok() && code.ok());
    const nemc::GuestAddr sp = nemc::AlignDown(stack.value() + nemc::kPageSize64K - 64ULL, 16ULL);

    // outer(env=x0, jmp_val=x1, out_ok=x2, setjmp_fn=x3, longjmp_fn=x4, savesigs=x5).
    // Loads sentinels into x19/x20/d8/d15 and captures sp in x28; invokes setjmp/sigsetjmp;
    // enters nested stack frame clobbering x19/x20/d8/d15 + sp, calls longjmp, verifies restoration.
    std::vector<std::uint32_t> insns = {
        0xA9BF7BFDU, 0xA9BF53F3U, 0xA9BF5BF5U, 0xA9BF63F7U, 0xA9BF73FBU, // 0..4: prologue stp
        0xAA0003F5U, 0xAA0103F6U, 0xAA0203F7U, 0xAA0403F8U,              // 5..8: x21..x24 args
        0xD2824693U, 0xD28A7554U, 0x9E670268U, 0x9E67028FU, 0x910003FCU, // 9..13: x19/x20/d8/d15/x28(sp)
        0xAA0503E1U, 0xD63F0060U,                                        // 14..15: mov x1,x5; blr x3 (setjmp)
        0xB5000000U | ((12U & 0x7FFFFU) << 5),                           // 16: cbnz x0, idx 28 (after_longjmp)
        0xD10083FFU, 0xD29BD5B3U, 0xD29BD5B4U, 0x9E670268U, 0x9E67028FU, // 17..21: sub sp,#32 + clobber
        0xAA1503E0U, 0xAA1603E1U, 0xD63F0300U,                           // 22..24: mov x0/x1; blr x24 (longjmp)
        0xD28175A0U, 0x910083FFU, 0x14000000U | (19U & 0x03FFFFFFU),     // 25..27: unreachable guard -> idx 46
        // after_longjmp (idx 28): verify sp, x19, x20, d8, d15 match pre-setjmp sentinels.
        0xD280001BU, 0x910003E9U, 0xEB1C013FU, 0x54000001U | ((14U & 0x7FFFFU) << 5), // 28..31: cmp sp,x28
        0xD2824689U, 0xEB09027FU, 0x54000001U | ((11U & 0x7FFFFU) << 5),              // 32..34: cmp x19,#0x1234
        0xD28A754AU, 0xEB0A029FU, 0x54000001U | ((8U & 0x7FFFFU) << 5),               // 35..37: cmp x20,#0x53AA
        0x9E66010BU, 0xEB09017FU, 0x54000001U | ((5U & 0x7FFFFU) << 5),               // 38..40: cmp d8,x9
        0x9E6601ECU, 0xEB0A019FU, 0x54000001U | ((2U & 0x7FFFFU) << 5),               // 41..43: cmp d15,x10
        0xD280003BU,                                                                   // 44: movz x27, #1
        0xF90002FBU,                                                                   // 45: str x27, [x23]
        0xA8C173FBU, 0xA8C163F7U, 0xA8C15BF5U, 0xA8C153F3U, 0xA8C17BFDU, 0xD65F03C0U,  // 46..51: epilogue + ret
    };
    EXPECT(te.arena.WriteBytes(code.value(), insns.data(), insns.size() * sizeof(std::uint32_t)));
    EXPECT(te.arena.Protect(code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());

    const nemc::GuestAddr env_va = te.scratch;
    const nemc::GuestAddr ok_va = te.scratch + 0x200ULL;
    const std::uint64_t zero = 0;
    std::uint64_t ok_flag = 0, sigflag = 0;

    // 1. setjmp -> nested clobber -> longjmp(env, 42) returns 42 with all regs & sp restored.
    EXPECT(te.arena.WriteBytes(ok_va, &zero, 8));
    auto r42 = cpu->CallGuestFunction(code.value(), sp, te.tls_va, env_va, 42ULL, ok_va, sj_va, lj_va, 0ULL);
    EXPECT(r42.ok() && r42.value() == 42ULL && te.arena.ReadBytes(ok_va, &ok_flag, 8) && ok_flag == 1ULL);

    // 2. setjmp -> longjmp(env, 0) MUST return 1.
    EXPECT(te.arena.WriteBytes(ok_va, &zero, 8));
    auto r0 = cpu->CallGuestFunction(code.value(), sp, te.tls_va, env_va, 0ULL, ok_va, sj_va, lj_va, 0ULL);
    ok_flag = 0;
    EXPECT(r0.ok() && r0.value() == 1ULL && te.arena.ReadBytes(ok_va, &ok_flag, 8) && ok_flag == 1ULL);

    // 3. sigsetjmp(env, 1) stores sigflag=1 at jmp_buf[0] and siglongjmp(env, 7) returns 7.
    EXPECT(te.arena.WriteBytes(ok_va, &zero, 8));
    auto r7 = cpu->CallGuestFunction(code.value(), sp, te.tls_va, env_va, 7ULL, ok_va, ssj_va, slj_va, 1ULL);
    ok_flag = 0;
    EXPECT(r7.ok() && r7.value() == 7ULL && te.arena.ReadBytes(ok_va, &ok_flag, 8) && ok_flag == 1ULL &&
           te.arena.ReadBytes(env_va, &sigflag, 8) && sigflag == 1ULL);
#endif
}

void TestEpollEtAndRdhup() {
    BionicTestEnv te(4002);
    const nemc::GuestAddr buf = te.scratch;
    struct EpEv { std::uint32_t events; std::uint32_t pad; std::uint64_t data; };

    EXPECT(te.Call("socketpair", 1, 1 | 0x800, 0, buf) == 0ULL);
    std::int32_t sv[2]{-1, -1};
    EXPECT(te.arena.ReadBytes(buf, sv, sizeof(sv)) && sv[0] >= 0 && sv[1] >= 0);
    const int epfd = static_cast<int>(te.Call("epoll_create1", 0));
    EXPECT(epfd >= 0);

    constexpr std::uint32_t kEtMask = 0x0001U | 0x0004U | 0x2000U | (1U << 31); // IN|OUT|RDHUP|EPOLLET
    const EpEv add_ev{kEtMask, 0U, 0x11223344ULL};
    EXPECT(te.arena.WriteBytes(buf + 0x40, &add_ev, sizeof(add_ev)));
    EXPECT(te.Call("epoll_ctl", static_cast<std::uint64_t>(epfd), 1, static_cast<std::uint64_t>(sv[0]), buf + 0x40) == 0ULL);

    // 1. Initial EPOLLET poll delivers EPOLLOUT once; 2nd poll MUST NOT busy-wake.
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 50) == 1ULL);
    EpEv got{};
    EXPECT(te.arena.ReadBytes(buf + 0x80, &got, sizeof(got)) && (got.events & 4U) != 0U && got.data == 0x11223344ULL);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 15) == 0ULL);

    // 2. Peer writes -> EPOLLIN fires once, stays quiet until drained to EAGAIN, then fires again on new write.
    EXPECT(te.arena.WriteBytes(buf + 0x100, "PING", 4));
    EXPECT(static_cast<std::int64_t>(te.Call("send", static_cast<std::uint64_t>(sv[1]), buf + 0x100, 4, 0)) == 4LL);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 50) == 1ULL);
    EXPECT(te.arena.ReadBytes(buf + 0x80, &got, sizeof(got)) && (got.events & 1U) != 0U);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 15) == 0ULL);
    EXPECT(static_cast<std::int64_t>(te.Call("recv", static_cast<std::uint64_t>(sv[0]), buf + 0x120, 16, 0)) == 4LL);
    EXPECT(static_cast<std::int64_t>(te.Call("recv", static_cast<std::uint64_t>(sv[0]), buf + 0x120, 16, 0)) == -1LL && te.Errno() == 11);
    EXPECT(static_cast<std::int64_t>(te.Call("send", static_cast<std::uint64_t>(sv[1]), buf + 0x100, 4, 0)) == 4LL);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 50) == 1ULL);
    EXPECT(static_cast<std::int64_t>(te.Call("recv", static_cast<std::uint64_t>(sv[0]), buf + 0x120, 16, 0)) == 4LL);
    EXPECT(static_cast<std::int64_t>(te.Call("recv", static_cast<std::uint64_t>(sv[0]), buf + 0x120, 16, 0)) == -1LL);

    // 3. Peer half-close -> EPOLLRDHUP (0x2000) fires cleanly.
    EXPECT(te.Call("shutdown", static_cast<std::uint64_t>(sv[1]), 1) == 0ULL);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 100) == 1ULL);
    EXPECT(te.arena.ReadBytes(buf + 0x80, &got, sizeof(got)) && (got.events & 0x2000U) != 0U);

    // 4. Disjoint pipe() + eventfd() FDs with independent EPOLLET edge state.
    EXPECT(te.Call("pipe2", buf + 0x160, 0x800) == 0ULL);
    std::int32_t pfd[2]{-1, -1};
    EXPECT(te.arena.ReadBytes(buf + 0x160, pfd, sizeof(pfd)) && pfd[0] >= 0 && pfd[1] >= 0);
    const int efd = static_cast<int>(te.Call("eventfd", 0, 0x800));
    EXPECT(efd >= 0 && efd != pfd[0] && efd != pfd[1]);
    const EpEv efd_ev{1U | (1U << 31), 0U, 0x5566ULL}, pipe_ev{1U | (1U << 31), 0U, 0x7788ULL};
    const std::uint64_t one = 1ULL;
    EXPECT(te.arena.WriteBytes(buf + 0x40, &efd_ev, sizeof(efd_ev)) && te.arena.WriteBytes(buf + 0x60, &pipe_ev, sizeof(pipe_ev)) &&
           te.arena.WriteBytes(buf + 0x140, &one, 8));
    EXPECT(te.Call("epoll_ctl", static_cast<std::uint64_t>(epfd), 1, static_cast<std::uint64_t>(efd), buf + 0x40) == 0ULL);
    EXPECT(te.Call("epoll_ctl", static_cast<std::uint64_t>(epfd), 1, static_cast<std::uint64_t>(pfd[0]), buf + 0x60) == 0ULL);
    EXPECT(te.Call("write", static_cast<std::uint64_t>(efd), buf + 0x140, 8) == 8ULL);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 50) == 1ULL);
    EXPECT(te.arena.ReadBytes(buf + 0x80, &got, sizeof(got)) && got.data == 0x5566ULL);
    // Writing pipe wakes ONLY pipe (not already-delivered eventfd!), and closing pipe leaves eventfd intact.
    EXPECT(te.Call("write", static_cast<std::uint64_t>(pfd[1]), buf + 0x100, 4) == 4ULL);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 50) == 1ULL);
    EXPECT(te.arena.ReadBytes(buf + 0x80, &got, sizeof(got)) && got.data == 0x7788ULL);
    EXPECT(te.Call("close", static_cast<std::uint64_t>(pfd[0])) == 0ULL && te.Call("close", static_cast<std::uint64_t>(pfd[1])) == 0ULL);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 15) == 0ULL);
    EXPECT(te.Call("read", static_cast<std::uint64_t>(efd), buf + 0x140, 8) == 8ULL);
    EXPECT(te.Call("write", static_cast<std::uint64_t>(efd), buf + 0x140, 8) == 8ULL);
    EXPECT(te.Call("epoll_wait", static_cast<std::uint64_t>(epfd), buf + 0x80, 4, 50) == 1ULL);

    for (int fd : {sv[0], sv[1], efd, epfd}) (void)te.Call("close", static_cast<std::uint64_t>(fd));
}

void TestThreeModeNetPolicyAndCaCertAutoFetch() {
    EXPECT(nemc::ParseLaunchMode("").value() == nemc::LaunchMode::Direct);
    EXPECT(nemc::ParseLaunchMode("direct").value() == nemc::LaunchMode::Direct);
    EXPECT(!nemc::ParseLaunchMode("official").ok());
    EXPECT(std::string(nemc::LaunchModeName(nemc::LaunchMode::Direct)) == "direct");
    EXPECT(nemc::ValidateLaunchMode(nemc::LaunchMode::Direct).ok() &&
           nemc::ValidateLaunchMode(nemc::LaunchMode::SkipLobby).ok() &&
           !nemc::ValidateLaunchMode(nemc::LaunchMode::Proxy).ok());

    InitTestWsa();
    TestSock srv = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof(addr);
    EXPECT(srv != kBadTestSock && ::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
           ::listen(srv, 8) == 0 && ::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
    const std::uint16_t port = ::ntohs(addr.sin_port);
    EXPECT(port != 0 && port != 26600);

    std::atomic<bool> stop_srv{false}, serve_bad_key{false};
    std::thread srv_thr([&]() {
        while (!stop_srv.load(std::memory_order_acquire)) {
            sockaddr_in ca{}; socklen_t cl = sizeof(ca);
            TestSock cli = ::accept(srv, reinterpret_cast<sockaddr*>(&ca), &cl);
            if (cli == kBadTestSock) break;
            char req[1024]{};
            if (const int n = ::recv(cli, req, sizeof(req) - 1, 0); n > 0) {
                const std::string rstr(req, static_cast<std::size_t>(n));
                std::string body = "DIRECT_OK";
                if (rstr.find("GET /ca.crt") == 0) {
                    const std::string bad_marker = std::string("-----BEGIN ") + "PRIVATE KEY-----\n";
                    body = serve_bad_key.load()
                        ? ("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n" + bad_marker)
                        : "-----BEGIN CERTIFICATE-----\nMIIBTESTCERT==\n-----END CERTIFICATE-----\n";
                }
                const std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
                    std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
                (void)::send(cli, resp.data(), static_cast<int>(resp.size()), 0);
            }
            CloseTestSock(cli);
        }
    });

    // TryFetchLocalMockCaCert: rejects public proxy & private keys, succeeds for public cert.
    const auto tmp_ca = std::filesystem::temp_directory_path() / "nemc_test_fetched_ca.crt";
    std::error_code ec; std::filesystem::remove(tmp_ca, ec);
    nemc::MockProxyConfig bad_pub{}; bad_pub.enabled = true; bad_pub.host = "8.8.8.8"; bad_pub.port = 18888;
    EXPECT(!nemc::runtime::TryFetchLocalMockCaCert(bad_pub, tmp_ca, 1000).ok());

    nemc::MockProxyConfig local_cfg{}; local_cfg.enabled = true; local_cfg.host = "127.0.0.1"; local_cfg.port = port;
    serve_bad_key.store(true);
    EXPECT(!nemc::runtime::TryFetchLocalMockCaCert(local_cfg, tmp_ca, 2000).ok() && !std::filesystem::exists(tmp_ca));
    serve_bad_key.store(false);
    EXPECT(nemc::runtime::TryFetchLocalMockCaCert(local_cfg, tmp_ca, 2000).ok() && std::filesystem::exists(tmp_ca));
    std::filesystem::remove(tmp_ca, ec);

    // 3-mode BionicNet boundaries.
    BionicTestEnv te(4003);
    const nemc::GuestAddr buf = te.scratch;
    const std::string port_s = std::to_string(port);
    EXPECT(te.arena.WriteBytes(buf, "127.0.0.1", 10) && te.arena.WriteBytes(buf + 32, port_s.c_str(), port_s.size() + 1));

    // Mode A: SkipLobby (default) -> strictly offline Fail-Closed.
    EXPECT(static_cast<std::int64_t>(te.Call("getaddrinfo", buf, buf + 32, 0, buf + 64)) == -2LL);
    EXPECT(static_cast<std::int64_t>(te.Call("socket", 2, 1, 6)) == -1LL && te.Errno() == 97);

    // Mode B: Proxy -> blocks public IPs (EACCES=13), allows loopback 26600 (MCSSafaia).
    nemc::MockProxyConfig mock_cfg{}; mock_cfg.enabled = true; mock_cfg.host = "127.0.0.1"; mock_cfg.port = 18888;
    nemc::thunk::SetBionicMockProxyConfig(te.thunks, mock_cfg);
    const int lfd = static_cast<int>(te.Call("socket", 2, 1, 6));
    EXPECT(lfd >= 500);
    std::uint8_t sa_pub[16]{}; sa_pub[0] = 2; sa_pub[2] = 0x01; sa_pub[3] = 0xBB; sa_pub[4] = 8; sa_pub[5] = 8; sa_pub[6] = 8; sa_pub[7] = 8;
    EXPECT(te.arena.WriteBytes(buf + 128, sa_pub, sizeof(sa_pub)));
    EXPECT(static_cast<std::int64_t>(te.Call("connect", static_cast<std::uint64_t>(lfd), buf + 128, 16)) == -1LL && te.Errno() == 13);
    std::uint8_t sa_saf[16]{}; sa_saf[0] = 2; sa_saf[2] = static_cast<std::uint8_t>(26600 >> 8);
    sa_saf[3] = static_cast<std::uint8_t>(26600 & 0xFF); sa_saf[4] = 127; sa_saf[7] = 1;
    EXPECT(te.arena.WriteBytes(buf + 128, sa_saf, sizeof(sa_saf)));
    const auto saf_rc = static_cast<std::int64_t>(te.Call("connect", static_cast<std::uint64_t>(lfd), buf + 128, 16));
    EXPECT(saf_rc == 0LL || te.Errno() != 13);
    (void)te.Call("close", static_cast<std::uint64_t>(lfd));

    // Mode C: Direct -> OS DNS + direct TCP connect + direct WinHTTP (zero auth spoofing).
    nemc::thunk::SetBionicNetMode(te.thunks, nemc::LaunchMode::Direct);
    EXPECT(te.Call("getaddrinfo", buf, buf + 32, 0, buf + 64) == 0ULL);
    nemc::GuestAddr ai_va = 0, sa_va = 0;
    EXPECT(te.arena.ReadBytes(buf + 64, &ai_va, 8) && te.arena.ReadBytes(ai_va + 32ULL, &sa_va, 8) && sa_va != 0);
    const int dfd = static_cast<int>(te.Call("socket", 2, 1, 6));
    EXPECT(dfd >= 500 && te.Call("connect", static_cast<std::uint64_t>(dfd), sa_va, 16) == 0ULL);
    (void)te.Call("close", static_cast<std::uint64_t>(dfd));
    (void)te.Call("freeaddrinfo", ai_va);

    auto direct_bridge = nemc::runtime::LobbyMockBridge::CreateDirect(
        nemc::DeviceProfile::DeriveDeterministic("direct-test"), nullptr, 3000);
    EXPECT(direct_bridge->Name() == "direct" && !direct_bridge->PerformGuestLogin().ok());
#ifdef _WIN32
    nemc::jni::HttpRequestSpec hreq{};
    hreq.method = "GET";
    hreq.url = "http://127.0.0.1:" + port_s + "/ping";
    auto hres = direct_bridge->ExecuteHttpRequest(hreq);
    EXPECT(hres.ok() && hres.value().status_code == 200);
    const std::string hbody(reinterpret_cast<const char*>(hres.value().body.data()), hres.value().body.size());
    EXPECT(hbody == "DIRECT_OK");
#endif

    stop_srv.store(true, std::memory_order_release);
    CloseTestSock(srv);
    if (srv_thr.joinable()) srv_thr.join();
}

void TestFailClosedSpinBackoffAndInstantLocalhost() {
    // 1. Localhost/Safaia resolution stays instant (0 backoff across 20 rapid calls).
    {
        BionicTestEnv te(4010);
        nemc::thunk::SetBionicSafaiaTarget(te.thunks, "127.0.0.1", 26600, true, false);
        const nemc::GuestAddr buf = te.scratch;
        EXPECT(te.arena.WriteBytes(buf, "127.0.0.1", 10) && te.arena.WriteBytes(buf + 32, "26600", 6));
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 20; ++i) {
            EXPECT(te.Call("getaddrinfo", buf, buf + 32, 0, buf + 64) == 0ULL);
            nemc::GuestAddr ai_va = 0;
            EXPECT(te.arena.ReadBytes(buf + 64, &ai_va, 8) && ai_va != 0);
            (void)te.Call("freeaddrinfo", ai_va);
        }
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        EXPECT(ms < 40);
    }

    // 2. Repeated fail-closed external connect() retries are bounded (no tight spin) and abort on shutdown.
    {
        BionicTestEnv te(4011);
        nemc::MockProxyConfig mock_cfg{};
        mock_cfg.enabled = true; mock_cfg.host = "127.0.0.1"; mock_cfg.port = 18888;
        nemc::thunk::SetBionicMockProxyConfig(te.thunks, mock_cfg);
        const int fd = static_cast<int>(te.Call("socket", 2, 1, 6));
        EXPECT(fd >= 500);
        std::uint8_t sa_pub[16]{};
        sa_pub[0] = 2; sa_pub[2] = 0x01; sa_pub[3] = 0xBB;
        sa_pub[4] = 8; sa_pub[5] = 8; sa_pub[6] = 8; sa_pub[7] = 8;
        EXPECT(te.arena.WriteBytes(te.scratch, sa_pub, sizeof(sa_pub)));
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 10; ++i) {
            EXPECT(static_cast<std::int64_t>(te.Call("connect", static_cast<std::uint64_t>(fd), te.scratch, 16)) == -1LL);
            EXPECT(te.Errno() == 13);
        }
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        EXPECT(ms >= 60 && ms < 800);
        (void)te.Call("close", static_cast<std::uint64_t>(fd));
    }

    // 3. Shutdown immediately interrupts an in-flight fail-closed DNS spin loop (< 50 ms).
    {
        BionicTestEnv te(4012);
        EXPECT(te.arena.WriteBytes(te.scratch, "g79.update.netease.com", 23) &&
               te.arena.WriteBytes(te.scratch + 32, "443", 4));
        std::atomic<bool> stop_loop{false}, warmed{false};
        std::thread spinner([&]() {
            for (int i = 0; !stop_loop.load(std::memory_order_acquire) && i < 200; ++i) {
                if (i == 6) warmed.store(true, std::memory_order_release);
                (void)te.Call("getaddrinfo", te.scratch, te.scratch + 32, 0, te.scratch + 64);
            }
        });
        while (!warmed.load(std::memory_order_acquire)) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        const auto wake_t0 = std::chrono::steady_clock::now();
        stop_loop.store(true, std::memory_order_release);
        nemc::thunk::WakeAllBionicSync(te.thunks);
        spinner.join();
        const auto wake_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - wake_t0).count();
        EXPECT(wake_ms < 50);
    }

    // 4. Adaptive sched_yield keeps short bursts instant (< 10 ms) while throttling tight spin loops.
    {
        BionicTestEnv te(4013);
        const auto burst_t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 16; ++i) EXPECT(te.Call("sched_yield") == 0ULL);
        EXPECT(std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - burst_t0).count() < 15);
        const auto spin_t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 84; ++i) EXPECT(te.Call("sched_yield") == 0ULL);
        EXPECT(std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - spin_t0).count() >= 8);
    }
}

} // namespace

void RunNetBionicTests() {
    TestSetjmpLongjmpAArch64();
    TestEpollEtAndRdhup();
    TestThreeModeNetPolicyAndCaCertAutoFetch();
    TestFailClosedSpinBackoffAndInstantLocalhost();
    nemc_test_net::TestGetNameInfoInetNtoaGaiStrerror<BionicTestEnv>();
    nemc_test_net::TestRunnerHostnameAndLoopbackListenAccept<BionicTestEnv>();
    nemc_test_net::TestUdpSendtoRecvfromAndSkipLobbySafaiaIsolation<BionicTestEnv>();
    nemc_test_net::TestVirtualCaPathsAndDirectBridgePolish<BionicTestEnv>();
    nemc_test_net::TestTracyEnvAndSocketPolicy<BionicTestEnv>();
}
