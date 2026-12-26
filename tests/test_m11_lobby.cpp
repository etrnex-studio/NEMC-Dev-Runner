// SPDX-License-Identifier: Apache-2.0
// Tests M11 libHttpClient.Android.so JNI bridge (request/response/nativeRead/nativeWrite),
// ThreadGroup.getParent null termination, getSdkUid, and loopback socketpair POSIX shim.
#include "test_harness.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/guest_callback.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/lobby_mock_bridge.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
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

nemc::thunk::GuestCpuState CallJni(nemc::mem::FastmemArena& arena, nemc::thunk::ThunkTable& thunks,
                                   nemc::GuestAddr env, std::size_t slot, std::uint64_t a1 = 0,
                                   std::uint64_t a2 = 0, std::uint64_t a3 = 0, std::uint64_t a4 = 0,
                                   std::uint64_t a5 = 0, std::uint64_t a6 = 0) {
    nemc::GuestAddr vtable = 0, fn = 0;
    EXPECT(arena.ReadBytes(env, &vtable, 8) && arena.ReadBytes(vtable + slot * 8ULL, &fn, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn, &insn, 4));
    nemc::thunk::GuestCpuState st{};
    st.x[0] = env; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3; st.x[4] = a4; st.x[5] = a5; st.x[6] = a6;
    EXPECT(thunks.Dispatch(DecodeStubThunkId(insn), st));
    return st;
}

void TestHttpClientJniBridgeAndLobbyHelpers() {
#ifdef _WIN32
    WSADATA wsa{};
    EXPECT(::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    using SockFd = SOCKET;
    constexpr SockFd kBadSock = INVALID_SOCKET;
    auto close_s = [](SockFd s) { if (s != INVALID_SOCKET) ::closesocket(s); };
#else
    using SockFd = int;
    constexpr SockFd kBadSock = -1;
    auto close_s = [](SockFd s) { if (s >= 0) ::close(s); };
#endif
    SockFd srv = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    EXPECT(srv != kBadSock);
    sockaddr_in addr{};
    addr.sin_family = AF_INET; addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK); addr.sin_port = 0;
    EXPECT(::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 && ::listen(srv, 8) == 0);
    socklen_t alen = sizeof(addr);
    EXPECT(::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
    const std::uint16_t port = ::ntohs(addr.sin_port);
    EXPECT(port != 0);

    std::atomic<bool> stop_srv{false};
    std::string received_req;
    std::thread srv_thread([&]() {
        while (!stop_srv.load(std::memory_order_acquire)) {
            sockaddr_in cli_addr{}; socklen_t clen = sizeof(cli_addr);
            SockFd cli = ::accept(srv, reinterpret_cast<sockaddr*>(&cli_addr), &clen);
            if (cli == kBadSock) break;
            char buf[2048]{};
            const int n = ::recv(cli, buf, sizeof(buf) - 1, 0);
            if (n > 0) {
                received_req.assign(buf, static_cast<std::size_t>(n));
                const std::string body = "{\"CoreServerUrl\":\"http://127.0.0.1\"}";
                const std::string resp =
                    "HTTP/1.1 200 OK\r\nX-Mock-Hdr: lobby-ok\r\nContent-Type: application/json\r\nContent-Length: " +
                    std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
                (void)::send(cli, resp.data(), static_cast<int>(resp.size()), 0);
            }
            close_s(cli);
        }
    });

    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    const auto dp = nemc::DeviceProfile::DeriveDeterministic("http-jni-test");
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.device_profile = dp}).ok() && thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr env = jvm.jni_env_ptr();

    auto mid = [&](std::uint64_t cls, const char* nm, const char* sig) {
        EXPECT(arena.WriteBytes(scratch.value(), nm, std::strlen(nm) + 1) &&
               arena.WriteBytes(scratch.value() + 64, sig, std::strlen(sig) + 1));
        return CallJni(arena, thunks, env, 33, cls, scratch.value(), scratch.value() + 64).x[0];
    };

    // ThreadGroup.getParent() must return null (0) to prevent infinite parent walks.
    const std::uint64_t tg_cls = jvm.FindOrCreateClass("java/lang/ThreadGroup");
    const std::uint64_t tg_obj = jvm.CreateObject("java/lang/ThreadGroup");
    EXPECT(CallJni(arena, thunks, env, 34, tg_obj, mid(tg_cls, "getParent", "()Ljava/lang/ThreadGroup;")).x[0] == 0);

    constexpr nemc::GuestAddr kReadFn = 0x22001000ULL, kWriteFn = 0x22002000ULL;
    constexpr nemc::GuestAddr kOkFn = 0x22003000ULL, kFailFn = 0x22004000ULL, kNetMonFn = 0x22005000ULL;
    jvm.SetLobbyNativeCallbacks({
        .http_on_request_completed = kOkFn,
        .http_on_request_failed = kFailFn,
        .http_native_read = kReadFn,
        .http_native_write = kWriteFn,
        .network_monitor_update_status = kNetMonFn,
    });

    // getSdkUid(), getAimInfo(), SAUTH_JSON, and NetworkMonitor WiFi tick action.
    jvm.ApplyLobbySession({.entity_id = "12345", .mpay_token = "tok_123", .sdkuid = "sdk_12345",
                           .unisdk_login_json = "eyJ1aWQiOiIxMjM0NSJ9", .login_succeeded = true});
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    const std::uint64_t uid_h = CallJni(arena, thunks, env, 34, act, mid(act_cls, "getSdkUid", "()Ljava/lang/String;")).x[0];
    const std::uint64_t aim_h = CallJni(arena, thunks, env, 34, act, mid(act_cls, "getAimInfo", "()Ljava/lang/String;")).x[0];
    const std::string sauth = jvm.GetUnisdkProp("SAUTH_JSON");
    EXPECT(jvm.ReadStringHandle(uid_h) == "sdk_12345" &&
           jvm.GetUnisdkProp("UID") == "sdk_12345" && jvm.GetUnisdkProp("UIN") == "sdk_12345" &&
           jvm.GetUnisdkProp("REAL_NAME_VERIFIED") == "2" &&
           jvm.GetUnisdkProp("SAUTH_STR").find("sdk_12345@ad.") != std::string::npos &&
           jvm.ReadStringHandle(aim_h).find("\"aim\":\"127.0.0.1\"") != std::string::npos &&
           !sauth.empty() && sauth.front() == '{' &&
           sauth.find("\"aim_info\"") != std::string::npos &&
           sauth.find("\"sdkuid\":\"sdk_12345\"") != std::string::npos);
    EXPECT(jvm.ReadStringHandle(CallJni(arena, thunks, env, 34, act, mid(act_cls, "GetAuthTypeName", "()Ljava/lang/String;")).x[0]) == "guest");
    const std::uint64_t feat_s = jvm.CreateString("MODE_HAS_GUEST");
    EXPECT(CallJni(arena, thunks, env, 37, act, mid(act_cls, "hasFeature", "(Ljava/lang/String;)Z"), feat_s).x[0] == 1ULL);
    const std::uint64_t mem_obj = CallJni(arena, thunks, env, 34, act, mid(act_cls, "getMemoryInfo", "()Landroid/app/ActivityManager$MemoryInfo;")).x[0];
    const std::uint64_t mi_cls = jvm.FindOrCreateClass("android/app/ActivityManager$MemoryInfo");
    EXPECT(arena.WriteBytes(scratch.value(), "totalMem", 9) && arena.WriteBytes(scratch.value() + 64, "J", 2));
    const std::uint64_t tm_fid = CallJni(arena, thunks, env, 94, mi_cls, scratch.value(), scratch.value() + 64).x[0];
    EXPECT(CallJni(arena, thunks, env, 101, mem_obj, tm_fid).x[0] == dp.total_memory_bytes);

    const std::uint64_t req_cls = jvm.FindOrCreateClass("com/xbox/httpclient/HttpClientRequest");
    const std::uint64_t resp_cls = jvm.FindOrCreateClass("com/xbox/httpclient/HttpClientResponse");
    const auto m_code = mid(resp_cls, "getResponseCode", "()I");
    const auto m_nhdr = mid(resp_cls, "getNumHeaders", "()I");
    const auto m_hname = mid(resp_cls, "getHeaderNameAtIndex", "(I)Ljava/lang/String;");
    const auto m_hval = mid(resp_cls, "getHeaderValueAtIndex", "(I)Ljava/lang/String;");
    const auto m_body = mid(resp_cls, "getResponseBodyBytes", "()V");

    struct HttpCallbackHarness final : public nemc::IGuestCallbackInvoker {
        HttpCallbackHarness(nemc::mem::FastmemArena& a, nemc::thunk::ThunkTable& t, nemc::jni::FakeJvm& j,
                            nemc::GuestAddr e, std::uint64_t mc, std::uint64_t mn, std::uint64_t mh,
                            std::uint64_t mv, std::uint64_t mb)
            : arena(a), thunks(t), jvm(j), env(e), m_code(mc), m_nhdr(mn), m_hname(mh), m_hval(mv), m_body(mb) {}
        nemc::mem::FastmemArena& arena;
        nemc::thunk::ThunkTable& thunks;
        nemc::jni::FakeJvm& jvm;
        nemc::GuestAddr env;
        std::uint64_t m_code, m_nhdr, m_hname, m_hval, m_body;
        int got_status = 0;
        std::string got_hdr;
        std::string got_body;
        bool ok_called = false;
        bool fail_called = false;
        bool net_mon_called = false;
        std::array<std::uint64_t, 3> net_mon_args{};

        nemc::Result<std::uint64_t> InvokeGuestCallback(
            nemc::GuestAddr pc, std::uint64_t x0, std::uint64_t x1, std::uint64_t x2,
            std::uint64_t x3, std::uint64_t x4, std::uint64_t x5) override {
            return InvokeGuestCallbackEx(pc, {x0, x1, x2, x3, x4, x5, 0, 0});
        }
        nemc::Result<std::uint64_t> InvokeGuestCallbackEx(
            nemc::GuestAddr pc, const std::array<std::uint64_t, 8>& a) override {
            if (pc == kReadFn) {
                const char* payload = "{\"ping\":1}";
                const std::size_t n = std::strlen(payload);
                const nemc::GuestAddr ptr = CallJni(arena, thunks, env, 184, a[4], 0).x[0]; // GetByteArrayElements
                EXPECT(ptr != 0 && arena.WriteBytes(ptr, payload, n));
                return nemc::Result<std::uint64_t>::Ok(n);
            }
            if (pc == kWriteFn) {
                const nemc::GuestAddr ptr = CallJni(arena, thunks, env, 184, a[3], 0).x[0];
                const auto len = static_cast<std::size_t>(a[5]);
                std::string chunk(len, '\0');
                EXPECT(ptr != 0 && arena.ReadBytes(ptr, chunk.data(), len));
                got_body += chunk;
                return nemc::Result<std::uint64_t>::Ok(0);
            }
            if (pc == kOkFn) {
                ok_called = true;
                const std::uint64_t resp_obj = a[3];
                got_status = static_cast<int>(CallJni(arena, thunks, env, 49, resp_obj, m_code).x[0]);
                const std::uint64_t nh = CallJni(arena, thunks, env, 49, resp_obj, m_nhdr).x[0];
                for (std::uint64_t i = 0; i < nh; ++i) {
                    const auto kh = CallJni(arena, thunks, env, 34, resp_obj, m_hname, i).x[0];
                    const auto vh = CallJni(arena, thunks, env, 34, resp_obj, m_hval, i).x[0];
                    if (jvm.ReadStringHandle(kh) == "X-Mock-Hdr") got_hdr = jvm.ReadStringHandle(vh);
                }
                (void)CallJni(arena, thunks, env, 61, resp_obj, m_body);
                return nemc::Result<std::uint64_t>::Ok(0);
            }
            if (pc == kFailFn) {
                fail_called = true;
                return nemc::Result<std::uint64_t>::Ok(0);
            }
            if (pc == kNetMonFn) {
                net_mon_called = true;
                net_mon_args = {a[2], a[3], a[4]};
                return nemc::Result<std::uint64_t>::Ok(0);
            }
            return nemc::Result<std::uint64_t>::Ok(0);
        }
    } harness{arena, thunks, jvm, env, m_code, m_nhdr, m_hname, m_hval, m_body};
    thunks.SetCallbackInvoker(&harness);
    (void)CallJni(arena, thunks, env, 61, act, mid(act_cls, "tick", "()V"));
    EXPECT(harness.net_mon_called && harness.net_mon_args[0] == 0ULL &&
           harness.net_mon_args[1] == 1ULL && harness.net_mon_args[2] == 0ULL);

    auto proxy = nemc::ParseMockProxyAddress("127.0.0.1:" + std::to_string(port));
    EXPECT(proxy.ok());
    nemc::runtime::LobbyMockBridge bridge(proxy.value(), dp, &jvm, 2000);
    jvm.SetLauncherBridge(&bridge);

    const std::uint64_t req_obj = jvm.CreateObject("com/xbox/httpclient/HttpClientRequest");
    const std::uint64_t url_s = jvm.CreateString("https://g79.update.netease.com/serverlist/adr_release.0.17.json");
    const std::uint64_t hdr_k = jvm.CreateString("X-Test-Client");
    const std::uint64_t hdr_v = jvm.CreateString("nemc");
    const std::uint64_t meth_s = jvm.CreateString("POST");
    const std::uint64_t ct_s = jvm.CreateString("application/json");
    (void)CallJni(arena, thunks, env, 61, req_obj, mid(req_cls, "setHttpUrl", "(Ljava/lang/String;)V"), url_s);
    (void)CallJni(arena, thunks, env, 61, req_obj, mid(req_cls, "setHttpHeader", "(Ljava/lang/String;Ljava/lang/String;)V"), hdr_k, hdr_v);
    (void)CallJni(arena, thunks, env, 61, req_obj, mid(req_cls, "setHttpMethodAndBody", "(Ljava/lang/String;JLjava/lang/String;J)V"), meth_s, 0x999ULL, ct_s, 10ULL);
    (void)CallJni(arena, thunks, env, 61, req_obj, mid(req_cls, "doRequestAsync", "(J)V"), 0x999ULL);

    stop_srv.store(true, std::memory_order_release);
    close_s(srv);
    if (srv_thread.joinable()) srv_thread.join();

    EXPECT(harness.ok_called && !harness.fail_called && harness.got_status == 200);
    EXPECT(harness.got_hdr == "lobby-ok" && harness.got_body.find("CoreServerUrl") != std::string::npos);
    EXPECT(received_req.find("X-Test-Client: nemc") != std::string::npos &&
           received_req.find("{\"ping\":1}") != std::string::npos);
    EXPECT(jvm.GetLobbyStats().http_requests_succeeded == 1);

    // Fail-Closed check: detaching launcher bridge must trigger OnRequestFailed.
    jvm.SetLauncherBridge(nullptr);
    (void)CallJni(arena, thunks, env, 61, req_obj, mid(req_cls, "setHttpUrl", "(Ljava/lang/String;)V"), url_s);
    (void)CallJni(arena, thunks, env, 61, req_obj, mid(req_cls, "doRequestAsync", "(J)V"), 0xAAAULL);
    EXPECT(harness.fail_called && jvm.GetLobbyStats().http_requests_failed == 1);

    // Cross-thread JNI local frame isolation & lock-free empty-frame / exception fast-paths.
    std::uint64_t worker_str = 0;
    (void)CallJni(arena, thunks, env, 19, 16); // PushLocalFrame (empty fast-path)
    std::thread worker([&]() { worker_str = jvm.CreateString("worker_url_intact"); });
    worker.join();
    EXPECT(CallJni(arena, thunks, env, 15).x[0] == 0 && CallJni(arena, thunks, env, 228).x[0] == 0);
    (void)CallJni(arena, thunks, env, 20, 0); // PopLocalFrame (lock-free fast-path)
    EXPECT(worker_str != 0 && jvm.ReadStringHandle(worker_str) == "worker_url_intact");
    (void)CallJni(arena, thunks, env, 13, 0x1234ULL); // Throw
    EXPECT(CallJni(arena, thunks, env, 15).x[0] == 0x1234ULL && CallJni(arena, thunks, env, 228).x[0] == 1ULL);
    (void)CallJni(arena, thunks, env, 17); // ExceptionClear
    EXPECT(CallJni(arena, thunks, env, 15).x[0] == 0 && CallJni(arena, thunks, env, 228).x[0] == 0);
}

void TestLoopbackSocketpairShim() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto buf = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(buf.ok());
    nemc::thunk::GuestCpuState sp{};
    sp.x[0] = 1; sp.x[1] = 1; sp.x[2] = 0; sp.x[3] = buf.value(); // AF_UNIX, SOCK_STREAM
    EXPECT(thunks.Dispatch(thunks.FindThunkId("socketpair"), sp) && sp.x[0] == 0);
    std::int32_t fds[2]{-1, -1};
    EXPECT(arena.ReadBytes(buf.value(), fds, sizeof(fds)) && fds[0] >= 0 && fds[1] >= 0 && fds[0] != fds[1]);

    const char* msg = "WAKE";
    EXPECT(arena.WriteBytes(buf.value() + 64, msg, 4));
    nemc::thunk::GuestCpuState wr{};
    wr.x[0] = static_cast<std::uint64_t>(fds[0]); wr.x[1] = buf.value() + 64; wr.x[2] = 4;
    EXPECT(thunks.Dispatch(thunks.FindThunkId("send"), wr) && wr.x[0] == 4);
    nemc::thunk::GuestCpuState rd{};
    rd.x[0] = static_cast<std::uint64_t>(fds[1]); rd.x[1] = buf.value() + 128; rd.x[2] = 4;
    EXPECT(thunks.Dispatch(thunks.FindThunkId("recv"), rd) && rd.x[0] == 4);
    char got[5]{};
    EXPECT(arena.ReadBytes(buf.value() + 128, got, 4) && std::strcmp(got, "WAKE") == 0);
    for (int fd : fds) {
        nemc::thunk::GuestCpuState cl{}; cl.x[0] = static_cast<std::uint64_t>(fd);
        EXPECT(thunks.Dispatch(thunks.FindThunkId("close"), cl));
    }

    // Verify ARM64 eventfd + epoll_create1 + epoll_ctl + epoll_wait (16-byte struct epoll_event).
    nemc::thunk::GuestCpuState efd_st{};
    efd_st.x[0] = 0; efd_st.x[1] = 0x800; // EFD_NONBLOCK
    EXPECT(thunks.Dispatch(thunks.FindThunkId("eventfd"), efd_st));
    const int efd = static_cast<int>(static_cast<std::int64_t>(efd_st.x[0]));
    EXPECT(efd >= 0);
    nemc::thunk::GuestCpuState ep_st{}; ep_st.x[0] = 0;
    EXPECT(thunks.Dispatch(thunks.FindThunkId("epoll_create1"), ep_st));
    const int epfd = static_cast<int>(static_cast<std::int64_t>(ep_st.x[0]));
    EXPECT(epfd >= 0);
    struct GuestEpollEvent { std::uint32_t events; std::uint32_t pad; std::uint64_t data; };
    static_assert(sizeof(GuestEpollEvent) == 16);
    const GuestEpollEvent reg_ev{1U /*EPOLLIN*/, 0U, 0xCAFEBABEULL};
    EXPECT(arena.WriteBytes(buf.value() + 0x100, &reg_ev, sizeof(reg_ev)));
    nemc::thunk::GuestCpuState ctl_st{};
    ctl_st.x[0] = static_cast<std::uint64_t>(epfd); ctl_st.x[1] = 1; // EPOLL_CTL_ADD
    ctl_st.x[2] = static_cast<std::uint64_t>(efd); ctl_st.x[3] = buf.value() + 0x100;
    EXPECT(thunks.Dispatch(thunks.FindThunkId("epoll_ctl"), ctl_st) && ctl_st.x[0] == 0);
    const std::uint64_t inc = 3ULL;
    EXPECT(arena.WriteBytes(buf.value() + 0x120, &inc, 8));
    nemc::thunk::GuestCpuState ew_st{};
    ew_st.x[0] = static_cast<std::uint64_t>(efd); ew_st.x[1] = buf.value() + 0x120; ew_st.x[2] = 8;
    EXPECT(thunks.Dispatch(thunks.FindThunkId("write"), ew_st) && ew_st.x[0] == 8);
    nemc::thunk::GuestCpuState wait_st{};
    wait_st.x[0] = static_cast<std::uint64_t>(epfd); wait_st.x[1] = buf.value() + 0x140;
    wait_st.x[2] = 4; wait_st.x[3] = 50;
    EXPECT(thunks.Dispatch(thunks.FindThunkId("epoll_wait"), wait_st) && wait_st.x[0] == 1);
    GuestEpollEvent got_ev{};
    EXPECT(arena.ReadBytes(buf.value() + 0x140, &got_ev, sizeof(got_ev)) &&
           (got_ev.events & 1U) != 0 && got_ev.data == 0xCAFEBABEULL);
    for (int fd : {efd, epfd}) {
        nemc::thunk::GuestCpuState cl{}; cl.x[0] = static_cast<std::uint64_t>(fd);
        EXPECT(thunks.Dispatch(thunks.FindThunkId("close"), cl));
    }
}

void TestFakeJvmLeakFixesAndFastpaths() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::jni::FakeJvm jvm(arena, thunks);
    nemc::jni::FakeJvmConfig cfg{};
    cfg.window_width = 1280;
    cfg.window_height = 720;
    cfg.cocos_enabled = true;
    EXPECT(jvm.Initialize(cfg).ok() && thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr env = jvm.jni_env_ptr();
    auto mid = [&](std::uint64_t cls, const char* name, const char* sig, bool is_static = false) {
        EXPECT(arena.WriteBytes(scratch.value(), name, std::strlen(name) + 1));
        EXPECT(arena.WriteBytes(scratch.value() + 128, sig, std::strlen(sig) + 1));
        return CallJni(arena, thunks, env, is_static ? 113 : 33, cls, scratch.value(), scratch.value() + 128).x[0];
    };

    // 1. Large (>= 64 KiB) Guest buffer MUST decommit on DeleteLocalRef and reuse VA on next equal-size alloc.
    const std::uint64_t big1 = CallJni(arena, thunks, env, 176, 65536ULL).x[0]; // NewByteArray(65536)
    EXPECT(big1 != 0);
    const nemc::GuestAddr big1_va = CallJni(arena, thunks, env, 184, big1, 0).x[0];
    EXPECT(big1_va != 0 && arena.IsCommitted(big1_va, 65536ULL));
    (void)CallJni(arena, thunks, env, 23, big1); // DeleteLocalRef
    EXPECT(!arena.IsCommitted(big1_va, 65536ULL));
    const std::uint64_t big2 = CallJni(arena, thunks, env, 176, 65536ULL).x[0];
    const nemc::GuestAddr big2_va = CallJni(arena, thunks, env, 184, big2, 0).x[0];
    EXPECT(big2_va == big1_va && arena.IsCommitted(big2_va, 65536ULL));
    (void)CallJni(arena, thunks, env, 23, big2);
    EXPECT(!arena.IsCommitted(big2_va, 65536ULL));

    // 2. AllocObject, NewDirectByteBuffer, NewObject, getSafeInsetLeftRight, KeyFactory/Signature tracked as Local.
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    const std::uint64_t obj_cls = jvm.FindOrCreateClass("java/lang/Object");
    const std::uint64_t kf_cls = jvm.FindOrCreateClass("java/security/KeyFactory");
    const std::uint64_t sig_cls = jvm.FindOrCreateClass("java/security/Signature");
    (void)jvm.FindOrCreateClass("java/nio/DirectByteBuffer");
    (void)jvm.FindOrCreateClass("android/graphics/Rect");
    const std::uint64_t m_inset = mid(act_cls, "getSafeInsetLeftRight", "()Landroid/graphics/Rect;");
    const std::uint64_t m_kf = mid(kf_cls, "getInstance", "(Ljava/lang/String;)Ljava/security/KeyFactory;", true);
    const std::uint64_t m_sig = mid(sig_cls, "getInstance", "(Ljava/lang/String;)Ljava/security/Signature;", true);
    const std::size_t live_before = jvm.LiveObjectCount();
    (void)CallJni(arena, thunks, env, 19, 16); // PushLocalFrame
    const std::uint64_t h_alloc = CallJni(arena, thunks, env, 27, obj_cls).x[0];
    const std::uint64_t h_new = CallJni(arena, thunks, env, 28, obj_cls, 0).x[0];
    const std::uint64_t h_dbb = CallJni(arena, thunks, env, 229, scratch.value(), 64ULL).x[0];
    const std::uint64_t h_rect = CallJni(arena, thunks, env, 34, act, m_inset).x[0];
    const std::uint64_t alg_s = jvm.CreateString("RSA");
    const std::uint64_t h_kf = CallJni(arena, thunks, env, 114, kf_cls, m_kf, alg_s).x[0];
    const std::uint64_t h_sg = CallJni(arena, thunks, env, 114, sig_cls, m_sig, alg_s).x[0];
    EXPECT(h_alloc && h_new && h_dbb && h_rect && h_kf && h_sg);
    for (std::uint64_t h : {h_alloc, h_new, h_dbb, h_rect, h_kf, h_sg}) {
        EXPECT(CallJni(arena, thunks, env, 232, h).x[0] == 1ULL); // JniRefKind::Local
    }
    (void)CallJni(arena, thunks, env, 20, 0); // PopLocalFrame -> must reclaim all 7 local objects
    EXPECT(jvm.LiveObjectCount() == live_before);

    // 3. Lock-free hot_mid_* fastpaths (exact signatures) + dynamic SetScreenSize + cleanup_ref on tick().
    const std::uint64_t m_w = mid(act_cls, "getScreenWidth", "()I");
    const std::uint64_t m_h = mid(act_cls, "getScreenHeight", "()I");
    const std::uint64_t m_c = mid(act_cls, "checkIsCocosEnabled", "()Z");
    const std::uint64_t m_wifi = mid(act_cls, "isOnWifi", "()Z");
    const std::uint64_t m_used = mid(act_cls, "getUsedMemory", "()J");
    const std::uint64_t m_pss = mid(act_cls, "getPSSMemory", "()J");
    const std::uint64_t m_t = mid(act_cls, "getTimeFromProcessStart", "()J");
    EXPECT(CallJni(arena, thunks, env, 49, act, m_w).x[0] == 1280ULL);
    EXPECT(CallJni(arena, thunks, env, 49, act, m_h).x[0] == 720ULL);
    jvm.SetScreenSize(1920, 1080);
    EXPECT(CallJni(arena, thunks, env, 49, act, m_w).x[0] == 1920ULL);
    EXPECT(CallJni(arena, thunks, env, 49, act, m_h).x[0] == 1080ULL);
    EXPECT(CallJni(arena, thunks, env, 37, act, m_c).x[0] == 1ULL);
    EXPECT(CallJni(arena, thunks, env, 37, act, m_wifi).x[0] == 1ULL);
    EXPECT(CallJni(arena, thunks, env, 52, act, m_used).x[0] == 512ULL * 1024 * 1024);
    EXPECT(CallJni(arena, thunks, env, 52, act, m_pss).x[0] == 512ULL * 1024 * 1024);
    EXPECT(CallJni(arena, thunks, env, 52, act, m_t).x[0] <= 3'600'000ULL);

    const std::uint64_t m_tick = mid(act_cls, "tick", "()V");
    const std::size_t live_pre_tick = jvm.LiveObjectCount();
    const std::uint64_t tmp_ref = jvm.CreateString("tick_cleanup_payload");
    EXPECT(jvm.LiveObjectCount() == live_pre_tick + 1U);
    jvm.EnqueueTickAction(nemc::jni::GuestTickAction{.label = "cleanup_test", .fn_ptr = 0, .cleanup_ref = tmp_ref});
    (void)CallJni(arena, thunks, env, 61, act, m_tick);
    EXPECT(jvm.LiveObjectCount() == live_pre_tick);
}

} // namespace

void RunM11LobbyTests() {
    TestHttpClientJniBridgeAndLobbyHelpers();
    TestLoopbackSocketpairShim();
    TestFakeJvmLeakFixesAndFastpaths();
}
