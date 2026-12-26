// SPDX-License-Identifier: Apache-2.0
// Unit tests for lobby stability: refcounted GlobalRefs, UTF-16 JNI strings,
// interruptible sleep/nanosleep, Fail-Closed local-proxy CONNECT tunnel, and CCLive/WebView stubs.
#include "test_harness.hpp"
#include "nemc/common/guest_callback.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <thread>
#include <utility>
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

nemc::thunk::GuestCpuState CallJniSlot(nemc::mem::FastmemArena& arena, nemc::thunk::ThunkTable& thunks,
                                       nemc::GuestAddr env, std::size_t slot, std::uint64_t a1 = 0,
                                       std::uint64_t a2 = 0, std::uint64_t a3 = 0, std::uint64_t a4 = 0) {
    nemc::GuestAddr vtable = 0, fn = 0;
    EXPECT(arena.ReadBytes(env, &vtable, 8) && arena.ReadBytes(vtable + slot * 8ULL, &fn, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn, &insn, 4));
    nemc::thunk::GuestCpuState st{};
    st.x[0] = env; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3; st.x[4] = a4;
    EXPECT(thunks.Dispatch(DecodeStubThunkId(insn), st));
    return st;
}

nemc::thunk::GuestCpuState CallLibc(nemc::mem::FastmemArena& arena, nemc::thunk::ThunkTable& thunks,
                                    const char* sym, nemc::GuestAddr tls, std::uint64_t x0 = 0,
                                    std::uint64_t x1 = 0, std::uint64_t x2 = 0, std::uint64_t x3 = 0) {
    const nemc::GuestAddr stub = thunks.FindStubAddr(sym);
    EXPECT(stub != 0);
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(stub, &insn, 4));
    nemc::thunk::GuestCpuState st{};
    st.tpidr_el0 = tls; st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3;
    EXPECT(thunks.Dispatch(DecodeStubThunkId(insn), st));
    return st;
}

int ReadGuestErrno(nemc::mem::FastmemArena& arena, nemc::GuestAddr tls) {
    int err = 0; EXPECT(arena.ReadBytes(tls + nemc::thunk::kTlsSlotErrnoOffset, &err, sizeof(err))); return err;
}

struct TestEnv {
    nemc::mem::FastmemArena arena;
    nemc::thunk::ThunkTable thunks;
    nemc::GuestAddr scratch = 0;
    TestEnv() : thunks(arena) {
        EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok() && thunks.Initialize().ok());
        auto sc = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
        EXPECT(sc.ok()); scratch = sc.value();
    }
};

void TestFakeJvmGlobalRefBufferLifetime() {
    TestEnv te;
    nemc::jni::FakeJvm jvm(te.arena, te.thunks);
    EXPECT(jvm.Initialize().ok() && te.thunks.Seal().ok());
    auto& arena = te.arena; auto& thunks = te.thunks;

    const nemc::GuestAddr env = jvm.jni_env_ptr();
    const std::string payload = "GlobalRefSurvivesLocalEviction_0123456789";
    const std::uint64_t local_str = jvm.CreateString(payload);
    const nemc::GuestAddr orig_u16 = CallJniSlot(arena, thunks, env, 165, local_str, 0).x[0];
    const std::uint8_t arr_bytes[8] = {0x11, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD};
    const std::uint64_t local_arr = jvm.CreateByteArray(arr_bytes, sizeof(arr_bytes));
    const std::uint64_t global_str = CallJniSlot(arena, thunks, env, 21, local_str).x[0];
    const std::uint64_t global_arr = CallJniSlot(arena, thunks, env, 21, local_arr).x[0];
    EXPECT(local_str != 0 && orig_u16 != 0 && local_arr != 0 && global_str != 0 && global_arr != 0);
    // Delete source LocalRefs and churn >2200 locals to force free-list recycling.
    (void)CallJniSlot(arena, thunks, env, 23, local_str); (void)CallJniSlot(arena, thunks, env, 23, local_arr);
    for (int i = 0; i < 2200; ++i) {
        (void)jvm.CreateString("ChurnOverwriteStringPayload_XXXXXXXXXXXXX");
        const std::uint8_t zero[8]{}; (void)jvm.CreateByteArray(zero, sizeof(zero));
    }
    const nemc::GuestAddr g_utf8 = CallJniSlot(arena, thunks, env, 169, global_str, 0).x[0];
    const nemc::GuestAddr g_u16 = CallJniSlot(arena, thunks, env, 165, global_str, 0).x[0];
    const nemc::GuestAddr g_arr = CallJniSlot(arena, thunks, env, 184, global_arr, 0).x[0];
    std::uint16_t u16_first = 0; std::uint8_t got_arr[8]{};
    EXPECT(g_utf8 != 0 && g_u16 == orig_u16 && g_arr != 0 && arena.ReadCString(g_utf8, 128) == payload);
    EXPECT(arena.ReadBytes(g_u16, &u16_first, 2) && u16_first == static_cast<std::uint16_t>('G'));
    EXPECT(arena.ReadBytes(g_arr, got_arr, sizeof(got_arr)) && std::memcmp(got_arr, arr_bytes, sizeof(arr_bytes)) == 0);
    (void)CallJniSlot(arena, thunks, env, 22, global_str); (void)CallJniSlot(arena, thunks, env, 22, global_arr);
}

void TestJniUtf16CjkAndSurrogatePairs() {
    TestEnv te;
    nemc::jni::FakeJvm jvm(te.arena, te.thunks);
    EXPECT(jvm.Initialize().ok() && te.thunks.Seal().ok());
    auto& arena = te.arena; auto& thunks = te.thunks;

    const nemc::GuestAddr env = jvm.jni_env_ptr();

    // "公告A" + U+1F3AE (gamepad emoji = surrogate pair 0xD83C, 0xDFAE)
    const std::string utf8 = "\xE5\x85\xAC\xE5\x91\x8A" "A" "\xF0\x9F\x8E\xAE";
    const std::uint16_t expected_u16[5] = {0x516CU, 0x544AU, 0x0041U, 0xD83CU, 0xDFAEU};

    const std::uint64_t jstr = jvm.CreateString(utf8);
    EXPECT(jstr != 0 && CallJniSlot(arena, thunks, env, 164, jstr).x[0] == 5ULL &&
           CallJniSlot(arena, thunks, env, 168, jstr).x[0] == utf8.size());
    const nemc::GuestAddr chars_va = CallJniSlot(arena, thunks, env, 165, jstr, 0).x[0];
    std::uint16_t got_u16[6]{};
    EXPECT(chars_va != 0 && arena.ReadBytes(chars_va, got_u16, sizeof(got_u16)) &&
           std::memcmp(got_u16, expected_u16, sizeof(expected_u16)) == 0 && got_u16[5] == 0U);
    EXPECT(arena.WriteBytes(te.scratch, expected_u16, sizeof(expected_u16)));
    const std::uint64_t rt_jstr = CallJniSlot(arena, thunks, env, 163, te.scratch, 5).x[0];
    EXPECT(rt_jstr != 0 && jvm.ReadStringHandle(rt_jstr) == utf8);
    const nemc::GuestAddr reg_va = te.scratch + 256ULL, utf_reg_va = te.scratch + 512ULL;
    (void)CallJniSlot(arena, thunks, env, 220, rt_jstr, 1, 3, reg_va);
    std::uint16_t slice_u16[3]{};
    EXPECT(arena.ReadBytes(reg_va, slice_u16, sizeof(slice_u16)) &&
           slice_u16[0] == 0x544AU && slice_u16[1] == 0x0041U && slice_u16[2] == 0xD83CU);
    (void)CallJniSlot(arena, thunks, env, 221, rt_jstr, 0, 2, utf_reg_va);
    EXPECT(arena.ReadCString(utf_reg_va, 64) == "\xE5\x85\xAC\xE5\x91\x8A");
}

void TestInterruptibleSleepAndNanosleep() {
    TestEnv te;
    nemc::thunk::RegisterBionicShims(te.thunks);
    EXPECT(te.thunks.Seal().ok());
    auto& arena = te.arena; auto& thunks = te.thunks;

    auto tls1 = nemc::thunk::AllocateBionicTls(arena, 2001);
    auto tls2 = nemc::thunk::AllocateBionicTls(arena, 2002);
    EXPECT(tls1.ok() && tls2.ok());

    // Invalid tv_nsec with INT64_MAX tv_sec must return -1 / EINVAL (22) without overflow UB.
    const std::int64_t bad_ts[2] = {std::numeric_limits<std::int64_t>::max(), 1'000'000'000LL};
    EXPECT(arena.WriteBytes(te.scratch, bad_ts, sizeof(bad_ts)));
    const auto bad_rc = CallLibc(arena, thunks, "nanosleep", tls1.value().tpidr_el0, te.scratch, 0);
    EXPECT(static_cast<std::int64_t>(bad_rc.x[0]) == -1LL && ReadGuestErrno(arena, tls1.value().tpidr_el0) == 22);

    const std::int64_t long_ts[2] = {5LL, 0LL};
    const nemc::GuestAddr req_va = te.scratch + 64ULL, rem_va = te.scratch + 128ULL;
    EXPECT(arena.WriteBytes(req_va, long_ts, sizeof(long_ts)));

    std::atomic<bool> sleep_started{false}, nano_started{false};
    std::uint64_t sleep_ret = 999;
    std::int64_t sys_nano_ret = 0;
    std::thread t_sleep([&]() {
        sleep_started.store(true, std::memory_order_release);
        sleep_ret = CallLibc(arena, thunks, "sleep", tls1.value().tpidr_el0, 5).x[0];
    });
    std::thread t_nano([&]() {
        nano_started.store(true, std::memory_order_release);
        sys_nano_ret = static_cast<std::int64_t>(
            CallLibc(arena, thunks, "syscall", tls2.value().tpidr_el0, 101, req_va, rem_va).x[0]);
    });
    while (!sleep_started.load(std::memory_order_acquire) || !nano_started.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    const auto t0 = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    nemc::thunk::WakeAllBionicSync(thunks);
    t_sleep.join();
    t_nano.join();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

    EXPECT(ms >= 50 && ms < 4000 && sleep_ret >= 1 && sleep_ret <= 5);
    EXPECT(sys_nano_ret == -1LL && ReadGuestErrno(arena, tls2.value().tpidr_el0) == 4);
    std::int64_t rem_ts[2]{};
    EXPECT(arena.ReadBytes(rem_va, rem_ts, sizeof(rem_ts)) && (rem_ts[0] > 0 || rem_ts[1] > 0));
}

void TestLocalProxyTunnelAndLoopbackBind() {
#ifdef _WIN32
    WSADATA wsa{}; EXPECT(::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    using SockFd = SOCKET; constexpr SockFd kBadSock = INVALID_SOCKET;
    auto close_s = [](SockFd s) { if (s != INVALID_SOCKET) ::closesocket(s); };
#else
    using SockFd = int; constexpr SockFd kBadSock = -1;
    auto close_s = [](SockFd s) { if (s >= 0) ::close(s); };
#endif
    SockFd srv = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof(addr);
    EXPECT(srv != kBadSock && ::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
           ::listen(srv, 4) == 0 && ::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
    const std::uint16_t proxy_port = ::ntohs(addr.sin_port);
    EXPECT(proxy_port != 0);

    std::string connect_line;
    std::thread proxy_thread([&]() {
        sockaddr_in cli_addr{}; socklen_t clen = sizeof(cli_addr);
        SockFd cli = ::accept(srv, reinterpret_cast<sockaddr*>(&cli_addr), &clen);
        if (cli == kBadSock) return;
        char buf[512]{}, req[128]{};
        if (const int n = ::recv(cli, buf, sizeof(buf) - 1, 0); n > 0) {
            connect_line.assign(buf, static_cast<std::size_t>(n));
            const char* ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
            (void)::send(cli, ok, static_cast<int>(std::strlen(ok)), 0);
            if (::recv(cli, req, sizeof(req), 0) > 0) (void)::send(cli, "NOTICE_TUNNEL_OK", 16, 0);
        }
        close_s(cli);
    });

    TestEnv te;
    nemc::thunk::RegisterBionicShims(te.thunks);
    EXPECT(te.thunks.Seal().ok());
    auto& arena = te.arena; auto& thunks = te.thunks;

    auto tls = nemc::thunk::AllocateBionicTls(arena, 2003);
    EXPECT(tls.ok());
    const nemc::GuestAddr tpidr = tls.value().tpidr_el0;
    auto call = [&](const char* sym, std::uint64_t a0 = 0, std::uint64_t a1 = 0, std::uint64_t a2 = 0, std::uint64_t a3 = 0) {
        return CallLibc(arena, thunks, sym, tpidr, a0, a1, a2, a3).x[0];
    };
    const nemc::GuestAddr host_va = te.scratch, svc_va = host_va + 128ULL, res_va = host_va + 256ULL;
    const char* domain = "g79.update.netease.com";
    EXPECT(arena.WriteBytes(host_va, domain, std::strlen(domain) + 1) && arena.WriteBytes(svc_va, "443", 4));

    // Offline Fail-Closed: EAI_NONAME (-2).
    EXPECT(static_cast<std::int64_t>(call("getaddrinfo", host_va, svc_va, 0, res_va)) == -2LL);

    nemc::MockProxyConfig cfg{}; cfg.enabled = true; cfg.host = "127.0.0.1"; cfg.port = proxy_port;
    nemc::thunk::SetBionicMockProxyConfig(thunks, cfg);

    // Public raw IP literals MUST stay rejected.
    const nemc::GuestAddr pub_va = host_va + 320ULL;
    EXPECT(arena.WriteBytes(pub_va, "8.8.8.8", 8));
    EXPECT(static_cast<std::int64_t>(call("getaddrinfo", pub_va, svc_va, 0, res_va)) == -2LL);

    // Virtual domain maps to synthetic 127.254.x.y:443 and tunnels through 127.0.0.1:proxy_port.
    EXPECT(call("getaddrinfo", host_va, svc_va, 0, res_va) == 0ULL);
    nemc::GuestAddr ai_va = 0, sa_va = 0;
    std::uint8_t sa[16]{};
    EXPECT(arena.ReadBytes(res_va, &ai_va, 8) && arena.ReadBytes(ai_va + 32ULL, &sa_va, 8) &&
           arena.ReadBytes(sa_va, sa, sizeof(sa)) && sa[0] == 2 && sa[4] == 127 && sa[5] == 254);

    const std::uint64_t fd = call("socket", 2, 1 | 0x800, 6);
    EXPECT(static_cast<int>(fd) >= 500 && call("connect", fd, sa_va, 16) == 0ULL);
    const nemc::GuestAddr io_va = host_va + 512ULL;
    EXPECT(arena.WriteBytes(io_va, "PING", 4) && static_cast<std::int64_t>(call("send", fd, io_va, 4, 0)) == 4LL);
    std::string recv_msg;
    for (int tries = 0; tries < 50 && recv_msg.size() < 16; ++tries) {
        const auto n = static_cast<std::int64_t>(call("recv", fd, io_va, 64, 0));
        if (n > 0) recv_msg.append(reinterpret_cast<const char*>(arena.HostPtr(io_va)), static_cast<std::size_t>(n));
        else std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    EXPECT(recv_msg == "NOTICE_TUNNEL_OK");
    (void)call("close", fd); (void)call("freeaddrinfo", ai_va);

    // Loopback-only bind(): 8.8.8.8 -> EACCES(13), 127.0.0.1:0 -> OK.
    const std::uint64_t bfd = call("socket", 2, 1, 6);
    std::uint8_t pub_sa[16]{}; pub_sa[0] = 2; pub_sa[4] = 8; pub_sa[5] = 8; pub_sa[6] = 8; pub_sa[7] = 8;
    EXPECT(static_cast<int>(bfd) >= 500 && arena.WriteBytes(io_va, pub_sa, sizeof(pub_sa)));
    EXPECT(static_cast<std::int64_t>(call("bind", bfd, io_va, 16)) == -1LL && ReadGuestErrno(arena, tpidr) == 13);
    std::uint8_t lo_sa[16]{}; lo_sa[0] = 2; lo_sa[4] = 127; lo_sa[7] = 1;
    EXPECT(arena.WriteBytes(io_va, lo_sa, sizeof(lo_sa)) && call("bind", bfd, io_va, 16) == 0ULL);
    (void)call("close", bfd);

    proxy_thread.join();
    close_s(srv);
    EXPECT(connect_line.find("CONNECT g79.update.netease.com:443 HTTP/1.1") == 0);
}

void TestCCLiveAndCocosWebViewStubsAndPacing() {
    struct MockInvoker final : nemc::IGuestCallbackInvoker {
        std::vector<std::pair<nemc::GuestAddr, std::array<std::uint64_t, 4>>> calls;
        nemc::Result<std::uint64_t> InvokeGuestCallback(
            nemc::GuestAddr pc, std::uint64_t x0, std::uint64_t x1, std::uint64_t x2,
            std::uint64_t x3, std::uint64_t, std::uint64_t) override {
            calls.push_back({pc, {x0, x1, x2, x3}});
            return nemc::Result<std::uint64_t>::Ok(0);
        }
    } invoker;

    TestEnv te;
    te.thunks.SetCallbackInvoker(&invoker);
    nemc::jni::FakeJvm jvm(te.arena, te.thunks);
    EXPECT(jvm.Initialize().ok() && te.thunks.Seal().ok());
    auto& arena = te.arena; auto& thunks = te.thunks;

    constexpr nemc::GuestAddr kNotifyFn = 0x33001000ULL, kWvFinishFn = 0x33002000ULL;
    jvm.SetCocosExtraCallbacks(kNotifyFn, kWvFinishFn);

    const nemc::GuestAddr env = jvm.jni_env_ptr();
    auto mid = [&](std::uint64_t cls, const char* nm, const char* sig, bool is_static = false) {
        EXPECT(arena.WriteBytes(te.scratch, nm, std::strlen(nm) + 1) &&
               arena.WriteBytes(te.scratch + 64, sig, std::strlen(sig) + 1));
        return CallJniSlot(arena, thunks, env, is_static ? 113 : 33, cls, te.scratch, te.scratch + 64).x[0];
    };

    const std::uint64_t live_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/CCLive");
    const std::uint64_t live_obj = CallJniSlot(
        arena, thunks, env, 114, live_cls, mid(live_cls, "getInstance", "()Lcom/mojang/minecraftpe/CCLive;", true)).x[0];
    EXPECT(live_obj != 0 &&
           CallJniSlot(arena, thunks, env, 37, live_obj, mid(live_cls, "IsSupportHardDec", "()Z")).x[0] == 0ULL &&
           CallJniSlot(arena, thunks, env, 37, live_obj, mid(live_cls, "UpdateFrame", "()Z")).x[0] == 0ULL);
    const std::uint64_t path_str = jvm.CreateString("/data/user/0/com.netease.x19/files/loginVideoNew.mp4");
    EXPECT(static_cast<std::int64_t>(CallJniSlot(
               arena, thunks, env, 49, live_obj, mid(live_cls, "StartLiveWithLocalVideo", "(Ljava/lang/String;)I"), path_str).x[0]) == -1LL);

    const std::uint64_t wv_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/CocosWebView");
    const std::uint64_t vid = CallJniSlot(arena, thunks, env, 117, wv_cls, mid(wv_cls, "createWebView", "()I", true)).x[0];
    const std::uint64_t url_str = jvm.CreateString("https://g79.update.netease.com/age-tip");
    EXPECT(vid >= 1ULL);
    (void)CallJniSlot(arena, thunks, env, 141, wv_cls, mid(wv_cls, "loadURL", "(ILjava/lang/String;)V", true), vid, url_str);

    const auto pending = jvm.TakePendingCocosMainThreadCallbacks();
    EXPECT(pending.size() == 2U && pending[0].fn_ptr == kNotifyFn && jvm.ReadStringHandle(pending[0].x2) == "android:error:-1");
    EXPECT(pending[1].fn_ptr == kWvFinishFn && pending[1].x2 == vid &&
           jvm.ReadStringHandle(pending[1].x3) == "https://g79.update.netease.com/age-tip");
    for (const auto& act : pending) if (act.cleanup_ref != 0) jvm.DeleteLocalRef(act.cleanup_ref);

    (void)CallJniSlot(arena, thunks, env, 49, live_obj, mid(live_cls, "StartLive", "(Ljava/lang/String;)I"), path_str);
    EXPECT(jvm.DrainPendingCocosMainThreadCallbacks() == 1U && invoker.calls.size() == 1U &&
           invoker.calls[0].first == kNotifyFn && jvm.DrainPendingCocosMainThreadCallbacks() == 0U);

    // Verify dual-surface concurrent Lobby swap pacing is strictly <= max_fps and uncapped when disabled.
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(640, 360);
    const std::uint64_t dpy = gfx->EglGetDisplay(0);
    std::int32_t maj = 0, min = 0;
    EXPECT(gfx->EglInitialize(dpy, &maj, &min));
    const std::uint64_t surf = gfx->EglCreateWindowSurface(dpy, 1, 1);
    const std::uint64_t ctx = gfx->EglCreateContext(dpy, 1, 0, nullptr);
    EXPECT(gfx->EglMakeCurrent(dpy, surf, surf, ctx));
    gfx->SetLobbySwapPacing(true, 60);
    const auto p0 = std::chrono::steady_clock::now();
    std::thread s1([&]() { for (int i = 0; i < 6; ++i) EXPECT(gfx->EglSwapBuffers(dpy, surf)); });
    std::thread s2([&]() { for (int i = 0; i < 6; ++i) EXPECT(gfx->EglSwapBuffers(dpy, surf)); });
    s1.join(); s2.join();
    EXPECT(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - p0).count() >= 150);
    gfx->SetLobbySwapPacing(false, 0);
    const auto u0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 20; ++i) EXPECT(gfx->EglSwapBuffers(dpy, surf));
    EXPECT(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - u0).count() < 150);
}

} // namespace

void RunM13LobbyStabilityTests() {
    TestFakeJvmGlobalRefBufferLifetime(); TestJniUtf16CjkAndSurrogatePairs();
    TestInterruptibleSleepAndNanosleep(); TestLocalProxyTunnelAndLoopbackBind();
    TestCCLiveAndCocosWebViewStubsAndPacing();
}
