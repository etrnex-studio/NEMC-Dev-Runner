// SPDX-License-Identifier: Apache-2.0
// Tests M10 warm JIT pool & watchdog, DeviceProfile, MockProxy Fail-Closed guard, live loopback
// LobbyMockBridge, native mouse/cursor-lock/TouchEmulation, FakeJvm fast-path, and Asset LRU.
#include "test_fixtures.hpp"
#include "test_harness.hpp"
#include "nemc/byob/apk_asset_store.hpp"
#include "nemc/common/device_profile.hpp"
#include "nemc/common/guest_callback.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/common/process_memory.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/lobby_mock_bridge.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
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

nemc::thunk::GuestCpuState CallThunk(nemc::mem::FastmemArena& arena, nemc::thunk::ThunkTable& thunks,
                                     const char* sym, std::uint64_t x0 = 0, std::uint64_t x1 = 0) {
    (void)arena;
    const auto id = thunks.FindThunkId(sym);
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = x0; st.x[1] = x1;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

void TestDeviceProfileAndWorldType() {
    const auto p1 = nemc::DeviceProfile::DeriveDeterministic("seed-alpha", 1280, 720);
    const auto p2 = nemc::DeviceProfile::DeriveDeterministic("seed-alpha", 1280, 720);
    const auto p3 = nemc::DeviceProfile::DeriveDeterministic("seed-beta", 1280, 720);
    EXPECT(p1.ValidateInvariants() && p2.ValidateInvariants() && p3.ValidateInvariants());
    EXPECT(p1.device_id == p2.device_id && p1.uuid_v4 == p2.uuid_v4 && p1.android_id_hex16 == p2.android_id_hex16);
    EXPECT(p1.mpay_device_key_hex32 == p2.mpay_device_key_hex32 && p1.mpay_device_key_hex32.size() == 32U);
    EXPECT(p1.device_id != p3.device_id && p1.mpay_device_key_hex32 != p3.mpay_device_key_hex32);
    EXPECT(p1.cpu_cores == nemc::kDefaultGuestCoreCount && p1.cpu_cores == 6U);
    EXPECT(p1.LookupSystemProperty("ro.product.model") == "NEMC-Dev-Runner" &&
           p1.LookupSystemProperty("ro.build.version.sdk") == "33" &&
           p1.LookupSystemProperty("ro.kernel.qemu") == "0");
    EXPECT(nemc::ParseWorldType("").value() == nemc::WorldType::Flat &&
           nemc::ParseWorldType("flat").value() == nemc::WorldType::Flat &&
           nemc::ParseWorldType("infinite").value() == nemc::WorldType::Infinite &&
           !nemc::ParseWorldType("void").ok());
}

void TestMockProxyFailClosedGuard() {
    EXPECT(nemc::ParseMockProxyAddress("127.0.0.1:18888").ok() &&
           nemc::ParseMockProxyAddress("http://localhost:18888").ok() &&
           nemc::ParseMockProxyAddress("[::1]:18888").ok() &&
           !nemc::ParseMockProxyAddress("192.168.1.20:18888", false).ok() &&
           nemc::ParseMockProxyAddress("192.168.1.20:18888", true).ok() &&
           nemc::ParseMockProxyAddress("10.0.0.5:18888", true).ok() &&
           nemc::ParseMockProxyAddress("172.16.4.2:18888", true).ok());
    for (const char* bad : {
             "8.8.8.8:18888", "1.1.1.1:80", "172.32.0.1:18888", "0.0.0.0:18888",
             "service.mkey.163.com:80", "g79.update.netease.com:80", "api.16163.com:80",
             "auth.minecraft.net:443", "example.com:18888", "https://127.0.0.1:18888",
             "127.0.0.1:0", "http://127.0.0.1:18888/extra"}) {
        EXPECT(!nemc::ParseMockProxyAddress(bad, true).ok());
    }
    nemc::MockProxyConfig disabled{}; disabled.enabled = false;
    EXPECT(!nemc::runtime::GuardMockEndpoint(disabled).ok());
}

void TestLiveLoopbackLobbyMockBridge() {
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
    EXPECT(::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 && ::listen(srv, 16) == 0);
    socklen_t alen = sizeof(addr);
    EXPECT(::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
    const std::uint16_t port = ::ntohs(addr.sin_port);
    EXPECT(port != 0);

    std::atomic<bool> stop_srv{false};
    std::atomic<int> req_count{0};
    std::thread server_thread([&]() {
        while (!stop_srv.load(std::memory_order_acquire)) {
            sockaddr_in cli_addr{}; socklen_t clen = sizeof(cli_addr);
            SockFd cli = ::accept(srv, reinterpret_cast<sockaddr*>(&cli_addr), &clen);
            if (cli == kBadSock) break;
            char buf[2048]{};
            const int n = ::recv(cli, buf, sizeof(buf) - 1, 0);
            if (n > 0) {
                ++req_count;
                const std::string req(buf, static_cast<std::size_t>(n));
                std::string code = "200 OK", body = "{\"code\":0}";
                if (req.find("/serverlist/") != std::string::npos) {
                    body = "{\"CoreServerUrl\":\"http://127.0.0.1\"}";
                } else if (req.find("/devices/") != std::string::npos && req.find("/users") != std::string::npos) {
                    body = "{\"user\":{\"id\":\"90001\",\"token\":\"mock_mpay_tok_123456\",\"login_type\":2}}";
                } else if (req.find("/mpay/games/x19/devices") != std::string::npos) {
                    code = "201 Created";
                    body = "{\"device\":{\"id\":\"dev_loop_01\",\"key\":\"0123456789abcdef0123456789abcdef\",\"urs_device_id\":\"urs_loop_01\"}}";
                } else if (req.find("/x19/sdk/uni_sauth") != std::string::npos) {
                    body = "{\"code\":200,\"aid\":\"777\",\"sdkuid\":\"90001\",\"unisdk_login_json\":\"eyJ1aWQiOiI5MDAwMSJ9\",\"realname_msg\":{}}";
                } else if (req.find("/pe-authentication") != std::string::npos) {
                    body = "{\"code\":0,\"entity\":{\"entity_id\":\"90001\",\"token\":\"g79_tok_abcdef\",\"sead\":\"sead_ok\"}}";
                }
                const std::string resp = "HTTP/1.1 " + code + "\r\nContent-Type: application/json\r\nContent-Length: " +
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
    const auto dp = nemc::DeviceProfile::DeriveDeterministic("lobby-test");
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.device_profile = dp}).ok() && thunks.Seal().ok());
    constexpr nemc::GuestAddr kFinishInitPc = 0x11001000ULL, kLoginDonePc = 0x11002000ULL;
    jvm.SetLobbyNativeCallbacks({.sdk_finish_init = kFinishInitPc, .sdk_login_done = kLoginDonePc});
    struct Recorder final : public nemc::IGuestCallbackInvoker {
        std::vector<nemc::GuestAddr> pcs;
        nemc::Result<std::uint64_t> InvokeGuestCallback(nemc::GuestAddr pc, std::uint64_t, std::uint64_t,
            std::uint64_t, std::uint64_t, std::uint64_t, std::uint64_t) override {
            pcs.push_back(pc); return nemc::Result<std::uint64_t>::Ok(0);
        }
    } rec;
    thunks.SetCallbackInvoker(&rec);
    auto proxy = nemc::ParseMockProxyAddress("127.0.0.1:" + std::to_string(port));
    EXPECT(proxy.ok());
    nemc::runtime::LobbyMockBridge bridge(proxy.value(), dp, &jvm, 2000);
    jvm.SetLauncherBridge(&bridge);
    bridge.OnGameCoreReady();
    stop_srv.store(true, std::memory_order_release);
    close_s(srv);
    if (server_thread.joinable()) server_thread.join();
    EXPECT(req_count.load() >= 5 && bridge.LastSession().login_succeeded && bridge.LastSession().entity_id == "90001");
    EXPECT(jvm.GetUnisdkProp("UID") == "90001" && jvm.GetLobbyStats().callbacks_enqueued >= 1);
    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr env = jvm.jni_env_ptr();
    const std::uint64_t act = jvm.CreateMainActivity(), cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    auto lmid = [&](const char* nm) {
        EXPECT(arena.WriteBytes(scratch.value(), nm, std::strlen(nm) + 1) && arena.WriteBytes(scratch.value() + 32, "()V", 4));
        return CallJni(arena, thunks, env, 33, cls, scratch.value(), scratch.value() + 32).x[0];
    };
    const std::uint64_t tick_mid = lmid("tick"), login_mid = lmid("unisdkLogin");
    (void)CallJni(arena, thunks, env, 61, act, tick_mid);
    EXPECT(rec.pcs.size() == 1 && rec.pcs[0] == kFinishInitPc);
    (void)CallJni(arena, thunks, env, 61, act, login_mid);
    (void)CallJni(arena, thunks, env, 61, act, tick_mid);
    EXPECT(rec.pcs.size() == 2 && rec.pcs[1] == kLoginDonePc);
}

void TestNativeMouseCursorLockAndFastPaths() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    const auto dp = nemc::DeviceProfile::DeriveDeterministic("input-test");
    nemc::thunk::SetBionicDeviceProfile(thunks, dp);
    nemc::thunk::SetBionicReportedCores(thunks, dp.cpu_cores);

    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{.device_profile = dp}).ok());
    EXPECT(thunks.Seal().ok());

    // Verify aligned sysconf(_SC_NPROCESSORS_ONLN = 97) == 6 + rapid uncontended pthread_mutex fast-path.
    EXPECT(CallThunk(arena, thunks, "sysconf", 97ULL).x[0] == 6ULL);
    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr mu_va = scratch.value() + 0x400;
    for (int i = 0; i < 64; ++i) {
        EXPECT(CallThunk(arena, thunks, "pthread_mutex_lock", mu_va).x[0] == 0);
        EXPECT(CallThunk(arena, thunks, "pthread_mutex_unlock", mu_va).x[0] == 0);
    }
    EXPECT(CallThunk(arena, thunks, "pthread_mutex_destroy", mu_va).x[0] == 0);

    const nemc::GuestAddr env = jvm.jni_env_ptr();
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    auto lookup = [&](const char* nm, const char* sig) {
        EXPECT(arena.WriteBytes(scratch.value(), nm, std::strlen(nm) + 1) &&
               arena.WriteBytes(scratch.value() + 64, sig, std::strlen(sig) + 1));
        return CallJni(arena, thunks, env, 33, cls, scratch.value(), scratch.value() + 64).x[0];
    };
    EXPECT(!jvm.IsCursorLockRequested());
    (void)CallJni(arena, thunks, env, 61, act, lookup("lockCursor", "()V")); EXPECT(jvm.IsCursorLockRequested());
    (void)CallJni(arena, thunks, env, 61, act, lookup("unlockCursor", "()V"));
    EXPECT(!jvm.IsCursorLockRequested() && CallJni(arena, thunks, env, 37, act, lookup("hasHardwareKeyboard", "()Z")).x[0] == 1ULL);
    EXPECT(CallJni(arena, thunks, env, 49, act, lookup("getNumCores", "()I")).x[0] == 6ULL &&
           CallJni(arena, thunks, env, 52, act, lookup("getFreeMemory", "()J")).x[0] == 6ULL * 1024 * 1024 * 1024);

    nemc::jni::MainActivityBridge bridge(jvm);
    nemc::jni::GameActivitySession sess{};
    sess.activity_obj = act; sess.native_handle = 0x5555ULL; sess.on_touch_event_native = 0x7777ULL;
    auto rc = bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::PointerMove, .dx = 12.5f, .dy = -4.0f, .is_relative = true});
    EXPECT(rc.fn_ptr == sess.on_touch_event_native && rc.x_args[7] == nemc::kAndroidSourceMouseRelative &&
           rc.stack_args[0] == static_cast<std::uint64_t>(nemc::kAndroidMotionActionMove));
    const auto me_cls = jvm.FindOrCreateClass("android/view/MotionEvent");
    EXPECT(arena.WriteBytes(scratch.value(), "getAxisValue", 13) && arena.WriteBytes(scratch.value() + 64, "(I)F", 5));
    const auto axis_mid = CallJni(arena, thunks, env, 33, me_cls, scratch.value(), scratch.value() + 64).x[0];
    EXPECT(std::fabs(CallJni(arena, thunks, env, 55, rc.temp_jni_ref, axis_mid, 0ULL).GetS(0) - 12.5f) < 0.01f &&
           std::fabs(CallJni(arena, thunks, env, 55, rc.temp_jni_ref, axis_mid, 28ULL).GetS(0) + 4.0f) < 0.01f);
    jvm.DeleteLocalRef(rc.temp_jni_ref);
    auto uc = bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::PointerUp, .button_mask = 0, .action_button = nemc::kPointerButtonPrimary});
    EXPECT(uc.stack_args[5] == nemc::kPointerButtonPrimary && uc.stack_args[6] == 0ULL);
    jvm.DeleteLocalRef(uc.temp_jni_ref);
    EXPECT(bridge.ToggleInputMode() == nemc::InputMode::TouchEmulation &&
           bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::PointerMove, .x = 100.0f, .y = 100.0f}).fn_ptr == 0);

    // Dynamic window resize propagation: ANativeWindow + FakeJvm + onSurfaceChangedNative
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    nemc::mem::FastmemArena r_arena; EXPECT(r_arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable r_thunks(r_arena); EXPECT(r_thunks.Initialize().ok());
    nemc::thunk::RegisterAndroidAndGraphicsShims(r_thunks, {.graphics_backend = gfx.get(), .window_width = 1280, .window_height = 720});
    EXPECT(r_thunks.Seal().ok());
    nemc::thunk::SetAndroidWindowSize(r_thunks, 1920, 1080);
    EXPECT(CallThunk(r_arena, r_thunks, "ANativeWindow_getWidth", 1ULL).x[0] == 1920ULL &&
           CallThunk(r_arena, r_thunks, "ANativeWindow_getHeight", 1ULL).x[0] == 1080ULL &&
           gfx->WindowWidth() == 1920U && gfx->WindowHeight() == 1080U);
    jvm.SetScreenSize(1920, 1080);
    EXPECT(CallJni(arena, thunks, env, 49, act, lookup("getScreenWidth", "()I")).x[0] == 1920ULL &&
           CallJni(arena, thunks, env, 49, act, lookup("getScreenHeight", "()I")).x[0] == 1080ULL);
    sess.on_surface_changed_native = 0x8888ULL;
    auto rsz = bridge.PrepareInputDispatch(sess, {.kind = nemc::DesktopInputKind::WindowResize, .width = 1920, .height = 1080});
    EXPECT(rsz.fn_ptr == sess.on_surface_changed_native && rsz.x_args[5] == 1920ULL && rsz.x_args[6] == 1080ULL);

    // Bounded FakeJvm transient local-ref & Guest buffer reclamation + OS process memory telemetry.
    for (int i = 0; i < 3000; ++i) (void)jvm.CreateString("transient_str_" + std::to_string(i));
    EXPECT(jvm.LiveObjectCount() <= 2200U);
    const auto pmem = nemc::QueryProcessMemoryUsage();
    EXPECT(pmem.working_set_mib > 0.0 && pmem.peak_working_set_mib >= pmem.working_set_mib);
}

void TestAssetLruCacheAndWarmJitPool() {
    const auto tmp_zip = std::filesystem::temp_directory_path() / "nemc_test_m10_lru.zip";
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code ec; std::filesystem::remove(p, ec); }
    } cleanup{tmp_zip};
    const auto zip_bytes = nemc::test_fixtures::BuildSyntheticStoredZip({{"assets/ui/test.json", "{\"panel\":\"hud\"}"}});
    { std::ofstream ofs(tmp_zip, std::ios::binary); ofs.write(reinterpret_cast<const char*>(zip_bytes.data()), static_cast<std::streamsize>(zip_bytes.size())); }
    nemc::byob::ApkAssetStore store;
    EXPECT(store.Open(tmp_zip).ok());
    EXPECT(store.ReadAsset("ui/test.json").ok());
    EXPECT(store.ReadAsset("ui/test.json").ok());
    EXPECT(store.cache_hits() >= 1);

#ifdef NEMC_HAS_DYNARMIC
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(256ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    EXPECT(thunks.Seal().ok());

    auto cpu = nemc::jit::CreateCpuBackend({});
    nemc::jit::CpuBackendConfig cfg{};
    cfg.enable_cycle_counting = false;
    cfg.warm_jit_pool_capacity = 4;
    cfg.worker_timeout_ms = 500;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    auto ret_code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(ret_code.ok());
    const std::array<std::uint32_t, 2> ret42 = {0xD2800540U, 0xD65F03C0U};
    EXPECT(arena.WriteBytes(ret_code.value(), ret42.data(), sizeof(ret42)) &&
           arena.Protect(ret_code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    for (int i = 0; i < 5; ++i) {
        auto sp = cpu->SpawnThread(nemc::GuestThreadSpawnRequest{.start_routine = ret_code.value(), .stack_size = 512ULL * 1024});
        EXPECT(sp.ok());
        auto j = cpu->JoinThread(sp.value().thread_handle);
        EXPECT(j.ok() && j.value() == 42ULL);
    }
    EXPECT(cpu->ThreadStats().jit_pool_hits >= 4);

    auto loop_code = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    const std::uint32_t b_self = 0x14000000U;
    EXPECT(loop_code.ok() && arena.WriteBytes(loop_code.value(), &b_self, 4) &&
           arena.Protect(loop_code.value(), nemc::kPageSize16K, nemc::mem::Prot::RX).ok());
    auto stack = arena.AllocateRegion(0x10000, nemc::kPageSize64K, nemc::mem::Prot::RW);
    auto tls = nemc::thunk::AllocateBionicTls(arena);
    EXPECT(stack.ok() && tls.ok());
    cfg.call_timeout_ms = 120;
    EXPECT(cpu->Initialize(arena, thunks, cfg).ok());
    const auto t0 = std::chrono::steady_clock::now();
    auto res = cpu->CallGuestFunction(loop_code.value(), nemc::AlignDown(stack.value() + 0xF000, 16), tls.value().tpidr_el0);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    EXPECT(!res.ok() && res.error().find("Wall-clock watchdog") != std::string::npos && elapsed_ms < 1500);
#endif
}

} // namespace

void RunM10LiveTests() {
    TestDeviceProfileAndWorldType(); TestMockProxyFailClosedGuard();
    TestLiveLoopbackLobbyMockBridge(); TestNativeMouseCursorLockAndFastPaths();
    TestAssetLruCacheAndWarmJitPool();
}
