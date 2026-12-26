// SPDX-License-Identifier: Apache-2.0
// Tests LaunchMode validation, worker-timeout headroom, CocosUIMTextFont/Keyboard JNI bridges,
// host/headless IFontRasterizer output, getLogoStep=3, and runtime-message history retention.
#include "test_harness.hpp"
#include "nemc/common/guest_callback.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/runtime/engine.hpp"
#include "nemc/thunk/font_rasterizer.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

nemc::thunk::GuestCpuState CallJni(nemc::mem::FastmemArena& arena,
                                   nemc::thunk::ThunkTable& thunks,
                                   nemc::GuestAddr env, std::size_t slot,
                                   std::uint64_t a1 = 0, std::uint64_t a2 = 0,
                                   std::uint64_t a3 = 0, std::uint64_t a4 = 0,
                                   std::uint64_t a5 = 0) {
    nemc::GuestAddr vtable = 0, fn = 0;
    EXPECT(arena.ReadBytes(env, &vtable, 8));
    EXPECT(arena.ReadBytes(vtable + slot * 8ULL, &fn, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn, &insn, 4));
    const auto id = DecodeStubThunkId(insn);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = env; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3; st.x[4] = a4; st.x[5] = a5;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

struct RecordedCallback {
    nemc::GuestAddr pc = 0;
    std::uint64_t x0 = 0;
    std::uint64_t x1 = 0;
    std::uint64_t x2 = 0;
    std::uint64_t x3 = 0;
    std::uint64_t x4 = 0;
    std::uint64_t x5 = 0;
    std::vector<std::uint8_t> captured_bytes;
    std::string captured_text;
};

class MockCallbackInvoker final : public nemc::IGuestCallbackInvoker {
public:
    MockCallbackInvoker(nemc::mem::FastmemArena& arena,
                        nemc::thunk::ThunkTable& thunks,
                        nemc::jni::FakeJvm& jvm,
                        nemc::GuestAddr font_dc_pc,
                        nemc::GuestAddr kb_text_pc,
                        nemc::GuestAddr kb_fin_pc)
        : arena_(arena), thunks_(thunks), jvm_(jvm),
          font_dc_pc_(font_dc_pc), kb_text_pc_(kb_text_pc), kb_fin_pc_(kb_fin_pc) {}

    nemc::Result<std::uint64_t> InvokeGuestCallback(
        nemc::GuestAddr entry_pc,
        std::uint64_t x0, std::uint64_t x1, std::uint64_t x2,
        std::uint64_t x3, std::uint64_t x4, std::uint64_t x5) override {
        RecordedCallback rec{entry_pc, x0, x1, x2, x3, x4, x5, {}, {}};
        if (entry_pc == font_dc_pc_ && x4 != 0) {
            // Read jbyteArray via JNI GetArrayLength + GetByteArrayElements while still alive.
            const auto len_st = CallJni(arena_, thunks_, x0, 171, x4);
            const auto ptr_st = CallJni(arena_, thunks_, x0, 184, x4, 0);
            if (len_st.x[0] > 0 && ptr_st.x[0] != 0) {
                rec.captured_bytes.resize(static_cast<std::size_t>(len_st.x[0]));
                EXPECT(arena_.ReadBytes(ptr_st.x[0], rec.captured_bytes.data(), rec.captured_bytes.size()));
            }
        } else if ((entry_pc == kb_text_pc_ || entry_pc == kb_fin_pc_) && x2 != 0) {
            rec.captured_text = jvm_.ReadStringHandle(x2);
        }
        calls.push_back(std::move(rec));
        return nemc::Result<std::uint64_t>::Ok(0);
    }

    std::vector<RecordedCallback> calls;

private:
    nemc::mem::FastmemArena& arena_;
    nemc::thunk::ThunkTable& thunks_;
    nemc::jni::FakeJvm& jvm_;
    nemc::GuestAddr font_dc_pc_ = 0;
    nemc::GuestAddr kb_text_pc_ = 0;
    nemc::GuestAddr kb_fin_pc_ = 0;
};

void TestLaunchModeAndTimeoutHeadroom() {
    auto def_mode = nemc::ParseLaunchMode("");
    EXPECT(def_mode.ok() && def_mode.value() == nemc::LaunchMode::Direct);
    auto skip_mode = nemc::ParseLaunchMode("skip-lobby");
    EXPECT(skip_mode.ok() && skip_mode.value() == nemc::LaunchMode::SkipLobby);
    EXPECT(nemc::ValidateLaunchMode(nemc::LaunchMode::SkipLobby).ok());

    auto proxy_mode = nemc::ParseLaunchMode("proxy");
    EXPECT(proxy_mode.ok() && proxy_mode.value() == nemc::LaunchMode::Proxy);
    auto proxy_val = nemc::ValidateLaunchMode(nemc::LaunchMode::Proxy);
    EXPECT(!proxy_val.ok());
    EXPECT(proxy_val.error().find("docs/architecture/launch-modes-and-cocos-ui.md") != std::string::npos);

    EXPECT(!nemc::ParseLaunchMode("invalid-mode").ok());
    EXPECT(!nemc::ParseLaunchMode("official").ok());
    EXPECT(!nemc::ParseLaunchMode("lobby-mock").ok());
    EXPECT(!nemc::ParseLaunchMode("cocos-ui").ok());

    auto surf_auto = nemc::ParseCocosSurfaceMode("auto");
    auto surf_on = nemc::ParseCocosSurfaceMode("on");
    auto surf_off = nemc::ParseCocosSurfaceMode("off");
    EXPECT(surf_auto.ok() && surf_auto.value() == nemc::CocosSurfaceMode::Auto);
    EXPECT(surf_on.ok() && surf_on.value() == nemc::CocosSurfaceMode::On);
    EXPECT(surf_off.ok() && surf_off.value() == nemc::CocosSurfaceMode::Off);
    EXPECT(!nemc::ParseCocosSurfaceMode("bogus").ok());

    // Screenshot deadline headroom: bounded timeout gets +3000ms for workers; unbounded stays 0.
    EXPECT(nemc::ComputeWorkerTimeoutMs(0) == 0);
    EXPECT(nemc::ComputeWorkerTimeoutMs(8000) == 11000);
    EXPECT(nemc::ComputeWorkerTimeoutMs(45000) == 48000);

    // RuntimeEngine::Run rejects Proxy mode fail-closed before touching any APK.
    nemc::runtime::EngineOptions opts{};
    opts.launch_mode = nemc::LaunchMode::Proxy;
    nemc::runtime::RuntimeEngine engine;
    auto run_res = engine.Run(opts);
    EXPECT(!run_res.ok());
    EXPECT(run_res.error().find("proxy") != std::string::npos);
}

void TestHostAndHeadlessFontRasterizer() {
    auto host = nemc::thunk::CreateHostFontRasterizer();
    auto headless = nemc::thunk::CreateHeadlessFontRasterizer();
    EXPECT(host != nullptr && headless != nullptr);

    nemc::thunk::FontRasterizeRequest req{};
    req.text = "Hello \xE6\x88\x91\xE7\x9A\x84\xE4\xB8\x96\xE7\x95\x8C"; // "Hello 我的世界"
    req.font_size = 28.0f;
    req.premultiply_alpha = true;

    std::uint32_t mw = 0, mh = 0;
    host->Measure(req, mw, mh);
    EXPECT(mw > 0 && mh > 0);

    auto bmp = host->Rasterize(req);
    EXPECT(bmp.width > 0 && bmp.height > 0);
    EXPECT(bmp.rgba.size() == static_cast<std::size_t>(bmp.width) * bmp.height * 4U);
    bool has_ink = false;
    for (std::size_t i = 3; i < bmp.rgba.size(); i += 4) {
        if (bmp.rgba[i] > 0) { has_ink = true; break; }
    }
    EXPECT(has_ink);

    auto hbmp = headless->Rasterize(req);
    EXPECT(hbmp.width > 0 && hbmp.height > 0);
    EXPECT(hbmp.rgba.size() == static_cast<std::size_t>(hbmp.width) * hbmp.height * 4U);
}

void TestCocosUiFontKeyboardAndLogoStepBridge() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());

    auto rasterizer = nemc::thunk::CreateHostFontRasterizer();
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(nemc::jni::FakeJvmConfig{
        .window_width = 1280,
        .window_height = 720,
        .cocos_enabled = true,
        .font_rasterizer = rasterizer.get(),
    }).ok());
    EXPECT(thunks.Seal().ok());

    constexpr nemc::GuestAddr kFontDcPc = 0x10001000ULL;
    constexpr nemc::GuestAddr kKbTextPc = 0x10002000ULL;
    constexpr nemc::GuestAddr kKbFinPc  = 0x10003000ULL;
    jvm.SetCocosNativeCallbacks(nemc::jni::CocosNativeCallbacks{
        .font_init_bitmap_dc = kFontDcPc,
        .kb_on_text_changed = kKbTextPc,
        .kb_on_input_finish = kKbFinPc,
    });

    MockCallbackInvoker invoker(arena, thunks, jvm, kFontDcPc, kKbTextPc, kKbFinPc);
    thunks.SetCallbackInvoker(&invoker);

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr b = scratch.value();
    const nemc::GuestAddr env = jvm.jni_env_ptr();

    auto lookup_mid = [&](std::uint64_t cls, const char* name, const char* sig, bool is_static = false) {
        EXPECT(arena.WriteBytes(b + 0x100, name, std::strlen(name) + 1));
        EXPECT(arena.WriteBytes(b + 0x200, sig, std::strlen(sig) + 1));
        return CallJni(arena, thunks, env, is_static ? 113 : 33, cls, b + 0x100, b + 0x200).x[0];
    };

    // 1. MainActivity.checkIsCocosEnabled() == true and getLogoStep() == 3.
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    const std::uint64_t cocos_mid = lookup_mid(act_cls, "checkIsCocosEnabled", "()Z");
    EXPECT(CallJni(arena, thunks, env, 37, act, cocos_mid).x[0] == 1ULL);
    const std::uint64_t logo_mid = lookup_mid(act_cls, "getLogoStep", "()I");
    EXPECT(CallJni(arena, thunks, env, 49, act, logo_mid).x[0] == 3ULL);

    // 2. CocosUIMTextFont.getInstance() + createTextBitmap(codePoint, fontSize) -> nativeInitBitmapDC.
    const std::uint64_t font_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/CocosUIMTextFont");
    const std::uint64_t font_get_mid = lookup_mid(font_cls, "getInstance",
                                                  "()Lcom/mojang/minecraftpe/CocosUIMTextFont;", true);
    const std::uint64_t font_obj = CallJni(arena, thunks, env, 114, font_cls, font_get_mid).x[0];
    EXPECT(font_obj != 0);
    const std::uint64_t create_bmp_mid = lookup_mid(font_cls, "createTextBitmap", "(II)V");
    (void)CallJni(arena, thunks, env, 61, font_obj, create_bmp_mid, 0x6211ULL, 32ULL); // U+6211 '我'
    EXPECT(invoker.calls.size() == 1);
    EXPECT(invoker.calls[0].pc == kFontDcPc);
    EXPECT(invoker.calls[0].x2 > 0 && invoker.calls[0].x3 > 0);
    EXPECT(invoker.calls[0].captured_bytes.size() ==
           static_cast<std::size_t>(invoker.calls[0].x2 * invoker.calls[0].x3 * 4ULL));
    EXPECT(jvm.GetCocosStats().font_bitmaps_rendered == 1);

    // 3. CocosUIKeyboard: showInputView -> type 'Hi' -> Backspace -> Enter -> tick() dispatches callbacks.
    const std::uint64_t kb_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/CocosUIKeyboard");
    const std::uint64_t kb_get_mid = lookup_mid(kb_cls, "getInstance",
                                                "()Lcom/mojang/minecraftpe/CocosUIKeyboard;", true);
    const std::uint64_t kb_obj = CallJni(arena, thunks, env, 114, kb_cls, kb_get_mid).x[0];
    EXPECT(kb_obj != 0);
    const std::uint64_t show_mid = lookup_mid(
        kb_cls, "showInputView", "(Ljava/lang/String;Ljava/lang/String;IIIIIIIIII)Z");
    const std::uint64_t init_txt = jvm.CreateString("H");
    const std::uint64_t hint_txt = jvm.CreateString("name");
    EXPECT(CallJni(arena, thunks, env, 37, kb_obj, show_mid, init_txt, hint_txt, 32ULL).x[0] == 1ULL);
    EXPECT(jvm.IsCocosKeyboardActive());

    nemc::DesktopInputEvent ev{};
    ev.kind = nemc::DesktopInputKind::KeyDown;
    ev.key_code = 37; // AKEYCODE_I -> "Hi"
    EXPECT(jvm.HandleDesktopKeyForCocosKeyboard(ev));
    ev.key_code = 67; // AKEYCODE_DEL -> "H"
    EXPECT(jvm.HandleDesktopKeyForCocosKeyboard(ev));
    ev.key_code = 66; // AKEYCODE_ENTER -> finish("H", true)
    EXPECT(jvm.HandleDesktopKeyForCocosKeyboard(ev));
    EXPECT(!jvm.IsCocosKeyboardActive());

    const std::uint64_t tick_mid = lookup_mid(act_cls, "tick", "()V");
    for (int i = 0; i < 3; ++i) {
        (void)CallJni(arena, thunks, env, 61, act, tick_mid);
    }
    EXPECT(invoker.calls.size() == 4);
    EXPECT(invoker.calls[1].pc == kKbTextPc && invoker.calls[1].captured_text == "Hi");
    EXPECT(invoker.calls[2].pc == kKbTextPc && invoker.calls[2].captured_text == "H");
    EXPECT(invoker.calls[3].pc == kKbFinPc && invoker.calls[3].captured_text == "H" && invoker.calls[3].x3 == 1ULL);

    // 4. setRuntimeMsg retains earlier tokens even after subsequent messages arrive.
    const std::uint64_t msg_mid = lookup_mid(act_cls, "setRuntimeMsg", "(Ljava/lang/String;)V");
    (void)CallJni(arena, thunks, env, 61, act, msg_mid, jvm.CreateString("{\"mtl_level\":\"2\"}"));
    (void)CallJni(arena, thunks, env, 61, act, msg_mid, jvm.CreateString("{\"native_call_rn\":\"event:engineIsReady()\"}"));
    EXPECT(jvm.HasRuntimeMsgToken("mtl_level"));
    EXPECT(jvm.HasRuntimeMsgToken("engineIsReady"));
}

} // namespace

void RunM8LiveTests() {
    TestLaunchModeAndTimeoutHeadroom();
    TestHostAndHeadlessFontRasterizer();
    TestCocosUiFontKeyboardAndLogoStepBridge();
}
