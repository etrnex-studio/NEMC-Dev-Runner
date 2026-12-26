// SPDX-License-Identifier: Apache-2.0
// Unit tests for UTF-16 TextBoxState, dual Bedrock/Cocos JNI textbox bridge, clipboard, and overlay hooks.
#include "test_harness.hpp"

#include "nemc/common/input_event.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/textbox_state.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <bit>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

using nemc::DesktopInputEvent;
using nemc::DesktopInputKind;
using nemc::GuestAddr;
using nemc::jni::CocosNativeCallbacks;
using nemc::jni::FakeJvm;
using nemc::jni::FakeJvmConfig;
using nemc::jni::MainActivityBridge;
using nemc::mem::FastmemArena;
using nemc::thunk::GuestCpuState;
using nemc::thunk::TextBoxState;
using nemc::thunk::ThunkTable;

GuestAddr WriteGuestString(FastmemArena& arena, GuestAddr& cursor, const std::string& s) {
    const GuestAddr addr = cursor;
    EXPECT(arena.WriteBytes(addr, s.data(), s.size() + 1));
    cursor += nemc::AlignUp(s.size() + 1, 16);
    return addr;
}

GuestCpuState CallJni(FastmemArena& arena, ThunkTable& thunks, GuestAddr env_va, std::size_t slot,
                      std::uint64_t a1 = 0, std::uint64_t a2 = 0, std::uint64_t a3 = 0,
                      std::uint64_t a4 = 0, std::uint64_t a5 = 0, std::uint64_t a6 = 0,
                      std::uint64_t a7 = 0, std::uint64_t a8 = 0) {
    GuestAddr vtable_va = 0, stub_va = 0;
    EXPECT(arena.ReadBytes(env_va, &vtable_va, 8));
    EXPECT(arena.ReadBytes(vtable_va + slot * 8, &stub_va, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(stub_va, &insn, 4));
    GuestCpuState st{};
    st.x[0] = env_va; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3;
    st.x[4] = a4;     st.x[5] = a5; st.x[6] = a6; st.x[7] = a7;
    if (a8 != 0) {
        auto stack = arena.AllocateRegion(nemc::kPageSize4K, nemc::kPageSize4K, nemc::mem::Prot::RW);
        EXPECT(stack.ok());
        st.sp = stack.value() + 256;
        EXPECT(arena.WriteBytes(st.sp, &a8, 8));
    }
    EXPECT(thunks.Dispatch(DecodeStubThunkId(insn), st));
    return st;
}

struct RecordingInvoker final : nemc::IGuestCallbackInvoker {
    struct Call { GuestAddr pc = 0; std::uint64_t x2 = 0; std::uint64_t x3 = 0; std::string text; };
    FakeJvm* jvm = nullptr;
    std::vector<Call> calls;

    nemc::Result<std::uint64_t> InvokeGuestCallback(
        GuestAddr pc, std::uint64_t, std::uint64_t, std::uint64_t x2,
        std::uint64_t x3, std::uint64_t, std::uint64_t) override {
        calls.push_back(Call{pc, x2, x3, jvm ? jvm->ReadStringHandle(x2) : std::string{}});
        return nemc::Result<std::uint64_t>::Ok(0);
    }
};

void TestTextBoxStateUtf16AndEditing() {
    TextBoxState tb;
    tb.Configure("A", 0, false, false);
    EXPECT(tb.TextUtf8() == "A" && tb.Utf16Length() == 1 && tb.CaretPosition() == 1);

    // Split Win32 WM_CHAR surrogate pair -> U+1F600 (grinning face, 2 UTF-16 code units).
    EXPECT(!tb.InsertChar(0xD83DU));
    EXPECT(tb.InsertChar(0xDE00U));
    EXPECT(tb.Utf16Length() == 3 && tb.CaretPosition() == 3);
    EXPECT(tb.TextUtf8() == "A\xF0\x9F\x98\x80");

    // CJK character via BMP codepoint.
    EXPECT(tb.InsertChar(0x4E2DU)); // '中'
    EXPECT(tb.Utf16Length() == 4 && tb.CaretPosition() == 4);

    // Surrogate-pair-aware caret movement and boundary clamping.
    EXPECT(tb.MoveLeft(false)); // before '中' -> index 3
    EXPECT(tb.CaretPosition() == 3);
    EXPECT(tb.MoveLeft(false)); // jumps across full surrogate pair -> index 1
    EXPECT(tb.CaretPosition() == 1);
    tb.SetCaret(2); // mid-surrogate snaps safely to index 1
    EXPECT(tb.CaretPosition() == 1);
    EXPECT(tb.MoveRight(true)); // selects full surrogate pair [1, 3]
    EXPECT(tb.SelectionStart() == 1 && tb.SelectionEnd() == 3);
    EXPECT(tb.CopySelectedUtf8() == "\xF0\x9F\x98\x80");
    EXPECT(tb.CutSelectedUtf8() == "\xF0\x9F\x98\x80");
    EXPECT(tb.TextUtf8() == "A\xE4\xB8\xAD" && tb.CaretPosition() == 1);

    // Echo-loop suppression: identical SetText returns false and preserves selection/caret.
    EXPECT(!tb.SetText("A\xE4\xB8\xAD"));
    EXPECT(tb.CaretPosition() == 1);
    EXPECT(tb.SetText("Hello"));
    EXPECT(tb.TextUtf8() == "Hello" && tb.CaretPosition() == 5);

    // SelectAll + InsertUtf8 replaces selection; Backspace & Delete operate cleanly.
    EXPECT(tb.SelectAll());
    EXPECT(tb.SelectionStart() == 0 && tb.SelectionEnd() == 5);
    EXPECT(tb.InsertUtf8("Hi"));
    EXPECT(tb.TextUtf8() == "Hi" && tb.CaretPosition() == 2);
    EXPECT(tb.MoveHome(false) && tb.CaretPosition() == 0);
    EXPECT(tb.Delete() && tb.TextUtf8() == "i");
    EXPECT(tb.MoveEnd(false) && tb.Backspace() && tb.TextUtf8().empty());

    // max_length must never split a surrogate pair.
    tb.Configure("", 3, false, false);
    EXPECT(tb.InsertUtf8("ab"));
    EXPECT(!tb.InsertChar(0x1F600U)); // needs 2 UTF-16 units, only 1 left
    EXPECT(tb.TextUtf8() == "ab");

    // numbers_only & multiline constraints.
    tb.Configure("", 0, true, false);
    EXPECT(tb.InsertUtf8("x-12.5y\n"));
    EXPECT(tb.TextUtf8() == "-12.5");
    tb.Configure("", 0, false, false);
    EXPECT(!tb.InsertChar('\n'));
    tb.Configure("", 0, false, true);
    EXPECT(tb.InsertUtf8("L1\r\nL2"));
    EXPECT(tb.TextUtf8() == "L1\nL2");
}

void TestBedrockAndCocosJniTextBoxAndOverlay() {
    FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize(FakeJvmConfig{}).ok());
    EXPECT(thunks.Seal().ok());

    RecordingInvoker invoker;
    invoker.jvm = &jvm;
    thunks.SetCallbackInvoker(&invoker);

    const GuestAddr env = jvm.jni_env_ptr();
    const std::uint64_t act = jvm.CreateMainActivity();
    const std::uint64_t act_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/MainActivity");
    auto str_page = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(str_page.ok());
    GuestAddr cursor = str_page.value();

    auto lookup_mid = [&](std::uint64_t cls, const std::string& nm, const std::string& sig, bool is_static = false) {
        const GuestAddr n_va = WriteGuestString(arena, cursor, nm);
        const GuestAddr s_va = WriteGuestString(arena, cursor, sig);
        return CallJni(arena, thunks, env, is_static ? 113 : 33, cls, n_va, s_va).x[0];
    };

    // 1. Bedrock showKeyboard -> UTF-16 caret fast path -> setCaretPosition / setTextBoxSelection / backend.
    const std::uint64_t show_kb = lookup_mid(act_cls, "showKeyboard", "(Ljava/lang/String;IZZZI)V");
    const std::uint64_t hide_kb = lookup_mid(act_cls, "hideKeyboard", "()V");
    const std::uint64_t get_caret = lookup_mid(act_cls, "getCaretPosition", "()I");
    const std::uint64_t set_caret = lookup_mid(act_cls, "setCaretPosition", "(I)V");
    const std::uint64_t set_sel = lookup_mid(act_cls, "setTextBoxSelection", "(II)V");
    const std::uint64_t set_backend = lookup_mid(act_cls, "setTextBoxBackend", "(Ljava/lang/String;)V");
    const std::uint64_t get_backend = lookup_mid(act_cls, "getTextBoxBackend", "()Ljava/lang/String;");
    const std::uint64_t get_kb_h = lookup_mid(act_cls, "getKeyboardHeight", "()F");
    const std::uint64_t lock_cur = lookup_mid(act_cls, "lockCursor", "()V");

    const std::uint64_t init_cn = jvm.CreateString("\xE4\xBD\xA0\xE5\xA5\xBD"); // "你好" (2 UTF-16 units)
    (void)CallJni(arena, thunks, env, 61, act, show_kb, init_cn, 16ULL, 1ULL, 0ULL, 1ULL, 0ULL);
    EXPECT(jvm.IsBedrockTextEditingActive() && jvm.IsTextEditingActive());
    EXPECT(CallJni(arena, thunks, env, 49, act, get_caret).x[0] == 2ULL);

    (void)CallJni(arena, thunks, env, 61, act, set_caret, 1ULL);
    EXPECT(CallJni(arena, thunks, env, 49, act, get_caret).x[0] == 1ULL);
    (void)CallJni(arena, thunks, env, 61, act, set_sel, 0ULL, 2ULL);
    const auto snap = jvm.GetBedrockTextBoxSnapshot();
    EXPECT(snap.selection_start == 0 && snap.selection_end == 2);

    // Lock-protected Bedrock text/key editing updates buffer & atomic caret fast-path together.
    const auto ins_res = jvm.HandleDesktopTextCharForBedrockTextBox(0x4E2DU); // replaces [0,2] -> '中'
    EXPECT(ins_res.consumed && ins_res.sync_text && ins_res.text_utf8 == "\xE4\xB8\xAD" &&
           ins_res.selection_start == 1 && ins_res.selection_end == 1);
    EXPECT(CallJni(arena, thunks, env, 49, act, get_caret).x[0] == 1ULL);
    DesktopInputEvent b_ev{};
    b_ev.kind = DesktopInputKind::KeyDown;
    b_ev.key_code = 67; // Backspace deletes '中' -> sync_text
    const auto bs1 = jvm.HandleDesktopKeyForBedrockTextBox(b_ev);
    EXPECT(bs1.consumed && bs1.sync_text && bs1.text_utf8.empty());
    const auto bs2 = jvm.HandleDesktopKeyForBedrockTextBox(b_ev); // empty -> send_backspace
    EXPECT(bs2.consumed && !bs2.sync_text && bs2.send_backspace);
    b_ev.key_code = 66; // Enter -> send_return
    const auto ret = jvm.HandleDesktopKeyForBedrockTextBox(b_ev);
    EXPECT(ret.consumed && ret.send_return && !ret.sync_text);
    b_ev.meta_state = nemc::kAndroidMetaShiftOn; // Shift+Enter in multiline -> inserts '\n'
    const auto nl = jvm.HandleDesktopKeyForBedrockTextBox(b_ev);
    EXPECT(nl.consumed && nl.sync_text && nl.text_utf8 == "\n");
    b_ev.meta_state = 0; b_ev.key_code = 111; // Escape passes through to Guest
    EXPECT(!jvm.HandleDesktopKeyForBedrockTextBox(b_ev).consumed);

    const std::uint64_t updated = jvm.CreateString("\xE4\xBD\xA0\xE5\xA5\xBD\xE4\xB8\x96\xE7\x95\x8C");
    (void)CallJni(arena, thunks, env, 61, act, set_backend, updated);
    const std::uint64_t got_backend = CallJni(arena, thunks, env, 34, act, get_backend).x[0];
    EXPECT(jvm.ReadStringHandle(got_backend) == "\xE4\xBD\xA0\xE5\xA5\xBD\xE4\xB8\x96\xE7\x95\x8C");
    EXPECT(CallJni(arena, thunks, env, 49, act, get_caret).x[0] == 4ULL);

    const GuestCpuState kb_h = CallJni(arena, thunks, env, 55, act, get_kb_h);
    EXPECT(kb_h.GetS(0) == 0.0f);

    // lockCursor auto-clears bedrock_kb_active; hideKeyboard also clears it.
    (void)CallJni(arena, thunks, env, 61, act, lock_cur);
    EXPECT(!jvm.IsBedrockTextEditingActive() && !jvm.IsTextEditingActive());
    (void)CallJni(arena, thunks, env, 61, act, show_kb, init_cn, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL);
    EXPECT(jvm.IsBedrockTextEditingActive());
    (void)CallJni(arena, thunks, env, 61, act, hide_kb);
    EXPECT(!jvm.IsBedrockTextEditingActive());

    // 2. Clipboard JNI round-trip (in-memory fallback in headless test).
    const std::uint64_t set_clip = lookup_mid(act_cls, "setClipboard", "(Ljava/lang/String;)V");
    const std::uint64_t copy_clip = lookup_mid(act_cls, "copyToClipboard", "([B)V");
    const std::uint64_t read_clip = lookup_mid(act_cls, "readFromClipboard", "()Ljava/lang/String;");
    (void)CallJni(arena, thunks, env, 61, act, set_clip, jvm.CreateString("clip-\xE4\xB8\xAD"));
    EXPECT(jvm.ReadStringHandle(CallJni(arena, thunks, env, 34, act, read_clip).x[0]) == "clip-\xE4\xB8\xAD");
    const std::string raw_bytes = "raw-bytes";
    const std::uint64_t arr = jvm.CreateByteArray(
        reinterpret_cast<const std::uint8_t*>(raw_bytes.data()), raw_bytes.size());
    (void)CallJni(arena, thunks, env, 61, act, copy_clip, arr);
    EXPECT(jvm.GetHostClipboardUtf8() == "raw-bytes");

    // 3. CocosUIKeyboard UTF-16 TextChar + Ctrl+A/C/V + Enter finish.
    constexpr GuestAddr kTextPc = 0x55551000ULL, kFinPc = 0x55552000ULL;
    jvm.SetCocosNativeCallbacks(CocosNativeCallbacks{.kb_on_text_changed = kTextPc, .kb_on_input_finish = kFinPc});
    const std::uint64_t kb_cls = jvm.FindOrCreateClass("com/mojang/minecraftpe/CocosUIKeyboard");
    const std::uint64_t kb_obj = CallJni(
        arena, thunks, env, 114, kb_cls,
        lookup_mid(kb_cls, "getInstance", "()Lcom/mojang/minecraftpe/CocosUIKeyboard;", true)).x[0];
    const std::uint64_t show_cc = lookup_mid(
        kb_cls, "showInputView", "(Ljava/lang/String;Ljava/lang/String;IIIIIIIIII)Z");
    EXPECT(CallJni(arena, thunks, env, 37, kb_obj, show_cc, jvm.CreateString(""), jvm.CreateString(""), 16ULL).x[0] == 1ULL);
    EXPECT(jvm.IsCocosTextEditingActive() && jvm.IsTextEditingActive());
    EXPECT(jvm.HandleDesktopTextCharForCocosKeyboard(0x4E2DU)); // '中'
    EXPECT(jvm.GetCocosTextBoxSnapshot().text_utf8 == "\xE4\xB8\xAD");
    DesktopInputEvent ev{};
    ev.kind = DesktopInputKind::KeyDown; ev.meta_state = nemc::kAndroidMetaCtrlOn; ev.key_code = 29; // Ctrl+A
    EXPECT(jvm.HandleDesktopKeyForCocosKeyboard(ev, false));
    ev.key_code = 31; // Ctrl+C
    EXPECT(jvm.HandleDesktopKeyForCocosKeyboard(ev, false));
    EXPECT(jvm.GetHostClipboardUtf8() == "\xE4\xB8\xAD");
    ev.meta_state = 0; ev.key_code = 66; // Enter
    EXPECT(jvm.HandleDesktopKeyForCocosKeyboard(ev, false));
    EXPECT(!jvm.IsCocosTextEditingActive());
    const std::uint64_t tick_mid = lookup_mid(act_cls, "tick", "()V");
    (void)CallJni(arena, thunks, env, 61, act, tick_mid);
    (void)CallJni(arena, thunks, env, 61, act, tick_mid);
    EXPECT(invoker.calls.size() == 2);
    EXPECT(invoker.calls[0].pc == kTextPc && invoker.calls[0].text == "\xE4\xB8\xAD");
    EXPECT(invoker.calls[1].pc == kFinPc && invoker.calls[1].text == "\xE4\xB8\xAD" && invoker.calls[1].x3 == 1ULL);

    // 4. Cocos in-game overlay flag via setRuntimeMsg & SetCocosUIHasFocus + postPyErrorDump Warn path.
    const std::uint64_t msg_mid = lookup_mid(act_cls, "setRuntimeMsg", "(Ljava/lang/String;)V");
    const std::uint64_t focus_mid = lookup_mid(act_cls, "SetCocosUIHasFocus", "(Z)V");
    const std::uint64_t pydump_mid = lookup_mid(act_cls, "postPyErrorDump", "(Ljava/lang/String;Ljava/lang/String;)V");
    (void)CallJni(arena, thunks, env, 61, act, msg_mid, jvm.CreateString("{\"cocos_overlay\":\"1\"}"));
    EXPECT(jvm.IsCocosIngameOverlayActive());
    (void)CallJni(arena, thunks, env, 61, act, msg_mid, jvm.CreateString("{\"cocos_overlay\":\"0\"}"));
    EXPECT(!jvm.IsCocosIngameOverlayActive());
    (void)CallJni(arena, thunks, env, 61, act, focus_mid, 1ULL);
    EXPECT(jvm.IsCocosIngameOverlayActive());
    (void)CallJni(arena, thunks, env, 61, act, focus_mid, 0ULL);
    EXPECT(!jvm.IsCocosIngameOverlayActive());
    (void)CallJni(arena, thunks, env, 61, act, pydump_mid,
                  jvm.CreateString("UnitTest"), jvm.CreateString("SampleError"));

    // 5. Headless graphics backend SetTextInputActive no-op & MainActivityBridge TextChar dispatch.
    auto headless = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    headless->SetTextInputActive(true);
    EXPECT(!headless->IsTextInputActive());
    MainActivityBridge bridge(jvm);
    nemc::jni::GameActivitySession sess{};
    DesktopInputEvent ch_ev{};
    ch_ev.kind = DesktopInputKind::TextChar;
    ch_ev.unicode_char = 0x4E2DU;
    const auto call = bridge.PrepareInputDispatch(sess, ch_ev);
    EXPECT(call.label == "Input.TextChar" && call.fn_ptr == 0);
}

} // namespace

void RunImeTextboxTests() {
    TestTextBoxStateUtf16AndEditing();
    TestBedrockAndCocosJniTextBoxAndOverlay();
}
