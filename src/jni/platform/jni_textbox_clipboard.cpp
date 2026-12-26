// SPDX-License-Identifier: Apache-2.0
// Implements Win32 CF_UNICODETEXT clipboard helpers and Bedrock TextBox/IME JNI hooks.
#include "jni/platform/jni_textbox_clipboard.hpp"
#include "nemc/common/utf_codec.hpp"

#include <array>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace nemc::jni::detail {

#ifdef _WIN32
bool TryWriteWin32ClipboardUtf8(std::string_view utf8) noexcept {
    if (!::OpenClipboard(nullptr)) return false;
    bool ok = false;
    if (::EmptyClipboard()) {
        const std::u16string u16 = nemc::Utf8ToUtf16(utf8);
        const std::size_t bytes = (u16.size() + 1U) * sizeof(char16_t);
        if (HGLOBAL hmem = ::GlobalAlloc(GMEM_MOVEABLE, bytes)) {
            if (void* dst = ::GlobalLock(hmem)) {
                if (!u16.empty()) std::memcpy(dst, u16.data(), u16.size() * sizeof(char16_t));
                static_cast<char16_t*>(dst)[u16.size()] = u'\0';
                ::GlobalUnlock(hmem);
                if (::SetClipboardData(CF_UNICODETEXT, hmem) != nullptr) ok = true;
                else ::GlobalFree(hmem);
            } else {
                ::GlobalFree(hmem);
            }
        }
    }
    ::CloseClipboard();
    return ok;
}

bool TryReadWin32ClipboardUtf8(std::string& out) {
    if (!::IsClipboardFormatAvailable(CF_UNICODETEXT) || !::OpenClipboard(nullptr)) return false;
    bool ok = false;
    if (HANDLE h = ::GetClipboardData(CF_UNICODETEXT)) {
        if (const auto* wptr = static_cast<const char16_t*>(::GlobalLock(h))) {
            std::size_t len = 0;
            while (len < 65536U && wptr[len] != u'\0') ++len;
            out = nemc::Utf16ToUtf8(std::u16string_view(wptr, len));
            ::GlobalUnlock(h);
            ok = true;
        }
    }
    ::CloseClipboard();
    return ok;
}
#endif

void ParseRuntimeMsgCocosOverlay(std::string_view msg, std::atomic<bool>& flag) noexcept {
    if (msg.find("\"cocos_overlay\":true") != std::string_view::npos ||
        msg.find("\"cocos_overlay\":\"true\"") != std::string_view::npos ||
        msg.find("\"cocos_overlay\":\"1\"") != std::string_view::npos ||
        msg.find("\"cocos_overlay\":1") != std::string_view::npos ||
        msg.find("nemc_cocos_overlay=1") != std::string_view::npos) {
        flag.store(true, std::memory_order_release);
    } else if (msg.find("\"cocos_overlay\":false") != std::string_view::npos ||
               msg.find("\"cocos_overlay\":\"false\"") != std::string_view::npos ||
               msg.find("\"cocos_overlay\":\"0\"") != std::string_view::npos ||
               msg.find("\"cocos_overlay\":0") != std::string_view::npos ||
               msg.find("nemc_cocos_overlay=0") != std::string_view::npos) {
        flag.store(false, std::memory_order_release);
    }
}

bool IsPrintableBedrockEditKey(std::int32_t kc, std::uint32_t meta) noexcept {
    if ((meta & (kAndroidMetaCtrlOn | kAndroidMetaAltOn)) != 0) return false;
    return (kc >= 7 && kc <= 16) || (kc >= 29 && kc <= 54) ||
           kc == 55 || kc == 56 || kc == 62 || (kc >= 68 && kc <= 76);
}

TextBoxSnapshot MakeTextBoxSnapshot(const thunk::TextBoxState& tb) {
    return TextBoxSnapshot{
        .text_utf8 = tb.TextUtf8(),
        .selection_start = tb.SelectionStart(),
        .selection_end = tb.SelectionEnd(),
        .caret_position = tb.CaretPosition(),
        .numbers_only = tb.IsNumbersOnly(),
        .multiline = tb.IsMultiline(),
    };
}

} // namespace nemc::jni::detail

namespace nemc::jni {

namespace {

enum class TextboxPrimAction : std::uint8_t {
    SetCocosOverlay,
    CopyToClipboard,
    GetCaretPosition,
    GetKeyFromKeyCode,
    GetKeyboardHeight,
    HideKeyboard,
    SetCaretPosition,
    SetTextBoxBackend,
    SetTextBoxSelection,
    ShowKeyboard,
};

struct TextboxPrimEntry {
    std::string_view name;
    TextboxPrimAction action;
};

constexpr std::array<TextboxPrimEntry, 13> kTextboxPrimTable = {{
    {"SetCocosUIHasFocus",        TextboxPrimAction::SetCocosOverlay},
    {"copyToClipboard",           TextboxPrimAction::CopyToClipboard},
    {"getCaretPosition",          TextboxPrimAction::GetCaretPosition},
    {"getKeyFromKeyCode",         TextboxPrimAction::GetKeyFromKeyCode},
    {"getKeyboardHeight",         TextboxPrimAction::GetKeyboardHeight},
    {"hideKeyboard",              TextboxPrimAction::HideKeyboard},
    {"setCaretPosition",          TextboxPrimAction::SetCaretPosition},
    {"setClipboard",              TextboxPrimAction::CopyToClipboard},
    {"setCocosIngameOverlayActive", TextboxPrimAction::SetCocosOverlay},
    {"setCocosUIHasFocus",        TextboxPrimAction::SetCocosOverlay},
    {"setTextBoxBackend",         TextboxPrimAction::SetTextBoxBackend},
    {"setTextBoxSelection",       TextboxPrimAction::SetTextBoxSelection},
    {"showKeyboard",              TextboxPrimAction::ShowKeyboard},
}};
static_assert(IsSortedDispatchTable(kTextboxPrimTable), "kTextboxPrimTable must stay sorted");

} // namespace

BedrockTextEditResult FakeJvm::HandleDesktopTextCharForBedrockTextBox(std::uint32_t unicode_char) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    BedrockTextEditResult out{};
    if (!impl_->bedrock_kb_active.load(std::memory_order_acquire)) return out;
    out.consumed = true;
    if (!impl_->bedrock_textbox.InsertChar(unicode_char)) return out;
    impl_->bedrock_caret_pos.store(
        static_cast<std::uint32_t>(impl_->bedrock_textbox.CaretPosition()), std::memory_order_release);
    out.sync_text = true;
    out.text_utf8 = impl_->bedrock_textbox.TextUtf8();
    out.selection_start = impl_->bedrock_textbox.SelectionStart();
    out.selection_end = impl_->bedrock_textbox.SelectionEnd();
    return out;
}

BedrockTextEditResult FakeJvm::HandleDesktopKeyForBedrockTextBox(const DesktopInputEvent& ev) {
    if (ev.kind == DesktopInputKind::TextChar) return HandleDesktopTextCharForBedrockTextBox(ev.unicode_char);
    BedrockTextEditResult out{};
    if (ev.kind != DesktopInputKind::KeyDown || ev.key_code == 111) return out;
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (!impl_->bedrock_kb_active.load(std::memory_order_acquire)) return out;

    auto& tb = impl_->bedrock_textbox;
    const bool shift = (ev.meta_state & kAndroidMetaShiftOn) != 0;
    const bool ctrl = (ev.meta_state & kAndroidMetaCtrlOn) != 0;
    auto fill_sync = [&]() {
        impl_->bedrock_caret_pos.store(
            static_cast<std::uint32_t>(tb.CaretPosition()), std::memory_order_release);
        out.sync_text = true;
        out.text_utf8 = tb.TextUtf8();
        out.selection_start = tb.SelectionStart();
        out.selection_end = tb.SelectionEnd();
    };

    out.consumed = true;
    if (ev.key_code == 66 || ev.key_code == 160) {
        if (shift && tb.IsMultiline()) {
            if (tb.InsertChar('\n')) fill_sync();
        } else {
            out.send_return = true;
        }
    } else if (ev.key_code == 67) {
        if (tb.Backspace()) fill_sync();
        else out.send_backspace = true;
    } else if (ev.key_code == 112) {
        if (tb.Delete()) fill_sync();
    } else if (ev.key_code == 21) {
        if (tb.MoveLeft(shift)) fill_sync();
    } else if (ev.key_code == 22) {
        if (tb.MoveRight(shift)) fill_sync();
    } else if (ev.key_code == 122) {
        if (tb.MoveHome(shift)) fill_sync();
    } else if (ev.key_code == 123) {
        if (tb.MoveEnd(shift)) fill_sync();
    } else if (ctrl && ev.key_code == 29) {
        if (tb.SelectAll()) fill_sync();
    } else if (ctrl && ev.key_code == 31) {
        if (const auto s = tb.CopySelectedUtf8(); !s.empty()) impl_->SetHostClipboardLocked(s);
    } else if (ctrl && ev.key_code == 52) {
        if (const auto s = tb.CutSelectedUtf8(); !s.empty()) {
            impl_->SetHostClipboardLocked(s);
            fill_sync();
        }
    } else if (ctrl && ev.key_code == 50) {
        if (tb.InsertUtf8(impl_->GetHostClipboardLocked())) fill_sync();
    } else if (!detail::IsPrintableBedrockEditKey(ev.key_code, ev.meta_state)) {
        out.consumed = false;
    }
    return out;
}

bool FakeJvm::Impl::TryHandleBedrockTextboxPrimCallLocked(const JniMemberRecord& m,
                                                          thunk::GuestCpuState& st,
                                                          JniCallStyle style,
                                                          std::size_t first_reg) {
    const auto* entry = FindDispatchEntry(kTextboxPrimTable, m.name);
    if (!entry) return false;

    switch (entry->action) {
        case TextboxPrimAction::ShowKeyboard: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 6);
            const std::string start_text = ExtractFirstStringArgLocked(args[0]);
            const std::int32_t max_len = static_cast<std::int32_t>(args[1]);
            const bool limit_input = (args[2] != 0);
            bedrock_textbox.Configure(
                start_text, (limit_input && max_len > 0) ? max_len : 0, args[3] != 0, args[4] != 0);
            bedrock_caret_pos.store(
                static_cast<std::uint32_t>(bedrock_textbox.CaretPosition()), std::memory_order_release);
            bedrock_kb_active.store(true, std::memory_order_release);
            return true;
        }
        case TextboxPrimAction::HideKeyboard:
            bedrock_kb_active.store(false, std::memory_order_release);
            return true;
        case TextboxPrimAction::SetTextBoxBackend: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            (void)bedrock_textbox.SetText(ExtractFirstStringArgLocked(args[0]));
            bedrock_caret_pos.store(
                static_cast<std::uint32_t>(bedrock_textbox.CaretPosition()), std::memory_order_release);
            return true;
        }
        case TextboxPrimAction::SetCaretPosition: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            bedrock_textbox.SetCaret(static_cast<std::int32_t>(args[0]));
            bedrock_caret_pos.store(
                static_cast<std::uint32_t>(bedrock_textbox.CaretPosition()), std::memory_order_release);
            return true;
        }
        case TextboxPrimAction::GetCaretPosition:
            st.x[0] = bedrock_caret_pos.load(std::memory_order_acquire);
            return true;
        case TextboxPrimAction::SetTextBoxSelection: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            bedrock_textbox.SetSelection(static_cast<std::int32_t>(args[0]), static_cast<std::int32_t>(args[1]));
            bedrock_caret_pos.store(
                static_cast<std::uint32_t>(bedrock_textbox.CaretPosition()), std::memory_order_release);
            return true;
        }
        case TextboxPrimAction::GetKeyboardHeight:
            st.SetS(0, 0.0f);
            return true;
        case TextboxPrimAction::GetKeyFromKeyCode:
            st.x[0] = 0;
            return true;
        case TextboxPrimAction::CopyToClipboard: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            if (m.sig.rfind("([B", 0) == 0) {
                std::vector<std::uint8_t> bytes;
                if (ReadByteArrayLocked(args[0], bytes)) {
                    SetHostClipboardLocked(
                        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
                }
            } else {
                SetHostClipboardLocked(ExtractFirstStringArgLocked(args[0]));
            }
            return true;
        }
        case TextboxPrimAction::SetCocosOverlay: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
            cocos_ingame_overlay_active.store(args[0] != 0, std::memory_order_release);
            return true;
        }
    }
    return false;
}

} // namespace nemc::jni
