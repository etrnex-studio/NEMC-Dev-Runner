// SPDX-License-Identifier: Apache-2.0
// Implements CocosUIMTextFont bitmap rasterization, CocosUIKeyboard IME bridge, and CocosUI JNI hooks.
// Releases FakeJvm::Impl::mu before re-entering Guest nativeInitBitmapDC to prevent lock recursion.
#include "jni/cocos/jni_cocos_media_stub.hpp"
#include "jni/jvm/fake_jvm_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <bit>
#include <cstdint>

namespace nemc::jni {

namespace {

char MapAndroidKeyCodeToAscii(std::int32_t key_code, std::uint32_t meta_state) noexcept {
    const bool shift = (meta_state & kAndroidMetaShiftOn) != 0;
    if (key_code >= 29 && key_code <= 54) {
        return static_cast<char>((shift ? 'A' : 'a') + (key_code - 29));
    }
    if (key_code >= 7 && key_code <= 16) {
        static constexpr const char* kShiftedDigits = ")!@#$%^&*(";
        return shift ? kShiftedDigits[key_code - 7] : static_cast<char>('0' + (key_code - 7));
    }
    switch (key_code) {
        case 62: return ' ';
        case 55: return shift ? '<' : ',';
        case 56: return shift ? '>' : '.';
        case 69: return shift ? '_' : '-';
        case 70: return shift ? '+' : '=';
        case 71: return shift ? '{' : '[';
        case 72: return shift ? '}' : ']';
        case 73: return shift ? '|' : '\\';
        case 74: return shift ? ':' : ';';
        case 75: return shift ? '"' : '\'';
        case 76: return shift ? '?' : '/';
        default: return '\0';
    }
}

} // namespace

void FakeJvm::SetCocosNativeCallbacks(const CocosNativeCallbacks& cbs) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->cocos_cbs = cbs;
    if (cbs.font_init_bitmap_dc == 0) {
        if (auto cit = impl_->classes_by_name.find("com/mojang/minecraftpe/CocosUIMTextFont");
            cit != impl_->classes_by_name.end()) {
            auto& fields = impl_->objects[cit->second].fields;
            if (auto fit = fields.find("__nemc_font_transfer_arr");
                fit != fields.end() && fit->second != 0 && fields["__nemc_font_transfer_busy"] == 0) {
                if (auto oit = impl_->objects.find(fit->second); oit != impl_->objects.end()) {
                    oit->second.ref_count = 1;
                }
                impl_->DeleteRefLocked(fit->second);
                fit->second = 0;
            }
        }
    }
}

void FakeJvm::SetCocosExtraCallbacks(GuestAddr cclive_on_notify,
                                     GuestAddr webview_did_finish,
                                     GuestAddr webview_did_fail) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->cocos_cclive_on_notify = cclive_on_notify;
    impl_->cocos_webview_did_finish = webview_did_finish;
    impl_->cocos_webview_did_fail = webview_did_fail;
}

std::vector<GuestTickAction> FakeJvm::TakePendingCocosMainThreadCallbacks() {
    if (!impl_->has_pending_cocos_callbacks.load(std::memory_order_acquire)) return {};
    std::lock_guard<std::mutex> lock(impl_->mu);
    std::vector<GuestTickAction> out;
    out.swap(impl_->pending_cocos_callbacks);
    impl_->has_pending_cocos_callbacks.store(false, std::memory_order_release);
    return out;
}

std::size_t FakeJvm::DrainPendingCocosMainThreadCallbacks() {
    auto actions = TakePendingCocosMainThreadCallbacks();
    std::size_t ran = 0;
    auto* inv = impl_->thunks.callback_invoker();
    for (const auto& act : actions) {
        if (act.fn_ptr != 0 && inv != nullptr) {
            auto r = inv->InvokeGuestCallback(act.fn_ptr, act.x0, act.x1, act.x2, act.x3, act.x4);
            if (!r) log::Warn("CocosUI", act.label + " STOP: " + r.error());
            ++ran;
        }
        if (act.cleanup_ref != 0) DeleteLocalRef(act.cleanup_ref);
    }
    return ran;
}

CocosJniStats FakeJvm::GetCocosStats() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->cocos_stats;
}

bool FakeJvm::IsCocosKeyboardActive() const noexcept {
    return impl_->cocos_kb_active.load(std::memory_order_acquire);
}
bool FakeJvm::IsCocosTextEditingActive() const noexcept {
    return impl_->cocos_kb_active.load(std::memory_order_acquire);
}
void FakeJvm::SetCocosTextEditingActive(bool active) noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->cocos_kb_active.store(active, std::memory_order_release);
    impl_->cocos_stats.keyboard_active = active;
}
TextBoxSnapshot FakeJvm::GetCocosTextBoxSnapshot() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    const auto& tb = impl_->cocos_textbox;
    return TextBoxSnapshot{tb.TextUtf8(), tb.SelectionStart(), tb.SelectionEnd(),
                           tb.CaretPosition(), tb.IsNumbersOnly(), tb.IsMultiline()};
}
bool FakeJvm::IsCocosIngameOverlayActive() const noexcept {
    return impl_->cocos_ingame_overlay_active.load(std::memory_order_acquire);
}
void FakeJvm::SetCocosIngameOverlayActive(bool active) noexcept {
    impl_->cocos_ingame_overlay_active.store(active, std::memory_order_release);
}

std::uint64_t FakeJvm::CreateByteArray(const std::uint8_t* data, std::size_t length) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    const std::uint64_t arr = impl_->CreateArrayLocked(
        JniObjKind::ByteArray, static_cast<std::uint32_t>(length), 1);
    if (arr != 0 && data != nullptr && length > 0) {
        (void)impl_->arena.WriteBytes(impl_->objects[arr].guest_data, data, length);
    }
    return arr;
}

bool FakeJvm::HandleDesktopTextCharForCocosKeyboard(std::uint32_t unicode_char) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (!impl_->cocos_kb_active.load(std::memory_order_acquire)) return false;
    if (!impl_->cocos_textbox.InsertChar(unicode_char)) return true;
    if (impl_->cocos_cbs.kb_on_text_changed != 0) {
        const std::uint64_t kb_cls = impl_->FindOrCreateClassLocked("com/mojang/minecraftpe/CocosUIKeyboard");
        const std::uint64_t jstr = impl_->CreateStringLocked(impl_->cocos_textbox.TextUtf8());
        impl_->PushTickActionLocked(GuestTickAction{
            .label = "CocosUIKeyboard.OnTextChanged", .fn_ptr = impl_->cocos_cbs.kb_on_text_changed,
            .x0 = impl_->jni_env_ptr, .x1 = kb_cls, .x2 = jstr, .cleanup_ref = jstr,
        });
        ++impl_->cocos_stats.keyboard_events_sent;
    }
    return true;
}

bool FakeJvm::HandleDesktopKeyForCocosKeyboard(const DesktopInputEvent& ev, bool allow_ascii_fallback) {
    if (ev.kind == DesktopInputKind::TextChar) return HandleDesktopTextCharForCocosKeyboard(ev.unicode_char);
    if (ev.kind != DesktopInputKind::KeyDown) return false;
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (!impl_->cocos_kb_active.load(std::memory_order_acquire)) return false;

    const std::uint64_t kb_cls = impl_->FindOrCreateClassLocked("com/mojang/minecraftpe/CocosUIKeyboard");
    if (ev.key_code == 66 || ev.key_code == 160 || ev.key_code == 111) {
        const bool confirmed = (ev.key_code != 111);
        impl_->cocos_kb_active.store(false, std::memory_order_release);
        impl_->cocos_stats.keyboard_active = false;
        if (impl_->cocos_cbs.kb_on_input_finish != 0) {
            const std::uint64_t jstr = impl_->CreateStringLocked(impl_->cocos_textbox.TextUtf8());
            impl_->PushTickActionLocked(GuestTickAction{
                .label = "CocosUIKeyboard.OnInputFinish", .fn_ptr = impl_->cocos_cbs.kb_on_input_finish,
                .x0 = impl_->jni_env_ptr, .x1 = kb_cls, .x2 = jstr, .x3 = confirmed ? 1ULL : 0ULL,
                .cleanup_ref = jstr,
            });
            ++impl_->cocos_stats.keyboard_events_sent;
        }
        return true;
    }

    const bool shift = (ev.meta_state & kAndroidMetaShiftOn) != 0;
    const bool ctrl = (ev.meta_state & kAndroidMetaCtrlOn) != 0;
    bool text_changed = false;
    bool consumed = true;
    if (ev.key_code == 67) text_changed = impl_->cocos_textbox.Backspace();
    else if (ev.key_code == 112) text_changed = impl_->cocos_textbox.Delete();
    else if (ev.key_code == 21) (void)impl_->cocos_textbox.MoveLeft(shift);
    else if (ev.key_code == 22) (void)impl_->cocos_textbox.MoveRight(shift);
    else if (ev.key_code == 122) (void)impl_->cocos_textbox.MoveHome(shift);
    else if (ev.key_code == 123) (void)impl_->cocos_textbox.MoveEnd(shift);
    else if (ctrl && ev.key_code == 29) (void)impl_->cocos_textbox.SelectAll();
    else if (ctrl && ev.key_code == 31) {
        if (const std::string sel = impl_->cocos_textbox.CopySelectedUtf8(); !sel.empty()) {
            impl_->SetHostClipboardLocked(sel);
        }
    } else if (ctrl && ev.key_code == 52) {
        if (const std::string sel = impl_->cocos_textbox.CutSelectedUtf8(); !sel.empty()) {
            impl_->SetHostClipboardLocked(sel);
            text_changed = true;
        }
    } else if (ctrl && ev.key_code == 50) {
        text_changed = impl_->cocos_textbox.InsertUtf8(impl_->GetHostClipboardLocked());
    } else if (allow_ascii_fallback) {
        const char ch = MapAndroidKeyCodeToAscii(ev.key_code, ev.meta_state);
        if (ch == '\0') return false;
        text_changed = impl_->cocos_textbox.InsertChar(static_cast<std::uint32_t>(static_cast<unsigned char>(ch)));
    } else {
        consumed = (MapAndroidKeyCodeToAscii(ev.key_code, ev.meta_state) != '\0');
    }

    if (text_changed && impl_->cocos_cbs.kb_on_text_changed != 0) {
        const std::uint64_t jstr = impl_->CreateStringLocked(impl_->cocos_textbox.TextUtf8());
        impl_->PushTickActionLocked(GuestTickAction{
            .label = "CocosUIKeyboard.OnTextChanged", .fn_ptr = impl_->cocos_cbs.kb_on_text_changed,
            .x0 = impl_->jni_env_ptr, .x1 = kb_cls, .x2 = jstr, .cleanup_ref = jstr,
        });
        ++impl_->cocos_stats.keyboard_events_sent;
    }
    return consumed;
}

bool FakeJvm::Impl::TryHandleCocosObjectCallLocked(std::uint64_t receiver_id,
                                                   const JniMemberRecord& m,
                                                   const std::string& ret_cls,
                                                   std::uint64_t& out_obj) {
    std::string cls;
    if (auto oit = objects.find(receiver_id); oit != objects.end()) {
        if (auto cit = class_names_by_id.find(oit->second.class_id); cit != class_names_by_id.end()) {
            cls = cit->second;
        }
    } else if (auto cit = class_names_by_id.find(m.class_id); cit != class_names_by_id.end()) {
        cls = cit->second;
    }

    if (m.name == "getInstance" &&
        (cls == "com/mojang/minecraftpe/CocosUIMTextFont" ||
         ret_cls == "com/mojang/minecraftpe/CocosUIMTextFont")) {
        if (cocos_font_handle == 0) {
            cocos_font_handle = CreateObjectLocked("com/mojang/minecraftpe/CocosUIMTextFont");
        }
        out_obj = cocos_font_handle;
        return true;
    }
    if (m.name == "getInstance" &&
        (cls == "com/mojang/minecraftpe/CocosUIKeyboard" ||
         ret_cls == "com/mojang/minecraftpe/CocosUIKeyboard")) {
        if (cocos_kb_handle == 0) cocos_kb_handle = CreateObjectLocked("com/mojang/minecraftpe/CocosUIKeyboard");
        out_obj = cocos_kb_handle;
        return true;
    }
    if (TryHandleCocosMediaObjectCallLocked(cls, m, ret_cls, out_obj)) {
        return true;
    }
    if (m.name == "getSafeInsetLeftRight" && ret_cls == "android/graphics/Rect") {
        const std::uint64_t rect = CreateObjectLocked("android/graphics/Rect", {}, JniRefKind::Local);
        auto& f = objects[rect].fields;
        f["left"] = 0;
        f["top"] = 0;
        f["right"] = 0;
        f["bottom"] = 0;
        out_obj = rect;
        return true;
    }
    return false;
}

bool FakeJvm::Impl::TryHandleCocosPrimCallLocked(std::uint64_t receiver_id,
                                                 const JniMemberRecord& m,
                                                 thunk::GuestCpuState& st,
                                                 JniCallStyle style,
                                                 std::size_t first_reg,
                                                 PendingCocosFontTask& out_font_task) {
    std::string cls;
    if (auto oit = objects.find(receiver_id); oit != objects.end()) {
        if (auto cit = class_names_by_id.find(oit->second.class_id); cit != class_names_by_id.end()) {
            cls = cit->second;
        }
    } else if (auto cit = class_names_by_id.find(m.class_id); cit != class_names_by_id.end()) {
        cls = cit->second;
    }

    if (m.name == "checkIsCocosEnabled") {
        st.x[0] = cfg.cocos_enabled ? 1ULL : 0ULL;
        return true;
    }
    if (m.name == "SetCocosUIHasFocus" || m.name == "setCocosUIHasFocus") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        cocos_ingame_overlay_active.store(args[0] != 0, std::memory_order_release);
        return true;
    }
    if (m.name == "createTextBitmap") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
        out_font_task.pending = true;
        if (m.sig.rfind("(Ljava/lang/String;", 0) == 0) {
            out_font_task.direct_text = ExtractFirstStringArgLocked(args[0]);
            out_font_task.font_size = static_cast<std::int32_t>(args[1] > 0 ? args[1] : 24ULL);
        } else {
            out_font_task.codepoint = static_cast<std::uint32_t>(args[0]);
            out_font_task.font_size = static_cast<std::int32_t>(args[1]);
        }
        st.x[0] = 0;
        return true;
    }
    if (cls == "com/mojang/minecraftpe/CocosUIKeyboard" ||
        m.name == "showInputView" || m.name == "closeInputView" ||
        m.name == "createEditBox" || m.name == "closeEditBox") {
        if (m.name == "showInputView" || m.name == "createEditBox") {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 5);
            const std::string init_text = ExtractFirstStringArgLocked(args[0]);
            const std::int32_t max_len = static_cast<std::int32_t>(args[2]);
            cocos_textbox.Configure(init_text, max_len > 0 ? max_len : 0, false, false);
            cocos_kb_active.store(true, std::memory_order_release);
            cocos_stats.keyboard_active = true;
            log::Info("CocosUI", "CocosUIKeyboard." + m.name + " opened (text_len=" +
                                     std::to_string(init_text.size()) + ")");
            st.x[0] = 1ULL;
            return true;
        }
        if (m.name == "setEditTextString") {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            (void)cocos_textbox.SetText(ExtractFirstStringArgLocked(args[0]));
            return true;
        }
        if (m.name == "closeInputView" || m.name == "closeEditBox") {
            cocos_kb_active.store(false, std::memory_order_release);
            cocos_stats.keyboard_active = false;
            st.x[0] = 1ULL;
            return true;
        }
        if (m.name == "getKeyboardLeft" || m.name == "getKeyboardRight") {
            st.x[0] = 0ULL;
            return true;
        }
    }
    return TryHandleCocosMediaPrimCallLocked(cls, m, st, style, first_reg);
}

void FakeJvm::Impl::ExecuteCocosFontBitmapTask(const PendingCocosFontTask& task) {
    constexpr std::size_t kMinReusableFontBytes = 4096U;
    constexpr std::size_t kMaxReusableFontBytes = 512ULL * 1024ULL;
    const float font_px = std::clamp(static_cast<float>(task.font_size > 0 ? task.font_size : 24), 4.0f, 256.0f);
    const thunk::IFontRasterizer* rasterizer = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu);
        rasterizer = cfg.font_rasterizer;
    }
    std::unique_ptr<thunk::IFontRasterizer> owned_fallback;
    if (!rasterizer) {
        owned_fallback = thunk::CreateHeadlessFontRasterizer();
        rasterizer = owned_fallback.get();
    }

    thunk::FontBitmap bmp{};
    if (!task.direct_text.empty()) {
        thunk::FontRasterizeRequest req{};
        req.text = task.direct_text;
        req.font_size = font_px;
        req.premultiply_alpha = true;
        req.tight_glyph_metrics = true;
        bmp = rasterizer->Rasterize(req);
    } else {
        bmp = rasterizer->RasterizeCodepoint(task.codepoint, font_px);
    }

    const std::uint32_t needed_bytes = (!bmp.rgba.empty() && bmp.width > 0 && bmp.height > 0)
        ? static_cast<std::uint32_t>(bmp.rgba.size()) : 0U;
    if (needed_bytes == 0U) {
        bmp.width = 0;
        bmp.height = 0;
    }

    std::uint64_t byte_arr = 0;
    std::uint64_t font_cls = 0;
    GuestAddr init_dc_fn = 0;
    GuestAddr env_va = 0;
    bool using_reused = false;
    {
        std::lock_guard<std::mutex> lock(mu);
        font_cls = FindOrCreateClassLocked("com/mojang/minecraftpe/CocosUIMTextFont");
        init_dc_fn = cocos_cbs.font_init_bitmap_dc;
        env_va = jni_env_ptr;
        auto& cls_fields = objects[font_cls].fields;
        if (needed_bytes <= kMaxReusableFontBytes && cls_fields["__nemc_font_transfer_busy"] == 0ULL) {
            cls_fields["__nemc_font_transfer_busy"] = 1ULL;
            using_reused = true;
            std::uint64_t reused_id = cls_fields["__nemc_font_transfer_arr"];
            auto oit = (reused_id != 0) ? objects.find(reused_id) : objects.end();
            const bool shared_clone = (oit != objects.end() &&
                                       guest_buf_refs.contains(oit->second.guest_data) &&
                                       guest_buf_refs[oit->second.guest_data].ref_count > 1U);
            if (oit == objects.end() || oit->second.guest_data == 0 ||
                needed_bytes > oit->second.guest_alloc_size || shared_clone) {
                if (oit != objects.end()) {
                    oit->second.ref_count = 1;
                    DeleteRefLocked(reused_id);
                }
                reused_id = 0;
                const std::size_t alloc_cap = std::bit_ceil(
                    std::max<std::size_t>(needed_bytes, kMinReusableFontBytes));
                const GuestAddr buf = AllocGuestBufferLocked(alloc_cap, 16);
                if (buf != 0) {
                    RetainGuestBufferLocked(buf, alloc_cap);
                    const std::uint64_t arr_cls = FindOrCreateClassLocked("[B");
                    reused_id = next_handle++;
                    objects[reused_id] = JniObjectRecord{
                        .id = reused_id, .kind = JniObjKind::ByteArray, .ref_kind = JniRefKind::Global,
                        .class_id = arr_cls, .ref_count = 2, .guest_data = buf,
                        .byte_length = needed_bytes, .guest_alloc_size = alloc_cap,
                        .element_count = needed_bytes, .element_size = 1,
                    };
                }
                objects[font_cls].fields["__nemc_font_transfer_arr"] = reused_id;
            }
            if (reused_id != 0) {
                auto& rec = objects[reused_id];
                rec.ref_count = 2; // Guard persistent transfer handle against Guest DeleteLocalRef.
                rec.byte_length = needed_bytes;
                rec.element_count = needed_bytes;
                if (needed_bytes > 0U) {
                    (void)arena.WriteBytes(rec.guest_data, bmp.rgba.data(), needed_bytes);
                }
                byte_arr = reused_id;
            }
        } else {
            byte_arr = CreateArrayLocked(JniObjKind::ByteArray, needed_bytes, 1);
            if (byte_arr != 0 && needed_bytes > 0U) {
                (void)arena.WriteBytes(objects[byte_arr].guest_data, bmp.rgba.data(), needed_bytes);
            }
        }
        ++cocos_stats.font_bitmaps_rendered;
    }

    if (init_dc_fn != 0 && thunks.callback_invoker() != nullptr) {
        auto res = thunks.callback_invoker()->InvokeGuestCallback(
            init_dc_fn, env_va, font_cls, bmp.width, bmp.height, byte_arr);
        if (!res) log::Warn("CocosUI", "CocosUIMTextFont.nativeInitBitmapDC STOP: " + res.error());
    }
    if (using_reused) {
        std::lock_guard<std::mutex> lock(mu);
        if (auto cit = objects.find(font_cls); cit != objects.end()) {
            cit->second.fields["__nemc_font_transfer_busy"] = 0ULL;
        }
    } else if (byte_arr != 0) {
        std::lock_guard<std::mutex> lock(mu);
        DeleteRefLocked(byte_arr);
    }
}

} // namespace nemc::jni
