// SPDX-License-Identifier: Apache-2.0
// Bridges L0 DesktopInputEvent structs into Guest JNI MotionEvent/KeyEvent objects for AGDK.
// Uses constexpr sorted dispatch tables for O(log N) input getter lookup.
#include "jni/jvm/fake_jvm_internal.hpp"

#include <array>
#include <bit>
#include <string_view>

namespace nemc::jni {

namespace {

constexpr std::uint64_t kSourceTouchscreen = kAndroidSourceTouchscreen;
constexpr std::uint64_t kSourceMouse = kAndroidSourceMouse;
constexpr std::uint64_t kSourceMouseRelative = kAndroidSourceMouseRelative;
constexpr std::uint64_t kSourceKeyboard = kAndroidSourceKeyboard;

std::int32_t MapMotionAction(const DesktopInputEvent& ev, bool touch_emulation) noexcept {
    switch (ev.kind) {
        case DesktopInputKind::PointerDown:  return kAndroidMotionActionDown;
        case DesktopInputKind::PointerUp:    return kAndroidMotionActionUp;
        case DesktopInputKind::PointerWheel: return kAndroidMotionActionScroll;
        case DesktopInputKind::PointerMove:
        default:
            if (touch_emulation || ev.is_relative) return kAndroidMotionActionMove;
            return (ev.button_mask == 0) ? kAndroidMotionActionHoverMove : kAndroidMotionActionMove;
    }
}

enum class InputGetterKind : std::uint8_t {
    ConstU64,
    ConstF32One,
    FieldU64,
    FieldU64MaskedLow8,
    FieldF32,
    Source,
    ActionButton,
    AxisValue,
};

struct InputGetterEntry {
    std::string_view name;
    InputGetterKind kind;
    const char* field_key = nullptr;
    std::uint64_t def_u64 = 0;
};

constexpr std::array<InputGetterEntry, 35> kInputGetterTable = {{
    {"getAction",         InputGetterKind::FieldU64,           "action",      0},
    {"getActionButton",   InputGetterKind::ActionButton,       nullptr,       0},
    {"getActionIndex",    InputGetterKind::ConstU64,           nullptr,       0},
    {"getActionMasked",   InputGetterKind::FieldU64MaskedLow8, "action",      0},
    {"getAxisValue",      InputGetterKind::AxisValue,          nullptr,       0},
    {"getButtonState",    InputGetterKind::FieldU64,           "buttonState", 0},
    {"getClassification", InputGetterKind::ConstU64,           nullptr,       0},
    {"getDeviceId",       InputGetterKind::ConstU64,           nullptr,       1},
    {"getDownTime",       InputGetterKind::FieldU64,           "downTime",    0},
    {"getEdgeFlags",      InputGetterKind::ConstU64,           nullptr,       0},
    {"getEventTime",      InputGetterKind::FieldU64,           "eventTime",   0},
    {"getFlags",          InputGetterKind::ConstU64,           nullptr,       0},
    {"getHistorySize",    InputGetterKind::ConstU64,           nullptr,       0},
    {"getKeyCode",        InputGetterKind::FieldU64,           "keyCode",     0},
    {"getMetaState",      InputGetterKind::FieldU64,           "metaState",   0},
    {"getModifiers",      InputGetterKind::FieldU64,           "metaState",   0},
    {"getPointerCount",   InputGetterKind::ConstU64,           nullptr,       1},
    {"getPointerId",      InputGetterKind::FieldU64,           "pointerId",   0},
    {"getPressure",       InputGetterKind::ConstF32One,        nullptr,       0},
    {"getRawX",           InputGetterKind::FieldF32,           "x",           0},
    {"getRawY",           InputGetterKind::FieldF32,           "y",           0},
    {"getRepeatCount",    InputGetterKind::FieldU64,           "repeatCount", 0},
    {"getScanCode",       InputGetterKind::FieldU64,           "scanCode",    0},
    {"getSize",           InputGetterKind::ConstF32One,        nullptr,       0},
    {"getSource",         InputGetterKind::Source,             nullptr,       0},
    {"getToolMajor",      InputGetterKind::ConstF32One,        nullptr,       0},
    {"getToolMinor",      InputGetterKind::ConstF32One,        nullptr,       0},
    {"getToolType",       InputGetterKind::FieldU64,           "toolType",    1},
    {"getTouchMajor",     InputGetterKind::ConstF32One,        nullptr,       0},
    {"getTouchMinor",     InputGetterKind::ConstF32One,        nullptr,       0},
    {"getUnicodeChar",    InputGetterKind::ConstU64,           nullptr,       0},
    {"getX",              InputGetterKind::FieldF32,           "x",           0},
    {"getXPrecision",     InputGetterKind::ConstF32One,        nullptr,       0},
    {"getY",              InputGetterKind::FieldF32,           "y",           0},
    {"getYPrecision",     InputGetterKind::ConstF32One,        nullptr,       0},
}};
static_assert(IsSortedDispatchTable(kInputGetterTable), "kInputGetterTable must stay sorted");

} // namespace

std::uint64_t FakeJvm::CreateMotionEvent(const DesktopInputEvent& ev,
                                         bool touch_emulation,
                                         std::int64_t down_time_ms) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    const std::uint64_t id = impl_->CreateObjectLocked("android/view/MotionEvent", {}, JniRefKind::Local);
    auto& f = impl_->objects[id].fields;
    const std::int32_t action = MapMotionAction(ev, touch_emulation);
    const bool is_mouse = !touch_emulation &&
                          (ev.is_relative ||
                           (ev.kind == DesktopInputKind::PointerWheel) ||
                           (ev.kind == DesktopInputKind::PointerUp) ||
                           (ev.button_mask != 0) ||
                           (ev.action_button != 0) ||
                           (action == kAndroidMotionActionHoverMove));
    const std::uint64_t source = touch_emulation
        ? kSourceTouchscreen
        : (ev.is_relative ? kSourceMouseRelative : (is_mouse ? kSourceMouse : kSourceTouchscreen));
    const std::uint32_t btn_state = touch_emulation ? 0U : ev.button_mask;
    const std::uint32_t act_btn = touch_emulation
        ? 0U
        : ((ev.action_button != 0) ? ev.action_button : ev.button_mask);
    const float axis_x = (!touch_emulation && ev.is_relative) ? ev.dx : ev.x;
    const float axis_y = (!touch_emulation && ev.is_relative) ? ev.dy : ev.y;
    const std::int64_t ms = ev.timestamp_ns / 1'000'000LL;
    const std::int64_t effective_down_ms = (down_time_ms > 0) ? down_time_ms : ms;
    f["action"] = static_cast<std::uint64_t>(static_cast<std::int64_t>(action));
    f["pointerId"] = touch_emulation ? 0ULL : static_cast<std::uint64_t>(static_cast<std::int64_t>(ev.pointer_id));
    f["source"] = source;
    f["toolType"] = touch_emulation ? 1ULL : (is_mouse ? 3ULL : 1ULL);
    f["buttonState"] = btn_state;
    f["actionButton"] = act_btn;
    f["metaState"] = ev.meta_state;
    f["eventTime"] = static_cast<std::uint64_t>(ms);
    f["downTime"] = static_cast<std::uint64_t>(effective_down_ms);
    f["x"] = std::bit_cast<std::uint32_t>(axis_x);
    f["y"] = std::bit_cast<std::uint32_t>(axis_y);
    f["dx"] = std::bit_cast<std::uint32_t>(touch_emulation ? 0.0f : ev.dx);
    f["dy"] = std::bit_cast<std::uint32_t>(touch_emulation ? 0.0f : ev.dy);
    f["wheelX"] = std::bit_cast<std::uint32_t>(touch_emulation ? 0.0f : ev.wheel_x);
    f["wheelY"] = std::bit_cast<std::uint32_t>(touch_emulation ? 0.0f : ev.wheel_y);
    return id;
}

std::uint64_t FakeJvm::CreateKeyEvent(const DesktopInputEvent& ev) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    const std::uint64_t id = impl_->CreateObjectLocked("android/view/KeyEvent", {}, JniRefKind::Local);
    auto& f = impl_->objects[id].fields;
    const std::int32_t action = (ev.kind == DesktopInputKind::KeyUp)
        ? kAndroidKeyActionUp : kAndroidKeyActionDown;
    const std::int64_t ms = ev.timestamp_ns / 1'000'000LL;
    f["action"] = static_cast<std::uint64_t>(static_cast<std::int64_t>(action));
    f["keyCode"] = static_cast<std::uint64_t>(static_cast<std::int64_t>(ev.key_code));
    f["scanCode"] = ev.scan_code;
    f["metaState"] = ev.meta_state;
    f["repeatCount"] = static_cast<std::uint64_t>(static_cast<std::int64_t>(ev.repeat_count));
    f["source"] = kSourceKeyboard;
    f["eventTime"] = static_cast<std::uint64_t>(ms);
    f["downTime"] = static_cast<std::uint64_t>(ms);
    return id;
}

void FakeJvm::DeleteLocalRef(std::uint64_t handle) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->DeleteRefLocked(handle);
}

bool FakeJvm::Impl::TryHandleInputEventGetterLocked(std::uint64_t obj_id,
                                                    std::string_view nm,
                                                    thunk::GuestCpuState& st,
                                                    JniCallStyle style,
                                                    std::size_t first_reg) const {
    const auto oit = objects.find(obj_id);
    if (oit == objects.end()) return false;
    const auto cit = class_names_by_id.find(oit->second.class_id);
    if (cit == class_names_by_id.end()) return false;
    const bool is_motion = (cit->second == "android/view/MotionEvent");
    const bool is_key = (cit->second == "android/view/KeyEvent");
    if (!is_motion && !is_key) return false;

    const auto* entry = FindDispatchEntry(kInputGetterTable, nm);
    if (!entry) return false;

    const auto& f = oit->second.fields;
    auto get_u64 = [&](const char* key, std::uint64_t def_val = 0) -> std::uint64_t {
        if (auto it = f.find(key); it != f.end()) return it->second;
        return def_val;
    };
    auto get_f32 = [&](const char* key, float def_val = 0.0f) -> float {
        if (auto it = f.find(key); it != f.end()) {
            return std::bit_cast<float>(static_cast<std::uint32_t>(it->second));
        }
        return def_val;
    };

    switch (entry->kind) {
        case InputGetterKind::ConstU64:
            st.x[0] = entry->def_u64;
            return true;
        case InputGetterKind::ConstF32One:
            st.SetS(0, 1.0f);
            return true;
        case InputGetterKind::FieldU64:
            st.x[0] = get_u64(entry->field_key, entry->def_u64);
            return true;
        case InputGetterKind::FieldU64MaskedLow8:
            st.x[0] = get_u64(entry->field_key, entry->def_u64) & 0xFFULL;
            return true;
        case InputGetterKind::FieldF32:
            st.SetS(0, get_f32(entry->field_key));
            return true;
        case InputGetterKind::Source:
            st.x[0] = get_u64("source", is_key ? kSourceKeyboard : kSourceTouchscreen);
            return true;
        case InputGetterKind::ActionButton:
            st.x[0] = get_u64("actionButton", get_u64("buttonState"));
            return true;
        case InputGetterKind::AxisValue: {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            switch (static_cast<std::int32_t>(args[0])) {
                case 0:  st.SetS(0, get_f32("x")); break;
                case 1:  st.SetS(0, get_f32("y")); break;
                case 2:
                case 3:  st.SetS(0, 1.0f); break;
                case 9:  st.SetS(0, get_f32("wheelY")); break;
                case 10: st.SetS(0, get_f32("wheelX")); break;
                case 27: st.SetS(0, get_f32("dx")); break;
                case 28: st.SetS(0, get_f32("dy")); break;
                default: st.SetS(0, 0.0f); break;
            }
            return true;
        }
    }
    return false;
}

std::string FakeJvm::Impl::ExtractFirstStringArgLocked(std::uint64_t raw_x3) const {
    auto lookup = [&](std::uint64_t h) -> const std::string* {
        if (auto it = objects.find(h); it != objects.end() && it->second.kind == JniObjKind::String) {
            return &it->second.text;
        }
        return nullptr;
    };
    if (const auto* s = lookup(raw_x3)) return *s;
    if (raw_x3 != 0 && arena.Contains(raw_x3, 8)) {
        std::uint64_t direct = 0;
        if (arena.ReadBytes(raw_x3, &direct, 8)) {
            if (const auto* s = lookup(direct)) return *s;
        }
        // AAPCS64 va_list: { void* stack; void* gr_top; void* vr_top; int gr_offs; int vr_offs; }
        if (arena.Contains(raw_x3, 32)) {
            GuestAddr gr_top = 0;
            std::int32_t gr_offs = 0;
            if (arena.ReadBytes(raw_x3 + 8, &gr_top, 8) && arena.ReadBytes(raw_x3 + 24, &gr_offs, 4) &&
                gr_offs < 0 && gr_offs >= -64) {
                const GuestAddr slot_va = static_cast<GuestAddr>(static_cast<std::int64_t>(gr_top) + gr_offs);
                std::uint64_t va_h = 0;
                if (arena.ReadBytes(slot_va, &va_h, 8)) {
                    if (const auto* s = lookup(va_h)) return *s;
                }
            }
        }
    }
    return {};
}

std::uint64_t FakeJvm::Impl::DecodeBase64ToByteArrayLocked(std::string_view input) {
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+' || c == '-') return 62;
        if (c == '/' || c == '_') return 63;
        return -1;
    };
    std::vector<std::uint8_t> out;
    out.reserve((input.size() * 3) / 4);
    int acc = 0;
    int bits = -8;
    for (unsigned char c : input) {
        if (c == '=') break;
        const int v = val(c);
        if (v < 0) continue;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<std::uint8_t>((acc >> bits) & 0xFF));
            bits -= 8;
        }
    }
    const std::uint64_t arr = CreateArrayLocked(
        JniObjKind::ByteArray, static_cast<std::uint32_t>(out.size()), 1);
    if (arr != 0 && !out.empty()) {
        (void)arena.WriteBytes(objects[arr].guest_data, out.data(), out.size());
    }
    return arr;
}

} // namespace nemc::jni
