// SPDX-License-Identifier: Apache-2.0
// L0 DAG-safe desktop input event model bridged from L2 graphics backends to L3 GameActivity.
// Carries native mouse/relative-look, wheel, keyboard (AKEYCODE), resize, focus, and mode toggle.
#pragma once

#include "nemc/common/types.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace nemc {

enum class InputMode : std::uint8_t {
    NativeKbMouse = 0,
    TouchEmulation = 1,
};

[[nodiscard]] inline const char* InputModeName(InputMode mode) noexcept {
    switch (mode) {
        case InputMode::NativeKbMouse:  return "native";
        case InputMode::TouchEmulation: return "touch";
    }
    return "native";
}

[[nodiscard]] inline Result<InputMode> ParseInputMode(std::string_view raw) {
    if (raw.empty() || raw == "native" || raw == "kbmouse") {
        return Result<InputMode>::Ok(InputMode::NativeKbMouse);
    }
    if (raw == "touch" || raw == "touch-emulation") {
        return Result<InputMode>::Ok(InputMode::TouchEmulation);
    }
    return Result<InputMode>::Err(
        "Unknown --input-mode '" + std::string(raw) + "' (expected 'native' or 'touch')");
}

enum class DesktopInputKind : std::uint8_t {
    PointerDown = 0,
    PointerMove = 1,
    PointerUp = 2,
    PointerWheel = 3,
    KeyDown = 4,
    KeyUp = 5,
    WindowResize = 6,
    WindowFocus = 7,
    CloseRequested = 8,
    ToggleInputMode = 9,
    TextChar = 10,
};

inline constexpr std::int32_t kAndroidMotionActionDown = 0;
inline constexpr std::int32_t kAndroidMotionActionUp = 1;
inline constexpr std::int32_t kAndroidMotionActionMove = 2;
inline constexpr std::int32_t kAndroidMotionActionCancel = 3;
inline constexpr std::int32_t kAndroidMotionActionHoverMove = 7;
inline constexpr std::int32_t kAndroidMotionActionScroll = 8;
inline constexpr std::int32_t kAndroidMotionActionButtonPress = 11;
inline constexpr std::int32_t kAndroidMotionActionButtonRelease = 12;

inline constexpr std::uint32_t kAndroidSourceKeyboard = 257U;
inline constexpr std::uint32_t kAndroidSourceTouchscreen = 4098U;
inline constexpr std::uint32_t kAndroidSourceMouse = 8194U;
inline constexpr std::uint32_t kAndroidSourceMouseRelative = 131076U;

inline constexpr std::int32_t kAndroidKeyActionDown = 0;
inline constexpr std::int32_t kAndroidKeyActionUp = 1;

inline constexpr std::uint32_t kAndroidMetaShiftOn = 0x00000001U;
inline constexpr std::uint32_t kAndroidMetaAltOn = 0x00000002U;
inline constexpr std::uint32_t kAndroidMetaCtrlOn = 0x00001000U;

inline constexpr std::uint32_t kPointerButtonPrimary = 1U << 0;
inline constexpr std::uint32_t kPointerButtonSecondary = 1U << 1;
inline constexpr std::uint32_t kPointerButtonMiddle = 1U << 2;
inline constexpr std::uint32_t kPointerButtonBack = 1U << 3;    // Android MotionEvent.BUTTON_BACK (0x08)
inline constexpr std::uint32_t kPointerButtonForward = 1U << 4; // Android MotionEvent.BUTTON_FORWARD (0x10)

// Portable Win32 VK_* -> Android AKEYCODE_* translator (L0, no <windows.h> dependency).
[[nodiscard]] constexpr std::int32_t TranslateWin32VkToAndroidKeyCode(
    std::uint32_t vk, bool is_extended = false) noexcept {
    if (vk == 0x10U) return 59; // VK_SHIFT (caller may disambiguate VK_RSHIFT via scancode)
    if (vk == 0x11U) return is_extended ? 114 : 113; // VK_CONTROL -> RCTRL / LCTRL
    if (vk == 0x12U) return is_extended ? 58 : 57;   // VK_MENU    -> RALT  / LALT
    if (vk >= 0x41U && vk <= 0x5AU) return 29 + static_cast<std::int32_t>(vk - 0x41U); // 'A'..'Z'
    if (vk >= 0x30U && vk <= 0x39U) return 7 + static_cast<std::int32_t>(vk - 0x30U);  // '0'..'9'
    if (vk >= 0x60U && vk <= 0x69U) return 144 + static_cast<std::int32_t>(vk - 0x60U); // VK_NUMPAD0..9
    if (vk >= 0x70U && vk <= 0x7BU) return 131 + static_cast<std::int32_t>(vk - 0x70U); // VK_F1..F12
    switch (vk) {
        case 0x20U: return 62;  // VK_SPACE
        case 0x0DU: return 66;  // VK_RETURN
        case 0x1BU: return 111; // VK_ESCAPE
        case 0x08U: return 67;  // VK_BACK
        case 0x09U: return 61;  // VK_TAB
        case 0x2EU: return 112; // VK_DELETE
        case 0x26U: return 19;  // VK_UP
        case 0x28U: return 20;  // VK_DOWN
        case 0x25U: return 21;  // VK_LEFT
        case 0x27U: return 22;  // VK_RIGHT
        case 0x24U: return 122; // VK_HOME
        case 0x23U: return 123; // VK_END
        case 0x21U: return 92;  // VK_PRIOR
        case 0x22U: return 93;  // VK_NEXT
        case 0x14U: return 115; // VK_CAPITAL -> AKEYCODE_CAPS_LOCK
        case 0x2DU: return 124; // VK_INSERT  -> AKEYCODE_INSERT
        case 0x90U: return 143; // VK_NUMLOCK -> AKEYCODE_NUM_LOCK
        case 0x6FU: return 154; // VK_DIVIDE
        case 0x6AU: return 155; // VK_MULTIPLY
        case 0x6DU: return 156; // VK_SUBTRACT
        case 0x6BU: return 157; // VK_ADD
        case 0x6EU: return 158; // VK_DECIMAL
        case 0xA0U: return 59;  // VK_LSHIFT
        case 0xA1U: return 60;  // VK_RSHIFT
        case 0xA2U: return 113; // VK_LCONTROL
        case 0xA3U: return 114; // VK_RCONTROL
        case 0xA4U: return 57;  // VK_LMENU
        case 0xA5U: return 58;  // VK_RMENU
        case 0xBDU: return 69;  // VK_OEM_MINUS
        case 0xBBU: return 70;  // VK_OEM_PLUS
        case 0xDBU: return 71;  // VK_OEM_4
        case 0xDDU: return 72;  // VK_OEM_6
        case 0xDCU: return 73;  // VK_OEM_5
        case 0xBAU: return 74;  // VK_OEM_1
        case 0xDEU: return 75;  // VK_OEM_7
        case 0xBFU: return 76;  // VK_OEM_2
        case 0xBCU: return 55;  // VK_OEM_COMMA
        case 0xBEU: return 56;  // VK_OEM_PERIOD
        case 0xC0U: return 68;  // VK_OEM_3
        default: return 0;
    }
}

struct DesktopInputEvent {
    DesktopInputKind kind = DesktopInputKind::PointerMove;
    std::int64_t timestamp_ns = 0;
    std::int32_t pointer_id = 0;
    float x = 0.0f;
    float y = 0.0f;
    float dx = 0.0f;               // Relative mouse delta X (WM_INPUT / captured look)
    float dy = 0.0f;               // Relative mouse delta Y (WM_INPUT / captured look)
    float wheel_x = 0.0f;
    float wheel_y = 0.0f;
    std::uint32_t button_mask = 0; // Held buttons: bit0=LMB, bit1=RMB, bit2=MMB, bit3=Back, bit4=Forward
    std::uint32_t action_button = 0; // Single button that triggered PointerDown/PointerUp
    std::int32_t key_code = 0;     // Android AKEYCODE_*
    std::uint32_t scan_code = 0;
    std::uint32_t meta_state = 0;  // Android AMETA_* bitmask
    std::int32_t repeat_count = 0;
    std::uint32_t width = 0;       // For WindowResize
    std::uint32_t height = 0;      // For WindowResize
    bool focused = true;           // For WindowFocus
    bool is_relative = false;      // True when pointer capture active (SOURCE_MOUSE_RELATIVE)
    std::uint32_t unicode_char = 0; // UTF-16 code unit or Unicode codepoint for TextChar
};

} // namespace nemc
