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
    std::uint32_t button_mask = 0; // Currently held buttons: bit0=LMB, bit1=RMB, bit2=MMB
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
