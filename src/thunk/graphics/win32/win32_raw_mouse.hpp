// SPDX-License-Identifier: Apache-2.0
// Win32 Raw Input mouse registration and thread-safe anti-trap cursor lock/hide controller.
#pragma once

#ifdef _WIN32

#include "nemc/common/input_event.hpp"

#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <vector>

namespace nemc::thunk::graphics::detail {

inline std::int64_t SteadyTimeNs() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

inline std::uint32_t QueryWin32MetaState() noexcept {
    std::uint32_t meta = 0;
    if ((::GetKeyState(VK_SHIFT) & 0x8000) != 0) meta |= kAndroidMetaShiftOn;
    if ((::GetKeyState(VK_CONTROL) & 0x8000) != 0) meta |= kAndroidMetaCtrlOn;
    if ((::GetKeyState(VK_MENU) & 0x8000) != 0) meta |= kAndroidMetaAltOn;
    return meta;
}

inline std::uint32_t QueryWin32ButtonMask(WPARAM wp) noexcept {
    std::uint32_t mask = 0;
    if ((wp & MK_LBUTTON) != 0) mask |= kPointerButtonPrimary;
    if ((wp & MK_RBUTTON) != 0) mask |= kPointerButtonSecondary;
    if ((wp & MK_MBUTTON) != 0) mask |= kPointerButtonMiddle;
    if ((wp & MK_XBUTTON1) != 0) mask |= kPointerButtonBack;
    if ((wp & MK_XBUTTON2) != 0) mask |= kPointerButtonForward;
    return mask;
}

inline bool TryCoalesceDesktopInputEvent(std::vector<DesktopInputEvent>& events,
                                         const DesktopInputEvent& ev) noexcept {
    if (events.empty()) return false;
    auto& back = events.back();
    if (ev.kind == DesktopInputKind::PointerMove &&
        back.kind == DesktopInputKind::PointerMove &&
        back.is_relative == ev.is_relative &&
        back.button_mask == ev.button_mask &&
        back.pointer_id == ev.pointer_id) {
        if (ev.is_relative) {
            back.dx += ev.dx;
            back.dy += ev.dy;
        }
        back.x = ev.x;
        back.y = ev.y;
        back.timestamp_ns = ev.timestamp_ns;
        back.meta_state = ev.meta_state;
        return true;
    }
    if (ev.kind == DesktopInputKind::WindowResize &&
        back.kind == DesktopInputKind::WindowResize) {
        back.width = ev.width;
        back.height = ev.height;
        back.timestamp_ns = ev.timestamp_ns;
        return true;
    }
    return false;
}

inline bool RegisterWin32RawMouseDevice(HWND hwnd) noexcept {
    if (!hwnd) return false;
    RAWINPUTDEVICE rid{};
    rid.usUsagePage = 0x01; // HID_USAGE_PAGE_GENERIC
    rid.usUsage = 0x02;     // HID_USAGE_GENERIC_MOUSE
    rid.dwFlags = 0;        // Foreground-only: never capture mouse from background apps
    rid.hwndTarget = hwnd;
    return ::RegisterRawInputDevices(&rid, 1, sizeof(rid)) != FALSE;
}

inline bool ReadWin32RawMouseDelta(LPARAM lp, float& out_dx, float& out_dy) noexcept {
    RAWINPUT raw{};
    UINT sz = sizeof(raw);
    const UINT got = ::GetRawInputData(
        reinterpret_cast<HRAWINPUT>(lp), RID_INPUT, &raw, &sz, sizeof(RAWINPUTHEADER));
    if (got == static_cast<UINT>(-1) || got < sizeof(RAWINPUTHEADER)) return false;
    if (raw.header.dwType != RIM_TYPEMOUSE) return false;
    if ((raw.data.mouse.usFlags & MOUSE_MOVE_ABSOLUTE) != 0) return false;
    out_dx = static_cast<float>(raw.data.mouse.lLastX);
    out_dy = static_cast<float>(raw.data.mouse.lLastY);
    return out_dx != 0.0f || out_dy != 0.0f;
}

class Win32PointerCaptureController {
public:
    void SetDesiredCapture(bool desired) noexcept {
        guest_wants_capture_.store(desired, std::memory_order_release);
        dirty_.store(true, std::memory_order_release);
    }

    [[nodiscard]] bool GuestWantsCapture() const noexcept {
        return guest_wants_capture_.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool IsCaptured() const noexcept {
        return captured_.load(std::memory_order_acquire);
    }

    // Must be called strictly on the Win32 UI thread (WndProc / PumpMessages).
    void ApplyCaptureOnUiThread(HWND hwnd, bool engage) noexcept {
        if (engage && hwnd && ::GetForegroundWindow() == hwnd && ::IsWindowVisible(hwnd)) {
            if (ClipToClientRect(hwnd, true)) {
                if (!cursor_hidden_) {
                    ::ShowCursor(FALSE);
                    cursor_hidden_ = true;
                }
                captured_.store(true, std::memory_order_release);
                return;
            }
        }
        ForceReleaseOnUiThread();
    }

    void ForceReleaseOnUiThread() noexcept {
        ::ClipCursor(nullptr);
        if (cursor_hidden_) {
            ::ShowCursor(TRUE);
            cursor_hidden_ = false;
        }
        captured_.store(false, std::memory_order_release);
    }

    void SyncOnUiThread(HWND hwnd) noexcept {
        if (dirty_.exchange(false, std::memory_order_acq_rel)) {
            ApplyCaptureOnUiThread(hwnd, guest_wants_capture_.load(std::memory_order_acquire));
            return;
        }
        if (captured_.load(std::memory_order_relaxed)) {
            if (!hwnd || ::GetForegroundWindow() != hwnd) {
                ForceReleaseOnUiThread();
            }
        }
    }

    void ReclipIfCapturedOnUiThread(HWND hwnd) noexcept {
        if (captured_.load(std::memory_order_relaxed) && hwnd) {
            if (!ClipToClientRect(hwnd, false)) ForceReleaseOnUiThread();
        }
    }

private:
    static bool ClipToClientRect(HWND hwnd, bool center_cursor) noexcept {
        RECT cr{};
        if (!::GetClientRect(hwnd, &cr) || cr.right <= cr.left || cr.bottom <= cr.top) return false;
        POINT tl{cr.left, cr.top};
        POINT br{cr.right, cr.bottom};
        if (!::ClientToScreen(hwnd, &tl) || !::ClientToScreen(hwnd, &br)) return false;
        RECT screen_rc{tl.x, tl.y, br.x, br.y};
        if (center_cursor) {
            ::SetCursorPos((tl.x + br.x) / 2, (tl.y + br.y) / 2);
        }
        return ::ClipCursor(&screen_rc) != FALSE;
    }

    std::atomic<bool> guest_wants_capture_{false};
    std::atomic<bool> dirty_{false};
    std::atomic<bool> captured_{false};
    bool cursor_hidden_ = false; // UI-thread-only balance guard for ShowCursor()
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
