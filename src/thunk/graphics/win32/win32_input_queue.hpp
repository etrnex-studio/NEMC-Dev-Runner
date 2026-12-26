// SPDX-License-Identifier: Apache-2.0
// Thread-safe Win32 input capture queue with surface coordinate mapping and stuck-key protection.
#pragma once

#ifdef _WIN32

#include "nemc/common/input_event.hpp"
#include "thunk/graphics/win32/win32_raw_mouse.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <vector>

namespace nemc::thunk::graphics::detail {

inline std::int32_t TranslateWin32VkToAndroidKeyCode(WPARAM vk, LPARAM lp = 0) noexcept {
    if (vk == VK_SHIFT) {
        const UINT sc = static_cast<UINT>((lp >> 16) & 0xFFU);
        const UINT ex = (sc != 0) ? ::MapVirtualKeyW(sc, MAPVK_VSC_TO_VK_EX) : 0U;
        return (ex == VK_RSHIFT) ? 60 : 59;
    }
    if (vk == VK_CONTROL) return ((lp & (1LL << 24)) != 0) ? 114 : 113;
    if (vk == VK_MENU)    return ((lp & (1LL << 24)) != 0) ? 58 : 57;
    if (vk >= 'A' && vk <= 'Z') return 29 + static_cast<std::int32_t>(vk - 'A');
    if (vk >= '0' && vk <= '9') return 7 + static_cast<std::int32_t>(vk - '0');
    if (vk >= VK_F1 && vk <= VK_F12) return 131 + static_cast<std::int32_t>(vk - VK_F1);
    switch (vk) {
        case VK_SPACE: return 62;      case VK_RETURN: return 66;     case VK_ESCAPE: return 111;
        case VK_BACK: return 67;       case VK_TAB: return 61;        case VK_DELETE: return 112;
        case VK_UP: return 19;         case VK_DOWN: return 20;       case VK_LEFT: return 21;
        case VK_RIGHT: return 22;      case VK_HOME: return 122;      case VK_END: return 123;
        case VK_PRIOR: return 92;      case VK_NEXT: return 93;       case VK_LSHIFT: return 59;
        case VK_RSHIFT: return 60;     case VK_LCONTROL: return 113;  case VK_RCONTROL: return 114;
        case VK_LMENU: return 57;      case VK_RMENU: return 58;      case VK_OEM_MINUS: return 69;
        case VK_OEM_PLUS: return 70;   case VK_OEM_4: return 71;      case VK_OEM_6: return 72;
        case VK_OEM_5: return 73;      case VK_OEM_1: return 74;      case VK_OEM_7: return 75;
        case VK_OEM_2: return 76;      case VK_OEM_COMMA: return 55;  case VK_OEM_PERIOD: return 56;
        case VK_OEM_3: return 68;
        default: return 0;
    }
}

class Win32InputQueue {
public:
    static constexpr std::size_t kMaxQueuedEvents = 2048;

    void SetSurfaceSize(std::uint32_t w, std::uint32_t h) noexcept {
        if (w > 0) surface_w_.store(w, std::memory_order_relaxed);
        if (h > 0) surface_h_.store(h, std::memory_order_relaxed);
    }

    void SetTextInputActive(bool active) noexcept {
        text_input_active_.store(active, std::memory_order_release);
        if (!active) ime_composing_.store(false, std::memory_order_release);
    }
    [[nodiscard]] bool IsTextInputActive() const noexcept { return text_input_active_.load(std::memory_order_acquire); }
    [[nodiscard]] bool IsImeComposing() const noexcept { return ime_composing_.load(std::memory_order_acquire); }
    void ResetImeComposition() noexcept { ime_composing_.store(false, std::memory_order_release); }

    void Push(DesktopInputEvent ev) noexcept {
        if (ev.timestamp_ns == 0) ev.timestamp_ns = SteadyTimeNs();
        std::lock_guard lk(mu_);
        if (TryCoalesceDesktopInputEvent(events_, ev)) {
            captured_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (events_.size() >= kMaxQueuedEvents) events_.erase(events_.begin());
        events_.push_back(ev);
        captured_.fetch_add(1, std::memory_order_relaxed);
    }

    std::size_t Drain(std::vector<DesktopInputEvent>& out) noexcept {
        std::lock_guard lk(mu_);
        const std::size_t count = events_.size();
        if (count == 0) return 0;
        out.insert(out.end(), events_.begin(), events_.end());
        events_.clear();
        return count;
    }

    [[nodiscard]] std::uint64_t CapturedCount() const noexcept {
        return captured_.load(std::memory_order_relaxed);
    }

    // UI-thread-only flush emitting a synthetic PointerUp(button_mask=0) before capture/mode switches.
    void FlushHeldButtons(HWND hwnd, bool was_relative, std::int64_t timestamp_ns = 0) noexcept {
        if (held_buttons_ == 0) return;
        DesktopInputEvent up{};
        up.kind = DesktopInputKind::PointerUp;
        up.timestamp_ns = (timestamp_ns != 0) ? timestamp_ns : SteadyTimeNs();
        up.x = last_x_;
        up.y = last_y_;
        up.action_button = held_buttons_;
        up.button_mask = 0;
        up.is_relative = was_relative;
        held_buttons_ = 0;
        Push(up);
        if (hwnd && ::GetCapture() == hwnd) ::ReleaseCapture();
    }

    bool HandleMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp,
                       Win32PointerCaptureController* capture = nullptr) noexcept {
        DesktopInputEvent ev{};
        ev.timestamp_ns = SteadyTimeNs();
        ev.meta_state = QueryWin32MetaState();
        const bool is_captured = (capture != nullptr && capture->IsCaptured());

        auto map_client_to_surface = [&](float cx, float cy) noexcept {
            RECT cr{};
            const std::uint32_t sw = surface_w_.load(std::memory_order_relaxed);
            const std::uint32_t sh = surface_h_.load(std::memory_order_relaxed);
            if (hwnd && ::GetClientRect(hwnd, &cr)) {
                const float cw = static_cast<float>(cr.right - cr.left);
                const float ch = static_cast<float>(cr.bottom - cr.top);
                if (cw > 0.0f && ch > 0.0f && sw > 0 && sh > 0) {
                    cx = cx * (static_cast<float>(sw) / cw);
                    cy = cy * (static_cast<float>(sh) / ch);
                }
            }
            if (sw > 0) cx = std::clamp(cx, 0.0f, static_cast<float>(sw));
            if (sh > 0) cy = std::clamp(cy, 0.0f, static_cast<float>(sh));
            ev.x = cx;
            ev.y = cy;
            last_x_ = cx;
            last_y_ = cy;
        };

        auto set_pointer_xy = [&]() noexcept {
            const float px = static_cast<float>(static_cast<std::int16_t>(LOWORD(lp)));
            const float py = static_cast<float>(static_cast<std::int16_t>(HIWORD(lp)));
            map_client_to_surface(px, py);
            ev.button_mask = QueryWin32ButtonMask(wp);
        };
        auto set_wheel_xy = [&]() noexcept {
            POINT pt{static_cast<LONG>(static_cast<std::int16_t>(LOWORD(lp))),
                     static_cast<LONG>(static_cast<std::int16_t>(HIWORD(lp)))};
            if (hwnd) ::ScreenToClient(hwnd, &pt);
            map_client_to_surface(static_cast<float>(pt.x), static_cast<float>(pt.y));
            ev.button_mask = QueryWin32ButtonMask(wp);
        };

        auto release_held_buttons = [&]() noexcept {
            FlushHeldButtons(hwnd, is_captured, ev.timestamp_ns);
        };

        auto release_all_held = [&]() noexcept {
            release_held_buttons();
            for (std::size_t code = 1; code < pressed_keys_.size(); ++code) {
                if (!pressed_keys_[code]) continue;
                pressed_keys_[code] = false;
                DesktopInputEvent kup{};
                kup.kind = DesktopInputKind::KeyUp;
                kup.timestamp_ns = ev.timestamp_ns;
                kup.key_code = static_cast<std::int32_t>(code);
                Push(kup);
            }
        };

        switch (msg) {
            case WM_INPUT: {
                if (!is_captured) return false;
                float dx = 0.0f, dy = 0.0f;
                if (!ReadWin32RawMouseDelta(lp, dx, dy)) return true;
                ev.kind = DesktopInputKind::PointerMove;
                ev.x = last_x_;
                ev.y = last_y_;
                ev.dx = dx;
                ev.dy = dy;
                ev.button_mask = held_buttons_;
                ev.is_relative = true;
                Push(ev);
                return true;
            }
            case WM_LBUTTONDOWN:
            case WM_RBUTTONDOWN:
            case WM_MBUTTONDOWN:
                if (msg == WM_LBUTTONDOWN && capture && !is_captured && capture->GuestWantsCapture()) {
                    FlushHeldButtons(hwnd, false, ev.timestamp_ns);
                    capture->ApplyCaptureOnUiThread(hwnd, true);
                }
                ev.kind = DesktopInputKind::PointerDown;
                set_pointer_xy();
                ev.is_relative = (capture != nullptr && capture->IsCaptured());
                if (msg == WM_LBUTTONDOWN) { ev.action_button = kPointerButtonPrimary; ev.button_mask |= kPointerButtonPrimary; }
                if (msg == WM_RBUTTONDOWN) { ev.action_button = kPointerButtonSecondary; ev.button_mask |= kPointerButtonSecondary; }
                if (msg == WM_MBUTTONDOWN) { ev.action_button = kPointerButtonMiddle; ev.button_mask |= kPointerButtonMiddle; }
                if (held_buttons_ == 0 && hwnd) ::SetCapture(hwnd);
                held_buttons_ = ev.button_mask;
                Push(ev);
                return true;
            case WM_LBUTTONUP:
            case WM_RBUTTONUP:
            case WM_MBUTTONUP:
                ev.kind = DesktopInputKind::PointerUp;
                set_pointer_xy();
                ev.is_relative = is_captured;
                ev.action_button = (msg == WM_LBUTTONUP) ? kPointerButtonPrimary
                                 : (msg == WM_RBUTTONUP) ? kPointerButtonSecondary : kPointerButtonMiddle;
                ev.button_mask &= ~ev.action_button;
                held_buttons_ = ev.button_mask;
                if (held_buttons_ == 0 && hwnd && ::GetCapture() == hwnd) ::ReleaseCapture();
                Push(ev);
                return true;
            case WM_MOUSEMOVE:
                if (is_captured) return true; // Captured look uses WM_INPUT relative deltas exclusively.
                set_pointer_xy();
                if (held_buttons_ != 0 && ev.button_mask == 0) release_held_buttons();
                else held_buttons_ = ev.button_mask;
                ev.kind = DesktopInputKind::PointerMove;
                ev.is_relative = false;
                Push(ev);
                return true;
            case WM_MOUSEWHEEL:
                ev.kind = DesktopInputKind::PointerWheel; set_wheel_xy();
                ev.is_relative = is_captured;
                ev.wheel_y = static_cast<float>(GET_WHEEL_DELTA_WPARAM(wp)) / 120.0f;
                Push(ev); return true;
            case WM_MOUSEHWHEEL:
                ev.kind = DesktopInputKind::PointerWheel; set_wheel_xy();
                ev.is_relative = is_captured;
                ev.wheel_x = static_cast<float>(GET_WHEEL_DELTA_WPARAM(wp)) / 120.0f;
                Push(ev); return true;
            case WM_IME_STARTCOMPOSITION:
                ime_composing_.store(text_input_active_.load(std::memory_order_acquire), std::memory_order_release);
                return false;
            case WM_IME_ENDCOMPOSITION:
                ime_composing_.store(false, std::memory_order_release);
                return false;
            case WM_CHAR:
                if (text_input_active_.load(std::memory_order_acquire) && hwnd &&
                    ::GetForegroundWindow() == hwnd && ::GetFocus() == hwnd &&
                    wp >= 0x20U && wp <= 0xFFFFU && wp != 0x7FU) {
                    ev.kind = DesktopInputKind::TextChar;
                    ev.unicode_char = static_cast<std::uint32_t>(wp);
                    Push(ev);
                    return true;
                }
                return false;
            case WM_KEYDOWN:
            case WM_SYSKEYDOWN: {
                if (ime_composing_.load(std::memory_order_acquire) || wp == VK_PROCESSKEY) return false;
                if (msg == WM_SYSKEYDOWN && (wp == VK_F4 || wp == VK_TAB || wp == VK_SPACE)) return false;
                const bool was_down = ((lp & (1LL << 30)) != 0);
                if (wp == VK_F8 && !was_down) {
                    if (capture) {
                        capture->SetDesiredCapture(false);
                        capture->ForceReleaseOnUiThread();
                    }
                    release_held_buttons();
                    ev.kind = DesktopInputKind::ToggleInputMode;
                    Push(ev);
                    return true;
                }
                if (wp == VK_MENU || wp == VK_LMENU || wp == VK_RMENU) {
                    if (was_down) return true;
                    release_held_buttons();
                    if (capture && is_captured) {
                        capture->SetDesiredCapture(false);
                        capture->ForceReleaseOnUiThread();
                    }
                }
                if (wp == VK_ESCAPE && !was_down) {
                    release_held_buttons();
                    if (capture && is_captured) capture->ForceReleaseOnUiThread();
                }
                const std::int32_t kc = TranslateWin32VkToAndroidKeyCode(wp, lp);
                if (kc <= 0) return false;
                ev.kind = DesktopInputKind::KeyDown;
                ev.key_code = kc;
                ev.scan_code = static_cast<std::uint32_t>((lp >> 16) & 0xFFU);
                ev.repeat_count = was_down ? std::max<std::int32_t>(1, static_cast<std::int32_t>(lp & 0xFFFFU)) : 0;
                if (static_cast<std::size_t>(kc) < pressed_keys_.size()) pressed_keys_[static_cast<std::size_t>(kc)] = true;
                Push(ev);
                return true;
            }
            case WM_KEYUP:
            case WM_SYSKEYUP: {
                if (ime_composing_.load(std::memory_order_acquire) || wp == VK_PROCESSKEY) return false;
                if (msg == WM_SYSKEYUP && (wp == VK_F4 || wp == VK_TAB || wp == VK_SPACE)) return false;
                if (wp == VK_F8) return true;
                const std::int32_t kc = TranslateWin32VkToAndroidKeyCode(wp, lp);
                if (kc <= 0) return false;
                if (static_cast<std::size_t>(kc) < pressed_keys_.size()) pressed_keys_[static_cast<std::size_t>(kc)] = false;
                ev.kind = DesktopInputKind::KeyUp;
                ev.key_code = kc;
                ev.scan_code = static_cast<std::uint32_t>((lp >> 16) & 0xFFU);
                Push(ev);
                return true;
            }
            case WM_SIZE: {
                const std::uint32_t w = LOWORD(lp);
                const std::uint32_t h = HIWORD(lp);
                if (w > 0 && h > 0) {
                    SetSurfaceSize(w, h);
                    ev.kind = DesktopInputKind::WindowResize;
                    ev.width = w;
                    ev.height = h;
                    Push(ev);
                }
                return true;
            }
            case WM_CAPTURECHANGED:
                if (held_buttons_ != 0 && reinterpret_cast<HWND>(lp) != hwnd) {
                    FlushHeldButtons(nullptr, is_captured, ev.timestamp_ns);
                }
                return true;
            case WM_ACTIVATEAPP:
                if (wp == FALSE) {
                    release_held_buttons();
                    if (capture) capture->ForceReleaseOnUiThread();
                }
                return false;
            case WM_KILLFOCUS:
                ime_composing_.store(false, std::memory_order_release);
                if (capture) capture->ForceReleaseOnUiThread();
                release_all_held();
                ev.kind = DesktopInputKind::WindowFocus; ev.focused = false;
                Push(ev);
                return true;
            case WM_SETFOCUS:
                ev.kind = DesktopInputKind::WindowFocus; ev.focused = true;
                Push(ev);
                return true;
            case WM_CLOSE:
                if (capture) capture->ForceReleaseOnUiThread();
                release_all_held();
                ev.kind = DesktopInputKind::CloseRequested;
                Push(ev);
                return true;
            default:
                return false;
        }
    }

private:
    mutable std::mutex mu_;
    std::vector<DesktopInputEvent> events_;
    std::atomic<std::uint64_t> captured_{0};
    std::atomic<std::uint32_t> surface_w_{1280};
    std::atomic<std::uint32_t> surface_h_{720};
    std::atomic<bool> text_input_active_{false};
    std::atomic<bool> ime_composing_{false};
    std::array<bool, 256> pressed_keys_{};
    std::uint32_t held_buttons_ = 0;
    float last_x_ = 0.0f;
    float last_y_ = 0.0f;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
