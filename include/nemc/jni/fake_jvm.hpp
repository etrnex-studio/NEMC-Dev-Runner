// SPDX-License-Identifier: Apache-2.0
// Guest-memory JavaVM and JNIEnv vtable backed by 8-byte ARM64 HLT thunks.
// Thread-safe for multi-threaded JNI access with GameActivity/MainActivity object mocks.
#pragma once

#include "nemc/common/device_profile.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/common/types.hpp"
#include "nemc/jni/lobby_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/font_rasterizer.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::jni {

inline constexpr std::uint32_t kJniVersion16 = 0x00010006U;

struct FakeJvmConfig {
    RuntimePaths paths{};
    DeviceProfile device_profile = DeviceProfile::DeriveDeterministic({});
    std::uint32_t window_width = 1280;
    std::uint32_t window_height = 720;
    bool cocos_enabled = true;
    bool enable_win32_clipboard = false;
    InputMode input_mode = InputMode::NativeKbMouse;
    const thunk::IFontRasterizer* font_rasterizer = nullptr;
};

struct CocosNativeCallbacks {
    GuestAddr font_register_class = 0;
    GuestAddr font_init_bitmap_dc = 0;
    GuestAddr kb_register_class = 0;
    GuestAddr kb_on_text_changed = 0;
    GuestAddr kb_on_input_finish = 0;
    GuestAddr kb_on_height_changed = 0;
};

struct CocosJniStats {
    std::uint64_t font_bitmaps_rendered = 0;
    std::uint64_t keyboard_events_sent = 0;
    std::uint64_t cclive_start_calls = 0;
    std::uint64_t webview_load_calls = 0;
    bool keyboard_active = false;
};

struct RegisteredNativeMethod {
    std::string class_name;
    std::string method_name;
    std::string signature;
    GuestAddr fn_ptr = 0;
};

struct JniCallStats {
    std::uint64_t find_class_calls = 0;
    std::uint64_t register_natives_calls = 0;
    std::uint64_t method_id_lookups = 0;
    std::uint64_t field_id_lookups = 0;
    std::uint64_t method_invocations = 0;
    std::uint64_t field_accesses = 0;
};

struct JsCallbackResult {
    bool invoked = false;
    bool rejected = false;
    std::int32_t code = 0;
    std::string payload;
};

struct GuestTickAction {
    std::string label;
    GuestAddr fn_ptr = 0;
    std::uint64_t x0 = 0;
    std::uint64_t x1 = 0;
    std::uint64_t x2 = 0;
    std::uint64_t x3 = 0;
    std::uint64_t x4 = 0;
    std::uint64_t cleanup_ref = 0;
};

struct TextBoxSnapshot {
    std::string text_utf8;
    std::int32_t selection_start = 0;
    std::int32_t selection_end = 0;
    std::int32_t caret_position = 0;
    bool numbers_only = false;
    bool multiline = false;
};

struct BedrockTextEditResult {
    bool consumed = false;
    bool sync_text = false;
    bool send_return = false;
    bool send_backspace = false;
    std::string text_utf8;
    std::int32_t selection_start = 0;
    std::int32_t selection_end = 0;
};

class FakeJvm {
public:
    FakeJvm(mem::FastmemArena& arena, thunk::ThunkTable& thunks);
    ~FakeJvm();

    FakeJvm(const FakeJvm&) = delete;
    FakeJvm& operator=(const FakeJvm&) = delete;

    [[nodiscard]] Result<void> Initialize(const FakeJvmConfig& cfg = {});

    [[nodiscard]] GuestAddr java_vm_ptr() const noexcept;
    [[nodiscard]] GuestAddr jni_env_ptr() const noexcept;

    [[nodiscard]] std::uint64_t FindOrCreateClass(const std::string& descriptor);
    [[nodiscard]] std::uint64_t CreateString(const std::string& utf8);
    [[nodiscard]] std::uint64_t CreateObject(const std::string& class_descriptor);
    [[nodiscard]] std::uint64_t CreateMainActivity();
    [[nodiscard]] std::uint64_t CreateAssetManager();
    [[nodiscard]] std::uint64_t CreateSurface();
    [[nodiscard]] std::uint64_t CreateConfiguration();
    [[nodiscard]] std::uint64_t CreateJsCallback();
    [[nodiscard]] JsCallbackResult ReadJsCallbackResult(std::uint64_t handle) const;
    void ReleaseJsCallback(std::uint64_t handle);
    void EnqueueTickAction(GuestTickAction action);
    [[nodiscard]] bool HasRuntimeMsgToken(std::string_view token) const;
    [[nodiscard]] std::string LastTopScreen() const;
    void ClearLastTopScreenIf(std::string_view expected);
    void SetCocosNativeCallbacks(const CocosNativeCallbacks& cbs);
    void SetCocosExtraCallbacks(GuestAddr cclive_on_notify,
                                GuestAddr webview_did_finish = 0,
                                GuestAddr webview_did_fail = 0);
    [[nodiscard]] std::vector<GuestTickAction> TakePendingCocosMainThreadCallbacks();
    std::size_t DrainPendingCocosMainThreadCallbacks();
    [[nodiscard]] CocosJniStats GetCocosStats() const noexcept;
    [[nodiscard]] bool IsCocosKeyboardActive() const noexcept;
    [[nodiscard]] bool IsTextEditingActive() const noexcept;
    [[nodiscard]] bool IsBedrockTextEditingActive() const noexcept;
    [[nodiscard]] bool IsCocosTextEditingActive() const noexcept;
    void SetBedrockTextEditingActive(bool active) noexcept;
    void SetCocosTextEditingActive(bool active) noexcept;
    [[nodiscard]] TextBoxSnapshot GetBedrockTextBoxSnapshot() const;
    [[nodiscard]] TextBoxSnapshot GetCocosTextBoxSnapshot() const;
    [[nodiscard]] BedrockTextEditResult HandleDesktopTextCharForBedrockTextBox(std::uint32_t unicode_char);
    [[nodiscard]] BedrockTextEditResult HandleDesktopKeyForBedrockTextBox(const DesktopInputEvent& ev);
    [[nodiscard]] bool IsCocosIngameOverlayActive() const noexcept;
    void SetCocosIngameOverlayActive(bool active) noexcept;
    void SetHostClipboardUtf8(std::string_view utf8);
    [[nodiscard]] std::string GetHostClipboardUtf8() const;
    bool HandleDesktopTextCharForCocosKeyboard(std::uint32_t unicode_char);
    bool HandleDesktopKeyForCocosKeyboard(const DesktopInputEvent& ev, bool allow_ascii_fallback = true);
    [[nodiscard]] bool IsCursorLockRequested() const noexcept;
    void SetInputMode(InputMode mode) noexcept;
    [[nodiscard]] InputMode input_mode() const noexcept;
    void SetScreenSize(std::uint32_t width, std::uint32_t height) noexcept;
    void SetLauncherBridge(ILauncherBridge* bridge) noexcept;
    void SetLobbyNativeCallbacks(const LobbyNativeCallbacks& cbs);
    void ApplyLobbySession(const LobbySdkSession& session);
    [[nodiscard]] LobbyJniStats GetLobbyStats() const noexcept;
    [[nodiscard]] std::string GetUnisdkProp(std::string_view key) const;
    [[nodiscard]] std::uint64_t CreateByteArray(const std::uint8_t* data, std::size_t length);
    [[nodiscard]] std::uint64_t CreateMotionEvent(const DesktopInputEvent& ev,
                                                  bool touch_emulation = false,
                                                  std::int64_t down_time_ms = 0);
    [[nodiscard]] std::uint64_t CreateKeyEvent(const DesktopInputEvent& ev);
    void DeleteLocalRef(std::uint64_t handle);
    [[nodiscard]] std::string ReadStringHandle(std::uint64_t handle) const;

    void RecordNativeMethod(const std::string& class_name,
                            const std::string& method_name,
                            const std::string& signature,
                            GuestAddr fn_ptr);
    [[nodiscard]] GuestAddr FindRegisteredNative(std::string_view class_name,
                                                 std::string_view method_name) const;

    [[nodiscard]] std::vector<RegisteredNativeMethod> registered_natives() const;
    [[nodiscard]] JniCallStats stats() const noexcept;
    [[nodiscard]] std::size_t LiveObjectCount() const noexcept;
    [[nodiscard]] std::size_t ThreadStateCount() const noexcept;
    [[nodiscard]] std::size_t JsCallbackCount() const noexcept;

    // Releases per-thread JNI state and transient local refs when a guest worker thread exits.
    static void CleanupThreadExitForTable(const thunk::ThunkTable& thunks, GuestAddr tpidr_el0) noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nemc::jni
