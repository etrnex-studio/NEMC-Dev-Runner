// SPDX-License-Identifier: Apache-2.0
// Private L3 JNI declarations for Win32 CF_UNICODETEXT clipboard and Bedrock TextBox/overlay hooks.
#pragma once

#include "jni/jvm/fake_jvm_internal.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>

namespace nemc::jni::detail {

#ifdef _WIN32
[[nodiscard]] bool TryWriteWin32ClipboardUtf8(std::string_view utf8) noexcept;
[[nodiscard]] bool TryReadWin32ClipboardUtf8(std::string& out);
#endif

void ParseRuntimeMsgCocosOverlay(std::string_view msg, std::atomic<bool>& flag) noexcept;
[[nodiscard]] bool IsPrintableBedrockEditKey(std::int32_t kc, std::uint32_t meta) noexcept;
[[nodiscard]] TextBoxSnapshot MakeTextBoxSnapshot(const thunk::TextBoxState& tb);

} // namespace nemc::jni::detail
