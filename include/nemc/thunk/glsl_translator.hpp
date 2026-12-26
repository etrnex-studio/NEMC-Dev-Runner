// SPDX-License-Identifier: Apache-2.0
// Translates GLSL ES 1.00 / 3.00 shaders to Desktop GLSL 3.30 Core for WGL fallback.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace nemc::thunk {

inline constexpr std::uint32_t kGlFragmentShader = 0x8B30U;
inline constexpr std::uint32_t kGlVertexShader = 0x8B31U;

// Translates GLSL ES 1.00 / 3.00 source into Desktop GLSL 3.30 Core while preserving
// layout qualifiers. Desktop GLSL (>= 330 without "es") is returned unchanged.
[[nodiscard]] std::string TranslateGlslEsToDesktop330(std::string_view source,
                                                      std::uint32_t shader_type);

} // namespace nemc::thunk
