// SPDX-License-Identifier: Apache-2.0
// Virtual silent-audio asset override classifier and shared empty stubs (zero APK disk writes).
#pragma once

#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

namespace nemc::byob::detail {

enum class SilentAudioKind : std::uint8_t {
    None,
    EmptyJson,
    EmptyStub,
};

inline char AsciiLower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline bool EqualsIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (AsciiLower(a[i]) != AsciiLower(b[i])) return false;
    }
    return true;
}

inline bool EndsWithIgnoreCase(std::string_view s, std::string_view suffix) noexcept {
    if (s.size() < suffix.size()) return false;
    return EqualsIgnoreCase(s.substr(s.size() - suffix.size()), suffix);
}

[[nodiscard]] inline SilentAudioKind ClassifySilentAudioPath(std::string_view rel_path) noexcept {
    if (rel_path.empty()) return SilentAudioKind::None;
    const std::size_t slash = rel_path.find_last_of('/');
    const std::string_view base = (slash == std::string_view::npos) ? rel_path : rel_path.substr(slash + 1);
    if (EqualsIgnoreCase(base, "sound_definitions.json") ||
        EqualsIgnoreCase(base, "sounds.json") ||
        EqualsIgnoreCase(base, "music_definitions.json")) {
        return SilentAudioKind::EmptyJson;
    }
    if (EndsWithIgnoreCase(base, ".ogg") || EndsWithIgnoreCase(base, ".fsb")) {
        return SilentAudioKind::EmptyStub;
    }
    return SilentAudioKind::None;
}

[[nodiscard]] inline std::shared_ptr<const std::vector<std::uint8_t>> SilentEmptyJsonPayload() {
    static const auto kPayload = std::make_shared<const std::vector<std::uint8_t>>(
        std::vector<std::uint8_t>{'{', '}'});
    return kPayload;
}

[[nodiscard]] inline std::shared_ptr<const std::vector<std::uint8_t>> SilentEmptyStubPayload() {
    static const auto kPayload = std::make_shared<const std::vector<std::uint8_t>>();
    return kPayload;
}

} // namespace nemc::byob::detail
