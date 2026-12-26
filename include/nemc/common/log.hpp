// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <string_view>

namespace nemc::log {

enum class Level {
    Debug = 0,
    Info  = 1,
    Warn  = 2,
    Error = 3,
};

void SetLevel(Level level) noexcept;
[[nodiscard]] Level GetLevel() noexcept;

void Write(Level level, std::string_view tag, std::string_view message);

inline void Debug(std::string_view tag, std::string_view msg) { Write(Level::Debug, tag, msg); }
inline void Info(std::string_view tag, std::string_view msg)  { Write(Level::Info, tag, msg); }
inline void Warn(std::string_view tag, std::string_view msg)  { Write(Level::Warn, tag, msg); }
inline void Error(std::string_view tag, std::string_view msg) { Write(Level::Error, tag, msg); }

} // namespace nemc::log
