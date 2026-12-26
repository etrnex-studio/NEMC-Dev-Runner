// SPDX-License-Identifier: Apache-2.0
#include "nemc/common/log.hpp"

#include <atomic>
#include <iostream>
#include <mutex>

namespace nemc::log {

namespace {
std::atomic<int> g_level{static_cast<int>(Level::Info)};
std::mutex g_log_mutex;

constexpr const char* LevelName(Level level) noexcept {
    switch (level) {
        case Level::Debug: return "DEBUG";
        case Level::Info:  return "INFO ";
        case Level::Warn:  return "WARN ";
        case Level::Error: return "ERROR";
    }
    return "INFO ";
}
} // namespace

void SetLevel(Level level) noexcept {
    g_level.store(static_cast<int>(level), std::memory_order_relaxed);
}

Level GetLevel() noexcept {
    return static_cast<Level>(g_level.load(std::memory_order_relaxed));
}

void Write(Level level, std::string_view tag, std::string_view message) {
    if (static_cast<int>(level) < g_level.load(std::memory_order_relaxed)) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_log_mutex);
    std::ostream& out = (level >= Level::Warn) ? std::cerr : std::cout;
    out << '[' << LevelName(level) << "][" << tag << "] " << message << '\n';
}

} // namespace nemc::log
