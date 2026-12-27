// SPDX-License-Identifier: Apache-2.0
// Non-blocking ARB_parallel_shader_compile deferred program harvest queue (max 1 per SwapBuffers).
#pragma once

#ifdef _WIN32

#include "nemc/common/log.hpp"
#include "thunk/graphics/cache/shader_binary_cache.hpp"
#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::detail {

struct Win32ShaderCompileCounters {
    std::atomic<std::uint64_t> shaders_compiled{0};
    std::atomic<std::uint64_t> shaders_failed{0};
    std::atomic<std::uint64_t> programs_linked{0};
    std::atomic<std::uint64_t> programs_failed{0};
    std::atomic<std::uint64_t> cache_hits{0};
    std::atomic<std::uint64_t> cache_misses{0};
};

inline void LogProgramLinkFailure(const Win32GlesForwarder& fwd, std::uint32_t prog_id,
                                  std::uint32_t host_prog, Win32ShaderCompileCounters& counters) noexcept {
    try {
        const std::uint64_t fails = counters.programs_failed.fetch_add(1, std::memory_order_relaxed) + 1;
        if (fails <= 5 && fwd.glGetProgramInfoLog) {
            char buf[512]{};
            std::int32_t len = 0;
            fwd.glGetProgramInfoLog(host_prog, static_cast<std::int32_t>(sizeof(buf) - 1), &len, buf);
            log::Warn("DesktopGfx", "GPU program link failed (guest=" + std::to_string(prog_id) + "): " + std::string(buf));
        }
    } catch (...) {}
}

inline void StoreProgramBinaryToCache(const Win32GlesForwarder& fwd, ShaderBinaryCache& disk_cache,
                                      std::uint32_t host_prog, std::string_view key) noexcept {
    try {
        if (!fwd.glGetProgramiv || !fwd.ext.glGetProgramBinary) return;
        std::int32_t bin_len = 0;
        fwd.glGetProgramiv(host_prog, 0x8741U /*GL_PROGRAM_BINARY_LENGTH*/, &bin_len);
        if (bin_len <= 0 || static_cast<std::size_t>(bin_len) > ShaderBinaryCache::kMaxBinaryBytes) return;
        std::vector<std::uint8_t> buf(static_cast<std::size_t>(bin_len));
        std::int32_t actual_len = 0;
        std::uint32_t bin_fmt = 0;
        fwd.ext.glGetProgramBinary(host_prog, bin_len, &actual_len, &bin_fmt, buf.data());
        if (actual_len > 0 && static_cast<std::size_t>(actual_len) <= buf.size()) {
            (void)disk_cache.Store(key, bin_fmt, buf.data(), static_cast<std::size_t>(actual_len));
        }
    } catch (...) {}
}

class Win32ShaderHarvestQueue {
public:
    static constexpr std::size_t kMaxPending = 1024U;

    void Clear() noexcept { pending_.clear(); }
    [[nodiscard]] std::size_t Size() const noexcept { return pending_.size(); }

    void Enqueue(std::uint32_t guest_prog, std::uint32_t host_prog,
                 std::uint32_t shader_count, std::string cache_key) {
        for (auto& item : pending_) {
            if (item.guest_prog == guest_prog) {
                item = Entry{guest_prog, host_prog, shader_count, std::move(cache_key)};
                return;
            }
        }
        if (pending_.size() >= kMaxPending) pending_.pop_front();
        pending_.push_back(Entry{guest_prog, host_prog, shader_count, std::move(cache_key)});
    }

    void EraseGuestProgram(std::uint32_t guest_prog) noexcept {
        for (auto it = pending_.begin(); it != pending_.end(); ) {
            if (it->guest_prog == guest_prog) it = pending_.erase(it); else ++it;
        }
    }

    // Polls GL_COMPLETION_STATUS_ARB non-blockingly and harvests at most 1 ready program per swap.
    bool HarvestOne(const Win32GlesForwarder& fwd, ShaderBinaryCache& disk_cache,
                    bool can_store_binary, Win32ShaderCompileCounters& counters) noexcept {
        if (pending_.empty() || !fwd.glGetProgramiv) return false;
        for (auto it = pending_.begin(); it != pending_.end(); ++it) {
            std::int32_t done = 0;
            fwd.glGetProgramiv(it->host_prog, 0x91B1U /*GL_COMPLETION_STATUS_ARB*/, &done);
            if (done == 0) continue;
            Entry item = std::move(*it);
            pending_.erase(it);
            std::int32_t ok = 0;
            fwd.glGetProgramiv(item.host_prog, 0x8B82U /*GL_LINK_STATUS*/, &ok);
            if (ok != 0) {
                counters.programs_linked.fetch_add(1, std::memory_order_relaxed);
                if (item.shader_count > 0U) {
                    counters.shaders_compiled.fetch_add(item.shader_count, std::memory_order_relaxed);
                }
                if (can_store_binary && disk_cache.IsEnabled() && !item.cache_key.empty()) {
                    StoreProgramBinaryToCache(fwd, disk_cache, item.host_prog, item.cache_key);
                }
            } else {
                LogProgramLinkFailure(fwd, item.guest_prog, item.host_prog, counters);
            }
            return true;
        }
        return false;
    }

    // Non-blocking drain of all already-completed programs (e.g. before context teardown).
    void HarvestAllReady(const Win32GlesForwarder& fwd, ShaderBinaryCache& disk_cache,
                         bool can_store_binary, Win32ShaderCompileCounters& counters) noexcept {
        while (HarvestOne(fwd, disk_cache, can_store_binary, counters)) {}
        pending_.clear();
    }

private:
    struct Entry {
        std::uint32_t guest_prog = 0;
        std::uint32_t host_prog = 0;
        std::uint32_t shader_count = 0;
        std::string cache_key;
    };

    std::deque<Entry> pending_;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
