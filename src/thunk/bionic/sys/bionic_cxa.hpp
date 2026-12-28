// SPDX-License-Identifier: Apache-2.0
// Implements Itanium C++ ABI static-local guards and __cxa_atexit / __cxa_finalize thunks.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "nemc/common/log.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace nemc::thunk::bionic::detail {

inline void RegisterCxaAbiThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    // Thread-safe Itanium C++ ABI static-local guards (byte 0 = initialized, byte 1 = in-progress).
    (void)t.Register("__cxa_guard_acquire", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] == 0) { st.x[0] = 0; return; }
        // Lock-free fast-path when guard byte 0 is already marked initialized.
        if (ctx->arena.Contains(st.x[0], 8)) {
            const auto first = std::atomic_ref<std::uint8_t>(
                *reinterpret_cast<std::uint8_t*>(st.x[0])).load(std::memory_order_acquire);
            if ((first & 1U) != 0U) { st.x[0] = 0; return; }
        }
        std::unique_lock<std::mutex> lock(ctx->guard_mu);
        std::uint8_t g[8]{};
        for (;;) {
            if (!ctx->arena.ReadBytes(st.x[0], g, 8)) { st.x[0] = 0; return; }
            if ((g[0] & 1U) != 0U) { st.x[0] = 0; return; }
            if (g[1] == 0U) {
                g[1] = 1U;
                (void)ctx->arena.WriteBytes(st.x[0], g, 8);
                st.x[0] = 1;
                return;
            }
            if (auto* sp = ctx->thunks.thread_spawner(); sp && sp->IsStopRequested()) { st.x[0] = 0; return; }
            (void)ctx->guard_cv.wait_for(lock, std::chrono::milliseconds(50));
        }
    }, false);
    (void)t.Register("__cxa_guard_release", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            std::lock_guard<std::mutex> lock(ctx->guard_mu);
            std::uint8_t g[8]{};
            if (ctx->arena.ReadBytes(st.x[0], g, 8)) {
                g[0] = 1U;
                g[1] = 0U;
                (void)ctx->arena.WriteBytes(st.x[0], g, 8);
            }
            ctx->guard_cv.notify_all();
        }
        st.x[0] = 0;
    }, false);
    (void)t.Register("__cxa_guard_abort", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            std::lock_guard<std::mutex> lock(ctx->guard_mu);
            std::uint8_t g[8]{};
            if (ctx->arena.ReadBytes(st.x[0], g, 8)) {
                g[1] = 0U;
                (void)ctx->arena.WriteBytes(st.x[0], g, 8);
            }
            ctx->guard_cv.notify_all();
        }
        st.x[0] = 0;
    }, false);
    (void)t.Register("__cxa_atexit", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            std::lock_guard<std::mutex> lk(ctx->atexit_mu);
            ctx->atexit_handlers.push_back(AtexitEntry{st.x[0], st.x[1], st.x[2]});
        }
        st.x[0] = 0;
    });
    (void)t.Register("__cxa_finalize", "libc.so", [ctx](GuestCpuState& st) {
        const GuestAddr dso = st.x[0];
        std::vector<AtexitEntry> to_run;
        {
            std::lock_guard<std::mutex> lk(ctx->atexit_mu);
            for (auto it = ctx->atexit_handlers.rbegin(); it != ctx->atexit_handlers.rend();) {
                if (dso == 0 || it->dso == dso) {
                    to_run.push_back(*it);
                    it = std::vector<AtexitEntry>::reverse_iterator(
                        ctx->atexit_handlers.erase(std::next(it).base()));
                } else {
                    ++it;
                }
            }
        }
        for (const auto& entry : to_run) {
            if (auto res = ctx->InvokeGuestCallback(entry.func, entry.arg); !res) {
                log::Warn("BionicSys", "__cxa_finalize callback failed: " + res.error());
            }
        }
        st.x[0] = 0;
    });
    (void)t.Register("__cxa_thread_atexit_impl", "libc.so", [ctx](GuestCpuState& st) {
        if (st.x[0] != 0) {
            const std::uint64_t tid = (st.tpidr_el0 != 0)
                ? st.tpidr_el0
                : static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
            std::lock_guard<std::mutex> lk(ctx->atexit_mu);
            ctx->thread_atexit_handlers[tid].push_back(AtexitEntry{st.x[0], st.x[1], st.x[2]});
        }
        st.x[0] = 0;
    });
    (void)t.Register("__register_atfork", "libc.so", [](GuestCpuState& st) { st.x[0] = 0; });
}

} // namespace nemc::thunk::bionic::detail
