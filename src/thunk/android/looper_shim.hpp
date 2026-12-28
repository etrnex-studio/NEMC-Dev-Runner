// SPDX-License-Identifier: Apache-2.0
// Real thread-safe Android ALooper implementation wired to Bionic in-process pipes (FdHub).
#pragma once

#include "nemc/common/log.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/bionic/io/bionic_pipe.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::android {

struct LooperFdEntry {
    int fd = -1;
    int ident = 0;
    int events = 1; // ALOOPER_EVENT_INPUT
    GuestAddr callback_va = 0;
    GuestAddr data_va = 0;
};

struct LooperInstance {
    GuestAddr handle = 0;
    std::mutex mu;
    std::condition_variable cv;
    bool woken = false;
    bool shutdown = false;
    bool thread_attached = true;
    std::uint32_t external_refs = 0;
    std::unordered_map<int, LooperFdEntry> fds;
};

struct LooperRegistry {
    std::mutex mu;
    std::uint64_t next_id = 1;
    std::unordered_map<std::uint64_t, std::shared_ptr<LooperInstance>> by_tid;
    std::unordered_map<GuestAddr, std::shared_ptr<LooperInstance>> by_handle;
    std::shared_ptr<bionic::detail::FdHub> fd_hub;
    std::uint64_t waiter_id = 0;

    static std::uint64_t CurrentThreadKey(const GuestCpuState& st) noexcept {
        if (st.tpidr_el0 != 0) return st.tpidr_el0;
        return static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
    }

    std::shared_ptr<LooperInstance> GetOrCreateForThread(const GuestCpuState& st) {
        const std::uint64_t key = CurrentThreadKey(st);
        std::lock_guard lk(mu);
        if (auto it = by_tid.find(key); it != by_tid.end()) return it->second;
        auto inst = std::make_shared<LooperInstance>();
        inst->handle = 0xA0C00000ULL + next_id++;
        by_tid[key] = inst;
        by_handle[inst->handle] = inst;
        return inst;
    }

    std::shared_ptr<LooperInstance> FindForThread(const GuestCpuState& st) {
        const std::uint64_t key = CurrentThreadKey(st);
        std::lock_guard lk(mu);
        if (auto it = by_tid.find(key); it != by_tid.end()) return it->second;
        return nullptr;
    }

    std::shared_ptr<LooperInstance> FindByHandle(GuestAddr handle) {
        std::lock_guard lk(mu);
        if (auto it = by_handle.find(handle); it != by_handle.end()) return it->second;
        return nullptr;
    }

    void AcquireHandle(GuestAddr handle) {
        if (handle == 0) return;
        std::lock_guard lk(mu);
        if (auto it = by_handle.find(handle); it != by_handle.end()) {
            ++it->second->external_refs;
        }
    }

    void ReleaseHandle(GuestAddr handle) {
        if (handle == 0) return;
        std::shared_ptr<LooperInstance> destroyed;
        {
            std::lock_guard lk(mu);
            auto it = by_handle.find(handle);
            if (it == by_handle.end()) return;
            if (it->second->external_refs > 0U) --it->second->external_refs;
            // Only destroy the handle entry once the owning thread has also exited.
            if (it->second->external_refs == 0U && !it->second->thread_attached) {
                destroyed = std::move(it->second);
                by_handle.erase(it);
            }
        }
        if (destroyed) {
            {
                std::lock_guard ilk(destroyed->mu);
                destroyed->shutdown = true;
                destroyed->woken = true;
                destroyed->fds.clear();
            }
            destroyed->cv.notify_all();
        }
    }

    void CleanupThreadExit(GuestAddr tpidr_el0) {
        const std::uint64_t key = (tpidr_el0 != 0)
            ? tpidr_el0
            : static_cast<std::uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
        std::shared_ptr<LooperInstance> inst;
        {
            std::lock_guard lk(mu);
            auto it = by_tid.find(key);
            if (it == by_tid.end()) return;
            inst = std::move(it->second);
            by_tid.erase(it);
            inst->thread_attached = false;
            if (inst->external_refs == 0U) {
                by_handle.erase(inst->handle);
            }
        }
        if (inst) {
            {
                std::lock_guard ilk(inst->mu);
                inst->shutdown = true;
                inst->woken = true;
                inst->fds.clear();
            }
            inst->cv.notify_all();
        }
    }

    void NotifyAll(bool mark_shutdown = false) {
        std::vector<std::shared_ptr<LooperInstance>> list;
        {
            std::lock_guard lk(mu);
            list.reserve(by_handle.size());
            for (const auto& [h, inst] : by_handle) list.push_back(inst);
        }
        for (const auto& inst : list) {
            {
                std::lock_guard ilk(inst->mu);
                if (mark_shutdown) {
                    inst->shutdown = true;
                    inst->woken = true;
                }
            }
            inst->cv.notify_all();
        }
    }

    ~LooperRegistry() {
        if (fd_hub && waiter_id != 0) fd_hub->RemoveWaiter(waiter_id);
    }
};

inline std::shared_ptr<LooperRegistry> LooperRegistrySlot(const ThunkTable& thunks, bool create) {
    static std::mutex reg_mu;
    static std::unordered_map<const ThunkTable*, std::weak_ptr<LooperRegistry>> map;
    std::lock_guard lk(reg_mu);
    for (auto it = map.begin(); it != map.end();) {
        if (it->second.expired()) it = map.erase(it);
        else ++it;
    }
    if (auto it = map.find(&thunks); it != map.end()) {
        if (auto sp = it->second.lock()) return sp;
    }
    if (!create) return nullptr;
    auto sp = std::make_shared<LooperRegistry>();
    map[&thunks] = sp;
    return sp;
}

inline void WakeAllLoopersForTable(const ThunkTable& thunks) noexcept {
    if (auto reg = LooperRegistrySlot(thunks, false)) {
        if (reg->fd_hub) reg->fd_hub->RequestShutdown();
        reg->NotifyAll(true);
    }
}

inline void CleanupLooperThreadExitForTable(const ThunkTable& thunks, GuestAddr tpidr_el0) noexcept {
    try {
        if (auto reg = LooperRegistrySlot(thunks, false)) {
            reg->CleanupThreadExit(tpidr_el0);
        }
    } catch (...) {}
}

inline void RegisterLooperShims(ThunkTable& thunks) {
    auto reg = LooperRegistrySlot(thunks, true);
    reg->fd_hub = bionic::detail::GetOrCreateFdHub(thunks);
    std::weak_ptr<LooperRegistry> weak_reg = reg;
    reg->waiter_id = reg->fd_hub->AddWaiter([weak_reg]() {
        if (auto r = weak_reg.lock()) r->NotifyAll(false);
    });

    (void)thunks.Register("ALooper_prepare", "libandroid.so", [reg](GuestCpuState& st) {
        st.x[0] = reg->GetOrCreateForThread(st)->handle;
    }, false);
    (void)thunks.Register("ALooper_forThread", "libandroid.so", [reg](GuestCpuState& st) {
        // Android's main UI thread already has a Looper prepared before GameActivity runs.
        st.x[0] = reg->GetOrCreateForThread(st)->handle;
    }, false);
    (void)thunks.Register("ALooper_acquire", "libandroid.so", [reg](GuestCpuState& st) {
        reg->AcquireHandle(st.x[0]);
        st.x[0] = 0;
    }, false);
    (void)thunks.Register("ALooper_release", "libandroid.so", [reg](GuestCpuState& st) {
        reg->ReleaseHandle(st.x[0]);
        st.x[0] = 0;
    }, false);
    (void)thunks.Register("ALooper_wake", "libandroid.so", [reg](GuestCpuState& st) {
        if (auto inst = reg->FindByHandle(st.x[0])) {
            { std::lock_guard lk(inst->mu); inst->woken = true; }
            inst->cv.notify_all();
        }
        st.x[0] = 0;
    }, false);
    (void)thunks.Register("ALooper_addFd", "libandroid.so", [reg](GuestCpuState& st) {
        auto inst = reg->FindByHandle(st.x[0]);
        if (!inst) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        LooperFdEntry entry{};
        entry.fd = static_cast<int>(st.x[1]);
        entry.ident = static_cast<int>(st.x[2]);
        entry.events = static_cast<int>(st.x[3]);
        entry.callback_va = st.x[4];
        entry.data_va = st.x[5];
        {
            std::lock_guard lk(inst->mu);
            inst->fds[entry.fd] = entry;
        }
        inst->cv.notify_all();
        st.x[0] = 1;
    }, false);
    (void)thunks.Register("ALooper_removeFd", "libandroid.so", [reg](GuestCpuState& st) {
        auto inst = reg->FindByHandle(st.x[0]);
        if (!inst) { st.x[0] = static_cast<std::uint64_t>(-1LL); return; }
        std::lock_guard lk(inst->mu);
        st.x[0] = inst->fds.erase(static_cast<int>(st.x[1])) > 0 ? 1ULL : 0ULL;
    }, false);

    auto do_poll = [reg, &thunks](GuestCpuState& st) {
        const int timeout_ms = static_cast<int>(st.x[0]);
        const GuestAddr out_fd_va = st.x[1];
        const GuestAddr out_ev_va = st.x[2];
        const GuestAddr out_data_va = st.x[3];
        auto inst = reg->GetOrCreateForThread(st);

        auto find_ready = [&]() -> std::pair<bool, LooperFdEntry> {
            std::vector<LooperFdEntry> snapshot;
            {
                std::lock_guard lk(inst->mu);
                snapshot.reserve(inst->fds.size());
                for (const auto& [fd, e] : inst->fds) snapshot.push_back(e);
            }
            for (const auto& e : snapshot) {
                if (reg->fd_hub && reg->fd_hub->IsPipeReadable(e.fd)) return {true, e};
            }
            return {false, LooperFdEntry{}};
        };

        const auto deadline = (timeout_ms > 0)
            ? (std::chrono::steady_clock::now() + std::chrono::milliseconds(std::min(timeout_ms, 50)))
            : (timeout_ms < 0 ? (std::chrono::steady_clock::now() + std::chrono::milliseconds(25))
                              : std::chrono::steady_clock::now());

        for (;;) {
            if (auto [ready, entry] = find_ready(); ready) {
                if (entry.callback_va != 0) {
                    if (auto* inv = thunks.callback_invoker()) {
                        auto cb_res = inv->InvokeGuestCallback(entry.callback_va,
                                                               static_cast<std::uint64_t>(entry.fd),
                                                               1ULL, entry.data_va, 0ULL);
                        if (cb_res && static_cast<int>(cb_res.value()) == 0) {
                            std::lock_guard lk(inst->mu);
                            inst->fds.erase(entry.fd);
                        }
                    }
                    st.x[0] = static_cast<std::uint64_t>(-4LL); // ALOOPER_POLL_CALLBACK
                    return;
                }
                const std::int32_t ev = 1; // ALOOPER_EVENT_INPUT
                if (out_fd_va != 0) (void)thunks.arena().WriteBytes(out_fd_va, &entry.fd, 4);
                if (out_ev_va != 0) (void)thunks.arena().WriteBytes(out_ev_va, &ev, 4);
                if (out_data_va != 0) (void)thunks.arena().WriteBytes(out_data_va, &entry.data_va, 8);
                st.x[0] = static_cast<std::uint64_t>(static_cast<std::int64_t>(entry.ident));
                return;
            }
            std::unique_lock lk(inst->mu);
            const auto* sp = thunks.thread_spawner();
            if (inst->woken || inst->shutdown || (sp && sp->IsStopRequested())) {
                inst->woken = false;
                st.x[0] = static_cast<std::uint64_t>(-1LL); // ALOOPER_POLL_WAKE
                return;
            }
            if (timeout_ms == 0 || std::chrono::steady_clock::now() >= deadline) {
                st.x[0] = static_cast<std::uint64_t>(-3LL); // ALOOPER_POLL_TIMEOUT
                return;
            }
            inst->cv.wait_until(lk, deadline);
        }
    };
    (void)thunks.Register("ALooper_pollOnce", "libandroid.so", do_poll, false);
    (void)thunks.Register("ALooper_pollAll", "libandroid.so", do_poll, false);
}

} // namespace nemc::thunk::android
