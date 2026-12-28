// SPDX-License-Identifier: Apache-2.0
// Private L3 wall-clock & cooperative-stop watchdog thread for cycle-counting-free Dynarmic runs.
// Safely halts active Jit instances via HaltReason::UserDefined2 with strict RAII unregistration.
#pragma once

#ifdef NEMC_HAS_DYNARMIC

#include "jit/dynarmic/dynarmic_callbacks.hpp"
#include "nemc/common/host_thread_qos.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/halt_reason.h>

namespace nemc::jit {

class JitWatchdog {
public:
    JitWatchdog() = default;
    ~JitWatchdog() { Stop(); }

    JitWatchdog(const JitWatchdog&) = delete;
    JitWatchdog& operator=(const JitWatchdog&) = delete;

    void Start(const std::atomic<bool>* global_stop) {
        Stop();
        std::lock_guard<std::mutex> lk(mu_);
        global_stop_ = global_stop;
        exiting_ = false;
        entries_.clear();
        worker_ = std::thread([this]() { RunLoop(); });
    }

    void Stop() noexcept {
        std::thread to_join;
        {
            std::lock_guard<std::mutex> lk(mu_);
            exiting_ = true;
            to_join = std::move(worker_);
        }
        cv_.notify_all();
        if (to_join.joinable()) {
            to_join.join();
        }
        DrainDeferredSlots();
    }

    // Immediately wakes the watchdog (e.g. on RequestStopAllThreads) to halt active JIT threads.
    void Wake() noexcept {
        cv_.notify_all();
    }

    // Offloads retired nested JIT slot teardown (VirtualFree + RtlDeleteFunctionTable)
    // off hot execution threads such as RenderThread onto this background thread.
    void EnqueueDeferredSlot(std::unique_ptr<Dynarmic::A64::Jit> jit,
                             std::unique_ptr<FastmemCallbacks> callbacks) noexcept {
        if (!jit && !callbacks) return;
        try {
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (!exiting_ && worker_.joinable()) {
                    deferred_slots_.push_back(DeferredSlot{std::move(jit), std::move(callbacks)});
                    cv_.notify_one();
                    return;
                }
            }
        } catch (...) {}
        jit.reset();
        callbacks.reset();
    }

    void DrainDeferredSlots() noexcept {
        std::vector<DeferredSlot> batch;
        {
            std::lock_guard<std::mutex> lk(mu_);
            batch.swap(deferred_slots_);
        }
        for (auto& s : batch) {
            s.jit.reset();
            s.callbacks.reset();
        }
    }

    [[nodiscard]] std::uint64_t Register(Dynarmic::A64::Jit* jit,
                                         FastmemCallbacks* callbacks,
                                         const std::atomic<bool>* thread_stop,
                                         std::uint64_t timeout_ms,
                                         const std::atomic<bool>* promote_flag = nullptr,
                                         const std::atomic<bool>* reopt_flag = nullptr,
                                         const std::atomic<bool>* idle_drip_flag = nullptr,
                                         const std::atomic<bool>* demote_flag = nullptr) {
        std::lock_guard<std::mutex> lk(mu_);
        const std::uint64_t token = next_token_++;
        Entry e{};
        e.token = token;
        e.jit = jit;
        e.callbacks = callbacks;
        e.thread_stop = thread_stop;
        e.promote_flag = promote_flag;
        e.reopt_flag = reopt_flag;
        e.idle_drip_flag = idle_drip_flag;
        e.demote_flag = demote_flag;
        e.has_deadline = (timeout_ms > 0);
        if (e.has_deadline) {
            e.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        }
        entries_.push_back(e);
        if (entries_.size() == 1U) {
            cv_.notify_one();
        }
        return token;
    }

    void Unregister(std::uint64_t token) noexcept {
        if (token == 0) return;
        std::lock_guard<std::mutex> lk(mu_);
        auto it = std::find_if(entries_.begin(), entries_.end(),
                               [token](const Entry& e) { return e.token == token; });
        if (it != entries_.end()) {
            *it = entries_.back();
            entries_.pop_back();
        }
    }

private:
    struct Entry {
        std::uint64_t token = 0;
        Dynarmic::A64::Jit* jit = nullptr;
        FastmemCallbacks* callbacks = nullptr;
        const std::atomic<bool>* thread_stop = nullptr;
        const std::atomic<bool>* promote_flag = nullptr;
        const std::atomic<bool>* reopt_flag = nullptr;
        const std::atomic<bool>* idle_drip_flag = nullptr;
        const std::atomic<bool>* demote_flag = nullptr;
        bool has_deadline = false;
        std::chrono::steady_clock::time_point deadline{};
    };

    struct DeferredSlot {
        std::unique_ptr<Dynarmic::A64::Jit> jit;
        std::unique_ptr<FastmemCallbacks> callbacks;
    };

    void RunLoop() {
        (void)ApplyCurrentThreadQos(ThreadQosTier::BackgroundUtility);
        std::unique_lock<std::mutex> lk(mu_);
        while (!exiting_) {
            if (entries_.empty() && deferred_slots_.empty()) {
                cv_.wait(lk, [this]() { return exiting_ || !entries_.empty() || !deferred_slots_.empty(); });
                if (exiting_) break;
            } else {
                (void)cv_.wait_for(lk, std::chrono::milliseconds(25));
                if (exiting_) break;
            }
            const bool gstop = global_stop_ && global_stop_->load(std::memory_order_acquire);
            const auto now = std::chrono::steady_clock::now();
            for (const auto& e : entries_) {
                if (!e.jit || !e.callbacks) continue;
                const bool tstop = e.thread_stop && e.thread_stop->load(std::memory_order_acquire);
                if (gstop || tstop) {
                    e.callbacks->MarkCancelledByWatchdog();
                    e.jit->HaltExecution(Dynarmic::HaltReason::UserDefined2);
                } else if (e.has_deadline && now >= e.deadline) {
                    e.callbacks->MarkTimedOutByWatchdog();
                    e.jit->HaltExecution(Dynarmic::HaltReason::UserDefined2);
                } else if (e.promote_flag && e.promote_flag->load(std::memory_order_acquire) &&
                           e.callbacks->using_shared_cache()) {
                    e.callbacks->MarkPromoteDirectIrByWatchdog();
                    e.jit->HaltExecution(Dynarmic::HaltReason::UserDefined3);
                } else if (e.demote_flag && e.demote_flag->load(std::memory_order_acquire)) {
                    e.jit->HaltExecution(Dynarmic::HaltReason::UserDefined3);
                } else if (e.reopt_flag && e.reopt_flag->load(std::memory_order_acquire) &&
                           !e.callbacks->using_shared_cache()) {
                    e.jit->HaltExecution(Dynarmic::HaltReason::UserDefined4);
                } else if (e.idle_drip_flag && e.idle_drip_flag->load(std::memory_order_acquire) &&
                           !e.callbacks->using_shared_cache()) {
                    e.jit->HaltExecution(Dynarmic::HaltReason::UserDefined4);
                }
            }
            // Destroy at most one retired nested slot per 25 ms tick outside mu_ so
            // VirtualFree / RtlDeleteFunctionTable never burst against RenderThread.
            if (!deferred_slots_.empty()) {
                DeferredSlot victim = std::move(deferred_slots_.back());
                deferred_slots_.pop_back();
                lk.unlock();
                victim.jit.reset();
                victim.callbacks.reset();
                lk.lock();
            }
        }
    }

    std::mutex mu_;
    std::condition_variable cv_;
    std::thread worker_;
    bool exiting_ = false;
    const std::atomic<bool>* global_stop_ = nullptr;
    std::uint64_t next_token_ = 1;
    std::vector<Entry> entries_;
    std::vector<DeferredSlot> deferred_slots_;
};

class ScopedWatchdogRegistration {
public:
    ScopedWatchdogRegistration(JitWatchdog* wd,
                               Dynarmic::A64::Jit* jit,
                               FastmemCallbacks* cb,
                               const std::atomic<bool>* thread_stop,
                               std::uint64_t timeout_ms,
                               const std::atomic<bool>* promote_flag = nullptr,
                               const std::atomic<bool>* reopt_flag = nullptr,
                               const std::atomic<bool>* idle_drip_flag = nullptr,
                               const std::atomic<bool>* demote_flag = nullptr)
        : wd_(wd),
          token_(wd ? wd->Register(jit, cb, thread_stop, timeout_ms, promote_flag, reopt_flag, idle_drip_flag, demote_flag) : 0ULL) {}

    ~ScopedWatchdogRegistration() {
        if (wd_ && token_ != 0) {
            wd_->Unregister(token_);
        }
    }

    ScopedWatchdogRegistration(const ScopedWatchdogRegistration&) = delete;
    ScopedWatchdogRegistration& operator=(const ScopedWatchdogRegistration&) = delete;

private:
    JitWatchdog* wd_ = nullptr;
    std::uint64_t token_ = 0;
};

} // namespace nemc::jit

#endif // NEMC_HAS_DYNARMIC
