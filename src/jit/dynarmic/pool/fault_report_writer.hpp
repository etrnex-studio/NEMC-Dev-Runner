// SPDX-License-Identifier: Apache-2.0
// Private L3 atomic crash/fault report writer (<cache_dir>/last_crash_report.txt).
// Persists timestamp, TID, thread name, faulting VA, vehFaults, and symbolized PC/LR/SP/X0-X7/BT.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/log.hpp"
#include "nemc/jit/cpu_backend.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>

namespace nemc::jit::detail {

struct FaultReportPayload {
    std::uint64_t guest_tid = 0;
    std::string thread_name;
    GuestAddr fault_va = 0;
    FastmemTelemetry veh{};
    std::string message;
    std::string regs_and_bt;
};

[[nodiscard]] inline std::string FormatUtcTimestampNow() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
#ifdef _WIN32
    (void)::gmtime_s(&utc, &tt);
#else
    (void)::gmtime_r(&tt, &utc);
#endif
    std::ostringstream oss;
    oss << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

[[nodiscard]] inline std::string FormatCrashReportText(const FaultReportPayload& p) {
    std::ostringstream oss;
    oss << "timestamp_utc=" << FormatUtcTimestampNow() << "\n"
        << "tid=" << p.guest_tid << "\n"
        << "thread_name=" << (p.thread_name.empty() ? "unknown" : p.thread_name) << "\n"
        << "fault_va=0x" << std::hex << p.fault_va << std::dec << "\n"
        << "veh_faults=" << p.veh.veh_faults_observed
        << " (arena=" << p.veh.veh_arena_faults
        << ", write=" << p.veh.veh_write_faults
        << ", last_va=0x" << std::hex << p.veh.last_veh_fault_va << std::dec << ")\n"
        << "message=" << p.message << "\n";
    if (!p.regs_and_bt.empty()) {
        oss << "registers=" << p.regs_and_bt << "\n";
    }
    return oss.str();
}

class FaultReportSink {
public:
    void Reset(std::filesystem::path report_path,
               bool fastmem_enabled,
               std::function<std::string(std::uint64_t)> name_resolver) {
        std::lock_guard<std::mutex> lk(mu_);
        report_path_ = std::move(report_path);
        fastmem_enabled_ = fastmem_enabled;
        name_resolver_ = std::move(name_resolver);
        written_.store(false, std::memory_order_release);
    }

    [[nodiscard]] bool fastmem_enabled() const noexcept {
        return fastmem_enabled_;
    }

    [[nodiscard]] std::string ResolveThreadName(std::uint64_t thread_handle) const noexcept {
        try {
            std::function<std::string(std::uint64_t)> resolver;
            {
                std::lock_guard<std::mutex> lk(mu_);
                resolver = name_resolver_;
            }
            if (resolver && thread_handle != 0) {
                return resolver(thread_handle);
            }
        } catch (...) {}
        return {};
    }

    bool WriteOnce(const FaultReportPayload& payload) noexcept {
        try {
            if (written_.exchange(true, std::memory_order_acq_rel)) {
                return false;
            }
            std::filesystem::path dst;
            {
                std::lock_guard<std::mutex> lk(mu_);
                dst = report_path_;
            }
            if (dst.empty()) return false;
            const std::string body = FormatCrashReportText(payload);
            auto res = AtomicWriteFile(dst, body);
            if (!res) {
                log::Warn("GuestFault", "Failed to write last_crash_report.txt: " + res.error());
                return false;
            }
            log::Info("GuestFault", "Wrote crash report: " + HostPathToGenericUtf8(dst));
            return true;
        } catch (...) {
            return false;
        }
    }

private:
    mutable std::mutex mu_;
    std::filesystem::path report_path_;
    bool fastmem_enabled_ = true;
    std::function<std::string(std::uint64_t)> name_resolver_;
    std::atomic<bool> written_{false};
};

template <typename ImplT>
inline void ResetFaultReportSink(ImplT& impl) {
    impl.shutdown_persistence_disabled.store(false, std::memory_order_release);
    impl.main_state.has_pending_burst_promotions.store(false, std::memory_order_release);
    impl.fault_report_sink.Reset(
        ResolveCrashReportPath(impl.cfg.crash_report_dir, impl.cfg.jit_cache_dir),
        impl.cfg.enable_fastmem,
        [&impl](std::uint64_t handle) -> std::string {
            std::lock_guard<std::mutex> lk(impl.threads_mu);
            const auto it = impl.thread_names.find(handle);
            return (it != impl.thread_names.end()) ? it->second : std::string{};
        });
}

} // namespace nemc::jit::detail
