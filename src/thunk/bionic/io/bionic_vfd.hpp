// SPDX-License-Identifier: Apache-2.0
// Private virtual POSIX device & /sys|/proc text fd table (/dev/urandom, /sys/devices/system/cpu/*).
#pragma once

#include "thunk/bionic/bionic_internal.hpp"
#include "thunk/bionic/io/bionic_virtual_paths.hpp"
#include "thunk/bionic/net/bionic_sysprop.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::bionic::detail {

enum class VirtualDevKind : std::uint8_t {
    None = 0,
    Urandom,
    Null,
    Zero,
    TextBuffer,
};

inline VirtualDevKind ClassifyVirtualPath(const std::string& path) noexcept {
    if (path == kDevUrandom || path == kDevRandom) return VirtualDevKind::Urandom;
    if (path == kDevNull) return VirtualDevKind::Null;
    if (path == kDevZero) return VirtualDevKind::Zero;
    return VirtualDevKind::None;
}

inline std::optional<std::string> ResolveVirtualTextFile(const std::string& path,
                                                         const BionicContext* ctx = nullptr) {
    const std::uint32_t cores = ctx ? ctx->ReportedCpuCores() : kDefaultGuestCoreCount;
    const std::string max_idx_str = std::to_string(cores - 1U);
    const std::string range_str = "0-" + max_idx_str;

    if (path == kSysCpuPossible || path == kSysCpuPresent || path == kSysCpuOnline) {
        return range_str + "\n";
    }
    if (path == kSysCpuKernelMax) return max_idx_str + "\n";

    if (path.rfind(kSysCpuUnitPrefix, 0) == 0 && path.size() > kSysCpuUnitPrefix.size()) {
        std::size_t pos = kSysCpuUnitPrefix.size();
        std::uint32_t cpu_id = 0;
        std::size_t digits = 0;
        while (pos < path.size() && path[pos] >= '0' && path[pos] <= '9') {
            cpu_id = cpu_id * 10U + static_cast<std::uint32_t>(path[pos] - '0');
            ++pos;
            ++digits;
        }
        if (digits > 0 && cpu_id < cores) {
            const std::string rest = path.substr(pos);
            const std::string id = std::to_string(cpu_id);
            if (rest == "/online") return std::string("1\n");
            if (rest == "/topology/physical_package_id" || rest == "/topology/cluster_id") return std::string("0\n");
            if (rest == "/topology/core_id" || rest == "/topology/thread_siblings_list") return id + "\n";
            if (rest == "/topology/core_siblings_list" || rest == "/topology/package_cpus_list") return range_str + "\n";
            if (rest == "/cpufreq/cpuinfo_max_freq" || rest == "/cpufreq/scaling_max_freq") return std::string("2400000\n");
            if (rest == "/cpufreq/cpuinfo_min_freq" || rest == "/cpufreq/scaling_min_freq") return std::string("800000\n");
            if (rest == "/regs/identification/midr_el1") return std::string("0x00000000411fd070\n");
        }
    }
    if (path == kProcCpuinfo) {
        const DeviceProfile profile = ctx ? ctx->SnapshotDeviceProfile()
                                          : DeviceProfile::DeriveDeterministic("nemc-default");
        std::ostringstream oss;
        for (std::uint32_t i = 0; i < cores; ++i) {
            oss << "processor\t: " << i << "\n"
                << "BogoMIPS\t: 38.40\n"
                << "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n"
                << "CPU implementer\t: 0x41\n"
                << "CPU architecture: 8\n"
                << "CPU variant\t: 0x1\n"
                << "CPU part\t: 0xd07\n"
                << "CPU revision\t: 0\n\n";
        }
        oss << "Hardware\t: " << (profile.hardware.empty() ? "NEMC-Dev-Runner" : profile.hardware) << "\n";
        return oss.str();
    }
    if (path == kProcMeminfo) {
        return std::string(
            "MemTotal:        8388608 kB\n"
            "MemFree:         6291456 kB\n"
            "MemAvailable:    6291456 kB\n");
    }
    if (path == kProcSelfCmdline) return std::string("com.netease.x19", 16);
    if (path == kSystemBuildProp || path == kVendorBuildProp) {
        const DeviceProfile profile = ctx ? ctx->SnapshotDeviceProfile()
                                          : DeviceProfile::DeriveDeterministic("nemc-default");
        return SynthesizeBuildPropText(profile);
    }
    if (ctx && IsVirtualCaCertFile(path)) {
        std::string pem = ctx->SnapshotMockCaCertPem();
        if (!pem.empty()) return pem;
    }
    return std::nullopt;
}

struct VirtualFdEntry {
    VirtualDevKind kind = VirtualDevKind::None;
    std::string text;
    std::size_t offset = 0;
};

class VirtualFdTable {
public:
    static constexpr int kMinVirtualFd = 1000;
    static constexpr int kMaxVirtualFd = 1999;

    VirtualFdTable() {
        std::random_device rd;
        const std::uint64_t s0 = (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
        const std::uint64_t s1 = (static_cast<std::uint64_t>(rd()) << 32) ^ 0x9E3779B97F4A7C15ULL;
        rng_.seed(s0 ^ s1);
    }

    int Open(VirtualDevKind kind) {
        std::lock_guard lk(mu_);
        const int fd = AllocateFdLocked();
        if (fd < 0) return -1;
        fds_[fd] = VirtualFdEntry{kind, {}, 0};
        return fd;
    }

    int OpenText(std::string content) {
        std::lock_guard lk(mu_);
        const int fd = AllocateFdLocked();
        if (fd < 0) return -1;
        fds_[fd] = VirtualFdEntry{VirtualDevKind::TextBuffer, std::move(content), 0};
        return fd;
    }

    VirtualDevKind Lookup(int fd) const {
        if (fd < kMinVirtualFd || fd > kMaxVirtualFd) return VirtualDevKind::None;
        std::lock_guard lk(mu_);
        if (auto it = fds_.find(fd); it != fds_.end()) return it->second.kind;
        return VirtualDevKind::None;
    }

    std::size_t GetTextSize(int fd) const {
        if (fd < kMinVirtualFd || fd > kMaxVirtualFd) return 0;
        std::lock_guard lk(mu_);
        if (auto it = fds_.find(fd); it != fds_.end()) return it->second.text.size();
        return 0;
    }

    std::size_t ReadText(int fd, std::uint8_t* dst, std::size_t count, std::int64_t pread_off = -1) {
        if (fd < kMinVirtualFd || fd > kMaxVirtualFd) return 0;
        std::lock_guard lk(mu_);
        auto it = fds_.find(fd);
        if (it == fds_.end() || it->second.kind != VirtualDevKind::TextBuffer) return 0;
        const std::size_t pos = (pread_off >= 0) ? static_cast<std::size_t>(pread_off) : it->second.offset;
        if (pos >= it->second.text.size()) return 0;
        const std::size_t n = std::min(count, it->second.text.size() - pos);
        if (n > 0) std::memcpy(dst, it->second.text.data() + pos, n);
        if (pread_off < 0) it->second.offset = pos + n;
        return n;
    }

    bool Close(int fd) {
        if (fd < kMinVirtualFd || fd > kMaxVirtualFd) return false;
        std::lock_guard lk(mu_);
        if (fds_.erase(fd) == 0) return false;
        free_fds_.push_back(fd);
        return true;
    }

    void FillRandom(std::uint8_t* dst, std::size_t count) {
        std::lock_guard lk(mu_);
        std::size_t off = 0;
        while (off < count) {
            const std::uint64_t v = rng_();
            const std::size_t chunk = (count - off < 8) ? (count - off) : 8;
            std::memcpy(dst + off, &v, chunk);
            off += chunk;
        }
    }

private:
    int AllocateFdLocked() {
        if (!free_fds_.empty()) {
            const int fd = free_fds_.back();
            free_fds_.pop_back();
            return fd;
        }
        if (next_fd_ <= kMaxVirtualFd) return next_fd_++;
        return -1;
    }

    mutable std::mutex mu_;
    int next_fd_ = kMinVirtualFd;
    std::vector<int> free_fds_;
    std::unordered_map<int, VirtualFdEntry> fds_;
    std::mt19937_64 rng_;
};

inline bool WriteCharDevStat(const BionicContext& ctx, GuestAddr stat_va, std::uint64_t reg_size = 0) {
    GuestStatFields f{};
    f.mode = (reg_size > 0) ? 0100444U : 0020666U;
    f.size = reg_size;
    return WriteGuestStatStruct(ctx, stat_va, f);
}

} // namespace nemc::thunk::bionic::detail
