// SPDX-License-Identifier: Apache-2.0
// L0 deterministic synthetic local sandbox device profile shared across Bionic, FakeJVM, and Launcher.
// Guarantees self-consistent Android Build/Display/CPU/mpay format invariants without host leaks.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace nemc {

inline constexpr std::uint32_t kDefaultGuestCoreCount = 6;
inline constexpr std::uint32_t kDefaultGuestPerfCoreCount = 4;
inline constexpr std::uint32_t kDefaultGuestCpuCores = kDefaultGuestCoreCount;
inline constexpr std::uint32_t kMinDynamicGuestCores = 4;
inline constexpr std::uint32_t kMaxDynamicGuestCores = 12;

[[nodiscard]] std::uint32_t ClampGuestCpuCoresForHost(std::uint32_t host_cores) noexcept;
[[nodiscard]] std::uint32_t SelectGuestCpuCoresForTopology(std::uint32_t physical_cores,
                                                           std::uint32_t logical_cores) noexcept;
[[nodiscard]] std::uint32_t DetectOptimalGuestCoreCount() noexcept;
[[nodiscard]] std::uint32_t DetectGuestPerformanceCoreCount(std::uint32_t reported_cores) noexcept;

struct DeviceProfile {
    // 1. Deterministic local sandbox identity derived from seed / workspace path.
    std::string device_id;             // "nemc-sandbox-<16-hex>"
    std::string uuid_v4;               // Deterministic RFC 4122 v4 UUID
    std::string android_id_hex16;      // 16 lowercase hex chars
    std::string urs_device_id;         // Non-empty "offline-urs-nemc-sandbox-<16-hex>"
    std::string mpay_device_key_hex32; // Strict 32 lowercase hex chars (16-byte key format)

    // 2. Self-consistent Android Build / Package identity.
    std::uint32_t sdk_int = 33;
    std::string os_release = "13";
    std::string brand = "Android";
    std::string manufacturer = "NEMC";
    std::string model = "NEMC-Dev-Runner";
    std::string device = "generic_arm64";
    std::string hardware = "nemc";
    std::string board = "nemc";
    std::string abi = "arm64-v8a";
    std::string fingerprint =
        "Android/generic_arm64/generic_arm64:13/TQ3A.230901.001/nemc:user/release-keys";
    std::string package_name = "com.netease.x19";
    std::string app_channel = "netease";
    std::uint32_t signatures_hash_code = 0x12345678U;

    // 3. Display and hardware quotas (aligned across FakeJVM and Bionic sysconf/procfs).
    std::uint32_t screen_width = 1280;
    std::uint32_t screen_height = 720;
    std::uint32_t density_dpi = 320;
    std::uint32_t cpu_cores = kDefaultGuestCpuCores;
    // Must exceed libminecraftpe.so's 4.5 GiB (0x1_2000_0000) mIsLowPhysicalMemoryDevice cutoff
    // so CubeMapBackgroundScreen loads panorama_0..5 and Deferred PBR/Vibrant Visuals stays enabled.
    std::uint64_t total_memory_bytes = 8ULL * 1024 * 1024 * 1024;
    bool is_rooted = false;
    bool is_emulator = false;

    [[nodiscard]] static DeviceProfile DeriveDeterministic(
        std::string_view seed,
        std::uint32_t width = 1280,
        std::uint32_t height = 720,
        std::uint32_t cpu_cores = kDefaultGuestCpuCores);

    [[nodiscard]] bool ValidateInvariants() const noexcept;
    [[nodiscard]] std::string LookupSystemProperty(std::string_view prop_name) const;
};

} // namespace nemc
