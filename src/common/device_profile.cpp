// SPDX-License-Identifier: Apache-2.0
// Implements deterministic L0 DeviceProfile derivation, invariant validation, and system properties.
// Uses pure standalone SHA-256 over the user/workspace seed with zero external or OS dependencies.
#include "nemc/common/device_profile.hpp"
#include "nemc/common/host_thread_qos.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <thread>

namespace nemc {

namespace {

inline std::uint32_t Rotr32(std::uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32U - n));
}

// Minimal standalone SHA-256 (FIPS 180-4) for deterministic synthetic sandbox identity derivation.
std::array<std::uint8_t, 32> Sha256(std::string_view input) {
    static constexpr std::array<std::uint32_t, 64> k = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
    };

    std::array<std::uint32_t, 8> h = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };

    const std::uint64_t bit_len = static_cast<std::uint64_t>(input.size()) * 8ULL;
    const std::size_t rem = (input.size() + 1U) % 64U;
    const std::size_t pad_zeros = (rem <= 56U) ? (56U - rem) : (120U - rem);
    const std::size_t total_len = input.size() + 1U + pad_zeros + 8U;

    std::string msg;
    msg.reserve(total_len);
    msg.append(input.data(), input.size());
    msg.push_back(static_cast<char>(0x80));
    msg.append(pad_zeros, '\0');
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<char>((bit_len >> (i * 8)) & 0xFFU));
    }

    for (std::size_t off = 0; off < msg.size(); off += 64U) {
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16U; ++i) {
            const auto* p = reinterpret_cast<const std::uint8_t*>(msg.data() + off + i * 4U);
            w[i] = (static_cast<std::uint32_t>(p[0]) << 24) |
                   (static_cast<std::uint32_t>(p[1]) << 16) |
                   (static_cast<std::uint32_t>(p[2]) << 8) |
                   static_cast<std::uint32_t>(p[3]);
        }
        for (std::size_t i = 16U; i < 64U; ++i) {
            const std::uint32_t s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        std::uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (std::size_t i = 0; i < 64U; ++i) {
            const std::uint32_t s1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t t1 = hh + s1 + ch + k[i] + w[i];
            const std::uint32_t s0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = s0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 8U; ++i) {
        out[i * 4U + 0U] = static_cast<std::uint8_t>((h[i] >> 24) & 0xFFU);
        out[i * 4U + 1U] = static_cast<std::uint8_t>((h[i] >> 16) & 0xFFU);
        out[i * 4U + 2U] = static_cast<std::uint8_t>((h[i] >> 8) & 0xFFU);
        out[i * 4U + 3U] = static_cast<std::uint8_t>(h[i] & 0xFFU);
    }
    return out;
}

std::string BytesToHex(const std::uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(len * 2U);
    for (std::size_t i = 0; i < len; ++i) {
        s.push_back(kHex[(data[i] >> 4) & 0xFU]);
        s.push_back(kHex[data[i] & 0xFU]);
    }
    return s;
}

bool IsLowerHexOfLen(std::string_view s, std::size_t expected_len) noexcept {
    if (s.size() != expected_len) return false;
    for (const char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

} // namespace

std::uint32_t ClampGuestCpuCoresForHost(std::uint32_t host_cores) noexcept {
    return std::clamp<std::uint32_t>(host_cores, kMinDynamicGuestCores, kMaxDynamicGuestCores);
}

std::uint32_t SelectGuestCpuCoresForTopology(std::uint32_t physical_cores,
                                             std::uint32_t logical_cores) noexcept {
    if (physical_cores > 0U) {
        if (physical_cores < kMinDynamicGuestCores) {
            return std::clamp<std::uint32_t>(
                std::max(physical_cores, std::min<std::uint32_t>(logical_cores, kMinDynamicGuestCores)),
                1U, kMinDynamicGuestCores);
        }
        const std::uint32_t target = (logical_cores > physical_cores)
            ? std::max(physical_cores, std::min<std::uint32_t>(logical_cores - 2U, physical_cores + 2U))
            : physical_cores;
        return std::clamp<std::uint32_t>(target, kMinDynamicGuestCores, kMaxDynamicGuestCores);
    }
    if (logical_cores == 0U) return 1U;
    if (logical_cores < kMinDynamicGuestCores) return logical_cores;
    return std::clamp<std::uint32_t>(std::max<std::uint32_t>(1U, logical_cores / 2U),
                                     kMinDynamicGuestCores, kMaxDynamicGuestCores);
}

std::uint32_t DetectOptimalGuestCoreCount() noexcept {
    const auto topo = QueryHostCpuTopology();
    if (topo.physical_cores > 0U || topo.logical_cores > 0U) {
        return SelectGuestCpuCoresForTopology(
            static_cast<std::uint32_t>(topo.physical_cores),
            static_cast<std::uint32_t>(topo.logical_cores));
    }
    const std::uint32_t hw = static_cast<std::uint32_t>(std::thread::hardware_concurrency());
    const std::uint32_t est_physical = (hw >= 2U) ? (hw / 2U) : hw;
    return SelectGuestCpuCoresForTopology(est_physical, hw);
}

std::uint32_t DetectGuestPerformanceCoreCount(std::uint32_t reported_cores) noexcept {
    const std::uint32_t max_cores = std::clamp<std::uint32_t>(reported_cores, 1U, kMaxDynamicGuestCores);
    const auto topo = QueryHostCpuTopology();
    if (topo.is_hybrid && topo.p_core_logical_count > 0U) {
        const std::uint32_t p_phys = (topo.physical_cores > topo.e_core_logical_count)
            ? static_cast<std::uint32_t>(topo.physical_cores - topo.e_core_logical_count)
            : static_cast<std::uint32_t>(topo.p_core_logical_count);
        return std::clamp<std::uint32_t>(p_phys, std::min<std::uint32_t>(2U, max_cores), max_cores);
    }
    return max_cores;
}

DeviceProfile DeviceProfile::DeriveDeterministic(std::string_view seed,
                                                 std::uint32_t width,
                                                 std::uint32_t height,
                                                 std::uint32_t cpu_cores) {
    const std::string effective_seed =
        seed.empty() ? std::string("nemc-dev-runner-default-seed") : std::string(seed);
    const auto d0 = Sha256("nemc:device:v1:" + effective_seed);
    const auto d1 = Sha256("nemc:mpay-key:v1:" + effective_seed);

    DeviceProfile p{};
    const std::string dev_hex16 = BytesToHex(d0.data(), 8U);
    p.device_id = "nemc-sandbox-" + dev_hex16;
    p.android_id_hex16 = BytesToHex(d0.data() + 8U, 8U);
    p.urs_device_id = "offline-urs-" + p.device_id;
    p.mpay_device_key_hex32 = BytesToHex(d1.data(), 16U);

    // Format RFC 4122 deterministic UUID v4 from bytes 16..31 of d0.
    std::array<std::uint8_t, 16> u{};
    std::copy_n(d0.data() + 16U, 16U, u.data());
    u[6] = static_cast<std::uint8_t>((u[6] & 0x0FU) | 0x40U);
    u[8] = static_cast<std::uint8_t>((u[8] & 0x3FU) | 0x80U);
    p.uuid_v4 = BytesToHex(u.data(), 4U) + "-" +
                BytesToHex(u.data() + 4U, 2U) + "-" +
                BytesToHex(u.data() + 6U, 2U) + "-" +
                BytesToHex(u.data() + 8U, 2U) + "-" +
                BytesToHex(u.data() + 10U, 6U);

    p.screen_width = (width > 0U) ? width : 1280U;
    p.screen_height = (height > 0U) ? height : 720U;
    p.cpu_cores = std::clamp<std::uint32_t>(cpu_cores > 0U ? cpu_cores : kDefaultGuestCpuCores, 2U, 16U);
    return p;
}

bool DeviceProfile::ValidateInvariants() const noexcept {
    if (device_id.empty() || urs_device_id.empty() || uuid_v4.size() != 36U) return false;
    if (!IsLowerHexOfLen(android_id_hex16, 16U)) return false;
    if (!IsLowerHexOfLen(mpay_device_key_hex32, 32U)) return false;
    if (brand.empty() || manufacturer.empty() || model.empty() || device.empty() ||
        hardware.empty() || board.empty() || abi.empty() || package_name.empty()) {
        return false;
    }
    if (sdk_int == 0U || screen_width == 0U || screen_height == 0U || cpu_cores == 0U) return false;
    return true;
}

std::string DeviceProfile::LookupSystemProperty(std::string_view prop_name) const {
    if (prop_name == "ro.product.model") return model;
    if (prop_name == "ro.product.brand") return brand;
    if (prop_name == "ro.product.manufacturer") return manufacturer;
    if (prop_name == "ro.product.device" || prop_name == "ro.product.name") return device;
    if (prop_name == "ro.product.board") return board;
    if (prop_name == "ro.hardware") return hardware;
    if (prop_name == "ro.product.cpu.abi" || prop_name == "ro.product.cpu.abilist" ||
        prop_name == "ro.product.cpu.abilist64") {
        return abi;
    }
    if (prop_name == "ro.build.version.release") return os_release;
    if (prop_name == "ro.build.version.sdk") return std::to_string(sdk_int);
    if (prop_name == "ro.build.fingerprint") return fingerprint;
    if (prop_name == "ro.build.tags") return "release-keys";
    if (prop_name == "ro.build.type") return "user";
    if (prop_name == "ro.arch") return "arm64";
    if (prop_name == "ro.kernel.qemu" || prop_name == "ro.boot.qemu") return "0";
    if (prop_name == "ro.debuggable") return "0";
    if (prop_name == "ro.secure") return "1";
    return {};
}

} // namespace nemc
