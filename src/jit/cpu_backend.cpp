// SPDX-License-Identifier: Apache-2.0
// Implements CPU execution policy selection, backend factory, and generic PGO hot-PC manifest I/O.
// Manifest files (direct_hot_pcs.bin) are sorted by descending hit_count and checksum-verified.
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/common/atomic_file.hpp"
#include "nemc/jit/dynarmic_backend.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>
#include <tuple>
#include <unordered_map>

namespace nemc::jit {
namespace {

constexpr std::array<char, 8> kHotManifestMagic = {'N', 'E', 'M', 'C', 'H', 'P', 'C', '1'};
constexpr std::uint32_t kHotManifestVersion = 1U;
constexpr std::uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
constexpr std::uint64_t kFnvPrime = 1099511628211ULL;

struct HotManifestHeader {
    std::array<char, 8> magic = kHotManifestMagic;
    std::uint32_t version = kHotManifestVersion;
    std::uint32_t entry_count = 0;
    std::uint64_t fingerprint = 0;
    std::uint64_t checksum = 0;
};
static_assert(sizeof(HotManifestHeader) == 32);

[[nodiscard]] std::uint64_t Fnv1a64Update(std::uint64_t h, const void* data, std::size_t size) noexcept {
    const auto* p = static_cast<const std::uint8_t*>(data);
    for (std::size_t i = 0; i < size; ++i) {
        h ^= static_cast<std::uint64_t>(p[i]);
        h *= kFnvPrime;
    }
    return h;
}

[[nodiscard]] std::uint64_t ComputeManifestChecksum(const HotManifestHeader& hdr,
                                                    std::span<const DirectHotPcEntry> entries) noexcept {
    std::uint64_t h = kFnvOffsetBasis;
    // Hash header fields excluding checksum itself (first 24 bytes).
    h = Fnv1a64Update(h, &hdr, 24U);
    if (!entries.empty()) {
        h = Fnv1a64Update(h, entries.data(), entries.size() * sizeof(DirectHotPcEntry));
    }
    return h;
}

} // namespace

std::uint64_t ComputeCodeImageFingerprint(std::span<const CodeImageDescriptor> images) noexcept {
    if (images.empty()) return 0ULL;
    // Sort by identity so registration order never invalidates the fingerprint.
    std::vector<std::size_t> order(images.size());
    for (std::size_t i = 0; i < images.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
        return std::tie(images[a].identity, images[a].size) < std::tie(images[b].identity, images[b].size);
    });
    std::uint64_t h = kFnvOffsetBasis;
    constexpr std::uint64_t kBuildTag = 0x4E454D4356303230ULL; // "NEMCV020"
    h = Fnv1a64Update(h, &kBuildTag, sizeof(kBuildTag));
    for (const std::size_t idx : order) {
        const auto& img = images[idx];
        const std::uint64_t id_len = static_cast<std::uint64_t>(img.identity.size());
        const std::uint64_t sz = static_cast<std::uint64_t>(img.size);
        h = Fnv1a64Update(h, &id_len, sizeof(id_len));
        if (!img.identity.empty()) h = Fnv1a64Update(h, img.identity.data(), img.identity.size());
        h = Fnv1a64Update(h, &sz, sizeof(sz));
    }
    return (h == 0ULL) ? 1ULL : h;
}

Result<std::size_t> SaveDirectHotManifest(const std::filesystem::path& path,
                                          std::uint64_t fingerprint,
                                          std::vector<DirectHotPcEntry> entries) {
    if (path.empty()) return Result<std::size_t>::Err("SaveDirectHotManifest: empty path");
    if (fingerprint == 0ULL) return Result<std::size_t>::Err("SaveDirectHotManifest: zero fingerprint");

    // Deduplicate by (image_index, rva_offset, masked flags_hi), summing saturating hit_count.
    struct Key {
        std::uint64_t rva;
        std::uint16_t image_index;
        std::uint16_t flags_hi;
        bool operator==(const Key&) const noexcept = default;
    };
    struct KeyHash {
        std::size_t operator()(const Key& k) const noexcept {
            const std::uint64_t mixed = k.rva ^ (static_cast<std::uint64_t>(k.image_index) << 48) ^
                                        (static_cast<std::uint64_t>(k.flags_hi) << 32);
            return static_cast<std::size_t>(mixed ^ (mixed >> 33));
        }
    };
    std::unordered_map<Key, std::uint32_t, KeyHash> merged;
    merged.reserve(entries.size());
    for (const auto& e : entries) {
        if ((e.rva_offset & 3ULL) != 0ULL) continue;
        const std::uint16_t safe_flags = static_cast<std::uint16_t>(e.flags_hi & 0xFDU); // mask out single-step bit
        const Key k{e.rva_offset, e.image_index, safe_flags};
        auto& dst = merged[k];
        const std::uint32_t inc = std::max<std::uint32_t>(e.hit_count, 1U);
        dst = (dst > UINT32_MAX - inc) ? UINT32_MAX : (dst + inc);
    }

    std::vector<DirectHotPcEntry> sorted;
    sorted.reserve(merged.size());
    for (const auto& [k, count] : merged) {
        sorted.push_back(DirectHotPcEntry{
            .rva_offset = k.rva,
            .hit_count = count,
            .image_index = k.image_index,
            .flags_hi = k.flags_hi,
        });
    }
    // PGO layout order: hottest PCs first for dense post-HUD Direct-IR iTLB locality.
    std::sort(sorted.begin(), sorted.end(), [](const DirectHotPcEntry& a, const DirectHotPcEntry& b) {
        if (a.hit_count != b.hit_count) return a.hit_count > b.hit_count;
        if (a.image_index != b.image_index) return a.image_index < b.image_index;
        if (a.rva_offset != b.rva_offset) return a.rva_offset < b.rva_offset;
        return a.flags_hi < b.flags_hi;
    });
    if (sorted.size() > kMaxDirectHotPcEntries) {
        sorted.resize(kMaxDirectHotPcEntries);
    }

    HotManifestHeader hdr{};
    hdr.entry_count = static_cast<std::uint32_t>(sorted.size());
    hdr.fingerprint = fingerprint;
    hdr.checksum = ComputeManifestChecksum(hdr, sorted);

    std::string payload(sizeof(HotManifestHeader) + sorted.size() * sizeof(DirectHotPcEntry), '\0');
    std::memcpy(payload.data(), &hdr, sizeof(HotManifestHeader));
    if (!sorted.empty()) {
        std::memcpy(payload.data() + sizeof(HotManifestHeader),
                    sorted.data(), sorted.size() * sizeof(DirectHotPcEntry));
    }
    if (auto res = AtomicWriteFile(path, payload); !res) {
        return Result<std::size_t>::Err(res.error());
    }
    return Result<std::size_t>::Ok(sorted.size());
}

std::vector<DirectHotPcEntry> LoadDirectHotManifest(const std::filesystem::path& path,
                                                    std::uint64_t expected_fingerprint) noexcept {
    if (path.empty() || expected_fingerprint == 0ULL) return {};
    try {
        constexpr std::size_t kMaxManifestBytes =
            sizeof(HotManifestHeader) + kMaxDirectHotPcEntries * sizeof(DirectHotPcEntry);
        auto raw = ReadFileText(path, kMaxManifestBytes);
        if (!raw) return {};
        const std::string& bytes = raw.value();
        if (bytes.size() < sizeof(HotManifestHeader)) return {};
        HotManifestHeader hdr{};
        std::memcpy(&hdr, bytes.data(), sizeof(HotManifestHeader));
        if (hdr.magic != kHotManifestMagic || hdr.version != kHotManifestVersion) return {};
        if (hdr.fingerprint != expected_fingerprint) return {};
        if (hdr.entry_count > kMaxDirectHotPcEntries) return {};
        const std::size_t expected_size =
            sizeof(HotManifestHeader) + static_cast<std::size_t>(hdr.entry_count) * sizeof(DirectHotPcEntry);
        if (bytes.size() != expected_size) return {};

        std::vector<DirectHotPcEntry> entries(hdr.entry_count);
        if (hdr.entry_count > 0U) {
            std::memcpy(entries.data(), bytes.data() + sizeof(HotManifestHeader),
                        static_cast<std::size_t>(hdr.entry_count) * sizeof(DirectHotPcEntry));
        }
        if (ComputeManifestChecksum(hdr, entries) != hdr.checksum) return {};
        // Sanitize flags_hi defensively against any hand-edited single-step bit.
        for (auto& e : entries) {
            if ((e.rva_offset & 3ULL) != 0ULL) return {};
            e.flags_hi = static_cast<std::uint16_t>(e.flags_hi & 0xFDU);
        }
        return entries;
    } catch (...) {
        return {};
    }
}

ExecutionPolicy SelectDefaultExecutionPolicy() noexcept {
#if defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    // Verified on dev_launcher 3.11.100: 227,885 mrs tpidr_el0 + 1,700+ x18 hits -> Oaknut ARM64->ARM64 default.
    return ExecutionPolicy::DynarmicArm64;
#elif defined(__linux__) && (defined(__aarch64__) || defined(_M_ARM64))
    return ExecutionPolicy::NativeArm64Direct;
#else
    return ExecutionPolicy::DynarmicX64;
#endif
}

const char* ExecutionPolicyName(ExecutionPolicy policy) noexcept {
    switch (policy) {
        case ExecutionPolicy::Auto:              return "auto";
        case ExecutionPolicy::DynarmicX64:       return "dynarmic-arm64-to-x64";
        case ExecutionPolicy::DynarmicArm64:     return "dynarmic-oaknut-arm64-to-arm64";
        case ExecutionPolicy::NativeArm64Direct: return "native-arm64-direct";
    }
    return "unknown";
}

std::unique_ptr<ICpuBackend> CreateCpuBackend(const CpuBackendConfig& cfg) {
    (void)cfg;
    return std::make_unique<DynarmicBackend>();
}

} // namespace nemc::jit
