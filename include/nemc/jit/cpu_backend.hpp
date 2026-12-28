// SPDX-License-Identifier: Apache-2.0
// Abstract ARM64 CPU execution backend interface and policy selection.
// Isolated in L3 (jit): depends only on common, mem, and thunk layers.
#pragma once

#include "nemc/common/guest_callback.hpp"
#include "nemc/common/guest_thread.hpp"
#include "nemc/common/symbolizer.hpp"
#include "nemc/common/types.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace nemc::thunk {
class IGraphicsBackend;
} // namespace nemc::thunk

namespace nemc::jit {

inline constexpr std::uint64_t kVirtualGuestPid = nemc::kVirtualGuestPid;
inline constexpr std::uint64_t kVirtualGuestTid = nemc::kVirtualGuestTid;

enum class ExecutionPolicy {
    Auto,
    DynarmicX64,       // Windows / Linux x86_64: Dynarmic ARM64 -> x86_64 (0BSD)
    DynarmicArm64,     // macOS Apple Silicon: Dynarmic Oaknut ARM64 -> ARM64 (safe tpidr_el0 + x18)
    NativeArm64Direct, // Linux ARM64: zero-translation native execution
};

struct CpuBackendConfig {
    ExecutionPolicy policy = ExecutionPolicy::Auto;
    std::uint64_t code_cache_bytes = 64ULL * 1024 * 1024;
    std::uint64_t worker_code_cache_bytes = 64ULL * 1024 * 1024;
    std::uint64_t render_code_cache_bytes = 128ULL * 1024 * 1024;
    std::uint64_t nested_code_cache_bytes = 8ULL * 1024 * 1024;
    std::size_t warm_jit_pool_capacity = 32;
    std::uint64_t max_ticks_per_call = 5'000'000ULL;
    std::uint64_t worker_max_ticks = 50'000'000ULL;
    std::uint64_t call_timeout_ms = 0;          // 0 = disabled (tick limit only)
    std::uint64_t worker_timeout_ms = 10'000ULL; // Wall-clock watchdog for spawned Guest threads
    bool enable_fastmem = true;
    bool enable_fastmem_exclusive_access = true;
    bool enable_cycle_counting = true;           // Set false in live runs with wall-clock watchdog
    bool enable_unsafe_fp_optimizations = true;  // InaccurateNaN | ReducedErrorFP | IgnoreStandardFPCRValue
    bool enable_fast_dispatcher = true;
    bool enable_llsc_lock_fusion = true;
    bool trace_thunks = false;
    bool enable_shared_code_cache = true;
    std::uint64_t shared_code_cache_bytes = 512ULL * 1024 * 1024;
    std::uint64_t shared_region_bytes = 8ULL * 1024 * 1024;
    std::size_t shared_max_blocks = 1048576U;
    std::size_t shared_worker_count = 0; // 0 = auto (3 boot-unthrottled workers -> EcoQoS post-HUD)
    std::filesystem::path jit_cache_dir;
    std::filesystem::path crash_report_dir; // Optional override for last_crash_report.txt (defaults to cache_dir)
    GuestAddr gl_shadow_guest_va = 0; // Optional 4 KiB GlShadowState page bound to RenderThread TLS+0x180
    thunk::IGraphicsBackend* graphics_backend = nullptr; // Optional primary live GL context probe & thread-exit release
};

struct SharedJitCacheStats {
    bool enabled = false;
    std::uint64_t compiled_blocks = 0;
    std::uint64_t live_blocks = 0;
    std::uint64_t restored_blocks = 0;
    std::uint64_t persisted_regions = 0;
    std::uint64_t allocated_bytes = 0;
    std::uint64_t retired_bytes = 0;
    std::uint64_t dropped_jobs = 0;
    std::uint64_t persistence_failures = 0;
    std::uint64_t persistent_bytes = 0;
    std::size_t worker_count = 0;
    bool loading_phase = false;
    int worker_thread_priority = 0;
};

struct ExecutionStats {
    std::uint64_t executed_ticks = 0;
    std::uint64_t thunk_calls = 0;
    std::uint64_t svc_calls = 0;
    GuestAddr last_pc = 0;
    bool exited_cleanly = false;
    std::string last_trapped_symbol;
};

struct DirectIrTierStats {
    std::uint64_t post_hud_compiled_blocks = 0;
    std::uint64_t prewarmed_blocks = 0;
    std::uint64_t full_clears = 0;
    std::uint64_t burst_fast_blocks = 0;
    std::uint64_t burst_promoted_blocks = 0;
    std::size_t manifest_entries_loaded = 0;
    std::size_t manifest_entries_saved = 0;
};

struct CodeImageDescriptor {
    std::string identity;
    GuestAddr base_va = 0;
    std::size_t size = 0;
};

struct DirectHotPcEntry {
    std::uint64_t rva_offset = 0;  // 4-byte aligned offset from image base_va
    std::uint32_t hit_count = 0;   // Observed heat (descending PGO sort order)
    std::uint16_t image_index = 0; // Index into sorted CodeImageDescriptor table
    std::uint16_t flags_hi = 0;    // Upper 8 bits of LocationDescriptor (FPCR bits, single-step masked off)
};
static_assert(sizeof(DirectHotPcEntry) == 16);

inline constexpr std::size_t kMaxDirectHotPcEntries = 4096U; // ~64 KB on disk

struct FastmemTelemetry {
    bool direct_fastmem_enabled = false;
    std::uint64_t veh_faults_observed = 0;
    std::uint64_t veh_arena_faults = 0;
    std::uint64_t veh_write_faults = 0;
    GuestAddr last_veh_fault_va = 0;
};

class ICpuBackend : public IGuestCallbackInvoker, public IGuestThreadSpawner {
public:
    ~ICpuBackend() override = default;

    [[nodiscard]] virtual std::string Name() const = 0;
    [[nodiscard]] virtual bool SupportsLiveExecution() const noexcept = 0;
    [[nodiscard]] virtual Result<void> Initialize(mem::FastmemArena& arena,
                                                  thunk::ThunkTable& thunks,
                                                  const CpuBackendConfig& cfg) = 0;

    // Invokes an ARM64 Guest function at `entry_pc` with up to 8 register args (X0..X7) and returns X0.
    [[nodiscard]] virtual Result<std::uint64_t> CallGuestFunction(
        GuestAddr entry_pc,
        GuestAddr stack_top,
        GuestAddr tpidr_el0,
        std::uint64_t x0 = 0,
        std::uint64_t x1 = 0,
        std::uint64_t x2 = 0,
        std::uint64_t x3 = 0,
        std::uint64_t x4 = 0,
        std::uint64_t x5 = 0,
        std::uint64_t x6 = 0,
        std::uint64_t x7 = 0) = 0;

    [[nodiscard]] virtual ExecutionStats LastExecutionStats() const noexcept { return {}; }
    [[nodiscard]] virtual FastmemTelemetry GetFastmemTelemetry() const noexcept { return {}; }
    [[nodiscard]] virtual SharedJitCacheStats GetSharedCacheStats() const noexcept { return {}; }
    virtual void RegisterCodeImage(std::string identity, GuestAddr base_va, std::size_t size) {
        (void)identity; (void)base_va; (void)size;
    }
    virtual void RestoreCodeCachePersistence() {}
    virtual void FlushCodeCachePersistence() {}
    virtual void DisableShutdownPersistence() noexcept {}
    virtual void SetLoadingPhase(bool loading) noexcept { (void)loading; }
    virtual void NotifyHudScreenReached() noexcept { SetLoadingPhase(false); }
    virtual void NotifyWorldExitedToLobby() noexcept {}
    virtual void NotifyWorldLoadingStarted() noexcept {}
    virtual void SetAdaptivePromotionSuppressed(bool suppressed) noexcept { (void)suppressed; }
    using GuestThreadExitHook = std::function<void(GuestAddr)>;
    virtual void SetThreadExitHook(GuestThreadExitHook hook) { (void)hook; }
    virtual void TickIdlePrewarm(std::uint64_t budget_us) noexcept { (void)budget_us; }
    [[nodiscard]] virtual std::uint64_t DirectIrPostHudReoptCount() const noexcept { return 0; }
    [[nodiscard]] virtual DirectIrTierStats GetDirectIrTierStats() const noexcept { return {}; }
    virtual void SetAddressSymbolizer(const IAddressSymbolizer* symbolizer) noexcept { (void)symbolizer; }
    virtual void SetPendingFloatArgs(float s0, float s1) noexcept { (void)s0; (void)s1; }
};

[[nodiscard]] inline std::filesystem::path ResolvePersistentCacheDir(const std::filesystem::path& base_dir) {
    if (base_dir.empty()) return {};
    std::filesystem::path clean = base_dir.lexically_normal();
    while (!clean.empty() && clean.filename().empty() &&
           clean.has_parent_path() && clean != clean.parent_path()) {
        clean = clean.parent_path();
    }
    if (clean.filename() == "v3") return clean;
    return clean / "v3";
}

[[nodiscard]] inline std::filesystem::path ResolveCrashReportPath(
    const std::filesystem::path& crash_report_dir,
    const std::filesystem::path& jit_cache_dir) {
    auto strip_trailing = [](std::filesystem::path p) {
        p = p.lexically_normal();
        while (!p.empty() && p.filename().empty() &&
               p.has_parent_path() && p != p.parent_path()) {
            p = p.parent_path();
        }
        return p;
    };
    if (!crash_report_dir.empty()) {
        return strip_trailing(crash_report_dir) / "last_crash_report.txt";
    }
    if (jit_cache_dir.empty()) return {};
    std::filesystem::path dir = strip_trailing(jit_cache_dir);
    if (dir.filename() == "v3" && dir.has_parent_path()) {
        dir = strip_trailing(dir.parent_path());
    }
    if (dir.filename() == "jit_cache" && dir.has_parent_path()) {
        dir = strip_trailing(dir.parent_path());
    }
    return dir.empty() ? std::filesystem::path{} : (dir / "last_crash_report.txt");
}

[[nodiscard]] inline std::size_t ComputeSharedMaxPersistentFiles(std::size_t capacity_bytes,
                                                                 std::size_t region_size) noexcept {
    if (region_size == 0U) return 1U;
    const std::size_t region_slots = std::max<std::size_t>(2U, capacity_bytes / region_size);
    return std::clamp<std::size_t>(region_slots / 2U, std::size_t{1}, std::size_t{24});
}

[[nodiscard]] inline std::size_t ComputeSharedRestoreBudgetBytes(std::size_t capacity_bytes,
                                                                 std::size_t region_size,
                                                                 std::size_t worker_count) noexcept {
    const std::size_t cap_pct = (capacity_bytes * 65U) / 100U;
    const std::size_t reserve = (capacity_bytes >= 512U * 1024U * 1024U)
        ? (256U * 1024U * 1024U)
        : (region_size * std::max<std::size_t>(2U, worker_count));
    const std::size_t headroom_cap = (capacity_bytes > reserve) ? (capacity_bytes - reserve) : 0U;
    return std::min(cap_pct, headroom_cap);
}

[[nodiscard]] std::uint64_t ComputeCodeImageFingerprint(std::span<const CodeImageDescriptor> images) noexcept;
[[nodiscard]] Result<std::size_t> SaveDirectHotManifest(const std::filesystem::path& path,
                                                        std::uint64_t fingerprint,
                                                        std::vector<DirectHotPcEntry> entries);
[[nodiscard]] std::vector<DirectHotPcEntry> LoadDirectHotManifest(const std::filesystem::path& path,
                                                                  std::uint64_t expected_fingerprint) noexcept;

[[nodiscard]] ExecutionPolicy SelectDefaultExecutionPolicy() noexcept;
[[nodiscard]] const char* ExecutionPolicyName(ExecutionPolicy policy) noexcept;
[[nodiscard]] std::unique_ptr<ICpuBackend> CreateCpuBackend(const CpuBackendConfig& cfg);

} // namespace nemc::jit
