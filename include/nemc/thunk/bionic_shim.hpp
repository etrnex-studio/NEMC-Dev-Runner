// SPDX-License-Identifier: Apache-2.0
// Public entry points for Bionic ARM64 TLS, Guest data symbols, and libc/libm/libdl/liblog shims.
#pragma once

#include "nemc/common/device_profile.hpp"
#include "nemc/common/launch_mode.hpp"
#include "nemc/common/mock_proxy_config.hpp"
#include "nemc/common/runtime_paths.hpp"
#include "nemc/common/tracy_config.hpp"
#include "nemc/common/types.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace nemc::thunk {

// Standard Android Bionic ARM64 TLS slot offsets relative to tpidr_el0.
inline constexpr std::uint64_t kTlsSlotSelfOffset       = 0x00ULL;
inline constexpr std::uint64_t kTlsSlotThreadIdOffset   = 0x08ULL;
inline constexpr std::uint64_t kTlsSlotErrnoOffset      = 0x10ULL;
inline constexpr std::uint64_t kTlsSlotHErrnoOffset     = 0x18ULL;
inline constexpr std::uint64_t kTlsSlotTidValueOffset   = 0x20ULL;
inline constexpr std::uint64_t kTlsSlotStackGuardOffset = 0x28ULL;
inline constexpr std::uint64_t kTlsSlotBionicTlsOffset  = 0x30ULL;

struct BionicThreadTls {
    GuestAddr tpidr_el0 = 0;
    std::uint64_t stack_guard = 0;
    GuestAddr errno_addr = 0;
    std::uint64_t guest_tid = kVirtualGuestTid;
};

struct DlSymbolInfo {
    std::string module_name;
    GuestAddr module_base = 0;
    std::string symbol_name;
    GuestAddr symbol_addr = 0;
};

struct DlPhdrEntry {
    GuestAddr load_bias = 0;
    std::string name;
    GuestAddr phdr_addr = 0;
    std::uint16_t phnum = 0;
};

// Injected by L2:elf or L4:runtime so L2:thunk never includes L2:elf.
struct DynamicLinkerHooks {
    std::function<GuestAddr(std::string_view lib_name)> dlopen_fn;
    std::function<GuestAddr(GuestAddr handle, std::string_view sym_name)> dlsym_fn;
    std::function<bool(GuestAddr addr, DlSymbolInfo& out)> dladdr_fn;
    std::function<std::vector<DlPhdrEntry>()> list_modules_fn;
    std::function<std::uint64_t(GuestAddr fn, std::uint64_t x0, std::uint64_t x1, std::uint64_t x2)>
        call_guest_fn;
};

[[nodiscard]] Result<BionicThreadTls> AllocateBionicTls(
    mem::FastmemArena& arena,
    std::uint64_t guest_tid = kVirtualGuestTid);

// Allocates real Guest Fastmem data buffers and registers stdin/stdout/stderr/__sF/environ/_ctype_.
[[nodiscard]] Result<void> RegisterBionicDataSymbols(ThunkTable& thunks);

// Registers all Bionic data symbols and Host-backed libc / libm / libdl / liblog / libz shims.
void RegisterBionicShims(ThunkTable& thunks);

// Binds or clears dynamic linker callbacks (dlopen/dlsym/dladdr/dl_iterate_phdr) on a ThunkTable.
void SetDynamicLinkerHooks(ThunkTable& thunks, DynamicLinkerHooks hooks);

// Configures the sandboxed host directory allowed for Guest POSIX file I/O (rejects path traversal).
void SetBionicSandboxRoot(ThunkTable& thunks, const std::filesystem::path& root_dir);

// Configures the sandboxed host root directly from canonical L0 RuntimePaths SSOT.
void SetBionicSandboxPaths(ThunkTable& thunks, const RuntimePaths& paths);

// Describes a virtual overlay directory mapped into the Guest POSIX filesystem.
struct VirtualDirMount {
    std::string guest_posix_prefix;
    std::filesystem::path host_dir;
    bool read_only = true;
    bool synthesize_entities_dir = false;
};

// Configures virtual overlay directory mounts checked before the writable profile sandbox.
void SetBionicVirtualMounts(ThunkTable& thunks, std::vector<VirtualDirMount> mounts);

// Configures synthetic L0 DeviceProfile for __system_property_*, /system/build.prop, and CPU topology.
void SetBionicDeviceProfile(ThunkTable& thunks, const DeviceProfile& profile);

// Configures decoupled L0 local mock-proxy policy (Fail-Closed unless validated loopback/opt-in LAN).
void SetBionicMockProxyConfig(ThunkTable& thunks, const MockProxyConfig& config);

// Configures Bionic network mode: Direct (OS DNS/TCP passthrough), Proxy (Fail-Closed proxy), or SkipLobby (offline).
void SetBionicNetMode(ThunkTable& thunks, LaunchMode mode);

// Overrides reported Guest CPU core count (sysconf, /sys/devices/system/cpu/*, /proc/cpuinfo).
void SetBionicReportedCores(ThunkTable& thunks, std::uint32_t core_count);

// Broadcasts all active Bionic condvars, semaphores, rwlocks, futexes, and pipes for clean shutdown.
void WakeAllBionicSync(ThunkTable& thunks);

// Runs pthread_key_create / __cxa_thread_atexit_impl destructors and erases per-thread
// TLS/name/dlerror entries before a Guest thread exits (invoked from pthread_exit and thread return).
void CleanupBionicThreadExit(ThunkTable& thunks, GuestAddr tpidr_el0);

// Flushes cached small-bin blocks from a Guest thread's TLS heap cache (tpidr_el0 + 0x1000) on exit.
void FlushBionicThreadHeapCache(ThunkTable& thunks, GuestAddr tpidr_el0) noexcept;

// Trims post-HUD Bionic heap reserves: lowers large-span hot cache budget to 64 MiB,
// decommits excess hot large spans, and decommits idle empty shard slabs back to the OS.
void TrimBionicHeapAfterHud(ThunkTable& thunks) noexcept;

// Trims Bionic heap when returning to Lobby: bumps cross-thread TLS flush epoch, lowers
// large-span hot budget to 16 MiB, and decommits excess hot spans, empty slabs, and sub-slab interiors.
void TrimBionicHeapForLobby(ThunkTable& thunks);

// Restores Bionic heap budgets for active world gameplay (64 MiB hot large-span budget and
// 1-spare-slab hysteresis) to prevent frame/UI allocation spikes.
void RestoreBionicHeapForWorld(ThunkTable& thunks);

// Returns the current number of host GuestMutex instances allocated across all shards (diagnostics/tests).
[[nodiscard]] std::size_t GetBionicActiveMutexCount(const ThunkTable& thunks) noexcept;

// Mounts an optional local dev CA PEM certificate at /system/etc/security/cacerts/ and SSL_CERT_FILE.
void SetBionicMockCaCertPath(ThunkTable& thunks, const std::filesystem::path& pem_path);

// Configures Safaia local IPC target allowlist and optional loopback-only networking in SkipLobby mode.
void SetBionicSafaiaTarget(ThunkTable& thunks,
                           std::string_view host,
                           std::uint16_t port,
                           bool enable_loopback_ipc,
                           bool allow_lan = false);

// Configures Tracy Profiler guest env vars and host-side socket policy (works across all launch modes).
void SetBionicTracyConfig(ThunkTable& thunks, const TracyConfig& config);

// Exports trusted Windows ROOT store certificates (or host CA bundle) to a PEM file for Guest TLS.
[[nodiscard]] Result<std::size_t> ExportWindowsRootCaBundle(const std::filesystem::path& dest_pem);

} // namespace nemc::thunk
