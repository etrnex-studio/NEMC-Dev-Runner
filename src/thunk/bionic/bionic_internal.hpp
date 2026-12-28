// SPDX-License-Identifier: Apache-2.0
// Private shared state and submodule registrar declarations for src/thunk/bionic/*.
#pragma once

#include "nemc/common/types.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/thunk_table.hpp"
#include "thunk/bionic/mem/bionic_heap_types.hpp"
#include "thunk/bionic/sync/bionic_mutex_fast.hpp"
#include "thunk/bionic/sync/bionic_rwlock_fast.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::bionic {

struct SemaphoreState {
    std::mutex mu;
    std::condition_variable cv;
    std::uint32_t count = 0;
    std::uint32_t sleeping_waiters = 0;
    std::uint32_t handoff_tickets = 0;
};

struct CondState {
    std::mutex mu;
    std::condition_variable cv;
    std::uint64_t seq = 0;
    std::atomic<int> clock_id{0};
};

using RwlockState = GuestRwlock;

struct OnceState {
    std::mutex mu;
    std::condition_variable cv;
    int state = 0; // 0 = uninitialized, 1 = running, 2 = completed
};

struct ThreadAttrState {
    std::uint64_t stack_size = 2ULL * 1024 * 1024;
    bool detached = false;
};

struct AtexitEntry {
    GuestAddr func = 0;
    GuestAddr arg = 0;
    GuestAddr dso = 0;
};

struct BionicDataLayout {
    bool initialized = false;
    GuestAddr base = 0;
    GuestAddr sf_array_va = 0;
    GuestAddr stdin_ptr_va = 0;
    GuestAddr stdout_ptr_va = 0;
    GuestAddr stderr_ptr_va = 0;
    GuestAddr ctype_table_va = 0;
    GuestAddr ctype_ptr_va = 0;
    GuestAddr tolower_table_va = 0;
    GuestAddr tolower_ptr_va = 0;
    GuestAddr toupper_table_va = 0;
    GuestAddr toupper_ptr_va = 0;
    GuestAddr environ_array_va = 0;
    GuestAddr environ_ptr_va = 0;
    GuestAddr optarg_va = 0;
    GuestAddr optind_va = 0;
    GuestAddr opterr_va = 0;
    GuestAddr optopt_va = 0;
    GuestAddr fallback_errno_va = 0;
    GuestAddr fallback_herrno_va = 0;
    GuestAddr lconv_va = 0;
    GuestAddr static_tm_va = 0;
    GuestAddr static_time_str_va = 0;
    GuestAddr strerror_buf_va = 0;
    GuestAddr progname_va = 0;
    GuestAddr empty_str_va = 0;
    GuestAddr dot_str_va = 0;
    GuestAddr dlerror_buf_va = 0;
    GuestAddr dladdr_str_va = 0;
    GuestAddr locale_str_va = 0;
};

template <typename T>
struct ShardedSyncTable {
    static constexpr std::size_t kShards = 64;
    struct alignas(64) Shard {
        std::mutex mu;
        std::unordered_map<GuestAddr, std::shared_ptr<T>> map;
    };
    std::array<Shard, kShards> shards;

    [[nodiscard]] Shard& ShardFor(GuestAddr addr) noexcept {
        return shards[(addr >> 4) & (kShards - 1)];
    }

    template <typename InitFn>
    [[nodiscard]] std::shared_ptr<T> GetOrCreate(GuestAddr addr, InitFn&& init_fn) {
        auto& shard = ShardFor(addr);
        std::lock_guard<std::mutex> lock(shard.mu);
        auto& ptr = shard.map[addr];
        if (!ptr) {
            ptr = std::make_shared<T>();
            init_fn(*ptr);
        }
        return ptr;
    }

    [[nodiscard]] std::shared_ptr<T> GetOrCreate(GuestAddr addr) {
        return GetOrCreate(addr, [](T&) noexcept {});
    }

    bool Erase(GuestAddr addr) {
        auto& shard = ShardFor(addr);
        std::lock_guard<std::mutex> lock(shard.mu);
        return shard.map.erase(addr) > 0U;
    }

    [[nodiscard]] std::size_t Count() {
        std::size_t total = 0;
        for (auto& shard : shards) {
            std::lock_guard<std::mutex> lock(shard.mu);
            total += shard.map.size();
        }
        return total;
    }

    template <typename Fn>
    void ForEach(Fn&& fn) {
        std::vector<std::shared_ptr<T>> items;
        for (auto& shard : shards) {
            std::lock_guard<std::mutex> lock(shard.mu);
            items.reserve(items.size() + shard.map.size());
            for (const auto& [addr, ptr] : shard.map) {
                if (ptr) items.push_back(ptr);
            }
        }
        for (const auto& ptr : items) fn(*ptr);
    }
};

struct BionicContext : std::enable_shared_from_this<BionicContext> {
    explicit BionicContext(ThunkTable& table);

    ThunkTable& thunks;
    mem::FastmemArena& arena;
    BionicDataLayout data{};

    // Sharded multi-arena O(1) segregated free-list Guest heap with cross-thread free routing.
    ShardedGuestHeap heap;

    // Cache-line-sharded host-backed pthread sync registries keyed by Guest object address.
    // Stored as shared_ptr so concurrent *_destroy never invalidates an in-flight waiter.
    ShardedSyncTable<GuestMutex> mutexes;
    std::array<std::atomic<std::uint64_t>, ShardedSyncTable<GuestMutex>::kShards> mutex_epochs;
    ShardedSyncTable<CondState> conds;
    ShardedSyncTable<RwlockState> rwlocks;
    ShardedSyncTable<SemaphoreState> sems;
    std::atomic<std::uint32_t> reported_cores{kDefaultGuestCoreCount};

    // Synthetic L0 DeviceProfile, network policy mode, decoupled MockProxyConfig, and dev CA PEM.
    mutable std::mutex profile_mu;
    DeviceProfile device_profile = DeviceProfile::DeriveDeterministic("nemc-default");
    LaunchMode net_mode = LaunchMode::SkipLobby; // Fail-Closed offline by default until explicitly enabled.
    MockProxyConfig mock_proxy{};
    std::string mock_ca_cert_pem;

    [[nodiscard]] std::uint32_t ReportedCpuCores() const noexcept {
        return std::clamp<std::uint32_t>(reported_cores.load(std::memory_order_relaxed), 1U, 16U);
    }

    [[nodiscard]] DeviceProfile SnapshotDeviceProfile() const {
        std::lock_guard<std::mutex> lk(profile_mu);
        return device_profile;
    }

    [[nodiscard]] LaunchMode SnapshotNetMode() const noexcept {
        std::lock_guard<std::mutex> lk(profile_mu);
        return net_mode;
    }

    [[nodiscard]] MockProxyConfig SnapshotMockProxyConfig() const {
        std::lock_guard<std::mutex> lk(profile_mu);
        return mock_proxy;
    }

    [[nodiscard]] std::string SnapshotMockCaCertPem() const {
        std::lock_guard<std::mutex> lk(profile_mu);
        return mock_ca_cert_pem;
    }

    [[nodiscard]] bool HasMockCaCert() const {
        std::lock_guard<std::mutex> lk(profile_mu);
        return !mock_ca_cert_pem.empty();
    }

    [[nodiscard]] std::string LookupDeviceProperty(std::string_view prop) const {
        std::lock_guard<std::mutex> lk(profile_mu);
        return device_profile.LookupSystemProperty(prop);
    }
    std::mutex sync_mu;
    std::unordered_map<GuestAddr, int> mutexattr_types;
    std::unordered_map<GuestAddr, int> condattr_clocks;
    std::unordered_map<GuestAddr, std::shared_ptr<OnceState>> once_controls;
    std::unordered_map<GuestAddr, ThreadAttrState> thread_attrs;
    std::unordered_map<std::uint64_t, std::string> thread_names;
    std::mutex tls_mu;
    std::uint64_t context_id = NextContextId();
    std::atomic<std::uint64_t> tls_epoch{1};
    std::uint32_t next_tls_key = 1;
    std::unordered_map<std::uint32_t, GuestAddr> tls_key_dtors;
    std::unordered_map<std::uint64_t, std::unordered_map<std::uint32_t, GuestAddr>> tls_keys;

    static std::uint64_t NextContextId() noexcept {
        static std::atomic<std::uint64_t> counter{1};
        return counter.fetch_add(1, std::memory_order_relaxed);
    }

    // Dedicated Itanium C++ static-local guard mutex/cv (independent of sync_mu).
    std::mutex guard_mu;
    std::condition_variable guard_cv;

    // Extra shutdown wakers (e.g., syscall futex table) invoked by WakeAllBionicSync.
    std::mutex wakers_mu;
    std::vector<std::function<void()>> extra_wakers;

    // Recorded __cxa_atexit and per-thread __cxa_thread_atexit_impl handlers (run LIFO).
    std::mutex atexit_mu;
    std::vector<AtexitEntry> atexit_handlers;
    std::unordered_map<std::uint64_t, std::vector<AtexitEntry>> thread_atexit_handlers;

    // Environment variables and Guest string cache.
    std::mutex env_mu;
    std::unordered_map<std::string, std::string> env_vars;
    std::unordered_map<std::string, GuestAddr> env_guest_ptrs;

    // Thread-safe PRNG state (strtok uses thread_local storage).
    std::atomic<std::uint32_t> rand_state{1};

    // Dynamic linker hooks and per-thread last dlerror message.
    std::mutex dl_mu;
    DynamicLinkerHooks dl_hooks;
    std::unordered_map<std::uint64_t, std::string> last_dlerror_by_tid;

    // Shared memory, callback, and string helpers.
    [[nodiscard]] Result<void> EnsureDataRegion();
    [[nodiscard]] std::string ReadGuestCString(GuestAddr addr, std::size_t max_len = 65536) const;
    [[nodiscard]] bool WriteGuestBytes(GuestAddr addr, const void* src, std::size_t len) const;
    [[nodiscard]] GuestAddr GetErrnoSlot(const GuestCpuState& st) const;
    [[nodiscard]] GuestAddr GetHErrnoSlot(const GuestCpuState& st) const;
    void SetGuestErrno(const GuestCpuState& st, int err) const;
    [[nodiscard]] Result<std::uint64_t> InvokeGuestCallback(GuestAddr fn,
                                                            std::uint64_t x0 = 0,
                                                            std::uint64_t x1 = 0,
                                                            std::uint64_t x2 = 0,
                                                            std::uint64_t x3 = 0);

    // Guest heap allocation helpers.
    [[nodiscard]] GuestAddr GuestMalloc(std::size_t size, std::size_t align = 16, GuestAddr tpidr_el0 = 0);
    [[nodiscard]] GuestAddr GuestCalloc(std::size_t count, std::size_t elem_size, GuestAddr tpidr_el0 = 0);
    [[nodiscard]] GuestAddr GuestRealloc(GuestAddr ptr, std::size_t new_size, GuestAddr tpidr_el0 = 0);
    void GuestFree(GuestAddr ptr, GuestAddr tpidr_el0 = 0);
    [[nodiscard]] std::size_t GuestUsableSize(GuestAddr ptr);
    [[nodiscard]] GuestAddr AllocGuestCString(std::string_view text, GuestAddr tpidr_el0 = 0);
    void SyncEnvironArrayLocked();
};

[[nodiscard]] Result<void> RegisterBionicDataSubmodule(const std::shared_ptr<BionicContext>& ctx);
void RegisterBionicMemSubmodule(const std::shared_ptr<BionicContext>& ctx);
void RegisterBionicStringWcharSubmodule(const std::shared_ptr<BionicContext>& ctx);
void RegisterBionicLocaleWcharSubmodule(const std::shared_ptr<BionicContext>& ctx);
void RegisterBionicIoSubmodule(const std::shared_ptr<BionicContext>& ctx);
void RegisterBionicPthreadSubmodule(const std::shared_ptr<BionicContext>& ctx);
void RegisterBionicSysSubmodule(const std::shared_ptr<BionicContext>& ctx);
void RegisterBionicMathZlibSubmodule(const std::shared_ptr<BionicContext>& ctx);

} // namespace nemc::thunk::bionic
