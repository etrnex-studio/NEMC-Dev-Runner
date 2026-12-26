// SPDX-License-Identifier: Apache-2.0
// O(1) 8-byte ARM64 thunk pool, RX native inline ARM64 micro-library pool, and data symbol registry.
#pragma once

#include "nemc/common/guest_callback.hpp"
#include "nemc/common/guest_thread.hpp"
#include "nemc/common/types.hpp"
#include "nemc/mem/fastmem_arena.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <shared_mutex>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace nemc::thunk {

struct GuestCpuState {
    std::array<std::uint64_t, 31> x{};                  // X0..X30
    std::array<std::array<std::uint64_t, 2>, 32> v{};   // V0..V31 (Q/D/S FP & NEON regs)
    std::uint64_t sp = 0;
    std::uint64_t pc = 0;
    std::uint64_t tpidr_el0 = 0;

    [[nodiscard]] double GetD(std::size_t reg) const noexcept {
        if (reg >= 32) return 0.0;
        double val = 0.0;
        std::memcpy(&val, &v[reg][0], sizeof(val));
        return val;
    }

    void SetD(std::size_t reg, double val) noexcept {
        if (reg >= 32) return;
        v[reg][0] = 0;
        v[reg][1] = 0;
        std::memcpy(&v[reg][0], &val, sizeof(val));
    }

    [[nodiscard]] float GetS(std::size_t reg) const noexcept {
        if (reg >= 32) return 0.0f;
        const std::uint32_t bits = static_cast<std::uint32_t>(v[reg][0] & 0xFFFFFFFFULL);
        float val = 0.0f;
        std::memcpy(&val, &bits, sizeof(val));
        return val;
    }

    void SetS(std::size_t reg, float val) noexcept {
        if (reg >= 32) return;
        std::uint32_t bits = 0;
        std::memcpy(&bits, &val, sizeof(bits));
        v[reg][0] = bits;
        v[reg][1] = 0;
    }
};

using ThunkHandler = std::function<void(GuestCpuState&)>;
using FastThunkFn = void (*)(void* user, GuestCpuState& state);

struct alignas(32) FastThunkSlot {
    FastThunkFn fn = nullptr;
    void* user = nullptr;
    std::uint8_t arg_count = 8; // Exact GPRs X0..X(arg_count-1) needed (0..9; 9 includes X8).
    bool uses_fp = true;
    bool is_trap = false;
    std::uint8_t reserved = 0;
    std::uint32_t pad0 = 0;
    std::uint64_t pad1 = 0;
};
static_assert(sizeof(FastThunkSlot) == 32, "FastThunkSlot must fit 2 slots per 64B cache line");

struct ThunkDescriptor {
    ThunkId id = 0;
    std::string symbol;
    std::string library;
    GuestAddr stub_addr = 0;
    bool is_trap = false;
    bool uses_fp = true;
    std::uint8_t arg_count = 8;
    FastThunkFn fast_fn = nullptr;
    void* fast_user = nullptr;
    ThunkHandler handler;
};

struct DataSymbolDescriptor {
    std::string symbol;
    std::string library;
    GuestAddr data_addr = 0;
};

// Allocates 8-byte ARM64 trap stubs (`HLT #id; RET`), an RX-sealed native ARM64 inline code pool,
// and maps global data symbols directly to readable/writable Guest addresses inside FastmemArena.
class ThunkTable {
public:
    static constexpr std::uint32_t kArm64HltBase    = 0xD4400000U;
    static constexpr std::uint32_t kArm64SvcBase    = 0xD4000001U;
    static constexpr std::uint32_t kSvcThunkFlag    = 0x8000U;
    static constexpr std::uint32_t kArm64Ret        = 0xD65F03C0U;
    static constexpr std::uint64_t kStubStride      = 8ULL;
    static constexpr std::size_t   kMaxThunks       = 8192;
    static constexpr std::uint64_t kInlinePoolBytes = 64ULL * 1024;

    static constexpr std::uint32_t EncodeSvcThunk(ThunkId id) noexcept {
        return kArm64SvcBase | ((kSvcThunkFlag | static_cast<std::uint32_t>(id)) << 5);
    }

    explicit ThunkTable(mem::FastmemArena& arena);

    [[nodiscard]] Result<void> Initialize();
    [[nodiscard]] Result<void> Seal();
    [[nodiscard]] bool is_sealed() const noexcept;

    [[nodiscard]] GuestAddr Register(const std::string& symbol,
                                     const std::string& library,
                                     ThunkHandler handler,
                                     bool uses_fp = true,
                                     std::uint8_t arg_count = 8);

    [[nodiscard]] GuestAddr RegisterFast(const std::string& symbol,
                                         const std::string& library,
                                         FastThunkFn fn,
                                         void* user = nullptr,
                                         bool uses_fp = false,
                                         std::uint8_t arg_count = 8);

    // Emits native AArch64 instructions into the RX inline pool and binds `symbol` directly to its VA.
    // Preserves any existing trap ThunkId so slow-path fallbacks remain dispatchable via SVC stub.
    [[nodiscard]] GuestAddr RegisterInlineArm64(const std::string& symbol,
                                                const std::string& library,
                                                std::span<const std::uint32_t> insns);

    // Binds an alias symbol (e.g., __memcpy_chk) to an already-emitted inline ARM64 entry VA.
    [[nodiscard]] GuestAddr RegisterInlineAlias(const std::string& symbol,
                                                const std::string& library,
                                                GuestAddr inline_entry_va);

    // Binds an external data object (e.g. stderr, environ, _ctype_, __sF) to a Guest Fastmem address.
    [[nodiscard]] GuestAddr RegisterDataSymbol(const std::string& symbol,
                                               const std::string& library,
                                               GuestAddr data_addr);

    [[nodiscard]] GuestAddr GetOrCreateUnresolvedTrap(const std::string& symbol);
    [[nodiscard]] GuestAddr FindStubAddr(const std::string& symbol) const noexcept;
    [[nodiscard]] GuestAddr FindScopedOverride(std::string_view owner_library,
                                               const std::string& symbol) const noexcept;
    [[nodiscard]] GuestAddr FindHltStubAddr(const std::string& symbol) const noexcept;
    [[nodiscard]] ThunkId FindThunkId(const std::string& symbol) const noexcept;
    [[nodiscard]] GuestAddr FindDataAddr(const std::string& symbol) const noexcept;
    [[nodiscard]] bool IsDataSymbol(const std::string& symbol) const noexcept;
    [[nodiscard]] bool Dispatch(ThunkId id, GuestCpuState& state) const;
    [[nodiscard]] const FastThunkSlot* LookupFastSlot(ThunkId id) const noexcept;
    [[nodiscard]] bool ThunkUsesFp(ThunkId id) const noexcept;

    [[nodiscard]] std::size_t RegisteredCount() const noexcept;
    [[nodiscard]] std::size_t FunctionStubCount() const noexcept;
    [[nodiscard]] std::size_t InlineSymbolCount() const noexcept;
    [[nodiscard]] std::size_t DataSymbolCount() const noexcept;
    [[nodiscard]] const ThunkDescriptor* Lookup(ThunkId id) const noexcept;
    [[nodiscard]] const ThunkDescriptor* LookupByStubAddr(GuestAddr va) const noexcept;
    [[nodiscard]] mem::FastmemArena& arena() noexcept { return arena_; }
    [[nodiscard]] const mem::FastmemArena& arena() const noexcept { return arena_; }

    void SetCallbackInvoker(IGuestCallbackInvoker* invoker) noexcept;
    [[nodiscard]] IGuestCallbackInvoker* callback_invoker() const noexcept;

    void SetThreadSpawner(IGuestThreadSpawner* spawner) noexcept;
    [[nodiscard]] IGuestThreadSpawner* thread_spawner() const noexcept;

private:
    struct InlineEntry {
        ThunkDescriptor desc;
        std::uint64_t code_bytes = 0;
    };

    struct FrozenSnapshot {
        std::vector<FastThunkSlot> fast_slots;
        std::vector<ThunkDescriptor> descriptors;
        std::vector<InlineEntry> inline_entries;
        GuestAddr pool_base = 0;
        std::uint64_t pool_bytes = 0;
        GuestAddr inline_pool_base = 0;
        std::uint64_t inline_pool_bytes = 0;
    };

    GuestAddr EmitStubLocked(const std::string& symbol,
                             const std::string& library,
                             bool is_trap,
                             bool uses_fp,
                             std::uint8_t arg_count,
                             FastThunkFn fast_fn,
                             void* fast_user,
                             ThunkHandler handler);
    void PublishFrozenLocked();

    mutable std::shared_mutex mu_;
    mem::FastmemArena& arena_;
    std::atomic<IGuestCallbackInvoker*> callback_invoker_{nullptr};
    std::atomic<IGuestThreadSpawner*> thread_spawner_{nullptr};
    std::atomic<bool> sealed_atomic_{false};
    std::atomic<const FrozenSnapshot*> frozen_{nullptr};
    GuestAddr pool_base_ = 0;
    std::uint64_t pool_bytes_ = 0;
    GuestAddr inline_pool_base_ = 0;
    std::uint64_t inline_pool_bytes_ = 0;
    std::uint64_t inline_cursor_ = 0;
    bool sealed_ = false;
    std::vector<std::shared_ptr<ThunkDescriptor>> by_id_;
    std::vector<InlineEntry> inline_entries_;
    std::vector<std::unique_ptr<FrozenSnapshot>> retired_snapshots_;
    std::unordered_map<std::string, ThunkId> by_symbol_;
    std::unordered_map<std::string, GuestAddr> inline_by_symbol_;
    std::unordered_map<std::string, GuestAddr> libcxx_overrides_;
    std::unordered_map<std::string, DataSymbolDescriptor> data_symbols_;
};

} // namespace nemc::thunk
