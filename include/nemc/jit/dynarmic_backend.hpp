// SPDX-License-Identifier: Apache-2.0
// Dynarmic (0BSD, azahar-emu/dynarmic) ARM64 JIT backend with multi-thread & callback support.
// Spawns real std::thread workers with isolated Dynarmic::A64::Jit, stacks, and Bionic TLS.
#pragma once

#include "nemc/jit/cpu_backend.hpp"

#include <memory>

namespace nemc::jit {

class DynarmicBackend final : public ICpuBackend {
public:
    DynarmicBackend();
    ~DynarmicBackend() override;

    [[nodiscard]] std::string Name() const override;
    [[nodiscard]] bool SupportsLiveExecution() const noexcept override;
    [[nodiscard]] Result<void> Initialize(mem::FastmemArena& arena,
                                          thunk::ThunkTable& thunks,
                                          const CpuBackendConfig& cfg) override;
    [[nodiscard]] Result<std::uint64_t> CallGuestFunction(
        GuestAddr entry_pc,
        GuestAddr stack_top,
        GuestAddr tpidr_el0,
        std::uint64_t x0,
        std::uint64_t x1,
        std::uint64_t x2,
        std::uint64_t x3,
        std::uint64_t x4,
        std::uint64_t x5,
        std::uint64_t x6,
        std::uint64_t x7) override;
    [[nodiscard]] Result<std::uint64_t> InvokeGuestCallback(
        GuestAddr entry_pc,
        std::uint64_t x0 = 0,
        std::uint64_t x1 = 0,
        std::uint64_t x2 = 0,
        std::uint64_t x3 = 0,
        std::uint64_t x4 = 0,
        std::uint64_t x5 = 0) override;
    [[nodiscard]] Result<std::uint64_t> InvokeGuestCallbackEx(
        GuestAddr entry_pc,
        const std::array<std::uint64_t, 8>& args) override;
    [[nodiscard]] ExecutionStats LastExecutionStats() const noexcept override;
    [[nodiscard]] FastmemTelemetry GetFastmemTelemetry() const noexcept override;
    [[nodiscard]] SharedJitCacheStats GetSharedCacheStats() const noexcept override;
    void RegisterCodeImage(std::string identity, GuestAddr base_va, std::size_t size) override;
    void RestoreCodeCachePersistence() override;
    void FlushCodeCachePersistence() override;
    void DisableShutdownPersistence() noexcept override;
    void SetLoadingPhase(bool loading) noexcept override;
    [[nodiscard]] bool IsLoadingPhase() const noexcept;
    [[nodiscard]] std::uint32_t AdaptiveDirectIrSlotCount() const noexcept;
    [[nodiscard]] std::uint32_t DeferredPrimaryDirectIrCount() const noexcept;
    [[nodiscard]] bool IsThreadUsingDirectIr(std::uint64_t thread_handle) const noexcept;
    [[nodiscard]] bool IsRenderDirectIrPrewarmReady() const noexcept;
    [[nodiscard]] std::uint64_t RenderDirectIrPrewarmHandoffCount() const noexcept;
    void ShrinkSharedCodeCache(std::size_t target_bytes) noexcept;
    [[nodiscard]] std::size_t MainSlotCacheUsedBytes() const noexcept;
    [[nodiscard]] std::size_t MainSlotCacheCapacityBytes() const noexcept;
    [[nodiscard]] std::size_t ThreadSlotCacheUsedBytes(std::uint64_t thread_handle) const noexcept;
    [[nodiscard]] std::size_t ThreadSlotCacheCapacityBytes(std::uint64_t thread_handle) const noexcept;
    void NotifyHudScreenReached() noexcept override;
    void NotifyWorldExitedToLobby() noexcept override;
    void NotifyWorldLoadingStarted() noexcept override;
    void SetAdaptivePromotionSuppressed(bool suppressed) noexcept override;
    void SetThreadExitHook(GuestThreadExitHook hook) override;
    [[nodiscard]] bool IsInWorldActive() const noexcept;
    [[nodiscard]] bool IsAdaptivePromotionSuppressed() const noexcept;
    void SetLobbyAdaptiveDemoteDelayMsForTest(std::uint64_t delay_ms) noexcept;
    void TickIdlePrewarm(std::uint64_t budget_us) noexcept override;
    [[nodiscard]] std::uint64_t DirectIrPostHudReoptCount() const noexcept override;
    [[nodiscard]] DirectIrTierStats GetDirectIrTierStats() const noexcept override;
    void SetAddressSymbolizer(const IAddressSymbolizer* symbolizer) noexcept override;
    void SetPendingFloatArgs(float s0, float s1) noexcept override;

    [[nodiscard]] Result<GuestThreadInfo> SpawnThread(const GuestThreadSpawnRequest& req) override;
    [[nodiscard]] Result<std::uint64_t> JoinThread(std::uint64_t thread_handle) override;
    [[nodiscard]] Result<void> DetachThread(std::uint64_t thread_handle) override;
    void ExitCurrentThread(std::uint64_t retval) noexcept override;
    bool SetThreadName(std::uint64_t thread_handle, std::string_view name) override;
    [[nodiscard]] std::string GetThreadName(std::uint64_t thread_handle) const override;
    [[nodiscard]] std::uint64_t GetGuestTid(std::uint64_t thread_handle = 0) const noexcept override;
    void RequestStopAllThreads() noexcept override;
    void JoinAllThreads() noexcept override;
    void InvalidateGuestCodeRange(GuestAddr addr, std::size_t len) noexcept override;
    [[nodiscard]] bool IsStopRequested() const noexcept override;
    [[nodiscard]] std::string LastWorkerError() const override;
    [[nodiscard]] GuestThreadStats ThreadStats() const noexcept override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace nemc::jit
