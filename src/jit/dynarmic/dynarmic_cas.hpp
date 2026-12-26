// SPDX-License-Identifier: Apache-2.0
// Private L3 atomic compare-exchange and exception-name helpers for FastmemCallbacks.
#pragma once

#ifdef NEMC_HAS_DYNARMIC

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/A64/config.h>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#endif

namespace nemc::jit::detail {

inline std::mutex& UnalignedCasMutex() {
    static std::mutex mu;
    return mu;
}

inline const char* ExceptionName(Dynarmic::A64::Exception ex) noexcept {
    using Dynarmic::A64::Exception;
    switch (ex) {
        case Exception::UnallocatedEncoding:      return "UnallocatedEncoding";
        case Exception::ReservedValue:            return "ReservedValue";
        case Exception::UnpredictableInstruction: return "UnpredictableInstruction";
        case Exception::WaitForInterrupt:         return "WFI";
        case Exception::WaitForEvent:             return "WFE";
        case Exception::SendEvent:                return "SEV";
        case Exception::SendEventLocal:           return "SEVL";
        case Exception::Yield:                    return "YIELD";
        case Exception::Breakpoint:               return "BRK";
        case Exception::NoExecuteFault:           return "NoExecuteFault";
    }
    return "Unknown";
}

template <typename T>
inline bool AtomicCasScalar(Dynarmic::A64::VAddr vaddr, T value, T expected) {
    if ((vaddr & (alignof(T) - 1U)) == 0) {
        std::atomic_ref<T> cell(*reinterpret_cast<T*>(vaddr));
        return cell.compare_exchange_strong(expected, value,
                                            std::memory_order_acq_rel,
                                            std::memory_order_acquire);
    }
    std::lock_guard<std::mutex> lock(UnalignedCasMutex());
    auto* dst = reinterpret_cast<void*>(vaddr);
    if (std::memcmp(dst, &expected, sizeof(T)) != 0) return false;
    std::memcpy(dst, &value, sizeof(T));
    return true;
}

inline bool AtomicCas128(Dynarmic::A64::VAddr vaddr,
                         Dynarmic::A64::Vector value,
                         Dynarmic::A64::Vector expected) {
#if defined(_MSC_VER) && defined(_M_X64)
    if ((vaddr & 0xFULL) == 0) {
        alignas(16) long long cmp[2] = {
            static_cast<long long>(expected[0]),
            static_cast<long long>(expected[1]),
        };
        return _InterlockedCompareExchange128(reinterpret_cast<volatile long long*>(vaddr),
                                              static_cast<long long>(value[1]),
                                              static_cast<long long>(value[0]),
                                              cmp) != 0;
    }
#elif defined(__SIZEOF_INT128__)
    if ((vaddr & 0xFULL) == 0) {
        unsigned __int128 exp128 = 0;
        unsigned __int128 val128 = 0;
        std::memcpy(&exp128, &expected, 16);
        std::memcpy(&val128, &value, 16);
        return __atomic_compare_exchange_n(reinterpret_cast<unsigned __int128*>(vaddr),
                                           &exp128, val128, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
#endif
    std::lock_guard<std::mutex> lock(UnalignedCasMutex());
    auto* dst = reinterpret_cast<void*>(vaddr);
    if (std::memcmp(dst, &expected, sizeof(expected)) != 0) return false;
    std::memcpy(dst, &value, sizeof(value));
    return true;
}

} // namespace nemc::jit::detail

#endif // NEMC_HAS_DYNARMIC
