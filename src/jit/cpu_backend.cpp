// SPDX-License-Identifier: Apache-2.0
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jit/dynarmic_backend.hpp"

namespace nemc::jit {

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
