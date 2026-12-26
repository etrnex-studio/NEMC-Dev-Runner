// SPDX-License-Identifier: Apache-2.0
// Enforces Fail-Closed validation on generic local --proxy endpoints in L4 runtime/launcher.
// Delegates static rules to L0 MockProxyConfig and verifies sanitized endpoint telemetry.
#include "nemc/runtime/lobby_mock_bridge.hpp"

namespace nemc::runtime {

Result<MockProxyConfig> GuardMockEndpoint(const MockProxyConfig& cfg) {
    if (auto valid = ValidateMockProxyConfig(cfg); !valid) {
        return Result<MockProxyConfig>::Err(valid.error());
    }
    MockProxyConfig sanitized = cfg;
    sanitized.scheme = "http";
    return Result<MockProxyConfig>::Ok(std::move(sanitized));
}

} // namespace nemc::runtime
