// SPDX-License-Identifier: Apache-2.0
// L0 portable profile metadata (<profile>/profile.json) persisting a stable per-profile device_seed.
#pragma once

#include "nemc/common/types.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace nemc {

struct ProfileMetadata {
    std::int64_t schema_version = 1;
    std::string profile_id;
    std::string device_seed;
    std::string created_at;
};

// Loads <profile_dir>/profile.json or generates and atomically writes one with a fixed device_seed.
// Ensures moving or renaming a profile directory never alters its derived DeviceProfile identity.
[[nodiscard]] Result<ProfileMetadata> LoadOrCreateProfileMetadata(
    const std::filesystem::path& profile_dir,
    std::string_view fallback_profile_id = {});

} // namespace nemc
