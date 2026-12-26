// SPDX-License-Identifier: Apache-2.0
// L0 DAG-safe read-only asset provider interface for on-demand APK asset streaming.
// Implemented by L1:byob (ApkAssetStore) and consumed by L2:thunk (AAssetManager).
#pragma once

#include "nemc/common/types.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nemc {

class IAssetProvider {
public:
    virtual ~IAssetProvider() = default;

    [[nodiscard]] virtual bool HasAsset(std::string_view relative_path) const = 0;
    [[nodiscard]] virtual std::optional<std::uint64_t> GetAssetSize(std::string_view relative_path) const = 0;
    [[nodiscard]] virtual Result<std::vector<std::uint8_t>> ReadAsset(std::string_view relative_path) const = 0;
    [[nodiscard]] virtual Result<std::shared_ptr<const std::vector<std::uint8_t>>> ReadAssetShared(
        std::string_view relative_path) const {
        auto bytes = ReadAsset(relative_path);
        if (!bytes) {
            return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Err(bytes.error());
        }
        return Result<std::shared_ptr<const std::vector<std::uint8_t>>>::Ok(
            std::make_shared<const std::vector<std::uint8_t>>(std::move(bytes.value())));
    }
    // Lists direct child filenames (excluding subdirectories) inside relative_dir ("" for assets/ root).
    [[nodiscard]] virtual std::vector<std::string> ListDirectory(std::string_view relative_dir) const = 0;
};

} // namespace nemc
