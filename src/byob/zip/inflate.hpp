// SPDX-License-Identifier: Apache-2.0
// Clean-room RFC 1951 raw DEFLATE decompressor interface for L1:byob.
#pragma once

#include "nemc/common/types.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace nemc::byob::detail {

[[nodiscard]] Result<std::vector<std::uint8_t>> InflateRaw(
    const std::uint8_t* src,
    std::size_t src_size,
    std::size_t expected_out_size = 0);

} // namespace nemc::byob::detail
