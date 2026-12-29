// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace nemc {

using GuestAddr = std::uint64_t;
using ThunkId   = std::uint16_t;

inline constexpr std::uint64_t kVirtualGuestPid = 4242ULL;
inline constexpr std::uint64_t kVirtualGuestTid = 4242ULL;

// Returns the real host OS process ID (falls back to kVirtualGuestPid only if 0).
[[nodiscard]] std::uint32_t HostProcessId() noexcept;

inline constexpr std::uint64_t kPageSize4K  = 0x1000ULL;
inline constexpr std::uint64_t kPageSize16K = 0x4000ULL;
inline constexpr std::uint64_t kPageSize64K = 0x10000ULL;

[[nodiscard]] constexpr std::uint64_t AlignDown(std::uint64_t value, std::uint64_t align) noexcept {
    return align > 0 ? (value & ~(align - 1ULL)) : value;
}

[[nodiscard]] constexpr std::uint64_t AlignUp(std::uint64_t value, std::uint64_t align) noexcept {
    return align > 0 ? ((value + align - 1ULL) & ~(align - 1ULL)) : value;
}

template <typename T>
class Result {
public:
    static Result Ok(T value) { return Result(std::move(value), {}); }
    static Result Err(std::string message) { return Result(std::nullopt, std::move(message)); }

    [[nodiscard]] bool ok() const noexcept { return value_.has_value(); }
    [[nodiscard]] explicit operator bool() const noexcept { return ok(); }

    [[nodiscard]] T& value() & { return *value_; }
    [[nodiscard]] const T& value() const& { return *value_; }
    [[nodiscard]] T&& value() && { return std::move(*value_); }

    [[nodiscard]] const std::string& error() const noexcept { return error_; }

private:
    Result(std::optional<T> val, std::string err)
        : value_(std::move(val)), error_(std::move(err)) {}

    std::optional<T> value_;
    std::string error_;
};

template <>
class Result<void> {
public:
    static Result Ok() { return Result(true, {}); }
    static Result Err(std::string message) { return Result(false, std::move(message)); }

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] explicit operator bool() const noexcept { return ok_; }
    [[nodiscard]] const std::string& error() const noexcept { return error_; }

private:
    Result(bool ok, std::string err) : ok_(ok), error_(std::move(err)) {}
    bool ok_ = false;
    std::string error_;
};

} // namespace nemc
