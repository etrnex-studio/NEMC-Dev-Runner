// SPDX-License-Identifier: Apache-2.0
// Android NDK AAudio C ABI constants, builder configuration, and PCM telemetry helpers.
#pragma once

#include "nemc/common/types.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace nemc::thunk::android::audio {

inline constexpr std::int32_t kAAudioUnspecified = 0;

inline constexpr std::int32_t kAAudioOk = 0;
inline constexpr std::int32_t kAAudioErrorDisconnected = -899;
inline constexpr std::int32_t kAAudioErrorIllegalArgument = -898;
inline constexpr std::int32_t kAAudioErrorInternal = -896;
inline constexpr std::int32_t kAAudioErrorInvalidState = -895;
inline constexpr std::int32_t kAAudioErrorInvalidHandle = -892;
inline constexpr std::int32_t kAAudioErrorUnimplemented = -890;
inline constexpr std::int32_t kAAudioErrorUnavailable = -889;
inline constexpr std::int32_t kAAudioErrorNoMemory = -887;
inline constexpr std::int32_t kAAudioErrorNull = -886;
inline constexpr std::int32_t kAAudioErrorTimeout = -885;
inline constexpr std::int32_t kAAudioErrorInvalidFormat = -883;
inline constexpr std::int32_t kAAudioErrorOutOfRange = -882;
inline constexpr std::int32_t kAAudioErrorInvalidRate = -880;

inline constexpr std::int32_t kAAudioDirectionOutput = 0;
inline constexpr std::int32_t kAAudioDirectionInput = 1;

inline constexpr std::int32_t kAAudioFormatInvalid = -1;
inline constexpr std::int32_t kAAudioFormatUnspecified = 0;
inline constexpr std::int32_t kAAudioFormatPcmI16 = 1;
inline constexpr std::int32_t kAAudioFormatPcmFloat = 2;

inline constexpr std::int32_t kAAudioSharingModeExclusive = 0;
inline constexpr std::int32_t kAAudioSharingModeShared = 1;

inline constexpr std::int32_t kAAudioStreamStateUninitialized = 0;
inline constexpr std::int32_t kAAudioStreamStateUnknown = 1;
inline constexpr std::int32_t kAAudioStreamStateOpen = 2;
inline constexpr std::int32_t kAAudioStreamStateStarting = 3;
inline constexpr std::int32_t kAAudioStreamStateStarted = 4;
inline constexpr std::int32_t kAAudioStreamStatePausing = 5;
inline constexpr std::int32_t kAAudioStreamStatePaused = 6;
inline constexpr std::int32_t kAAudioStreamStateFlushing = 7;
inline constexpr std::int32_t kAAudioStreamStateFlushed = 8;
inline constexpr std::int32_t kAAudioStreamStateStopping = 9;
inline constexpr std::int32_t kAAudioStreamStateStopped = 10;
inline constexpr std::int32_t kAAudioStreamStateClosing = 11;
inline constexpr std::int32_t kAAudioStreamStateClosed = 12;
inline constexpr std::int32_t kAAudioStreamStateDisconnected = 13;

inline constexpr std::int32_t kAAudioCallbackResultContinue = 0;
inline constexpr std::int32_t kAAudioCallbackResultStop = 1;

inline constexpr std::int32_t kDefaultSampleRate = 48000;
inline constexpr std::int32_t kDefaultChannelCount = 2;
inline constexpr std::int32_t kDefaultFramesPerBurst = 480;
inline constexpr std::int32_t kDefaultBufferCapacityFrames = 1920;
inline constexpr std::int32_t kDefaultBufferSizeFrames = 960;
inline constexpr std::int32_t kDefaultDeviceId = 1;
inline constexpr std::uint64_t kGuestPcmBufferBytes = 64ULL * 1024ULL;

struct AAudioBuilderConfig {
    std::int32_t device_id = kAAudioUnspecified;
    std::int32_t sample_rate = kAAudioUnspecified;
    std::int32_t channel_count = kAAudioUnspecified;
    std::int32_t format = kAAudioFormatUnspecified;
    std::int32_t sharing_mode = kAAudioSharingModeShared;
    std::int32_t direction = kAAudioDirectionOutput;
    std::int32_t buffer_capacity_frames = kAAudioUnspecified;
    std::int32_t frames_per_data_callback = kAAudioUnspecified;
    std::int32_t performance_mode = kAAudioUnspecified;
    std::int32_t usage = kAAudioUnspecified;
    std::int32_t content_type = kAAudioUnspecified;
    std::int32_t input_preset = kAAudioUnspecified;
    GuestAddr data_callback_va = 0;
    GuestAddr data_user_data_va = 0;
    GuestAddr error_callback_va = 0;
    GuestAddr error_user_data_va = 0;
};

[[nodiscard]] inline std::uint32_t BytesPerSample(std::int32_t format) noexcept {
    return (format == kAAudioFormatPcmI16) ? 2U : 4U;
}

[[nodiscard]] inline std::int32_t ResolveSampleRate(std::int32_t requested) noexcept {
    if (requested >= 8000 && requested <= 192000) return requested;
    return kDefaultSampleRate;
}

[[nodiscard]] inline std::int32_t ResolveChannelCount(std::int32_t requested) noexcept {
    if (requested >= 1 && requested <= 8) return requested;
    return kDefaultChannelCount;
}

[[nodiscard]] inline std::int32_t ResolveFormat(std::int32_t requested) noexcept {
    if (requested == kAAudioFormatPcmI16) return kAAudioFormatPcmI16;
    return kAAudioFormatPcmFloat;
}

struct PcmEnergyMetrics {
    bool has_non_zero = false;
    float peak_abs = 0.0f;
};

[[nodiscard]] inline PcmEnergyMetrics MeasurePcmEnergy(const std::uint8_t* data,
                                                       std::int32_t frames,
                                                       std::int32_t channels,
                                                       std::int32_t format) noexcept {
    PcmEnergyMetrics out{};
    if (!data || frames <= 0 || channels <= 0) return out;
    const std::size_t samples = static_cast<std::size_t>(frames) * static_cast<std::size_t>(channels);
    if (format == kAAudioFormatPcmI16) {
        std::int32_t max_abs = 0;
        for (std::size_t i = 0; i < samples; ++i) {
            std::int16_t s = 0;
            std::memcpy(&s, data + i * 2U, 2U);
            const std::int32_t a = (s == -32768) ? 32768 : (s < 0 ? -s : s);
            if (a > max_abs) max_abs = a;
        }
        out.has_non_zero = (max_abs > 0);
        out.peak_abs = static_cast<float>(max_abs) / 32768.0f;
        return out;
    }
    float peak = 0.0f;
    for (std::size_t i = 0; i < samples; ++i) {
        float s = 0.0f;
        std::memcpy(&s, data + i * 4U, 4U);
        if (std::isfinite(s)) {
            const float a = std::fabs(s);
            if (a > peak) peak = a;
        }
    }
    out.has_non_zero = (peak > 1e-6f);
    out.peak_abs = peak;
    return out;
}

} // namespace nemc::thunk::android::audio
