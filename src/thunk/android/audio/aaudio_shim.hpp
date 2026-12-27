// SPDX-License-Identifier: Apache-2.0
// Private L2 declaration for libaaudio.so AAudio NDK shims backed by Windows WASAPI or null-sink.
#pragma once

#include "nemc/thunk/android_ndk_shim.hpp"

namespace nemc::thunk::android::audio {

void RegisterAAudioShims(ThunkTable& thunks, const AndroidShimConfig& cfg);
void StopAllAAudioStreamsForTable(const ThunkTable& thunks) noexcept;
[[nodiscard]] AudioStats QueryAudioStats(const ThunkTable& thunks) noexcept;
[[nodiscard]] std::uint64_t OpenHostPcmStream(ThunkTable& thunks,
                                              std::int32_t sample_rate,
                                              std::int32_t channel_count);
void WriteHostPcmStreamI16(ThunkTable& thunks,
                           std::uint64_t stream_id,
                           const std::int16_t* samples,
                           std::uint32_t frame_count);
void CloseHostPcmStream(ThunkTable& thunks, std::uint64_t stream_id) noexcept;

} // namespace nemc::thunk::android::audio
