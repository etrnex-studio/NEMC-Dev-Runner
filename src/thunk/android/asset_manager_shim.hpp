// SPDX-License-Identifier: Apache-2.0
// Private header declaring the APK-backed AAssetManager/AAsset/AAssetDir NDK shim & telemetry.
#pragma once

#include "nemc/thunk/android_ndk_shim.hpp"

namespace nemc::thunk::android {

void RegisterAssetManagerShims(ThunkTable& thunks, const AndroidShimConfig& cfg);
[[nodiscard]] AssetManagerStats QueryAssetManagerStats(const ThunkTable& thunks) noexcept;

} // namespace nemc::thunk::android
