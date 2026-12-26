// SPDX-License-Identifier: Apache-2.0
// Private registration entry point for modular EGL/GLESv2 Host Thunk bridge.
#pragma once

#include "nemc/thunk/android_ndk_shim.hpp"

namespace nemc::thunk::graphics {

void RegisterGraphicsShims(ThunkTable& thunks, const AndroidShimConfig& cfg);

} // namespace nemc::thunk::graphics
