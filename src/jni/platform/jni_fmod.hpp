// SPDX-License-Identifier: Apache-2.0
// Private L3 JNI dispatch helpers for org/fmod/FMOD and org/fmod/AudioDevice audio output.
#pragma once

#include "jni/jvm/fake_jvm_internal.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace nemc::jni {

namespace detail {

inline constexpr std::int32_t kFmodOutputSampleRate = 48000;
inline constexpr std::int32_t kFmodOutputBlockSize = 480;
inline constexpr std::int32_t kFmodDefaultOutputDeviceId = 1;
inline constexpr std::int32_t kAndroidAudioDeviceTypeBuiltinSpeaker = 2;
inline constexpr std::int32_t kAndroidAudioManagerGetDevicesOutputs = 2;

[[nodiscard]] inline std::int32_t ClampFmodChannelCount(std::int32_t requested) noexcept {
    return (requested >= 1 && requested <= 8) ? requested : 2;
}

[[nodiscard]] inline std::string_view LookupClassName(
    const std::unordered_map<std::uint64_t, std::string>& class_names,
    std::uint64_t class_id) noexcept {
    const auto it = class_names.find(class_id);
    return (it != class_names.end()) ? std::string_view(it->second) : std::string_view{};
}

} // namespace detail

inline bool FakeJvm::Impl::TryHandleFmodObjectCallLocked(const JniMemberRecord& m,
                                                         const thunk::GuestCpuState& st,
                                                         JniCallStyle style,
                                                         std::size_t first_reg,
                                                         std::uint64_t& out_obj) {
    if (detail::LookupClassName(class_names_by_id, m.class_id) != "org/fmod/FMOD") return false;

    if (m.name == "getAssetManager") {
        if (asset_manager_handle == 0) {
            asset_manager_handle = CreateObjectLocked("android/content/res/AssetManager");
        }
        out_obj = asset_manager_handle;
        return true;
    }
    if (m.name == "getDevices") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        const auto flags = static_cast<std::int32_t>(args[0]);
        if ((flags & detail::kAndroidAudioManagerGetDevicesOutputs) != 0) {
            const std::uint64_t arr = CreateArrayLocked(JniObjKind::PrimitiveArray, 1U, 4U);
            if (arr != 0) {
                if (auto it = objects.find(arr); it != objects.end() && it->second.guest_data != 0) {
                    const std::int32_t dev_id = detail::kFmodDefaultOutputDeviceId;
                    (void)arena.WriteBytes(it->second.guest_data, &dev_id, sizeof(dev_id));
                }
            }
            out_obj = arr;
        } else {
            out_obj = CreateArrayLocked(JniObjKind::PrimitiveArray, 0U, 4U);
        }
        return true;
    }
    if (m.name == "getDeviceName") {
        out_obj = CreateStringLocked("Default Audio Output");
        return true;
    }
    return false;
}

inline bool FakeJvm::Impl::TryHandleFmodPrimCallLocked(std::uint64_t receiver_id,
                                                       const JniMemberRecord& m,
                                                       thunk::GuestCpuState& st,
                                                       JniCallStyle style,
                                                       std::size_t first_reg,
                                                       PendingFmodAudioAction& out_audio) {
    const std::string_view cls = detail::LookupClassName(class_names_by_id, m.class_id);
    const std::string_view nm = m.name;

    if (cls == "org/fmod/FMOD") {
        if (nm == "checkInit" || nm == "supportsAAudio" || nm == "supportsLowLatency" || nm == "lowLatencyFlag") {
            st.x[0] = 1ULL;
            return true;
        }
        if (nm == "proAudioFlag" || nm == "isBluetoothOn" || nm == "init" || nm == "close") {
            st.x[0] = 0ULL;
            return true;
        }
        if (nm == "getOutputSampleRate") {
            st.x[0] = static_cast<std::uint64_t>(detail::kFmodOutputSampleRate);
            return true;
        }
        if (nm == "getOutputBlockSize") {
            st.x[0] = static_cast<std::uint64_t>(detail::kFmodOutputBlockSize);
            return true;
        }
        if (nm == "getDeviceType") {
            st.x[0] = static_cast<std::uint64_t>(detail::kAndroidAudioDeviceTypeBuiltinSpeaker);
            return true;
        }
        if (nm == "fileDescriptorFromUri") {
            st.x[0] = static_cast<std::uint64_t>(-1LL);
            return true;
        }
        return false;
    }

    if (cls == "org/fmod/AudioDevice") {
        if (nm == "init" && m.sig == "(IIII)Z") {
            auto oit = objects.find(receiver_id);
            if (oit == objects.end()) {
                st.x[0] = 0ULL;
                return true;
            }
            const auto args = ReadJniArgsLocked(st, style, first_reg, 4);
            const std::int32_t channels = detail::ClampFmodChannelCount(static_cast<std::int32_t>(args[0]));
            const auto sample_rate = static_cast<std::int32_t>(args[1]);
            out_audio.kind = PendingFmodAudioAction::Kind::Open;
            out_audio.receiver_id = receiver_id;
            out_audio.prev_stream_id = oit->second.linked_handle;
            out_audio.sample_rate = sample_rate;
            out_audio.channels = channels;
            oit->second.linked_handle = 0;
            st.x[0] = 0ULL;
            return true;
        }
        if (nm == "write" && m.sig == "([SI)V") {
            const auto args = ReadJniArgsLocked(st, style, first_reg, 2);
            const std::uint64_t arr_id = args[0];
            const auto num_shorts = static_cast<std::int32_t>(args[1]);
            auto oit = objects.find(receiver_id);
            auto ait = objects.find(arr_id);
            if (oit != objects.end() && oit->second.linked_handle != 0 &&
                ait != objects.end() &&
                ait->second.kind == JniObjKind::PrimitiveArray &&
                ait->second.element_size == sizeof(std::int16_t) &&
                ait->second.guest_data != 0 && num_shorts > 0) {
                const auto raw_ch = static_cast<std::int32_t>(
                    oit->second.fields.contains("channels") ? oit->second.fields["channels"] : 2ULL);
                const auto ch = static_cast<std::uint32_t>(detail::ClampFmodChannelCount(raw_ch));
                const std::uint32_t avail_shorts =
                    std::min<std::uint32_t>(static_cast<std::uint32_t>(num_shorts), ait->second.element_count);
                const std::uint32_t frames = avail_shorts / ch;
                const std::uint64_t bytes =
                    static_cast<std::uint64_t>(frames) * ch * sizeof(std::int16_t);
                if (frames > 0 && bytes <= ait->second.byte_length &&
                    arena.Contains(ait->second.guest_data, bytes)) {
                    out_audio.kind = PendingFmodAudioAction::Kind::WriteI16;
                    out_audio.stream_id = oit->second.linked_handle;
                    out_audio.frame_count = frames;
                    out_audio.samples.resize(static_cast<std::size_t>(frames) * ch);
                    std::memcpy(out_audio.samples.data(), arena.HostPtr(ait->second.guest_data),
                                static_cast<std::size_t>(bytes));
                }
            }
            st.x[0] = 0ULL;
            return true;
        }
        if (nm == "close") {
            if (auto oit = objects.find(receiver_id); oit != objects.end() && oit->second.linked_handle != 0) {
                out_audio.kind = PendingFmodAudioAction::Kind::Close;
                out_audio.stream_id = oit->second.linked_handle;
                oit->second.linked_handle = 0;
            }
            st.x[0] = 0ULL;
            return true;
        }
    }

    return false;
}

inline void FakeJvm::Impl::ExecutePendingFmodAudioAction(const PendingFmodAudioAction& act,
                                                         thunk::GuestCpuState& st) {
    if (act.kind == PendingFmodAudioAction::Kind::Open) {
        if (act.prev_stream_id != 0) {
            thunk::CloseHostAudioOutput(thunks, act.prev_stream_id);
        }
        const std::uint64_t sid = thunk::OpenHostAudioOutput(thunks, act.sample_rate, act.channels);
        std::uint64_t orphan_stream = 0;
        {
            std::lock_guard<std::mutex> lock(mu);
            if (auto oit = objects.find(act.receiver_id); oit != objects.end()) {
                orphan_stream = oit->second.linked_handle;
                oit->second.linked_handle = sid;
                oit->second.fields["channels"] = static_cast<std::uint64_t>(act.channels);
                st.x[0] = (sid != 0) ? 1ULL : 0ULL;
            } else {
                orphan_stream = sid;
                st.x[0] = 0ULL;
            }
        }
        if (orphan_stream != 0) {
            thunk::CloseHostAudioOutput(thunks, orphan_stream);
        }
    } else if (act.kind == PendingFmodAudioAction::Kind::WriteI16) {
        thunk::WriteHostAudioOutputI16(thunks, act.stream_id, act.samples.data(), act.frame_count);
    } else if (act.kind == PendingFmodAudioAction::Kind::Close) {
        thunk::CloseHostAudioOutput(thunks, act.stream_id);
    }
}

} // namespace nemc::jni
