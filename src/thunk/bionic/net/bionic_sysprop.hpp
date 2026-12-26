// SPDX-License-Identifier: Apache-2.0
// Android Bionic __system_property_* thunks and /system/build.prop synthesis from L0 DeviceProfile.
#pragma once

#include "thunk/bionic/bionic_internal.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>

namespace nemc::thunk::bionic::detail {

inline constexpr std::size_t kAndroidPropValueMax = 92; // PROP_VALUE_MAX (91 chars + NUL)

[[nodiscard]] inline std::string SynthesizeBuildPropText(const DeviceProfile& p) {
    std::ostringstream oss;
    oss << "ro.build.version.sdk=" << p.sdk_int << "\n"
        << "ro.build.version.release=" << p.os_release << "\n"
        << "ro.product.brand=" << p.brand << "\n"
        << "ro.product.manufacturer=" << p.manufacturer << "\n"
        << "ro.product.model=" << p.model << "\n"
        << "ro.product.device=" << p.device << "\n"
        << "ro.product.name=" << p.device << "\n"
        << "ro.product.board=" << p.board << "\n"
        << "ro.hardware=" << p.hardware << "\n"
        << "ro.board.platform=" << p.hardware << "\n"
        << "ro.product.cpu.abi=" << p.abi << "\n"
        << "ro.product.cpu.abilist=" << p.abi << "\n"
        << "ro.product.cpu.abilist64=" << p.abi << "\n"
        << "ro.build.fingerprint=" << p.fingerprint << "\n"
        << "ro.build.type=user\n"
        << "ro.build.tags=release-keys\n"
        << "ro.debuggable=0\n"
        << "ro.secure=1\n"
        << "ro.sf.lcd_density=" << p.density_dpi << "\n";
    return oss.str();
}

struct SysPropHandleState {
    struct Entry {
        std::string name;
        std::string value;
        GuestAddr guest_name_va = 0;
        GuestAddr guest_val_va = 0;
    };
    std::mutex mu;
    std::uint64_t next_id = 1;
    std::unordered_map<std::string, GuestAddr> by_name;
    std::unordered_map<GuestAddr, Entry> by_handle;
};

inline void RegisterSystemPropertyThunks(const std::shared_ptr<BionicContext>& ctx) {
    auto& t = ctx->thunks;
    auto props = std::make_shared<SysPropHandleState>();

    (void)t.Register("__system_property_get", "libc.so", [ctx](GuestCpuState& st) {
        const std::string prop = ctx->ReadGuestCString(st.x[0], 128);
        const std::string val = ctx->LookupDeviceProperty(prop);
        const std::size_t n = std::min(val.size(), kAndroidPropValueMax - 1U);
        if (st.x[1] != 0) {
            if (n > 0) (void)ctx->WriteGuestBytes(st.x[1], val.data(), n);
            const char nul = '\0';
            (void)ctx->WriteGuestBytes(st.x[1] + n, &nul, 1);
        }
        st.x[0] = n;
    }, false);

    (void)t.Register("__system_property_find", "libc.so", [ctx, props](GuestCpuState& st) {
        const std::string prop = ctx->ReadGuestCString(st.x[0], 128);
        if (prop.empty()) { st.x[0] = 0; return; }
        const std::string val = ctx->LookupDeviceProperty(prop);
        if (val.empty()) { st.x[0] = 0; return; }
        std::lock_guard lk(props->mu);
        if (auto it = props->by_name.find(prop); it != props->by_name.end()) {
            auto& entry = props->by_handle[it->second];
            if (entry.value != val) {
                entry.value = val;
                entry.guest_val_va = 0;
            }
            st.x[0] = it->second;
            return;
        }
        const GuestAddr h = 0x59500000ULL + props->next_id++;
        props->by_name[prop] = h;
        props->by_handle[h] = SysPropHandleState::Entry{prop, val, 0, 0};
        st.x[0] = h;
    }, false);

    (void)t.Register("__system_property_read", "libc.so", [ctx, props](GuestCpuState& st) {
        std::string name, val;
        {
            std::lock_guard lk(props->mu);
            auto it = props->by_handle.find(st.x[0]);
            if (it == props->by_handle.end()) { st.x[0] = 0; return; }
            name = it->second.name;
            val = it->second.value;
        }
        const char nul = '\0';
        if (st.x[1] != 0) {
            const std::size_t nn = std::min<std::size_t>(name.size(), 31U);
            if (nn > 0) (void)ctx->WriteGuestBytes(st.x[1], name.data(), nn);
            (void)ctx->WriteGuestBytes(st.x[1] + nn, &nul, 1);
        }
        const std::size_t vn = std::min(val.size(), kAndroidPropValueMax - 1U);
        if (st.x[2] != 0) {
            if (vn > 0) (void)ctx->WriteGuestBytes(st.x[2], val.data(), vn);
            (void)ctx->WriteGuestBytes(st.x[2] + vn, &nul, 1);
        }
        st.x[0] = vn;
    }, false);

    (void)t.Register("__system_property_read_callback", "libc.so", [ctx, props](GuestCpuState& st) {
        const GuestAddr handle = st.x[0], cb_va = st.x[1], cookie = st.x[2];
        if (handle == 0 || cb_va == 0) { st.x[0] = 0; return; }
        GuestAddr name_va = 0, val_va = 0;
        {
            std::lock_guard lk(props->mu);
            auto it = props->by_handle.find(handle);
            if (it == props->by_handle.end()) { st.x[0] = 0; return; }
            if (it->second.guest_name_va == 0) it->second.guest_name_va = ctx->AllocGuestCString(it->second.name);
            if (it->second.guest_val_va == 0) it->second.guest_val_va = ctx->AllocGuestCString(it->second.value);
            name_va = it->second.guest_name_va;
            val_va = it->second.guest_val_va;
        }
        (void)ctx->InvokeGuestCallback(cb_va, cookie, name_va, val_va, 1ULL);
        st.x[0] = 0;
    });
}

} // namespace nemc::thunk::bionic::detail
