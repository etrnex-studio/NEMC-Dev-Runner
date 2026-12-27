// SPDX-License-Identifier: Apache-2.0
// Private L4 helpers driving in-process CocosUI class registration and RNGL surface lifecycle.
// Keeps engine_run.cpp modular while enforcing strict pairing of Init/Created/Destroyed/Release.
#pragma once

#include "nemc/common/launch_mode.hpp"
#include "nemc/common/log.hpp"
#include "nemc/elf/linker.hpp"
#include "nemc/jit/cpu_backend.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/runtime/engine.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nemc::runtime::detail {

struct RnglSurfaceSlot {
    std::int32_t slot = -1;
    std::uint64_t surface_obj = 0;
    bool active = false;
};

struct CocosLifecycleState {
    static constexpr std::size_t kSecondaryRnglSlotCount = 2;

    bool classes_registered = false;
    bool surface_attempted = false;
    bool surface_active = false;
    std::int32_t surface_slot = -1;
    std::uint64_t surface_obj = 0;
    std::vector<RnglSurfaceSlot> secondary_slots;
};

inline void RegisterCocosUiClasses(const EngineOptions& opts,
                                   const jni::MainActivityBootPlan& plan,
                                   jni::FakeJvm& jvm,
                                   jit::ICpuBackend& cpu,
                                   GuestAddr stack_top,
                                   GuestAddr tls,
                                   GuestAddr env,
                                   CocosLifecycleState& state,
                                   RunSummary& summary,
                                   const elf::Linker* linker = nullptr) {
    if (opts.cocos_surface_mode == CocosSurfaceMode::Off) {
        return;
    }
    if (state.classes_registered) return;

    auto call_reg = [&](const char* label, const char* cls_name, GuestAddr fn) {
        if (fn == 0) return;
        const std::uint64_t cls = jvm.FindOrCreateClass(cls_name);
        auto r = cpu.CallGuestFunction(fn, stack_top, tls, env, cls);
        const auto st = cpu.LastExecutionStats();
        summary.boot.total_ticks += st.executed_ticks;
        summary.boot.total_thunk_calls += st.thunk_calls;
        summary.boot.total_svc_calls += st.svc_calls;
        if (r) {
            ++summary.lifecycle_steps_completed;
            const std::string ev = std::string(label) + " OK (ticks=" + std::to_string(st.executed_ticks) + ")";
            summary.lifecycle_events.push_back(ev);
            log::Info("CocosUI", ev);
        } else {
            log::Warn("CocosUI", std::string(label) + " STOP: " + r.error());
        }
    };

    call_reg("CocosUIMTextFont.nativeRegisterClass", "com/mojang/minecraftpe/CocosUIMTextFont",
             plan.cocos_font_register_class);
    call_reg("CocosUIKeyboard.NativeRegisterClass", "com/mojang/minecraftpe/CocosUIKeyboard",
             plan.cocos_kb_register_class);

    if (linker != nullptr) {
        const GuestAddr cclive_reg = linker->FindExportedSymbol(
            "Java_com_mojang_minecraftpe_CCLive_NativeRegisterClass");
        const GuestAddr cclive_notify = linker->FindExportedSymbol(
            "Java_com_mojang_minecraftpe_CCLive_OnNotify");
        const GuestAddr webview_reg = linker->FindExportedSymbol(
            "Java_com_mojang_minecraftpe_CocosWebView_NativeRegisterClass");
        GuestAddr webview_finish = linker->FindExportedSymbol(
            "Java_com_mojang_minecraftpe_CocosWebView_didFinishLoading");
        if (webview_finish == 0) {
            webview_finish = linker->FindExportedSymbol(
                "Java_org_cocos2dx_lib_Cocos2dxWebViewHelper_didFinishLoading");
        }
        GuestAddr webview_fail = linker->FindExportedSymbol(
            "Java_com_mojang_minecraftpe_CocosWebView_didFailLoading");
        if (webview_fail == 0) {
            webview_fail = linker->FindExportedSymbol(
                "Java_org_cocos2dx_lib_Cocos2dxWebViewHelper_didFailLoading");
        }
        jvm.SetCocosExtraCallbacks(cclive_notify, webview_finish, webview_fail);
        call_reg("CCLive.NativeRegisterClass", "com/mojang/minecraftpe/CCLive", cclive_reg);
        call_reg("CocosWebView.NativeRegisterClass", "com/mojang/minecraftpe/CocosWebView", webview_reg);
    }
    state.classes_registered = true;
}

inline std::size_t DrainPendingCocosMainThreadCallbacks(jni::FakeJvm& jvm,
                                                        jit::ICpuBackend& cpu,
                                                        GuestAddr stack_top,
                                                        GuestAddr tls) {
    auto actions = jvm.TakePendingCocosMainThreadCallbacks();
    std::size_t ran = 0;
    for (const auto& act : actions) {
        if (act.fn_ptr != 0) {
            auto r = cpu.CallGuestFunction(act.fn_ptr, stack_top, tls,
                                           act.x0, act.x1, act.x2, act.x3, act.x4);
            if (r) {
                log::Debug("CocosUI", act.label + " OK");
            } else {
                log::Warn("CocosUI", act.label + " STOP: " + r.error());
            }
            ++ran;
        }
        if (act.cleanup_ref != 0) jvm.DeleteLocalRef(act.cleanup_ref);
    }
    return ran;
}

inline bool ActivateRnglSurfaceSlot(const jni::MainActivityBootPlan& plan,
                                    const jni::GameActivitySession& session,
                                    jni::FakeJvm& jvm,
                                    jit::ICpuBackend& cpu,
                                    GuestAddr stack_top,
                                    GuestAddr tls,
                                    GuestAddr env,
                                    std::uint32_t width,
                                    std::uint32_t height,
                                    bool enable_immediately,
                                    RnglSurfaceSlot& out_slot) {
    if (plan.on_rngl_surface_init == 0) return false;
    auto init_r = cpu.CallGuestFunction(plan.on_rngl_surface_init, stack_top, tls,
                                        env, session.activity_obj);
    if (!init_r) {
        log::Warn("CocosUI", "MainActivity.onRNGLSurfaceInit STOP: " + init_r.error());
        return false;
    }
    const auto slot = static_cast<std::int32_t>(static_cast<std::uint32_t>(init_r.value()));
    if (slot < 0) {
        log::Warn("CocosUI", "MainActivity.onRNGLSurfaceInit returned invalid slot " + std::to_string(slot));
        return false;
    }
    out_slot.slot = slot;
    out_slot.surface_obj = jvm.CreateObject("android/view/Surface");
    out_slot.active = false;
    log::Info("CocosUI", "MainActivity.onRNGLSurfaceInit OK -> slot=" + std::to_string(slot));

    const auto slot_u = static_cast<std::uint64_t>(static_cast<std::uint32_t>(slot));
    if (plan.on_rngl_surface_created != 0) {
        auto cr = cpu.CallGuestFunction(
            plan.on_rngl_surface_created, stack_top, tls,
            env, session.activity_obj, out_slot.surface_obj, slot_u, width, height);
        if (cr && cr.value() != 0) {
            out_slot.active = true;
            log::Info("CocosUI", "MainActivity.onRNGLSurfaceCreated OK (slot=" + std::to_string(slot) + ")");
        } else {
            log::Warn("CocosUI", "MainActivity.onRNGLSurfaceCreated failed/returned false (slot=" +
                                     std::to_string(slot) + ")");
        }
    }
    if (out_slot.active && plan.on_rngl_surface_changed != 0) {
        (void)cpu.CallGuestFunction(
            plan.on_rngl_surface_changed, stack_top, tls,
            env, session.activity_obj, slot_u, width, height);
    }
    if (out_slot.active && plan.on_rngl_surface_enable != 0) {
        (void)cpu.CallGuestFunction(
            plan.on_rngl_surface_enable, stack_top, tls,
            env, session.activity_obj, slot_u, enable_immediately ? 1ULL : 0ULL);
    }
    return out_slot.active;
}

inline void TryActivateCocosRnglSurface(const EngineOptions& opts,
                                        const jni::MainActivityBootPlan& plan,
                                        const jni::GameActivitySession& session,
                                        jni::FakeJvm& jvm,
                                        jit::ICpuBackend& cpu,
                                        GuestAddr stack_top,
                                        GuestAddr tls,
                                        GuestAddr env,
                                        std::uint32_t width,
                                        std::uint32_t height,
                                        CocosLifecycleState& state,
                                        RunSummary& summary) {
    const bool lobby_capable =
        (opts.launch_mode == LaunchMode::Direct || opts.launch_mode == LaunchMode::Proxy);
    const bool should_activate =
        (opts.cocos_surface_mode == CocosSurfaceMode::On) ||
        (lobby_capable && opts.cocos_surface_mode == CocosSurfaceMode::Auto);
    if (!should_activate || state.surface_attempted || plan.on_rngl_surface_init == 0) {
        return;
    }
    state.surface_attempted = true;

    RnglSurfaceSlot primary{};
    const bool primary_ok = ActivateRnglSurfaceSlot(
        plan, session, jvm, cpu, stack_top, tls, env, width, height, true, primary);
    if (primary.slot < 0) return;

    state.surface_slot = primary.slot;
    state.surface_obj = primary.surface_obj;
    state.surface_active = primary_ok;
    summary.cocos_surface_slot = primary.slot;
    summary.cocos_surface_active = primary_ok;
    if (primary_ok) {
        summary.lifecycle_events.push_back(
            "MainActivity.onRNGLSurfaceCreated OK (slot=" + std::to_string(primary.slot) + ")");
    }

    // Pre-register secondary RNGL slots (e.g. BagMain 3D skin & ResourceDetailWindowV3 preview)
    // kept disabled until Guest widgets bind them so they never overwrite primary slot 0.
    if (primary_ok && lobby_capable) {
        for (std::size_t i = 0; i < CocosLifecycleState::kSecondaryRnglSlotCount; ++i) {
            RnglSurfaceSlot sec{};
            if (ActivateRnglSurfaceSlot(
                    plan, session, jvm, cpu, stack_top, tls, env, width, height, false, sec)) {
                state.secondary_slots.push_back(sec);
            } else {
                break;
            }
        }
    }
}

inline void ResizeCocosRnglSurface(const jni::MainActivityBootPlan& plan,
                                   const jni::GameActivitySession& session,
                                   jit::ICpuBackend& cpu,
                                   GuestAddr stack_top,
                                   GuestAddr tls,
                                   GuestAddr env,
                                   std::uint32_t width,
                                   std::uint32_t height,
                                   const CocosLifecycleState& state) {
    if (plan.on_rngl_surface_changed == 0) return;
    if (state.surface_active && state.surface_slot >= 0) {
        (void)cpu.CallGuestFunction(
            plan.on_rngl_surface_changed, stack_top, tls,
            env, session.activity_obj,
            static_cast<std::uint64_t>(static_cast<std::uint32_t>(state.surface_slot)), width, height);
    }
    for (const auto& sec : state.secondary_slots) {
        if (sec.active && sec.slot >= 0) {
            (void)cpu.CallGuestFunction(
                plan.on_rngl_surface_changed, stack_top, tls,
                env, session.activity_obj,
                static_cast<std::uint64_t>(static_cast<std::uint32_t>(sec.slot)), width, height);
        }
    }
}

inline void TeardownSingleRnglSlot(const jni::MainActivityBootPlan& plan,
                                   const jni::GameActivitySession& session,
                                   jit::ICpuBackend& cpu,
                                   GuestAddr stack_top,
                                   GuestAddr tls,
                                   GuestAddr env,
                                   std::int32_t slot,
                                   bool active) {
    if (slot < 0 || cpu.IsStopRequested()) return;
    const auto slot_u = static_cast<std::uint64_t>(static_cast<std::uint32_t>(slot));
    if (active && plan.on_rngl_surface_enable != 0 && !cpu.IsStopRequested()) {
        (void)cpu.CallGuestFunction(plan.on_rngl_surface_enable, stack_top, tls,
                                    env, session.activity_obj, slot_u, 0ULL);
    }
    if (active && plan.on_rngl_surface_destroyed != 0 && !cpu.IsStopRequested()) {
        (void)cpu.CallGuestFunction(plan.on_rngl_surface_destroyed, stack_top, tls,
                                    env, session.activity_obj, slot_u);
    }
    if (plan.on_rngl_surface_release != 0 && !cpu.IsStopRequested()) {
        (void)cpu.CallGuestFunction(plan.on_rngl_surface_release, stack_top, tls,
                                    env, session.activity_obj, slot_u);
    }
}

inline void TeardownCocosRnglSurface(const jni::MainActivityBootPlan& plan,
                                     const jni::GameActivitySession& session,
                                     jit::ICpuBackend& cpu,
                                     GuestAddr stack_top,
                                     GuestAddr tls,
                                     GuestAddr env,
                                     CocosLifecycleState& state) {
    for (auto it = state.secondary_slots.rbegin(); it != state.secondary_slots.rend(); ++it) {
        if (cpu.IsStopRequested()) break;
        TeardownSingleRnglSlot(plan, session, cpu, stack_top, tls, env, it->slot, it->active);
    }
    state.secondary_slots.clear();
    if (!cpu.IsStopRequested()) {
        TeardownSingleRnglSlot(plan, session, cpu, stack_top, tls, env, state.surface_slot, state.surface_active);
    }
    state.surface_active = false;
    state.surface_slot = -1;
}

inline void TeardownGameActivityLifecycle(const jni::MainActivityBootPlan& plan,
                                          const jni::GameActivitySession& session,
                                          jit::ICpuBackend& cpu,
                                          GuestAddr stack_top,
                                          GuestAddr tls,
                                          GuestAddr env,
                                          CocosLifecycleState& cocos_state) {
    TeardownCocosRnglSurface(plan, session, cpu, stack_top, tls, env, cocos_state);
    if (session.on_window_focus_native != 0 && !cpu.IsStopRequested()) {
        (void)cpu.CallGuestFunction(session.on_window_focus_native, stack_top, tls,
                                    env, session.activity_obj, session.native_handle, 0ULL);
    }
    if (session.on_pause_native != 0 && !cpu.IsStopRequested()) {
        (void)cpu.CallGuestFunction(session.on_pause_native, stack_top, tls,
                                    env, session.activity_obj, session.native_handle);
    }
    if (session.on_surface_destroyed_native != 0 && !cpu.IsStopRequested()) {
        (void)cpu.CallGuestFunction(session.on_surface_destroyed_native, stack_top, tls,
                                    env, session.activity_obj, session.native_handle);
    }
    if (session.on_stop_native != 0 && !cpu.IsStopRequested()) {
        (void)cpu.CallGuestFunction(session.on_stop_native, stack_top, tls,
                                    env, session.activity_obj, session.native_handle);
    }
}

} // namespace nemc::runtime::detail
