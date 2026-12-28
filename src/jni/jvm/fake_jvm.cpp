// SPDX-License-Identifier: Apache-2.0
// Implements FakeJvm lifecycle, JavaVM InvokeInterface, and thread-safe Guest JNI object helpers.
// Delegates JNINativeInterface (233 slots) registration to jni_env_*.cpp translation units.
// nemc-size-exempt: Cohesive FakeJvm lifecycle, InvokeInterface, Guest buffer pool & thread-exit cleanup.
#include "jni/jvm/fake_jvm_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace nemc::jni {

std::mutex& FakeJvm::Impl::RegistryMutex() noexcept {
    static std::mutex mu;
    return mu;
}

std::unordered_map<const thunk::ThunkTable*, FakeJvm::Impl*>& FakeJvm::Impl::RegistryMap() {
    static std::unordered_map<const thunk::ThunkTable*, Impl*> map;
    return map;
}

void FakeJvm::Impl::RegisterInstanceForTable(const thunk::ThunkTable& table, Impl* inst) {
    std::lock_guard<std::mutex> lock(RegistryMutex());
    RegistryMap()[&table] = inst;
}

void FakeJvm::Impl::UnregisterInstanceForTable(const thunk::ThunkTable& table, Impl* inst) noexcept {
    try {
        std::lock_guard<std::mutex> lock(RegistryMutex());
        auto& map = RegistryMap();
        if (auto it = map.find(&table); it != map.end() && it->second == inst) {
            map.erase(it);
        }
    } catch (...) {}
}

void FakeJvm::Impl::CleanupThreadExitForTable(const thunk::ThunkTable& table, GuestAddr tpidr_el0) noexcept {
    try {
        std::lock_guard<std::mutex> reg_lock(RegistryMutex());
        auto& map = RegistryMap();
        auto it = map.find(&table);
        if (it == map.end() || !it->second) return;
        Impl* inst = it->second;
        std::lock_guard<std::mutex> lock(inst->mu);
        inst->CleanupThreadExitLocked(tpidr_el0);
    } catch (...) {}
}

FakeJvm::FakeJvm(mem::FastmemArena& arena, thunk::ThunkTable& thunks)
    : impl_(std::make_unique<Impl>(arena, thunks)) {
    Impl::RegisterInstanceForTable(thunks, impl_.get());
}

FakeJvm::~FakeJvm() {
    if (impl_) Impl::UnregisterInstanceForTable(impl_->thunks, impl_.get());
}

void FakeJvm::CleanupThreadExitForTable(const thunk::ThunkTable& thunks, GuestAddr tpidr_el0) noexcept {
    Impl::CleanupThreadExitForTable(thunks, tpidr_el0);
}
GuestAddr FakeJvm::java_vm_ptr() const noexcept { return impl_->java_vm_ptr; }
GuestAddr FakeJvm::jni_env_ptr() const noexcept { return impl_->jni_env_ptr; }
std::string FakeJvm::Impl::ReadGuestCString(GuestAddr va, std::size_t max_len) const {
    return arena.ReadCString(va, max_len);
}

namespace {

constexpr std::size_t SmallBufClassIndex(std::size_t req) noexcept {
    const std::size_t cls_sz = std::bit_ceil(std::max<std::size_t>(req, kMinGuestBufClass));
    return static_cast<std::size_t>(std::countr_zero(cls_sz) - 5); // 32B -> 0 .. 64KiB -> 11
}

} // namespace

GuestAddr FakeJvm::Impl::AllocGuestBufferLocked(std::size_t bytes, std::size_t align) {
    const std::size_t eff_align = std::max<std::size_t>(align, 16U);
    const std::size_t req = AlignUp(std::max<std::size_t>(bytes, 16U), 16U);
    if (req >= kLargeGuestBufThreshold) {
        const std::uint64_t cap = AlignUp(static_cast<std::uint64_t>(req), kPageSize16K);
        for (std::size_t i = 0; i < decommitted_large_bufs.size(); ++i) {
            const auto [addr, buf_cap] = decommitted_large_bufs[i];
            if (buf_cap == cap && (addr & (eff_align - 1U)) == 0ULL) {
                decommitted_large_bufs[i] = decommitted_large_bufs.back();
                decommitted_large_bufs.pop_back();
                if (arena.Protect(addr, cap, mem::Prot::RW).ok()) {
                    if (auto* p = arena.HostPtr(addr)) std::memset(p, 0, req);
                    return addr;
                }
                break;
            }
        }
        const std::uint64_t reg_align = std::max<std::uint64_t>(kPageSize16K, eff_align);
        auto reg = arena.AllocateRegion(cap, reg_align, mem::Prot::RW);
        if (!reg) return 0;
        if (auto* p = arena.HostPtr(reg.value())) std::memset(p, 0, req);
        return reg.value();
    }
    const std::size_t cls = SmallBufClassIndex(req);
    const std::size_t cls_sz = kMinGuestBufClass << cls;
    auto& fl = free_small_bufs[cls];
    for (std::size_t i = fl.size(); i > 0; --i) {
        const GuestAddr addr = fl[i - 1];
        if ((addr & (eff_align - 1U)) == 0ULL) {
            fl[i - 1] = fl.back();
            fl.pop_back();
            if (auto* p = arena.HostPtr(addr)) std::memset(p, 0, req);
            return addr;
        }
    }
    const std::uint64_t aligned = AlignUp(heap_cursor, eff_align);
    if (heap_cursor == 0 || aligned + cls_sz > heap_limit) {
        const std::uint64_t chunk_sz = std::max<std::uint64_t>(
            kJniHeapChunkBytes, AlignUp(cls_sz + eff_align, kPageSize64K));
        auto reg = arena.AllocateRegion(chunk_sz, kPageSize64K, mem::Prot::RW);
        if (!reg) return 0;
        heap_cursor = reg.value();
        heap_limit = heap_cursor + chunk_sz;
    }
    const GuestAddr out = AlignUp(heap_cursor, eff_align);
    heap_cursor = out + cls_sz;
    if (auto* p = arena.HostPtr(out)) std::memset(p, 0, req);
    return out;
}

void FakeJvm::Impl::FreeGuestBufferLocked(GuestAddr addr, std::size_t bytes) {
    if (addr == 0 || bytes == 0) return;
    const std::size_t req = AlignUp(std::max<std::size_t>(bytes, 16U), 16U);
    if (req >= kLargeGuestBufThreshold) {
        const std::uint64_t cap = AlignUp(static_cast<std::uint64_t>(req), kPageSize16K);
        (void)arena.DecommitRegion(addr, cap);
        if (decommitted_large_bufs.size() < 32U) decommitted_large_bufs.emplace_back(addr, cap);
        return;
    }
    const std::size_t cls = SmallBufClassIndex(req);
    const std::size_t max_cached = (cls <= 7U) ? 256U : 64U;
    if (free_small_bufs[cls].size() < max_cached) free_small_bufs[cls].push_back(addr);
}

void FakeJvm::Impl::RetainGuestBufferLocked(GuestAddr addr, std::size_t bytes) {
    if (addr == 0 || bytes == 0) return;
    auto& ref = guest_buf_refs[addr];
    if (ref.ref_count == 0) ref.alloc_size = bytes;
    ++ref.ref_count;
}

void FakeJvm::Impl::ReleaseGuestBufferLocked(GuestAddr addr) {
    if (addr == 0) return;
    auto it = guest_buf_refs.find(addr);
    if (it == guest_buf_refs.end()) return;
    if (it->second.ref_count > 1U) { --it->second.ref_count; return; }
    const std::size_t bytes = it->second.alloc_size;
    guest_buf_refs.erase(it);
    FreeGuestBufferLocked(addr, bytes);
}

void FakeJvm::Impl::TrackLocalRefLocked(std::uint64_t handle_id) {
    if (handle_id == 0) return;
    MaterializeFastFramesLocked();
    auto& ts = CurrentThreadStateLocked();
    if (!ts.local_frames.empty()) { ts.local_frames.back().push_back(handle_id); return; }
    ts.transient_local_refs.push_back(handle_id);
    constexpr std::size_t kMaxTransientLocals = 2048U;
    while (ts.transient_local_refs.size() > kMaxTransientLocals) {
        const std::uint64_t old_id = ts.transient_local_refs.front();
        ts.transient_local_refs.pop_front();
        auto it = objects.find(old_id);
        if (it != objects.end() && it->second.ref_kind == JniRefKind::Local && it->second.ref_count <= 1U) {
            DeleteRefLocked(old_id);
        }
    }
}

void FakeJvm::Impl::CleanupThreadExitLocked(GuestAddr tpidr_el0) noexcept {
    const std::thread::id self_tid = std::this_thread::get_id();
    std::thread::id target_tid = self_tid;
    if (tpidr_el0 != 0) {
        if (auto tit = tpidr_to_host_tid.find(tpidr_el0); tit != tpidr_to_host_tid.end()) {
            target_tid = tit->second;
            tpidr_to_host_tid.erase(tit);
        }
    }
    for (auto it = tpidr_to_host_tid.begin(); it != tpidr_to_host_tid.end();) {
        if (it->second == target_tid) it = tpidr_to_host_tid.erase(it);
        else ++it;
    }
    if (target_tid == self_tid) {
        auto& tls = ThreadFastTls();
        if (tls.jvm_id == instance_id) {
            tls.fast_frame_depth = 0;
            tls.jvm_id = 0;
        }
    }
    auto ts_it = thread_states.find(target_tid);
    if (ts_it == thread_states.end()) return;
    JniThreadLocalState ts = std::move(ts_it->second);
    thread_states.erase(ts_it);

    if (ts.pending_exception != 0) {
        std::uint64_t cur = active_exceptions_count.load(std::memory_order_relaxed);
        while (cur > 0 && !active_exceptions_count.compare_exchange_weak(
                              cur, cur - 1, std::memory_order_release, std::memory_order_relaxed)) {}
    }
    auto release_local = [this](std::uint64_t h) noexcept {
        if (h == 0) return;
        auto oit = objects.find(h);
        if (oit != objects.end() && oit->second.ref_kind == JniRefKind::Local) {
            DeleteRefLocked(h);
        }
    };
    for (const auto& frame : ts.local_frames) {
        for (const std::uint64_t h : frame) release_local(h);
    }
    for (const std::uint64_t h : ts.transient_local_refs) {
        release_local(h);
    }
}

std::uint64_t FakeJvm::Impl::FindOrCreateClassLocked(const std::string& descriptor) {
    if (auto it = classes_by_name.find(descriptor); it != classes_by_name.end()) {
        return it->second;
    }
    const std::uint64_t id = next_handle++;
    classes_by_name[descriptor] = id;
    class_names_by_id[id] = descriptor;
    objects[id] = JniObjectRecord{
        .id = id, .kind = JniObjKind::Class, .ref_kind = JniRefKind::Global,
        .class_id = id, .ref_count = 1, .text = descriptor,
    };
    return id;
}

std::uint64_t FakeJvm::Impl::CreateObjectLocked(const std::string& class_descriptor,
                                                std::string text_payload,
                                                JniRefKind ref_kind) {
    const std::uint64_t cls_id = FindOrCreateClassLocked(class_descriptor);
    const std::uint64_t id = next_handle++;
    objects[id] = JniObjectRecord{
        .id = id, .kind = JniObjKind::Object, .ref_kind = ref_kind,
        .class_id = cls_id, .ref_count = 1, .text = std::move(text_payload),
    };
    if (ref_kind == JniRefKind::Local) TrackLocalRefLocked(id);
    return id;
}

std::uint64_t FakeJvm::Impl::CreateConfigurationLocked() {
    if (config_handle != 0) return config_handle;
    const std::uint64_t id = CreateObjectLocked("android/content/res/Configuration");
    const std::uint64_t locale_id = CreateObjectLocked("java/util/Locale", "en_US");
    auto& f = objects[id].fields;
    f["mcc"] = 310;
    f["mnc"] = 260;
    f["locale"] = locale_id;
    f["screenLayout"] = 2;
    f["uiMode"] = 1;
    f["densityDpi"] = 320;
    f["screenWidthDp"] = cfg.window_width / 2;
    f["screenHeightDp"] = cfg.window_height / 2;
    f["smallestScreenWidthDp"] = std::min(cfg.window_width, cfg.window_height) / 2;
    f["orientation"] = (cfg.window_width >= cfg.window_height) ? 2ULL : 1ULL;
    f["keyboard"] = 1;
    f["keyboardHidden"] = 1;
    f["navigation"] = 1;
    f["touchscreen"] = 3;
    f["colorMode"] = 0;
    f["fontScale"] = std::bit_cast<std::uint32_t>(1.0f);
    config_handle = id;
    return id;
}

std::uint64_t FakeJvm::Impl::CreateDisplayMetricsLocked() {
    if (display_metrics_handle != 0) return display_metrics_handle;
    const std::uint64_t id = CreateObjectLocked("android/util/DisplayMetrics");
    auto& f = objects[id].fields;
    f["widthPixels"] = cfg.window_width;
    f["heightPixels"] = cfg.window_height;
    f["densityDpi"] = 320;
    f["density"] = std::bit_cast<std::uint32_t>(2.0f);
    f["scaledDensity"] = std::bit_cast<std::uint32_t>(2.0f);
    f["xdpi"] = std::bit_cast<std::uint32_t>(320.0f);
    f["ydpi"] = std::bit_cast<std::uint32_t>(320.0f);
    display_metrics_handle = id;
    return id;
}

std::uint64_t FakeJvm::Impl::CreateRefLocked(std::uint64_t source_id, JniRefKind kind) {
    if (source_id == 0) return 0;
    const auto it = objects.find(source_id);
    if (it == objects.end()) {
        const std::uint64_t id = next_handle++;
        objects[id] = JniObjectRecord{
            .id = id, .kind = JniObjKind::Object, .ref_kind = kind,
            .class_id = FindOrCreateClassLocked("java/lang/Object"), .ref_count = 1,
        };
        if (kind == JniRefKind::Local) TrackLocalRefLocked(id);
        return id;
    }
    if (it->second.kind == JniObjKind::Class) {
        ++it->second.ref_count;
        return source_id;
    }
    const std::uint64_t id = next_handle++;
    JniObjectRecord copy = it->second;
    copy.id = id; copy.ref_kind = kind; copy.ref_count = 1;
    // Reference-count shared Guest buffers so evicting/deleting the source ref cannot UAF clones.
    if (copy.guest_alloc_size > 0) RetainGuestBufferLocked(copy.guest_data, copy.guest_alloc_size);
    if (copy.utf16_alloc_size > 0) RetainGuestBufferLocked(copy.utf16_data, copy.utf16_alloc_size);
    objects[id] = std::move(copy);
    if (kind == JniRefKind::Local) TrackLocalRefLocked(id);
    return id;
}

void FakeJvm::Impl::DeleteRefLocked(std::uint64_t handle_id) {
    if (handle_id == 0) return;
    auto it = objects.find(handle_id);
    if (it == objects.end()) return;
    if (it->second.kind == JniObjKind::Class) {
        if (it->second.ref_count > 1) --it->second.ref_count;
        return;
    }
    if (it->second.ref_count > 1) {
        --it->second.ref_count;
    } else {
        if (it->second.guest_alloc_size > 0) ReleaseGuestBufferLocked(it->second.guest_data);
        if (it->second.utf16_alloc_size > 0) ReleaseGuestBufferLocked(it->second.utf16_data);
        objects.erase(it);
    }
}

std::uint64_t FakeJvm::Impl::LookupOrCreateMemberLocked(std::uint64_t class_id, const std::string& name,
                                                        const std::string& sig, bool is_static, bool is_field) {
    JniMemberKey key{class_id, name, sig, is_static, is_field};
    if (auto it = members_by_key.find(key); it != members_by_key.end()) return it->second;
    const std::uint64_t id = next_member_id++;
    members_by_key[key] = id;
    members_by_id[id] = JniMemberRecord{id, class_id, name, sig, is_static, is_field};
    if (!is_field) {
        if (name == "tick" && sig == "()V") hot_mid_tick.store(id, std::memory_order_release);
        else if (name == "getFreeMemory" && (sig == "()J" || sig == "()I")) hot_mid_get_free_memory.store(id, std::memory_order_release);
        else if (name == "getCaretPosition" && sig == "()I") hot_mid_get_caret_pos.store(id, std::memory_order_release);
        else if (name == "isAppStateActive" && sig == "()Z") hot_mid_is_app_state_active.store(id, std::memory_order_release);
        else if (name == "getNumCores" && sig == "()I") hot_mid_get_num_cores.store(id, std::memory_order_release);
        else if (name == "getTimeFromProcessStart" && (sig == "()J" || sig == "()I")) hot_mid_get_time_from_start.store(id, std::memory_order_release);
        else if (name == "getScreenWidth" && sig == "()I") hot_mid_get_screen_width.store(id, std::memory_order_release);
        else if (name == "getScreenHeight" && sig == "()I") hot_mid_get_screen_height.store(id, std::memory_order_release);
        else if (name == "checkIsCocosEnabled" && sig == "()Z") hot_mid_check_cocos_enabled.store(id, std::memory_order_release);
        else if (name == "isOnWifi" && sig == "()Z") hot_mid_is_on_wifi.store(id, std::memory_order_release);
        else if (name == "getUsedMemory" && (sig == "()J" || sig == "()I")) hot_mid_get_used_memory.store(id, std::memory_order_release);
        else if (name == "getPSSMemory" && (sig == "()J" || sig == "()I")) hot_mid_get_pss_memory.store(id, std::memory_order_release);
    }
    return id;
}

std::uint64_t FakeJvm::Impl::CreateStringLocked(const std::string& utf8) {
    const std::uint64_t str_cls = FindOrCreateClassLocked("java/lang/String");
    const std::size_t alloc_sz = utf8.size() + 1U;
    const GuestAddr buf = AllocGuestBufferLocked(alloc_sz, 8);
    if (buf != 0) {
        RetainGuestBufferLocked(buf, alloc_sz);
        if (!utf8.empty()) (void)arena.WriteBytes(buf, utf8.data(), utf8.size());
    }
    const std::uint64_t id = next_handle++;
    objects[id] = JniObjectRecord{
        .id = id, .kind = JniObjKind::String, .ref_kind = JniRefKind::Local,
        .class_id = str_cls, .ref_count = 1, .text = utf8, .guest_data = buf,
        .byte_length = utf8.size(), .guest_alloc_size = (buf != 0) ? alloc_sz : 0U,
        .element_count = static_cast<std::uint32_t>(utf8.size()), .element_size = 1,
    };
    TrackLocalRefLocked(id);
    return id;
}

std::uint64_t FakeJvm::Impl::CreateArrayLocked(JniObjKind kind, std::uint32_t count, std::uint32_t elem_size) {
    const std::uint64_t byte_len = static_cast<std::uint64_t>(count) * elem_size;
    const std::size_t alloc_sz = static_cast<std::size_t>(std::max<std::uint64_t>(byte_len, 16ULL));
    const GuestAddr buf = AllocGuestBufferLocked(alloc_sz, 16);
    if (buf == 0) return 0;
    RetainGuestBufferLocked(buf, alloc_sz);
    const std::uint64_t arr_cls = FindOrCreateClassLocked(kind == JniObjKind::ByteArray ? "[B" : "[Ljava/lang/Object;");
    const std::uint64_t id = next_handle++;
    objects[id] = JniObjectRecord{
        .id = id, .kind = kind, .ref_kind = JniRefKind::Local, .class_id = arr_cls, .ref_count = 1,
        .guest_data = buf, .byte_length = byte_len, .guest_alloc_size = alloc_sz,
        .element_count = count, .element_size = elem_size,
    };
    TrackLocalRefLocked(id);
    return id;
}

Result<void> FakeJvm::Initialize(const FakeJvmConfig& cfg) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->java_vm_ptr != 0) return Result<void>::Ok();
    impl_->cfg = cfg;
    impl_->input_mode.store(cfg.input_mode, std::memory_order_release);
    if (impl_->cfg.window_width == 0) impl_->cfg.window_width = 1280;
    if (impl_->cfg.window_height == 0) impl_->cfg.window_height = 720;
    impl_->atomic_window_width.store(impl_->cfg.window_width, std::memory_order_release);
    impl_->atomic_window_height.store(impl_->cfg.window_height, std::memory_order_release);
    impl_->atomic_cocos_enabled.store(impl_->cfg.cocos_enabled, std::memory_order_release);
    if (!impl_->cfg.device_profile.ValidateInvariants()) {
        impl_->cfg.device_profile = DeviceProfile::DeriveDeterministic(
            {}, impl_->cfg.window_width, impl_->cfg.window_height);
    }

    auto mem_res = impl_->arena.AllocateRegion(kPageSize16K, kPageSize16K, mem::Prot::RW);
    if (!mem_res) return Result<void>::Err(mem_res.error());

    const GuestAddr base = mem_res.value();
    std::uint8_t* ptr = impl_->arena.HostPtr(base);
    std::memset(ptr, 0, kPageSize16K);

    impl_->java_vm_ptr = base;
    const GuestAddr vm_vtable = base + 0x0010ULL;
    impl_->jni_env_ptr = base + 0x0100ULL;
    const GuestAddr env_vtable = base + 0x0110ULL;
    std::memcpy(ptr + 0x0000, &vm_vtable, 8);
    std::memcpy(ptr + 0x0100, &env_vtable, 8);

    auto write_env_ptr = [this](thunk::GuestCpuState& st) {
        st.x[0] = impl_->arena.WriteBytes(st.x[1], &impl_->jni_env_ptr, 8)
                      ? 0ULL : static_cast<std::uint64_t>(-1);
    };
    auto attach_thread = [this](thunk::GuestCpuState& st) {
        if (st.tpidr_el0 != 0) {
            std::lock_guard<std::mutex> lock(impl_->mu);
            impl_->tpidr_to_host_tid[st.tpidr_el0] = std::this_thread::get_id();
        }
        st.x[0] = impl_->arena.WriteBytes(st.x[1], &impl_->jni_env_ptr, 8)
                      ? 0ULL : static_cast<std::uint64_t>(-1);
    };
    const GuestAddr vm_get_env = impl_->thunks.Register("JNIInvokeInterface::GetEnv", "libjvm.fake", write_env_ptr, false);
    const GuestAddr vm_attach = impl_->thunks.Register("JNIInvokeInterface::AttachCurrentThread", "libjvm.fake", attach_thread, false);
    const GuestAddr vm_detach = impl_->thunks.Register("JNIInvokeInterface::DetachCurrentThread", "libjvm.fake",
                                                       [this](thunk::GuestCpuState& st) {
                                                           std::lock_guard<std::mutex> lock(impl_->mu);
                                                           impl_->CleanupThreadExitLocked(st.tpidr_el0);
                                                           st.x[0] = 0ULL;
                                                       }, false);
    const GuestAddr vm_noop = impl_->thunks.Register("JNIInvokeInterface::Noop", "libjvm.fake",
                                                     [](thunk::GuestCpuState& st) { st.x[0] = 0; }, false);
    for (std::size_t i = 0; i < kInvokeInterfaceSlots; ++i) {
        GuestAddr fn = vm_noop;
        if (i == 4 || i == 7) fn = vm_attach;
        else if (i == 5) fn = vm_detach;
        else if (i == 6) fn = vm_get_env;
        std::memcpy(ptr + 0x0010 + i * 8, &fn, 8);
    }
    impl_->PopulateEnvVtable(ptr + 0x0110);

    const auto& dp = impl_->cfg.device_profile;
    auto mk_gstr = [&](const std::string& s) {
        const std::uint64_t id = impl_->CreateStringLocked(s);
        if (auto it = impl_->objects.find(id); it != impl_->objects.end()) it->second.ref_kind = JniRefKind::Global;
        return id;
    };
    impl_->static_fields["SDK_INT"] = dp.sdk_int;
    impl_->static_fields["MODEL"] = mk_gstr(dp.model);
    impl_->static_fields["MANUFACTURER"] = mk_gstr(dp.manufacturer);
    impl_->static_fields["BRAND"] = mk_gstr(dp.brand);
    impl_->static_fields["DEVICE"] = mk_gstr(dp.device);
    impl_->static_fields["HARDWARE"] = mk_gstr(dp.hardware);
    impl_->static_fields["BOARD"] = mk_gstr(dp.board);
    impl_->static_fields["RELEASE"] = mk_gstr(dp.os_release);
    impl_->static_fields["FINGERPRINT"] = mk_gstr(dp.fingerprint);
    impl_->InitDefaultUnisdkPropsLocked();

    for (const char* cls : {"java/lang/Object", "java/lang/String", "com/mojang/minecraftpe/MainActivity",
                            "com/google/androidgamesdk/GameActivity", "org/fmod/FMOD",
                            "com/xbox/httpclient/HttpClientRequest"}) {
        (void)impl_->FindOrCreateClassLocked(cls);
    }
    log::Info("FakeJVM", "Initialized Guest JavaVM & JNIEnv vtables (233 JNI 1.6 slots)");
    return Result<void>::Ok();
}

std::uint64_t FakeJvm::FindOrCreateClass(const std::string& d) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->FindOrCreateClassLocked(d);
}

std::uint64_t FakeJvm::CreateString(const std::string& u) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->CreateStringLocked(u);
}

std::uint64_t FakeJvm::CreateObject(const std::string& c) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->CreateObjectLocked(c);
}

std::uint64_t FakeJvm::CreateMainActivity() {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->activity_handle == 0) {
        impl_->activity_handle = impl_->CreateObjectLocked("com/mojang/minecraftpe/MainActivity");
    }
    return impl_->activity_handle;
}

std::uint64_t FakeJvm::CreateAssetManager() {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->asset_manager_handle == 0) {
        impl_->asset_manager_handle = impl_->CreateObjectLocked("android/content/res/AssetManager");
    }
    return impl_->asset_manager_handle;
}

std::uint64_t FakeJvm::CreateSurface() {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->surface_handle == 0) {
        impl_->surface_handle = impl_->CreateObjectLocked("android/view/Surface");
    }
    return impl_->surface_handle;
}

std::uint64_t FakeJvm::CreateConfiguration() {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->CreateConfigurationLocked();
}
std::string FakeJvm::ReadStringHandle(std::uint64_t handle) const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    auto it = impl_->objects.find(handle);
    return (it != impl_->objects.end()) ? it->second.text : std::string{};
}
void FakeJvm::RecordNativeMethod(const std::string& class_name, const std::string& method_name,
                                 const std::string& signature, GuestAddr fn_ptr) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->registered_natives.push_back(RegisteredNativeMethod{class_name, method_name, signature, fn_ptr});
}
GuestAddr FakeJvm::FindRegisteredNative(std::string_view class_name, std::string_view method_name) const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    for (const auto& m : impl_->registered_natives) {
        if ((class_name.empty() || m.class_name == class_name) && m.method_name == method_name) return m.fn_ptr;
    }
    return 0;
}
std::vector<RegisteredNativeMethod> FakeJvm::registered_natives() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->registered_natives;
}

JniCallStats FakeJvm::stats() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    JniCallStats out = impl_->stats;
    out.method_invocations += impl_->fast_method_invocations.load(std::memory_order_relaxed);
    return out;
}

std::size_t FakeJvm::LiveObjectCount() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->objects.size();
}

std::size_t FakeJvm::ThreadStateCount() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->thread_states.size();
}

} // namespace nemc::jni
