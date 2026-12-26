// SPDX-License-Identifier: Apache-2.0
// Registers core Android JNI 1.6 JNINativeInterface vtable thunks for FakeJvm.
// Covers classes, refs, exceptions, method/field IDs, RegisterNatives, GetJavaVM, and buffers.
#include "jni/jvm/fake_jvm_internal.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>
#include <cstring>

namespace nemc::jni {

namespace {

void WriteSlot(std::uint8_t* vtable, std::size_t idx, GuestAddr fn) noexcept {
    if (idx < kJniNativeInterfaceSlots) {
        std::memcpy(vtable + idx * 8, &fn, 8);
    }
}

} // namespace

void FakeJvm::Impl::PopulateEnvVtable(std::uint8_t* vtable) {
    auto reg = [&](const char* name, thunk::ThunkHandler fn, bool uses_fp = false) -> GuestAddr {
        return thunks.Register(name, "libjvm.fake", std::move(fn), uses_fp);
    };

    const GuestAddr fn_default = reg("JNINativeInterface::Default", [](thunk::GuestCpuState& st) {
        st.x[0] = 0;
    });
    for (std::size_t i = 0; i < kJniNativeInterfaceSlots; ++i) {
        WriteSlot(vtable, i, fn_default);
    }

    // Slot 4: GetVersion
    WriteSlot(vtable, 4, reg("JNINativeInterface::GetVersion", [](thunk::GuestCpuState& st) {
        st.x[0] = kJniVersion16;
    }));

    // Slot 6: FindClass(env, name)
    WriteSlot(vtable, 6, reg("JNINativeInterface::FindClass", [this](thunk::GuestCpuState& st) {
        const std::string name = ReadGuestCString(st.x[1]);
        if (name.empty()) {
            st.x[0] = 0;
            return;
        }
        std::lock_guard<std::mutex> lock(mu);
        ++stats.find_class_calls;
        st.x[0] = FindOrCreateClassLocked(name);
    }));

    // Slots 13..18: Exceptions (lock-free fast path when no exceptions are active)
    WriteSlot(vtable, 13, reg("JNINativeInterface::Throw", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto& ex = CurrentThreadStateLocked().pending_exception;
        if (ex == 0) active_exceptions_count.fetch_add(1, std::memory_order_release);
        ex = st.x[1] != 0 ? st.x[1] : 1;
        st.x[0] = 0;
    }));
    WriteSlot(vtable, 14, reg("JNINativeInterface::ThrowNew", [this](thunk::GuestCpuState& st) {
        const std::string msg = ReadGuestCString(st.x[2]);
        log::Warn("FakeJVM", "ThrowNew: " + msg);
        std::lock_guard<std::mutex> lock(mu);
        auto& ex = CurrentThreadStateLocked().pending_exception;
        if (ex == 0) active_exceptions_count.fetch_add(1, std::memory_order_release);
        ex = CreateStringLocked(msg);
        st.x[0] = 0;
    }));
    WriteSlot(vtable, 15, reg("JNINativeInterface::ExceptionOccurred", [this](thunk::GuestCpuState& st) {
        if (active_exceptions_count.load(std::memory_order_acquire) == 0) { st.x[0] = 0; return; }
        std::lock_guard<std::mutex> lock(mu);
        st.x[0] = CurrentThreadStateLocked().pending_exception;
    }));
    WriteSlot(vtable, 17, reg("JNINativeInterface::ExceptionClear", [this](thunk::GuestCpuState&) {
        if (active_exceptions_count.load(std::memory_order_acquire) == 0) return;
        std::lock_guard<std::mutex> lock(mu);
        auto& ex = CurrentThreadStateLocked().pending_exception;
        if (ex != 0) {
            ex = 0;
            active_exceptions_count.fetch_sub(1, std::memory_order_release);
        }
    }));
    WriteSlot(vtable, 18, reg("JNINativeInterface::FatalError", [this](thunk::GuestCpuState& st) {
        log::Error("FakeJVM", "JNI FatalError: " + ReadGuestCString(st.x[1]));
    }));

    // Slots 19..26: Local frames and references (lock-free fast path for empty frames)
    WriteSlot(vtable, 19, reg("JNINativeInterface::PushLocalFrame", [this](thunk::GuestCpuState& st) {
        auto& tls = ThreadFastTls();
        if (tls.jvm_id == instance_id || tls.fast_frame_depth == 0) {
            tls.jvm_id = instance_id;
            if (tls.fast_frame_depth < 64U) ++tls.fast_frame_depth;
            st.x[0] = 0;
            return;
        }
        std::lock_guard<std::mutex> lock(mu);
        auto& frames = CurrentThreadStateLocked().local_frames;
        if (frames.size() < 64U) frames.emplace_back();
        st.x[0] = 0;
    }));
    WriteSlot(vtable, 20, reg("JNINativeInterface::PopLocalFrame", [this](thunk::GuestCpuState& st) {
        const std::uint64_t keep = st.x[1];
        auto& tls = ThreadFastTls();
        if (tls.jvm_id == instance_id && tls.fast_frame_depth > 0) {
            --tls.fast_frame_depth;
            st.x[0] = keep;
            return;
        }
        std::lock_guard<std::mutex> lock(mu);
        auto& frames = CurrentThreadStateLocked().local_frames;
        if (!frames.empty()) {
            auto frame = std::move(frames.back());
            frames.pop_back();
            for (const std::uint64_t h : frame) {
                if (h != keep) DeleteRefLocked(h);
            }
            if (keep != 0 && !frames.empty()) frames.back().push_back(keep);
        }
        st.x[0] = keep;
    }));
    WriteSlot(vtable, 21, reg("JNINativeInterface::NewGlobalRef", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        st.x[0] = CreateRefLocked(st.x[1], JniRefKind::Global);
    }));
    const GuestAddr fn_del_ref = reg("JNINativeInterface::DeleteRef", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        DeleteRefLocked(st.x[1]);
    });
    WriteSlot(vtable, 22, fn_del_ref);
    WriteSlot(vtable, 23, fn_del_ref);
    WriteSlot(vtable, 24, reg("JNINativeInterface::IsSameObject", [](thunk::GuestCpuState& st) {
        st.x[0] = (st.x[1] == st.x[2]) ? 1ULL : 0ULL;
    }));
    WriteSlot(vtable, 25, reg("JNINativeInterface::NewLocalRef", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        st.x[0] = CreateRefLocked(st.x[1], JniRefKind::Local);
    }));
    WriteSlot(vtable, 26, reg("JNINativeInterface::EnsureLocalCapacity", [](thunk::GuestCpuState& st) { st.x[0] = 0; }));

    // Slots 27..32: Object allocation, NewObject{,V,A}, GetObjectClass, IsInstanceOf
    WriteSlot(vtable, 27, reg("JNINativeInterface::AllocObject", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        const std::uint64_t id = next_handle++;
        const std::uint64_t cls = st.x[1] != 0 ? st.x[1] : FindOrCreateClassLocked("java/lang/Object");
        objects[id] = JniObjectRecord{.id = id, .kind = JniObjKind::Object, .ref_kind = JniRefKind::Local, .class_id = cls};
        TrackLocalRefLocked(id);
        st.x[0] = id;
    }));
    auto make_new_obj = [&](const char* sym, JniCallStyle style) {
        return reg(sym, [this, style](thunk::GuestCpuState& st) {
            std::lock_guard<std::mutex> lock(mu);
            st.x[0] = HandleNewObjectLocked(st.x[1], st.x[2], st, style);
        });
    };
    WriteSlot(vtable, 28, make_new_obj("JNINativeInterface::NewObject", JniCallStyle::Direct));
    WriteSlot(vtable, 29, make_new_obj("JNINativeInterface::NewObjectV", JniCallStyle::VaList));
    WriteSlot(vtable, 30, make_new_obj("JNINativeInterface::NewObjectA", JniCallStyle::Array));
    WriteSlot(vtable, 31, reg("JNINativeInterface::GetObjectClass", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end() && it->second.class_id != 0)
                      ? it->second.class_id
                      : FindOrCreateClassLocked("java/lang/Object");
    }));
    WriteSlot(vtable, 32, reg("JNINativeInterface::IsInstanceOf", [this](thunk::GuestCpuState& st) {
        if (st.x[1] == 0) { st.x[0] = 1; return; }
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end() && (it->second.class_id == st.x[2] || st.x[2] == 0)) ? 1ULL : 0ULL;
    }));

    // Slots 33, 94, 113, 144: MethodID and FieldID lookups
    auto make_member_lookup = [&](const char* sym, bool is_static, bool is_field) {
        return reg(sym, [this, is_static, is_field](thunk::GuestCpuState& st) {
            const std::string name = ReadGuestCString(st.x[2]);
            const std::string sig = ReadGuestCString(st.x[3]);
            std::lock_guard<std::mutex> lock(mu);
            if (is_field) ++stats.field_id_lookups;
            else ++stats.method_id_lookups;
            st.x[0] = LookupOrCreateMemberLocked(st.x[1], name, sig, is_static, is_field);
        });
    };
    WriteSlot(vtable, 33,  make_member_lookup("JNINativeInterface::GetMethodID", false, false));
    WriteSlot(vtable, 94,  make_member_lookup("JNINativeInterface::GetFieldID", false, true));
    WriteSlot(vtable, 113, make_member_lookup("JNINativeInterface::GetStaticMethodID", true, false));
    WriteSlot(vtable, 144, make_member_lookup("JNINativeInterface::GetStaticFieldID", true, true));

    // Delegate field accessors (95..112, 145..162) and Call*Method* (34..93, 114..143)
    PopulateEnvFieldAndCallSlots(vtable);

    // Delegate UTF-8/UTF-16 string & array slots (163..214, 220..223)
    PopulateEnvStringAndArraySlots(vtable);

    // Slots 215..219: RegisterNatives, UnregisterNatives, GetJavaVM
    WriteSlot(vtable, 215, reg("JNINativeInterface::RegisterNatives", [this](thunk::GuestCpuState& st) {
        const std::uint64_t cls_id = st.x[1];
        const GuestAddr methods_va = st.x[2];
        const auto count = static_cast<std::int32_t>(st.x[3]);
        if (count < 0 || count > 4096) {
            st.x[0] = static_cast<std::uint64_t>(-1);
            return;
        }
        const std::uint64_t bytes = static_cast<std::uint64_t>(count) * 24ULL;
        if (count > 0 && !arena.Contains(methods_va, bytes)) {
            st.x[0] = static_cast<std::uint64_t>(-1);
            return;
        }
        std::lock_guard<std::mutex> lock(mu);
        ++stats.register_natives_calls;
        const auto cls_it = class_names_by_id.find(cls_id);
        const std::string cls_name = (cls_it != class_names_by_id.end()) ? cls_it->second : "<unknown>";
        const std::uint8_t* base_m = (count > 0) ? arena.HostPtr(methods_va) : nullptr;
        for (std::int32_t i = 0; i < count; ++i) {
            GuestAddr name_va = 0, sig_va = 0, fn_va = 0;
            std::memcpy(&name_va, base_m + static_cast<std::size_t>(i) * 24 + 0, 8);
            std::memcpy(&sig_va,  base_m + static_cast<std::size_t>(i) * 24 + 8, 8);
            std::memcpy(&fn_va,   base_m + static_cast<std::size_t>(i) * 24 + 16, 8);
            registered_natives.push_back(RegisteredNativeMethod{
                .class_name = cls_name,
                .method_name = ReadGuestCString(name_va),
                .signature = ReadGuestCString(sig_va),
                .fn_ptr = fn_va,
            });
        }
        st.x[0] = 0;
    }));
    WriteSlot(vtable, 216, reg("JNINativeInterface::UnregisterNatives", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        if (auto it = class_names_by_id.find(st.x[1]); it != class_names_by_id.end()) {
            const std::string& cls_name = it->second;
            registered_natives.erase(
                std::remove_if(registered_natives.begin(), registered_natives.end(),
                               [&](const RegisteredNativeMethod& m) { return m.class_name == cls_name; }),
                registered_natives.end());
        }
        st.x[0] = 0;
    }));
    WriteSlot(vtable, 219, reg("JNINativeInterface::GetJavaVM", [this](thunk::GuestCpuState& st) {
        if (arena.Contains(st.x[1], 8)) {
            std::memcpy(arena.HostPtr(st.x[1]), &java_vm_ptr, 8);
            st.x[0] = 0;
        } else {
            st.x[0] = static_cast<std::uint64_t>(-1);
        }
    }));

    // Slots 226..232: WeakGlobalRef, ExceptionCheck, DirectByteBuffer, GetObjectRefType
    WriteSlot(vtable, 226, reg("JNINativeInterface::NewWeakGlobalRef", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        st.x[0] = CreateRefLocked(st.x[1], JniRefKind::WeakGlobal);
    }));
    WriteSlot(vtable, 227, fn_del_ref);
    WriteSlot(vtable, 228, reg("JNINativeInterface::ExceptionCheck", [this](thunk::GuestCpuState& st) {
        if (active_exceptions_count.load(std::memory_order_acquire) == 0) { st.x[0] = 0; return; }
        std::lock_guard<std::mutex> lock(mu);
        st.x[0] = (CurrentThreadStateLocked().pending_exception != 0) ? 1ULL : 0ULL;
    }));
    WriteSlot(vtable, 229, reg("JNINativeInterface::NewDirectByteBuffer", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        const std::uint64_t id = next_handle++;
        objects[id] = JniObjectRecord{
            .id = id, .kind = JniObjKind::DirectBuffer, .ref_kind = JniRefKind::Local,
            .class_id = FindOrCreateClassLocked("java/nio/DirectByteBuffer"),
            .guest_data = st.x[1], .byte_length = st.x[2],
        };
        TrackLocalRefLocked(id);
        st.x[0] = id;
    }));
    WriteSlot(vtable, 230, reg("JNINativeInterface::GetDirectBufferAddress", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end() && it->second.kind == JniObjKind::DirectBuffer) ? it->second.guest_data : 0ULL;
    }));
    WriteSlot(vtable, 231, reg("JNINativeInterface::GetDirectBufferCapacity", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end() && it->second.kind == JniObjKind::DirectBuffer)
                      ? it->second.byte_length : static_cast<std::uint64_t>(-1);
    }));
    WriteSlot(vtable, 232, reg("JNINativeInterface::GetObjectRefType", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end()) ? static_cast<std::uint64_t>(it->second.ref_kind) : 0ULL;
    }));
}

} // namespace nemc::jni
