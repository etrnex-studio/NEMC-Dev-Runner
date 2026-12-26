// SPDX-License-Identifier: Apache-2.0
// Registers Android JNI 1.6 string and primitive/object array vtable slots for FakeJvm.
// Keeps all Guest memory copies bounds-checked via FastmemArena::Contains.
#include "jni/jvm/fake_jvm_internal.hpp"
#include "nemc/common/utf_codec.hpp"

#include <array>
#include <cstring>
#include <string>
#include <string_view>

namespace nemc::jni {

namespace {

void WriteSlot(std::uint8_t* vtable, std::size_t idx, GuestAddr fn) noexcept {
    if (idx < kJniNativeInterfaceSlots) {
        std::memcpy(vtable + idx * 8, &fn, 8);
    }
}

void WriteIsCopyFlag(mem::FastmemArena& arena, GuestAddr ptr, std::uint8_t val) noexcept {
    if (ptr != 0 && arena.Contains(ptr, 1)) {
        *arena.HostPtr(ptr) = val;
    }
}

} // namespace

void FakeJvm::Impl::PopulateEnvStringAndArraySlots(std::uint8_t* vtable) {
    auto reg = [&](const char* name, thunk::ThunkHandler fn) -> GuestAddr {
        return thunks.Register(name, "libjvm.fake", std::move(fn));
    };

    // Slots 163..166, 220: UTF-16 Strings (full BMP + CJK + surrogate pairs via L0 utf_codec)
    WriteSlot(vtable, 163, reg("JNINativeInterface::NewString", [this](thunk::GuestCpuState& st) {
        const auto len = static_cast<std::int32_t>(st.x[2]);
        if (len < 0 || len > 65536) { st.x[0] = 0; return; }
        std::u16string u16(static_cast<std::size_t>(len), u'\0');
        if (len > 0 && !arena.ReadBytes(st.x[1], u16.data(), static_cast<std::size_t>(len) * 2U)) {
            st.x[0] = 0;
            return;
        }
        const std::string utf8 = Utf16ToUtf8(u16);
        std::lock_guard<std::mutex> lock(mu);
        st.x[0] = CreateStringLocked(utf8);
    }));
    WriteSlot(vtable, 164, reg("JNINativeInterface::GetStringLength", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        if (it == objects.end() || it->second.kind != JniObjKind::String) { st.x[0] = 0ULL; return; }
        st.x[0] = (it->second.utf16_data != 0) ? it->second.utf16_len
                                               : static_cast<std::uint64_t>(Utf8ToUtf16(it->second.text).size());
    }));
    WriteSlot(vtable, 165, reg("JNINativeInterface::GetStringChars", [this](thunk::GuestCpuState& st) {
        WriteIsCopyFlag(arena, st.x[2], 0);
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        if (it == objects.end() || it->second.kind != JniObjKind::String) { st.x[0] = 0; return; }
        if (it->second.utf16_data == 0) {
            const std::u16string u16 = Utf8ToUtf16(it->second.text);
            const std::size_t alloc_sz = (u16.size() + 1U) * 2U;
            const GuestAddr buf = AllocGuestBufferLocked(alloc_sz, 4);
            if (buf != 0) {
                RetainGuestBufferLocked(buf, alloc_sz);
                if (!u16.empty()) (void)arena.WriteBytes(buf, u16.data(), u16.size() * 2U);
                it->second.utf16_data = buf;
                it->second.utf16_len = static_cast<std::uint32_t>(u16.size());
                it->second.utf16_alloc_size = alloc_sz;
            }
        }
        st.x[0] = it->second.utf16_data;
    }));
    WriteSlot(vtable, 166, reg("JNINativeInterface::ReleaseStringChars", [](thunk::GuestCpuState&) {}));
    WriteSlot(vtable, 220, reg("JNINativeInterface::GetStringRegion", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        if (it == objects.end() || it->second.kind != JniObjKind::String) return;
        const std::u16string u16 = Utf8ToUtf16(it->second.text);
        const std::size_t start = static_cast<std::size_t>(st.x[2]);
        const std::size_t len = static_cast<std::size_t>(st.x[3]);
        if (start > u16.size() || len > u16.size() - start) return;
        if (len > 0) (void)arena.WriteBytes(st.x[4], u16.data() + start, len * 2U);
    }));

    // Slots 167..170, 221: UTF-8 Strings
    WriteSlot(vtable, 167, reg("JNINativeInterface::NewStringUTF", [this](thunk::GuestCpuState& st) {
        const std::string utf8 = ReadGuestCString(st.x[1], 65536);
        std::lock_guard<std::mutex> lock(mu);
        st.x[0] = CreateStringLocked(utf8);
    }));
    WriteSlot(vtable, 168, reg("JNINativeInterface::GetStringUTFLength", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end() && it->second.kind == JniObjKind::String) ? it->second.byte_length : 0ULL;
    }));
    WriteSlot(vtable, 169, reg("JNINativeInterface::GetStringUTFChars", [this](thunk::GuestCpuState& st) {
        WriteIsCopyFlag(arena, st.x[2], 0);
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end() && it->second.kind == JniObjKind::String) ? it->second.guest_data : 0ULL;
    }));
    WriteSlot(vtable, 170, reg("JNINativeInterface::ReleaseStringUTFChars", [](thunk::GuestCpuState&) {}));
    WriteSlot(vtable, 221, reg("JNINativeInterface::GetStringUTFRegion", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        if (it == objects.end() || it->second.kind != JniObjKind::String) return;
        const std::u16string u16 = Utf8ToUtf16(it->second.text);
        const std::size_t start = static_cast<std::size_t>(st.x[2]);
        const std::size_t len = static_cast<std::size_t>(st.x[3]);
        const GuestAddr dst = st.x[4];
        if (start > u16.size() || len > u16.size() - start) return;
        const std::string slice = Utf16ToUtf8(std::u16string_view(u16).substr(start, len));
        if (arena.Contains(dst, slice.size() + 1U)) {
            if (!slice.empty()) std::memcpy(arena.HostPtr(dst), slice.data(), slice.size());
            *arena.HostPtr(dst + slice.size()) = 0;
        }
    }));

    // Slots 171..214, 222..223: Arrays (ByteArray + primitive/object arrays)
    WriteSlot(vtable, 171, reg("JNINativeInterface::GetArrayLength", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end()) ? it->second.element_count : 0ULL;
    }));
    WriteSlot(vtable, 172, reg("JNINativeInterface::NewObjectArray", [this](thunk::GuestCpuState& st) {
        const auto len = static_cast<std::int32_t>(st.x[1]);
        if (len < 0) { st.x[0] = 0; return; }
        std::lock_guard<std::mutex> lock(mu);
        st.x[0] = CreateArrayLocked(JniObjKind::PrimitiveArray, static_cast<std::uint32_t>(len), 8);
    }));
    WriteSlot(vtable, 173, reg("JNINativeInterface::GetObjectArrayElement", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        const auto idx = static_cast<std::int32_t>(st.x[2]);
        if (it == objects.end() || idx < 0 || static_cast<std::uint32_t>(idx) >= it->second.element_count) {
            st.x[0] = 0;
            return;
        }
        std::uint64_t elem = 0;
        (void)arena.ReadBytes(it->second.guest_data + static_cast<std::uint64_t>(idx) * 8ULL, &elem, 8);
        st.x[0] = elem;
    }));
    WriteSlot(vtable, 174, reg("JNINativeInterface::SetObjectArrayElement", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        const auto idx = static_cast<std::int32_t>(st.x[2]);
        if (it == objects.end() || idx < 0 || static_cast<std::uint32_t>(idx) >= it->second.element_count) return;
        const std::uint64_t elem = st.x[3];
        (void)arena.WriteBytes(it->second.guest_data + static_cast<std::uint64_t>(idx) * 8ULL, &elem, 8);
    }));

    constexpr std::array<std::uint32_t, 8> kPrimElemSizes = {1, 1, 2, 2, 4, 8, 4, 8};
    for (std::size_t k = 0; k < kPrimElemSizes.size(); ++k) {
        const std::uint32_t elem_sz = kPrimElemSizes[k];
        const JniObjKind kind = (k == 1) ? JniObjKind::ByteArray : JniObjKind::PrimitiveArray;
        const std::string nm = "JNINativeInterface::NewPrimArray_" + std::to_string(k);
        WriteSlot(vtable, 175 + k, reg(nm.c_str(), [this, kind, elem_sz](thunk::GuestCpuState& st) {
            const auto len = static_cast<std::int32_t>(st.x[1]);
            if (len < 0 || len > 64 * 1024 * 1024) { st.x[0] = 0; return; }
            std::lock_guard<std::mutex> lock(mu);
            st.x[0] = CreateArrayLocked(kind, static_cast<std::uint32_t>(len), elem_sz);
        }));
    }

    const GuestAddr fn_get_arr_elems = reg("JNINativeInterface::GetArrayElements", [this](thunk::GuestCpuState& st) {
        WriteIsCopyFlag(arena, st.x[2], 0);
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        st.x[0] = (it != objects.end()) ? it->second.guest_data : 0ULL;
    });
    const GuestAddr fn_rel_arr_elems = reg("JNINativeInterface::ReleaseArrayElements", [](thunk::GuestCpuState&) {});
    for (std::size_t s = 183; s <= 190; ++s) WriteSlot(vtable, s, fn_get_arr_elems);
    for (std::size_t s = 191; s <= 198; ++s) WriteSlot(vtable, s, fn_rel_arr_elems);
    WriteSlot(vtable, 222, fn_get_arr_elems);
    WriteSlot(vtable, 223, fn_rel_arr_elems);

    const GuestAddr fn_get_region = reg("JNINativeInterface::GetArrayRegion", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        if (it == objects.end() || it->second.guest_data == 0) return;
        const auto start = static_cast<std::int32_t>(st.x[2]);
        const auto len = static_cast<std::int32_t>(st.x[3]);
        if (start < 0 || len <= 0) return;
        const std::uint64_t byte_off = static_cast<std::uint64_t>(start) * it->second.element_size;
        const std::uint64_t byte_len = static_cast<std::uint64_t>(len) * it->second.element_size;
        if (byte_off <= it->second.byte_length && byte_len <= it->second.byte_length - byte_off &&
            arena.Contains(st.x[4], byte_len)) {
            std::memcpy(arena.HostPtr(st.x[4]), arena.HostPtr(it->second.guest_data + byte_off),
                        static_cast<std::size_t>(byte_len));
        }
    });
    const GuestAddr fn_set_region = reg("JNINativeInterface::SetArrayRegion", [this](thunk::GuestCpuState& st) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = objects.find(st.x[1]);
        if (it == objects.end() || it->second.guest_data == 0) return;
        const auto start = static_cast<std::int32_t>(st.x[2]);
        const auto len = static_cast<std::int32_t>(st.x[3]);
        if (start < 0 || len <= 0) return;
        const std::uint64_t byte_off = static_cast<std::uint64_t>(start) * it->second.element_size;
        const std::uint64_t byte_len = static_cast<std::uint64_t>(len) * it->second.element_size;
        if (byte_off <= it->second.byte_length && byte_len <= it->second.byte_length - byte_off &&
            arena.Contains(st.x[4], byte_len)) {
            std::memcpy(arena.HostPtr(it->second.guest_data + byte_off), arena.HostPtr(st.x[4]),
                        static_cast<std::size_t>(byte_len));
        }
    });
    for (std::size_t s = 199; s <= 206; ++s) WriteSlot(vtable, s, fn_get_region);
    for (std::size_t s = 207; s <= 214; ++s) WriteSlot(vtable, s, fn_set_region);
}

} // namespace nemc::jni
