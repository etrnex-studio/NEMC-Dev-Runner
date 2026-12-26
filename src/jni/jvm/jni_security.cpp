// SPDX-License-Identifier: Apache-2.0
// Implements JNI argument readers (Direct/va_list/jvalue*), Arrays.copyOfRange, and security APIs.
// Delegates ASN.1 DER RSA parsing and CNG signature verification to jni_rsa_verify.hpp.
#include "jni/jvm/fake_jvm_internal.hpp"
#include "jni/jvm/jni_rsa_verify.hpp"
#include "nemc/common/log.hpp"

#include <algorithm>

namespace nemc::jni {

std::vector<std::uint64_t> FakeJvm::Impl::ReadJniArgsLocked(const thunk::GuestCpuState& st,
                                                            JniCallStyle style,
                                                            std::size_t first_reg,
                                                            std::size_t count) const {
    std::vector<std::uint64_t> args(count, 0ULL);
    if (count == 0) return args;
    if (style == JniCallStyle::Direct) {
        for (std::size_t i = 0; i < count; ++i) {
            const std::size_t reg = first_reg + i;
            if (reg < 8) {
                args[i] = st.x[reg];
            } else {
                const GuestAddr slot = st.sp + static_cast<std::uint64_t>(reg - 8) * 8ULL;
                (void)arena.ReadBytes(slot, &args[i], 8);
            }
        }
        return args;
    }
    const GuestAddr arg_ptr = (first_reg < 8) ? st.x[first_reg] : 0ULL;
    if (arg_ptr == 0) return args;
    if (style == JniCallStyle::Array) {
        for (std::size_t i = 0; i < count; ++i) {
            (void)arena.ReadBytes(arg_ptr + static_cast<std::uint64_t>(i) * 8ULL, &args[i], 8);
        }
        return args;
    }
    // AAPCS64 va_list: { void* stack; void* gr_top; void* vr_top; int32_t gr_offs; int32_t vr_offs; }
    GuestAddr va_stack = 0, gr_top = 0;
    std::int32_t gr_offs = 0;
    if (!arena.ReadBytes(arg_ptr + 0, &va_stack, 8) ||
        !arena.ReadBytes(arg_ptr + 8, &gr_top, 8) ||
        !arena.ReadBytes(arg_ptr + 24, &gr_offs, 4)) {
        return args;
    }
    for (std::size_t i = 0; i < count; ++i) {
        if (gr_offs < 0 && gr_offs >= -64) {
            const GuestAddr slot = static_cast<GuestAddr>(static_cast<std::int64_t>(gr_top) + gr_offs);
            (void)arena.ReadBytes(slot, &args[i], 8);
            gr_offs += 8;
        } else if (va_stack != 0) {
            (void)arena.ReadBytes(va_stack, &args[i], 8);
            va_stack += 8;
        }
    }
    return args;
}

bool FakeJvm::Impl::ReadByteArrayLocked(std::uint64_t handle, std::vector<std::uint8_t>& out) const {
    auto it = objects.find(handle);
    if (it == objects.end() || it->second.kind != JniObjKind::ByteArray) return false;
    const std::size_t n = static_cast<std::size_t>(it->second.byte_length);
    out.resize(n);
    if (n > 0 && !arena.ReadBytes(it->second.guest_data, out.data(), n)) {
        out.clear();
        return false;
    }
    return true;
}

std::uint64_t FakeJvm::Impl::HandleNewObjectLocked(std::uint64_t cls_id,
                                                   std::uint64_t /*mid*/,
                                                   const thunk::GuestCpuState& st,
                                                   JniCallStyle style) {
    const std::uint64_t id = next_handle++;
    const std::uint64_t cls = cls_id != 0 ? cls_id : FindOrCreateClassLocked("java/lang/Object");
    JniObjectRecord rec{.id = id, .kind = JniObjKind::Object, .ref_kind = JniRefKind::Local, .class_id = cls};
    if (auto cit = class_names_by_id.find(cls);
        cit != class_names_by_id.end() && cit->second == "java/security/spec/X509EncodedKeySpec") {
        const auto args = ReadJniArgsLocked(st, style, 3, 1);
        (void)ReadByteArrayLocked(args[0], rec.bytes_payload);
    }
    objects[id] = std::move(rec);
    TrackLocalRefLocked(id);
    return id;
}

bool FakeJvm::Impl::TryHandleSecurityObjectCallLocked(std::uint64_t /*receiver_id*/,
                                                      const JniMemberRecord& m,
                                                      const thunk::GuestCpuState& st,
                                                      JniCallStyle style,
                                                      std::size_t first_reg,
                                                      std::uint64_t& out_obj) {
    if (m.name == "copyOfRange" && m.sig == "([BII)[B") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 3);
        std::vector<std::uint8_t> src;
        const auto from = static_cast<std::int32_t>(args[1]);
        const auto to = static_cast<std::int32_t>(args[2]);
        if (!ReadByteArrayLocked(args[0], src) || from < 0 || to < from ||
            static_cast<std::size_t>(from) > src.size()) {
            out_obj = 0;
            return true;
        }
        const std::uint32_t out_len = static_cast<std::uint32_t>(to - from);
        const std::uint64_t arr = CreateArrayLocked(JniObjKind::ByteArray, out_len, 1);
        const std::size_t copy_n = std::min<std::size_t>(out_len, src.size() - static_cast<std::size_t>(from));
        if (arr != 0 && copy_n > 0) {
            (void)arena.WriteBytes(objects[arr].guest_data, src.data() + from, copy_n);
        }
        out_obj = arr;
        return true;
    }
    if (m.name == "decode" && m.sig == "(Ljava/lang/String;I)[B") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        out_obj = DecodeBase64ToByteArrayLocked(ExtractFirstStringArgLocked(args[0]));
        return true;
    }
    if (m.name == "getInstance" && m.sig == "(Ljava/lang/String;)Ljava/security/KeyFactory;") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        const std::uint64_t obj = CreateObjectLocked("java/security/KeyFactory", {}, JniRefKind::Local);
        objects[obj].algorithm = ExtractFirstStringArgLocked(args[0]);
        out_obj = obj;
        return true;
    }
    if (m.name == "generatePublic" && m.sig == "(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        auto sit = objects.find(args[0]);
        detail::RsaPublicKeyDer parsed{};
        if (sit == objects.end() || !detail::ParseX509RsaPublicKey(sit->second.bytes_payload, parsed)) {
            out_obj = 0;
            return true;
        }
        const std::uint64_t pk = CreateObjectLocked("java/security/PublicKey", {}, JniRefKind::Local);
        objects[pk].bytes_payload = sit->second.bytes_payload;
        objects[pk].algorithm = "RSA";
        out_obj = pk;
        return true;
    }
    if (m.name == "getInstance" && m.sig == "(Ljava/lang/String;)Ljava/security/Signature;") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        const std::uint64_t obj = CreateObjectLocked("java/security/Signature", {}, JniRefKind::Local);
        objects[obj].algorithm = ExtractFirstStringArgLocked(args[0]);
        out_obj = obj;
        return true;
    }
    return false;
}

bool FakeJvm::Impl::TryHandleSecurityPrimCallLocked(std::uint64_t receiver_id,
                                                    const JniMemberRecord& m,
                                                    const thunk::GuestCpuState& st,
                                                    JniCallStyle style,
                                                    std::size_t first_reg,
                                                    std::uint64_t& out_val) {
    auto oit = objects.find(receiver_id);
    if (oit == objects.end()) return false;
    auto cit = class_names_by_id.find(oit->second.class_id);
    if (cit == class_names_by_id.end() || cit->second != "java/security/Signature") return false;

    if (m.name == "initVerify" && m.sig == "(Ljava/security/PublicKey;)V") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        oit->second.linked_handle = args[0];
        oit->second.bytes_payload.clear();
        out_val = 0;
        return true;
    }
    if (m.name == "update" && m.sig == "([B)V") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        std::vector<std::uint8_t> chunk;
        if (ReadByteArrayLocked(args[0], chunk)) {
            oit->second.bytes_payload.insert(oit->second.bytes_payload.end(), chunk.begin(), chunk.end());
        }
        out_val = 0;
        return true;
    }
    if (m.name == "update" && m.sig == "([BII)V") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 3);
        std::vector<std::uint8_t> chunk;
        const auto off = static_cast<std::int32_t>(args[1]);
        const auto len = static_cast<std::int32_t>(args[2]);
        if (ReadByteArrayLocked(args[0], chunk) && off >= 0 && len > 0 &&
            static_cast<std::size_t>(off) + static_cast<std::size_t>(len) <= chunk.size()) {
            oit->second.bytes_payload.insert(oit->second.bytes_payload.end(),
                                             chunk.begin() + off, chunk.begin() + off + len);
        }
        out_val = 0;
        return true;
    }
    if (m.name == "update" && m.sig == "(B)V") {
        const auto args = ReadJniArgsLocked(st, style, first_reg, 1);
        oit->second.bytes_payload.push_back(static_cast<std::uint8_t>(args[0] & 0xFFU));
        out_val = 0;
        return true;
    }
    if (m.name == "verify" && (m.sig == "([B)Z" || m.sig == "([BII)Z")) {
        const bool sliced = (m.sig == "([BII)Z");
        const auto args = ReadJniArgsLocked(st, style, first_reg, sliced ? 3 : 1);
        std::vector<std::uint8_t> sig_bytes;
        bool sig_ok = ReadByteArrayLocked(args[0], sig_bytes);
        if (sig_ok && sliced) {
            const auto off = static_cast<std::int32_t>(args[1]);
            const auto len = static_cast<std::int32_t>(args[2]);
            if (off < 0 || len <= 0 ||
                static_cast<std::size_t>(off) + static_cast<std::size_t>(len) > sig_bytes.size()) {
                sig_ok = false;
            } else {
                sig_bytes.assign(sig_bytes.begin() + off, sig_bytes.begin() + off + len);
            }
        }
        bool verified = false;
        if (sig_ok) {
            if (auto pit = objects.find(oit->second.linked_handle); pit != objects.end()) {
                verified = detail::VerifyRsaPkcs1Signature(
                    oit->second.algorithm, pit->second.bytes_payload, oit->second.bytes_payload, sig_bytes);
            }
        }
        log::Debug("FakeJVM", "Signature.verify(" + oit->second.algorithm + ", msg=" +
                              std::to_string(oit->second.bytes_payload.size()) + "B, sig=" +
                              std::to_string(sig_bytes.size()) + "B) -> " + (verified ? "VALID" : "INVALID"));
        out_val = verified ? 1ULL : 0ULL;
        return true;
    }
    return false;
}

} // namespace nemc::jni
