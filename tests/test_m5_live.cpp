// SPDX-License-Identifier: Apache-2.0
// Milestone-5 tests: cross-thread EGL, bgfx/GLES3 thunks, genuine RSA JNI verify, and regressions.
// Uses ephemeral in-memory keys/fixtures and tests both valid and tampered RSA signatures.
#include "test_harness.hpp"
#include "nemc/common/input_event.hpp"
#include "nemc/jni/fake_jvm.hpp"
#include "nemc/jni/main_activity_bridge.hpp"
#include "nemc/mem/fastmem_arena.hpp"
#include "nemc/thunk/android_ndk_shim.hpp"
#include "nemc/thunk/bionic_shim.hpp"
#include "nemc/thunk/graphics_backend.hpp"
#include "nemc/thunk/thunk_table.hpp"

#include <array>
#include <atomic>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#endif

namespace {

nemc::thunk::GuestCpuState CallThunk(nemc::mem::FastmemArena& arena,
                                     nemc::thunk::ThunkTable& thunks,
                                     const char* sym,
                                     std::uint64_t x0 = 0, std::uint64_t x1 = 0,
                                     std::uint64_t x2 = 0, std::uint64_t x3 = 0,
                                     std::uint64_t x4 = 0, std::uint64_t x5 = 0,
                                     std::uint64_t x6 = 0, std::uint64_t x7 = 0,
                                     nemc::GuestAddr sp = 0) {
    (void)arena;
    const auto id = thunks.FindThunkId(sym);
    EXPECT(id != 0);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = x0; st.x[1] = x1; st.x[2] = x2; st.x[3] = x3;
    st.x[4] = x4; st.x[5] = x5; st.x[6] = x6; st.x[7] = x7;
    st.sp = sp;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

nemc::thunk::GuestCpuState CallJni(nemc::mem::FastmemArena& arena,
                                   nemc::thunk::ThunkTable& thunks,
                                   nemc::GuestAddr env, std::size_t slot,
                                   std::uint64_t a1 = 0, std::uint64_t a2 = 0,
                                   std::uint64_t a3 = 0, std::uint64_t a4 = 0,
                                   std::uint64_t a5 = 0) {
    nemc::GuestAddr vtable = 0, fn = 0;
    EXPECT(arena.ReadBytes(env, &vtable, 8));
    EXPECT(arena.ReadBytes(vtable + slot * 8ULL, &fn, 8));
    std::uint32_t insn = 0;
    EXPECT(arena.ReadBytes(fn, &insn, 4));
    const auto id = DecodeStubThunkId(insn);
    nemc::thunk::GuestCpuState st{};
    st.x[0] = env; st.x[1] = a1; st.x[2] = a2; st.x[3] = a3; st.x[4] = a4; st.x[5] = a5;
    EXPECT(thunks.Dispatch(id, st));
    return st;
}

#ifdef _WIN32
std::vector<std::uint8_t> DerLen(std::size_t n) {
    if (n < 0x80) return {static_cast<std::uint8_t>(n)};
    if (n < 0x100) return {0x81, static_cast<std::uint8_t>(n)};
    return {0x82, static_cast<std::uint8_t>((n >> 8) & 0xFF), static_cast<std::uint8_t>(n & 0xFF)};
}

std::vector<std::uint8_t> DerWrap(std::uint8_t tag, const std::vector<std::uint8_t>& body) {
    std::vector<std::uint8_t> out = {tag};
    const auto len = DerLen(body.size());
    out.insert(out.end(), len.begin(), len.end());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::vector<std::uint8_t> DerInt(const std::uint8_t* p, std::size_t n) {
    std::vector<std::uint8_t> v;
    if (n > 0 && (p[0] & 0x80U) != 0U) v.push_back(0x00);
    v.insert(v.end(), p, p + n);
    return DerWrap(0x02, v);
}

bool CreateEphemeralRsaTestVector(const std::vector<std::uint8_t>& msg,
                                  std::vector<std::uint8_t>& out_spki_der,
                                  std::vector<std::uint8_t>& out_sig) {
    BCRYPT_ALG_HANDLE h_rsa = nullptr, h_sha = nullptr;
    BCRYPT_KEY_HANDLE h_key = nullptr;
    BCRYPT_HASH_HANDLE h_hash = nullptr;
    struct Guard {
        BCRYPT_ALG_HANDLE& r; BCRYPT_ALG_HANDLE& s; BCRYPT_KEY_HANDLE& k; BCRYPT_HASH_HANDLE& h;
        ~Guard() {
            if (h) ::BCryptDestroyHash(h);
            if (k) ::BCryptDestroyKey(k);
            if (s) ::BCryptCloseAlgorithmProvider(s, 0);
            if (r) ::BCryptCloseAlgorithmProvider(r, 0);
        }
    } g{h_rsa, h_sha, h_key, h_hash};

    if (::BCryptOpenAlgorithmProvider(&h_rsa, BCRYPT_RSA_ALGORITHM, nullptr, 0) != 0) return false;
    if (::BCryptGenerateKeyPair(h_rsa, &h_key, 1024, 0) != 0) return false;
    if (::BCryptFinalizeKeyPair(h_key, 0) != 0) return false;

    ULONG pub_sz = 0;
    if (::BCryptExportKey(h_key, nullptr, BCRYPT_RSAPUBLIC_BLOB, nullptr, 0, &pub_sz, 0) != 0) return false;
    std::vector<std::uint8_t> blob(pub_sz);
    if (::BCryptExportKey(h_key, nullptr, BCRYPT_RSAPUBLIC_BLOB, blob.data(), pub_sz, &pub_sz, 0) != 0) return false;
    const auto* hdr = reinterpret_cast<const BCRYPT_RSAKEY_BLOB*>(blob.data());
    const std::uint8_t* exp_p = blob.data() + sizeof(BCRYPT_RSAKEY_BLOB);
    const std::uint8_t* mod_p = exp_p + hdr->cbPublicExp;

    std::vector<std::uint8_t> rsa_seq_body = DerInt(mod_p, hdr->cbModulus);
    const auto exp_der = DerInt(exp_p, hdr->cbPublicExp);
    rsa_seq_body.insert(rsa_seq_body.end(), exp_der.begin(), exp_der.end());
    std::vector<std::uint8_t> bit_body = {0x00};
    const auto rsa_seq = DerWrap(0x30, rsa_seq_body);
    bit_body.insert(bit_body.end(), rsa_seq.begin(), rsa_seq.end());
    const std::vector<std::uint8_t> alg_id = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};
    std::vector<std::uint8_t> spki_body = alg_id;
    const auto bit_str = DerWrap(0x03, bit_body);
    spki_body.insert(spki_body.end(), bit_str.begin(), bit_str.end());
    out_spki_der = DerWrap(0x30, spki_body);

    if (::BCryptOpenAlgorithmProvider(&h_sha, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    if (::BCryptCreateHash(h_sha, &h_hash, nullptr, 0, nullptr, 0, 0) != 0) return false;
    if (::BCryptHashData(h_hash, const_cast<PUCHAR>(msg.data()), static_cast<ULONG>(msg.size()), 0) != 0) return false;
    std::uint8_t digest[32]{};
    if (::BCryptFinishHash(h_hash, digest, sizeof(digest), 0) != 0) return false;

    BCRYPT_PKCS1_PADDING_INFO pad{BCRYPT_SHA256_ALGORITHM};
    ULONG sig_sz = 0;
    if (::BCryptSignHash(h_key, &pad, digest, sizeof(digest), nullptr, 0, &sig_sz, BCRYPT_PAD_PKCS1) != 0) return false;
    out_sig.resize(sig_sz);
    return ::BCryptSignHash(h_key, &pad, digest, sizeof(digest), out_sig.data(), sig_sz, &sig_sz, BCRYPT_PAD_PKCS1) == 0;
}
#endif

void TestCrossThreadEglAndExpandedBgfxThunks() {
    auto gfx = nemc::thunk::CreateHeadlessGraphicsBackend(1280, 720);
    const std::uint64_t dpy = gfx->EglGetDisplay(0);
    std::int32_t maj = 0, min = 0;
    EXPECT(gfx->EglInitialize(dpy, &maj, &min) && maj == 1 && min >= 4);
    const std::uint64_t surf = gfx->EglCreateWindowSurface(dpy, 1, 1);
    const std::uint64_t ctx = gfx->EglCreateContext(dpy, 1, 0, nullptr);
    EXPECT(surf != 0 && ctx != 0);

    // Worker thread binds context; main thread must not see worker's current context.
    std::atomic<bool> worker_ok{false};
    std::thread worker([&]() {
        const bool bound = gfx->EglMakeCurrent(dpy, surf, surf, ctx);
        const bool seen = (gfx->EglGetCurrentContext() == ctx);
        const bool rel = gfx->EglReleaseThread();
        const bool cleared = (gfx->EglGetCurrentContext() == 0);
        worker_ok.store(bound && seen && rel && cleared);
    });
    worker.join();
    EXPECT(worker_ok.load());
    EXPECT(gfx->EglGetCurrentContext() == 0);
    EXPECT(gfx->EglMakeCurrent(dpy, surf, surf, ctx));
    EXPECT(gfx->EglGetCurrentContext() == ctx);

    // Expanded bgfx/GLES3 thunks via ThunkTable post-Seal().
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterAndroidAndGraphicsShims(thunks, nemc::thunk::AndroidShimConfig{
        .graphics_backend = gfx.get(), .window_width = 1280, .window_height = 720,
    });
    EXPECT(thunks.Seal().ok());

    auto mem = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(mem.ok());
    const nemc::GuestAddr b = mem.value();
    const nemc::GuestAddr sp = b + 0x2000;

    // Matrix uniform, attrib binding, active uniform/attrib & info log queries.
    const std::uint64_t sh = CallThunk(arena, thunks, "glCreateShader", 0x8B31U).x[0];
    const std::uint64_t prg = CallThunk(arena, thunks, "glCreateProgram").x[0];
    EXPECT(sh != 0 && prg != 0);
    EXPECT(arena.WriteBytes(b + 0x100, "a_pos", 6));
    EXPECT(arena.WriteBytes(b + 0x120, "u_proj", 7));
    (void)CallThunk(arena, thunks, "glBindAttribLocation", prg, 2, b + 0x100);
    (void)CallThunk(arena, thunks, "glAttachShader", prg, sh);
    (void)CallThunk(arena, thunks, "glLinkProgram", prg);
    EXPECT(static_cast<std::int32_t>(CallThunk(arena, thunks, "glGetAttribLocation", prg, b + 0x100).x[0]) == 2);
    const auto uloc = static_cast<std::int32_t>(CallThunk(arena, thunks, "glGetUniformLocation", prg, b + 0x120).x[0]);
    EXPECT(uloc >= 0);

    const float mat4[16] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1};
    EXPECT(arena.WriteBytes(b + 0x200, mat4, sizeof(mat4)));
    (void)CallThunk(arena, thunks, "glUniformMatrix4fv", static_cast<std::uint64_t>(uloc), 1, 0, b + 0x200);
    const std::int32_t iv2[2] = {3, 4};
    EXPECT(arena.WriteBytes(b + 0x280, iv2, sizeof(iv2)));
    (void)CallThunk(arena, thunks, "glUniform2iv", static_cast<std::uint64_t>(uloc), 1, b + 0x280);

    std::int32_t prec_range[2]{}, prec_bits = 0;
    (void)CallThunk(arena, thunks, "glGetShaderPrecisionFormat", 0x8B30U, 0x8DF2U, b + 0x300, b + 0x308);
    EXPECT(arena.ReadBytes(b + 0x300, prec_range, 8) && arena.ReadBytes(b + 0x308, &prec_bits, 4));
    EXPECT(prec_bits == 23 && prec_range[0] == 127);

    // Compressed texture, mipmaps, samplers, sync, stencil, and drawRangeElements.
    (void)CallThunk(arena, thunks, "glCompressedTexImage2D", 0x0DE1U, 0, 0x9274U, 4, 4, 0, 8, b + 0x400);
    (void)CallThunk(arena, thunks, "glGenerateMipmap", 0x0DE1U);
    (void)CallThunk(arena, thunks, "glGenSamplers", 1, b + 0x440);
    std::uint32_t smp = 0;
    EXPECT(arena.ReadBytes(b + 0x440, &smp, 4) && smp != 0);
    (void)CallThunk(arena, thunks, "glBindSampler", 0, smp);
    (void)CallThunk(arena, thunks, "glSamplerParameteri", smp, 0x2801U, 0x2601U);
    const std::uint64_t sync = CallThunk(arena, thunks, "glFenceSync", 0x9117U, 0).x[0];
    EXPECT(sync != 0 && CallThunk(arena, thunks, "glIsSync", sync).x[0] == 1ULL);
    EXPECT(CallThunk(arena, thunks, "glClientWaitSync", sync, 0, 1000).x[0] == 0x911AULL);
    (void)CallThunk(arena, thunks, "glDeleteSync", sync);
    (void)CallThunk(arena, thunks, "glDrawRangeElements", 0x0004U, 0, 3, 6, 0x1403U, 0, 0, 0, sp);

    const auto stats = gfx->Stats();
    EXPECT(stats.texture_uploads >= 1 && stats.uniform_updates >= 2 && stats.gl_draw_calls >= 1);
}

void TestJniCryptoVerifyAndBionicRegressions() {
    nemc::mem::FastmemArena arena;
    EXPECT(arena.Initialize(64ULL * 1024 * 1024).ok());
    nemc::thunk::ThunkTable thunks(arena);
    EXPECT(thunks.Initialize().ok());
    nemc::thunk::RegisterBionicShims(thunks);
    nemc::jni::FakeJvm jvm(arena, thunks);
    EXPECT(jvm.Initialize().ok());
    EXPECT(thunks.Seal().ok());

    auto scratch = arena.AllocateRegion(nemc::kPageSize16K, nemc::kPageSize16K, nemc::mem::Prot::RW);
    EXPECT(scratch.ok());
    const nemc::GuestAddr b = scratch.value();

    // Regression 1: Bionic sscanf parses GLAD "3.0 NEMC" version string accurately.
    EXPECT(arena.WriteBytes(b + 0x100, "3.0 NEMC", 9));
    EXPECT(arena.WriteBytes(b + 0x120, "%d.%d", 6));
    const auto sc = CallThunk(arena, thunks, "sscanf", b + 0x100, b + 0x120, b + 0x140, b + 0x144);
    std::int32_t gl_maj = 0, gl_min = 0;
    EXPECT(sc.x[0] == 2ULL && arena.ReadBytes(b + 0x140, &gl_maj, 4) && arena.ReadBytes(b + 0x144, &gl_min, 4));
    EXPECT(gl_maj == 3 && gl_min == 0);

    // Regression 2: Bionic syscall(SYS_gettid=178) returns valid non-zero Guest TID.
    EXPECT(CallThunk(arena, thunks, "syscall", 178ULL).x[0] == nemc::kVirtualGuestTid);

    // Regression 2b: Lazy Prot::None reservation + MAP_FIXED commit (V8 pointer-compression cage).
    const nemc::GuestAddr cage = CallThunk(arena, thunks, "mmap", 0, 0x40000, 0 /* PROT_NONE */, 0x22).x[0];
    EXPECT(cage != ~0ULL && !arena.Contains(cage, 0x1000));
    const nemc::GuestAddr fixed = CallThunk(arena, thunks, "mmap", cage, 0x10000, 3 /* PROT_READ|WRITE */, 0x32 /* MAP_FIXED|ANON|PRIV */).x[0];
    EXPECT(fixed == cage && arena.IsWritable(cage, 0x10000));
    const std::uint32_t magic = 0x56384347U;
    EXPECT(arena.WriteBytes(cage, &magic, 4));
    EXPECT(CallThunk(arena, thunks, "mprotect", cage, 0x10000, 0 /* PROT_NONE */).x[0] == 0ULL);
    EXPECT(!arena.IsWritable(cage, 0x10000));

    // Regression 2c: DesktopInputKind::CloseRequested signals clean loop exit.
    nemc::jni::MainActivityBridge bridge(jvm);
    nemc::jni::GameActivitySession sess{};
    nemc::DesktopInputEvent close_ev{};
    close_ev.kind = nemc::DesktopInputKind::CloseRequested;
    EXPECT(bridge.PrepareInputDispatch(sess, close_ev).close_requested);

    // Regression 3: Arrays.copyOfRange([BII)[B + genuine cryptographic RSA Signature.verify.
    const nemc::GuestAddr env = jvm.jni_env_ptr();
    auto find_mid = [&](std::uint64_t cls, const char* name, const char* sig, bool is_static) {
        EXPECT(arena.WriteBytes(b + 0x200, name, std::strlen(name) + 1));
        EXPECT(arena.WriteBytes(b + 0x280, sig, std::strlen(sig) + 1));
        return CallJni(arena, thunks, env, is_static ? 113 : 33, cls, b + 0x200, b + 0x280).x[0];
    };
    auto make_bytes = [&](const std::vector<std::uint8_t>& v) {
        const std::uint64_t arr = CallJni(arena, thunks, env, 176, v.size()).x[0];
        EXPECT(arr != 0);
        const nemc::GuestAddr ptr = CallJni(arena, thunks, env, 184, arr, 0).x[0];
        EXPECT(ptr != 0 && arena.WriteBytes(ptr, v.data(), v.size()));
        return arr;
    };

    const std::uint64_t arrays_cls = jvm.FindOrCreateClass("java/util/Arrays");
    const std::uint64_t copy_mid = find_mid(arrays_cls, "copyOfRange", "([BII)[B", true);
    const std::uint64_t full = make_bytes({10, 20, 30, 40, 50});
    const std::uint64_t slice = CallJni(arena, thunks, env, 114, arrays_cls, copy_mid, full, 1, 4).x[0];
    EXPECT(slice != 0 && CallJni(arena, thunks, env, 171, slice).x[0] == 3ULL);
    std::uint8_t slice_bytes[3]{};
    const nemc::GuestAddr slice_ptr = CallJni(arena, thunks, env, 184, slice, 0).x[0];
    EXPECT(arena.ReadBytes(slice_ptr, slice_bytes, 3));
    EXPECT(slice_bytes[0] == 20 && slice_bytes[1] == 30 && slice_bytes[2] == 40);

#ifdef _WIN32
    const std::vector<std::uint8_t> payload = {'N', 'E', 'M', 'C', '-', 'R', 'S', 'A', '-', 'T', 'E', 'S', 'T'};
    std::vector<std::uint8_t> spki_der, valid_sig;
    EXPECT(CreateEphemeralRsaTestVector(payload, spki_der, valid_sig));

    const std::uint64_t spec_cls = jvm.FindOrCreateClass("java/security/spec/X509EncodedKeySpec");
    const std::uint64_t spec_init = find_mid(spec_cls, "<init>", "([B)V", false);
    const std::uint64_t spec_obj = CallJni(arena, thunks, env, 28, spec_cls, spec_init, make_bytes(spki_der)).x[0];
    const std::uint64_t kf_cls = jvm.FindOrCreateClass("java/security/KeyFactory");
    const std::uint64_t kf_inst = find_mid(kf_cls, "getInstance", "(Ljava/lang/String;)Ljava/security/KeyFactory;", true);
    const std::uint64_t kf_gen = find_mid(kf_cls, "generatePublic", "(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;", false);
    const std::uint64_t kf_obj = CallJni(arena, thunks, env, 114, kf_cls, kf_inst, jvm.CreateString("RSA")).x[0];
    const std::uint64_t pub_key = CallJni(arena, thunks, env, 34, kf_obj, kf_gen, spec_obj).x[0];
    EXPECT(pub_key != 0);

    // Invalid DER must fail generatePublic (returns 0).
    const std::uint64_t bad_spec = CallJni(arena, thunks, env, 28, spec_cls, spec_init, make_bytes({1, 2, 3})).x[0];
    EXPECT(CallJni(arena, thunks, env, 34, kf_obj, kf_gen, bad_spec).x[0] == 0ULL);

    const std::uint64_t sig_cls = jvm.FindOrCreateClass("java/security/Signature");
    const std::uint64_t sig_inst = find_mid(sig_cls, "getInstance", "(Ljava/lang/String;)Ljava/security/Signature;", true);
    const std::uint64_t sig_init = find_mid(sig_cls, "initVerify", "(Ljava/security/PublicKey;)V", false);
    const std::uint64_t sig_upd = find_mid(sig_cls, "update", "([B)V", false);
    const std::uint64_t sig_ver = find_mid(sig_cls, "verify", "([B)Z", false);
    const std::uint64_t sig_obj = CallJni(arena, thunks, env, 114, sig_cls, sig_inst, jvm.CreateString("SHA256withRSA")).x[0];

    // Valid signature must return true (1).
    (void)CallJni(arena, thunks, env, 61, sig_obj, sig_init, pub_key);
    (void)CallJni(arena, thunks, env, 61, sig_obj, sig_upd, make_bytes(payload));
    EXPECT(CallJni(arena, thunks, env, 37, sig_obj, sig_ver, make_bytes(valid_sig)).x[0] == 1ULL);

    // Tampered signature (1 bit flipped) must return false (0).
    auto tampered_sig = valid_sig;
    tampered_sig[0] ^= 0x01U;
    (void)CallJni(arena, thunks, env, 61, sig_obj, sig_init, pub_key);
    (void)CallJni(arena, thunks, env, 61, sig_obj, sig_upd, make_bytes(payload));
    EXPECT(CallJni(arena, thunks, env, 37, sig_obj, sig_ver, make_bytes(tampered_sig)).x[0] == 0ULL);

    // Tampered payload must return false (0).
    auto tampered_msg = payload;
    tampered_msg.back() ^= 0xFFU;
    (void)CallJni(arena, thunks, env, 61, sig_obj, sig_init, pub_key);
    (void)CallJni(arena, thunks, env, 61, sig_obj, sig_upd, make_bytes(tampered_msg));
    EXPECT(CallJni(arena, thunks, env, 37, sig_obj, sig_ver, make_bytes(valid_sig)).x[0] == 0ULL);
#endif
}

} // namespace

void RunM5LiveTests() {
    TestCrossThreadEglAndExpandedBgfxThunks();
    TestJniCryptoVerifyAndBionicRegressions();
}
