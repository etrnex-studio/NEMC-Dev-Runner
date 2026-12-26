// SPDX-License-Identifier: Apache-2.0
// Genuine ASN.1 DER X.509 RSA public-key parser and Windows CNG PKCS#1 v1.5 verifier.
// Never forges or bypasses verification; returns true only for cryptographically valid signatures.
#pragma once

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#endif

namespace nemc::jni::detail {

struct RsaPublicKeyDer {
    std::vector<std::uint8_t> modulus;
    std::vector<std::uint8_t> exponent;
};

[[nodiscard]] inline bool ReadDerTlv(std::span<const std::uint8_t> buf, std::size_t& pos,
                                     std::uint8_t expected_tag,
                                     std::span<const std::uint8_t>& content) noexcept {
    if (pos + 2 > buf.size() || buf[pos] != expected_tag) return false;
    ++pos;
    std::size_t len = buf[pos++];
    if ((len & 0x80U) != 0U) {
        const std::size_t num_bytes = len & 0x7FU;
        if (num_bytes == 0 || num_bytes > 4 || pos + num_bytes > buf.size()) return false;
        len = 0;
        for (std::size_t i = 0; i < num_bytes; ++i) {
            len = (len << 8U) | buf[pos++];
        }
    }
    if (len > buf.size() - pos) return false;
    content = buf.subspan(pos, len);
    pos += len;
    return true;
}

[[nodiscard]] inline bool ParseDerPositiveInt(std::span<const std::uint8_t> buf, std::size_t& pos,
                                              std::vector<std::uint8_t>& out) {
    std::span<const std::uint8_t> raw;
    if (!ReadDerTlv(buf, pos, 0x02U, raw) || raw.empty()) return false;
    if ((raw[0] & 0x80U) != 0U) return false;
    std::size_t start = 0;
    while (start + 1 < raw.size() && raw[start] == 0x00U) ++start;
    out.assign(raw.begin() + static_cast<std::ptrdiff_t>(start), raw.end());
    return !out.empty();
}

[[nodiscard]] inline bool ParseX509RsaPublicKey(std::span<const std::uint8_t> der,
                                                RsaPublicKeyDer& out) {
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    std::size_t pos = 0;
    std::span<const std::uint8_t> spki;
    if (!ReadDerTlv(der, pos, 0x30U, spki)) return false;

    std::size_t spki_pos = 0;
    std::span<const std::uint8_t> alg_seq;
    if (!ReadDerTlv(spki, spki_pos, 0x30U, alg_seq)) return false;

    // Validate rsaEncryption OID 1.2.840.113549.1.1.1.
    static constexpr std::uint8_t kRsaOid[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
    std::size_t alg_pos = 0;
    std::span<const std::uint8_t> oid;
    if (!ReadDerTlv(alg_seq, alg_pos, 0x06U, oid)) return false;
    if (oid.size() != sizeof(kRsaOid) || std::memcmp(oid.data(), kRsaOid, sizeof(kRsaOid)) != 0) {
        return false;
    }

    std::span<const std::uint8_t> bit_str;
    if (!ReadDerTlv(spki, spki_pos, 0x03U, bit_str) || bit_str.size() < 2 || bit_str[0] != 0x00U) {
        return false;
    }

    std::size_t key_pos = 0;
    std::span<const std::uint8_t> rsa_seq;
    if (!ReadDerTlv(bit_str.subspan(1), key_pos, 0x30U, rsa_seq)) return false;

    std::size_t rsa_pos = 0;
    if (!ParseDerPositiveInt(rsa_seq, rsa_pos, out.modulus)) return false;
    if (!ParseDerPositiveInt(rsa_seq, rsa_pos, out.exponent)) return false;
    return out.modulus.size() >= 64 && out.modulus.size() <= 1024 && out.exponent.size() <= 64;
}

[[nodiscard]] inline bool VerifyRsaPkcs1Signature(std::string_view java_alg,
                                                  const std::vector<std::uint8_t>& x509_der,
                                                  const std::vector<std::uint8_t>& message,
                                                  const std::vector<std::uint8_t>& signature) {
    RsaPublicKeyDer key{};
    if (!ParseX509RsaPublicKey(x509_der, key) || signature.empty()) return false;

#ifdef _WIN32
    std::string upper(java_alg);
    for (char& ch : upper) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    LPCWSTR hash_alg = nullptr;
    if (upper == "SHA256WITHRSA") hash_alg = BCRYPT_SHA256_ALGORITHM;
    else if (upper == "SHA1WITHRSA") hash_alg = BCRYPT_SHA1_ALGORITHM;
    else if (upper == "SHA384WITHRSA") hash_alg = BCRYPT_SHA384_ALGORITHM;
    else if (upper == "SHA512WITHRSA") hash_alg = BCRYPT_SHA512_ALGORITHM;
    else if (upper == "MD5WITHRSA") hash_alg = BCRYPT_MD5_ALGORITHM;
    else return false;

    BCRYPT_ALG_HANDLE h_hash_alg = nullptr;
    BCRYPT_HASH_HANDLE h_hash = nullptr;
    BCRYPT_ALG_HANDLE h_rsa_alg = nullptr;
    BCRYPT_KEY_HANDLE h_key = nullptr;
    struct Guard {
        BCRYPT_ALG_HANDLE& ha; BCRYPT_HASH_HANDLE& hh; BCRYPT_ALG_HANDLE& ra; BCRYPT_KEY_HANDLE& rk;
        ~Guard() {
            if (rk) ::BCryptDestroyKey(rk);
            if (ra) ::BCryptCloseAlgorithmProvider(ra, 0);
            if (hh) ::BCryptDestroyHash(hh);
            if (ha) ::BCryptCloseAlgorithmProvider(ha, 0);
        }
    } guard{h_hash_alg, h_hash, h_rsa_alg, h_key};

    if (::BCryptOpenAlgorithmProvider(&h_hash_alg, hash_alg, nullptr, 0) != 0) return false;
    DWORD hash_len = 0, cb_res = 0;
    if (::BCryptGetProperty(h_hash_alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len),
                            sizeof(hash_len), &cb_res, 0) != 0 || hash_len == 0) return false;
    if (::BCryptCreateHash(h_hash_alg, &h_hash, nullptr, 0, nullptr, 0, 0) != 0) return false;
    if (!message.empty()) {
        if (::BCryptHashData(h_hash, const_cast<PUCHAR>(message.data()),
                             static_cast<ULONG>(message.size()), 0) != 0) return false;
    }
    std::vector<std::uint8_t> digest(hash_len);
    if (::BCryptFinishHash(h_hash, digest.data(), hash_len, 0) != 0) return false;

    if (::BCryptOpenAlgorithmProvider(&h_rsa_alg, BCRYPT_RSA_ALGORITHM, nullptr, 0) != 0) return false;
    std::vector<std::uint8_t> blob(sizeof(BCRYPT_RSAKEY_BLOB) + key.exponent.size() + key.modulus.size());
    auto* hdr = reinterpret_cast<BCRYPT_RSAKEY_BLOB*>(blob.data());
    hdr->Magic = BCRYPT_RSAPUBLIC_MAGIC;
    hdr->BitLength = static_cast<ULONG>(key.modulus.size() * 8U);
    hdr->cbPublicExp = static_cast<ULONG>(key.exponent.size());
    hdr->cbModulus = static_cast<ULONG>(key.modulus.size());
    hdr->cbPrime1 = 0;
    hdr->cbPrime2 = 0;
    std::memcpy(blob.data() + sizeof(BCRYPT_RSAKEY_BLOB), key.exponent.data(), key.exponent.size());
    std::memcpy(blob.data() + sizeof(BCRYPT_RSAKEY_BLOB) + key.exponent.size(),
                key.modulus.data(), key.modulus.size());
    if (::BCryptImportKeyPair(h_rsa_alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &h_key,
                              blob.data(), static_cast<ULONG>(blob.size()), 0) != 0) return false;

    BCRYPT_PKCS1_PADDING_INFO pad_info{};
    pad_info.pszAlgId = hash_alg;
    const NTSTATUS st = ::BCryptVerifySignature(
        h_key, &pad_info, digest.data(), static_cast<ULONG>(digest.size()),
        const_cast<PUCHAR>(signature.data()), static_cast<ULONG>(signature.size()), BCRYPT_PAD_PKCS1);
    return st == 0;
#else
    (void)java_alg; (void)message;
    return false;
#endif
}

} // namespace nemc::jni::detail
