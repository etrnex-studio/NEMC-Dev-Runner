// SPDX-License-Identifier: Apache-2.0
// Exports host trusted Root CA certificates (Windows ROOT store via dynamic crypt32.dll) to PEM.
// Produces a public-certificate-only bundle written atomically for Guest OpenSSL/Beast/libcurl TLS.
#pragma once

#include "nemc/common/atomic_file.hpp"
#include "nemc/common/types.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <unordered_set>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#endif

namespace nemc::thunk::bionic::detail {

[[nodiscard]] inline Result<std::size_t> ExportHostRootCaBundlePem(const std::filesystem::path& dest_pem) {
    if (dest_pem.empty()) {
        return Result<std::size_t>::Err("Destination PEM path for root CA bundle is empty");
    }

#ifdef _WIN32
    struct LibGuard {
        HMODULE mod = nullptr;
        ~LibGuard() { if (mod) ::FreeLibrary(mod); }
    } crypt32{::LoadLibraryW(L"crypt32.dll")};
    if (!crypt32.mod) {
        return Result<std::size_t>::Err("Failed to load crypt32.dll for Windows root CA export");
    }

    using CertOpenSystemStoreWFn = HCERTSTORE(WINAPI*)(HCRYPTPROV_LEGACY, LPCWSTR);
    using CertOpenStoreFn = HCERTSTORE(WINAPI*)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void*);
    using CertEnumCertificatesInStoreFn = PCCERT_CONTEXT(WINAPI*)(HCERTSTORE, PCCERT_CONTEXT);
    using CertCloseStoreFn = BOOL(WINAPI*)(HCERTSTORE, DWORD);
    using CryptBinaryToStringAFn = BOOL(WINAPI*)(const BYTE*, DWORD, DWORD, LPSTR, DWORD*);

    const auto p_open = reinterpret_cast<CertOpenSystemStoreWFn>(
        ::GetProcAddress(crypt32.mod, "CertOpenSystemStoreW"));
    const auto p_open_ex = reinterpret_cast<CertOpenStoreFn>(
        ::GetProcAddress(crypt32.mod, "CertOpenStore"));
    const auto p_enum = reinterpret_cast<CertEnumCertificatesInStoreFn>(
        ::GetProcAddress(crypt32.mod, "CertEnumCertificatesInStore"));
    const auto p_close = reinterpret_cast<CertCloseStoreFn>(
        ::GetProcAddress(crypt32.mod, "CertCloseStore"));
    const auto p_b64 = reinterpret_cast<CryptBinaryToStringAFn>(
        ::GetProcAddress(crypt32.mod, "CryptBinaryToStringA"));
    if ((!p_open && !p_open_ex) || !p_enum || !p_close || !p_b64) {
        return Result<std::size_t>::Err("Required crypt32.dll certificate exports are unavailable");
    }

    std::string pem_bundle;
    pem_bundle.reserve(256U * 1024U);
    std::unordered_set<std::string> seen_der;
    std::size_t cert_count = 0;
    constexpr DWORD kFlags = CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR;

    auto drain_store = [&](HCERTSTORE raw_store) {
        if (!raw_store) return;
        struct StoreGuard {
            HCERTSTORE store = nullptr;
            CertCloseStoreFn close_fn = nullptr;
            ~StoreGuard() { if (store && close_fn) (void)close_fn(store, 0); }
        } guard{raw_store, p_close};
        PCCERT_CONTEXT cert = nullptr;
        while ((cert = p_enum(guard.store, cert)) != nullptr) {
            if ((cert->dwCertEncodingType & X509_ASN_ENCODING) == 0 ||
                !cert->pbCertEncoded || cert->cbCertEncoded == 0 || cert->cbCertEncoded > 65536U) {
                continue;
            }
            std::string der_key(reinterpret_cast<const char*>(cert->pbCertEncoded), cert->cbCertEncoded);
            if (!seen_der.insert(std::move(der_key)).second) continue;

            DWORD out_len = 0;
            if (!p_b64(cert->pbCertEncoded, cert->cbCertEncoded, kFlags, nullptr, &out_len) || out_len == 0) {
                continue;
            }
            std::string chunk(static_cast<std::size_t>(out_len), '\0');
            if (!p_b64(cert->pbCertEncoded, cert->cbCertEncoded, kFlags, chunk.data(), &out_len)) {
                continue;
            }
            while (!chunk.empty() && chunk.back() == '\0') chunk.pop_back();
            if (chunk.find("-----BEGIN CERTIFICATE-----") == std::string::npos) continue;
            for (const char ch : chunk) {
                if (ch != '\r') pem_bundle.push_back(ch);
            }
            if (!pem_bundle.empty() && pem_bundle.back() != '\n') pem_bundle.push_back('\n');
            ++cert_count;
        }
    };

    if (p_open) drain_store(p_open(0, L"ROOT"));
    if (cert_count == 0 && p_open_ex) {
        drain_store(p_open_ex(
            CERT_STORE_PROV_SYSTEM_W, 0, 0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT"));
    }

    if (cert_count == 0 || pem_bundle.empty()) {
        return Result<std::size_t>::Err("Windows ROOT certificate store yielded 0 exportable certificates");
    }
    if (pem_bundle.find("PRIVATE KEY") != std::string::npos) {
        return Result<std::size_t>::Err("Rejected CA export containing private key material");
    }
    if (auto wr = AtomicWriteFile(dest_pem, pem_bundle); !wr) {
        return Result<std::size_t>::Err("Failed to write exported CA bundle: " + wr.error());
    }
    return Result<std::size_t>::Ok(cert_count);
#else
    static constexpr const char* kSystemCaCandidates[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
    };
    for (const char* cand : kSystemCaCandidates) {
        std::error_code ec;
        const auto sz = std::filesystem::file_size(cand, ec);
        if (ec || sz == 0 || sz > 4ULL * 1024ULL * 1024ULL) continue;
        std::ifstream ifs(cand, std::ios::binary);
        std::string raw(static_cast<std::size_t>(sz), '\0');
        if (!ifs.read(raw.data(), static_cast<std::streamsize>(sz))) continue;
        if (raw.find("PRIVATE KEY") != std::string::npos) continue;
        std::size_t count = 0;
        std::size_t pos = 0;
        constexpr std::string_view kMarker = "-----BEGIN CERTIFICATE-----";
        while ((pos = raw.find(kMarker, pos)) != std::string::npos) {
            ++count;
            pos += kMarker.size();
        }
        if (count == 0) continue;
        if (auto wr = AtomicWriteFile(dest_pem, raw); !wr) {
            return Result<std::size_t>::Err("Failed to write host CA bundle: " + wr.error());
        }
        return Result<std::size_t>::Ok(count);
    }
    return Result<std::size_t>::Err("No host system CA PEM bundle found");
#endif
}

} // namespace nemc::thunk::bionic::detail
