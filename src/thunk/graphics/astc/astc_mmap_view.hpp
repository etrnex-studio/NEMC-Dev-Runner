// SPDX-License-Identifier: Apache-2.0
// Zero-copy Win32 MapViewOfFile RAII view (with POSIX fallback) for v2 ASTC->BC7 disk cache.
#pragma once

#include "nemc/common/atomic_file.hpp"

#ifdef _WIN32
#include <windows.h>
#endif

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <utility>
#include <vector>

namespace nemc::thunk::graphics::astc {

struct AstcDiskHeaderV2 {
    char magic[8]{};
    std::uint32_t version = 0;
    std::uint32_t ifmt = 0;
    std::int32_t width = 0;
    std::int32_t height = 0;
    std::int32_t image_size = 0;
    std::uint32_t payload_bytes = 0;
    std::uint32_t host_gl_fmt = 0;
    std::uint32_t flags = 0;
    std::uint64_t payload_hash = 0;
};
static_assert(sizeof(AstcDiskHeaderV2) == 48);

// Move-only RAII zero-copy view over a memory-mapped v2 BC7 disk cache payload.
class MappedBc7View {
public:
    MappedBc7View() = default;
    ~MappedBc7View() { Reset(); }

    MappedBc7View(const MappedBc7View&) = delete;
    MappedBc7View& operator=(const MappedBc7View&) = delete;

    MappedBc7View(MappedBc7View&& o) noexcept { MoveFrom(std::move(o)); }
    MappedBc7View& operator=(MappedBc7View&& o) noexcept {
        if (this != &o) { Reset(); MoveFrom(std::move(o)); }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept { return data_ != nullptr && size_ > 0; }
    [[nodiscard]] bool used_mmap() const noexcept { return used_mmap_; }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] std::uint32_t host_gl_fmt() const noexcept { return host_gl_fmt_; }

    void Reset() noexcept {
#ifdef _WIN32
        if (view_) { ::UnmapViewOfFile(view_); view_ = nullptr; }
        if (mapping_) { ::CloseHandle(mapping_); mapping_ = nullptr; }
        if (file_ != INVALID_HANDLE_VALUE) { ::CloseHandle(file_); file_ = INVALID_HANDLE_VALUE; }
#endif
        fallback_buf_.clear();
        data_ = nullptr;
        size_ = 0;
        host_gl_fmt_ = 0;
        used_mmap_ = false;
    }

    template <typename ValidateFn>
    [[nodiscard]] static MappedBc7View OpenFile(const std::filesystem::path& path,
                                                std::size_t expected_payload_bytes,
                                                ValidateFn&& validate) {
        MappedBc7View out;
        const std::size_t expected_file_size = sizeof(AstcDiskHeaderV2) + expected_payload_bytes;
#ifdef _WIN32
        const std::filesystem::path ext_path = nemc::ToExtendedHostPath(path);
        const wchar_t* open_path = ext_path.empty() ? path.c_str() : ext_path.c_str();
        HANDLE fh = ::CreateFileW(open_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (fh == INVALID_HANDLE_VALUE) return out;
        LARGE_INTEGER fsz{};
        if (!::GetFileSizeEx(fh, &fsz) || fsz.QuadPart != static_cast<LONGLONG>(expected_file_size)) {
            ::CloseHandle(fh);
            return out;
        }
        HANDLE mh = ::CreateFileMappingW(fh, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!mh) { ::CloseHandle(fh); return out; }
        const void* view = ::MapViewOfFile(mh, FILE_MAP_READ, 0, 0, 0);
        if (!view) { ::CloseHandle(mh); ::CloseHandle(fh); return out; }

        AstcDiskHeaderV2 hdr{};
        std::memcpy(&hdr, view, sizeof(hdr));
        const auto* payload = static_cast<const std::uint8_t*>(view) + sizeof(AstcDiskHeaderV2);
        if (!validate(hdr, payload, expected_payload_bytes)) {
            ::UnmapViewOfFile(view);
            ::CloseHandle(mh);
            ::CloseHandle(fh);
            return out;
        }
        out.file_ = fh;
        out.mapping_ = mh;
        out.view_ = view;
        out.data_ = payload;
        out.size_ = expected_payload_bytes;
        out.host_gl_fmt_ = hdr.host_gl_fmt;
        out.used_mmap_ = true;
        return out;
#else
        std::error_code ec;
        if (std::filesystem::file_size(path, ec) != expected_file_size || ec) return out;
        std::ifstream in(path, std::ios::binary);
        if (!in) return out;
        AstcDiskHeaderV2 hdr{};
        in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
        if (in.gcount() != static_cast<std::streamsize>(sizeof(hdr))) return out;
        out.fallback_buf_.resize(expected_payload_bytes);
        in.read(reinterpret_cast<char*>(out.fallback_buf_.data()), static_cast<std::streamsize>(expected_payload_bytes));
        if (in.gcount() != static_cast<std::streamsize>(expected_payload_bytes) ||
            !validate(hdr, out.fallback_buf_.data(), expected_payload_bytes)) {
            out.fallback_buf_.clear();
            return out;
        }
        out.data_ = out.fallback_buf_.data();
        out.size_ = expected_payload_bytes;
        out.host_gl_fmt_ = hdr.host_gl_fmt;
        out.used_mmap_ = false;
        return out;
#endif
    }

private:
    void MoveFrom(MappedBc7View&& o) noexcept {
#ifdef _WIN32
        file_ = o.file_; o.file_ = INVALID_HANDLE_VALUE;
        mapping_ = o.mapping_; o.mapping_ = nullptr;
        view_ = o.view_; o.view_ = nullptr;
#endif
        fallback_buf_ = std::move(o.fallback_buf_);
        data_ = o.data_; o.data_ = nullptr;
        size_ = o.size_; o.size_ = 0;
        host_gl_fmt_ = o.host_gl_fmt_; o.host_gl_fmt_ = 0;
        used_mmap_ = o.used_mmap_; o.used_mmap_ = false;
    }

#ifdef _WIN32
    HANDLE file_ = INVALID_HANDLE_VALUE;
    HANDLE mapping_ = nullptr;
    const void* view_ = nullptr;
#endif
    std::vector<std::uint8_t> fallback_buf_;
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    std::uint32_t host_gl_fmt_ = 0;
    bool used_mmap_ = false;
};

} // namespace nemc::thunk::graphics::astc
