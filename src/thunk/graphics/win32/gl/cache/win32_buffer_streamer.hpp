// SPDX-License-Identifier: Apache-2.0
// Dynamic VBO/IBO/UBO orphaning and GL_ARB_buffer_storage persistent-mapped staging ring.
#pragma once

#ifdef _WIN32

#include "thunk/graphics/win32/gl/win32_gles_forwarder.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace nemc::thunk::graphics::detail {

class Win32BufferStreamer {
public:
    static constexpr std::uint32_t kDenseBufLimit = 1U << 20;
    static constexpr std::size_t kSegmentCount = 4U;
    static constexpr std::size_t kSegmentBytes = 1024ULL * 1024ULL; // 4 x 1 MiB = 4 MiB ring
    static constexpr std::size_t kRingTotalBytes = kSegmentCount * kSegmentBytes;
    static constexpr std::size_t kPersistentMinBytes = 16384U; // Small updates stay on driver DMA pushbuffer
    static constexpr std::size_t kOrphanMaxBytes = 4ULL * 1024ULL * 1024ULL;

    struct BufferMeta {
        std::intptr_t size = 0;
        std::uint32_t usage = 0;
        bool just_orphaned = false;

        [[nodiscard]] bool IsDynamic() const noexcept {
            return usage == 0x88E8U /*GL_DYNAMIC_DRAW*/ || usage == 0x88E0U /*GL_STREAM_DRAW*/;
        }
    };

    void ProbeCaps(const Win32GlesForwarder& fwd, bool is_wgl) noexcept {
        storage_probed_ = true;
        storage_supported_ = false;
        if (!is_wgl || !fwd.loaded || !fwd.glGenBuffers || !fwd.glBindBuffer ||
            !fwd.ext.glBufferStorage || !fwd.ext.glMapBufferRange || !fwd.ext.glUnmapBuffer ||
            !fwd.ext.glCopyBufferSubData || !fwd.ext.glFenceSync || !fwd.ext.glClientWaitSync ||
            !fwd.ext.glDeleteSync) {
            return;
        }
        // GL 4.4+ core or GL_ARB_buffer_storage extension.
        std::int32_t maj = 0, min = 0;
        if (fwd.glGetIntegerv) {
            fwd.glGetIntegerv(0x821BU /*GL_MAJOR_VERSION*/, &maj);
            fwd.glGetIntegerv(0x821CU /*GL_MINOR_VERSION*/, &min);
        }
        if (maj > 4 || (maj == 4 && min >= 4)) {
            storage_supported_ = true;
            return;
        }
        if (fwd.glGetStringi && fwd.glGetIntegerv) {
            std::int32_t num_ext = 0;
            fwd.glGetIntegerv(0x821DU /*GL_NUM_EXTENSIONS*/, &num_ext);
            for (std::int32_t i = 0; i < num_ext; ++i) {
                const auto* e = fwd.glGetStringi(0x1F03U, static_cast<std::uint32_t>(i));
                if (e && std::strcmp(reinterpret_cast<const char*>(e), "GL_ARB_buffer_storage") == 0) {
                    storage_supported_ = true;
                    return;
                }
            }
        }
    }

    void Reset(const Win32GlesForwarder& fwd, bool context_live) noexcept {
        if (context_live && ring_buf_ != 0) {
            for (auto& f : seg_fences_) {
                if (f && fwd.ext.glDeleteSync) { fwd.ext.glDeleteSync(f); f = nullptr; }
            }
            if (ring_mapped_ && fwd.glBindBuffer && fwd.ext.glUnmapBuffer) {
                fwd.glBindBuffer(0x8F36U, ring_buf_);
                (void)fwd.ext.glUnmapBuffer(0x8F36U);
                fwd.glBindBuffer(0x8F36U, 0);
            }
            if (fwd.glDeleteBuffers) fwd.glDeleteBuffers(1, &ring_buf_);
        }
        ring_buf_ = 0;
        ring_mapped_ = nullptr;
        seg_fences_.fill(nullptr);
        cur_seg_ = 0;
        seg_cursor_ = 0;
        ring_init_failed_ = false;
        guest_copy_read_host_ = 0;
        dense_.clear();
        overflow_.clear();
        storage_probed_ = false;
        storage_supported_ = false;
    }

    void OnBindCopyReadBuffer(std::uint32_t host_id) noexcept { guest_copy_read_host_ = host_id; }

    void OnDeleteBuffer(std::uint32_t guest_id, std::uint32_t host_id = 0) noexcept {
        if (host_id != 0 && host_id == guest_copy_read_host_) guest_copy_read_host_ = 0;
        if (guest_id == 0) return;
        if (guest_id < dense_.size()) { dense_[guest_id] = {}; return; }
        overflow_.erase(guest_id);
    }

    void BufferData(const Win32GlesForwarder& fwd, std::uint32_t target, std::uint32_t guest_id,
                    std::intptr_t size, const void* data, std::uint32_t usage) {
        if (guest_id != 0 && size >= 0) {
            auto& m = GetOrCreateMeta(guest_id);
            m.size = size;
            m.usage = usage;
            m.just_orphaned = (data == nullptr);
        }
        if (fwd.glBufferData) fwd.glBufferData(target, size, data, usage);
    }

    void BufferSubData(const Win32GlesForwarder& fwd, std::uint32_t target, std::uint32_t guest_id,
                       std::intptr_t offset, std::intptr_t size, const void* data) {
        if (size <= 0 || !data) return;
        BufferMeta* meta = (guest_id != 0) ? FindMeta(guest_id) : nullptr;
        if (meta) {
            // Single-call orphan + upload for full dynamic/stream buffer replacement.
            if (meta->IsDynamic() && offset == 0 && size == meta->size &&
                !meta->just_orphaned && static_cast<std::size_t>(size) <= kOrphanMaxBytes &&
                fwd.glBufferData) {
                fwd.glBufferData(target, size, data, meta->usage);
                ++orphaned_uploads_;
                return;
            }
            meta->just_orphaned = false;
            // Persistent coherent staging ring for medium/large partial dynamic updates.
            if (meta->IsDynamic() && target != 0x8F36U /*GL_COPY_READ_BUFFER*/ &&
                static_cast<std::size_t>(size) >= kPersistentMinBytes &&
                static_cast<std::size_t>(size) <= kSegmentBytes &&
                TryPersistentStageCopy(fwd, target, offset, static_cast<std::size_t>(size), data)) {
                ++ring_staged_uploads_;
                return;
            }
        }
        if (fwd.glBufferSubData) fwd.glBufferSubData(target, offset, size, data);
    }

    [[nodiscard]] std::uint64_t OrphanedUploads() const noexcept { return orphaned_uploads_; }
    [[nodiscard]] std::uint64_t RingStagedUploads() const noexcept { return ring_staged_uploads_; }

private:
    bool EnsureRingInitialized(const Win32GlesForwarder& fwd) noexcept {
        if (ring_mapped_) return true;
        if (!storage_supported_ || ring_init_failed_) return false;
        std::uint32_t id = 0;
        fwd.glGenBuffers(1, &id);
        if (id == 0) { ring_init_failed_ = true; return false; }
        constexpr std::uint32_t kFlags = 0x0002U /*GL_MAP_WRITE_BIT*/ |
                                         0x0040U /*GL_MAP_PERSISTENT_BIT*/ |
                                         0x0080U /*GL_MAP_COHERENT_BIT*/;
        fwd.glBindBuffer(0x8F36U, id);
        fwd.ext.glBufferStorage(0x8F36U, static_cast<std::intptr_t>(kRingTotalBytes), nullptr, kFlags);
        void* mapped = fwd.ext.glMapBufferRange(0x8F36U, 0, static_cast<std::intptr_t>(kRingTotalBytes), kFlags);
        fwd.glBindBuffer(0x8F36U, guest_copy_read_host_);
        if (!mapped) {
            fwd.glDeleteBuffers(1, &id);
            ring_init_failed_ = true;
            return false;
        }
        ring_buf_ = id;
        ring_mapped_ = static_cast<std::uint8_t*>(mapped);
        cur_seg_ = 0;
        seg_cursor_ = 0;
        return true;
    }

    bool TryPersistentStageCopy(const Win32GlesForwarder& fwd, std::uint32_t target,
                                std::intptr_t dst_offset, std::size_t size, const void* data) noexcept {
        if (!EnsureRingInitialized(fwd)) return false;
        const std::size_t aligned_cursor = (seg_cursor_ + 63U) & ~std::size_t{63U};
        if (aligned_cursor + size > kSegmentBytes) {
            const std::size_t next_seg = (cur_seg_ + 1U) % kSegmentCount;
            if (seg_fences_[next_seg]) {
                const std::uint32_t wait_res = fwd.ext.glClientWaitSync(
                    seg_fences_[next_seg], 0x00000001U /*GL_SYNC_FLUSH_COMMANDS_BIT*/, 0ULL);
                if (wait_res != 0x911AU /*GL_ALREADY_SIGNALED*/ &&
                    wait_res != 0x911CU /*GL_CONDITION_SATISFIED*/) {
                    return false; // Zero-stall fallback to glBufferSubData; keep fence intact.
                }
                fwd.ext.glDeleteSync(seg_fences_[next_seg]);
                seg_fences_[next_seg] = nullptr;
            }
            if (seg_fences_[cur_seg_]) fwd.ext.glDeleteSync(seg_fences_[cur_seg_]);
            seg_fences_[cur_seg_] = fwd.ext.glFenceSync(0x9117U /*GL_SYNC_GPU_COMMANDS_COMPLETE*/, 0);
            cur_seg_ = next_seg;
            seg_cursor_ = 0;
        } else {
            seg_cursor_ = aligned_cursor;
        }
        const std::size_t ring_off = cur_seg_ * kSegmentBytes + seg_cursor_;
        std::memcpy(ring_mapped_ + ring_off, data, size);
        seg_cursor_ += size;
        fwd.glBindBuffer(0x8F36U, ring_buf_);
        fwd.ext.glCopyBufferSubData(0x8F36U, target, static_cast<std::intptr_t>(ring_off),
                                    dst_offset, static_cast<std::intptr_t>(size));
        fwd.glBindBuffer(0x8F36U, guest_copy_read_host_);
        return true;
    }

    BufferMeta& GetOrCreateMeta(std::uint32_t guest_id) {
        if (guest_id < kDenseBufLimit) {
            if (guest_id >= dense_.size()) {
                std::size_t next_sz = std::max<std::size_t>(dense_.size() * 2U, 64U);
                while (next_sz <= guest_id) next_sz *= 2U;
                if (next_sz > kDenseBufLimit) next_sz = kDenseBufLimit;
                dense_.resize(next_sz);
            }
            return dense_[guest_id];
        }
        return overflow_[guest_id];
    }

    BufferMeta* FindMeta(std::uint32_t guest_id) noexcept {
        if (guest_id < dense_.size()) return &dense_[guest_id];
        auto it = overflow_.find(guest_id);
        return (it != overflow_.end()) ? &it->second : nullptr;
    }

    bool storage_probed_ = false;
    bool storage_supported_ = false;
    bool ring_init_failed_ = false;
    std::uint32_t ring_buf_ = 0;
    std::uint8_t* ring_mapped_ = nullptr;
    std::uint32_t guest_copy_read_host_ = 0;
    std::size_t cur_seg_ = 0;
    std::size_t seg_cursor_ = 0;
    std::array<void*, kSegmentCount> seg_fences_{};
    std::vector<BufferMeta> dense_;
    std::unordered_map<std::uint32_t, BufferMeta> overflow_;
    std::uint64_t orphaned_uploads_ = 0;
    std::uint64_t ring_staged_uploads_ = 0;
};

} // namespace nemc::thunk::graphics::detail

#endif // _WIN32
