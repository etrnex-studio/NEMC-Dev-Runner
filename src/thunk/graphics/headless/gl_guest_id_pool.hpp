// SPDX-License-Identifier: Apache-2.0
// Thread-safe per-namespace GL guest ID free-list allocator with 2-phase deferred-delete safety.
// Guarantees deleted guest IDs are never recycled while a deferred host GL deletion is pending.
#pragma once

#include "nemc/thunk/graphics_types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <vector>

namespace nemc::thunk::graphics::detail {

enum class GlIdNamespace : std::size_t {
    Buffer = 0,
    Texture = 1,
    Framebuffer = 2,
    Renderbuffer = 3,
    VertexArray = 4,
    Sampler = 5,
    Query = 6,
    ShaderProgram = 7,
    Count = 8,
};

[[nodiscard]] constexpr GlIdNamespace ToGlIdNamespace(GlObjectKind k) noexcept {
    switch (k) {
        case GlObjectKind::Buffer:       return GlIdNamespace::Buffer;
        case GlObjectKind::Texture:      return GlIdNamespace::Texture;
        case GlObjectKind::Framebuffer:  return GlIdNamespace::Framebuffer;
        case GlObjectKind::Renderbuffer: return GlIdNamespace::Renderbuffer;
        case GlObjectKind::VertexArray:  return GlIdNamespace::VertexArray;
        case GlObjectKind::Sampler:      return GlIdNamespace::Sampler;
        case GlObjectKind::Query:        return GlIdNamespace::Query;
    }
    return GlIdNamespace::Buffer;
}

class GlGuestIdPool {
public:
    static constexpr std::uint8_t kStateFree = 0U;
    static constexpr std::uint8_t kStateLive = 1U;
    static constexpr std::uint8_t kStatePendingDelete = 2U;

    [[nodiscard]] std::uint32_t Allocate(GlIdNamespace ns) {
        std::lock_guard<std::mutex> lk(mu_);
        auto& p = pools_[static_cast<std::size_t>(ns)];
        if (!p.free_list.empty()) {
            const std::uint32_t id = p.free_list.front();
            p.free_list.pop_front();
            if (id < p.state.size()) p.state[id] = kStateLive;
            return id;
        }
        const std::uint32_t id = p.next_id++;
        if (id >= p.state.size()) p.state.resize(static_cast<std::size_t>(id) + 1U, kStateFree);
        p.state[id] = kStateLive;
        return id;
    }

    // Transitions Live -> PendingDelete. Returns false for zero, unknown, or already-deleted IDs.
    [[nodiscard]] bool BeginDelete(GlIdNamespace ns, std::uint32_t id) noexcept {
        if (id == 0) return false;
        std::lock_guard<std::mutex> lk(mu_);
        auto& p = pools_[static_cast<std::size_t>(ns)];
        if (id >= p.state.size() || p.state[id] != kStateLive) return false;
        p.state[id] = kStatePendingDelete;
        ++p.pending_count;
        return true;
    }

    // Transitions PendingDelete -> Free and enqueues ID for reuse after host GL deletion finishes.
    void CompleteDelete(GlIdNamespace ns, std::uint32_t id) noexcept {
        if (id == 0) return;
        std::lock_guard<std::mutex> lk(mu_);
        auto& p = pools_[static_cast<std::size_t>(ns)];
        if (id >= p.state.size() || p.state[id] != kStatePendingDelete) return;
        p.state[id] = kStateFree;
        if (p.pending_count > 0U) --p.pending_count;
        try {
            p.free_list.push_back(id);
        } catch (...) {}
    }

    // Single-step recycle for headless / immediate non-deferred deletion.
    void DeleteImmediate(GlIdNamespace ns, std::uint32_t id) noexcept {
        if (BeginDelete(ns, id)) CompleteDelete(ns, id);
    }

    [[nodiscard]] std::uint32_t HighWaterMark(GlIdNamespace ns) const noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        const auto& p = pools_[static_cast<std::size_t>(ns)];
        return (p.next_id > 1U) ? (p.next_id - 1U) : 0U;
    }

    [[nodiscard]] std::size_t FreeCount(GlIdNamespace ns) const noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return pools_[static_cast<std::size_t>(ns)].free_list.size();
    }

    [[nodiscard]] std::size_t PendingDeleteCount(GlIdNamespace ns) const noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        return pools_[static_cast<std::size_t>(ns)].pending_count;
    }

private:
    struct NamespacePool {
        std::uint32_t next_id = 1U;
        std::size_t pending_count = 0U;
        std::deque<std::uint32_t> free_list;
        std::vector<std::uint8_t> state;
    };

    mutable std::mutex mu_;
    std::array<NamespacePool, static_cast<std::size_t>(GlIdNamespace::Count)> pools_;
};

} // namespace nemc::thunk::graphics::detail
