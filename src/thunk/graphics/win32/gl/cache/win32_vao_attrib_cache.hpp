// SPDX-License-Identifier: Apache-2.0
// Per-VAO Host vertex attribute & divisor deduplication cache with GlShadowState sync.
#pragma once

#include "nemc/thunk/gl_shadow_state.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <unordered_map>

namespace nemc::thunk::graphics::detail {

class Win32VaoAttribCache {
public:
    static constexpr std::size_t kMaxAttribs = kGlShadowMaxAttribs;

    struct VaoState {
        std::uint32_t enable_valid = 0;
        std::uint32_t enable_state = 0;
        std::uint32_t ptr_valid = 0;
        std::uint32_t divisor_valid = 0;
        std::array<GlAttribPtrShadow, kMaxAttribs> ptrs{};
    };

    void Reset() noexcept {
        vao0_ = {};
        vaos_.clear();
        active_vao_id_ = 0;
        active_ = &vao0_;
    }

    void SyncToShadow(GlShadowState* s) const noexcept {
        if (!s || !active_) return;
        s->attrib_enable_valid = active_->enable_valid;
        s->attrib_enable_state = active_->enable_state;
        s->attrib_ptr_valid = active_->ptr_valid;
        s->attrib_divisor_valid = active_->divisor_valid;
        for (std::size_t i = 0; i < kMaxAttribs; ++i) s->attrib_ptrs[i] = active_->ptrs[i];
    }

    void OnBindVao(std::uint32_t guest_vao, GlShadowState* s) {
        active_vao_id_ = guest_vao;
        active_ = (guest_vao == 0) ? &vao0_ : &vaos_[guest_vao];
        if (s) {
            s->SetBoundVao(guest_vao);
            SyncToShadow(s);
        }
    }

    void OnDeleteVao(std::uint32_t guest_vao, GlShadowState* s) noexcept {
        if (guest_vao == 0) return;
        if (active_vao_id_ == guest_vao) {
            active_vao_id_ = 0;
            active_ = &vao0_;
        }
        vaos_.erase(guest_vao);
        if (s) s->InvalidateVao(guest_vao);
    }

    void OnDeleteBuffer(std::uint32_t guest_buf) noexcept {
        if (guest_buf == 0) return;
        auto scrub = [guest_buf](VaoState& v) noexcept {
            std::uint32_t mask = v.ptr_valid;
            for (std::size_t i = 0; i < kMaxAttribs && mask != 0; ++i) {
                const std::uint32_t bit = 1U << i;
                if ((mask & bit) != 0 && v.ptrs[i].array_buf == guest_buf) v.ptr_valid &= ~bit;
                mask &= ~bit;
            }
        };
        scrub(vao0_);
        for (auto& [id, v] : vaos_) scrub(v);
    }

    [[nodiscard]] bool ShouldSetEnabled(std::uint32_t idx, bool en, GlShadowState* s) noexcept {
        if (idx >= kMaxAttribs) return true;
        const std::uint32_t bit = 1U << idx;
        if ((active_->enable_valid & bit) != 0 && (((active_->enable_state & bit) != 0) == en)) {
            ++elided_;
            if (s) s->SetAttribEnabled(idx, en);
            return false;
        }
        active_->enable_valid |= bit;
        if (en) active_->enable_state |= bit; else active_->enable_state &= ~bit;
        if (s) s->SetAttribEnabled(idx, en);
        return true;
    }

    [[nodiscard]] bool ShouldSetAttribPointer(std::uint32_t idx,
                                              std::uint32_t bound_array_guest,
                                              bool array_known,
                                              std::int32_t sz,
                                              std::uint32_t ty,
                                              std::uint32_t norm_kind,
                                              std::int32_t stride,
                                              std::uint64_t ptr,
                                              GlShadowState* s) noexcept {
        if (idx >= kMaxAttribs) return true;
        const std::uint32_t bit = 1U << idx;
        if (!array_known || bound_array_guest == 0) {
            active_->ptr_valid &= ~bit;
            if (s) s->attrib_ptr_valid &= ~bit;
            return true;
        }
        auto& slot = active_->ptrs[idx];
        if ((active_->ptr_valid & bit) != 0 &&
            slot.array_buf == bound_array_guest && slot.size == sz && slot.type == ty &&
            slot.norm_kind == norm_kind && slot.stride == stride && slot.pointer == ptr) {
            ++elided_;
            if (s) s->SetAttribPointer(idx, bound_array_guest, sz, ty, norm_kind, stride, ptr);
            return false;
        }
        slot.array_buf = bound_array_guest;
        slot.size = sz;
        slot.type = ty;
        slot.norm_kind = norm_kind;
        slot.stride = stride;
        slot.pointer = ptr;
        active_->ptr_valid |= bit;
        if (s) s->SetAttribPointer(idx, bound_array_guest, sz, ty, norm_kind, stride, ptr);
        return true;
    }

    [[nodiscard]] bool ShouldSetDivisor(std::uint32_t idx, std::uint32_t div, GlShadowState* s) noexcept {
        if (idx >= kMaxAttribs) return true;
        const std::uint32_t bit = 1U << idx;
        if ((active_->divisor_valid & bit) != 0 && active_->ptrs[idx].divisor == div) {
            ++elided_;
            if (s) s->SetAttribDivisor(idx, div);
            return false;
        }
        active_->ptrs[idx].divisor = div;
        active_->divisor_valid |= bit;
        if (s) s->SetAttribDivisor(idx, div);
        return true;
    }

    [[nodiscard]] std::uint64_t ElidedCalls() const noexcept { return elided_; }

private:
    VaoState vao0_{};
    std::unordered_map<std::uint32_t, VaoState> vaos_;
    std::uint32_t active_vao_id_ = 0;
    VaoState* active_ = &vao0_;
    std::uint64_t elided_ = 0;
};

} // namespace nemc::thunk::graphics::detail
