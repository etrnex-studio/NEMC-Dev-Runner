// SPDX-License-Identifier: Apache-2.0
// Standalone UTF-16 host text box state with surrogate-pair-aware caret, selection, and editing.
// Reuses L0 nemc/common/utf_codec.hpp for all UTF-8 <-> UTF-16 conversions without duplication.
#pragma once

#include "nemc/common/utf_codec.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace nemc::thunk {

class TextBoxState {
public:
    void Configure(std::string_view initial_utf8,
                   std::int32_t max_length = 0,
                   bool numbers_only = false,
                   bool multiline = false) {
        pending_high_surrogate_ = 0;
        max_length_ = (max_length > 0) ? static_cast<std::size_t>(max_length) : 0U;
        numbers_only_ = numbers_only;
        multiline_ = multiline;
        buf_.clear();
        sel_start_ = 0;
        sel_end_ = 0;
        (void)SetText(initial_utf8);
    }

    void Reset() noexcept {
        buf_.clear();
        sel_start_ = 0;
        sel_end_ = 0;
        max_length_ = 0;
        numbers_only_ = false;
        multiline_ = false;
        pending_high_surrogate_ = 0;
    }

    // Updates text without triggering an echo loop when the incoming UTF-16 buffer matches.
    bool SetText(std::string_view utf8) {
        pending_high_surrogate_ = 0;
        std::u16string next = TruncateUtf16(nemc::Utf8ToUtf16(utf8), max_length_);
        if (next == buf_) return false;
        buf_ = std::move(next);
        sel_start_ = buf_.size();
        sel_end_ = buf_.size();
        return true;
    }

    void SetCaret(std::int32_t utf16_pos) noexcept {
        pending_high_surrogate_ = 0;
        const std::size_t pos = ClampBoundary(utf16_pos);
        sel_start_ = pos;
        sel_end_ = pos;
    }

    void SetSelection(std::int32_t start, std::int32_t end) noexcept {
        pending_high_surrogate_ = 0;
        sel_start_ = ClampBoundary(start);
        sel_end_ = ClampBoundary(end);
    }

    bool InsertChar(std::uint32_t cp) {
        if (cp >= 0xD800U && cp <= 0xDBFFU) {
            pending_high_surrogate_ = static_cast<char16_t>(cp);
            return false;
        }
        if (cp >= 0xDC00U && cp <= 0xDFFFU) {
            if (pending_high_surrogate_ == 0) return false;
            const std::uint32_t hi = static_cast<std::uint32_t>(pending_high_surrogate_);
            pending_high_surrogate_ = 0;
            cp = 0x10000U + (((hi - 0xD800U) << 10) | (cp - 0xDC00U));
        } else {
            pending_high_surrogate_ = 0;
        }

        if (cp == '\r') cp = '\n';
        if (!IsAllowedCodepoint(cp)) return false;

        const std::size_t units = (cp > 0xFFFFU) ? 2U : 1U;
        const std::size_t smin = SelMin();
        const std::size_t smax = SelMax();
        const std::size_t after_del = buf_.size() - (smax - smin);
        if (max_length_ > 0 && after_del + units > max_length_) return false;

        if (smax > smin) buf_.erase(smin, smax - smin);
        if (units == 1U) {
            buf_.insert(buf_.begin() + static_cast<std::ptrdiff_t>(smin), static_cast<char16_t>(cp));
        } else {
            const std::uint32_t adj = cp - 0x10000U;
            const char16_t pair[2] = {
                static_cast<char16_t>(0xD800U | (adj >> 10)),
                static_cast<char16_t>(0xDC00U | (adj & 0x3FFU)),
            };
            buf_.insert(smin, pair, 2U);
        }
        sel_start_ = smin + units;
        sel_end_ = sel_start_;
        return true;
    }

    bool InsertUtf8(std::string_view utf8) {
        pending_high_surrogate_ = 0;
        if (utf8.empty()) return false;
        const std::u16string raw = nemc::Utf8ToUtf16(utf8);
        std::u16string filtered;
        filtered.reserve(raw.size());
        for (std::size_t i = 0; i < raw.size(); ++i) {
            const char16_t u = raw[i];
            if (IsHighSurrogate(u) && i + 1U < raw.size() && IsLowSurrogate(raw[i + 1U])) {
                const std::uint32_t cp = 0x10000U +
                    ((static_cast<std::uint32_t>(u - 0xD800U) << 10) |
                     static_cast<std::uint32_t>(raw[i + 1U] - 0xDC00U));
                if (IsAllowedCodepoint(cp)) {
                    filtered.push_back(u);
                    filtered.push_back(raw[i + 1U]);
                }
                ++i;
                continue;
            }
            if (u == u'\r') {
                if (i + 1U < raw.size() && raw[i + 1U] == u'\n') continue;
                if (multiline_) filtered.push_back(u'\n');
                continue;
            }
            if (IsAllowedCodepoint(static_cast<std::uint32_t>(u))) filtered.push_back(u);
        }
        if (filtered.empty()) return false;

        const std::size_t smin = SelMin();
        const std::size_t smax = SelMax();
        const std::size_t after_del = buf_.size() - (smax - smin);
        if (max_length_ > 0) {
            if (after_del >= max_length_) return false;
            filtered = TruncateUtf16(filtered, max_length_ - after_del);
            if (filtered.empty()) return false;
        }
        if (smax > smin) buf_.erase(smin, smax - smin);
        buf_.insert(smin, filtered);
        sel_start_ = smin + filtered.size();
        sel_end_ = sel_start_;
        return true;
    }

    bool Backspace() noexcept {
        pending_high_surrogate_ = 0;
        if (HasSelection()) {
            const std::size_t smin = SelMin();
            buf_.erase(smin, SelMax() - smin);
            sel_start_ = smin;
            sel_end_ = smin;
            return true;
        }
        if (sel_end_ == 0) return false;
        const std::size_t prev = PrevCharPos(sel_end_);
        buf_.erase(prev, sel_end_ - prev);
        sel_start_ = prev;
        sel_end_ = prev;
        return true;
    }

    bool Delete() noexcept {
        pending_high_surrogate_ = 0;
        if (HasSelection()) {
            const std::size_t smin = SelMin();
            buf_.erase(smin, SelMax() - smin);
            sel_start_ = smin;
            sel_end_ = smin;
            return true;
        }
        if (sel_end_ >= buf_.size()) return false;
        const std::size_t next = NextCharPos(sel_end_);
        buf_.erase(sel_end_, next - sel_end_);
        sel_start_ = sel_end_;
        return true;
    }

    bool MoveLeft(bool shift = false) noexcept {
        pending_high_surrogate_ = 0;
        if (!shift && HasSelection()) {
            sel_start_ = SelMin();
            sel_end_ = sel_start_;
            return true;
        }
        const std::size_t next = PrevCharPos(sel_end_);
        if (shift) {
            if (next == sel_end_) return false;
            sel_end_ = next;
            return true;
        }
        if (next == sel_end_ && sel_start_ == sel_end_) return false;
        sel_start_ = next;
        sel_end_ = next;
        return true;
    }

    bool MoveRight(bool shift = false) noexcept {
        pending_high_surrogate_ = 0;
        if (!shift && HasSelection()) {
            sel_start_ = SelMax();
            sel_end_ = sel_start_;
            return true;
        }
        const std::size_t next = NextCharPos(sel_end_);
        if (shift) {
            if (next == sel_end_) return false;
            sel_end_ = next;
            return true;
        }
        if (next == sel_end_ && sel_start_ == sel_end_) return false;
        sel_start_ = next;
        sel_end_ = next;
        return true;
    }

    bool MoveHome(bool shift = false) noexcept {
        pending_high_surrogate_ = 0;
        if (shift) {
            if (sel_end_ == 0) return false;
            sel_end_ = 0;
            return true;
        }
        if (sel_start_ == 0 && sel_end_ == 0) return false;
        sel_start_ = 0;
        sel_end_ = 0;
        return true;
    }

    bool MoveEnd(bool shift = false) noexcept {
        pending_high_surrogate_ = 0;
        const std::size_t end = buf_.size();
        if (shift) {
            if (sel_end_ == end) return false;
            sel_end_ = end;
            return true;
        }
        if (sel_start_ == end && sel_end_ == end) return false;
        sel_start_ = end;
        sel_end_ = end;
        return true;
    }

    bool SelectAll() noexcept {
        pending_high_surrogate_ = 0;
        if (sel_start_ == 0 && sel_end_ == buf_.size()) return false;
        sel_start_ = 0;
        sel_end_ = buf_.size();
        return true;
    }

    [[nodiscard]] std::string CopySelectedUtf8() const {
        if (!HasSelection()) return {};
        const std::size_t smin = SelMin();
        return nemc::Utf16ToUtf8(std::u16string_view(buf_).substr(smin, SelMax() - smin));
    }

    [[nodiscard]] std::string CutSelectedUtf8() {
        pending_high_surrogate_ = 0;
        if (!HasSelection()) return {};
        std::string out = CopySelectedUtf8();
        const std::size_t smin = SelMin();
        buf_.erase(smin, SelMax() - smin);
        sel_start_ = smin;
        sel_end_ = smin;
        return out;
    }

    [[nodiscard]] std::string TextUtf8() const { return nemc::Utf16ToUtf8(buf_); }
    [[nodiscard]] const std::u16string& TextUtf16() const noexcept { return buf_; }
    [[nodiscard]] std::size_t Utf16Length() const noexcept { return buf_.size(); }
    [[nodiscard]] std::int32_t SelectionStart() const noexcept { return static_cast<std::int32_t>(SelMin()); }
    [[nodiscard]] std::int32_t SelectionEnd() const noexcept { return static_cast<std::int32_t>(SelMax()); }
    [[nodiscard]] std::int32_t CaretPosition() const noexcept { return static_cast<std::int32_t>(sel_end_); }
    [[nodiscard]] bool HasSelection() const noexcept { return sel_start_ != sel_end_; }
    [[nodiscard]] std::size_t MaxLength() const noexcept { return max_length_; }
    [[nodiscard]] bool IsNumbersOnly() const noexcept { return numbers_only_; }
    [[nodiscard]] bool IsMultiline() const noexcept { return multiline_; }

private:
    static constexpr bool IsHighSurrogate(char16_t c) noexcept { return c >= 0xD800U && c <= 0xDBFFU; }
    static constexpr bool IsLowSurrogate(char16_t c) noexcept { return c >= 0xDC00U && c <= 0xDFFFU; }

    [[nodiscard]] std::size_t SelMin() const noexcept { return std::min(sel_start_, sel_end_); }
    [[nodiscard]] std::size_t SelMax() const noexcept { return std::max(sel_start_, sel_end_); }

    [[nodiscard]] bool IsAllowedCodepoint(std::uint32_t cp) const noexcept {
        if (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) return false;
        if (cp == '\n') return multiline_ && !numbers_only_;
        if (cp < 0x20U || cp == 0x7FU) return false;
        if (numbers_only_) {
            return (cp >= '0' && cp <= '9') || cp == '-' || cp == '.';
        }
        return true;
    }

    [[nodiscard]] std::size_t ClampBoundary(std::int32_t raw_pos) const noexcept {
        if (raw_pos <= 0) return 0U;
        std::size_t pos = std::min<std::size_t>(static_cast<std::size_t>(raw_pos), buf_.size());
        if (pos > 0 && pos < buf_.size() && IsHighSurrogate(buf_[pos - 1U]) && IsLowSurrogate(buf_[pos])) {
            --pos;
        }
        return pos;
    }

    [[nodiscard]] std::size_t PrevCharPos(std::size_t pos) const noexcept {
        if (pos == 0) return 0U;
        if (pos >= 2U && IsLowSurrogate(buf_[pos - 1U]) && IsHighSurrogate(buf_[pos - 2U])) return pos - 2U;
        return pos - 1U;
    }

    [[nodiscard]] std::size_t NextCharPos(std::size_t pos) const noexcept {
        if (pos >= buf_.size()) return buf_.size();
        if (pos + 1U < buf_.size() && IsHighSurrogate(buf_[pos]) && IsLowSurrogate(buf_[pos + 1U])) return pos + 2U;
        return pos + 1U;
    }

    static std::u16string TruncateUtf16(std::u16string s, std::size_t limit) {
        if (limit == 0 || s.size() <= limit) return s;
        std::size_t n = limit;
        if (n > 0 && IsHighSurrogate(s[n - 1U]) && IsLowSurrogate(s[n])) --n;
        s.resize(n);
        return s;
    }

    std::u16string buf_;
    std::size_t sel_start_ = 0;
    std::size_t sel_end_ = 0;
    std::size_t max_length_ = 0;
    bool numbers_only_ = false;
    bool multiline_ = false;
    char16_t pending_high_surrogate_ = 0;
};

} // namespace nemc::thunk
