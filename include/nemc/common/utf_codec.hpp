// SPDX-License-Identifier: Apache-2.0
// L0 standalone UTF-8 <-> UTF-16 (and Win32 UTF-16 wstring) codec with full surrogate-pair support.
// Zero OS/Win32 API dependencies; invalid sequences map deterministically to U+FFFD.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace nemc {

inline void AppendCodepointUtf8(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

[[nodiscard]] inline std::u16string Utf8ToUtf16(std::string_view utf8) {
    std::u16string out;
    out.reserve(utf8.size());
    std::size_t i = 0;
    const std::size_t n = utf8.size();
    while (i < n) {
        const std::uint8_t b0 = static_cast<std::uint8_t>(utf8[i]);
        std::uint32_t cp = 0xFFFDU;
        if (b0 < 0x80U) {
            cp = b0;
            i += 1U;
        } else if ((b0 & 0xE0U) == 0xC0U && i + 1U < n) {
            const std::uint8_t b1 = static_cast<std::uint8_t>(utf8[i + 1U]);
            if ((b1 & 0xC0U) == 0x80U) {
                const std::uint32_t v = ((static_cast<std::uint32_t>(b0 & 0x1FU) << 6) |
                                         static_cast<std::uint32_t>(b1 & 0x3FU));
                cp = (v >= 0x80U) ? v : 0xFFFDU;
                i += 2U;
            } else {
                i += 1U;
            }
        } else if ((b0 & 0xF0U) == 0xE0U && i + 2U < n) {
            const std::uint8_t b1 = static_cast<std::uint8_t>(utf8[i + 1U]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(utf8[i + 2U]);
            if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U) {
                const std::uint32_t v = ((static_cast<std::uint32_t>(b0 & 0x0FU) << 12) |
                                         (static_cast<std::uint32_t>(b1 & 0x3FU) << 6) |
                                         static_cast<std::uint32_t>(b2 & 0x3FU));
                cp = (v >= 0x800U && (v < 0xD800U || v > 0xDFFFU)) ? v : 0xFFFDU;
                i += 3U;
            } else {
                i += 1U;
            }
        } else if ((b0 & 0xF8U) == 0xF0U && i + 3U < n) {
            const std::uint8_t b1 = static_cast<std::uint8_t>(utf8[i + 1U]);
            const std::uint8_t b2 = static_cast<std::uint8_t>(utf8[i + 2U]);
            const std::uint8_t b3 = static_cast<std::uint8_t>(utf8[i + 3U]);
            if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U && (b3 & 0xC0U) == 0x80U) {
                const std::uint32_t v = ((static_cast<std::uint32_t>(b0 & 0x07U) << 18) |
                                         (static_cast<std::uint32_t>(b1 & 0x3FU) << 12) |
                                         (static_cast<std::uint32_t>(b2 & 0x3FU) << 6) |
                                         static_cast<std::uint32_t>(b3 & 0x3FU));
                cp = (v >= 0x10000U && v <= 0x10FFFFU) ? v : 0xFFFDU;
                i += 4U;
            } else {
                i += 1U;
            }
        } else {
            i += 1U;
        }
        if (cp <= 0xFFFFU) {
            out.push_back(static_cast<char16_t>(cp));
        } else {
            const std::uint32_t adj = cp - 0x10000U;
            out.push_back(static_cast<char16_t>(0xD800U | (adj >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00U | (adj & 0x3FFU)));
        }
    }
    return out;
}

[[nodiscard]] inline std::string Utf16ToUtf8(std::u16string_view utf16) {
    std::string out;
    out.reserve(utf16.size());
    const std::size_t n = utf16.size();
    for (std::size_t i = 0; i < n; ++i) {
        std::uint32_t cp = static_cast<std::uint32_t>(utf16[i]);
        if (cp >= 0xD800U && cp <= 0xDBFFU) {
            if (i + 1U < n) {
                const std::uint32_t lo = static_cast<std::uint32_t>(utf16[i + 1U]);
                if (lo >= 0xDC00U && lo <= 0xDFFFU) {
                    cp = 0x10000U + (((cp - 0xD800U) << 10) | (lo - 0xDC00U));
                    ++i;
                } else {
                    cp = 0xFFFDU;
                }
            } else {
                cp = 0xFFFDU;
            }
        } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
            cp = 0xFFFDU;
        }
        AppendCodepointUtf8(out, cp);
    }
    return out;
}

#ifdef _WIN32
[[nodiscard]] inline std::wstring Utf8ToWide(std::string_view utf8) {
    const std::u16string u16 = Utf8ToUtf16(utf8);
    std::wstring w;
    w.reserve(u16.size());
    for (const char16_t ch : u16) w.push_back(static_cast<wchar_t>(ch));
    return w;
}

[[nodiscard]] inline std::string WideToUtf8(std::wstring_view wide) {
    std::u16string u16;
    u16.reserve(wide.size());
    for (const wchar_t ch : wide) u16.push_back(static_cast<char16_t>(ch));
    return Utf16ToUtf8(u16);
}
#endif

} // namespace nemc
