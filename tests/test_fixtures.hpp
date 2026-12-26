// SPDX-License-Identifier: Apache-2.0
// Synthetic in-memory ELF64 and Stored ZIP test fixtures for CTest unit tests.
#pragma once

#include "nemc/byob/apk_extractor.hpp"
#include "nemc/elf/elf64.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace nemc::test_fixtures {

template <typename T>
inline void WriteLE(std::vector<std::uint8_t>& buf, std::size_t off, T val) {
    std::memcpy(buf.data() + off, &val, sizeof(T));
}

template <typename T>
inline void AppendLE(std::vector<std::uint8_t>& buf, T val) {
    const std::size_t pos = buf.size();
    buf.resize(pos + sizeof(T));
    std::memcpy(buf.data() + pos, &val, sizeof(T));
}

inline std::vector<std::uint8_t> BuildSyntheticArm64Elf() {
    std::vector<std::uint8_t> elf(0x8000, 0);

    elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2; elf[5] = 1; elf[6] = 1;
    WriteLE<std::uint16_t>(elf, 16, 3);
    WriteLE<std::uint16_t>(elf, 18, nemc::elf::kEmAArch64);
    WriteLE<std::uint32_t>(elf, 20, 1);
    WriteLE<std::uint64_t>(elf, 32, 64);
    WriteLE<std::uint16_t>(elf, 52, 64);
    WriteLE<std::uint16_t>(elf, 54, 56);
    WriteLE<std::uint16_t>(elf, 56, 2);

    WriteLE<std::uint32_t>(elf, 64 + 0, nemc::elf::kPtLoad);
    WriteLE<std::uint32_t>(elf, 64 + 4, nemc::elf::kPfR | nemc::elf::kPfW);
    WriteLE<std::uint64_t>(elf, 64 + 32, 0x8000);
    WriteLE<std::uint64_t>(elf, 64 + 40, 0x8000);
    WriteLE<std::uint64_t>(elf, 64 + 48, 0x4000);

    WriteLE<std::uint32_t>(elf, 120 + 0, nemc::elf::kPtDynamic);
    WriteLE<std::uint32_t>(elf, 120 + 4, nemc::elf::kPfR | nemc::elf::kPfW);
    WriteLE<std::uint64_t>(elf, 120 + 8, 0x1000);
    WriteLE<std::uint64_t>(elf, 120 + 16, 0x1000);
    WriteLE<std::uint64_t>(elf, 120 + 24, 0x1000);
    WriteLE<std::uint64_t>(elf, 120 + 32, 0x100);
    WriteLE<std::uint64_t>(elf, 120 + 40, 0x100);
    WriteLE<std::uint64_t>(elf, 120 + 48, 8);

    const std::string strtab = std::string("\0JNI_OnLoad\0ANativeWindow_getWidth\0", 35);
    std::memcpy(elf.data() + 0x2000, strtab.data(), strtab.size());

    WriteLE<std::uint32_t>(elf, 0x2200, 1);
    WriteLE<std::uint32_t>(elf, 0x2204, 3);

    WriteLE<std::uint32_t>(elf, 0x2400 + 24 + 0, 1);
    elf[0x2400 + 24 + 4] = (nemc::elf::kStbGlobal << 4) | 2;
    WriteLE<std::uint16_t>(elf, 0x2400 + 24 + 6, 1);
    WriteLE<std::uint64_t>(elf, 0x2400 + 24 + 8, 0x4000);

    WriteLE<std::uint32_t>(elf, 0x2400 + 48 + 0, 12);
    elf[0x2400 + 48 + 4] = (nemc::elf::kStbGlobal << 4) | 2;
    WriteLE<std::uint16_t>(elf, 0x2400 + 48 + 6, 0);

    WriteLE<std::uint64_t>(elf, 0x2600 + 0, 0x5000);
    WriteLE<std::uint64_t>(elf, 0x2600 + 8, nemc::elf::kRAArch64Relative);
    WriteLE<std::int64_t>(elf,  0x2600 + 16, 0x4000);

    WriteLE<std::uint64_t>(elf, 0x2600 + 24 + 0, 0x5008);
    WriteLE<std::uint64_t>(elf, 0x2600 + 24 + 8, (2ULL << 32) | nemc::elf::kRAArch64JumpSlot);

    std::size_t d = 0x1000;
    auto push_dyn = [&](std::int64_t tag, std::uint64_t val) {
        WriteLE<std::int64_t>(elf, d, tag);
        WriteLE<std::uint64_t>(elf, d + 8, val);
        d += 16;
    };
    push_dyn(nemc::elf::kDtStrtab, 0x2000);
    push_dyn(nemc::elf::kDtStrSz, strtab.size());
    push_dyn(nemc::elf::kDtHash, 0x2200);
    push_dyn(nemc::elf::kDtSymtab, 0x2400);
    push_dyn(nemc::elf::kDtRela, 0x2600);
    push_dyn(nemc::elf::kDtRelaSz, 48);
    push_dyn(nemc::elf::kDtRelaEnt, 24);
    push_dyn(nemc::elf::kDtNull, 0);

    return elf;
}

inline std::vector<std::uint8_t> BuildSyntheticStoredZip(
    const std::vector<std::pair<std::string, std::string>>& entries) {
    std::vector<std::uint8_t> out;
    struct Rec { std::string name; std::uint32_t crc; std::uint32_t sz; std::uint32_t lfh_off; };
    std::vector<Rec> recs;

    for (const auto& [name, content] : entries) {
        const auto off = static_cast<std::uint32_t>(out.size());
        const auto sz = static_cast<std::uint32_t>(content.size());
        const auto crc = nemc::byob::ApkExtractor::ComputeCrc32(
            reinterpret_cast<const std::uint8_t*>(content.data()), content.size());
        AppendLE<std::uint32_t>(out, 0x04034B50U);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, crc);
        AppendLE<std::uint32_t>(out, sz);
        AppendLE<std::uint32_t>(out, sz);
        AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(name.size()));
        AppendLE<std::uint16_t>(out, 0);
        out.insert(out.end(), name.begin(), name.end());
        out.insert(out.end(), content.begin(), content.end());
        recs.push_back(Rec{name, crc, sz, off});
    }

    const auto cd_off = static_cast<std::uint32_t>(out.size());
    for (const auto& r : recs) {
        AppendLE<std::uint32_t>(out, 0x02014B50U);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 20);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, r.crc);
        AppendLE<std::uint32_t>(out, r.sz);
        AppendLE<std::uint32_t>(out, r.sz);
        AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(r.name.size()));
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint16_t>(out, 0);
        AppendLE<std::uint32_t>(out, 0);
        AppendLE<std::uint32_t>(out, r.lfh_off);
        out.insert(out.end(), r.name.begin(), r.name.end());
    }
    const auto cd_sz = static_cast<std::uint32_t>(out.size() - cd_off);
    AppendLE<std::uint32_t>(out, 0x06054B50U);
    AppendLE<std::uint16_t>(out, 0);
    AppendLE<std::uint16_t>(out, 0);
    AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(recs.size()));
    AppendLE<std::uint16_t>(out, static_cast<std::uint16_t>(recs.size()));
    AppendLE<std::uint32_t>(out, cd_sz);
    AppendLE<std::uint32_t>(out, cd_off);
    AppendLE<std::uint16_t>(out, 0);
    return out;
}

} // namespace nemc::test_fixtures
