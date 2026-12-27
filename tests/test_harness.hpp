// SPDX-License-Identifier: Apache-2.0
// Minimal CTest assertion macro and M2 live ARM64 test entrypoint.
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>

#define EXPECT(cond)                                                                                \
    do {                                                                                            \
        if (!(cond)) {                                                                              \
            throw std::runtime_error(std::string("Assertion failed at ") + __FILE__ + ":" +         \
                                     std::to_string(__LINE__) + ": " #cond);                        \
        }                                                                                           \
    } while (0)

inline std::uint16_t DecodeStubThunkId(std::uint32_t insn) noexcept {
    return static_cast<std::uint16_t>(((insn >> 5) & 0xFFFFU) & 0x7FFFU);
}

void RunM2LiveArm64Tests();
void RunM3LiveTests();
void RunM4LiveTests();
void RunM5LiveTests();
void RunM6LiveTests();
void RunM7LiveTests();
void RunM8LiveTests();
void RunM9LiveTests();
void RunM10LiveTests();
void RunM11LiveTests();
void RunM11LobbyTests();
void RunM11IoZlibTests();
void RunM12Tier1Tests();
void RunM12Tier2Tests();
void RunM13StorageTests();
void RunM13FontTests();
void RunM13LobbyStabilityTests();
void RunM13InputWorldTests();
void RunM13CliTests();
void RunImeTextboxTests();
void RunNetBionicTests();
void RunUxInputCliTests();
void RunServerJitTests();
void RunModMountTests();
void RunAudioAAudioTests();
void RunArm64LseAtomicsTests();
