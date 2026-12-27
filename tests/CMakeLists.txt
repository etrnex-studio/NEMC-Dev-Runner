# SPDX-License-Identifier: Apache-2.0
add_executable(nemc_tests test_main.cpp test_m2_live.cpp test_m3_live.cpp test_m4_live.cpp test_m5_live.cpp test_m6_live.cpp test_m7_live.cpp test_m8_live.cpp test_m9_live.cpp test_m10_live.cpp test_m11_live.cpp test_m11_lobby.cpp test_m11_io_zlib.cpp test_m12_tier1.cpp test_m12_tier2.cpp test_m13_storage.cpp test_m13_font.cpp test_m13_lobby_stability.cpp test_m13_input_world.cpp test_m13_cli.cpp test_ime_textbox.cpp test_net_bionic.cpp test_ux_input_cli.cpp test_server_jit.cpp test_mod_mount.cpp test_audio_aaudio.cpp test_arm64_lse_atomics.cpp)
target_link_libraries(nemc_tests PRIVATE nemc_runtime)
if(WIN32)
    target_link_libraries(nemc_tests PRIVATE bcrypt ws2_32)
endif()
nemc_copy_msvc_asan_runtime(nemc_tests)
add_test(NAME nemc_core_unit_tests COMMAND nemc_tests)
