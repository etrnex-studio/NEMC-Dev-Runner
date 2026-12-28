# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.24)

project(NEMC-Dev-Runner
    VERSION 0.3.0
    DESCRIPTION "Open-source BYOB cross-platform runtime for NetEase Minecraft Dev-Edition Android ARM64 libminecraftpe.so"
    LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(NEMC_BUILD_TESTS "Build CTest unit test suite" ON)
option(NEMC_ENABLE_DYNARMIC "Fetch and link h-sumiya/dynarmic (0BSD+MIT) ARM64 JIT backend" OFF)
option(NEMC_DYNARMIC_SHARED_CACHE "Enable SharedCodeCache + Tier-0 baseline + disk persistence on x86_64" ON)
option(NEMC_ENABLE_SDL3 "Fetch and link SDL3 (zlib) desktop window/input/audio backend" OFF)

# ---------- Core Runtime Static Library ----------
add_library(nemc_runtime STATIC
    src/common/atomic_file.cpp
    src/common/device_profile.cpp
    src/common/host_thread_qos.cpp
    src/common/json_mini.cpp
    src/common/log.cpp
    src/common/mock_proxy_config.cpp
    src/common/process_memory.cpp
    src/common/profile_store.cpp
    src/byob/apk_extractor.cpp
    src/byob/apk_asset_store.cpp
    src/byob/zip/inflate.cpp
    src/byob/zip/zip_reader.cpp
    src/mem/fastmem_arena.cpp
    src/elf/elf64.cpp
    src/elf/linker.cpp
    src/elf/linker_reloc.cpp
    src/thunk/thunk_table.cpp
    src/thunk/bionic_shim.cpp
    src/thunk/bionic/mem/bionic_data.cpp
    src/thunk/bionic/mem/bionic_mem.cpp
    src/thunk/bionic/string/bionic_string_wchar.cpp
    src/thunk/bionic/string/bionic_locale_wchar.cpp
    src/thunk/bionic/io/bionic_io.cpp
    src/thunk/bionic/sync/bionic_pthread.cpp
    src/thunk/bionic/sys/bionic_sys.cpp
    src/thunk/bionic/sys/bionic_math_zlib.cpp
    src/thunk/android_ndk_shim.cpp
    src/thunk/android/asset_manager_shim.cpp
    src/thunk/android/audio/aaudio_shim.cpp
    src/thunk/graphics/headless/headless_graphics_backend.cpp
    src/thunk/graphics/font/win32_dwrite_font_rasterizer.cpp
    src/thunk/graphics/font/win32_font_rasterizer.cpp
    src/thunk/graphics/shader/glsl_es_translator.cpp
    src/thunk/graphics/win32/desktop_graphics_backend.cpp
    src/thunk/graphics/win32/dispatch/desktop_backend_gl_ops.cpp
    src/thunk/graphics/thunks/egl_gles_thunk.cpp
    src/thunk/graphics/thunks/gles_shader_thunk.cpp
    src/thunk/graphics/thunks/gles_draw_thunk.cpp
    src/jni/jvm/fake_jvm.cpp
    src/jni/jvm/jni_env_methods.cpp
    src/jni/jvm/jni_env_fields.cpp
    src/jni/jvm/jni_env_arrays_strings.cpp
    src/jni/jvm/jni_input_events.cpp
    src/jni/jvm/jni_security.cpp
    src/jni/storage/shared_prefs_store.cpp
    src/jni/storage/shared_prefs_jni.cpp
    src/jni/platform/jni_app_platform.cpp
    src/jni/platform/jni_textbox_clipboard.cpp
    src/jni/cocos/jni_cocos_bridge.cpp
    src/jni/lobby/jni_lobby_bridge.cpp
    src/jni/lobby/jni_http_client.cpp
    src/jni/activity/main_activity_bridge.cpp
    src/jit/cpu_backend.cpp
    src/jit/syscall/linux_syscall.cpp
    src/jit/syscall/linux_syscall_io_mem.cpp
    src/jit/dynarmic/dynarmic_callbacks.cpp
    src/jit/dynarmic/dynarmic_backend.cpp
    src/jit/dynarmic/dynarmic_threads.cpp
    src/runtime/engine.cpp
    src/runtime/engine_run.cpp
    src/runtime/launcher/mock_endpoint_guard.cpp
    src/runtime/launcher/lobby_mock_bridge.cpp
)

target_include_directories(nemc_runtime
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(MSVC)
    target_compile_options(nemc_runtime PUBLIC /W4 /permissive- /utf-8 /Zc:__cplusplus /external:W0)
    target_compile_definitions(nemc_runtime PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(nemc_runtime PUBLIC -Wall -Wextra -Wpedantic)
endif()
if(WIN32)
    target_link_libraries(nemc_runtime PRIVATE bcrypt ws2_32 winmm ole32)
endif()

# ---------- Optional Permissive Backends (0BSD / BSL-1.0 / zlib) ----------
if(NEMC_ENABLE_DYNARMIC)
    include(FetchContent)
    if(POLICY CMP0167)
        cmake_policy(SET CMP0167 OLD)
    endif()
    set(_nemc_fc_system "")
    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.25")
        set(_nemc_fc_system SYSTEM)
    endif()

    find_package(Boost 1.57 QUIET)
    if(NOT Boost_FOUND)
        # Header-only Boost subset (BSL-1.0) required by Dynarmic's ICL/variant headers.
        FetchContent_Declare(
            ext_boost
            GIT_REPOSITORY https://github.com/azahar-emu/ext-boost.git
            GIT_TAG        master
            GIT_SHALLOW    TRUE
            ${_nemc_fc_system}
        )
        FetchContent_MakeAvailable(ext_boost)
        if(EXISTS "${ext_boost_SOURCE_DIR}/boost/version.hpp")
            set(Boost_INCLUDE_DIR "${ext_boost_SOURCE_DIR}" CACHE PATH "" FORCE)
        endif()
    endif()

    set(DYNARMIC_TESTS OFF CACHE BOOL "" FORCE)
    set(DYNARMIC_FRONTENDS "A64" CACHE STRING "" FORCE)
    set(DYNARMIC_USE_BUNDLED_EXTERNALS ON CACHE BOOL "" FORCE)
    set(DYNARMIC_WARNINGS_AS_ERRORS OFF CACHE BOOL "" FORCE)
    set(DYNARMIC_IGNORE_ASSERTS ON CACHE BOOL "" FORCE)
    option(A2E_DYNARMIC_SHARDED_MONITOR "Use sharded exclusive monitor in Dynarmic" ON)
    set(A2E_DYNARMIC_PAGE_RANGE_INDEX ON CACHE BOOL "" FORCE)
    set(A2E_DYNARMIC_LINEAR_IDENTITIES ON CACHE BOOL "" FORCE)
    set(DYNARMIC_NEMC_SHARED_CACHE ${NEMC_DYNARMIC_SHARED_CACHE} CACHE BOOL "" FORCE)
    include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/apply_dynarmic_patches.cmake)
    if(DEFINED FETCHCONTENT_SOURCE_DIR_DYNARMIC AND EXISTS "${FETCHCONTENT_SOURCE_DIR_DYNARMIC}")
        nemc_apply_dynarmic_patches("${FETCHCONTENT_SOURCE_DIR_DYNARMIC}")
    elseif(EXISTS "${CMAKE_BINARY_DIR}/_deps/dynarmic-src")
        nemc_apply_dynarmic_patches("${CMAKE_BINARY_DIR}/_deps/dynarmic-src")
    endif()
    FetchContent_Declare(
        dynarmic
        GIT_REPOSITORY https://github.com/h-sumiya/dynarmic.git
        GIT_TAG        91b91175be4ea35733da9e40329fad3adef7dfcc
        PATCH_COMMAND  "${CMAKE_COMMAND}"
                       "-DDYNARMIC_SRC_DIR=<SOURCE_DIR>"
                       -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/apply_dynarmic_patches.cmake"
        ${_nemc_fc_system}
    )
    FetchContent_MakeAvailable(dynarmic)
    nemc_apply_dynarmic_patches("${dynarmic_SOURCE_DIR}")
    if(TARGET dynarmic::dynarmic)
        target_link_libraries(nemc_runtime PUBLIC dynarmic::dynarmic)
    else()
        target_link_libraries(nemc_runtime PUBLIC dynarmic)
    endif()
    target_compile_definitions(nemc_runtime PUBLIC NEMC_HAS_DYNARMIC=1)
    if(NEMC_DYNARMIC_SHARED_CACHE AND (CMAKE_SYSTEM_PROCESSOR MATCHES "AMD64|amd64|x86_64|x64|X64"))
        target_compile_definitions(nemc_runtime PUBLIC NEMC_HAS_SHARED_CODE_CACHE=1)
    endif()
endif()

if(NEMC_ENABLE_SDL3)
    include(FetchContent)
    set(SDL_TEST_LIBRARY OFF CACHE BOOL "" FORCE)
    set(SDL_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        SDL3
        GIT_REPOSITORY https://github.com/libsdl-org/SDL.git
        GIT_TAG        release-3.2.8
        GIT_SHALLOW    TRUE
    )
    FetchContent_MakeAvailable(SDL3)
    target_link_libraries(nemc_runtime PUBLIC SDL3::SDL3-static)
    target_compile_definitions(nemc_runtime PUBLIC NEMC_HAS_SDL3=1)
endif()

# Copy MSVC ASan runtime DLL next to executables so ctest/CLI runs without VS PATH setup.
function(nemc_copy_msvc_asan_runtime target_name)
    if(NOT MSVC)
        return()
    endif()
    set(_nemc_all_cxx_flags
        "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_DEBUG} ${CMAKE_CXX_FLAGS_RELEASE} ${CMAKE_CXX_FLAGS_RELWITHDEBINFO} ${CMAKE_CXX_FLAGS_MINSIZEREL}")
    if(NOT NEMC_ENABLE_ASAN AND NOT (_nemc_all_cxx_flags MATCHES "/fsanitize=address"))
        return()
    endif()
    get_filename_component(_nemc_msvc_bin_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
    set(_nemc_asan_rel "${_nemc_msvc_bin_dir}/clang_rt.asan_dynamic-x86_64.dll")
    set(_nemc_asan_dbg "${_nemc_msvc_bin_dir}/clang_rt.asan_dbg_dynamic-x86_64.dll")
    if(EXISTS "${_nemc_asan_rel}")
        if(EXISTS "${_nemc_asan_dbg}")
            set(_nemc_asan_dll "$<IF:$<CONFIG:Debug>,${_nemc_asan_dbg},${_nemc_asan_rel}>")
        else()
            set(_nemc_asan_dll "${_nemc_asan_rel}")
        endif()
        add_custom_command(TARGET ${target_name} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${_nemc_asan_dll}"
                "$<TARGET_FILE_DIR:${target_name}>"
            COMMENT "Copying MSVC ASan runtime DLL next to ${target_name}"
        )
    endif()
endfunction()

# ---------- CLI Executable ----------
add_executable(nemc-dev-runner src/main.cpp)
target_include_directories(nemc-dev-runner PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(nemc-dev-runner PRIVATE nemc_runtime)
if(WIN32)
    target_link_libraries(nemc-dev-runner PRIVATE shell32)
endif()
nemc_copy_msvc_asan_runtime(nemc-dev-runner)

# ---------- Tests ----------
if(NEMC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
