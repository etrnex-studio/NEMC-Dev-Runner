# SPDX-License-Identifier: Apache-2.0
# Apply unified C++ patches from patches/dynarmic/*.patch to fetched h-sumiya/dynarmic
# idempotently via a HEAD+patch SHA-256 stamp (supports script mode, PATCH_COMMAND, and upgrades).

function(nemc_apply_dynarmic_patches dynarmic_src_dir)
    if(NOT EXISTS "${dynarmic_src_dir}/src/dynarmic/backend/x64/a64_jitstate.h")
        return()
    endif()

    if(DEFINED PATCH_DIR AND NOT "${PATCH_DIR}" STREQUAL "")
        set(_patch_dir "${PATCH_DIR}")
    else()
        set(_patch_dir "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../patches/dynarmic")
    endif()

    file(GLOB _patches LIST_DIRECTORIES FALSE "${_patch_dir}/*.patch")
    list(SORT _patches)
    if(NOT _patches)
        message(FATAL_ERROR "[NEMC] No Dynarmic patches found in ${_patch_dir}")
    endif()

    find_package(Git QUIET)
    if(NOT GIT_FOUND)
        message(FATAL_ERROR "[NEMC] git is required to apply patches/dynarmic/*.patch")
    endif()

    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C "${dynarmic_src_dir}" rev-parse HEAD
        RESULT_VARIABLE _head_rc
        OUTPUT_VARIABLE _head_sha
        ERROR_VARIABLE _head_err
        OUTPUT_STRIP_TRAILING_WHITESPACE
    )
    if(NOT _head_rc EQUAL 0 OR "${_head_sha}" STREQUAL "")
        message(FATAL_ERROR "[NEMC] git rev-parse HEAD failed in ${dynarmic_src_dir}: ${_head_err}")
    endif()

    set(_manifest "HEAD:${_head_sha}\n")
    foreach(_p IN LISTS _patches)
        get_filename_component(_name "${_p}" NAME)
        file(SHA256 "${_p}" _digest)
        string(APPEND _manifest "${_name}:${_digest}\n")
    endforeach()
    string(SHA256 _expected_hash "${_manifest}")

    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C "${dynarmic_src_dir}" diff --quiet
        RESULT_VARIABLE _diff_rc
    )

    set(_stamp_file "${dynarmic_src_dir}/.nemc_patches.sha256")
    if(EXISTS "${_stamp_file}" AND NOT _diff_rc EQUAL 0)
        file(READ "${_stamp_file}" _current_hash)
        string(STRIP "${_current_hash}" _current_hash)
        if(_current_hash STREQUAL _expected_hash)
            return()
        endif()
    endif()

    # Invalidate any prior stamp before mutating the worktree so mid-series failure never leaves a stale stamp.
    file(REMOVE "${_stamp_file}")

    # Reset tracked files if upgrading from legacy CMake overlays or an earlier patch revision.
    if(NOT _diff_rc EQUAL 0)
        message(STATUS "[NEMC] Resetting modified tracked files in ${dynarmic_src_dir} before applying patch series")
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" -C "${dynarmic_src_dir}" checkout -- .
            RESULT_VARIABLE _reset_rc
            ERROR_VARIABLE _reset_err
        )
        if(NOT _reset_rc EQUAL 0)
            message(FATAL_ERROR "[NEMC] git checkout -- . failed in ${dynarmic_src_dir}: ${_reset_err}")
        endif()
    endif()

    list(LENGTH _patches _patch_count)
    foreach(_p IN LISTS _patches)
        get_filename_component(_name "${_p}" NAME)
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" -C "${dynarmic_src_dir}" apply --whitespace=nowarn "${_p}"
            RESULT_VARIABLE _apply_rc
            ERROR_VARIABLE _apply_err
        )
        if(NOT _apply_rc EQUAL 0)
            message(FATAL_ERROR "[NEMC] Failed to apply Dynarmic patch ${_name}:\n${_apply_err}")
        endif()
    endforeach()

    file(WRITE "${_stamp_file}" "${_expected_hash}\n")
    message(STATUS "[NEMC] Applied ${_patch_count} Dynarmic patches (head=${_head_sha}, sha256=${_expected_hash})")
endfunction()

if(CMAKE_SCRIPT_MODE_FILE)
    if(NOT DEFINED DYNARMIC_SRC_DIR OR "${DYNARMIC_SRC_DIR}" STREQUAL "")
        message(FATAL_ERROR "[NEMC] -DDYNARMIC_SRC_DIR=<path> is required in script mode")
    endif()
    nemc_apply_dynarmic_patches("${DYNARMIC_SRC_DIR}")
endif()
