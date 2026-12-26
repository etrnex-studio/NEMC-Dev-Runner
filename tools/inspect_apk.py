#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Phase-0 APK/ELF64 Static Readiness & Compliance Inspector
Zero-dependency Python 3 stdlib tool for inspecting Android APKs (or extracted directories)
targeting ARM64 native execution / binary translation runtimes (Windows x64, Linux, macOS Apple Silicon).

Strictly read-only & compliance-safe: inspects ELF headers, dynamic sections, symbol tables,
and instruction patterns without dumping proprietary game assets or secrets.
"""

from __future__ import annotations

import argparse
import array
import collections
import datetime
import hashlib
import io
import json
import os
import pathlib
import re
import struct
import sys
import tempfile
import zipfile
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Tuple

# ---------------------------------------------------------------------------
# ELF Constants
# ---------------------------------------------------------------------------
ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

EM_NAMES = {
    3: "x86",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

PT_LOAD = 1
PT_DYNAMIC = 2
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_DYNSYM = 11
SHF_EXECINSTR = 0x4

DT_NULL = 0
DT_NEEDED = 1
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_INIT = 12
DT_SONAME = 14
DT_INIT_ARRAY = 25
DT_FINI_ARRAY = 26
DT_INIT_ARRAYSZ = 27
DT_FINI_ARRAYSZ = 28
DT_FLAGS = 30
DT_GNU_HASH = 0x6FFFFEF5
DT_FLAGS_1 = 0x6FFFFFFB

SHN_UNDEF = 0
STB_GLOBAL = 1
STB_WEAK = 2

PAGE_4K = 4096
PAGE_16K = 16384

# ARM64 exact patterns (little-endian)
ARM64_SVC0_BYTES = b"\x01\x00\x00\xd4"
ARM64_SVC0_WORD = 0xD4000001
# MRS <Xt>, TPIDR_EL0  => 0xD53BD040 | Rt
ARM64_MRS_TPIDR_EL0_MASK = 0xFFFFFFE0
ARM64_MRS_TPIDR_EL0_VAL = 0xD53BD040

# ---------------------------------------------------------------------------
# Symbol Provider Classification Rules
# ---------------------------------------------------------------------------
LIBM_EXACT = {
    "sin", "sinf", "sinl", "cos", "cosf", "cosl", "tan", "tanf", "tanl",
    "asin", "asinf", "asinl", "acos", "acosf", "acosl", "atan", "atanf", "atanl",
    "atan2", "atan2f", "atan2l", "sinh", "sinhf", "cosh", "coshf", "tanh", "tanhf",
    "asinh", "asinhf", "acosh", "acoshf", "atanh", "atanhf",
    "exp", "expf", "expl", "exp2", "exp2f", "expm1", "expm1f",
    "log", "logf", "logl", "log10", "log10f", "log2", "log2f", "log1p", "log1pf",
    "pow", "powf", "powl", "sqrt", "sqrtf", "sqrtl", "cbrt", "cbrtf", "hypot", "hypotf",
    "ceil", "ceilf", "ceill", "floor", "floorf", "floorl", "trunc", "truncf",
    "round", "roundf", "lround", "lroundf", "llround", "llroundf",
    "rint", "rintf", "lrint", "lrintf", "llrint", "llrintf", "nearbyint", "nearbyintf",
    "fabs", "fabsf", "fabsl", "fmod", "fmodf", "remainder", "remainderf",
    "copysign", "copysignf", "fma", "fmaf", "fmax", "fmaxf", "fmin", "fminf", "fdim", "fdimf",
    "ldexp", "ldexpf", "frexp", "frexpf", "modf", "modff", "scalbn", "scalbnf",
    "nextafter", "nextafterf", "nan", "nanf", "erf", "erff", "erfc", "erfcf",
    "lgamma", "lgammaf", "tgamma", "tgammaf", "sincos", "sincosf",
    "isnan", "isinf", "isfinite", "__isnan", "__isinf", "__isfinite",
}

LIBZ_PREFIXES = (
    "deflate", "inflate", "compress", "uncompress", "crc32", "adler32",
    "gzopen", "gzread", "gzwrite", "gzclose", "gzseek", "gztell", "gzerror",
    "gzflush", "gzgets", "gzputs", "gzprintf", "gzeof", "gzdopen", "gzbuffer",
    "zlibVersion", "zError", "get_crc_table",
)

LIBANDROID_PREFIXES = (
    "AAsset", "ANativeWindow", "ANativeActivity", "AInput", "AConfiguration",
    "ALooper", "ASensor", "AMotionEvent", "AKeyEvent", "AHardwareBuffer",
    "AChoreographer", "ATrace_", "ABinder", "ASurface", "AMedia", "AImage",
    "AStorage", "AFont", "APerformanceHint", "AThermal", "ACamera",
    "__android_log", "android_get_device_api_level", "android_set_abort_message",
    "android_fdsan_", "JNI_",
)

OPENSL_AUDIO_PREFIXES = (
    "slCreateEngine", "SL_IID_", "AAudio", "FMOD", "fmod",
)

CPP_PREFIXES = (
    "_Z", "__cxa_", "__gxx_personality", "_Unwind_", "__dynamic_cast",
    "__aeabi_", "__emutls_", "__register_frame",
)

PYTHON_PREFIXES = ("Py", "_Py")

LIBC_PREFIXES = (
    "pthread_", "sem_", "sched_", "sig", "__errno", "__stack_chk", "__system_property",
    "__FD_", "__bionic", "__libc_", "__sF", "__assert", "__ctype", "__str", "__mem",
    "__read_chk", "__write_chk", "__memcpy_chk", "__memset_chk", "__memmove_chk",
    "__strcpy_chk", "__strncpy_chk", "__strcat_chk", "__vsnprintf_chk", "__snprintf_chk",
    "__sprintf_chk", "__vsprintf_chk", "__open_2", "__openat_2", "__FD_SET_chk",
    "dlopen", "dlsym", "dlclose", "dlerror", "dladdr", "dl_iterate_phdr",
    "epoll_", "eventfd", "timerfd_", "inotify_", "prctl", "futex", "syscall",
    "str", "mem", "wcs", "mb", "is", "to", "ato", "qsort", "bsearch",
    "fopen", "fclose", "fread", "fwrite", "fseek", "ftell", "fflush", "fgets", "fputs",
    "fprintf", "fscanf", "fileno", "feof", "ferror", "clearerr", "freopen", "fdopen",
    "fstat", "lstat", "stat", "mkdir", "rmdir", "unlink", "rename", "chmod", "chown",
    "opendir", "readdir", "closedir", "scandir", "realpath", "getcwd", "chdir", "access",
    "open", "openat", "close", "read", "write", "pread", "pwrite", "lseek", "ioctl", "fcntl",
    "dup", "dup2", "pipe", "poll", "select", "fsync", "fdatasync", "ftruncate", "truncate",
    "mmap", "munmap", "mprotect", "madvise", "msync", "mremap", "mincore",
    "malloc", "calloc", "realloc", "free", "posix_memalign", "aligned_alloc", "memalign",
    "socket", "bind", "listen", "accept", "connect", "send", "recv", "setsockopt", "getsockopt",
    "getsockname", "getpeername", "shutdown", "getaddrinfo", "freeaddrinfo", "gai_strerror",
    "getnameinfo", "inet_", "htons", "htonl", "ntohs", "ntohl", "gethostname", "if_nametoindex",
    "printf", "vprintf", "sprintf", "snprintf", "vsprintf", "vsnprintf", "sscanf", "vsscanf",
    "puts", "putchar", "getc", "fgetc", "fputc", "ungetc", "perror", "setvbuf", "setbuf",
    "clock_", "gettimeofday", "time", "localtime", "gmtime", "mktime", "strftime", "nanosleep",
    "usleep", "sleep", "difftime", "tzset", "times",
    "getenv", "setenv", "unsetenv", "exit", "_exit", "abort", "atexit", "raise", "kill",
    "getpid", "gettid", "getuid", "geteuid", "getgid", "sysconf", "uname", "getrlimit",
    "setrlimit", "getrusage", "getrandom", "rand", "srand", "random", "srandom", "drand48",
    "fork", "exec", "waitpid", "wait", "umask", "setlocale", "localeconv", "newlocale",
    "freelocale", "uselocale", "nl_langinfo", "iconv", "setjmp", "longjmp", "sigsetjmp",
    "siglongjmp", "backtrace", "abort", "abs", "labs", "llabs", "div", "ldiv", "lldiv",
)

LIBC_EXACT_GUARD = {"isatty", "isalpha", "isdigit", "isspace", "isalnum", "isprint", "isxdigit",
                    "isupper", "islower", "iscntrl", "ispunct", "isgraph", "isblank",
                    "tolower", "toupper", "atoi", "atol", "atoll", "atof", "strtol", "strtoul",
                    "strtoll", "strtoull", "strtod", "strtof", "strtold"}


def classify_symbol(name: str) -> str:
    """Classify an undefined ELF symbol into its likely provider category."""
    if not name:
        return "other"
    if name in LIBM_EXACT or (name.startswith("__") and name[2:] in LIBM_EXACT):
        return "libm"
    if name.startswith(CPP_PREFIXES):
        return "C++"
    if name.startswith(LIBANDROID_PREFIXES):
        return "libandroid/NDK"
    if name.startswith(OPENSL_AUDIO_PREFIXES):
        return "OpenSL/Audio"
    if (
        (name.startswith("gl") and len(name) > 2 and name[2].isupper())
        or (name.startswith("egl") and len(name) > 3 and name[3].isupper())
        or (name.startswith("vk") and len(name) > 2 and name[2].isupper())
    ):
        return "GLES/EGL/Vulkan"
    if name.startswith(LIBZ_PREFIXES):
        return "libz"
    if name.startswith(PYTHON_PREFIXES) and (len(name) > 2 and (name[2].isupper() or name[2] == "_")):
        return "Python"
    if name in LIBC_EXACT_GUARD:
        return "libc/bionic"
    # Avoid misclassifying random symbols starting with "is"/"to"/"mb"
    for pref in LIBC_PREFIXES:
        if pref in ("is", "to", "mb", "ato"):
            continue
        if name.startswith(pref):
            return "libc/bionic"
    if name.startswith(("mbstowcs", "wcstombs", "mbtowc", "wctomb", "mbrtowc", "wcrtomb", "mbsrtowcs")):
        return "libc/bionic"
    return "other"


# ---------------------------------------------------------------------------
# ARM64 Instruction Scanner (svc #0, mrs tpidr_el0, x18 heuristic)
# ---------------------------------------------------------------------------
def scan_arm64_instructions(
    data: bytes,
    base_vaddr: int,
    max_x18_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Scan 4-byte aligned ARM64 little-endian executable bytes for:
      - exact `svc #0` (0xd4000001) occurrences (always 100% full scan via C-level bytes.find)
      - exact `mrs <Xt>, tpidr_el0` occurrences
      - heuristic `x18` register references across GPR-bearing ARM64 instruction classes
    """
    total_len = len(data) - (len(data) % 4)
    total_insns = total_len // 4

    # 1. Blazing-fast exact full scan for `svc #0` using C-implemented bytes.find
    svc0_count = 0
    svc0_sample_vaddrs: List[str] = []
    pos = 0
    while True:
        idx = data.find(ARM64_SVC0_BYTES, pos, total_len)
        if idx == -1:
            break
        if (idx & 3) == 0:
            svc0_count += 1
            if len(svc0_sample_vaddrs) < 8:
                svc0_sample_vaddrs.append(hex(base_vaddr + idx))
            pos = idx + 4
        else:
            pos = idx + 1

    # 2. Fast exact full scan for `mrs <Xt>, tpidr_el0` (bytes [1:4] == b"\xd0\x3b\xd5")
    tpidr_needle = b"\xd0\x3b\xd5"
    mrs_tpidr_count = 0
    pos = 1
    while True:
        idx = data.find(tpidr_needle, pos, total_len)
        if idx == -1:
            break
        insn_off = idx - 1
        if (insn_off & 3) == 0 and (data[insn_off] & 0xE0) == 0x40:
            mrs_tpidr_count += 1
            pos = insn_off + 5
        else:
            pos = idx + 1

    # 3. Heuristic `x18` reference scan (bounded or full)
    scan_bytes = total_len if (max_x18_bytes is None or total_len <= max_x18_bytes) else (max_x18_bytes - (max_x18_bytes % 4))
    sampled = scan_bytes < total_len

    words = array.array("I")
    words.frombytes(memoryview(data)[:scan_bytes])
    if sys.byteorder != "little":
        words.byteswap()

    x18_total = 0
    x18_rd_rt = 0
    x18_rn_base = 0
    x18_rm_other = 0
    x18_sample_vaddrs: List[str] = []

    # ARM64 top-level decode group op0 = (w >> 25) & 0xF
    for idx, w in enumerate(words):
        # Fast pre-filter: check if ANY 5-bit register field (Rd/Rn/Ra/Rm) could be 18 (0x12)
        # Most instructions don't contain 18 in any register slot; quick bit-tests skip ~85% immediately.
        r0 = w & 0x1F
        r5 = (w >> 5) & 0x1F
        r10 = (w >> 10) & 0x1F
        r16 = (w >> 16) & 0x1F
        if r0 != 18 and r5 != 18 and r10 != 18 and r16 != 18:
            continue

        op0 = (w >> 25) & 0xF
        hit_rd = False
        hit_rn = False
        hit_rm = False

        if op0 in (8, 9):
            # Data Processing -- Immediate
            op_hi = (w >> 23) & 0x7
            if op_hi in (0, 1):
                # PC-rel addressing (ADR/ADRP): only Rd
                hit_rd = (r0 == 18)
            elif op_hi == 5:
                # Move wide immediate (MOVN/MOVZ/MOVK): only Rd
                hit_rd = (r0 == 18)
            else:
                # Add/Sub imm, Logical imm, Bitfield, Extract: Rd + Rn
                hit_rd = (r0 == 18)
                hit_rn = (r5 == 18)
        elif op0 in (10, 11):
            # Branches, Exception Generating and System instructions
            op_30_25 = (w >> 25) & 0x3F
            if op_30_25 in (0x1A, 0x1B):
                # CBZ/CBNZ (0x1A) and TBZ/TBNZ (0x1B): Rt in [4:0]
                hit_rd = (r0 == 18)
            elif (w & 0xFF9FFC1F) == 0xD61F0000:
                # Unconditional branch (register): BR/BLR/RET -> Rn in [9:5]
                hit_rn = (r5 == 18)
            elif (w & 0xFFB00000) == 0xD5100000:
                # System register move (MRS/MSR reg): Rt in [4:0]
                hit_rd = (r0 == 18)
        elif (op0 & 0x5) == 0x4:
            # Loads and Stores (op0 in 4, 6, 12, 14)
            is_simd_fp = ((w >> 26) & 1) == 1
            is_literal = ((w >> 27) & 0x7) == 0x3 and ((w >> 24) & 0x1) == 0
            if is_literal:
                if not is_simd_fp:
                    hit_rd = (r0 == 18)
            else:
                # Base register Rn is always GPR!
                hit_rn = (r5 == 18)
                if not is_simd_fp:
                    hit_rd = (r0 == 18)
                    # Pair load/store (LDP/STP): Rt2 in [14:10]
                    if ((w >> 27) & 0x3) == 0x1:
                        hit_rm = (r10 == 18)
                    # Register-offset load/store: Rm in [20:16]
                    elif ((w >> 21) & 0x1) == 1 and ((w >> 10) & 0x3) == 0x2:
                        hit_rm = (r16 == 18)
        elif (op0 & 0x7) == 0x5:
            # Data Processing -- Register (op0 in 5, 13)
            hit_rd = (r0 == 18)
            hit_rn = (r5 == 18)
            hit_rm = (r16 == 18)
            # 3-source (MADD/MSUB/SMADDL etc.) uses Ra in [14:10]
            if ((w >> 24) & 0x1F) == 0x1B:
                hit_rm = hit_rm or (r10 == 18)

        if hit_rd or hit_rn or hit_rm:
            x18_total += 1
            if hit_rd:
                x18_rd_rt += 1
            if hit_rn:
                x18_rn_base += 1
            if hit_rm:
                x18_rm_other += 1
            if len(x18_sample_vaddrs) < 8:
                x18_sample_vaddrs.append(hex(base_vaddr + idx * 4))

    scanned_insns = scan_bytes // 4
    est_x18_total = (
        int(round(x18_total * (total_insns / scanned_insns)))
        if (sampled and scanned_insns > 0)
        else x18_total
    )

    return {
        "total_exec_bytes": total_len,
        "total_instructions": total_insns,
        "svc0_count": svc0_count,
        "svc0_per_1m_insns": round((svc0_count * 1_000_000.0 / total_insns), 2) if total_insns else 0.0,
        "svc0_sample_vaddrs": svc0_sample_vaddrs,
        "mrs_tpidr_el0_count": mrs_tpidr_count,
        "x18_scanned_instructions": scanned_insns,
        "x18_sampled": sampled,
        "x18_heuristic_hits": x18_total,
        "x18_estimated_total": est_x18_total,
        "x18_breakdown": {
            "rd_rt": x18_rd_rt,
            "rn_base": x18_rn_base,
            "rm_ra_rt2": x18_rm_other,
        },
        "x18_sample_vaddrs": x18_sample_vaddrs,
    }


# ---------------------------------------------------------------------------
# ELF64 / ELF32 Parser (PT_LOAD + PT_DYNAMIC + Fallback Section Headers)
# ---------------------------------------------------------------------------
def _vaddr_to_offset(vaddr: int, pt_loads: List[Dict[str, int]]) -> Optional[int]:
    for seg in pt_loads:
        start = seg["p_vaddr"]
        end = start + seg["p_filesz"]
        if start <= vaddr < end:
            return seg["p_offset"] + (vaddr - start)
    return None


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def _compute_sha256_and_read(stream: BinaryIO) -> Tuple[str, int, bytes]:
    h = hashlib.sha256()
    chunks: List[bytes] = []
    size = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
        chunks.append(chunk)
        size += len(chunk)
    return h.hexdigest(), size, b"".join(chunks)


def _check_16kb_page_compatibility(pt_loads: List[Dict[str, int]]) -> Dict[str, Any]:
    if not pt_loads:
        return {
            "min_p_align": 0,
            "max_p_align": 0,
            "status": "UNKNOWN",
            "has_16kb_prot_overlap": False,
            "overlap_details": [],
        }

    aligns = [seg["p_align"] for seg in pt_loads if seg["p_align"] > 0]
    min_align = min(aligns) if aligns else 0
    max_align = max(aligns) if aligns else 0

    # Check if two PT_LOAD segments with different permissions share any 16KB page
    overlaps: List[str] = []
    sorted_loads = sorted(pt_loads, key=lambda s: s["p_vaddr"])
    for i in range(len(sorted_loads) - 1):
        a = sorted_loads[i]
        b = sorted_loads[i + 1]
        if a["p_memsz"] == 0 or b["p_memsz"] == 0:
            continue
        a_end_page = (a["p_vaddr"] + a["p_memsz"] - 1) // PAGE_16K
        b_start_page = b["p_vaddr"] // PAGE_16K
        if a_end_page >= b_start_page and a["p_flags"] != b["p_flags"]:
            overlaps.append(
                f"PT_LOAD[{i}](flags={a['p_flags']},end={hex(a['p_vaddr']+a['p_memsz'])}) "
                f"overlaps 16KB page with PT_LOAD[{i+1}](flags={b['p_flags']},start={hex(b['p_vaddr'])})"
            )

    if overlaps:
        status = "CONFLICT_16KB_OVERLAP"
    elif min_align < PAGE_16K:
        status = "RISK_4KB_ALIGN"
    else:
        status = "PASS_16KB"

    return {
        "min_p_align": min_align,
        "max_p_align": max_align,
        "status": status,
        "has_16kb_prot_overlap": bool(overlaps),
        "overlap_details": overlaps,
    }


def _estimate_dynsym_count_from_gnu_hash(
    data: bytes, gnu_hash_off: int, is_64: bool, endian: str
) -> Optional[int]:
    if gnu_hash_off + 16 > len(data):
        return None
    nbuckets, symoffset, bloom_size, _bloom_shift = struct.unpack_from(
        endian + "IIII", data, gnu_hash_off
    )
    bloom_entry_size = 8 if is_64 else 4
    buckets_off = gnu_hash_off + 16 + bloom_size * bloom_entry_size
    chains_off = buckets_off + nbuckets * 4
    if chains_off > len(data):
        return None
    max_sym = 0
    for i in range(nbuckets):
        bval = struct.unpack_from(endian + "I", data, buckets_off + i * 4)[0]
        if bval > max_sym:
            max_sym = bval
    if max_sym == 0:
        return symoffset
    # Walk the chain starting at max_sym until bit 0 (end-of-chain) is 1
    idx = max_sym
    while True:
        chain_pos = chains_off + (idx - symoffset) * 4
        if chain_pos + 4 > len(data):
            break
        val = struct.unpack_from(endian + "I", data, chain_pos)[0]
        idx += 1
        if val & 1:
            break
    return idx


def parse_elf_binary(
    rel_path: str,
    abi_dir: str,
    data: bytes,
    sha256: str,
    max_x18_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Parse an ELF shared object (full deep inspection for ELF64, basic metadata for ELF32)."""
    report: Dict[str, Any] = {
        "path": rel_path,
        "name": os.path.basename(rel_path),
        "abi_dir": abi_dir,
        "size_bytes": len(data),
        "size_mib": round(len(data) / (1024 * 1024), 3),
        "sha256": sha256,
        "valid_elf": False,
    }

    if len(data) < 64 or data[:4] != ELF_MAGIC:
        report["error"] = "Not a valid ELF binary"
        return report

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (ELFCLASS32, ELFCLASS64) or ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
        report["error"] = f"Unsupported ELF class/endianness ({ei_class}/{ei_data})"
        return report

    is_64 = ei_class == ELFCLASS64
    endian = "<" if ei_data == ELFDATA2LSB else ">"

    if is_64:
        (
            e_type, e_machine, _e_version, _e_entry, e_phoff, e_shoff,
            _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx
        ) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
    else:
        (
            e_type, e_machine, _e_version, _e_entry, e_phoff, e_shoff,
            _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx
        ) = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)

    report.update({
        "valid_elf": True,
        "elf_class": "ELF64" if is_64 else "ELF32",
        "endianness": "LE" if ei_data == ELFDATA2LSB else "BE",
        "e_type": e_type,
        "e_machine": e_machine,
        "arch": EM_NAMES.get(e_machine, f"UNKNOWN({e_machine})"),
    })

    # Parse Program Headers
    pt_loads: List[Dict[str, int]] = []
    pt_dynamic: Optional[Dict[str, int]] = None
    pt_tls: Optional[Dict[str, int]] = None
    has_relro = False
    has_eh_frame = False

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if is_64:
            if off + 56 > len(data):
                break
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                endian + "IIQQQQQQ", data, off
            )
        else:
            if off + 32 > len(data):
                break
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                endian + "IIIIIIII", data, off
            )

        seg = {
            "p_type": p_type,
            "p_flags": p_flags,
            "p_offset": p_offset,
            "p_vaddr": p_vaddr,
            "p_filesz": p_filesz,
            "p_memsz": p_memsz,
            "p_align": p_align,
        }
        if p_type == PT_LOAD:
            pt_loads.append(seg)
        elif p_type == PT_DYNAMIC:
            pt_dynamic = seg
        elif p_type == PT_TLS:
            pt_tls = seg
        elif p_type == PT_GNU_RELRO:
            has_relro = True
        elif p_type == PT_GNU_EH_FRAME:
            has_eh_frame = True

    page_compat = _check_16kb_page_compatibility(pt_loads)
    report["pt_load_count"] = len(pt_loads)
    report["page_16kb_compat"] = page_compat
    report["security_features"] = {
        "has_gnu_relro": has_relro,
        "has_gnu_eh_frame": has_eh_frame,
        "has_pt_tls": pt_tls is not None,
        "pt_tls_memsz": pt_tls["p_memsz"] if pt_tls else 0,
        "pt_tls_align": pt_tls["p_align"] if pt_tls else 0,
    }

    if not is_64:
        report["note"] = "Deep dynamic/ARM64 scan skipped for ELF32 binary"
        return report

    # Parse ELF64 Dynamic Section
    dt_needed_offs: List[int] = []
    dt_soname_off: Optional[int] = None
    dt_strtab_va: Optional[int] = None
    dt_strsz: int = 0
    dt_symtab_va: Optional[int] = None
    dt_syment: int = 24
    dt_hash_va: Optional[int] = None
    dt_gnu_hash_va: Optional[int] = None
    dt_init_va: Optional[int] = None
    dt_init_array_va: Optional[int] = None
    dt_init_arraysz: int = 0
    dt_fini_array_va: Optional[int] = None
    dt_fini_arraysz: int = 0

    if pt_dynamic is not None:
        dyn_off = pt_dynamic["p_offset"]
        dyn_end = min(len(data), dyn_off + pt_dynamic["p_filesz"])
        pos = dyn_off
        while pos + 16 <= dyn_end:
            d_tag, d_val = struct.unpack_from(endian + "qQ", data, pos)
            pos += 16
            if d_tag == DT_NULL:
                break
            elif d_tag == DT_NEEDED:
                dt_needed_offs.append(d_val)
            elif d_tag == DT_SONAME:
                dt_soname_off = d_val
            elif d_tag == DT_STRTAB:
                dt_strtab_va = d_val
            elif d_tag == DT_STRSZ:
                dt_strsz = d_val
            elif d_tag == DT_SYMTAB:
                dt_symtab_va = d_val
            elif d_tag == DT_SYMENT:
                dt_syment = d_val
            elif d_tag == DT_HASH:
                dt_hash_va = d_val
            elif d_tag == DT_GNU_HASH:
                dt_gnu_hash_va = d_val
            elif d_tag == DT_INIT:
                dt_init_va = d_val
            elif d_tag == DT_INIT_ARRAY:
                dt_init_array_va = d_val
            elif d_tag == DT_INIT_ARRAYSZ:
                dt_init_arraysz = d_val
            elif d_tag == DT_FINI_ARRAY:
                dt_fini_array_va = d_val
            elif d_tag == DT_FINI_ARRAYSZ:
                dt_fini_arraysz = d_val

    strtab_bytes = b""
    if dt_strtab_va is not None:
        st_off = _vaddr_to_offset(dt_strtab_va, pt_loads)
        if st_off is not None:
            end = min(len(data), st_off + dt_strsz) if dt_strsz > 0 else len(data)
            strtab_bytes = data[st_off:end]

    dt_needed = [_read_cstr(strtab_bytes, o) for o in dt_needed_offs]
    dt_soname = _read_cstr(strtab_bytes, dt_soname_off) if dt_soname_off is not None else None

    report["dynamic"] = {
        "dt_soname": dt_soname,
        "dt_needed": dt_needed,
        "dt_init": hex(dt_init_va) if dt_init_va else None,
        "dt_init_array": hex(dt_init_array_va) if dt_init_array_va else None,
        "dt_init_array_count": dt_init_arraysz // 8,
        "dt_fini_array": hex(dt_fini_array_va) if dt_fini_array_va else None,
        "dt_fini_array_count": dt_fini_arraysz // 8,
    }

    # Determine dynsym table location and count (Section header preferred for exact size, PT_DYNAMIC fallback)
    # Also collect executable sections (SHF_EXECINSTR) when section headers exist to avoid scanning .rodata/.dynstr.
    dynsym_off: Optional[int] = None
    dynsym_count: int = 0
    exec_sections: List[Tuple[int, int, int]] = []  # (offset, size, vaddr)

    if e_shoff and e_shnum and e_shentsize >= 64:
        for i in range(e_shnum):
            soff = e_shoff + i * e_shentsize
            if soff + 64 > len(data):
                break
            _sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, _sh_link, _sh_info, _sh_addralign, sh_entsize = (
                struct.unpack_from(endian + "IIQQQQIIQQ", data, soff)
            )
            if sh_type == SHT_DYNSYM and sh_entsize > 0:
                dynsym_off = sh_offset
                dynsym_count = sh_size // sh_entsize
                dt_syment = sh_entsize
            if (sh_flags & SHF_EXECINSTR) and sh_size > 0 and sh_type != 8:  # exclude SHT_NOBITS
                exec_sections.append((sh_offset, sh_size, sh_addr))

    if dynsym_off is None and dt_symtab_va is not None:
        dynsym_off = _vaddr_to_offset(dt_symtab_va, pt_loads)
        if dynsym_off is not None:
            if dt_hash_va is not None:
                hoff = _vaddr_to_offset(dt_hash_va, pt_loads)
                if hoff is not None and hoff + 8 <= len(data):
                    _nbucket, nchain = struct.unpack_from(endian + "II", data, hoff)
                    dynsym_count = nchain
            if dynsym_count == 0 and dt_gnu_hash_va is not None:
                ghoff = _vaddr_to_offset(dt_gnu_hash_va, pt_loads)
                if ghoff is not None:
                    est = _estimate_dynsym_count_from_gnu_hash(data, ghoff, True, endian)
                    if est:
                        dynsym_count = est

    # Parse undefined imports and key exported entry points
    imports_by_provider: Dict[str, List[str]] = collections.defaultdict(list)
    total_undefined = 0
    total_defined_exports = 0
    key_exports: Dict[str, Any] = {
        "has_JNI_OnLoad": False,
        "has_JNI_OnUnload": False,
        "has_ANativeActivity_onCreate": False,
        "has_android_main": False,
        "java_jni_exports_count": 0,
        "java_jni_exports_sample": [],
        "notable_exports": [],
    }

    if dynsym_off is not None and dynsym_count > 0 and strtab_bytes:
        max_possible = (len(data) - dynsym_off) // dt_syment
        count = min(dynsym_count, max_possible)
        for idx in range(count):
            entry_off = dynsym_off + idx * dt_syment
            st_name, st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
                endian + "IBBHQQ", data, entry_off
            )
            if st_name == 0:
                continue
            sym_name = _read_cstr(strtab_bytes, st_name)
            if not sym_name:
                continue
            st_bind = st_info >> 4
            if st_shndx == SHN_UNDEF:
                total_undefined += 1
                prov = classify_symbol(sym_name)
                imports_by_provider[prov].append(sym_name)
            elif st_bind in (STB_GLOBAL, STB_WEAK):
                total_defined_exports += 1
                if sym_name == "JNI_OnLoad":
                    key_exports["has_JNI_OnLoad"] = True
                elif sym_name == "JNI_OnUnload":
                    key_exports["has_JNI_OnUnload"] = True
                elif sym_name == "ANativeActivity_onCreate":
                    key_exports["has_ANativeActivity_onCreate"] = True
                elif sym_name == "android_main":
                    key_exports["has_android_main"] = True
                elif sym_name.startswith("Java_"):
                    key_exports["java_jni_exports_count"] += 1
                    if len(key_exports["java_jni_exports_sample"]) < 25:
                        key_exports["java_jni_exports_sample"].append(sym_name)
                elif any(
                    kw in sym_name
                    for kw in ("nativeRegisterThis", "MainActivity", "Py_Initialize", "FMOD_System_Create")
                ):
                    if len(key_exports["notable_exports"]) < 20:
                        key_exports["notable_exports"].append(sym_name)

    provider_summary = {
        prov: {
            "count": len(syms),
            "sample": sorted(syms)[:15],
        }
        for prov, syms in sorted(imports_by_provider.items(), key=lambda kv: -len(kv[1]))
    }

    report["symbols"] = {
        "dynsym_total_entries": dynsym_count,
        "undefined_import_count": total_undefined,
        "defined_export_count": total_defined_exports,
        "imports_by_provider": provider_summary,
        "entry_points": key_exports,
    }

    # ARM64 Executable Segment/Section Scan (svc #0, mrs tpidr_el0, x18)
    if e_machine == 183 and ei_data == ELFDATA2LSB:
        if exec_sections:
            code_regions = exec_sections
            scan_source = "SHF_EXECINSTR"
        else:
            code_regions = [
                (s["p_offset"], s["p_filesz"], s["p_vaddr"])
                for s in pt_loads
                if (s["p_flags"] & PF_X) and s["p_filesz"] > 0
            ]
            scan_source = "PT_LOAD(PF_X)"
        agg = {
            "scan_source": scan_source,
            "exec_region_count": len(code_regions),
            "total_exec_bytes": 0,
            "total_instructions": 0,
            "svc0_count": 0,
            "svc0_sample_vaddrs": [],
            "mrs_tpidr_el0_count": 0,
            "x18_scanned_instructions": 0,
            "x18_sampled": False,
            "x18_heuristic_hits": 0,
            "x18_estimated_total": 0,
            "x18_breakdown": {"rd_rt": 0, "rn_base": 0, "rm_ra_rt2": 0},
            "x18_sample_vaddrs": [],
        }
        remaining_x18_budget = max_x18_bytes
        for seg_off, seg_size, seg_va in code_regions:
            seg_end = min(len(data), seg_off + seg_size)
            seg_bytes = data[seg_off:seg_end]
            res = scan_arm64_instructions(seg_bytes, seg_va, remaining_x18_budget)
            if remaining_x18_budget is not None:
                remaining_x18_budget = max(0, remaining_x18_budget - res["x18_scanned_instructions"] * 4)
            agg["total_exec_bytes"] += res["total_exec_bytes"]
            agg["total_instructions"] += res["total_instructions"]
            agg["svc0_count"] += res["svc0_count"]
            agg["mrs_tpidr_el0_count"] += res["mrs_tpidr_el0_count"]
            agg["x18_scanned_instructions"] += res["x18_scanned_instructions"]
            agg["x18_sampled"] = agg["x18_sampled"] or res["x18_sampled"]
            agg["x18_heuristic_hits"] += res["x18_heuristic_hits"]
            agg["x18_estimated_total"] += res["x18_estimated_total"]
            for k in ("rd_rt", "rn_base", "rm_ra_rt2"):
                agg["x18_breakdown"][k] += res["x18_breakdown"][k]
            for va in res["svc0_sample_vaddrs"]:
                if len(agg["svc0_sample_vaddrs"]) < 8:
                    agg["svc0_sample_vaddrs"].append(va)
            for va in res["x18_sample_vaddrs"]:
                if len(agg["x18_sample_vaddrs"]) < 8:
                    agg["x18_sample_vaddrs"].append(va)

        insns = agg["total_instructions"]
        agg["svc0_per_1m_insns"] = round((agg["svc0_count"] * 1_000_000.0 / insns), 2) if insns else 0.0
        if agg["x18_estimated_total"] == 0:
            agg["apple_silicon_x18_risk"] = "NONE"
        elif agg["x18_estimated_total"] < 50:
            agg["apple_silicon_x18_risk"] = "LOW"
        else:
            agg["apple_silicon_x18_risk"] = "HIGH"
        report["arm64_code_scan"] = agg

    return report


# ---------------------------------------------------------------------------
# APK / Directory Inspection Orchestrator
# ---------------------------------------------------------------------------
def classify_companion_role(lib_name: str) -> str:
    low = lib_name.lower()
    if low == "libminecraftpe.so":
        return "Phase-1 Core Engine (Guest ELF)"
    if "c++_shared" in low or "gnustl" in low:
        return "Phase-1 Companion (Keep in Guest ELF - C++ ABI/RTTI)"
    if "fmod" in low:
        return "Phase-1 Audio Engine (Keep in Guest ELF, Thunk OpenSL/AAudio)"
    if "python" in low:
        return "Phase-1 Embedded Scripting (Keep in Guest ELF + Fast Dispatcher)"
    if any(k in low for k in ("cocos", "hermes", "react", "fbjni", "jsi", "v8")):
        return "Phase-2 Launcher/UI Framework (Defer in Phase 1)"
    if any(k in low for k in ("netease", "unisdk", "ngp", "anticheat", "turing", "msaoaid")):
        return "Phase-2 Platform/SDK (Stub/Isolate in Phase 1)"
    return "Inspect Dependency Graph"


def inspect_target(
    target_path: pathlib.Path,
    abi_filter: Optional[str] = None,
    max_x18_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Inspect an .apk archive, an extracted APK directory, or a single .so file."""
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta: Dict[str, Any] = {
        "target_name": target_path.name,
        "input_type": "",
        "inspected_at_utc": started,
        "apk_structure": {
            "has_android_manifest": False,
            "has_resources_arsc": False,
            "dex_files_count": 0,
            "assets_present": False,
            "assets_file_count": 0,
            "assets_total_bytes": 0,
            "assets_top_dirs": [],
            "signatures_present": [],
            "abis_detected": [],
        },
        "native_libraries": [],
        "readiness_summary": {},
    }

    so_entries: List[Tuple[str, str, bytes, str]] = []  # (rel_path, abi_dir, data, sha256)
    assets_top_dirs = set()
    abis_detected = set()
    sig_re = re.compile(r"^META-INF/.*\.(RSA|EC|DSA|SF|MF)$", re.IGNORECASE)
    so_re = re.compile(r"^lib/([^/]+)/([^/]+\.so)$")

    if target_path.is_file() and target_path.suffix.lower() == ".so":
        meta["input_type"] = "single_so"
        with target_path.open("rb") as f:
            sha, _sz, data = _compute_sha256_and_read(f)
        so_entries.append((target_path.name, "standalone", data, sha))
    elif target_path.is_file():
        meta["input_type"] = "apk_zip"
        with zipfile.ZipFile(target_path, "r") as zf:
            for info in zf.infolist():
                name = info.filename.replace("\\", "/")
                if name == "AndroidManifest.xml":
                    meta["apk_structure"]["has_android_manifest"] = True
                elif name == "resources.arsc":
                    meta["apk_structure"]["has_resources_arsc"] = True
                elif re.match(r"^classes\d*\.dex$", name):
                    meta["apk_structure"]["dex_files_count"] += 1
                elif name.startswith("assets/") and not info.is_dir():
                    meta["apk_structure"]["assets_present"] = True
                    meta["apk_structure"]["assets_file_count"] += 1
                    meta["apk_structure"]["assets_total_bytes"] += info.file_size
                    parts = name.split("/")
                    if len(parts) >= 3:
                        assets_top_dirs.add(parts[1])
                elif sig_re.match(name):
                    meta["apk_structure"]["signatures_present"].append(
                        {"name": name, "size_bytes": info.file_size}
                    )
                else:
                    m = so_re.match(name)
                    if m:
                        abi, _fname = m.group(1), m.group(2)
                        abis_detected.add(abi)
                        if abi_filter and abi != abi_filter:
                            continue
                        with zf.open(info, "r") as sf:
                            sha, _sz, data = _compute_sha256_and_read(sf)
                        so_entries.append((name, abi, data, sha))
    elif target_path.is_dir():
        meta["input_type"] = "extracted_dir"
        for root, _dirs, files in os.walk(target_path):
            for fn in files:
                full = pathlib.Path(root) / fn
                rel = full.relative_to(target_path).as_posix()
                fsize = full.stat().st_size
                if rel == "AndroidManifest.xml":
                    meta["apk_structure"]["has_android_manifest"] = True
                elif rel == "resources.arsc":
                    meta["apk_structure"]["has_resources_arsc"] = True
                elif re.match(r"^classes\d*\.dex$", rel):
                    meta["apk_structure"]["dex_files_count"] += 1
                elif rel.startswith("assets/"):
                    meta["apk_structure"]["assets_present"] = True
                    meta["apk_structure"]["assets_file_count"] += 1
                    meta["apk_structure"]["assets_total_bytes"] += fsize
                    parts = rel.split("/")
                    if len(parts) >= 3:
                        assets_top_dirs.add(parts[1])
                elif sig_re.match(rel):
                    meta["apk_structure"]["signatures_present"].append(
                        {"name": rel, "size_bytes": fsize}
                    )
                else:
                    m = so_re.match(rel)
                    if m:
                        abi, _fname = m.group(1), m.group(2)
                        abis_detected.add(abi)
                        if abi_filter and abi != abi_filter:
                            continue
                        with full.open("rb") as sf:
                            sha, _sz, data = _compute_sha256_and_read(sf)
                        so_entries.append((rel, abi, data, sha))
    else:
        raise FileNotFoundError(f"Input path does not exist: {target_path}")

    meta["apk_structure"]["assets_top_dirs"] = sorted(assets_top_dirs)[:30]
    meta["apk_structure"]["abis_detected"] = sorted(abis_detected)

    # Sort so_entries deterministically (arm64-v8a first, largest first)
    so_entries.sort(key=lambda item: (0 if item[1] == "arm64-v8a" else 1, -len(item[2]), item[0]))

    for rel, abi, data, sha in so_entries:
        parsed = parse_elf_binary(rel, abi, data, sha, max_x18_bytes=max_x18_bytes)
        parsed["recommended_role"] = classify_companion_role(parsed["name"])
        meta["native_libraries"].append(parsed)

    # Build top-level readiness summary
    arm64_libs = [lib for lib in meta["native_libraries"] if lib.get("arch") == "AArch64"]
    risk_4k = [lib["name"] for lib in arm64_libs if lib.get("page_16kb_compat", {}).get("status") != "PASS_16KB"]
    total_svc0 = sum(lib.get("arm64_code_scan", {}).get("svc0_count", 0) for lib in arm64_libs)
    high_x18 = [
        lib["name"]
        for lib in arm64_libs
        if lib.get("arm64_code_scan", {}).get("apple_silicon_x18_risk") == "HIGH"
    ]
    has_mcpe = any(lib["name"] == "libminecraftpe.so" and lib.get("arch") == "AArch64" for lib in arm64_libs)
    has_cert = any(
        s["name"].upper().endswith((".RSA", ".EC", ".DSA"))
        for s in meta["apk_structure"]["signatures_present"]
    )

    meta["readiness_summary"] = {
        "has_arm64_libminecraftpe": has_mcpe,
        "arm64_so_count": len(arm64_libs),
        "total_so_count": len(meta["native_libraries"]),
        "apple_silicon_16kb_risk_libs": risk_4k,
        "total_arm64_svc0_count": total_svc0,
        "apple_silicon_high_x18_libs": high_x18,
        "apk_signature_cert_present": has_cert,
        "assets_ready": meta["apk_structure"]["assets_present"],
    }
    return meta


# ---------------------------------------------------------------------------
# Markdown Formatter
# ---------------------------------------------------------------------------
def render_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    s = report["readiness_summary"]
    apk = report["apk_structure"]

    lines.append(f"# Phase-0 APK/ELF64 Technical Readiness Report: `{report['target_name']}`")
    lines.append("")
    lines.append(f"- **Input Type**: `{report['input_type']}`")
    lines.append(f"- **Inspected At (UTC)**: `{report['inspected_at_utc']}`")
    lines.append(f"- **Detected ABIs**: `{', '.join(apk['abis_detected']) or 'N/A'}`")
    lines.append(f"- **ARM64 `libminecraftpe.so` Present**: `{'YES' if s['has_arm64_libminecraftpe'] else 'NO'}`")
    lines.append(f"- **APK Metadata**: `AndroidManifest.xml={apk['has_android_manifest']}`, `classes*.dex={apk['dex_files_count']}`, `Signature Cert={s['apk_signature_cert_present']}`")
    lines.append(
        f"- **Assets**: `present={apk['assets_present']}`, `files={apk['assets_file_count']}`, "
        f"`size={round(apk['assets_total_bytes'] / (1024*1024), 2)} MiB`, "
        f"`top_dirs={apk['assets_top_dirs'][:10]}`"
    )
    lines.append("")

    lines.append("## 1. Executive Risk Summary")
    lines.append("")
    lines.append("| Check | Result |")
    lines.append("| :--- | :--- |")
    lines.append(f"| ARM64 `.so` Count / Total | {s['arm64_so_count']} / {s['total_so_count']} |")
    lines.append(f"| Apple Silicon 16KB Page Risk Libs (`p_align < 16384` or overlap) | {len(s['apple_silicon_16kb_risk_libs'])} ({', '.join(s['apple_silicon_16kb_risk_libs'][:8]) or 'None'}) |")
    lines.append(f"| Total Inline `svc #0` Count (ARM64) | {s['total_arm64_svc0_count']} |")
    lines.append(f"| Apple Silicon High `x18` Risk Libs | {len(s['apple_silicon_high_x18_libs'])} ({', '.join(s['apple_silicon_high_x18_libs'][:8]) or 'None'}) |")
    lines.append("")

    lines.append("## 2. Native Libraries Inventory (`lib/*/*.so`)")
    lines.append("")
    lines.append("| Library | ABI / Arch | Size (MiB) | `PT_LOAD` Min Align | 16KB Status | `svc #0` | `x18` Est / Risk | Role |")
    lines.append("| :--- | :--- | ---: | ---: | :--- | ---: | :--- | :--- |")
    for lib in report["native_libraries"]:
        pc = lib.get("page_16kb_compat", {})
        scan = lib.get("arm64_code_scan", {})
        svc = scan.get("svc0_count", "-") if scan else "-"
        x18_str = (
            f"{scan['x18_estimated_total']} ({scan['apple_silicon_x18_risk']})"
            if scan else "-"
        )
        lines.append(
            f"| `{lib['name']}` | {lib['abi_dir']} / {lib.get('arch', '?')} | {lib['size_mib']:.3f} | "
            f"{pc.get('min_p_align', 0)} | `{pc.get('status', 'N/A')}` | {svc} | {x18_str} | {lib.get('recommended_role', '')} |"
        )
    lines.append("")

    lines.append("## 3. ELF64 Deep Inspection Details")
    lines.append("")
    for lib in report["native_libraries"]:
        if lib.get("elf_class") != "ELF64":
            continue
        dyn = lib.get("dynamic", {})
        sym = lib.get("symbols", {})
        ep = sym.get("entry_points", {})
        scan = lib.get("arm64_code_scan", {})
        pc = lib.get("page_16kb_compat", {})
        sec = lib.get("security_features", {})

        lines.append(f"### `{lib['path']}`")
        lines.append(f"- **SHA-256**: `{lib['sha256']}`")
        lines.append(
            f"- **SONAME**: `{dyn.get('dt_soname') or 'N/A'}` | "
            f"**`DT_INIT_ARRAY`**: `{dyn.get('dt_init_array') or 'None'}` ({dyn.get('dt_init_array_count', 0)} entries) | "
            f"**RELRO**: `{sec.get('has_gnu_relro')}` | **EH_FRAME**: `{sec.get('has_gnu_eh_frame')}` | "
            f"**PT_TLS**: `{sec.get('has_pt_tls')}` ({sec.get('pt_tls_memsz', 0)}B)"
        )
        lines.append(f"- **`DT_NEEDED`**: `{', '.join(dyn.get('dt_needed', [])) or 'None'}`")
        if pc.get("overlap_details"):
            lines.append(f"- **16KB Overlap Warnings**: `{'; '.join(pc['overlap_details'])}`")
        lines.append(
            f"- **Entry Points**: `JNI_OnLoad={ep.get('has_JNI_OnLoad')}`, "
            f"`ANativeActivity_onCreate={ep.get('has_ANativeActivity_onCreate')}`, "
            f"`android_main={ep.get('has_android_main')}`, "
            f"`Java_* exports={ep.get('java_jni_exports_count', 0)}`"
        )
        if ep.get("java_jni_exports_sample"):
            lines.append(f"  - Sample `Java_*`: `{', '.join(ep['java_jni_exports_sample'][:8])}`")
        if scan:
            lines.append(
                f"- **ARM64 Code Scan** ({scan['total_instructions']} insns): "
                f"`svc #0` = **{scan['svc0_count']}** ({scan['svc0_per_1m_insns']}/1M insns), "
                f"`mrs tpidr_el0` = **{scan['mrs_tpidr_el0_count']}**, "
                f"`x18` heuristic = **{scan['x18_estimated_total']}** (`{scan['apple_silicon_x18_risk']}`, "
                f"breakdown={scan['x18_breakdown']}, sampled={scan['x18_sampled']})"
            )
        provs = sym.get("imports_by_provider", {})
        if provs:
            summary_parts = [f"`{k}`: {v['count']}" for k, v in provs.items()]
            lines.append(f"- **Undefined Imports ({sym.get('undefined_import_count', 0)} total)**: " + ", ".join(summary_parts))
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Built-in Synthetic Minimal ELF64 + APK Self-Test
# ---------------------------------------------------------------------------
def _build_synthetic_arm64_elf64() -> bytes:
    """Construct a valid minimal ARM64 ELF64 shared object for deterministic self-testing."""
    # Layout:
    # 0x0000: ELF header (64B) + 3 Program Headers (3*56 = 168B)
    # 0x1000: PT_LOAD[0] (RX, p_align=4096) - ARM64 .text + .dynstr + .dynsym + .hash
    # 0x2000: PT_LOAD[1] (RW, p_align=4096) - PT_DYNAMIC + DT_INIT_ARRAY (shares 16KB page 0 with PT_LOAD[0]!)
    buf = bytearray(0x3000)

    # 1. ARM64 code at 0x1000 (vaddr 0x1000)
    insns = [
        0xD53BD040,  # mrs x0, tpidr_el0
        0xD4000001,  # svc #0
        0xAA0003F2,  # mov x18, x0  (ORR x18, xzr, x0 -> Rd=18)
        0xF9400641,  # ldr x1, [x18, #8] (Rn=18)
        0xD4000001,  # svc #0
        0x14000012,  # b +0x48 (branch immediate with low bits 18 - MUST NOT trigger x18!)
        0xD65F03C0,  # ret
    ]
    code_off = 0x1000
    for i, w in enumerate(insns):
        struct.pack_into("<I", buf, code_off + i * 4, w)

    # 2. String table (.dynstr) at 0x1100
    strings = [
        "",
        "libminecraftpe.so",
        "libc.so",
        "libGLESv3.so",
        "libandroid.so",
        "libz.so",
        "malloc",
        "glDrawElements",
        "AAssetManager_open",
        "inflate",
        "sinf",
        "PyEval_EvalFrameEx",
        "JNI_OnLoad",
        "ANativeActivity_onCreate",
        "Java_com_mojang_minecraftpe_MainActivity_nativeRegisterThis",
    ]
    str_offs: Dict[str, int] = {}
    strtab = bytearray()
    for s in strings:
        str_offs[s] = len(strtab)
        strtab.extend(s.encode("utf-8") + b"\x00")
    strtab_off = 0x1100
    buf[strtab_off : strtab_off + len(strtab)] = strtab

    # 3. Symbol table (.dynsym) at 0x1400 (24 bytes each)
    symtab_off = 0x1400
    syms = [
        ("", 0, 0, 0),  # STN_UNDEF
        ("malloc", (STB_GLOBAL << 4) | 2, SHN_UNDEF, 0),
        ("glDrawElements", (STB_GLOBAL << 4) | 2, SHN_UNDEF, 0),
        ("AAssetManager_open", (STB_GLOBAL << 4) | 2, SHN_UNDEF, 0),
        ("inflate", (STB_GLOBAL << 4) | 2, SHN_UNDEF, 0),
        ("sinf", (STB_GLOBAL << 4) | 2, SHN_UNDEF, 0),
        ("PyEval_EvalFrameEx", (STB_GLOBAL << 4) | 2, SHN_UNDEF, 0),
        ("JNI_OnLoad", (STB_GLOBAL << 4) | 2, 1, 0x1000),
        ("ANativeActivity_onCreate", (STB_GLOBAL << 4) | 2, 1, 0x1004),
        ("Java_com_mojang_minecraftpe_MainActivity_nativeRegisterThis", (STB_GLOBAL << 4) | 2, 1, 0x1008),
    ]
    for i, (name, info, shndx, val) in enumerate(syms):
        struct.pack_into("<IBBHQQ", buf, symtab_off + i * 24, str_offs[name], info, 0, shndx, val, 0)

    # 4. SysV DT_HASH at 0x1700 (nbucket=1, nchain=len(syms))
    hash_off = 0x1700
    struct.pack_into("<II", buf, hash_off, 1, len(syms))

    # 5. Dynamic section at 0x2000 (vaddr 0x2000)
    dyn_off = 0x2000
    dyn_entries = [
        (DT_SONAME, str_offs["libminecraftpe.so"]),
        (DT_NEEDED, str_offs["libc.so"]),
        (DT_NEEDED, str_offs["libGLESv3.so"]),
        (DT_NEEDED, str_offs["libandroid.so"]),
        (DT_NEEDED, str_offs["libz.so"]),
        (DT_STRTAB, strtab_off),
        (DT_STRSZ, len(strtab)),
        (DT_SYMTAB, symtab_off),
        (DT_SYMENT, 24),
        (DT_HASH, hash_off),
        (DT_INIT_ARRAY, 0x2200),
        (DT_INIT_ARRAYSZ, 16),
        (DT_NULL, 0),
    ]
    for i, (tag, val) in enumerate(dyn_entries):
        struct.pack_into("<qQ", buf, dyn_off + i * 16, tag, val)

    # 6. ELF64 Header
    e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), ELFCLASS64, ELFDATA2LSB, 1, 0]) + bytes(8)
    buf[0:16] = e_ident
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        buf,
        16,
        3,        # ET_DYN
        183,      # EM_AARCH64
        1,        # EV_CURRENT
        0,        # e_entry
        64,       # e_phoff
        0,        # e_shoff (stripped section headers test!)
        0,        # e_flags
        64,       # e_ehsize
        56,       # e_phentsize
        4,        # e_phnum
        0,        # e_shentsize
        0,        # e_shnum
        0,        # e_shstrndx
    )

    # 7. Program Headers (at offset 64)
    phdrs = [
        # PT_LOAD[0] RX at 0x1000, pure code (28B), align 4096
        (PT_LOAD, PF_R | PF_X, 0x1000, 0x1000, 0x1000, len(insns) * 4, len(insns) * 4, PAGE_4K),
        # PT_LOAD[1] R at 0x1100 (.dynstr/.dynsym/.hash), align 4096
        (PT_LOAD, PF_R, 0x1100, 0x1100, 0x1100, 0x0700, 0x0700, PAGE_4K),
        # PT_LOAD[2] RW at 0x2000, align 4096 (same 16KB page 0 -> tests overlap detection!)
        (PT_LOAD, PF_R | PF_W, 0x2000, 0x2000, 0x2000, 0x0400, 0x0400, PAGE_4K),
        # PT_DYNAMIC
        (PT_DYNAMIC, PF_R | PF_W, dyn_off, dyn_off, dyn_off, len(dyn_entries) * 16, len(dyn_entries) * 16, 8),
    ]
    for i, ph in enumerate(phdrs):
        struct.pack_into("<IIQQQQQQ", buf, 64 + i * 56, *ph)

    return bytes(buf)


def run_self_test() -> int:
    """Create a synthetic APK in a temporary directory, inspect it, and assert all invariants."""
    with tempfile.TemporaryDirectory(prefix="inspect_apk_selftest_") as tmpdir:
        apk_path = pathlib.Path(tmpdir) / "synthetic_test.apk"
        elf_bytes = _build_synthetic_arm64_elf64()
        with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"dummy")
            zf.writestr("classes.dex", b"dex\n035\x00")
            zf.writestr("META-INF/CERT.RSA", b"dummy-cert-placeholder")
            zf.writestr("assets/resource_packs/vanilla/manifest.json", b"{}")
            zf.writestr("lib/arm64-v8a/libminecraftpe.so", elf_bytes)

        rep = inspect_target(apk_path)
        md = render_markdown(rep)

        assert rep["readiness_summary"]["has_arm64_libminecraftpe"] is True
        assert rep["readiness_summary"]["apk_signature_cert_present"] is True
        assert rep["readiness_summary"]["assets_ready"] is True
        assert len(rep["native_libraries"]) == 1

        lib = rep["native_libraries"][0]
        assert lib["arch"] == "AArch64"
        assert lib["page_16kb_compat"]["status"] == "CONFLICT_16KB_OVERLAP"
        assert lib["dynamic"]["dt_soname"] == "libminecraftpe.so"
        assert lib["dynamic"]["dt_init_array_count"] == 2
        assert set(lib["dynamic"]["dt_needed"]) == {"libc.so", "libGLESv3.so", "libandroid.so", "libz.so"}

        provs = lib["symbols"]["imports_by_provider"]
        assert provs["libc/bionic"]["count"] == 1
        assert provs["GLES/EGL/Vulkan"]["count"] == 1
        assert provs["libandroid/NDK"]["count"] == 1
        assert provs["libz"]["count"] == 1
        assert provs["libm"]["count"] == 1
        assert provs["Python"]["count"] == 1

        ep = lib["symbols"]["entry_points"]
        assert ep["has_JNI_OnLoad"] is True
        assert ep["has_ANativeActivity_onCreate"] is True
        assert ep["java_jni_exports_count"] == 1

        scan = lib["arm64_code_scan"]
        assert scan["svc0_count"] == 2, f"Expected 2 svc #0, got {scan['svc0_count']}"
        assert scan["mrs_tpidr_el0_count"] == 1, f"Expected 1 mrs tpidr_el0, got {scan['mrs_tpidr_el0_count']}"
        assert scan["x18_heuristic_hits"] == 2, f"Expected 2 x18 hits (excluding branch), got {scan['x18_heuristic_hits']}"
        assert "Phase-0 APK/ELF64 Technical Readiness Report" in md

    print("[SELF-TEST PASS] Synthetic ARM64 ELF64 + APK inspection verified all invariants cleanly.")
    return 0


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------
def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Phase-0 zero-dependency APK/ELF64 static readiness inspector for cross-platform "
            "ARM64 native game-core runtimes (Windows x64, Linux, macOS Apple Silicon)."
        )
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Path to an .apk file, an extracted APK directory, or a standalone .so file.",
    )
    parser.add_argument(
        "--abi",
        default=None,
        help="Optional ABI filter (e.g. arm64-v8a). Default inspects all ABIs.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Write full machine-readable JSON report to this path.",
    )
    parser.add_argument(
        "--md-out",
        default=None,
        help="Write Markdown report to this path (also prints to stdout unless --quiet).",
    )
    parser.add_argument(
        "--max-x18-scan-mb",
        type=float,
        default=32.0,
        help="Max MiB of executable ARM64 code to scan for x18 heuristic per .so (0 = unlimited full scan; default: 32 MiB).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress Markdown output to stdout (useful with --json-out / --md-out).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in synthetic ARM64 ELF64 + APK self-test and exit.",
    )

    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.target:
        parser.error("Please provide a target (.apk, extracted directory, or .so), or pass --self-test.")

    target_path = pathlib.Path(args.target)
    max_x18_bytes = None if args.max_x18_scan_mb <= 0 else int(args.max_x18_scan_mb * 1024 * 1024)

    report = inspect_target(target_path, abi_filter=args.abi, max_x18_bytes=max_x18_bytes)
    md = render_markdown(report)

    if args.json_out:
        out_p = pathlib.Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.md_out:
        out_p = pathlib.Path(args.md_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")

    if not args.quiet:
        print(md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
