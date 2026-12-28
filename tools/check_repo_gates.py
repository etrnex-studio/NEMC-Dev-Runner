#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Zero-dependency repository governance gate for NEMC-Dev-Runner.
Enforces: (1) 6-layer C++ #include DAG + zero cycles, (2) Apache-2.0 SPDX & <=3-line header comments,
(3) non-blocking 450-line file-size advisory with agent self-exemption (opt-in --strict-size),
(4) anti-GPL, secret & BYOB official-asset rules.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

# Authoritative 6-layer DAG (must stay synced with docs/architecture/overview.md section 2.1).
ALLOWED_LAYER_DEPS: dict[str, set[str]] = {
    "common": {"common"},
    "mem": {"common", "mem"},
    "byob": {"common", "byob"},
    "thunk": {"common", "mem", "thunk"},
    "elf": {"common", "mem", "thunk", "elf"},
    "jni": {"common", "mem", "thunk", "elf", "jni"},
    "jit": {"common", "mem", "thunk", "jit"},
    "runtime": {"common", "mem", "byob", "thunk", "elf", "jni", "jit", "runtime"},
    "app": {"common", "mem", "byob", "thunk", "elf", "jni", "jit", "runtime", "app"},
    "tests": {"common", "mem", "byob", "thunk", "elf", "jni", "jit", "runtime"},
}

PUBLIC_LAYERS: set[str] = {
    "common",
    "mem",
    "byob",
    "thunk",
    "elf",
    "jni",
    "jit",
    "runtime",
}
SRC_LAYERS: set[str] = PUBLIC_LAYERS | {"app"}

CPP_EXTS: set[str] = {".hpp", ".h", ".cpp", ".cc"}
FORBIDDEN_ASSET_EXTS: set[str] = {
    ".apk",
    ".apks",
    ".xapk",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".pdb",
    ".ilk",
    ".obj",
    ".lib",
}
FORBIDDEN_SECRET_NAMES: set[str] = {
    "secrets.json",
    "accounts.json",
    "id_rsa",
    "id_ed25519",
}
FORBIDDEN_SECRET_EXTS: set[str] = {".pem", ".key", ".p12", ".pfx"}

IGNORED_DIRS: set[str] = {
    ".git",
    "build",
    "out",
    "cache",
    ".nemc-cache",
    "user-data",
    ".vs",
    ".vscode",
    ".idea",
    "__pycache__",
}

IGNORED_FILES: set[str] = {
    "AGENTS.local.md",
    "CLAUDE.local.md",
}

ALLOWED_CACHE_PUBLIC_CA_NAMES: set[str] = {
    "windows_root_ca.pem",
    "mock_ca.pem",
    "nemc-mock-ca.pem",
}

LINE_SOFT_LIMIT = 450
LINE_EXEMPT_CEILING = 600
INLINE_EXEMPT_SCAN_LINES = 20
DIR_FILE_SOFT_LIMIT = 8
DIR_FILE_HARD_LIMIT = 12
HEADER_COMMENT_MAX_LINES = 3

# Explicit, documented line-limit exemptions (alongside inline `// nemc-size-exempt: <reason>`)
# for dense dispatch/engine/linker/backend files so natural C++20 formatting is preserved.
LINE_LIMIT_EXEMPTIONS: dict[str, tuple[int, str]] = {
    "src/thunk/graphics/win32/dispatch/desktop_backend_gl_ops.cpp": (
        550,
        "Win32 IGraphicsBackend GLES3 shader/uniform/texture/draw virtual dispatch facade",
    ),
    "src/jni/platform/jni_app_platform.cpp": (
        550,
        "Android AppPlatform JNI constexpr dispatch tables (47 String + 53 primitive mocks)",
    ),
}

SPDX_CPP = "// SPDX-License-Identifier: Apache-2.0"
SPDX_HASH = "# SPDX-License-Identifier: Apache-2.0"

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"')
INLINE_SIZE_EXEMPT_RE = re.compile(
    r"^\s*(?://|#)\s*nemc-size-exempt\s*:\s*(.+?)\s*$"
)
EXEMPT_LONG_FILE_RE = re.compile(
    r"^\s*//\s*nemc-gate:\s*allow-long-file\s*\(([^)]+)\)\s*$"
)
SPDX_GPL_RE = re.compile(
    r"SPDX-License-Identifier\s*:.*\b(?:A?L?GPL|GNU\s+(?:Lesser\s+|Affero\s+)?General\s+Public)",
    re.IGNORECASE,
)
GNU_GPL_TEXT_RE = re.compile(
    r"GNU\s+(?:Lesser\s+|Affero\s+)?General\s+Public\s+License",
    re.IGNORECASE,
)
BANNED_UPSTREAM_RE = re.compile(
    r"(?:github\.com/[^\s\"']*(?:qemu|unicorn-engine|libc-shim|mcpelauncher-client|mcpelauncher-manifest|citron))"
    r"|\b(?:unicorn-engine|mcpelauncher-client|mcpelauncher-manifest)\b",
    re.IGNORECASE,
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE\s+KEY-----")
CO_AUTHOR_CODE_RE = re.compile(r"Co-Authored-By\s*:", re.IGNORECASE)
CO_AUTHOR_DOC_RE = re.compile(r"(?m)^\s*Co-Authored-By\s*:\s*\S+.*<[^>]+@[^>]+>", re.IGNORECASE)


@dataclass
class Finding:
    gate: str
    severity: str  # "FAIL", "WARN", or "ADVISORY"
    path: str
    line: int
    message: str


def parse_inline_size_exemption(line: str) -> str | None:
    """Parse inline size self-exemption directive (`// nemc-size-exempt: <reason>`, `# nemc-size-exempt: <reason>`, or legacy `// nemc-gate: allow-long-file (<reason>)`)."""
    m = INLINE_SIZE_EXEMPT_RE.match(line)
    if m and m.group(1).strip():
        return m.group(1).strip()
    m = EXEMPT_LONG_FILE_RE.match(line)
    if m and m.group(1).strip():
        return m.group(1).strip()
    return None


def find_inline_size_exemption(lines: list[str]) -> str | None:
    """Scan the first INLINE_EXEMPT_SCAN_LINES lines for an inline size self-exemption directive."""
    for head_line in lines[:INLINE_EXEMPT_SCAN_LINES]:
        reason = parse_inline_size_exemption(head_line)
        if reason is not None:
            return reason
    return None


def rel_posix(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def strip_cpp_comments_preserve_lines(text: str) -> list[str]:
    """Remove /* ... */ and // comments while keeping exact 1-based line alignment."""
    out_chars: list[str] = []
    i = 0
    n = len(text)
    in_block = False
    in_line = False
    in_str = False
    in_char = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line:
            if ch == "\n":
                in_line = False
                out_chars.append("\n")
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
            else:
                if ch == "\n":
                    out_chars.append("\n")
                i += 1
            continue
        if in_str:
            out_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                out_chars.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_char:
            out_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                out_chars.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            i += 2
            continue
        if ch == '"':
            in_str = True
        elif ch == "'":
            in_char = True
        out_chars.append(ch)
        i += 1
    return "".join(out_chars).splitlines()


def list_repo_files(root: Path) -> list[Path]:
    """List tracked + untracked non-ignored files (uses git if available, else filesystem walk)."""
    if (root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                cwd=root,
                capture_output=True,
                check=True,
            )
            paths: list[Path] = []
            for entry in proc.stdout.decode("utf-8", errors="replace").split("\0"):
                if not entry:
                    continue
                p = root / entry
                if p.is_file():
                    paths.append(p)
            return sorted(paths)
        except (OSError, subprocess.SubprocessError):
            pass

    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in IGNORED_DIRS and not d.startswith("cmake-build-")
        ]
        for fname in filenames:
            if fname in IGNORED_FILES:
                continue
            collected.append(Path(dirpath) / fname)
    return sorted(collected)


def walk_all_filenames_for_secrets(root: Path) -> list[Path]:
    """Walk repo (skipping build/.git only) to catch forbidden .env/secret filenames without reading them."""
    found: list[Path] = []
    skip_dirs = {".git", "build", "out", "__pycache__"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames if d not in skip_dirs and not d.startswith("cmake-build-")
        ]
        for fname in filenames:
            found.append(Path(dirpath) / fname)
    return sorted(found)


def classify_cpp_layer(rel: str) -> tuple[str | None, str]:
    """Return (layer_name, kind) where kind in {'public', 'src', 'tests', 'other'}."""
    parts = rel.split("/")
    if len(parts) >= 3 and parts[0] == "include" and parts[1] == "nemc":
        return parts[2], "public"
    if len(parts) >= 2 and parts[0] == "src":
        if len(parts) == 2 and parts[1] == "main.cpp":
            return "app", "src"
        return parts[1], "src"
    if len(parts) >= 2 and parts[0] == "tests":
        return "tests", "tests"
    return None, "other"


def detect_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Standard 3-color DFS returning deterministic cycles."""
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_sigs: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            st = state.get(nxt, 0)
            if st == 1:
                idx = stack.index(nxt)
                cyc = stack[idx:] + [nxt]
                canon = tuple(sorted(cyc[:-1]))
                if canon not in seen_sigs:
                    seen_sigs.add(canon)
                    cycles.append(cyc)
            elif st == 0:
                dfs(nxt)
        stack.pop()
        state[node] = 2

    for node in sorted(graph.keys()):
        if state.get(node, 0) == 0:
            dfs(node)
    return cycles


def check_dag_and_includes(
    root: Path, cpp_files: list[Path], findings: list[Finding]
) -> None:
    file_graph: dict[str, set[str]] = defaultdict(set)
    layer_graph: dict[str, set[str]] = defaultdict(set)

    for path in cpp_files:
        rel = rel_posix(path, root)
        layer, kind = classify_cpp_layer(rel)
        if layer is None:
            continue
        if kind == "public" and layer not in PUBLIC_LAYERS:
            findings.append(
                Finding("DAG", "FAIL", rel, 1, f"Unknown public header layer '{layer}' under include/nemc/")
            )
            continue
        if kind == "src" and layer not in SRC_LAYERS:
            findings.append(
                Finding("DAG", "FAIL", rel, 1, f"Unknown source layer '{layer}' under src/")
            )
            continue

        text = path.read_text(encoding="utf-8", errors="replace")
        code_lines = strip_cpp_comments_preserve_lines(text)

        for lineno, line in enumerate(code_lines, start=1):
            m = INCLUDE_RE.match(line)
            if not m:
                continue
            target = m.group(1).replace("\\", "/")
            tparts = [p for p in target.split("/") if p]
            if ".." in tparts:
                findings.append(
                    Finding(
                        "DAG",
                        "FAIL",
                        rel,
                        lineno,
                        f'Parent-traversal #include "{target}" is forbidden; use canonical "nemc/<layer>/..."',
                    )
                )
                continue

            if target.startswith("nemc/"):
                if len(tparts) < 3:
                    findings.append(
                        Finding("DAG", "FAIL", rel, lineno, f'Malformed public #include "{target}"')
                    )
                    continue
                target_layer = tparts[1]
                if target_layer not in PUBLIC_LAYERS:
                    findings.append(
                        Finding(
                            "DAG",
                            "FAIL",
                            rel,
                            lineno,
                            f'Unknown target layer "{target_layer}" in #include "{target}"',
                        )
                    )
                    continue
                allowed = ALLOWED_LAYER_DEPS.get(layer, set())
                if target_layer not in allowed:
                    findings.append(
                        Finding(
                            "DAG",
                            "FAIL",
                            rel,
                            lineno,
                            f'Illegal layer dependency: {layer} -> {target_layer} via #include "{target}" '
                            f"(allowed: {', '.join(sorted(allowed))})",
                        )
                    )
                    continue
                resolved = root / "include" / target
                if not resolved.is_file():
                    findings.append(
                        Finding(
                            "DAG",
                            "FAIL",
                            rel,
                            lineno,
                            f'Unresolved public header #include "{target}" (expected include/{target})',
                        )
                    )
                    continue
                target_rel = rel_posix(resolved, root)
                file_graph[rel].add(target_rel)
                if layer != target_layer and layer != "tests":
                    layer_graph[layer].add(target_layer)
                continue

            # Non-"nemc/" quoted include: enforce strict privacy rules.
            if kind == "public":
                findings.append(
                    Finding(
                        "DAG",
                        "FAIL",
                        rel,
                        lineno,
                        f'Public header must only include "nemc/<layer>/...", found "{target}"',
                    )
                )
                continue

            if kind == "tests":
                cand = (path.parent / target).resolve()
                tests_root = (root / "tests").resolve()
                if not cand.is_relative_to(tests_root) or not cand.is_file():
                    findings.append(
                        Finding(
                            "DAG",
                            "FAIL",
                            rel,
                            lineno,
                            f'Tests must not include private src/ headers: "{target}"',
                        )
                    )
                else:
                    file_graph[rel].add(rel_posix(cand, root))
                continue

            # kind == "src": allow private headers strictly inside the same layer.
            src_layer_root = (root / "src" / layer).resolve()
            cand_from_src = (root / "src" / target).resolve()
            cand_from_dir = (path.parent / target).resolve()
            chosen: Path | None = None
            if cand_from_dir.is_file() and cand_from_dir.is_relative_to(src_layer_root):
                chosen = cand_from_dir
            elif cand_from_src.is_file() and cand_from_src.is_relative_to(src_layer_root):
                chosen = cand_from_src

            if chosen is None:
                findings.append(
                    Finding(
                        "DAG",
                        "FAIL",
                        rel,
                        lineno,
                        f'Illegal cross-layer or unresolved private #include "{target}" from src/{layer}/',
                    )
                )
            else:
                file_graph[rel].add(rel_posix(chosen, root))

    for cyc in detect_cycles(file_graph):
        findings.append(
            Finding("DAG", "FAIL", cyc[0], 1, f"Cyclic #include detected: {' -> '.join(cyc)}")
        )
    for cyc in detect_cycles(layer_graph):
        findings.append(
            Finding("DAG", "FAIL", cyc[0], 1, f"Cyclic layer dependency detected: {' -> '.join(cyc)}")
        )


def check_spdx_and_headers(
    root: Path,
    cpp_files: list[Path],
    repo_files: list[Path],
    strict_tools_spdx: bool,
    findings: list[Finding],
) -> None:
    for path in cpp_files:
        rel = rel_posix(path, root)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if not lines or lines[0].strip() != SPDX_CPP:
            findings.append(
                Finding("SPDX", "FAIL", rel, 1, f'Line 1 must be "{SPDX_CPP}"')
            )
            continue

        # Enforce concise module header comment (<= 3 lines immediately under SPDX).
        header_comment_lines = 0
        idx = 1
        while idx < len(lines):
            stripped = lines[idx].strip()
            if not stripped:
                break
            if stripped.startswith("//"):
                if parse_inline_size_exemption(stripped) is None:
                    header_comment_lines += 1
                idx += 1
                continue
            break
        if header_comment_lines > HEADER_COMMENT_MAX_LINES:
            findings.append(
                Finding(
                    "HEADER",
                    "FAIL",
                    rel,
                    2,
                    f"Module header comment is {header_comment_lines} lines (max {HEADER_COMMENT_MAX_LINES} lines)",
                )
            )

    for path in repo_files:
        rel = rel_posix(path, root)
        if path.name == "CMakeLists.txt" or (rel.startswith("cmake/") and path.suffix == ".cmake"):
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            if not lines or lines[0].strip() != SPDX_HASH:
                findings.append(
                    Finding("SPDX", "FAIL", rel, 1, f'Line 1 must be "{SPDX_HASH}"')
                )
        elif rel.startswith("tools/") and path.suffix == ".py":
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            head = [l.strip() for l in lines[:2]]
            if SPDX_HASH not in head:
                sev = "FAIL" if strict_tools_spdx else "WARN"
                findings.append(
                    Finding("SPDX", sev, rel, 1, f'Expected "{SPDX_HASH}" within first 2 lines')
                )


def check_line_limits(
    root: Path,
    cpp_files: list[Path],
    findings: list[Finding],
    verbose: bool,
    strict_size: bool = False,
    line_exemptions: dict[str, tuple[int, str]] | None = None,
) -> list[str]:
    """Check 450-line anti-bloat soft guideline (non-blocking ADVISORY by default, FAIL under --strict-size)."""
    active_exemptions = (
        LINE_LIMIT_EXEMPTIONS if line_exemptions is None else line_exemptions
    )
    exemptions: list[str] = []
    for path in cpp_files:
        rel = rel_posix(path, root)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        count = len(lines)
        if count <= LINE_SOFT_LIMIT:
            continue

        inline_reason = find_inline_size_exemption(lines)
        if inline_reason is not None:
            exemptions.append(f"{rel} ({count} lines; reason: {inline_reason})")
            if verbose:
                print(f"[EXEMPT] SIZE {rel}: {count} lines ({inline_reason})")
            continue

        map_entry = active_exemptions.get(rel)
        if map_entry is not None:
            exempt_cap, map_reason = map_entry
            if not map_reason.strip() or (strict_size and exempt_cap > LINE_EXEMPT_CEILING):
                findings.append(
                    Finding(
                        "SIZE",
                        "FAIL",
                        rel,
                        count,
                        f"Invalid LINE_LIMIT_EXEMPTIONS entry (cap={exempt_cap}, max allowed={LINE_EXEMPT_CEILING})",
                    )
                )
                continue
            if count > exempt_cap:
                sev = "FAIL" if strict_size else "ADVISORY"
                findings.append(
                    Finding(
                        "SIZE",
                        sev,
                        rel,
                        count,
                        f"File has {count} lines, exceeding documented exemption cap of {exempt_cap} lines "
                        f'({map_reason}); update cap or add "// nemc-size-exempt: <reason>" in header',
                    )
                )
            else:
                exemptions.append(
                    f"{rel} ({count}/{exempt_cap} lines; reason: {map_reason})"
                )
                if verbose:
                    print(f"[EXEMPT] SIZE {rel}: {count}/{exempt_cap} lines ({map_reason})")
            continue

        if strict_size:
            findings.append(
                Finding(
                    "SIZE",
                    "FAIL",
                    rel,
                    count,
                    f"File has {count} lines, exceeding {LINE_SOFT_LIMIT}-line target under --strict-size "
                    '(split by domain or self-exempt cohesive code with "// nemc-size-exempt: <reason>" in the first 20 lines)',
                )
            )
        else:
            findings.append(
                Finding(
                    "SIZE",
                    "ADVISORY",
                    rel,
                    count,
                    f"File has {count} lines (soft guideline: {LINE_SOFT_LIMIT} lines). "
                    "Consider splitting only if unrelated responsibilities exist, or self-exempt cohesive code "
                    'with "// nemc-size-exempt: <reason>" in the first 20 lines.',
                )
            )
    return exemptions


def check_compliance_and_assets(
    root: Path, repo_files: list[Path], findings: list[Finding]
) -> None:
    # 1. Forbidden official binaries / build artifacts in tracked/non-ignored paths.
    for path in repo_files:
        rel = rel_posix(path, root)
        if path.suffix.lower() in FORBIDDEN_ASSET_EXTS:
            findings.append(
                Finding(
                    "COMPLIANCE",
                    "FAIL",
                    rel,
                    1,
                    f"Forbidden binary/official asset ({path.suffix}) tracked or outside gitignored directory",
                )
            )

    # 2. Forbidden .env & secret filenames anywhere outside build/.git (filename check ONLY, never read).
    for path in walk_all_filenames_for_secrets(root):
        rel = rel_posix(path, root)
        name = path.name
        lower = name.lower()
        if (lower == ".env" or lower.startswith(".env.")) and lower != ".env.example":
            findings.append(
                Finding(
                    "SECRET",
                    "FAIL",
                    rel,
                    1,
                    "Forbidden .env file detected in repository tree (only .env.example is permitted)",
                )
            )
            continue
        if lower in FORBIDDEN_SECRET_NAMES or path.suffix.lower() in FORBIDDEN_SECRET_EXTS:
            top_dir = rel.split("/", 1)[0]
            if top_dir in {"cache", ".nemc-cache"} and lower in ALLOWED_CACHE_PUBLIC_CA_NAMES:
                continue
            findings.append(
                Finding(
                    "SECRET",
                    "FAIL",
                    rel,
                    1,
                    f"Forbidden secret/credential filename '{name}' detected",
                )
            )

    # 3. Anti-GPL, AI attribution & private-key scans on text files.
    self_rel = "tools/check_repo_gates.py"
    for path in repo_files:
        rel = rel_posix(path, root)
        if rel == self_rel:
            continue
        is_code_or_build = (
            path.suffix in CPP_EXTS
            or path.name == "CMakeLists.txt"
            or path.suffix in {".cmake", ".py"}
        )
        is_doc_or_meta = path.suffix in {".md", ".json", ".txt"} or path.name == "AGENTS.md"
        if not (is_code_or_build or is_doc_or_meta):
            continue

        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if PRIVATE_KEY_RE.search(line):
                findings.append(
                    Finding("SECRET", "FAIL", rel, lineno, "Private key PEM material detected")
                )
            if is_code_or_build:
                if SPDX_GPL_RE.search(line) or GNU_GPL_TEXT_RE.search(line):
                    findings.append(
                        Finding("LICENSE", "FAIL", rel, lineno, "Banned GPL/LGPL/AGPL license reference in code/build")
                    )
                if BANNED_UPSTREAM_RE.search(line):
                    findings.append(
                        Finding(
                            "LICENSE",
                            "FAIL",
                            rel,
                            lineno,
                            "Banned GPL upstream project reference in code/build file",
                        )
                    )
                if CO_AUTHOR_CODE_RE.search(line):
                    findings.append(
                        Finding("HYGIENE", "FAIL", rel, lineno, "Forbidden Co-Authored-By attribution detected")
                    )

        if is_doc_or_meta:
            for m in CO_AUTHOR_DOC_RE.finditer(text):
                lineno = text.count("\n", 0, m.start()) + 1
                findings.append(
                    Finding("HYGIENE", "FAIL", rel, lineno, "Forbidden Co-Authored-By attribution detected in doc")
                )


def check_dir_file_limits(
    root: Path,
    cpp_files: list[Path],
    findings: list[Finding],
    strict_size: bool = False,
) -> None:
    """Check semantic subdirectory fan-out under src/ (>8 ADVISORY [WARN in --strict-size], >12 FAIL)."""
    by_dir: dict[str, list[str]] = defaultdict(list)
    for path in cpp_files:
        rel = rel_posix(path, root)
        if not rel.startswith("src/"):
            continue
        parent_rel = rel.rsplit("/", 1)[0]
        by_dir[parent_rel].append(rel)

    for dir_rel in sorted(by_dir.keys()):
        count = len(by_dir[dir_rel])
        if count > DIR_FILE_HARD_LIMIT:
            findings.append(
                Finding(
                    "LAYOUT",
                    "FAIL",
                    dir_rel,
                    1,
                    f"Directory has {count} C/C++ files, exceeding hard ceiling of {DIR_FILE_HARD_LIMIT} "
                    "(split into semantic subdirectories)",
                )
            )
        elif count > DIR_FILE_SOFT_LIMIT:
            sev = "WARN" if strict_size else "ADVISORY"
            findings.append(
                Finding(
                    "LAYOUT",
                    sev,
                    dir_rel,
                    1,
                    f"Directory has {count} C/C++ files (soft guideline {DIR_FILE_SOFT_LIMIT}, "
                    f"hard ceiling {DIR_FILE_HARD_LIMIT})",
                )
            )


def run_gates(
    root: Path,
    verbose: bool = False,
    strict_tools_spdx: bool = False,
    strict_size: bool = False,
    line_exemptions: dict[str, tuple[int, str]] | None = None,
) -> tuple[list[Finding], int, int]:
    repo_files = list_repo_files(root)
    cpp_files = [
        p
        for p in repo_files
        if p.suffix in CPP_EXTS
        and rel_posix(p, root).split("/")[0] in {"include", "src", "tests"}
    ]
    findings: list[Finding] = []
    check_dag_and_includes(root, cpp_files, findings)
    check_spdx_and_headers(root, cpp_files, repo_files, strict_tools_spdx, findings)
    check_line_limits(
        root,
        cpp_files,
        findings,
        verbose,
        strict_size=strict_size,
        line_exemptions=line_exemptions,
    )
    check_dir_file_limits(root, cpp_files, findings, strict_size=strict_size)
    check_compliance_and_assets(root, repo_files, findings)
    return findings, len(repo_files), len(cpp_files)


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def run_self_test() -> int:
    """Verify every gate catches real violations and allows clean fixtures."""
    with tempfile.TemporaryDirectory(prefix="nemc_gate_test_") as td:
        tmp = Path(td)
        # 1. Clean baseline
        write_text(tmp / "CMakeLists.txt", f"{SPDX_HASH}\nproject(test)\n")
        write_text(
            tmp / "include/nemc/common/types.hpp",
            f"{SPDX_CPP}\n// Common core types.\n#pragma once\n",
        )
        write_text(
            tmp / "include/nemc/mem/arena.hpp",
            f'{SPDX_CPP}\n#pragma once\n#include "nemc/common/types.hpp"\n',
        )
        write_text(
            tmp / "include/nemc/thunk/tbl.hpp",
            f'{SPDX_CPP}\n#pragma once\n#include "nemc/mem/arena.hpp"\n',
        )
        write_text(
            tmp / "include/nemc/elf/lnk.hpp",
            f'{SPDX_CPP}\n#pragma once\n#include "nemc/thunk/tbl.hpp"\n',
        )
        write_text(
            tmp / "src/thunk/bionic/io/helper.hpp",
            f'{SPDX_CPP}\n#pragma once\n#include "nemc/thunk/tbl.hpp"\n',
        )
        write_text(
            tmp / "src/thunk/bionic/io/impl.cpp",
            f'{SPDX_CPP}\n#include "thunk/bionic/io/helper.hpp"\n',
        )
        # Normal 420-line file (<= 450 cap) must pass with 0 FAIL and 0 WARN
        normal_420 = (
            f"{SPDX_CPP}\n// Natural readable implementation.\n\n"
            + "\n".join(f"static constexpr int kVal{i} = {i};" for i in range(415))
            + "\n"
        )
        write_text(tmp / "src/common/readable_420.cpp", normal_420)

        # Explicitly exempted dense dispatch file <= 600 lines must pass with 0 FAIL and 0 WARN
        exempt_520 = (
            f"{SPDX_CPP}\n// Dense backend dispatch.\n\n"
            + "\n".join(f"static constexpr int kDisp{i} = {i};" for i in range(515))
            + "\n"
        )
        write_text(tmp / "src/thunk/dense_dispatch.cpp", exempt_520)

        # Inline exempted generated table > 450 lines (legacy syntax) must pass cleanly
        long_exempt = (
            f"{SPDX_CPP}\n// nemc-gate: allow-long-file (generated test table)\n\n"
            + "\n".join(f"static constexpr int kRow{i} = {i};" for i in range(460))
            + "\n"
        )
        write_text(tmp / "src/thunk/gen_table.cpp", long_exempt)

        # Agent inline self-exempted cohesive module (>600 lines) with 3 header comment lines must pass cleanly
        self_exempt = (
            f"{SPDX_CPP}\n"
            "// Header comment line 1.\n"
            "// Header comment line 2.\n"
            "// Header comment line 3.\n"
            "// nemc-size-exempt: cohesive synthetic state machine\n\n"
            + "\n".join(f"static constexpr int kState{i} = {i};" for i in range(620))
            + "\n"
        )
        write_text(tmp / "src/thunk/cohesive_sm.cpp", self_exempt)

        # Inline self-exemption on exact line 20 boundary must pass cleanly
        line20_exempt = (
            f"{SPDX_CPP}\n"
            + "\n" * (INLINE_EXEMPT_SCAN_LINES - 2)
            + "// nemc-size-exempt: exact line 20 boundary test\n"
            + "\n".join(f"static constexpr int kB20_{i} = {i};" for i in range(460))
            + "\n"
        )
        write_text(tmp / "src/thunk/line20_exempt.cpp", line20_exempt)

        # Verify Python/CMake hash inline exemption parser too
        if parse_inline_size_exemption("# nemc-size-exempt: cohesive helper script") != "cohesive helper script":
            print("[SELF-TEST FAIL] Hash-style inline size exemption parser failed.")
            return 1
        if parse_inline_size_exemption("// nemc-size-exempt:   ") is not None:
            print("[SELF-TEST FAIL] Blank inline size exemption reason must not be accepted.")
            return 1

        test_exemptions: dict[str, tuple[int, str]] = {
            "src/thunk/dense_dispatch.cpp": (600, "Synthetic dense dispatch test fixture"),
            "src/thunk/over_exempt.cpp": (600, "Synthetic over-cap exemption test fixture"),
        }
        findings, _, _ = run_gates(tmp, line_exemptions=test_exemptions)
        if findings:
            print(f"[SELF-TEST FAIL] Clean fixture failed/warned/advised unexpectedly: {findings}")
            return 1
        strict_clean, _, _ = run_gates(tmp, strict_size=True, line_exemptions=test_exemptions)
        if strict_clean:
            print(f"[SELF-TEST FAIL] Clean exempted fixture failed under --strict-size: {strict_clean}")
            return 1

        # 2. Oversized unexempted file + line-21 directive + crowded (9-file) dir must emit ADVISORY only (exit 0, 0 FAIL, 0 WARN)
        write_text(
            tmp / "src/common/too_long.cpp",
            f"{SPDX_CPP}\n" + "\n".join(f"int v{i} = {i};" for i in range(455)) + "\n",
        )
        write_text(
            tmp / "src/common/line21_ignored.cpp",
            f"{SPDX_CPP}\n"
            + "\n" * (INLINE_EXEMPT_SCAN_LINES - 1)
            + "// nemc-size-exempt: past line 20 boundary\n"
            + "\n".join(f"int late{i} = {i};" for i in range(460))
            + "\n",
        )
        write_text(
            tmp / "src/thunk/over_exempt.cpp",
            f"{SPDX_CPP}\n" + "\n".join(f"int oe{i} = {i};" for i in range(605)) + "\n",
        )
        for i in range(DIR_FILE_SOFT_LIMIT + 1):
            write_text(
                tmp / f"src/thunk/sprawl_advisory/w{i}.hpp",
                f"{SPDX_CPP}\n#pragma once\n",
            )
        adv_findings, _, _ = run_gates(tmp, line_exemptions=test_exemptions)
        adv_fails = [f for f in adv_findings if f.severity == "FAIL"]
        adv_warns = [f for f in adv_findings if f.severity == "WARN"]
        adv_only = [f for f in adv_findings if f.severity == "ADVISORY"]
        adv_paths = {(f.gate, f.path) for f in adv_only}
        expected_adv = {
            ("SIZE", "src/common/too_long.cpp"),
            ("SIZE", "src/common/line21_ignored.cpp"),
            ("SIZE", "src/thunk/over_exempt.cpp"),
            ("LAYOUT", "src/thunk/sprawl_advisory"),
        }
        if adv_fails or adv_warns or not expected_adv.issubset(adv_paths):
            print(
                f"[SELF-TEST FAIL] Default advisory mode mismatch: fails={adv_fails}, "
                f"warns={adv_warns}, advisory_paths={adv_paths}"
            )
            return 1

        # Under --strict-size, unexempted SIZE escalates to FAIL and LAYOUT (>8) escalates to WARN
        strict_findings, _, _ = run_gates(tmp, strict_size=True, line_exemptions=test_exemptions)
        strict_fail_paths = {(f.gate, f.path) for f in strict_findings if f.severity == "FAIL"}
        strict_warn_paths = {(f.gate, f.path) for f in strict_findings if f.severity == "WARN"}
        if (
            ("SIZE", "src/common/too_long.cpp") not in strict_fail_paths
            or ("SIZE", "src/common/line21_ignored.cpp") not in strict_fail_paths
            or ("SIZE", "src/thunk/over_exempt.cpp") not in strict_fail_paths
            or ("SIZE", "src/thunk/cohesive_sm.cpp") in strict_fail_paths
            or ("SIZE", "src/thunk/line20_exempt.cpp") in strict_fail_paths
            or ("LAYOUT", "src/thunk/sprawl_advisory") not in strict_warn_paths
        ):
            print(
                f"[SELF-TEST FAIL] --strict-size mismatch: fail_paths={strict_fail_paths}, "
                f"warn_paths={strict_warn_paths}"
            )
            return 1

        # 3. Inject real structural & safety violations (all must remain hard FAIL)
        write_text(
            tmp / "src/thunk/bad_reverse.cpp",
            f'{SPDX_CPP}\n#include "nemc/elf/lnk.hpp"\n',
        )
        write_text(
            tmp / "include/nemc/common/a.hpp",
            f'{SPDX_CPP}\n#pragma once\n#include "nemc/common/b.hpp"\n',
        )
        write_text(
            tmp / "include/nemc/common/b.hpp",
            f'{SPDX_CPP}\n#pragma once\n#include "nemc/common/a.hpp"\n',
        )
        write_text(tmp / "src/common/no_spdx.cpp", "// missing header\nint x = 1;\n")
        write_text(
            tmp / "src/common/long_header.cpp",
            f"{SPDX_CPP}\n// line 1\n// line 2\n// line 3\n// line 4\nint y = 0;\n",
        )
        # Blank-reason directive must NOT exempt SIZE and MUST count toward HEADER limit
        write_text(
            tmp / "src/common/blank_exempt_hdr.cpp",
            f"{SPDX_CPP}\n// line 1\n// line 2\n// line 3\n// nemc-size-exempt:   \n\n"
            + "\n".join(f"int be{i} = {i};" for i in range(460))
            + "\n",
        )
        write_text(tmp / "leaked.apk", "fake")
        write_text(tmp / ".env", "DUMMY=1\n")
        write_text(
            tmp / "src/common/gpl_bad.cpp",
            "// SPDX-License-Identifier: GPL-3.0\n// Co-Authored-By: Bot <b@x>\n",
        )
        for i in range(DIR_FILE_HARD_LIMIT + 1):
            write_text(
                tmp / f"src/thunk/sprawl_fail/f{i}.hpp",
                f"{SPDX_CPP}\n#pragma once\n",
            )

        findings, _, _ = run_gates(tmp, line_exemptions=test_exemptions)
        fail_gates = {f.gate for f in findings if f.severity == "FAIL"}
        advisory_gates = {f.gate for f in findings if f.severity == "ADVISORY"}
        expected_hard = {"DAG", "SPDX", "HEADER", "LAYOUT", "COMPLIANCE", "SECRET", "LICENSE", "HYGIENE"}
        missing = expected_hard - fail_gates
        has_cycle = any("Cyclic #include" in f.message for f in findings)
        has_reverse = any("thunk -> elf" in f.message for f in findings)
        has_blank_hdr_fail = any(
            f.gate == "HEADER" and f.path == "src/common/blank_exempt_hdr.cpp" and f.severity == "FAIL"
            for f in findings
        )
        has_blank_size_adv = any(
            f.gate == "SIZE" and f.path == "src/common/blank_exempt_hdr.cpp" and f.severity == "ADVISORY"
            for f in findings
        )
        if (
            missing
            or "SIZE" in fail_gates
            or "SIZE" not in advisory_gates
            or "LAYOUT" not in advisory_gates
            or not has_cycle
            or not has_reverse
            or not has_blank_hdr_fail
            or not has_blank_size_adv
        ):
            print(
                f"[SELF-TEST FAIL] Missing expected catches: missing_hard={missing}, "
                f"fail_gates={fail_gates}, advisory_gates={advisory_gates}, "
                f"has_cycle={has_cycle}, has_reverse={has_reverse}, "
                f"has_blank_hdr_fail={has_blank_hdr_fail}, has_blank_size_adv={has_blank_size_adv}"
            )
            return 1

    print(
        "[SELF-TEST PASS] All gate families verified: hard FAIL (DAG+cycles, SPDX+headers, LAYOUT>12, "
        "COMPLIANCE+SECRET+LICENSE+HYGIENE), non-blocking ADVISORY (SIZE>450, LAYOUT>8), "
        "agent self-exemption (nemc-size-exempt), and opt-in --strict-size."
    )
    return 0


def main(argv: Iterable[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        description="NEMC-Dev-Runner repository engineering & compliance gate."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root path (defaults to parent of tools/).",
    )
    parser.add_argument("--verbose", action="store_true", help="Print exemption details.")
    parser.add_argument(
        "--strict-tools-spdx",
        action="store_true",
        help="Treat missing SPDX in tools/*.py as FAIL instead of WARN.",
    )
    parser.add_argument(
        "--strict-size",
        action="store_true",
        help="Opt-in audit mode: treat unexempted >450-line files as FAIL and >8-file dirs as WARN.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in synthetic positive/negative self-tests in a temporary directory.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_test:
        return run_self_test()

    root = args.root.resolve()
    findings, total_files, cpp_count = run_gates(
        root,
        verbose=args.verbose,
        strict_tools_spdx=args.strict_tools_spdx,
        strict_size=args.strict_size,
    )

    fails = [f for f in findings if f.severity == "FAIL"]
    warns = [f for f in findings if f.severity == "WARN"]
    advisories = [f for f in findings if f.severity == "ADVISORY"]

    for f in advisories:
        print(f"[ADVISORY] [{f.gate}] {f.path}:{f.line} - {f.message}")
    for f in warns:
        print(f"[WARN] [{f.gate}] {f.path}:{f.line} - {f.message}")
    for f in fails:
        print(f"[FAIL] [{f.gate}] {f.path}:{f.line} - {f.message}")

    summary = (
        f"Scanned {total_files} repo files ({cpp_count} C/C++ files): "
        f"{len(fails)} FAIL, {len(warns)} WARN, {len(advisories)} ADVISORY."
    )
    if fails:
        print(f"[GATE FAILED] {summary}")
        return 1
    print(f"[GATE PASSED] {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
