#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Production Rust file line-budget and `clippy::too_many_lines` ratchet gate.
#
#   scripts/check-line-budget.sh
#   scripts/check-line-budget.sh --write-baseline   # maintainer bootstrap only
#
# Holds every tracked non-test Rust source file under `crates/` (outside
# `crates/*/templates/`, `crates/*/tests/`, `crates/*/examples/` and
# `crates/*/benches/`) to two rules:
#
#   1. At most 400 non-test lines.
#   2. Zero non-test `clippy::too_many_lines` `allow` / `expect` attributes.
#
# Pre-existing files above 400 production lines or still carrying a
# `clippy::too_many_lines` suppression are recorded in per-subsystem shards
# under `scripts/line-budget/<shard>.tsv` so parallel refactoring pull requests
# in different subsystems do not contend on one shared baseline file. Each row
# caps that file at its current production line count and suppression count:
#
#   - growing a listed file by even one production line or one suppression fails;
#   - once a listed `ratchet` file drops to <= 400 production lines with 0
#     suppressions (or is deleted/moved), keeping its stale row in `.tsv` fails,
#     so graduated files cannot regress above 400 lines later;
#   - `data-table` rows mark pure static lookup tables that are intentionally
#     kept in one file, still capped at their recorded ceiling and 0 suppressions.
#
# Test code is identified syntactically with a Rust token lexer (comments,
# nested block comments, normal/raw/byte/C strings and char literals ignored),
# not by filename suffix: `#![cfg(test)]` (and compound `cfg(...)` predicates
# such as `cfg(all(test, unix))` that are false whenever `test` is false),
# outer test-only `#[cfg(...)]` items/fields/arms/expressions and child modules
# reachable exclusively under test-only `mod ...;` declarations (excluding Cargo
# crate roots and binary/build entrypoints) are excluded from production line
# and suppression counts, while production code before, after, or on the same
# line as an inline test-only construct is still counted.
set -uo pipefail
export LC_ALL=C

cd "$(git rev-parse --show-toplevel)" || exit 2
command -v python3 >/dev/null 2>&1 || {
  echo "check-line-budget: python3 is not on PATH" >&2
  exit 2
}

mode="check"
if [ "$#" -eq 1 ] && [ "$1" = "--write-baseline" ]; then
  mode="write"
elif [ "$#" -ne 0 ]; then
  echo "usage: scripts/check-line-budget.sh [--write-baseline]" >&2
  exit 2
fi

python3 -I -B - "$PWD" "$mode" <<'PY'
from __future__ import annotations

from pathlib import Path
import os
import re
import subprocess
import sys

ROOT = Path(sys.argv[1]).resolve()
MODE = sys.argv[2]
BUDGET = 400
BUDGET_DIR = ROOT / "scripts/line-budget"

DATA_TABLES = {
    "crates/erpc-ai/src/x_url_entity_tlds.rs",
}

SHARDS = (
    "erpc-cli-chains",
    "erpc-cli-worker",
    "erpc-cli-core",
    "erpc-worker",
    "erpc-worker-agent",
    "erpc-ai",
    "erpc-api",
    "erpc-auth",
    "erpc-chain",
    "erpc-infra",
)


def shard_for(path: str) -> str:
    if path.startswith("crates/erpc/src/chains/"):
        return "erpc-cli-chains"
    if path.startswith("crates/erpc/src/worker/"):
        return "erpc-cli-worker"
    if path.startswith("crates/erpc/"):
        return "erpc-cli-core"
    if path.startswith("crates/erpc-worker/"):
        return "erpc-worker"
    if path.startswith("crates/erpc-worker-agent/"):
        return "erpc-worker-agent"
    if path.startswith("crates/erpc-ai/"):
        return "erpc-ai"
    if path.startswith("crates/erpc-api/"):
        return "erpc-api"
    if path.startswith(("crates/erpc-auth/", "crates/erpc-secret/", "crates/erpc-wallet/", "crates/erpc-x402/")):
        return "erpc-auth"
    if path.startswith("crates/erpc-chain/") or path.startswith("crates/erpc-chain-"):
        return "erpc-chain"
    return "erpc-infra"


def list_tracked_rs() -> list[str]:
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--", "crates"],
        capture_output=True,
        env=clean_env,
    )
    if proc.returncode != 0:
        sys.exit("check-line-budget: git ls-files failed")
    out = []
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        path = raw.decode("utf-8", errors="surrogateescape")
        if not path.endswith(".rs"):
            continue
        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "crates" and parts[2] in ("templates", "tests", "examples", "benches"):
            continue
        out.append(path)
    return sorted(out)


def cargo_entrypoints(files_set: set[str]) -> set[str]:
    roots = set()
    for f in files_set:
        parts = f.split("/")
        if len(parts) == 3 and parts[0] == "crates" and parts[2] == "build.rs":
            roots.add(f)
        elif len(parts) == 4 and parts[0] == "crates" and parts[2] == "src" and parts[3] in ("lib.rs", "main.rs"):
            roots.add(f)
        elif len(parts) == 5 and parts[0] == "crates" and parts[2] == "src" and parts[3] == "bin":
            roots.add(f)
        elif len(parts) == 6 and parts[0] == "crates" and parts[2] == "src" and parts[3] == "bin" and parts[5] == "main.rs":
            roots.add(f)
    crates_dir = ROOT / "crates"
    if crates_dir.is_dir():
        for manifest in crates_dir.glob("*/Cargo.toml"):
            if manifest.is_symlink() or not manifest.is_file():
                continue
            crate_dir = manifest.parent
            text = manifest.read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(r'(?m)^\s*(?:path|build)\s*=\s*"([^"]+)"', text):
                try:
                    rel = (crate_dir / m.group(1)).resolve().relative_to(ROOT).as_posix()
                    if rel in files_set:
                        roots.add(rel)
                except ValueError:
                    pass
    return roots


def scan_char_or_lifetime(src: str, i: int, n: int) -> tuple[str, int] | None:
    # Assumes src[i] == "'" (or called after leading 'b' for byte char).
    if i + 2 < n and src[i + 1] == "\\":
        if src[i + 2] == "\n":
            return None
        j = i + 3
        while j < n and src[j] not in ("'", "\n"):
            j += 1
        if j < n and src[j] == "'":
            return ("LIT", j + 1)
        return None
    if i + 2 < n and src[i + 1] not in ("'", "\n") and src[i + 2] == "'":
        return ("LIT", i + 3)
    return None


def lex_rust(src: str):
    n = len(src)
    i = 0
    line = 1
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r":
            i += 1
            continue
        if src.startswith("//", i):
            nl = src.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if src.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src.startswith("/*", i):
                    depth += 1
                    i += 2
                elif src.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        line += 1
                    i += 1
            continue
        if c in ("r", "b", "c"):
            j = i + (2 if src[i:i + 2] in ("br", "cr") else (1 if c == "r" else 0))
            if j > i:
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    sline = line
                    j += 1
                    close = '"' + ("#" * hashes)
                    end = src.find(close, j)
                    if end == -1:
                        line += src[j:].count("\n")
                        i = n
                    else:
                        line += src[j:end].count("\n")
                        i = end + len(close)
                    yield ("LIT", "", sline, line)
                    continue
        if c == '"' or (c in ("b", "c") and i + 1 < n and src[i + 1] == '"'):
            sline = line
            i += 2 if c in ("b", "c") else 1
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if src[i] == "\n":
                    line += 1
                elif src[i] == '"':
                    i += 1
                    break
                i += 1
            yield ("LIT", "", sline, line)
            continue
        if c == "b" and i + 1 < n and src[i + 1] == "'":
            ch_res = scan_char_or_lifetime(src, i + 1, n)
            if ch_res is not None:
                _, i = ch_res
                yield ("LIT", "", line, line)
                continue
        if c == "'":
            ch_res = scan_char_or_lifetime(src, i, n)
            if ch_res is not None:
                _, i = ch_res
                yield ("LIT", "", line, line)
                continue
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            yield ("LIFE", src[i:j], line, line)
            i = j
            continue
        if c == "#" and i + 1 < n and (src[i + 1] == "[" or (src[i + 1] == "!" and i + 2 < n and src[i + 2] == "[")):
            sline = line
            inner = src[i + 1] == "!"
            j = i + (3 if inner else 2)
            depth = 1
            buf = []
            while j < n and depth > 0:
                ch = src[j]
                if src.startswith("//", j):
                    nl = src.find("\n", j)
                    j = n if nl == -1 else nl
                    continue
                if src.startswith("/*", j):
                    cdepth = 1
                    j += 2
                    while j < n and cdepth > 0:
                        if src.startswith("/*", j):
                            cdepth += 1
                            j += 2
                        elif src.startswith("*/", j):
                            cdepth -= 1
                            j += 2
                        else:
                            if src[j] == "\n":
                                line += 1
                            j += 1
                    buf.append(" ")
                    continue
                if ch in ("r", "b", "c"):
                    rj = j + (2 if src[j:j + 2] in ("br", "cr") else (1 if ch == "r" else 0))
                    if rj > j:
                        hashes = 0
                        while rj < n and src[rj] == "#":
                            hashes += 1
                            rj += 1
                        if rj < n and src[rj] == '"':
                            close = '"' + ("#" * hashes)
                            end = src.find(close, rj + 1)
                            seg = src[j:] if end == -1 else src[j:end + len(close)]
                            line += seg.count("\n")
                            buf.append(seg)
                            j = n if end == -1 else end + len(close)
                            continue
                if ch == '"':
                    buf.append(ch)
                    j += 1
                    while j < n:
                        buf.append(src[j])
                        if src[j] == "\\":
                            if j + 1 < n:
                                j += 1
                                buf.append(src[j])
                                if src[j] == "\n":
                                    line += 1
                        elif src[j] == '"':
                            j += 1
                            break
                        elif src[j] == "\n":
                            line += 1
                            j += 1
                            continue
                        j += 1
                    continue
                if ch == "'":
                    ch_res = scan_char_or_lifetime(src, j, n)
                    if ch_res is not None:
                        _, nxt = ch_res
                        buf.append(src[j:nxt])
                        j = nxt
                        continue
                if ch == "\n":
                    line += 1
                if ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
                buf.append(ch)
                j += 1
            yield ("INNER_ATTR" if inner else "ATTR", "".join(buf), sline, line)
            i = j
            continue
        if c.isalpha() or c == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            yield ("IDENT", src[i:j], line, line)
            i = j
            continue
        yield ("PUNCT", c, line, line)
        i += 1


def split_top_level_csv(text: str) -> list[str]:
    parts = []
    cur = []
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            cur.append(ch)
            i += 1
            while i < n:
                cur.append(text[i])
                if text[i] == "\\" and i + 1 < n:
                    i += 1
                    cur.append(text[i])
                elif text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def unwrap_call(expr: str, fn_name: str) -> str | None:
    m = re.match(rf"^\s*{re.escape(fn_name)}\s*\((.*)\)\s*$", expr, re.DOTALL)
    if not m:
        return None
    inner = m.group(1)
    # Verify the outer parens match each other rather than `all(a), any(b)`.
    depth = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == '"':
            i += 1
            while i < n:
                if inner[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if inner[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return None
        i += 1
    return inner if depth == 0 else None


def cfg_pred_requires_test(pred: str) -> bool:
    s = pred.strip()
    if s == "test":
        return True
    all_inner = unwrap_call(s, "all")
    if all_inner is not None:
        return any(cfg_pred_requires_test(p) for p in split_top_level_csv(all_inner))
    any_inner = unwrap_call(s, "any")
    if any_inner is not None:
        args = split_top_level_csv(any_inner)
        return len(args) > 0 and all(cfg_pred_requires_test(p) for p in args)
    return False


def is_cfg_test(body: str) -> bool:
    inner = unwrap_call(body, "cfg")
    return inner is not None and cfg_pred_requires_test(inner)


SUPPRESSION_RE = re.compile(r"\b(?:allow|expect)\s*\([^)]*\bclippy\s*::\s*too_many_lines\b")


def has_too_many_lines_allow(body: str) -> bool:
    cfg_attr_inner = unwrap_call(body, "cfg_attr")
    if cfg_attr_inner is not None:
        parts = split_top_level_csv(cfg_attr_inner)
        if parts and cfg_pred_requires_test(parts[0]):
            return False
        rest = ", ".join(parts[1:])
        return any(has_too_many_lines_allow(p) for p in parts[1:]) or bool(
            SUPPRESSION_RE.search(" ".join(rest.split()))
        )
    compact = " ".join(body.split())
    return bool(SUPPRESSION_RE.search(compact))


def resolve_child_mod(declaring_file: str, mod_name: str, path_attr: str | None, files_set: set[str]) -> list[str]:
    p = Path(declaring_file)
    parent = p.parent
    base_dir = parent if p.name in ("mod.rs", "lib.rs", "main.rs") else parent / p.stem
    cands = []
    if path_attr is not None:
        for d in (parent, base_dir):
            try:
                rel = (ROOT / d / path_attr).resolve().relative_to(ROOT).as_posix()
                if rel in files_set and rel not in cands:
                    cands.append(rel)
            except ValueError:
                pass
    else:
        for rel_p in (base_dir / f"{mod_name}.rs", base_dir / mod_name / "mod.rs"):
            rel = rel_p.as_posix()
            if rel in files_set and rel not in cands:
                cands.append(rel)
    return cands


def iter_external_mod_decls(toks: list[tuple[str, str, int, int]]):
    idx = 0
    n = len(toks)
    while idx < n:
        attrs = []
        while idx < n and toks[idx][0] == "ATTR":
            attrs.append(toks[idx])
            idx += 1
        j = idx
        if j < n and toks[j][0] == "IDENT" and toks[j][1] == "pub":
            j += 1
            if j < n and toks[j][0] == "PUNCT" and toks[j][1] == "(":
                pd = 1
                j += 1
                while j < n and pd > 0:
                    if toks[j][0] == "PUNCT" and toks[j][1] == "(":
                        pd += 1
                    elif toks[j][0] == "PUNCT" and toks[j][1] == ")":
                        pd -= 1
                    j += 1
        if (
            j + 2 < n
            and toks[j][0] == "IDENT"
            and toks[j][1] == "mod"
            and toks[j + 1][0] == "IDENT"
            and toks[j + 2][0] == "PUNCT"
            and toks[j + 2][1] == ";"
        ):
            mod_name = toks[j + 1][1]
            path_attr = None
            cfg_t = False
            for _, body, _, _ in attrs:
                if is_cfg_test(body):
                    cfg_t = True
                m = re.match(r'^\s*path\s*=\s*"([^"]+)"\s*$', body)
                if m:
                    path_attr = m.group(1)
            yield (mod_name, path_attr, cfg_t)
            idx = j + 3
        else:
            idx = (idx + 1) if idx == j else j


def scan_cfg_test_item_end(toks: list[tuple[str, str, int, int]], start: int) -> int:
    # `start` points to the first token after the contiguous outer `ATTR` block.
    n = len(toks)
    j = start
    bdepth = 0
    pdepth = 0
    while j < n:
        tk, tb, _, _ = toks[j]
        if tk == "PUNCT":
            if tb in ("(", "["):
                pdepth += 1
            elif tb in (")", "]"):
                if pdepth == 0 and bdepth == 0:
                    # Enclosing tuple/call/slice delimiter closed before `;`/`,`.
                    return j
                pdepth = max(0, pdepth - 1)
            elif tb == "{" and pdepth == 0:
                bdepth += 1
            elif tb == "}" and pdepth == 0:
                if bdepth == 0:
                    # Enclosing struct/enum/match/block closed without trailing `;`/`,`.
                    return j
                bdepth -= 1
                if bdepth == 0:
                    nxt = j + 1
                    if nxt < n and toks[nxt][0] == "PUNCT" and toks[nxt][1] in (",", ";"):
                        return nxt + 1
                    if nxt < n and (
                        (toks[nxt][0] == "IDENT" and toks[nxt][1] in ("else", "if"))
                        or (toks[nxt][0] == "PUNCT" and toks[nxt][1] in ("=", "|", ".", "?"))
                    ):
                        j += 1
                        continue
                    return nxt
            elif tb in (";", ",") and bdepth == 0 and pdepth == 0:
                return j + 1
        j += 1
    return n


def measure_files(rs_files: list[str]):
    files_set = set(rs_files)
    entrypoints = cargo_entrypoints(files_set)
    parsed = {}
    prod_edges: dict[str, set[str]] = {f: set() for f in rs_files}
    test_edges: dict[str, set[str]] = {f: set() for f in rs_files}
    all_children: set[str] = set()
    inner_cfg_test: set[str] = set()
    errors = []

    for f in rs_files:
        full = ROOT / f
        if full.is_symlink():
            errors.append(f"{f}: symlinks under crates/ are refused by check-line-budget")
            continue
        if not full.is_file():
            errors.append(f"{f}: tracked Rust file is missing or unreadable")
            continue
        raw = full.read_bytes()
        if b"\0" in raw:
            errors.append(f"{f}: NUL byte in Rust source file")
            continue
        src = raw.decode("utf-8", errors="replace")
        toks = list(lex_rust(src))
        total_lines = len(src.splitlines())
        parsed[f] = (total_lines, toks)

        if any(k == "INNER_ATTR" and is_cfg_test(b) for k, b, _, _ in toks):
            inner_cfg_test.add(f)

        for mod_name, path_attr, cfg_t in iter_external_mod_decls(toks):
            targets = resolve_child_mod(f, mod_name, path_attr, files_set)
            all_children.update(targets)
            if cfg_t:
                test_edges[f].update(targets)
            else:
                prod_edges[f].update(targets)

    # Production roots: Cargo targets (lib/main/build/bin) plus standalone files with no incoming `mod` edge.
    prod_roots = (entrypoints | (set(parsed.keys()) - all_children)) - inner_cfg_test
    prod_reachable = set(prod_roots)
    stack = list(prod_roots)
    while stack:
        cur = stack.pop()
        for nxt in prod_edges.get(cur, ()):
            if nxt not in inner_cfg_test and nxt not in prod_reachable:
                prod_reachable.add(nxt)
                stack.append(nxt)

    test_seeds = set(inner_cfg_test)
    for f in parsed:
        test_seeds.update(test_edges[f])
    test_reachable = set(test_seeds)
    stack = list(test_seeds)
    while stack:
        cur = stack.pop()
        for nxt in prod_edges.get(cur, ()) | test_edges.get(cur, ()):
            if nxt not in test_reachable:
                test_reachable.add(nxt)
                stack.append(nxt)

    pure_test_files = inner_cfg_test | (test_reachable - prod_reachable)

    measured = {}
    for f, (total_lines, toks) in sorted(parsed.items()):
        if f in pure_test_files:
            continue
        in_test_span_lines = set()
        prod_token_lines = set()
        prod_allows = 0
        idx = 0
        n = len(toks)
        while idx < n:
            if toks[idx][0] == "ATTR":
                attr_start = idx
                while idx < n and toks[idx][0] == "ATTR":
                    idx += 1
                attrs = toks[attr_start:idx]
                if any(is_cfg_test(b) for _, b, _, _ in attrs):
                    end_idx = scan_cfg_test_item_end(toks, idx)
                    start_line = toks[attr_start][2]
                    end_line = toks[end_idx - 1][3]
                    for ln in range(start_line, end_line + 1):
                        in_test_span_lines.add(ln)
                    idx = end_idx
                    continue
                for _, b, sl, el in attrs:
                    if has_too_many_lines_allow(b):
                        prod_allows += 1
                    for ln in range(sl, el + 1):
                        prod_token_lines.add(ln)
                continue

            k, b, sl, el = toks[idx]
            if k == "INNER_ATTR" and has_too_many_lines_allow(b):
                prod_allows += 1
            for ln in range(sl, el + 1):
                prod_token_lines.add(ln)
            idx += 1

        excluded_lines = in_test_span_lines - prod_token_lines
        prod_lines = total_lines - len(excluded_lines)
        measured[f] = (prod_lines, prod_allows)

    return measured, errors


def write_baseline(measured: dict[str, tuple[int, int]]):
    BUDGET_DIR.mkdir(parents=True, exist_ok=True)
    by_shard = {s: [] for s in SHARDS}
    for f, (prod_lines, allows) in sorted(measured.items()):
        if f in DATA_TABLES:
            by_shard[shard_for(f)].append((f, "data-table", prod_lines, allows))
        elif prod_lines > BUDGET or allows > 0:
            by_shard[shard_for(f)].append((f, "ratchet", prod_lines, allows))
    header = (
        "# SPDX-File" "CopyrightText: 2026 ELSOUL LABO B.V.\n"
        "# SPDX-License-" "Identifier: Apache-2.0\n"
        "# path\tkind\tmax_prod_lines\tmax_too_many_lines_allows\n"
    )
    for shard, rows in by_shard.items():
        lines = [header.rstrip("\n")]
        for f, kind, pl, al in rows:
            lines.append(f"{f}\t{kind}\t{pl}\t{al}")
        (BUDGET_DIR / f"{shard}.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")


def is_ascii_uint(s: str) -> bool:
    return len(s) > 0 and s.isascii() and s.isdigit()


def load_baseline():
    errors = []
    entries = {}
    if not BUDGET_DIR.is_dir() or BUDGET_DIR.is_symlink():
        return entries, ["scripts/line-budget: missing or symlinked baseline directory"]
    expected_files = {f"{s}.tsv" for s in SHARDS}
    for entry in sorted(BUDGET_DIR.iterdir()):
        if entry.is_symlink():
            errors.append(f"scripts/line-budget/{entry.name}: symlinks are refused")
            continue
        if entry.name not in expected_files:
            errors.append(f"scripts/line-budget/{entry.name}: unexpected shard file")
            continue
        shard = entry.stem
        for lineno, raw in enumerate(entry.read_text(encoding="utf-8").splitlines(), 1):
            if not raw or raw.startswith("#"):
                continue
            parts = raw.split("\t")
            if len(parts) != 4:
                errors.append(f"scripts/line-budget/{entry.name}:{lineno}: expected 4 tab-separated columns")
                continue
            path, kind, max_l_s, max_a_s = parts
            if kind not in ("ratchet", "data-table"):
                errors.append(f"scripts/line-budget/{entry.name}:{lineno}: invalid kind {kind!r}")
                continue
            if not is_ascii_uint(max_l_s) or not is_ascii_uint(max_a_s):
                errors.append(f"scripts/line-budget/{entry.name}:{lineno}: non-ASCII-integer ceiling")
                continue
            max_l, max_a = int(max_l_s), int(max_a_s)
            if shard_for(path) != shard:
                errors.append(
                    f"scripts/line-budget/{entry.name}:{lineno}: {path} belongs in {shard_for(path)}.tsv"
                )
                continue
            if path in entries:
                errors.append(f"scripts/line-budget/{entry.name}:{lineno}: duplicate entry for {path}")
                continue
            if kind == "data-table" and max_a != 0:
                errors.append(f"scripts/line-budget/{entry.name}:{lineno}: data-table {path} cannot carry too_many_lines allows")
                continue
            entries[path] = (shard, kind, max_l, max_a)
    for s in SHARDS:
        if not (BUDGET_DIR / f"{s}.tsv").is_file():
            errors.append(f"scripts/line-budget/{s}.tsv: missing shard file")
    return entries, errors


rs_files = list_tracked_rs()
measured, errors = measure_files(rs_files)
if errors:
    for e in errors:
        print(f"check-line-budget: {e}", file=sys.stderr)
    sys.exit(1)

if MODE == "write":
    write_baseline(measured)
    sys.exit(0)

baseline, b_errors = load_baseline()
errors.extend(b_errors)

for path, (shard, kind, max_l, max_a) in sorted(baseline.items()):
    if path not in measured:
        errors.append(
            f"{path}: listed in scripts/line-budget/{shard}.tsv, but the file is gone or test-only; remove the row"
        )
        continue
    prod_l, allows = measured[path]
    if kind == "ratchet" and prod_l <= BUDGET and allows == 0:
        errors.append(
            f"{path}: graduated to {prod_l} production lines and 0 too_many_lines allows; "
            f"remove its row from scripts/line-budget/{shard}.tsv"
        )
        continue
    if prod_l > max_l:
        errors.append(
            f"{path}: {prod_l} production lines exceeds its {kind} ceiling of {max_l} "
            f"(scripts/line-budget/{shard}.tsv)"
        )
    if allows > max_a:
        errors.append(
            f"{path}: {allows} clippy::too_many_lines suppression(s) exceeds its ceiling of {max_a} "
            f"(scripts/line-budget/{shard}.tsv)"
        )

for path, (prod_l, allows) in sorted(measured.items()):
    if path in baseline:
        continue
    if prod_l > BUDGET:
        errors.append(
            f"{path}: {prod_l} production lines exceeds the {BUDGET}-line budget; split the module into focused <= {BUDGET}-line files"
        )
    if allows > 0:
        errors.append(
            f"{path}: {allows} clippy::too_many_lines suppression(s) in production code; decompose the function instead of suppressing the lint"
        )

if errors:
    for e in errors:
        print(f"check-line-budget: {e}", file=sys.stderr)
    sys.exit(1)
PY
