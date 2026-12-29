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
#   1. At most 400 non-`#[cfg(test)]` lines.
#   2. Zero non-`#[cfg(test)]` `clippy::too_many_lines` allow attributes.
#
# Pre-existing files above 400 production lines or still carrying a
# `clippy::too_many_lines` allow are recorded in per-subsystem shards under
# `scripts/line-budget/<shard>.tsv` so parallel refactoring pull requests in
# different subsystems do not contend on one shared baseline file. Each row
# caps that file at its current production line count and allow count:
#
#   - growing a listed file by even one production line or one allow fails;
#   - once a listed `ratchet` file drops to <= 400 production lines with 0
#     allows (or is deleted/moved), keeping its stale row in `.tsv` fails, so
#     graduated files cannot regress above 400 lines later;
#   - `data-table` rows mark pure static lookup tables that are intentionally
#     kept in one file, still capped at their recorded ceiling and 0 allows.
#
# Test code is identified syntactically with a Rust token lexer (comments,
# nested block comments, normal/raw/byte strings and char literals ignored),
# not by filename suffix: `#![cfg(test)]` files, `#[cfg(test)]` items (both
# `;`-terminated declarations and balanced `{ ... }` blocks) and child modules
# declared exclusively under `#[cfg(test)] mod ...;` are excluded from
# production line and allow counts, while production code before and after an
# inline `#[cfg(test)]` item is still counted.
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
from pathlib import Path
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
    clean_env = {k: v for k, v in __import__("os").environ.items() if not k.startswith("GIT_")}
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
        if c == "'" or (c == "b" and i + 1 < n and src[i + 1] == "'"):
            if c == "b":
                i += 2
                while i < n and src[i] != "'":
                    i += 2 if src[i] == "\\" else 1
                i += 1
                yield ("LIT", "", line, line)
                continue
            if i + 2 < n and src[i + 1] == "\\":
                j = i + 2
                while j < n and src[j] not in ("'", "\n"):
                    j += 1
                if j < n and src[j] == "'":
                    i = j + 1
                    yield ("LIT", "", line, line)
                    continue
            elif i + 2 < n and src[i + 1] != "'" and src[i + 2] == "'":
                i += 3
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
                if ch == "\n":
                    line += 1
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


def is_cfg_test(body: str) -> bool:
    return "".join(body.split()) == "cfg(test)"


def has_too_many_lines_allow(body: str) -> bool:
    compact = " ".join(body.split())
    return bool(re.search(r"\ballow\s*\([^)]*\bclippy\s*::\s*too_many_lines\b", compact))


def resolve_child_mod(declaring_file: str, mod_name: str, path_attr: str | None, files_set: set[str]) -> list[str]:
    p = Path(declaring_file)
    parent = p.parent
    base_dir = parent if p.name in ("mod.rs", "lib.rs", "main.rs") else parent / p.stem
    cands = []
    if path_attr is not None:
        for d in (parent, base_dir):
            try:
                rel = str((ROOT / d / path_attr).resolve().relative_to(ROOT))
                if rel in files_set:
                    cands.append(rel)
            except ValueError:
                pass
    else:
        for rel_p in (base_dir / f"{mod_name}.rs", base_dir / mod_name / "mod.rs"):
            rel = rel_p.as_posix()
            if rel in files_set:
                cands.append(rel)
    return cands


def measure_files(rs_files: list[str]):
    files_set = set(rs_files)
    parsed = {}
    test_mod_refs = set()
    prod_mod_refs = set()
    inner_cfg_test = set()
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

        idx = 0
        while idx < len(toks):
            # Collect contiguous outer attributes on an item
            attrs = []
            while idx < len(toks) and toks[idx][0] == "ATTR":
                attrs.append(toks[idx])
                idx += 1
            j = idx
            if j < len(toks) and toks[j][0] == "IDENT" and toks[j][1] == "pub":
                j += 1
                if j < len(toks) and toks[j][0] == "PUNCT" and toks[j][1] == "(":
                    pd = 1
                    j += 1
                    while j < len(toks) and pd > 0:
                        if toks[j][0] == "PUNCT" and toks[j][1] == "(":
                            pd += 1
                        elif toks[j][0] == "PUNCT" and toks[j][1] == ")":
                            pd -= 1
                        j += 1
            if (
                j + 2 < len(toks)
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
                targets = resolve_child_mod(f, mod_name, path_attr, files_set)
                if cfg_t:
                    test_mod_refs.update(targets)
                else:
                    prod_mod_refs.update(targets)
                idx = j + 3
            else:
                if idx == j and not attrs:
                    idx += 1
                elif idx == j and attrs:
                    idx += 1
                else:
                    idx = j

    # Expand transitive child modules inside test-only modules
    pure_test_files = set(inner_cfg_test) | (test_mod_refs - prod_mod_refs)
    changed = True
    while changed:
        changed = False
        for tf in list(pure_test_files):
            if tf not in parsed:
                continue
            _, toks = parsed[tf]
            for idx, (k, b, _, _) in enumerate(toks):
                if k == "IDENT" and b == "mod" and idx + 2 < len(toks) and toks[idx + 1][0] == "IDENT" and toks[idx + 2] == ("PUNCT", ";", toks[idx + 2][2], toks[idx + 2][3]):
                    for child in resolve_child_mod(tf, toks[idx + 1][1], None, files_set):
                        if child not in prod_mod_refs and child not in pure_test_files:
                            pure_test_files.add(child)
                            changed = True

    measured = {}
    for f, (total_lines, toks) in sorted(parsed.items()):
        if f in pure_test_files:
            continue
        test_lines = set()
        prod_allows = 0
        idx = 0
        while idx < len(toks):
            k, b, sl, el = toks[idx]
            if k == "ATTR" and is_cfg_test(b):
                start_line = sl
                j = idx + 1
                while j < len(toks) and toks[j][0] == "ATTR":
                    j += 1
                bdepth = 0
                pdepth = 0
                end_line = el
                while j < len(toks):
                    tk, tb, _, tel = toks[j]
                    end_line = tel
                    if tk == "PUNCT":
                        if tb in ("(", "["):
                            pdepth += 1
                        elif tb in (")", "]"):
                            pdepth = max(0, pdepth - 1)
                        elif tb == "{" and pdepth == 0:
                            bdepth += 1
                        elif tb == "}" and pdepth == 0:
                            bdepth -= 1
                            if bdepth == 0:
                                j += 1
                                break
                        elif tb == ";" and bdepth == 0 and pdepth == 0:
                            j += 1
                            break
                    j += 1
                for ln in range(start_line, end_line + 1):
                    test_lines.add(ln)
                idx = j
                continue
            if k in ("ATTR", "INNER_ATTR") and has_too_many_lines_allow(b):
                prod_allows += 1
            idx += 1
        prod_lines = total_lines - len(test_lines)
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
            if not max_l_s.isdigit() or not max_a_s.isdigit():
                errors.append(f"scripts/line-budget/{entry.name}:{lineno}: non-integer ceiling")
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
            f"{path}: {allows} clippy::too_many_lines allow(s) exceeds its ceiling of {max_a} "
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
            f"{path}: {allows} clippy::too_many_lines allow(s) in production code; decompose the function instead of suppressing the lint"
        )

if errors:
    for e in errors:
        print(f"check-line-budget: {e}", file=sys.stderr)
    sys.exit(1)
PY
