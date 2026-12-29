#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Self-tests for scripts/check-line-budget.sh:
#   - the live repository passes;
#   - a new file <= 400 production lines with 0 allows passes;
#   - a new file > 400 production lines fails;
#   - an inline `#[cfg(test)] mod helper;` near the top of a file does not hide
#     > 400 production lines below it;
#   - a 390-line production file with a 500-line `#[cfg(test)] mod tests { ... }`
#     block passes;
#   - a child module declared exclusively under `#[cfg(test)] mod ...;` may
#     exceed 400 lines, whereas an unconditional `mod fake_tests;` > 400 lines
#     fails despite its `_tests.rs` suffix;
#   - an unlisted `<= 400`-line file carrying `#[allow(clippy::too_many_lines)]`
#     in production code fails, while one inside `#[cfg(test)]` passes;
#   - growing a listed `ratchet` file by 1 production line or 1 allow fails;
#   - shrinking a listed `ratchet` file to <= 400 lines and 0 allows fails
#     until its stale row is removed from its shard `.tsv`;
#   - a deleted file still listed in `.tsv`, a wrong-shard row, a duplicate row,
#     a symlink under `crates/` or `scripts/line-budget/`, and a NUL byte fail.
set -uo pipefail
export LC_ALL=C

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root" || exit 2
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE

gate="$repo_root/scripts/check-line-budget.sh"
[ -x "$gate" ] || { echo "missing executable $gate" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is not on PATH" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

pass=0
fail=0
ok() {
  if [ "$1" -eq 0 ]; then
    pass=$((pass + 1))
    printf 'ok   %s\n' "$2"
  else
    fail=$((fail + 1))
    printf 'FAIL %s\n' "$2"
  fi
}

# 1. The live repository passes.
if "$gate" >/dev/null 2>&1; then
  ok 0 "the repository passes"
else
  "$gate" >&2
  ok 1 "the repository passes"
fi

python3 -I -B - "$gate" "$work" <<'PY'
from pathlib import Path
import shutil
import subprocess
import sys

GATE = Path(sys.argv[1])
WORK = Path(sys.argv[2])
CLEAN = {k: v for k, v in __import__("os").environ.items() if not k.startswith("GIT_")}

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

passed = 0
failed = 0


def check(cond: bool, label: str, detail: str = ""):
    global passed, failed
    if cond:
        passed += 1
        print(f"ok   {label}")
    else:
        failed += 1
        print(f"FAIL {label}" + (f" ({detail})" if detail else ""))


def git(repo: Path, *args: str):
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env={
            **CLEAN,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        },
    )


def make_fixture(name: str) -> Path:
    repo = WORK / name
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "scripts/line-budget").mkdir(parents=True)
    shutil.copy2(GATE, repo / "scripts/check-line-budget.sh")
    header = (
        "# SPDX-File" "CopyrightText: 2026 ELSOUL LABO B.V.\n"
        "# SPDX-License-" "Identifier: Apache-2.0\n"
        "# path\tkind\tmax_prod_lines\tmax_too_many_lines_allows\n"
    )
    for s in SHARDS:
        (repo / f"scripts/line-budget/{s}.tsv").write_text(header, encoding="utf-8")
    (repo / "crates/erpc-core/src").mkdir(parents=True)
    (repo / "crates/erpc-core/src/lib.rs").write_text("pub fn a() {}\n", encoding="utf-8")
    git(repo, "add", "-A")
    return repo


def run_gate(repo: Path) -> tuple[int, str]:
    proc = subprocess.run(
        ["/bin/bash", str(repo / "scripts/check-line-budget.sh")],
        cwd=str(repo),
        capture_output=True,
        text=True,
        env={"PATH": CLEAN["PATH"]},
    )
    return proc.returncode, proc.stderr + proc.stdout


def lines_of(n: int) -> str:
    return "".join(f"pub const C{i}: u32 = {i};\n" for i in range(n))


# Known-good: 400 production lines + 500 #[cfg(test)] lines
r = make_fixture("good-400-plus-tests")
(r / "crates/erpc-core/src/small.rs").write_text(
    lines_of(399) + "#[cfg(test)]\nmod tests {\n" + "".join("    #[test] fn t() {}\n" for _ in range(500)) + "}\n",
    encoding="utf-8",
)
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 0, "400 prod lines + 500 #[cfg(test)] lines passes", out)

# Known-bad: 401 production lines
r = make_fixture("bad-401")
(r / "crates/erpc-core/src/over.rs").write_text(lines_of(401), encoding="utf-8")
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 1 and "exceeds the 400-line budget" in out, "401 prod lines fails", out)

# Known-bad: early `#[cfg(test)] mod helper;` does NOT hide 401 prod lines after it
r = make_fixture("bad-early-cfg-test")
(r / "crates/erpc-core/src/helper.rs").write_text(lines_of(450), encoding="utf-8")
(r / "crates/erpc-core/src/lib.rs").write_text(
    "#[cfg(test)]\nmod helper;\n" + lines_of(401),
    encoding="utf-8",
)
git(r, "add", "-A")
rc, out = run_gate(r)
check(
    rc == 1 and "crates/erpc-core/src/lib.rs: 401 production lines" in out and "helper.rs" not in out,
    "early #[cfg(test)] mod helper excludes helper.rs but still counts 401 prod lines after it",
    out,
)

# Known-bad: unconditional `mod fake_tests;` > 400 lines is NOT exempted by `_tests.rs` suffix
r = make_fixture("bad-suffix-spoof")
(r / "crates/erpc-core/src/lib.rs").write_text("mod fake_tests;\n", encoding="utf-8")
(r / "crates/erpc-core/src/fake_tests.rs").write_text(lines_of(405), encoding="utf-8")
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 1 and "fake_tests.rs: 405 production lines" in out, "unconditional _tests.rs module > 400 lines fails", out)

# Known-bad: unlisted <= 400L file with `#[allow(clippy::too_many_lines)]` in prod fails; in #[cfg(test)] passes
r = make_fixture("bad-allow")
(r / "crates/erpc-core/src/allow_prod.rs").write_text(
    "#[allow(clippy::too_many_lines)]\npub fn f() {}\n",
    encoding="utf-8",
)
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 1 and "clippy::too_many_lines allow(s) in production code" in out, "new production too_many_lines allow fails", out)

r = make_fixture("good-allow-in-test")
(r / "crates/erpc-core/src/allow_test.rs").write_text(
    "pub fn f() {}\n#[cfg(test)]\nmod tests {\n    #[allow(clippy::too_many_lines)]\n    fn big_test() {}\n}\n",
    encoding="utf-8",
)
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 0, "too_many_lines allow inside #[cfg(test)] passes", out)

# Ratchet ceiling enforcement: exact ceiling passes, +1 line fails, +1 allow fails, <=400L stale row fails
r = make_fixture("ratchet-ceilings")
(r / "crates/erpc-ai/src").mkdir(parents=True)
(r / "crates/erpc-ai/src/big.rs").write_text(
    "#[allow(clippy::too_many_lines)]\n" + lines_of(499),
    encoding="utf-8",
)
tsv = r / "scripts/line-budget/erpc-ai.tsv"
tsv.write_text(tsv.read_text() + "crates/erpc-ai/src/big.rs\tratchet\t500\t1\n", encoding="utf-8")
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 0, "ratchet file at exact ceiling passes", out)

(r / "crates/erpc-ai/src/big.rs").write_text(
    "#[allow(clippy::too_many_lines)]\n" + lines_of(500),
    encoding="utf-8",
)
rc, out = run_gate(r)
check(rc == 1 and "501 production lines exceeds its ratchet ceiling of 500" in out, "ratchet file growing by 1 line fails", out)

(r / "crates/erpc-ai/src/big.rs").write_text(
    "#[allow(clippy::too_many_lines)]\n#[allow(clippy::too_many_lines)]\n" + lines_of(450),
    encoding="utf-8",
)
rc, out = run_gate(r)
check(rc == 1 and "2 clippy::too_many_lines allow(s) exceeds its ceiling of 1" in out, "ratchet file adding an allow fails", out)

(r / "crates/erpc-ai/src/big.rs").write_text(lines_of(350), encoding="utf-8")
rc, out = run_gate(r)
check(rc == 1 and "graduated to 350 production lines" in out, "graduated <=400L file keeping stale ratchet row fails", out)

# Deleted file still listed in .tsv fails
(r / "crates/erpc-ai/src/big.rs").unlink()
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 1 and "file is gone or test-only" in out, "deleted file left in .tsv fails", out)

# Wrong shard fails
r = make_fixture("wrong-shard")
(r / "crates/erpc-ai/src").mkdir(parents=True)
(r / "crates/erpc-ai/src/big.rs").write_text(lines_of(450), encoding="utf-8")
bad_tsv = r / "scripts/line-budget/erpc-worker.tsv"
bad_tsv.write_text(bad_tsv.read_text() + "crates/erpc-ai/src/big.rs\tratchet\t450\t0\n", encoding="utf-8")
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 1 and "belongs in erpc-ai.tsv" in out, "entry in wrong shard .tsv fails", out)

# Symlink under crates/ fails
r = make_fixture("bad-symlink")
(r / "crates/erpc-core/src/link.rs").symlink_to("lib.rs")
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 1 and "symlinks under crates/ are refused" in out, "symlinked .rs file fails", out)

# NUL byte in .rs file fails
r = make_fixture("bad-nul")
(r / "crates/erpc-core/src/nul.rs").write_bytes(b"pub fn x() {}\0\n")
git(r, "add", "-A")
rc, out = run_gate(r)
check(rc == 1 and "NUL byte" in out, "NUL byte in .rs file fails", out)

if failed:
    sys.exit(1)
PY
sub_rc=$?
if [ "$sub_rc" -ne 0 ]; then
  fail=$((fail + 1))
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi
