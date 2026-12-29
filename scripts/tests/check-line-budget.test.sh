#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Self-tests for scripts/check-line-budget.sh:
#   - the live repository passes (including under /usr/bin/python3 if present);
#   - a new file <= 400 production lines with 0 suppressions passes;
#   - a new file > 400 production lines fails;
#   - leading `#![cfg(test)]` excludes a test-only file, whereas nested
#     `#![cfg(test)]` inside `mod t { ... }` or `fn f() { ... }` does not skip
#     the enclosing production file;
#   - an inline `#[cfg(test)] mod helper;` near the top of a file does not hide
#     > 400 production lines below it;
#   - `#[cfg(test)]` functions with generic parameters/return types and `where`
#     clauses (`Result<A, B>`, `<O, F>`) exclude the entire function body
#     instead of stopping on `,`;
#   - comma-terminated `#[cfg(test)]` generic struct fields and match arms,
#     `#[cfg(test)] { ... }` blocks followed by production `if` statements or
#     closures, and brace-closed tail `#[cfg(test)]` expressions do not swallow
#     subsequent production lines or suppressions, and same-line mixed
#     production + `#[cfg(test)]` code still counts the production line and
#     suppression;
#   - compound `#[cfg(all(test, unix))]` items, preceding outer attributes, and
#     transitive `#[path = "..."]` child modules are excluded as test-only,
#     whereas `#[cfg(any(test, unix))]` and `#[cfg(not(test))]` stay counted as
#     production code;
#   - `#[cfg(test)] #[path = "..."] mod hide;` cannot exclude Cargo crate roots,
#     inline-table `Cargo.toml` targets, `src/bin` entrypoints, or files pulled
#     into production via `include!("...")`;
#   - escaped single-quote char literals (`'\''`, `b'\''`) lex cleanly;
#   - an unlisted `<= 400`-line file carrying `#[allow(clippy::too_many_lines)]`
#     or `#[expect(clippy::too_many_lines)]` in production code fails, while one
#     inside `#[cfg(test)]` or `#[cfg_attr(test, ...)]` passes;
#   - growing a listed `ratchet` file by 1 production line or 1 suppression fails;
#   - shrinking a listed `ratchet` file to <= 400 lines and 0 suppressions fails
#     until its stale row is removed from its shard `.tsv`;
#   - a deleted file still listed in `.tsv`, a wrong-shard row, a duplicate row,
#     a non-ASCII digit ceiling, a symlink under `crates/`, a symlinked
#     `scripts/line-budget` directory or `.tsv` file, and a NUL byte fail.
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

# 2. When /usr/bin/python3 exists (e.g. macOS system Python 3.9), the gate passes under it too.
if [ -x /usr/bin/python3 ]; then
  if PATH="/usr/bin:/bin" "$gate" >/dev/null 2>&1; then
    ok 0 "the repository passes under /usr/bin/python3"
  else
    PATH="/usr/bin:/bin" "$gate" >&2
    ok 1 "the repository passes under /usr/bin/python3"
  fi
fi

python3 -I -B - "$gate" "$work" <<'PY'
from __future__ import annotations

from pathlib import Path
import os
import shutil
import subprocess
import sys

GATE = Path(sys.argv[1])
WORK = Path(sys.argv[2])
CLEAN = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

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
    return repo


def write_tracked(repo: Path, rel: str, content: str):
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    git(repo, "add", "--", rel)


def run_gate(repo: Path) -> tuple[int, str]:
    proc = subprocess.run(
        ["/bin/bash", str(repo / "scripts/check-line-budget.sh")],
        cwd=str(repo),
        capture_output=True,
        text=True,
        env=CLEAN,
    )
    return proc.returncode, proc.stderr.strip()


def rust_lines(count: int, prefix: str = "pub const C") -> str:
    return "\n".join(f"{prefix}_{i}: usize = {i};" for i in range(count)) + "\n"


# Case A: 400 prod lines + 500 #[cfg(test)] lines passes; leading `#![cfg(test)]` file passes;
# nested `#![cfg(test)]` inside `mod t { ... }` or `fn f() { ... }` does NOT skip a >400-line production file.
r = make_fixture("ok_400_plus_tests")
test_block = "#[cfg(test)]\nmod tests {\n" + "\n".join(f"    const T_{i}: usize = {i};" for i in range(497)) + "\n}\n"
write_tracked(r, "crates/erpc-core/src/ok.rs", rust_lines(400) + test_block)
write_tracked(r, "crates/erpc-core/src/pure_inner_test.rs", "#![cfg(test)]\n" + rust_lines(500, "const P"))
rc, err = run_gate(r)
check(rc == 0, "400 prod lines + 500 #[cfg(test)] lines and leading #![cfg(test)] file pass", err)

r = make_fixture("nested_inner_cfg_test_rejected")
write_tracked(
    r,
    "crates/erpc-core/src/nested_mod.rs",
    rust_lines(405) + "mod t {\n    #![cfg(test)]\n    fn x() {}\n}\n",
)
write_tracked(
    r,
    "crates/erpc-core/src/nested_fn.rs",
    rust_lines(405) + "pub fn prod() {\n    #![cfg(test)]\n}\n",
)
rc, err = run_gate(r)
check(
    rc != 0 and "nested_mod.rs" in err and "nested_fn.rs" in err,
    "nested #![cfg(test)] inside mod or fn does not skip the enclosing production file",
    err,
)

# Case B: 401 prod lines fails.
r = make_fixture("fail_401")
write_tracked(r, "crates/erpc-core/src/big.rs", rust_lines(401))
rc, err = run_gate(r)
check(rc != 0 and "401 production lines exceeds the 400-line budget" in err, "401 prod lines fails", err)

# Case C: early #[cfg(test)] mod helper; does NOT hide 401 prod lines below it, while helper.rs (>400 lines) is excluded.
r = make_fixture("early_cfg_test_mod")
src = "#[cfg(test)]\nmod helper;\n" + rust_lines(401)
write_tracked(r, "crates/erpc-core/src/lib.rs", src)
write_tracked(r, "crates/erpc-core/src/helper.rs", rust_lines(600, "const H"))
rc, err = run_gate(r)
check(
    rc != 0 and "crates/erpc-core/src/lib.rs: 401 production lines" in err and "helper.rs" not in err,
    "early #[cfg(test)] mod helper excludes helper.rs but still counts 401 prod lines after it",
    err,
)

# Case D: unconditional `mod fake_tests;` > 400 lines fails despite `_tests.rs` filename.
r = make_fixture("fake_tests_suffix")
write_tracked(r, "crates/erpc-core/src/lib.rs", "mod fake_tests;\n")
write_tracked(r, "crates/erpc-core/src/fake_tests.rs", rust_lines(450))
rc, err = run_gate(r)
check(rc != 0 and "fake_tests.rs: 450 production lines" in err, "unconditional _tests.rs module > 400 lines fails", err)

# Case E: generic `#[cfg(test)] fn` with `<A, B>`, `Result<A, B>`, and `where` commas excludes entire function body.
r = make_fixture("generic_cfg_test_fn")
generic_fn_src = (
    rust_lines(395)
    + "#[cfg(test)]\n"
    + "#[allow(clippy::too_many_lines)]\n"
    + "pub(super) async fn helper<A, B>(a: A, b: B) -> Result<A, B>\n"
    + "where\n"
    + "    A: Clone,\n"
    + "    B: Copy,\n"
    + "{\n"
    + "\n".join(f"    let _g{i} = (&a, b, {i});" for i in range(120))
    + "\n    Ok(a)\n"
    + "}\n"
)
write_tracked(r, "crates/erpc-core/src/gen_fn.rs", generic_fn_src)
rc, err = run_gate(r)
check(rc == 0, "generic #[cfg(test)] fn with Result<A, B> and where-clause commas excludes full body", err)

# Case F: comma-terminated generic #[cfg(test)] struct field, #[cfg(test)] match arm, #[cfg(test)] block before `if`,
# and brace-closed tail #[cfg(test)] expr do NOT swallow subsequent production lines or suppressions.
r = make_fixture("comma_struct_field_and_arm")
struct_src = (
    "pub struct Api {\n"
    "    pub live: u32,\n"
    "    #[cfg(test)]\n"
    "    pub stub: Result<u32, u32>,\n"
    "}\n"
    "pub fn pick(x: Result<u32, u32>) -> u32 {\n"
    "    match x {\n"
    "        #[cfg(test)]\n"
    "        Ok(v) if v < 10 => v,\n"
    "        Ok(v) => v,\n"
    "        Err(e) => e,\n"
    "    }\n"
    "}\n"
    + rust_lines(392)
)
write_tracked(r, "crates/erpc-core/src/field.rs", struct_src)
rc, err = run_gate(r)
check(
    rc != 0 and "field.rs: 401 production lines" in err,
    "generic #[cfg(test)] struct field and match arm do not swallow following production lines",
    err,
)

r = make_fixture("cfg_test_block_before_prod_if")
block_if_src = (
    "pub fn run(flag: bool) {\n"
    "    #[cfg(test)]\n"
    "    {\n"
    "        let _check = 1;\n"
    "    }\n"
    "    #[cfg(test)]\n"
    "    const {\n"
    "        let _c = 2;\n"
    "    }\n"
    "    #[cfg(test)]\n"
    "    std::thread_local! {\n"
    "        static TL: u8 = 0;\n"
    "    }\n"
    "    if flag {\n"
    + "\n".join(f"        let _p{i} = {i};" for i in range(398))
    + "\n    }\n"
    "}\n"
)
write_tracked(r, "crates/erpc-core/src/block_if.rs", block_if_src)
rc, err = run_gate(r)
check(
    rc != 0 and "block_if.rs: 402 production lines" in err,
    "#[cfg(test)] { ... }, const { ... }, and braced macros do not swallow a following production `if` block",
    err,
)

r = make_fixture("cfg_test_macro_and_const_before_closure")
closure_src = (
    "pub struct Pair { pub a: u8 }\n"
    "pub fn with_closures(p: Pair) -> u8 {\n"
    "    let v = match p {\n"
    "        #[cfg(test)]\n"
    "        Pair { a } | Pair { a } if a > 200 => {\n"
    "            a\n"
    "        }\n"
    "        Pair { a } => a,\n"
    "    };\n"
    "    #[cfg(test)]\n"
    "    const {\n"
    "        let _k = 0;\n"
    "    }\n"
    "    let f = |x: u8| {\n"
    + "\n".join(f"        let _q{i} = (x, {i});" for i in range(393))
    + "\n        x\n"
    "    };\n"
    "    f(v)\n"
    "}\n"
)
write_tracked(r, "crates/erpc-core/src/closures.rs", closure_src)
rc, err = run_gate(r)
check(
    rc != 0 and "closures.rs: 403 production lines" in err,
    "struct-pattern match arm excludes body while const { ... } does not swallow a following closure",
    err,
)

r = make_fixture("tail_expr_cfg_test")
tail_src = (
    "pub fn f() {\n"
    "    let _x = 1;\n"
    "    #[cfg(test)]\n"
    "    let _y = 2\n"
    "}\n"
    + rust_lines(398)
)
write_tracked(r, "crates/erpc-core/src/tail.rs", tail_src)
rc, err = run_gate(r)
check(
    rc != 0 and "tail.rs: 401 production lines" in err,
    "brace-closed #[cfg(test)] tail expression stops before enclosing `}`",
    err,
)

# Case G: same-line mixed production + #[cfg(test)] still counts production line and allow.
r = make_fixture("same_line_mix")
mix_line = "#[allow(clippy::too_many_lines)] pub fn sneaky() {} #[cfg(test)] const D: u8 = 0;\n"
write_tracked(r, "crates/erpc-core/src/mix.rs", mix_line + rust_lines(400))
rc, err = run_gate(r)
check(
    rc != 0 and "mix.rs: 401 production lines" in err and "1 clippy::too_many_lines suppression(s)" in err,
    "same-line production + #[cfg(test)] counts both the production line and suppression",
    err,
)

# Case H: compound #[cfg(all(test, unix))] + preceding outer attr + transitive #[path = "..."] child modules excluded;
# #[cfg(any(test, unix))] and #[cfg(not(test))] remain counted as production.
r = make_fixture("compound_cfg_all_test")
compound_ok = (
    rust_lines(395)
    + '#[cfg(all(test, target_os = "linux"))]\n'
    + '#[path = "ext_tests.rs"]\n'
    + "mod ext_tests;\n"
    + "#[allow(clippy::too_many_lines)]\n"
    + "#[cfg(all(unix, test))]\n"
    + "fn unix_only_test() {\n"
    + "\n".join(f"    let _v{i} = {i};" for i in range(120))
    + "\n}\n"
)
write_tracked(r, "crates/erpc-core/src/lib.rs", compound_ok)
write_tracked(
    r,
    "crates/erpc-core/src/ext_tests.rs",
    '#[path = "nested/deep_tests.rs"]\npub(super) mod deep_tests;\n' + rust_lines(450, "const E"),
)
write_tracked(r, "crates/erpc-core/src/nested/deep_tests.rs", rust_lines(500, "const D"))
rc, err = run_gate(r)
check(
    rc == 0,
    "#[cfg(all(test, ...))], preceding outer attrs, and transitive #[path] test modules are excluded",
    err,
)

r = make_fixture("compound_cfg_any_and_not")
write_tracked(
    r,
    "crates/erpc-core/src/any_bad.rs",
    "#[cfg(any(test, unix))]\npub mod m {\n" + rust_lines(405) + "}\n",
)
write_tracked(
    r,
    "crates/erpc-core/src/not_bad.rs",
    "#[cfg(not(test))]\npub mod m {\n" + rust_lines(405) + "}\n",
)
rc, err = run_gate(r)
check(
    rc != 0 and "any_bad.rs" in err and "not_bad.rs" in err,
    "#[cfg(any(test, unix))] and #[cfg(not(test))] remain counted as production code",
    err,
)

# Case I: #[cfg(test)] #[path = "..."] cannot exclude Cargo crate roots, quoted-key / triple-quoted Cargo.toml targets
# (including `#` inside TOML string values), raw-string #[path = r"..."] production modules, src/bin entrypoints,
# or files pulled into production via escaped / line-continued `include!("...")`.
r = make_fixture("cannot_hide_crate_root_or_include")
write_tracked(
    r,
    "crates/erpc-core/Cargo.toml",
    '[package]\nname = "erpc-core"\nversion = "0.1.0"\n'
    '"build" = """build_custom.rs"""\n'
    '[lib]\n"path" = \'\'\'src/lib.rs\'\'\'\n'
    '[[bin]]\nname = "a#b"\n\'path\' = "src/custom_entry.rs" # real comment\n',
)
write_tracked(
    r,
    "crates/erpc-core/src/lib.rs",
    'mod other;\n#[path = r"raw_child.rs"]\nmod raw_c;\n'
    'include!("inc_\\x70rod.rs");\n'
    'include!("inc_\\\n  cont.rs");\n'
    + rust_lines(410),
)
write_tracked(r, "crates/erpc-core/build_custom.rs", rust_lines(411, "pub const BC"))
write_tracked(r, "crates/erpc-core/src/raw_child.rs", rust_lines(414, "pub const RC"))
write_tracked(r, "crates/erpc-core/src/inc_prod.rs", rust_lines(415, "pub const INC"))
write_tracked(r, "crates/erpc-core/src/inc_cont.rs", rust_lines(413, "pub const INCC"))
write_tracked(r, "crates/erpc-core/src/custom_entry.rs", rust_lines(412, "pub const CE"))
write_tracked(r, "crates/erpc-core/src/bin/tool.rs", rust_lines(410, "pub const BT"))
write_tracked(
    r,
    "crates/erpc-core/src/other.rs",
    '#[cfg(test)]\n#[path = "lib.rs"]\nmod h1;\n'
    '#[cfg(test)]\n#[path = "inc_prod.rs"]\nmod h2;\n'
    '#[cfg(test)]\n#[path = "custom_entry.rs"]\nmod h3;\n'
    '#[cfg(test)]\n#[path = "bin/tool.rs"]\nmod h4;\n'
    '#[cfg(test)]\n#[path = "raw_child.rs"]\nmod h5;\n'
    '#[cfg(test)]\n#[path = "../build_custom.rs"]\nmod h6;\n'
    '#[cfg(test)]\n#[path = "inc_cont.rs"]\nmod h7;\n',
)
rc, err = run_gate(r)
check(
    rc != 0
    and "crates/erpc-core/src/lib.rs" in err
    and "crates/erpc-core/build_custom.rs" in err
    and "crates/erpc-core/src/raw_child.rs" in err
    and "crates/erpc-core/src/inc_prod.rs" in err
    and "crates/erpc-core/src/inc_cont.rs" in err
    and "crates/erpc-core/src/custom_entry.rs" in err
    and "crates/erpc-core/src/bin/tool.rs" in err,
    "#[cfg(test)] #[path = ...] cannot exclude quoted/triple-quoted Cargo.toml targets, raw #[path], src/bin, or escaped include!()",
    err,
)

# Case J: escaped single-quote char literals ('\'' and b'\'') lex cleanly without hiding prod lines.
r = make_fixture("escaped_quote_char")
quote_src = "pub const Q1: char = '\\'';\npub const Q2: u8 = b'\\'';\n" + rust_lines(399)
write_tracked(r, "crates/erpc-core/src/quotes.rs", quote_src)
rc, err = run_gate(r)
check(rc != 0 and "quotes.rs: 401 production lines" in err, "escaped single-quote char literals lex cleanly", err)

# Case K: unlisted <=400L file with #[allow(clippy::too_many_lines)], #[expect(clippy::too_many_lines)],
# or raw-identifier #[allow/expect(clippy::r#too_many_lines)] fails; inside #[cfg(test)] or #[cfg_attr(test, ...)] passes.
r = make_fixture("allow_and_expect_prod")
write_tracked(r, "crates/erpc-core/src/a.rs", "#[allow(clippy::too_many_lines)]\npub fn f() {}\n")
write_tracked(r, "crates/erpc-core/src/e.rs", "#[expect(clippy::too_many_lines)]\npub fn g() {}\n")
write_tracked(r, "crates/erpc-core/src/raw_id.rs", "#[allow(clippy::r#too_many_lines)]\npub fn h() {}\n")
write_tracked(r, "crates/erpc-core/src/raw_exp.rs", "#[expect(clippy::r#too_many_lines)]\npub fn k() {}\n")
rc, err = run_gate(r)
check(
    rc != 0
    and "a.rs: 1 clippy::too_many_lines" in err
    and "e.rs: 1 clippy::too_many_lines" in err
    and "raw_id.rs: 1 clippy::too_many_lines" in err
    and "raw_exp.rs: 1 clippy::too_many_lines" in err,
    "production allow/expect (including allow/expect clippy::r#too_many_lines) fail",
    err,
)

r = make_fixture("allow_and_expect_test")
write_tracked(
    r,
    "crates/erpc-core/src/a.rs",
    "#[cfg_attr(test, allow(clippy::too_many_lines))]\npub fn prod_fn() {}\n"
    "#[cfg(test)]\nmod t {\n    #[expect(clippy::too_many_lines)]\n    fn f() {}\n}\n",
)
rc, err = run_gate(r)
check(rc == 0, "too_many_lines allow/expect gated on test passes", err)

# Case L: ratchet file at ceiling passes; +1 prod line fails; +1 suppression fails; shrinking to <=400L with stale row fails.
r = make_fixture("ratchet_checks")
write_tracked(r, "crates/erpc-ai/src/legacy.rs", rust_lines(450))
tsv = r / "scripts/line-budget/erpc-ai.tsv"
tsv.write_text(tsv.read_text() + "crates/erpc-ai/src/legacy.rs\tratchet\t450\t0\n", encoding="utf-8")
rc, err = run_gate(r)
check(rc == 0, "ratchet file at exact ceiling passes", err)

write_tracked(r, "crates/erpc-ai/src/legacy.rs", rust_lines(451))
rc, err = run_gate(r)
check(rc != 0 and "451 production lines exceeds its ratchet ceiling of 450" in err, "ratchet file growing by 1 line fails", err)

write_tracked(r, "crates/erpc-ai/src/legacy.rs", "#[expect(clippy::too_many_lines)]\npub fn f() {}\n" + rust_lines(448))
rc, err = run_gate(r)
check(rc != 0 and "exceeds its ceiling of 0" in err, "ratchet file adding a suppression fails", err)

write_tracked(r, "crates/erpc-ai/src/legacy.rs", rust_lines(300))
rc, err = run_gate(r)
check(rc != 0 and "graduated to 300 production lines" in err, "graduated <=400L file keeping stale ratchet row fails", err)

# Case M: deleted file left in .tsv, wrong shard, duplicate row, and non-ASCII digits fail.
r = make_fixture("stale_deleted")
tsv = r / "scripts/line-budget/erpc-ai.tsv"
tsv.write_text(tsv.read_text() + "crates/erpc-ai/src/gone.rs\tratchet\t500\t0\n", encoding="utf-8")
rc, err = run_gate(r)
check(rc != 0 and "gone or test-only; remove the row" in err, "deleted file left in .tsv fails", err)

r = make_fixture("wrong_shard")
write_tracked(r, "crates/erpc-ai/src/legacy.rs", rust_lines(450))
tsv = r / "scripts/line-budget/erpc-api.tsv"
tsv.write_text(tsv.read_text() + "crates/erpc-ai/src/legacy.rs\tratchet\t450\t0\n", encoding="utf-8")
rc, err = run_gate(r)
check(rc != 0 and "belongs in erpc-ai.tsv" in err, "entry in wrong shard .tsv fails", err)

r = make_fixture("duplicate_row")
write_tracked(r, "crates/erpc-ai/src/legacy.rs", rust_lines(450))
tsv = r / "scripts/line-budget/erpc-ai.tsv"
tsv.write_text(
    tsv.read_text()
    + "crates/erpc-ai/src/legacy.rs\tratchet\t450\t0\n"
    + "crates/erpc-ai/src/legacy.rs\tratchet\t450\t0\n",
    encoding="utf-8",
)
rc, err = run_gate(r)
check(rc != 0 and "duplicate entry for crates/erpc-ai/src/legacy.rs" in err, "duplicate row in .tsv fails", err)

r = make_fixture("non_ascii_digits")
write_tracked(r, "crates/erpc-ai/src/legacy.rs", rust_lines(450))
tsv = r / "scripts/line-budget/erpc-ai.tsv"
tsv.write_text(tsv.read_text() + "crates/erpc-ai/src/legacy.rs\tratchet\t\uff14\uff15\uff10\t0\n", encoding="utf-8")
rc, err = run_gate(r)
check(rc != 0 and "non-ASCII-integer ceiling" in err, "Unicode non-ASCII digit ceiling in .tsv fails cleanly", err)

# Case N: symlink under crates/, symlinked .tsv file, symlinked scripts/line-budget directory, and NUL byte fail.
r = make_fixture("symlink_crate_rs")
target = r / "outside.rs"
target.write_text("pub fn x() {}\n", encoding="utf-8")
link = r / "crates/erpc-core/src/link.rs"
link.parent.mkdir(parents=True, exist_ok=True)
link.symlink_to(target)
git(r, "add", "--", "crates/erpc-core/src/link.rs")
rc, err = run_gate(r)
check(rc != 0 and "symlinks under crates/ are refused" in err, "symlinked .rs file under crates/ fails", err)

r = make_fixture("symlink_budget_tsv")
write_tracked(r, "crates/erpc-core/src/ok.rs", "pub fn ok() {}\n")
real_tsv = r / "outside.tsv"
real_tsv.write_text((r / "scripts/line-budget/erpc-ai.tsv").read_text(encoding="utf-8"), encoding="utf-8")
(r / "scripts/line-budget/erpc-ai.tsv").unlink()
(r / "scripts/line-budget/erpc-ai.tsv").symlink_to(real_tsv)
rc, err = run_gate(r)
check(
    rc != 0 and "scripts/line-budget/erpc-ai.tsv: symlinks are refused" in err,
    "symlinked .tsv file under scripts/line-budget/ fails",
    err,
)

r = make_fixture("symlink_budget_dir")
write_tracked(r, "crates/erpc-core/src/ok.rs", "pub fn ok() {}\n")
moved_dir = r / "moved-budget"
shutil.move(str(r / "scripts/line-budget"), str(moved_dir))
(r / "scripts/line-budget").symlink_to(moved_dir)
rc, err = run_gate(r)
check(
    rc != 0 and "missing or symlinked baseline directory" in err,
    "symlinked scripts/line-budget directory fails",
    err,
)

r = make_fixture("nul_byte_rs")
nul_file = r / "crates/erpc-core/src/nul.rs"
nul_file.parent.mkdir(parents=True, exist_ok=True)
nul_file.write_bytes(b"pub fn x() {}\0\n")
git(r, "add", "--", "crates/erpc-core/src/nul.rs")
rc, err = run_gate(r)
check(rc != 0 and "NUL byte in Rust source file" in err, "NUL byte in .rs file fails", err)

sys.exit(1 if failed else 0)
PY
rc=$?
if [ "$rc" -ne 0 ]; then
  fail=$((fail + 1))
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi
