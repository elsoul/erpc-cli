# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
"""Run the play harnesses that cargo does not call, under the pinned Ansible.

The `ansible` job in .github/workflows/ci.yml runs this after
`cargo test --workspace`, with the venv built from
crates/erpc-ops/node/requirements.txt first on PATH. cargo already runs
every harness a .rs file calls; with the venv first on PATH their `python3`
is the venv's. HARNESSES is the rest: the tests/*.py under crates/erpc-ops
and crates/erpc-chain-* that use Ansible and that no .rs file calls.

    python3 scripts/ansible-harnesses.py --check   # HARNESSES is that set
    python3 scripts/ansible-harnesses.py --list
    python3 scripts/ansible-harnesses.py           # run them

--check finds the set itself and fails when HARNESSES differs from it, so
a new harness nobody calls fails CI until it is listed here or called from
a .rs test. A .rs file calls a harness in one of three ways, all of which
--check reads: by path ("tests/x.py", "<crate>/tests/x.py" or "x.py"), as
an identifier in a crate's `fixtures!` list, or as a quoted suffix in a
file that joins format!("prefix_{name}.py") (eth's authority list).

A run uses ERPC_TEST_ANSIBLE_PYTHON from the repository root and fails
when a harness fails or unittest reports a skipped test: under the pinned runtime
none may skip, so a skip means a harness did not test what it is listed
for. arc's validator_play.py reads the compiled capture that cargo's
`actual_compiled_profile_bundle_and_external_entrypoints_are_executed_inertly`
test writes to ERPC_TEST_ARC_CAPTURE, so that variable must name the file
the cargo run wrote.

ERPC_ANSIBLE_HARNESS_ROOT replaces the repository root, for
scripts/tests/ansible-harnesses.test.sh.
"""

import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(os.environ.get("ERPC_ANSIBLE_HARNESS_ROOT") or Path(__file__).resolve().parents[1])

# Harness -> whether it reads the arc capture on stdin.
HARNESSES = {
    "crates/erpc-ops/tests/ansible_isolation.py": False,
    "crates/erpc-chain-arc/tests/validator_play.py": True,
    "crates/erpc-chain-avax/tests/publication.py": False,
    "crates/erpc-chain-avax/tests/render.py": False,
    "crates/erpc-chain-bsc/tests/publication_test.py": False,
    "crates/erpc-chain-hyperliquid/tests/validator_volume_publication.py": False,
    "crates/erpc-chain-kaia/tests/publication_test.py": False,
    "crates/erpc-chain-monad/tests/data_publication.py": False,
    "crates/erpc-chain-near/tests/publication.py": False,
    "crates/erpc-chain-solana-native/tests/migration_play.py": False,
}

USES_ANSIBLE = re.compile(
    r"^\s*(?:import|from)\s+ansible\b|ansible-playbook|ansible\.cli|ERPC_TEST_ANSIBLE_PYTHON",
    re.M,
)
FIXTURES = re.compile(r"\bfixtures!\s*[\{\(\[]([^\}\)\]]*)[\}\)\]]")
JOINED = re.compile(r'format!\("([A-Za-z0-9_]*)\{[A-Za-z_][A-Za-z0-9_]*\}\.py"\)')
# unittest's summary line, e.g. "OK (skipped=2)". Not Ansible's PLAY RECAP,
# whose skipped= counts tasks a `when` left out.
SKIPPED = re.compile(r"^(?:OK|FAILED) \(.*\bskipped=\d", re.M)


def read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def rust_sources():
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        if "target" not in path.relative_to(ROOT).parts:
            yield path, read(path)


def called(harness, sources):
    """Whether a .rs file calls this harness (see the module docstring)."""
    crate = harness.parents[1]
    name, stem = harness.name, harness.stem
    for path, text in sources:
        if f"{crate.name}/tests/{name}" in text:
            return True
        if crate not in path.parents:
            continue
        if f'"tests/{name}"' in text or f'"{name}"' in text or f'/tests/{name}"' in text:
            return True
        for block in FIXTURES.findall(text):
            if stem in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", block):
                return True
        for prefix in JOINED.findall(text):
            if stem.startswith(prefix) and f'"{stem[len(prefix):]}"' in text:
                return True
    return False


def uncalled():
    """The harnesses that use Ansible and that no .rs file calls."""
    sources = list(rust_sources())
    candidates = sorted(ROOT.glob("crates/erpc-ops/tests/*.py"))
    candidates += sorted(ROOT.glob("crates/erpc-chain-*/tests/*.py"))
    return {
        str(path.relative_to(ROOT))
        for path in candidates
        if USES_ANSIBLE.search(read(path)) and not called(path, sources)
    }


def check():
    found, listed = uncalled(), set(HARNESSES)
    for name in sorted(found - listed):
        print(f"not listed: {name} uses Ansible and no .rs file calls it; add it to HARNESSES", file=sys.stderr)
    for name in sorted(listed - found):
        print(f"listed but not a standalone Ansible harness: {name}", file=sys.stderr)
    if found != listed:
        sys.exit("HARNESSES in scripts/ansible-harnesses.py is out of date")
    print(f"HARNESSES lists all {len(listed)} Ansible harnesses that cargo does not call")


def run():
    python = os.environ.get("ERPC_TEST_ANSIBLE_PYTHON")
    if not python:
        sys.exit("ERPC_TEST_ANSIBLE_PYTHON is not set: point it at the pinned venv's python")
    capture = os.environ.get("ERPC_TEST_ARC_CAPTURE")
    failed = []
    for name, reads_capture in HARNESSES.items():
        if not (ROOT / name).is_file():
            sys.exit(f"{name} is listed but missing: update HARNESSES")
        print(f"::group::{name}", flush=True)
        if reads_capture and (not capture or not Path(capture).is_file()):
            print("ERPC_TEST_ARC_CAPTURE does not name the capture cargo test wrote", flush=True)
            code, output = 1, ""
        else:
            stdin = open(capture, "rb") if reads_capture else subprocess.DEVNULL
            try:
                result = subprocess.run([python, name], cwd=ROOT, stdin=stdin,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            finally:
                if reads_capture:
                    stdin.close()
            code, output = result.returncode, result.stdout
            print(output, end="", flush=True)
        print("::endgroup::", flush=True)
        if code == 0 and SKIPPED.search(output):
            print(f"FAIL {name}: it skipped a test under the pinned runtime", flush=True)
            failed.append(name)
        elif code != 0:
            print(f"FAIL {name}", flush=True)
            failed.append(name)
        else:
            print(f"ok   {name}", flush=True)
    if failed:
        sys.exit("failed: " + ", ".join(failed))
    print(f"{len(HARNESSES)} harnesses passed")


def main():
    args = sys.argv[1:]
    if args == ["--list"]:
        print("\n".join(HARNESSES))
    elif args == ["--check"]:
        check()
    elif not args:
        run()
    else:
        sys.exit("usage: ansible-harnesses.py [--check | --list]")


if __name__ == "__main__":
    main()
