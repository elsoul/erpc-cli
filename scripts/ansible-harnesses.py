# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
"""Run the play harnesses that cargo does not call, under the pinned Ansible.

The `ansible` job in .github/workflows/ci.yml runs this after
`cargo test --workspace`, with the venv built from
crates/erpc-ops/node/requirements.txt first on PATH and
ERPC_REQUIRE_PINNED_ANSIBLE set. cargo already runs every harness a .rs
file calls; with the venv first on PATH their `python3` is the venv's.
HARNESSES is the rest: the crates/*/tests/*.py that use Ansible and that no
.rs file calls.

    python3 scripts/ansible-harnesses.py --check
    python3 scripts/ansible-harnesses.py --list
    python3 scripts/ansible-harnesses.py           # run them

--check reads every crates/*/tests/*.py that uses Ansible (imports it,
runs ansible-playbook or ansible.cli, or reads ERPC_TEST_ANSIBLE_PYTHON)
and fails unless:

- HARNESSES is exactly the ones no .rs file calls. Comments are dropped
  from the .rs files first, and only these count as a call: a string
  literal ending in tests/<file> (in the harness's own crate, or naming
  <crate>/tests/<file> from anywhere), an identifier in a `fixtures!`
  list, or a quoted suffix in a file that joins format!("prefix_{name}.py")
  (eth's authority list). A bare "<file>" literal or a path in a comment
  does not count.
- Each one carries the pinned-Ansible gate block (GATE_LINE and the lines
  under it), which ends the run when ERPC_REQUIRE_PINNED_ANSIBLE is set and
  ansible or yaml cannot be imported, or, in a harness that looks
  ansible-playbook up on PATH, when it is not there. So with the variable
  set, no harness can skip for want of the runtime, whoever calls it. The
  two harnesses that skip on a different Ansible version (nitro
  validator_publication.py, solana-native migration_play.py) refuse that
  skip under the variable themselves.

A run uses ERPC_TEST_ANSIBLE_PYTHON from the repository root and fails
when a harness fails or unittest reports a skipped test. arc's
validator_play.py reads the compiled capture that cargo's
`actual_compiled_profile_bundle_and_external_entrypoints_are_executed_inertly`
test writes to ERPC_TEST_ARC_CAPTURE, so that variable must name the file
the cargo run wrote.

ERPC_ANSIBLE_HARNESS_ROOT replaces the repository root, for
scripts/tests/ansible-harnesses.test.sh, which tests all of the above.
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
WHICH_PLAYBOOK = re.compile(r"""which\(\s*['"]ansible-playbook['"]\s*\)""")
GATE_LINE = "if __import__('os').environ.get('ERPC_REQUIRE_PINNED_ANSIBLE'):  # pinned-Ansible gate\n"
GATE_IMPORTS = (
    "    for _module in ('ansible', 'yaml'):\n"
    "        if __import__('importlib.util').util.find_spec(_module) is None:\n"
    "            raise SystemExit(f'pinned Ansible test cannot skip: {_module} is not importable')\n"
)
GATE_PLAYBOOK = (
    "    if __import__('shutil').which('ansible-playbook') is None:\n"
    "        raise SystemExit('pinned Ansible test cannot skip: ansible-playbook is not on PATH')\n"
)
FIXTURES = re.compile(r"\bfixtures!\s*[\{\(\[]([^\}\)\]]*)[\}\)\]]")
JOINED = re.compile(r'format!\("([A-Za-z0-9_]*)\{[A-Za-z_][A-Za-z0-9_]*\}\.py"\)')
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# unittest's summary line, e.g. "OK (skipped=2)". Not Ansible's PLAY RECAP,
# whose skipped= counts tasks a `when` left out.
SKIPPED = re.compile(r"^(?:OK|FAILED) \(.*\bskipped=\d", re.M)


def read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def rust_code(text):
    """The text with comments blanked out, and its string literals' contents.

    A small lexer: line and nested block comments, plain, byte and raw
    (r#"..."#) strings, and char literals, so that a quote or // inside one
    is not misread."""
    code, strings = [], []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            code.append(" ")
        elif (raw := re.match(r'b?r(#*)"', text[i:])) and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            close = '"' + raw.group(1)
            start = i + raw.end()
            end = text.find(close, start)
            end = n if end < 0 else end
            strings.append(text[start:end])
            code.append(text[i:end + len(close)])
            i = end + len(close)
        elif c == '"':
            j, value = i + 1, []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    value.append(text[j:j + 2])
                    j += 2
                else:
                    value.append(text[j])
                    j += 1
            strings.append("".join(value))
            code.append(text[i:j + 1])
            i = j + 1
        elif c == "'" and (char := re.match(r"'(?:\\.|[^\\'])'", text[i:])):
            code.append(char.group(0))
            i += char.end()
        else:
            code.append(c)
            i += 1
    return "".join(code), strings


def rust_sources():
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        if "target" not in path.relative_to(ROOT).parts:
            yield (path, *rust_code(read(path)))


def called(harness, sources):
    """Whether a .rs file calls this harness (see the module docstring)."""
    crate = harness.parents[1]
    name, stem = harness.name, harness.stem
    for path, code, strings in sources:
        own = crate in path.parents
        for value in strings:
            if value.endswith(f"/{crate.name}/tests/{name}") or value == f"{crate.name}/tests/{name}":
                return True
            if own and (value == f"tests/{name}" or value.endswith(f"/tests/{name}")):
                return True
        if not own:
            continue
        for block in FIXTURES.findall(code):
            if stem in IDENT.findall(block):
                return True
        for prefix in JOINED.findall(code):
            if stem.startswith(prefix) and stem[len(prefix):] in strings:
                return True
    return False


def ansible_harnesses():
    return [path for path in sorted(ROOT.glob("crates/*/tests/*.py")) if USES_ANSIBLE.search(read(path))]


def ungated(path):
    """Why this harness's pinned-Ansible gate block is missing, or None."""
    text = read(path)
    if GATE_LINE not in text:
        return "it has no pinned-Ansible gate block"
    after = text.split(GATE_LINE, 1)[1]
    if not after.startswith(GATE_IMPORTS):
        return "its gate block does not require ansible and yaml"
    if WHICH_PLAYBOOK.search(text) and not after[len(GATE_IMPORTS):].startswith(GATE_PLAYBOOK):
        return "it looks ansible-playbook up on PATH but its gate block does not require it"
    return None


def uncalled(harnesses=None):
    """The harnesses that use Ansible and that no .rs file calls."""
    sources = list(rust_sources())
    return {
        str(path.relative_to(ROOT))
        for path in (ansible_harnesses() if harnesses is None else harnesses)
        if not called(path, sources)
    }


def check():
    harnesses = ansible_harnesses()
    found, listed = uncalled(harnesses), set(HARNESSES)
    problems = []
    for name in sorted(found - listed):
        problems.append(f"not listed: {name} uses Ansible and no .rs file calls it; add it to HARNESSES")
    for name in sorted(listed - found):
        problems.append(f"listed but not a standalone Ansible harness: {name}")
    for path in harnesses:
        reason = ungated(path)
        if reason:
            problems.append(f"ungated: {path.relative_to(ROOT)}: {reason}")
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        sys.exit("scripts/ansible-harnesses.py --check failed")
    print(f"{len(harnesses)} Ansible harnesses carry the pinned-Ansible gate; "
          f"HARNESSES lists the {len(listed)} that cargo does not call")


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
