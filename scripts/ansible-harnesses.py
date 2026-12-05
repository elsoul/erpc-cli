# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
"""Run the play harnesses that cargo does not call, under the pinned Ansible.

The `ansible` job in .github/workflows/ci.yml runs this after
`cargo test --workspace`, with the venv built from
crates/erpc-ops/node/requirements.txt first on PATH and
ERPC_REQUIRE_PINNED_ANSIBLE set. cargo already runs every harness a .rs
file calls; with the venv first on PATH their `python3` is the venv's.
HARNESSES is the rest: the crates/*/tests/*.py that use Ansible and that
nothing cargo runs calls.

    python3 scripts/ansible-harnesses.py --check
    python3 scripts/ansible-harnesses.py --list
    python3 scripts/ansible-harnesses.py           # run them

--check reads every crates/*/tests/*.py that uses Ansible (imports it,
runs ansible-playbook or ansible.cli, or reads ERPC_TEST_ANSIBLE_PYTHON)
and fails unless:

- HARNESSES is exactly the ones no .rs file calls. Comments are dropped
  from the .rs files first, and only these count as a call: a string
  literal that is an argument of .join(, .arg( or concat!( and ends in
  tests/<file> (in the harness's own crate) or <crate>/tests/<file> (from
  anywhere); an identifier in a `fixtures!` list; or a quoted suffix in a
  file that joins format!("prefix_{name}.py") (eth's authority list). A
  path in a comment, in a const or in any other literal does not count.
  A tests/*.py that a called one loads (spec_from_file_location,
  run_path, with_name, joinpath or `path / "tests/x.py"`) counts as called
  too, as avax's entrypoints.py loads publication.py. Limits: the format!
  case only needs the suffix quoted somewhere in that file, not inside the
  loop's list, and a call in code that cfg removes (#[cfg(any())]) still
  counts.
- Each one carries GATE_BLOCK unchanged, before its first top-level def or
  class. With ERPC_REQUIRE_PINNED_ANSIBLE set, the block reads the file's
  own source and imports every ansible, jinja2 and yaml module and name it
  imports anywhere (inside functions too), plus jinja2 if the file names it,
  and checks ansible-playbook is on PATH if the file looks it up with
  which(). A failure ends the harness. So with the variable set, a harness
  cannot skip because the runtime, or any part of it the harness imports,
  is missing, whoever calls it. The two harnesses that skip on a different
  Ansible version (nitro validator_publication.py, solana-native
  migration_play.py) refuse that skip under the variable themselves. A
  skip for another reason (a fixture directory, POSIX, root) stays a skip.
- None imports a literal ansible, jinja2 or yaml submodule by
  import_module, __import__ or find_spec, which the block cannot see. An
  import by a name computed at run time is beyond --check.

A run uses ERPC_TEST_ANSIBLE_PYTHON from the repository root and fails
when a harness fails, prints nothing, or unittest reports a skipped test. arc's
validator_play.py reads the compiled capture that cargo's
`actual_compiled_profile_bundle_and_external_entrypoints_are_executed_inertly`
test writes to ERPC_TEST_ARC_CAPTURE, so that variable must name the file
the cargo run wrote.

ERPC_ANSIBLE_HARNESS_ROOT replaces the repository root, for
scripts/tests/ansible-harnesses.test.sh, which tests all of the above.
"""

import ast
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
# The block every Ansible harness carries, byte for byte (see the docstring).
GATE_BLOCK = r'''# Under ERPC_REQUIRE_PINNED_ANSIBLE no Ansible skip below may be taken: every
# ansible, jinja2 and yaml module and name this file imports anywhere must
# import here, and ansible-playbook must be on PATH if the file looks it up
# with which(), or the run ends. scripts/ansible-harnesses.py --check requires this block,
# unchanged, before the first def or class of every Ansible harness.
if __import__('os').environ.get('ERPC_REQUIRE_PINNED_ANSIBLE'):  # pinned-Ansible gate
    def _pinned_ansible_gate():
        import ast, importlib, re, shutil
        with open(__file__, encoding='utf-8') as handle:
            source = handle.read()
        wanted = [('ansible', None), ('yaml', None)] + ([('jinja2', None)] if 'jinja2' in source else [])
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                wanted += [(alias.name, None) for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                wanted += [(node.module, alias.name) for alias in node.names]
        for module, name in wanted:
            if module.split('.')[0] not in ('ansible', 'jinja2', 'yaml'):
                continue
            try:
                loaded = importlib.import_module(module)
                if name not in (None, '*') and not hasattr(loaded, name):
                    importlib.import_module(f'{module}.{name}')
            except ImportError as error:
                raise SystemExit(f'pinned Ansible test cannot skip: {error}')
        # 'ansible' + '-playbook', so that this line does not match the search.
        if re.search(r"which\(\s*['\"]ansible-playbook", source) and shutil.which('ansible' + '-playbook') is None:
            raise SystemExit('pinned Ansible test cannot skip: ansible-playbook is not on PATH')
    _pinned_ansible_gate()
    del _pinned_ansible_gate
'''
FIXTURES = re.compile(r"\bfixtures!\s*[\{\(\[]([^\}\)\]]*)[\}\)\]]")
JOINED = re.compile(r'format!\("([A-Za-z0-9_]*)\{[A-Za-z_][A-Za-z0-9_]*\}\.py"\)')
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# unittest's summary line, e.g. "OK (skipped=2)". Not Ansible's PLAY RECAP,
# whose skipped= counts tasks a `when` left out.
SKIPPED = re.compile(r"^(?:OK|FAILED) \(.*\bskipped=\d", re.M)


def read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def rust_code(text):
    """The text with comments blanked out, and its string literals as
    (offset in that text, contents).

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
            strings.append((len("".join(code)), text[start:end]))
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
            strings.append((len("".join(code)), "".join(value)))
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


CALL_BEFORE = re.compile(r"(?:\.join|\.arg)\(\s*$")
CONCAT = re.compile(r"\bconcat!\s*\(")


def argument_literals(code, strings):
    """The string literals that are an argument of .join(, .arg( or concat!(."""
    spans = []
    for match in CONCAT.finditer(code):
        depth, end = 1, match.end()
        while end < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[end], 0)
            end += 1
        spans.append((match.end(), end))
    return [value for offset, value in strings
            if CALL_BEFORE.search(code[max(0, offset - 200):offset])
            or any(start <= offset < end for start, end in spans)]


def called(harness, sources):
    """Whether a .rs file calls this harness (see the module docstring)."""
    crate = harness.parents[1]
    name, stem = harness.name, harness.stem
    for path, code, strings in sources:
        own = crate in path.parents
        for value in argument_literals(code, strings):
            if value.endswith(f"/{crate.name}/tests/{name}") or value == f"{crate.name}/tests/{name}":
                return True
            if own and (value == f"tests/{name}" or value.endswith(f"/tests/{name}")):
                return True
        if not own:
            continue
        values = {value for _, value in strings}
        for block in FIXTURES.findall(code):
            if stem in IDENT.findall(block):
                return True
        for prefix in JOINED.findall(code):
            if stem.startswith(prefix) and stem[len(prefix):] in values:
                return True
    return False


def ansible_harnesses():
    return [path for path in sorted(ROOT.glob("crates/*/tests/*.py")) if USES_ANSIBLE.search(read(path))]


def ungated(path):
    """Why this harness's pinned-Ansible gate block is missing, or None."""
    text = read(path)
    if GATE_BLOCK not in text:
        return "it does not carry GATE_BLOCK unchanged"
    first = re.search(r"^(?:async\s+)?(?:def|class)\s", text, re.M)
    if first and text.index(GATE_BLOCK) > first.start():
        return "its gate block comes after its first def or class"
    return None


PY_LOADERS = {"spec_from_file_location", "run_path", "with_name", "joinpath"}


def python_loads(path):
    """The file paths a tests/*.py loads as code: string arguments of
    spec_from_file_location, runpy.run_path, Path.with_name or joinpath, or
    the right side of a `/` on a path. Comments and docstrings are not
    read."""
    try:
        tree = ast.parse(read(path))
    except SyntaxError:
        return set()
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name in PY_LOADERS:
                found.update(arg.value for arg in node.args
                             if isinstance(arg, ast.Constant) and isinstance(arg.value, str))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
                found.add(node.right.value)
    return found


def loads(loader, target):
    """Whether this tests/*.py loads the target, a tests/*.py of its crate."""
    if loader.parents[1] != target.parents[1]:
        return False
    name = target.name
    return any(value in (name, f"tests/{name}") or value.endswith(f"/tests/{name}")
               for value in python_loads(loader))


def uncalled(harnesses=None):
    """The harnesses that use Ansible and that nothing cargo runs calls: no
    .rs file calls them, and no tests/*.py that is called loads them."""
    sources = list(rust_sources())
    every = sorted(ROOT.glob("crates/*/tests/*.py"))
    reached = {path for path in every if called(path, sources)}
    while True:
        more = {path for path in every if path not in reached
                and any(loads(loader, path) for loader in reached)}
        if not more:
            break
        reached |= more
    return {
        str(path.relative_to(ROOT))
        for path in (ansible_harnesses() if harnesses is None else harnesses)
        if path not in reached
    }


DYNAMIC = {"import_module", "__import__", "find_spec"}


def dynamic_imports(path):
    """Literal submodule names under ansible, jinja2 or yaml that this file
    imports by import_module, __import__ or find_spec, which the gate block
    does not see. The block's own calls take a variable, so they are not
    listed."""
    found = []
    for node in ast.walk(ast.parse(read(path))):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name in DYNAMIC and node.args and isinstance(node.args[0], ast.Constant):
                value = node.args[0].value
                if isinstance(value, str) and "." in value and value.split(".")[0] in ("ansible", "jinja2", "yaml"):
                    found.append(value)
    return found


def check():
    harnesses = ansible_harnesses()
    found, listed = uncalled(harnesses), set(HARNESSES)
    problems = []
    for name in sorted(found - listed):
        problems.append(f"not listed: {name} uses Ansible and nothing cargo runs calls it; add it to HARNESSES")
    for name in sorted(listed - found):
        problems.append(f"listed but not a standalone Ansible harness: {name}")
    for path in harnesses:
        reason = ungated(path)
        if reason:
            problems.append(f"ungated: {path.relative_to(ROOT)}: {reason}")
        for value in dynamic_imports(path):
            problems.append(f"dynamic import: {path.relative_to(ROOT)} imports {value} by name; "
                            "write it as an import statement, which the gate block checks")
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
        elif code == 0 and not output.strip():
            print(f"FAIL {name}: it printed nothing, so it may have tested nothing", flush=True)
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
