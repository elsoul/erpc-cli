#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Regression check for scripts/ansible-harnesses.py, which the `ansible` job
# in .github/workflows/ci.yml runs as a gate. It checks:
#
#   - --check passes on this repository;
#   - --check fails when a harness uses Ansible and no .rs file calls it,
#     and when a listed harness is called from a .rs file, through each of
#     the three ways a .rs file calls one (path, `fixtures!`, eth's
#     format!("prefix_{name}.py") list), including under crates/erpc/tests;
#   - --check does not count a path in a comment, a const, an unused array
#     or a bare "x.py" literal as a call;
#   - --check fails when an Ansible harness lacks GATE_BLOCK, carries a
#     changed copy, or carries it after its first def or class;
#   - under ERPC_REQUIRE_PINNED_ANSIBLE, every Ansible harness in this
#     repository fails, instead of skipping or passing, on a Python without
#     Ansible, and on one with a stub Ansible that has only its top-level
#     package (the same version as the pin) and stub yaml and
#     ansible-playbook, as an Ansible whose API moved would look;
#   - nitro validator_publication.py and solana-native migration_play.py
#     fail on a different Ansible version under it (and skip without it);
#   - the gate block requires ansible-playbook on PATH only in a harness
#     that looks it up with which();
#   - --check follows a called tests/*.py that loads another, and refuses
#     a literal ansible/jinja2/yaml submodule imported by name;
#   - a run passes when every harness passes, even when Ansible's own
#     recap reports skipped tasks;
#   - a run fails when a harness fails, prints nothing, or has unittest
#     report a skipped test, when a listed harness is missing, when the
#     arc capture is missing, and when ERPC_TEST_ANSIBLE_PYTHON is not set.
#
# The run and fixture cases use stub harnesses in a temporary tree named by
# ERPC_ANSIBLE_HARNESS_ROOT, run with this machine's python3. The gate cases
# run the real harnesses with a venv made here without pip, so no Ansible
# installed on the machine is visible. Needs python3 with venv.
set -uo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root" || exit 2
command -v python3 >/dev/null || { echo "python3 is not on PATH" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 - "$repo_root" "$work" <<'PY'
import importlib.util
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys

root, work = Path(sys.argv[1]), Path(sys.argv[2])
SCRIPT = root / "scripts/ansible-harnesses.py"
failures = []
passed = 0


def ok(cond, what):
    global passed
    if cond:
        passed += 1
        print(f"ok   {what}")
    else:
        failures.append(what)
        print(f"FAIL {what}")


def run(args, tree=None, **env):
    environment = {k: v for k, v in os.environ.items()
                   if k not in ("ERPC_ANSIBLE_HARNESS_ROOT", "ERPC_TEST_ANSIBLE_PYTHON", "ERPC_TEST_ARC_CAPTURE",
                                "ERPC_REQUIRE_PINNED_ANSIBLE")}
    if tree is not None:
        environment["ERPC_ANSIBLE_HARNESS_ROOT"] = str(tree)
    environment.update(env)
    return subprocess.run([sys.executable, str(SCRIPT), *args], env=environment,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


spec = importlib.util.spec_from_file_location("harnesses", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
LISTED = list(module.HARNESSES)

GATE = module.GATE_BLOCK
PASSING = GATE + "if False:\n    import ansible\nprint('Ran 1 test')\nprint('OK')\n"


def tree(name, body=PASSING):
    """A fixture tree holding every listed harness as a passing stub."""
    base = work / name
    if base.exists():
        shutil.rmtree(base)
    for listed in LISTED:
        path = base / listed
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    return base


def env(base):
    capture = base / "capture.json"
    capture.write_text("{}")
    return {"ERPC_TEST_ANSIBLE_PYTHON": sys.executable, "ERPC_TEST_ARC_CAPTURE": str(capture)}


# --check on this repository.
result = run(["--check"])
ok(result.returncode == 0, "--check: this repository's HARNESSES is current")

# --check on fixture trees.
base = tree("check")
ok(run(["--check"], base).returncode == 0, "--check: a tree of exactly the listed harnesses passes")

new = base / "crates/erpc-chain-zeta/tests/fresh_play.py"
new.parent.mkdir(parents=True)
new.write_text(GATE + "from ansible.template import Templar\n")
result = run(["--check"], base)
ok(result.returncode != 0 and "not listed: crates/erpc-chain-zeta/tests/fresh_play.py" in result.stdout,
   "--check: an uncalled harness that imports ansible fails")
new.write_text(GATE + "subprocess.run(['ansible-playbook', 'x.yml'])\n")
ok(run(["--check"], base).returncode != 0, "--check: an uncalled harness that runs ansible-playbook fails")

rs = new.parent / "offline.rs"
rs.write_text("fixtures! {\n    other,\n    fresh_play,\n}\n")
ok(run(["--check"], base).returncode == 0, "--check: a harness in a fixtures! list counts as called")
rs.write_text("// fresh_play is not run here\n")
ok(run(["--check"], base).returncode != 0, "--check: the stem in a comment does not count as called")
rs.write_text('let p = root.join("tests/fresh_play.py");\n')
ok(run(["--check"], base).returncode == 0, "--check: a harness named by path counts as called")
rs.write_text('for name in ["volume", "play"] {\n    root.join(format!("fresh_{name}.py"));\n}\n')
ok(run(["--check"], base).returncode == 0, "--check: a harness in a format!(\"prefix_{name}.py\") list counts as called")
rs.write_text('for name in ["volume"] {\n    root.join(format!("fresh_{name}.py"));\n}\n')
ok(run(["--check"], base).returncode != 0, "--check: a name the list does not carry is not called")
elsewhere = base / "crates/erpc/src/zeta.rs"
elsewhere.parent.mkdir(parents=True)
elsewhere.write_text('.join("../erpc-chain-zeta/tests/fresh_play.py")\n')
ok(run(["--check"], base).returncode == 0, "--check: a path from another crate counts as called")
elsewhere.write_text('// .join("../erpc-chain-zeta/tests/fresh_play.py") is not run yet\n')
rs.write_text("")
ok(run(["--check"], base).returncode != 0, "--check: a path in a // comment of another crate is not a call")
elsewhere.write_text('/* not yet: /* nested */ "../erpc-chain-zeta/tests/fresh_play.py" */\n')
ok(run(["--check"], base).returncode != 0, "--check: a path in a nested /* */ comment is not a call")
elsewhere.write_text('let s = "left//right"; // "../erpc-chain-zeta/tests/fresh_play.py"\n')
ok(run(["--check"], base).returncode != 0, "--check: // inside a string does not hide a later comment")
elsewhere.write_text('.join("../erpc-chain-other/tests/fresh_play.py")\n')
ok(run(["--check"], base).returncode != 0, "--check: the same file name under another crate is not a call")
elsewhere.write_text('let c = \'"\'; .join(r#"../erpc-chain-zeta/tests/fresh_play.py"#)\n')
ok(run(["--check"], base).returncode == 0, "--check: a raw-string path after a quote char literal is a call")
elsewhere.write_text("")
rs.write_text('let name = "fresh_play.py";\n')
ok(run(["--check"], base).returncode != 0, "--check: a bare \"x.py\" literal is not a call")
rs.write_text('let name = "fresh_play";\nfor n in [name] { root.join(format!("other_{n}.py")); }\n')
ok(run(["--check"], base).returncode != 0, "--check: a quoted stem without its format! prefix is not a call")
rs.write_text('const D: &str = "see tests/fresh_play.py";\nconst IGNORED: &[&str] = &["tests/fresh_play.py"];\n')
ok(run(["--check"], base).returncode != 0, "--check: a path in a const or an unused array is not a call")
elsewhere.write_text('const D: &str = "see ../erpc-chain-zeta/tests/fresh_play.py";\n')
ok(run(["--check"], base).returncode != 0, "--check: another crate's path in a const is not a call")
elsewhere.write_text('let p = concat!(\n    env!("CARGO_MANIFEST_DIR"),\n    "/../erpc-chain-zeta/tests/fresh_play.py"\n);\n')
ok(run(["--check"], base).returncode == 0, "--check: a path inside concat!( is a call")
elsewhere.write_text("")
rs.write_text('command.arg("tests/fresh_play.py");\n')
ok(run(["--check"], base).returncode == 0, "--check: a path given to .arg( is a call")
rs.write_text('fixtures! { fresh_play }\n')
ok(run(["--check"], base).returncode == 0, "--check: back to called")

erpc_harness = base / "crates/erpc/tests/zeta_play.py"
erpc_harness.parent.mkdir(parents=True)
erpc_harness.write_text(GATE + "import ansible\n")
result = run(["--check"], base)
ok(result.returncode != 0 and "not listed: crates/erpc/tests/zeta_play.py" in result.stdout,
   "--check: an uncalled harness under crates/erpc/tests fails")
(base / "crates/erpc/src/zeta_test.rs").write_text('let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/zeta_play.py");\n')
ok(run(["--check"], base).returncode == 0, "--check: a crates/erpc/tests harness its crate calls passes")

new.write_text("import ansible\n")
result = run(["--check"], base)
ok(result.returncode != 0 and "ungated: crates/erpc-chain-zeta/tests/fresh_play.py" in result.stdout,
   "--check: an Ansible harness without the gate block fails")
changed = GATE.replace("('ansible', 'jinja2', 'yaml')", "('ansible', 'yaml')")
ok(changed != GATE, "--check: the changed-block fixture differs from GATE_BLOCK")
new.write_text(changed + "import ansible\n")
result = run(["--check"], base)
ok(result.returncode != 0 and "unchanged" in result.stdout, "--check: a changed gate block fails")
new.write_text("import ansible\ndef helper():\n    pass\n" + GATE)
result = run(["--check"], base)
ok(result.returncode != 0 and "after its first def or class" in result.stdout,
   "--check: a gate block after the first def fails")
new.write_text(GATE + "import ansible\ndef helper():\n    pass\n")
ok(run(["--check"], base).returncode == 0, "--check: a gate block before the first def passes")

loaded = base / "crates/erpc-chain-zeta/tests/loaded_play.py"
loaded.write_text(GATE + "import ansible\n")
result = run(["--check"], base)
ok(result.returncode != 0 and "not listed: crates/erpc-chain-zeta/tests/loaded_play.py" in result.stdout,
   "--check: a harness nothing loads is not called")
loader = base / "crates/erpc-chain-zeta/tests/fresh_play.py"
loader.write_text(GATE + "import ansible\n# root/'tests/loaded_play.py' in a comment\n")
ok(run(["--check"], base).returncode != 0, "--check: a path in a Python comment does not load it")
loader.write_text(GATE + "import ansible\nspec = importlib.util.spec_from_file_location('m', root/'tests/loaded_play.py')\n")
ok(run(["--check"], base).returncode == 0, "--check: a harness a called harness loads counts as called")
loader.write_text(GATE + "import ansible\nspec = importlib.util.spec_from_file_location('m', Path(__file__).with_name('loaded_play.py'))\n")
ok(run(["--check"], base).returncode == 0, "--check: with_name('x.py') in a called harness counts as a load")
rs.write_text("")
result = run(["--check"], base)
ok(result.returncode != 0 and "loaded_play.py" in result.stdout,
   "--check: a load from a harness nothing calls does not count")
rs.write_text('fixtures! { fresh_play }\n')
ok(run(["--check"], base).returncode == 0, "--check: called again through its loader")

loaded.write_text(GATE + "import ansible\ntry:\n    __import__('importlib').import_module('ansible.nonexistent_mod')\nexcept ImportError:\n    raise SystemExit(0)\n")
result = run(["--check"], base)
ok(result.returncode != 0 and "dynamic import" in result.stdout, "--check: import_module of an ansible submodule by name fails")
loaded.write_text(GATE + "import ansible\nimport importlib.util\nif importlib.util.find_spec('jinja2.sandbox') is None:\n    raise SystemExit(0)\n")
ok(run(["--check"], base).returncode != 0, "--check: find_spec of a jinja2 submodule by name fails")
loaded.write_text(GATE + "import ansible\nimport importlib.util\nif importlib.util.find_spec('jinja2') is None:\n    raise SystemExit(0)\n")
ok(run(["--check"], base).returncode == 0, "--check: find_spec of a top-level package, which the gate imports, passes")

base = tree("listed-called")
listed = Path(LISTED[-1])
(base / listed.parent / "offline.rs").write_text(f"fixtures! {{ {listed.stem} }}\n")
result = run(["--check"], base)
ok(result.returncode != 0 and "listed but not a standalone" in result.stdout,
   "--check: a listed harness that cargo calls fails")

base = tree("listed-unused")
(base / LISTED[-1]).write_text("print('no Ansible here')\n")
ok(run(["--check"], base).returncode != 0, "--check: a listed harness that does not use Ansible fails")

# Runs.
base = tree("run-pass")
ok(run([], base, **env(base)).returncode == 0, "run: every harness passing passes")

base = tree("run-silent")
(base / LISTED[-1]).write_text("def exercise():\n    return 0\n")
result = run([], base, **env(base))
ok(result.returncode != 0 and "printed nothing" in result.stdout, "run: a harness that prints nothing fails the run")

base = tree("run-recap", "print('PLAY RECAP ok=2 changed=0 skipped=3')\nprint('OK')\n")
ok(run([], base, **env(base)).returncode == 0, "run: Ansible's recap with skipped tasks still passes")

base = tree("run-fail")
(base / LISTED[-1]).write_text("raise SystemExit(1)\n")
result = run([], base, **env(base))
ok(result.returncode != 0 and f"FAIL {LISTED[-1]}" in result.stdout, "run: a failing harness fails the run")

for summary in ("OK (skipped=2)", "OK (expected failures=1, skipped=1)", "FAILED (failures=1, skipped=1)"):
    base = tree("run-skip")
    (base / LISTED[-1]).write_text(f"print('Ran 2 tests')\nprint({summary!r})\n")
    result = run([], base, **env(base))
    ok(result.returncode != 0 and "skipped a test" in result.stdout, f"run: unittest's {summary!r} fails the run")

base = tree("run-missing")
(base / LISTED[-1]).unlink()
ok(run([], base, **env(base)).returncode != 0, "run: a missing listed harness fails the run")

base = tree("run-capture")
environment = env(base)
del environment["ERPC_TEST_ARC_CAPTURE"]
ok(run([], base, **environment).returncode != 0, "run: no arc capture fails the run")
environment["ERPC_TEST_ARC_CAPTURE"] = str(base / "absent.json")
ok(run([], base, **environment).returncode != 0, "run: an arc capture that does not exist fails the run")

base = tree("run-capture-read", "import sys\nassert sys.stdin.read() in ('', '{}')\nprint('OK')\n")
ok(run([], base, **env(base)).returncode == 0, "run: the capture reader gets the capture on stdin")

base = tree("run-python")
environment = env(base)
del environment["ERPC_TEST_ANSIBLE_PYTHON"]
ok(run([], base, **environment).returncode != 0, "run: ERPC_TEST_ANSIBLE_PYTHON unset fails the run")

# The gate on the real harnesses.
bare = work / "bare-venv"
subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(bare)], check=True)
bare_python = bare / "bin/python3"
found = subprocess.run([str(bare_python), "-c", "import importlib.util as u; print(u.find_spec('ansible') is None and u.find_spec('yaml') is None)"],
                       stdout=subprocess.PIPE, text=True).stdout.strip()
ok(found == "True", "gate: the bare venv has no ansible and no yaml")
gate_env = {k: v for k, v in os.environ.items() if not k.startswith(("ERPC_", "PYTHON"))}
gate_env["ERPC_REQUIRE_PINNED_ANSIBLE"] = "1"
for path in module.ansible_harnesses():
    name = str(path.relative_to(root))
    result = subprocess.run([str(bare_python), "-B", name], cwd=root, env=gate_env, input="{}",
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
    # The gate's message, or a top-level import that cannot fail softly.
    ok(result.returncode != 0 and "skipped=" not in result.stdout
       and ("pinned Ansible test cannot skip" in result.stdout or "ModuleNotFoundError" in result.stdout),
       f"gate: {name} fails without Ansible under ERPC_REQUIRE_PINNED_ANSIBLE")

# A top-level-only Ansible of the pinned version: what an Ansible whose
# submodules moved looks like to a harness. ansible-playbook is a stub that
# fails, so a harness that runs it cannot pass either.
pinned = re.search(r"^ansible-core==([0-9.]+)", (root / "crates/erpc-ops/node/requirements.txt").read_text(), re.M).group(1)
shallow = work / "shallow-ansible"
(shallow / "ansible").mkdir(parents=True)
(shallow / "ansible/__init__.py").write_text(f"__version__ = {pinned!r}\n")
(shallow / "ansible/release.py").write_text(f"__version__ = {pinned!r}\n")
(shallow / "yaml.py").write_text("def safe_load(*_a, **_k):\n    raise RuntimeError('stub yaml')\n")
(shallow / "bin").mkdir()
(shallow / "bin/ansible-playbook").write_text("#!/bin/sh\necho stub ansible-playbook >&2\nexit 1\n")
(shallow / "bin/ansible-playbook").chmod(0o755)
shallow_env = dict(gate_env, PYTHONPATH=str(shallow), PATH=f"{shallow / 'bin'}:{gate_env.get('PATH', '')}")
for path in module.ansible_harnesses():
    name = str(path.relative_to(root))
    result = subprocess.run([str(bare_python), "-B", name], cwd=root, env=shallow_env, input="{}",
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
    skipped = re.search(r"skipped=[1-9]|^SKIP", result.stdout, re.M)
    ok(result.returncode != 0 and not skipped,
       f"gate: {name} fails, never skips, on a top-level-only Ansible under ERPC_REQUIRE_PINNED_ANSIBLE")

# Another Ansible version whose every submodule and name imports, so the
# gate passes and the harness reaches its own version check.
EVERYTHING = '''import importlib.abc, importlib.machinery, sys, types
class _Any(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, name, path=None, target=None):
        if name.split('.')[0] in ('ansible', 'jinja2') and '.' in name or name == 'jinja2':
            return importlib.machinery.ModuleSpec(name, self, is_package=True)
    def create_module(self, spec):
        module = types.ModuleType(spec.name)
        module.__path__ = []
        module.__getattr__ = lambda attribute: object
        return module
    def exec_module(self, module):
        pass
sys.meta_path.append(_Any())
'''
empty_bin = work / "empty-bin"
empty_bin.mkdir()
stub = work / "stub-ansible"
(stub / "ansible").mkdir(parents=True)
(stub / "ansible/__init__.py").write_text(EVERYTHING + "__version__ = '0.0.0'\n")
(stub / "ansible/release.py").write_text("__version__ = '0.0.0'\n")
(stub / "yaml.py").write_text("")
for name in ("crates/erpc-chain-nitro/tests/validator_publication.py",
             "crates/erpc-chain-solana-native/tests/migration_play.py"):
    for gated in (True, False):
        environment = dict(gate_env, PYTHONPATH=str(stub), PATH=str(empty_bin))
        if not gated:
            del environment["ERPC_REQUIRE_PINNED_ANSIBLE"]
        result = subprocess.run([str(bare_python), "-B", name], cwd=root, env=environment, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
        if gated:
            ok(result.returncode != 0 and "AssertionError: pinned Ansible test cannot skip" in result.stdout,
               f"gate: {name} fails on another Ansible version under ERPC_REQUIRE_PINNED_ANSIBLE")
        else:
            ok(result.returncode == 0 and "skipped=" in result.stdout,
               f"gate: {name} still skips on another Ansible version without it")

# ansible-playbook only where the harness looks it up. PATH is an empty
# directory, so no ansible-playbook the machine has is found.
probe = work / "which-probe"
probe.mkdir()
plain = probe / "plain.py"
plain.write_text(GATE + "import ansible\nprint('reached')\n")
looks = probe / "looks.py"
looks.write_text(GATE + "import ansible, shutil\nprint('reached', shutil.which('ansible-playbook'))\n")
environment = dict(gate_env, PYTHONPATH=str(stub), PATH=str(empty_bin))
result = subprocess.run([str(bare_python), "-B", str(plain)], env=environment, stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, text=True)
ok(result.returncode == 0 and "reached" in result.stdout,
   "gate: a harness that does not call which() passes with no ansible-playbook on PATH")
result = subprocess.run([str(bare_python), "-B", str(looks)], env=environment, stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, text=True)
ok(result.returncode != 0 and "ansible-playbook is not on PATH" in result.stdout,
   "gate: a harness that calls which('ansible-playbook') fails with none on PATH")
playbook_bin = work / "playbook-bin"
playbook_bin.mkdir()
(playbook_bin / "ansible-playbook").write_text("#!/bin/sh\nexit 0\n")
(playbook_bin / "ansible-playbook").chmod(0o755)
result = subprocess.run([str(bare_python), "-B", str(looks)], env=dict(environment, PATH=str(playbook_bin)),
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
ok(result.returncode == 0 and "reached" in result.stdout,
   "gate: a harness that calls which('ansible-playbook') passes with one on PATH")
result = subprocess.run([str(bare_python), "-B", str(plain)], env=dict(environment, ERPC_REQUIRE_PINNED_ANSIBLE=""),
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
ok(result.returncode == 0 and "reached" in result.stdout, "gate: an empty ERPC_REQUIRE_PINNED_ANSIBLE leaves it off")

print()
print(f"{passed} passed, {len(failures)} failed")
sys.exit(1 if failures else 0)
PY
