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
#     format!("prefix_{name}.py") list);
#   - a run passes when every harness passes, even when Ansible's own
#     recap reports skipped tasks;
#   - a run fails when a harness fails, when unittest reports a skipped
#     test, when a listed harness is missing, when the arc capture is
#     missing, and when ERPC_TEST_ANSIBLE_PYTHON is not set.
#
# The run and fixture cases use stub harnesses in a temporary tree named by
# ERPC_ANSIBLE_HARNESS_ROOT, run with this machine's python3. Needs python3.
set -uo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root" || exit 2
command -v python3 >/dev/null || { echo "python3 is not on PATH" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 - "$repo_root" "$work" <<'PY'
import importlib.util
import os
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
                   if k not in ("ERPC_ANSIBLE_HARNESS_ROOT", "ERPC_TEST_ANSIBLE_PYTHON", "ERPC_TEST_ARC_CAPTURE")}
    if tree is not None:
        environment["ERPC_ANSIBLE_HARNESS_ROOT"] = str(tree)
    environment.update(env)
    return subprocess.run([sys.executable, str(SCRIPT), *args], env=environment,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


spec = importlib.util.spec_from_file_location("harnesses", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
LISTED = list(module.HARNESSES)

PASSING = "if False:\n    import ansible\nprint('Ran 1 test')\nprint('OK')\n"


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
new.write_text("from ansible.template import Templar\n")
result = run(["--check"], base)
ok(result.returncode != 0 and "not listed: crates/erpc-chain-zeta/tests/fresh_play.py" in result.stdout,
   "--check: an uncalled harness that imports ansible fails")
new.write_text("subprocess.run(['ansible-playbook', 'x.yml'])\n")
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

print()
print(f"{passed} passed, {len(failures)} failed")
sys.exit(1 if failures else 0)
PY
