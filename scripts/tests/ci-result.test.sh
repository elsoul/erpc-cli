#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Regression check for the `ci result` check in .github/workflows/ci.yml,
# the one check main's ruleset is meant to require. A skipped job reports
# success to a ruleset, so a gap here would let a pull request through
# with its Rust jobs never run. It checks:
#
#   - the `result` job needs every other job in ci.yml, runs `if: always()`,
#     and no job there sets job-level continue-on-error;
#   - `ci result` names one job across all workflows;
#   - the jobs gated on the `changes` job are exactly scripts/ci-result.py's
#     RUST_JOBS, each with the exact gate, and EXPECTED is every needed job;
#   - scripts/ci-changes.sh answers `false` only for a pull request into the
#     default branch that changes nothing outside maintenance/, on real git
#     merge commits;
#   - scripts/ci-result.py passes and fails the cases it must.
#
# The current files must pass, and each weakened copy below must fail.
# Needs git and python3; it reads the workflow as text, with patterns for
# the layout used here, like the other workflow checks.
set -uo pipefail

export LC_ALL=C

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root" || exit 2
# A git hook exports these; left set, the fixture repos below would be this one.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE
command -v python3 >/dev/null || { echo "python3 is not on PATH" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 - "$repo_root" "$work" <<'PY'
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys

root, work = sys.argv[1], sys.argv[2]
CI = os.path.join(root, ".github/workflows/ci.yml")
GATE = "    if: ${{ !cancelled() && needs.changes.outputs.rust != 'false' }}"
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


def load_result(path):
    spec = importlib.util.spec_from_file_location("ci_result", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ID = re.compile(r"^  ([A-Za-z0-9_-]+):[ \t]*$")


def jobs(text):
    """Job id -> its text for the top-level `jobs:` map, and the lines at a
    job's indentation that are not a plain `  id:` line. Those are refused:
    a job written as `  id: # note` or `  "id":` is still a job to GitHub,
    and would otherwise be read as part of the job before it."""
    body = text.split("\njobs:\n", 1)[1]
    end = re.search(r"^[^\s#]", body, re.M)
    if end:
        body = body[:end.start()]
    found, strays, current = {}, [], None
    for line in body.split("\n"):
        m = ID.match(line)
        if m:
            current = m.group(1)
            found[current] = ""
            continue
        if re.match(r"^ {0,2}[^\s#]", line):
            strays.append(line)
        elif current is not None:
            found[current] += line + "\n"
    return found, strays


# The `result` job, pinned as text but for its needs line (checked against
# every other job). Any change to how it runs, such as a step-level `if:`,
# continue-on-error or `|| true`, has to change this copy too.
RESULT_JOB = """    name: ci result
    if: ${{ always() }}
    needs: <checked separately>
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - shell: bash
        env:
          NEEDS: ${{ toJSON(needs) }}
          RUST: ${{ needs.changes.outputs.rust }}
        run: python3 scripts/ci-result.py
"""


def wiring(ci_text, other_workflows, result_module):
    """What is wrong with how ci.yml and ci-result.py fit together."""
    found = []
    js, strays = jobs(ci_text)
    for line in strays:
        found.append(f"a line at job level that is not a plain job id: {line!r}")
    result = js.get("result")
    if result is None:
        return found + ["no `result` job"]
    pinned = re.sub(r"^    needs:.*$", "    needs: <checked separately>", result, count=1, flags=re.M)
    if pinned.rstrip("\n") != RESULT_JOB.rstrip("\n"):
        found.append("the `result` job differs from its pinned text")
    if not re.search(r"^    name: ci result[ \t]*$", result, re.M):
        found.append("the `result` job is not named `ci result`")
    conds = re.findall(r"^    if:[ \t]*(.*?)[ \t]*$", result, re.M)
    if conds != ["${{ always() }}"]:
        found.append(f"the `result` job's condition is {conds!r}, not always()")
    m = re.search(r"^    needs:[ \t]*\[(.*?)\][ \t]*$", result, re.M)
    needs = {n.strip() for n in m.group(1).split(",")} if m else set()
    others = set(js) - {"result"}
    if needs != others:
        found.append(f"`result` needs {sorted(needs)}, not every other job {sorted(others)}")
    for job, body in js.items():
        if re.search(r"^    continue-on-error:", body, re.M):
            found.append(f"{job} sets job-level continue-on-error")
    gated = {job for job, body in js.items() if GATE in body.split("\n")}
    loose = {
        job for job, body in js.items()
        if "needs.changes.outputs.rust" in body and job not in gated and job != "result"
    }
    if loose:
        found.append(f"jobs read the changes output without the exact gate: {sorted(loose)}")
    for job in gated:
        if not re.search(r"^    needs:[ \t]*changes[ \t]*$", js[job], re.M):
            found.append(f"{job} is gated on changes but does not need it")
    if gated != set(result_module.RUST_JOBS):
        found.append(f"gated jobs {sorted(gated)} differ from RUST_JOBS {sorted(result_module.RUST_JOBS)}")
    if set(result_module.EXPECTED) != needs:
        found.append(f"EXPECTED {sorted(result_module.EXPECTED)} differs from `result`'s needs")
    names = len(re.findall(r"^\s+name:[ \t]*['\"]?ci result['\"]?[ \t]*$", ci_text, re.M))
    for text in other_workflows:
        names += len(re.findall(r"^\s+name:[ \t]*['\"]?ci result['\"]?[ \t]*$", text, re.M))
    if names != 1:
        found.append(f"`ci result` names {names} jobs across the workflows, not one")
    return found


wf_dir = os.path.join(root, ".github/workflows")
others = [
    open(os.path.join(wf_dir, f)).read()
    for f in sorted(os.listdir(wf_dir))
    if f.endswith((".yml", ".yaml")) and f != "ci.yml"
]
ci_text = open(CI).read()
result_py = os.path.join(root, "scripts/ci-result.py")
module = load_result(result_py)

problems = wiring(ci_text, others, module)
for p in problems:
    print(f"     {p}")
ok(not problems, "ci.yml and ci-result.py are wired together as required")


def mutant(what, text=None, extra=None, module_edit=None):
    m = module
    if module_edit:
        src = open(result_py).read()
        new = module_edit(src)
        assert new != src, f"mutation source not found for: {what}"
        path = os.path.join(work, "ci_result_mutant.py")
        open(path, "w").write(new)
        m = load_result(path)
    t = ci_text if text is None else text
    if text is not None:
        assert text != ci_text, f"mutation source not found for: {what}"
    ok(bool(wiring(t, others + (extra or []), m)), f"refused: {what}")


def sub(old, new, count=1):
    assert old in ci_text, f"mutation source not found: {old!r}"
    return ci_text.replace(old, new, count)


mutant("a job dropped from result's needs", sub("needs: [changes, maintenance, ", "needs: [changes, "))
mutant("the federation Action's tests dropped from result's needs",
       sub("needs: [changes, maintenance, federation-action, ", "needs: [changes, maintenance, "))
mutant("result runs on success() only", sub("    if: ${{ always() }}\n    needs: [changes", "    if: ${{ success() }}\n    needs: [changes"))
mutant("result has no condition", sub("    if: ${{ always() }}\n    needs: [changes", "    needs: [changes"))
mutant("a needed job sets continue-on-error",
       sub("  zizmor:\n    name: zizmor (workflow audit)\n", "  zizmor:\n    name: zizmor (workflow audit)\n    continue-on-error: true\n"))
mutant("a second workflow names a job `ci result`", extra=["jobs:\n  fake:\n    name: ci result\n"])
mutant("a Rust job's gate loosened to skip on any output",
       sub(GATE + "\n", "    if: ${{ !cancelled() && needs.changes.outputs.rust == 'true' }}\n"))
mutant("a non-Rust job gated on changes",
       sub("  reuse:\n    name: reuse lint\n", "  reuse:\n    name: reuse lint\n    needs: changes\n" + GATE + "\n"))
mutant("a new job not listed in result's needs",
       ci_text.replace("\n  result:\n", "\n  extra:\n    name: extra\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n\n  result:\n", 1))
mutant("a non-Rust job added to RUST_JOBS",
       module_edit=lambda s: s.replace('    "dist-plan",\n}', '    "dist-plan",\n    "zizmor",\n}'))
mutant("a Rust job dropped from RUST_JOBS",
       module_edit=lambda s: s.replace('    "dist-plan",\n}', "}"))
EXTRA = "    name: extra\n    runs-on: ubuntu-latest\n    steps:\n      - run: exit 1\n\n  result:\n"
mutant("a new job whose id line carries a comment",
       ci_text.replace("\n  result:\n", "\n  extra: # note\n" + EXTRA, 1))
mutant("a new job with a quoted id",
       ci_text.replace("\n  result:\n", '\n  "extra":\n' + EXTRA, 1))
RUN = "        run: python3 scripts/ci-result.py\n"
mutant("the verdict step allowed to fail", sub(RUN, RUN + "        continue-on-error: true\n"))
mutant("the verdict step skipped", sub(RUN, RUN + "        if: false\n"))
mutant("the verdict step's failure swallowed", sub(RUN, "        run: python3 scripts/ci-result.py || true\n"))
mutant("the verdict step replaced", sub(RUN, "        run: echo ok\n"))

# --- ci-result.py verdicts ---
everything = sorted(module.EXPECTED)


def ctx(**overrides):
    c = {j: {"result": "success"} for j in everything}
    for job, result in overrides.items():
        job = job.replace("_", "-")
        if result is None:
            c.pop(job, None)
        else:
            c[job] = {"result": result}
    return c


cases = [
    ("all passed", ctx(), "true", True),
    ("all passed, Rust allowed to skip", ctx(), "false", True),
    ("Rust jobs skipped on rust=false", ctx(test="skipped", clippy="skipped", dist_plan="skipped"), "false", True),
    ("a Rust job skipped on rust=true", ctx(test="skipped"), "true", False),
    ("a Rust job skipped with no answer", ctx(test="skipped"), "", False),
    ("a Rust job skipped on rust=False", ctx(test="skipped"), "False", False),
    ("a non-Rust job skipped", ctx(zizmor="skipped"), "false", False),
    ("the maintenance tests skipped", ctx(maintenance="skipped"), "false", False),
    ("the federation Action's tests skipped", ctx(federation_action="skipped"), "false", False),
    ("the federation Action's tests failed", ctx(federation_action="failure"), "false", False),
    ("changes skipped", ctx(changes="skipped"), "false", False),
    ("changes failed", ctx(changes="failure"), "", False),
    ("a Rust job failed", ctx(test="failure"), "false", False),
    ("a job cancelled", ctx(fmt="cancelled"), "true", False),
    ("a job missing from the context", ctx(zizmor=None), "true", False),
    ("an empty context", {}, "true", False),
]
for what, needs, rust, want in cases:
    ok((module.verdict(needs, rust) == []) is want, f"ci-result: {what} -> {'pass' if want else 'fail'}")

for env, want in [({"NEEDS": "not json"}, 1), ({"NEEDS": "[]"}, 1), ({}, 1)]:
    run = subprocess.run([sys.executable, result_py], env={**{"PATH": os.environ["PATH"]}, **env},
                         capture_output=True)
    ok(run.returncode == want, f"ci-result: unreadable NEEDS {env or '(unset)'} fails")

# The script as CI runs it: its exit status, from NEEDS and RUST in the
# environment, not only verdict()'s answer.


def script(needs, rust):
    return subprocess.run([sys.executable, result_py], capture_output=True,
                          env={"PATH": os.environ["PATH"], "NEEDS": json.dumps(needs), "RUST": rust}).returncode


for what, needs, rust, want in [
    ("all passed", ctx(), "true", 0),
    ("Rust jobs skipped on RUST=false", ctx(test="skipped", fmt="skipped"), "false", 0),
    ("a job failed", ctx(zizmor="failure"), "true", 1),
    ("a job failed on RUST=false", ctx(test="failure"), "false", 1),
    ("a Rust job skipped on RUST=true", ctx(test="skipped"), "true", 1),
    ("a Rust job skipped with RUST unset", ctx(test="skipped"), None, 1),
]:
    if rust is None:
        code = subprocess.run([sys.executable, result_py], capture_output=True,
                              env={"PATH": os.environ["PATH"], "NEEDS": json.dumps(needs)}).returncode
    else:
        code = script(needs, rust)
    ok(code == want, f"ci-result script: {what} -> exit {want}")

# --- ci-changes.sh on real merge commits ---
changes_sh = os.path.join(root, "scripts/ci-changes.sh")


# No GIT_* from the caller: under a hook GIT_DIR would point every fixture
# command at this repository.
CLEAN = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True,
                   env={**CLEAN, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})


def merge_repo(name, change, merge=True):
    """A repo whose HEAD merges a branch with `change` into main."""
    repo = os.path.join(work, name)
    os.makedirs(repo)
    git(repo, "init", "-q", "-b", "main")
    top = git(repo, "rev-parse", "--show-toplevel").stdout.strip()
    assert os.path.realpath(top) == os.path.realpath(repo), f"fixture is not its own repo: {top}"
    for path in ("crates/a.rs", "maintenance/a.mjs", "README.md"):
        os.makedirs(os.path.dirname(os.path.join(repo, path)) or repo, exist_ok=True)
        open(os.path.join(repo, path), "w").write("x\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    git(repo, "checkout", "-q", "-b", "pr")
    change(repo)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "pr")
    git(repo, "checkout", "-q", "main")
    open(os.path.join(repo, "main.txt"), "w").write("main moved on\n")
    git(repo, "add", "main.txt")
    git(repo, "commit", "-q", "-m", "main")
    if merge:
        git(repo, "merge", "-q", "--no-ff", "-m", "merge", "pr")
    else:
        # HEAD is the pull request's own single-parent commit.
        git(repo, "checkout", "-q", "pr")
    return repo


def write(path, text="y\n"):
    return lambda repo: (os.makedirs(os.path.dirname(os.path.join(repo, path)), exist_ok=True),
                         open(os.path.join(repo, path), "a").write(text))


def move(src, dst):
    def go(repo):
        os.makedirs(os.path.dirname(os.path.join(repo, dst)), exist_ok=True)
        git(repo, "mv", src, dst)
    return go


def remove(path):
    return lambda repo: git(repo, "rm", "-q", path)


def answer(repo, event="pull_request", base="main", default="main"):
    run = subprocess.run(["bash", changes_sh], cwd=repo, capture_output=True, text=True,
                         env={"PATH": CLEAN["PATH"], "EVENT": event, "BASE_REF": base,
                              "DEFAULT_BRANCH": default})
    return run.stdout.strip()


only_m = merge_repo("only-maintenance", write("maintenance/b.mjs"))
ok(answer(only_m) == "false", "ci-changes: only maintenance/ changed -> skip")
ok(answer(only_m, event="push") == "true", "ci-changes: a push -> run")
ok(answer(only_m, event="merge_group") == "true", "ci-changes: a merge group -> run")
ok(answer(only_m, event="pull_request_target") == "true", "ci-changes: pull_request_target -> run")
ok(answer(only_m, base="feat/x") == "true", "ci-changes: a pull request into another branch -> run")
ok(answer(only_m, default="") == "true", "ci-changes: no default branch given -> run")
ok(answer(merge_repo("deleted-m", remove("maintenance/a.mjs"))) == "false",
   "ci-changes: a deletion under maintenance/ -> skip")
ok(answer(merge_repo("mixed", lambda r: (write("maintenance/b.mjs")(r), write("crates/a.rs")(r)))) == "true",
   "ci-changes: maintenance/ and a Rust file -> run")
ok(answer(merge_repo("readme", write("README.md", "z\n"))) == "true", "ci-changes: a top-level file -> run")
ok(answer(merge_repo("out", move("crates/a.rs", "maintenance/a.rs"))) == "true",
   "ci-changes: a file moved out of crates/ into maintenance/ -> run")
ok(answer(merge_repo("in", move("maintenance/a.mjs", "crates/b.mjs"))) == "true",
   "ci-changes: a file moved from maintenance/ into crates/ -> run")
ok(answer(merge_repo("lookalike", write("maintenanceX/a.mjs"))) == "true",
   "ci-changes: a path that only starts like maintenance -> run")
ok(answer(merge_repo("empty", lambda r: None)) == "true", "ci-changes: a merge that changes nothing -> run")
ok(answer(merge_repo("not-merge", write("maintenance/b.mjs"), merge=False)) == "true",
   "ci-changes: HEAD is not a merge commit -> run")
ok(answer(work) == "true", "ci-changes: not a git repository -> run")

print()
print(f"{passed} passed, {len(failures)} failed")
sys.exit(1 if failures else 0)
PY
