#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Regression check for the `ci result` check in .github/workflows/ci.yml,
# the one check main's ruleset is meant to require. A skipped job reports
# success to a ruleset, so a gap here would let a pull request through
# with its required jobs never run. It checks:
#
#   - the `result` job needs every other job in ci.yml, runs `if: always()`,
#     passes `RUST`, `ANSIBLE` and `TEMPLATES` from `changes`, and no job sets
#     job-level continue-on-error;
#   - `ci result` names one job across all workflows;
#   - the jobs gated on `changes` match scripts/ci-result.py's `SCOPED_JOBS`
#     with the exact `!= 'false'` gate per scope, `gates-bash32` always runs
#     its live scans and gates only its self-test step on `gate_tests != 'false'`,
#     and `EXPECTED` is every needed job;
#   - scripts/ci-changes.sh answers `false` only for a pull request into the
#     default branch whose every changed path is inside that scope's allowlist,
#     on real git merge commits;
#   - the repository's tracked files satisfy the disjointness invariants that
#     the `ansible` and `templates` skip-allowlists rely on;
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

python3 -B - "$repo_root" "$work" <<'PY'
import importlib.util
import json
import os
import re
import subprocess
import sys

root, work = sys.argv[1], sys.argv[2]
CI = os.path.join(root, ".github/workflows/ci.yml")
GATES = {
    "rust": "    if: ${{ !cancelled() && needs.changes.outputs.rust != 'false' }}",
    "ansible": "    if: ${{ !cancelled() && needs.changes.outputs.ansible != 'false' }}",
    "templates": "    if: ${{ !cancelled() && needs.changes.outputs.templates != 'false' }}",
}
BASH32_JOB_IF = "    if: ${{ !cancelled() }}"
BASH32_STEP_IF = "        if: ${{ needs.changes.outputs.gate_tests != 'false' }}"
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
    job's indentation that are not a plain `  id:` line."""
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
          ANSIBLE: ${{ needs.changes.outputs.ansible }}
          TEMPLATES: ${{ needs.changes.outputs.templates }}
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

    gated_by_scope = {scope: set() for scope in GATES}
    for job, body in js.items():
        lines = body.split("\n")
        for scope, gate_line in GATES.items():
            if gate_line in lines:
                gated_by_scope[scope].add(job)

    all_gated = set().union(*gated_by_scope.values())
    for scope, expected_jobs in result_module.SCOPED_JOBS.items():
        got = gated_by_scope.get(scope, set())
        if got != set(expected_jobs):
            found.append(f"scope {scope!r} gated jobs {sorted(got)} differ from SCOPED_JOBS {sorted(expected_jobs)}")

    for job in all_gated:
        if not re.search(r"^    needs:[ \t]*changes[ \t]*$", js[job], re.M):
            found.append(f"{job} is gated on changes but does not need it")

    bash32 = js.get("gates-bash32", "")
    b_lines = bash32.split("\n")
    if BASH32_JOB_IF not in b_lines or any("needs.changes.outputs" in l and l.startswith("    if:") for l in b_lines):
        found.append("gates-bash32 job-level `if:` must run unconditionally (`!cancelled()`)")
    if not re.search(r"^    needs:[ \t]*changes[ \t]*$", bash32, re.M):
        found.append("gates-bash32 does not declare `needs: changes`")
    step_ifs = [l for l in b_lines if "needs.changes.outputs" in l]
    if step_ifs != [BASH32_STEP_IF]:
        found.append(f"gates-bash32 step-level changes gate is {step_ifs!r}")
    if "/bin/bash scripts/check-oss-hygiene.sh" not in bash32 or "/bin/bash scripts/check-endpoints.sh" not in bash32:
        found.append("gates-bash32 lost its unconditional live gate scans")

    loose = {
        job for job, body in js.items()
        if "needs.changes.outputs." in body
        and job not in all_gated
        and job not in {"result", "gates-bash32"}
    }
    if loose:
        found.append(f"jobs read changes outputs without an exact scope gate: {sorted(loose)}")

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
       sub(GATES["rust"] + "\n", "    if: ${{ !cancelled() && needs.changes.outputs.rust == 'true' }}\n"))
mutant("ansible job's gate loosened to skip on any output",
       sub(GATES["ansible"] + "\n", "    if: ${{ !cancelled() && needs.changes.outputs.ansible == 'true' }}\n"))
mutant("template job's gate loosened to skip on any output",
       sub(GATES["templates"] + "\n", "    if: ${{ !cancelled() && needs.changes.outputs.templates == 'true' }}\n"))
mutant("gates-bash32 gated at job level on gate_tests",
       sub("  gates-bash32:\n    name: gates under bash 3.2 (macOS)\n    runs-on: macos-latest\n    needs: changes\n    if: ${{ !cancelled() }}\n",
           "  gates-bash32:\n    name: gates under bash 3.2 (macOS)\n    runs-on: macos-latest\n    needs: changes\n    if: ${{ !cancelled() && needs.changes.outputs.gate_tests != 'false' }}\n"))
mutant("a non-Rust job gated on changes",
       sub("  reuse:\n    name: reuse lint\n", "  reuse:\n    name: reuse lint\n    needs: changes\n" + GATES["rust"] + "\n"))
mutant("a new job not listed in result's needs",
       ci_text.replace("\n  result:\n", "\n  extra:\n    name: extra\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n\n  result:\n", 1))
mutant("a non-Rust job added to SCOPED_JOBS",
       module_edit=lambda s: s.replace('        "dist-plan",\n    }', '        "dist-plan",\n        "zizmor",\n    }'))
mutant("a Rust job dropped from SCOPED_JOBS",
       module_edit=lambda s: s.replace('        "dist-plan",\n    }', "    }"))
mutant("ANSIBLE env dropped from result job",
       sub("          ANSIBLE: ${{ needs.changes.outputs.ansible }}\n", ""))
mutant("TEMPLATES env dropped from result job",
       sub("          TEMPLATES: ${{ needs.changes.outputs.templates }}\n", ""))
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
    ("all passed", ctx(), ("true", "true", "true"), True),
    ("all passed, scopes allowed to skip", ctx(), ("false", "false", "false"), True),
    ("Rust jobs skipped on rust=false", ctx(test="skipped", clippy="skipped", dist_plan="skipped"), ("false", "true", "true"), True),
    ("ansible skipped on ansible=false while rust=true", ctx(ansible="skipped"), ("true", "false", "true"), True),
    ("ansible skipped on ansible=true even when rust=false", ctx(ansible="skipped"), ("false", "true", "false"), False),
    ("templates skipped on templates=false while rust=true", ctx(template="skipped", template_hello="skipped"), ("true", "true", "false"), True),
    ("template skipped on templates=true", ctx(template="skipped"), ("true", "false", "true"), False),
    ("a Rust job skipped on rust=true", ctx(test="skipped"), ("true", "false", "false"), False),
    ("a Rust job skipped with no answer", ctx(test="skipped"), ("", "false", "false"), False),
    ("a Rust job skipped on rust=False", ctx(test="skipped"), ("False", "false", "false"), False),
    ("gates-bash32 skipped is always rejected", ctx(gates_bash32="skipped"), ("false", "false", "false"), False),
    ("a non-Rust job skipped", ctx(zizmor="skipped"), ("false", "false", "false"), False),
    ("the maintenance tests skipped", ctx(maintenance="skipped"), ("false", "false", "false"), False),
    ("the federation Action's tests skipped", ctx(federation_action="skipped"), ("false", "false", "false"), False),
    ("the federation Action's tests failed", ctx(federation_action="failure"), ("false", "false", "false"), False),
    ("changes skipped", ctx(changes="skipped"), ("false", "false", "false"), False),
    ("changes failed", ctx(changes="failure"), ("", "", ""), False),
    ("a Rust job failed", ctx(test="failure"), ("false", "false", "false"), False),
    ("a job cancelled", ctx(fmt="cancelled"), ("true", "true", "true"), False),
    ("a job missing from the context", ctx(zizmor=None), ("true", "true", "true"), False),
    ("an empty context", {}, ("true", "true", "true"), False),
]
for what, needs, (rust, ans, tmpl), want in cases:
    ok((module.verdict(needs, rust, ans, tmpl) == []) is want, f"ci-result: {what} -> {'pass' if want else 'fail'}")

for env, want in [({"NEEDS": "not json"}, 1), ({"NEEDS": "[]"}, 1), ({}, 1)]:
    run = subprocess.run([sys.executable, result_py], env={**{"PATH": os.environ["PATH"]}, **env},
                         capture_output=True)
    ok(run.returncode == want, f"ci-result: unreadable NEEDS {env or '(unset)'} fails")


def script(needs, rust="true", ansible="true", templates="true"):
    env = {"PATH": os.environ["PATH"], "NEEDS": json.dumps(needs)}
    if rust is not None:
        env["RUST"] = rust
    if ansible is not None:
        env["ANSIBLE"] = ansible
    if templates is not None:
        env["TEMPLATES"] = templates
    return subprocess.run([sys.executable, result_py], capture_output=True, env=env).returncode


for what, needs, args, want in [
    ("all passed", ctx(), ("true", "true", "true"), 0),
    ("Rust jobs skipped on RUST=false", ctx(test="skipped", fmt="skipped"), ("false", "true", "true"), 0),
    ("ansible skipped on ANSIBLE=false", ctx(ansible="skipped"), ("true", "false", "true"), 0),
    ("ansible skipped with ANSIBLE unset", ctx(ansible="skipped"), ("true", None, "true"), 1),
    ("templates skipped on TEMPLATES=false", ctx(template="skipped", template_hello="skipped"), ("true", "true", "false"), 0),
    ("templates skipped with TEMPLATES unset", ctx(template="skipped"), ("true", "true", None), 1),
    ("a job failed", ctx(zizmor="failure"), ("true", "true", "true"), 1),
    ("a job failed on RUST=false", ctx(test="failure"), ("false", "false", "false"), 1),
    ("a Rust job skipped on RUST=true", ctx(test="skipped"), ("true", "false", "false"), 1),
    ("a Rust job skipped with RUST unset", ctx(test="skipped"), (None, "false", "false"), 1),
]:
    ok(script(needs, *args) == want, f"ci-result script: {what} -> exit {want}")

# --- ci-changes.sh on real merge commits ---
changes_sh = os.path.join(root, "scripts/ci-changes.sh")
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
    seed = (
        "crates/erpc/src/worker/a.rs",
        "crates/erpc/src/chains/eth/a.rs",
        "crates/erpc-ai/src/a.rs",
        "crates/erpc-ops/src/a.rs",
        "crates/erpc-core/src/endpoints.rs",
        "maintenance/a.mjs",
        "installer/src/index.ts",
        "scripts/check-oss-hygiene.sh",
        "docs/ai.md",
        "docs/public-hosts.md",
        "README.md",
    )
    for path in seed:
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
        git(repo, "checkout", "-q", "pr")
    return repo


def write(path, text="y\n"):
    return lambda repo: (os.makedirs(os.path.dirname(os.path.join(repo, path)) or repo, exist_ok=True),
                         open(os.path.join(repo, path), "a").write(text))


def move(src, dst):
    def go(repo):
        os.makedirs(os.path.dirname(os.path.join(repo, dst)) or repo, exist_ok=True)
        git(repo, "mv", src, dst)
    return go


def remove(path):
    return lambda repo: git(repo, "rm", "-q", path)


def answer(repo, scope=None, event="pull_request", base="main", default="main", extra_args=()):
    cmd = ["bash", changes_sh]
    if scope is not None:
        cmd += ["--scope", scope]
    cmd += list(extra_args)
    run = subprocess.run(cmd, cwd=repo, capture_output=True, text=True,
                         env={"PATH": CLEAN["PATH"], "EVENT": event, "BASE_REF": base,
                              "DEFAULT_BRANCH": default})
    return run.stdout.strip()


only_m = merge_repo("only-maintenance", write("maintenance/b.mjs"))
ok(answer(only_m) == "false", "ci-changes: default scope (rust) skips maintenance/")
for sc in ("rust", "ansible", "templates", "gate-tests"):
    ok(answer(only_m, sc) == "false", f"ci-changes({sc}): only maintenance/ changed -> skip")
    ok(answer(only_m, sc, event="merge_group") == "true", f"ci-changes({sc}): merge_group -> run")
    ok(answer(only_m, sc, event="push") == "true", f"ci-changes({sc}): push -> run")

ok(answer(only_m, "unknown") == "true", "ci-changes: unknown scope -> run")
ok(answer(only_m, extra_args=("--bad",)) == "true", "ci-changes: bad flag -> run")
ok(answer(only_m, event="pull_request_target") == "true", "ci-changes: pull_request_target -> run")
ok(answer(only_m, base="feat/x") == "true", "ci-changes: PR into non-default branch -> run")
ok(answer(only_m, default="") == "true", "ci-changes: empty default branch -> run")

only_inst = merge_repo("only-installer", write("installer/src/index.ts"))
ok(answer(only_inst, "rust") == "false", "ci-changes(rust): installer/ -> skip")
ok(answer(only_inst, "ansible") == "false", "ci-changes(ansible): installer/ -> skip")
ok(answer(only_inst, "templates") == "false", "ci-changes(templates): installer/ -> skip")
ok(answer(only_inst, "gate-tests") == "true", "ci-changes(gate-tests): installer/ -> run (installer-deploy.test.sh)")

only_ai = merge_repo("only-ai", write("crates/erpc-ai/src/a.rs"))
ok(answer(only_ai, "rust") == "true", "ci-changes(rust): erpc-ai -> run")
ok(answer(only_ai, "ansible") == "false", "ci-changes(ansible): erpc-ai -> skip")
ok(answer(only_ai, "templates") == "false", "ci-changes(templates): erpc-ai -> skip")
ok(answer(only_ai, "gate-tests") == "false", "ci-changes(gate-tests): erpc-ai .rs -> skip self-tests")

only_worker = merge_repo("only-worker", write("crates/erpc/src/worker/a.rs"))
ok(answer(only_worker, "rust") == "true", "ci-changes(rust): worker/ -> run")
ok(answer(only_worker, "ansible") == "false", "ci-changes(ansible): worker/ -> skip")
ok(answer(only_worker, "templates") == "true", "ci-changes(templates): worker/ -> run")
ok(answer(only_worker, "gate-tests") == "false", "ci-changes(gate-tests): worker/ .rs -> skip self-tests")

only_chain = merge_repo("only-chain", write("crates/erpc/src/chains/eth/a.rs"))
ok(answer(only_chain, "rust") == "true", "ci-changes(rust): chains/ -> run")
ok(answer(only_chain, "ansible") == "true", "ci-changes(ansible): chains/ -> run")
ok(answer(only_chain, "templates") == "false", "ci-changes(templates): chains/ -> skip")
ok(answer(only_chain, "gate-tests") == "false", "ci-changes(gate-tests): chains/ .rs -> skip self-tests")

only_endpoints = merge_repo("only-endpoints", write("crates/erpc-core/src/endpoints.rs"))
ok(answer(only_endpoints, "gate-tests") == "true", "ci-changes(gate-tests): endpoints.rs -> run")
ok(answer(only_endpoints, "templates") == "true", "ci-changes(templates): erpc-core -> run (erpc-worker dep)")

only_public_hosts = merge_repo("only-public-hosts", write("docs/public-hosts.md"))
ok(answer(only_public_hosts, "rust") == "true", "ci-changes(rust): docs/public-hosts.md -> run (include_str!)")
ok(answer(only_public_hosts, "gate-tests") == "true", "ci-changes(gate-tests): docs/public-hosts.md -> run")

only_doc = merge_repo("only-doc", write("docs/ai.md"))
ok(answer(only_doc, "rust") == "true", "ci-changes(rust): docs/ai.md -> run (long_commands.rs)")
ok(answer(only_doc, "ansible") == "false", "ci-changes(ansible): docs/ai.md -> skip")
ok(answer(only_doc, "templates") == "false", "ci-changes(templates): docs/ai.md -> skip")
ok(answer(only_doc, "gate-tests") == "false", "ci-changes(gate-tests): docs/ai.md -> skip self-tests")

only_sh = merge_repo("only-sh", write("crates/erpc-ops/node/helper.sh"))
ok(answer(only_sh, "gate-tests") == "true", "ci-changes(gate-tests): any .sh -> run")

ok(answer(merge_repo("deleted-m", remove("maintenance/a.mjs"))) == "false",
   "ci-changes: a deletion under maintenance/ -> skip")
ok(answer(merge_repo("mixed", lambda r: (write("maintenance/b.mjs")(r), write("crates/erpc-ai/src/a.rs")(r)))) == "true",
   "ci-changes: maintenance/ and a Rust file -> run")
ok(answer(merge_repo("readme", write("README.md", "z\n"))) == "true", "ci-changes: README.md -> run rust")
ok(answer(merge_repo("out", move("crates/erpc-ops/src/a.rs", "maintenance/a.rs")), "ansible") == "true",
   "ci-changes(ansible): a file moved out of erpc-ops into maintenance/ -> run")
ok(answer(merge_repo("in", move("maintenance/a.mjs", "crates/erpc-ops/b.mjs")), "rust") == "true",
   "ci-changes(rust): a file moved from maintenance/ into crates/ -> run")
ok(answer(merge_repo("lookalike", write("maintenanceX/a.mjs"))) == "true",
   "ci-changes: a path that only starts like maintenance -> run")
ok(answer(merge_repo("empty", lambda r: None)) == "true", "ci-changes: a merge that changes nothing -> run")
ok(answer(merge_repo("not-merge", write("maintenance/b.mjs"), merge=False)) == "true",
   "ci-changes: HEAD is not a merge commit -> run")
ok(answer(work) == "true", "ci-changes: not a git repository -> run")

# --- Live repository disjointness invariants ---
tracked = subprocess.check_output(["git", "-C", root, "ls-files"], text=True, env=CLEAN).splitlines()

ANSIBLE_ALLOW = re.compile(
    r"^(maintenance/|installer/|\.github/actions/(federation|maintenance)/|\.claude/|"
    r"docs/|(README|CHANGELOG|SECURITY|CONTRIBUTING|CODE_OF_CONDUCT|GOVERNANCE)\.md$|"
    r"crates/erpc-(core|secret|auth|api|wallet|x402|ai|skills|worker|worker-agent)/|"
    r"crates/erpc/locales/|crates/erpc/src/(account|ai|cli|federation|gpu|rpc|runner|storage|worker)/|"
    r"crates/erpc/src/main\.rs$)"
)
ansible_skipped_files = [f for f in tracked if ANSIBLE_ALLOW.search(f)]
bad_py = [f for f in ansible_skipped_files if f.endswith(".py")]
ok(not bad_py, f"live tree: no .py file sits inside ansible's skip-allowlist ({bad_py})")
bad_callers = []
for f in ansible_skipped_files:
    if f.endswith(".rs"):
        txt = open(os.path.join(root, f), errors="replace").read()
        if "ERPC_REQUIRE_PINNED_ANSIBLE" in txt or "ERPC_TEST_ANSIBLE_PYTHON" in txt or re.search(r'tests/[A-Za-z0-9_/-]+\.py"', txt):
            bad_callers.append(f)
ok(not bad_callers, f"live tree: no .rs file in ansible's skip-allowlist invokes Python/Ansible harnesses ({bad_callers})")

TEMPLATES_ALLOW = re.compile(
    r"^(maintenance/|installer/|\.github/actions/(federation|maintenance)/|\.claude/|"
    r"docs/|(README|CHANGELOG|SECURITY|CONTRIBUTING|CODE_OF_CONDUCT|GOVERNANCE)\.md$|"
    r"crates/erpc-(chain|chain-[a-z0-9-]+|ops|ssh|ai|skills|api|wallet|x402|worker-agent)/|"
    r"crates/erpc/src/(account|ai|chains|federation|gpu|node|rpc|runner|storage)/)"
)
worker_cargo = open(os.path.join(root, "crates/erpc-worker/Cargo.toml")).read()
worker_deps = [
    m.group(1)
    for m in re.finditer(r"^\s*(erpc-[a-z0-9-]+)\s*(?:\.workspace\s*=|=)", worker_cargo, re.M)
]
leaked_deps = [d for d in worker_deps if TEMPLATES_ALLOW.search(f"crates/{d}/src/lib.rs")]
ok(not leaked_deps, f"live tree: erpc-worker internal dependencies {worker_deps} are never skipped by templates ({leaked_deps})")

print()
print(f"{passed} passed, {len(failures)} failed")
sys.exit(1 if failures else 0)
PY
