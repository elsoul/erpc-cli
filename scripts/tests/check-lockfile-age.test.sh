#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Offline regression check for scripts/check-lockfile-age.py, the gate that
# refuses a crates.io release younger than 14 days in Cargo.lock. It runs
# the script on real git repos with a file:// stand-in for the crates.io
# API and a fixed "now", and checks:
#
#   - a new crate, or a new version of one already locked, younger than 14
#     days fails, and an old one passes; exactly 14 days passes; an exact
#     (name, version) in EXCEPTIONS passes with a dated reason while still
#     requiring a valid crates.io API answer and refusing other versions;
#   - packages already in the base, removed packages, and git or path
#     packages are not looked up; an unknown registry fails;
#   - a lockfile outside the layout cargo writes fails, with and without
#     tomllib (another quoting, a trailing comment, a spaced header, a
#     quoted key, an escape, a checksum with no source), and so does a
#     lockfile that is a symlink; a path with non-ASCII bytes is checked;
#   - --from-event picks the right base for pull_request, merge_group and
#     push, and refuses a missing, short, zero or non-hex base;
#   - a missing API answer, a missing created_at, or a bad revision fails;
#   - names and versions are URL-encoded (versions carry `+spec-...`);
#   - the `lockfile-age` job in ci.yml runs on every event with read-only
#     permissions and is not gated on the `changes` job.
#
# The current script must pass, and each weakened copy below must fail.
# Needs git and python3.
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
import os
import re
import subprocess
import sys

# Loading the script as a module must not leave scripts/__pycache__ behind.
sys.dont_write_bytecode = True

root, work = sys.argv[1], sys.argv[2]
SCRIPT = os.path.join(root, "scripts/check-lockfile-age.py")
CI = os.path.join(root, ".github/workflows/ci.yml")
CRATES = "registry+https://github.com/rust-lang/crates.io-index"
NOW = "2026-12-05T12:00:00Z"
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


# --- the stand-in API: <api>/crates/<name>/<version> ---
api = os.path.join(work, "api")
PUBLISHED = {
    ("old", "1.0.0"): "2026-10-01T00:00:00.123456Z",
    ("old", "1.1.0"): "2026-10-02T00:00:00Z",
    ("young", "0.1.0+spec-1.1.0"): "2026-11-25T01:44:12.895367Z",
    ("edge", "2.0.0"): "2026-11-21T12:00:00Z",       # exactly 14 days
    ("edge", "2.0.1"): "2026-11-21T12:00:01Z",       # one second short
    ("bumped", "1.0.0"): "2026-01-01T00:00:00Z",
    ("bumped", "1.0.1"): "2026-12-01T00:00:00Z",
    ("ecdsa", "0.17.1"): "2026-12-04T20:37:03.573938Z",
    ("ecdsa", "0.17.2"): "2026-12-04T21:00:00Z",
}
for (name, version), when in PUBLISHED.items():
    d = os.path.join(api, "crates", name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, version), "w") as f:
        f.write('{"version":{"num":"%s","created_at":"%s"}}' % (version, when))
os.makedirs(os.path.join(api, "crates", "nodate"), exist_ok=True)
with open(os.path.join(api, "crates", "nodate", "1.0.0"), "w") as f:
    f.write('{"version":{"num":"1.0.0"}}')


def pkg(name, version, source=CRATES):
    lines = ["[[package]]", f'name = "{name}"', f'version = "{version}"']
    if source:
        lines.append(f'source = "{source}"')
    if source and not source.startswith("git+"):
        lines.append('checksum = "00"')
    return "\n".join(lines) + "\n"


def lock(*pkgs):
    return "version = 4\n\n" + "\n".join(pkgs)


BASE = lock(pkg("ws", "0.1.0", source=None), pkg("old", "1.0.0"), pkg("bumped", "1.0.0"))
counter = [0]


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True, capture_output=True, text=True,
    ).stdout


def repo_with(head, base=BASE, path="Cargo.lock", symlink=False):
    """A repo whose HEAD^1 has `base` at path (None: absent) and HEAD `head`."""
    counter[0] += 1
    repo = os.path.join(work, f"r{counter[0]}")
    os.makedirs(repo)
    git(repo, "init", "-q", "-b", "main")
    full = os.path.join(repo, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(os.path.join(repo, "README"), "w") as f:
        f.write("x\n")
    if base is not None:
        with open(full, "w") as f:
            f.write(base)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    if head is None:
        os.remove(full)
    elif symlink:
        os.remove(full)
        with open(os.path.join(repo, "deps.lock"), "w") as f:
            f.write(head)
        os.symlink("deps.lock", full)
    else:
        with open(full, "w") as f:
            f.write(head)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "head")
    return repo


def run(repo, script=SCRIPT, base="HEAD^1", api_dir=api):
    env = dict(os.environ, CRATES_API="file://" + api_dir, LOCKFILE_AGE_NOW=NOW, LOCKFILE_AGE_PAUSE="0")
    r = subprocess.run([sys.executable, script, base], cwd=repo, env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


CASES = []


def case(what, head, expect_ok, base=BASE, path="Cargo.lock", rev="HEAD^1", needle=None):
    CASES.append((what, head, expect_ok, base, path, rev, needle))


case("no lockfile change passes", BASE, True)
case("an old new crate passes", lock(pkg("ws", "0.1.0", None), pkg("old", "1.0.0"), pkg("old", "1.1.0"), pkg("bumped", "1.0.0")), True)
case("a young new crate fails", BASE + "\n" + pkg("young", "0.1.0+spec-1.1.0"), False, needle="young 0.1.0+spec-1.1.0")
case("a young version of a locked crate fails",
     lock(pkg("ws", "0.1.0", None), pkg("old", "1.0.0"), pkg("bumped", "1.0.1")), False, needle="bumped 1.0.1")
case("a second, young version beside the locked one fails",
     BASE + "\n" + pkg("bumped", "1.0.1"), False, needle="bumped 1.0.1")
case("exactly 14 days passes", BASE + "\n" + pkg("edge", "2.0.0"), True)
case("one second short of 14 days fails", BASE + "\n" + pkg("edge", "2.0.1"), False, needle="edge 2.0.1")
case("an audited exception passes and prints its reason",
     BASE + "\n" + pkg("ecdsa", "0.17.1"), True, needle="EXCEPT  Cargo.lock: ecdsa 0.17.1")
case("another young version of an excepted crate still fails",
     BASE + "\n" + pkg("ecdsa", "0.17.2"), False, needle="ecdsa 0.17.2")
case("a removed crate is not looked up", lock(pkg("ws", "0.1.0", None), pkg("old", "1.0.0")), True)
case("a git or path package is not looked up",
     BASE + "\n" + pkg("gitdep", "9.9.9", "git+https://github.com/rust-lang/cargo?rev=1#1") + "\n" + pkg("member", "9.9.9", None), True)
case("the sparse index counts as crates.io", BASE + "\n" + pkg("young", "0.1.0+spec-1.1.0", "sparse+https://index.crates.io/"), False)
case("an unknown registry fails", BASE + "\n" + pkg("old", "1.1.0", "registry+https://index.crates.io/other"), False)
case("a crate the API does not know fails", BASE + "\n" + pkg("missing", "1.0.0"), False)
case("an answer without created_at fails", BASE + "\n" + pkg("nodate", "1.0.0"), False)
case("a lockfile new at HEAD checks every crate", lock(pkg("old", "1.0.0"), pkg("young", "0.1.0+spec-1.1.0")), False, base=None)
case("a nested Cargo.lock is checked", BASE + "\n" + pkg("young", "0.1.0+spec-1.1.0"), False, path="templates/x/Cargo.lock")
case("a deleted lockfile passes", None, True)
case("a bad base revision fails", BASE, False, rev="no-such-rev")
case("a non-ASCII directory's lockfile is checked", BASE + "\n" + pkg("young", "0.1.0+spec-1.1.0"), False, path="d\u00e9/Cargo.lock")
YOUNG = pkg("young", "0.1.0+spec-1.1.0")
BAD_LAYOUTS = {
    "single-quoted source": YOUNG.replace('source = "registry+', "source = 'registry+").replace('crates.io-index"', "crates.io-index'"),
    "trailing comment": YOUNG.replace('crates.io-index"', 'crates.io-index" # x'),
    "spaced header": YOUNG.replace("[[package]]", "[[ package ]]"),
    "quoted key": YOUNG.replace('source = ', '"source" = '),
    "escape in a string": YOUNG.replace('crates.io-index"', 'crates.io-inde\\u0078"'),
    "checksum with no source": pkg("young", "0.1.0+spec-1.1.0", None) + 'checksum = "00"\n',
    "dependencies on one line": YOUNG + 'dependencies = []\n',
}
for label, block in BAD_LAYOUTS.items():
    case(f"a lockfile with a {label} fails", BASE + "\n" + block, False, needle="cannot check")


def run_cases(script):
    """The names of the cases this script gets wrong."""
    wrong = []
    for what, head, expect_ok, base, path, rev, needle in CASES:
        code, out = run(repo_with(head, base=base, path=path), script=script, base=rev)
        good = (code == 0) == expect_ok and (needle is None or needle in out)
        if not good:
            wrong.append((what, code, out))
    return wrong


wrong = run_cases(SCRIPT)
for what, *_ in CASES:
    ok(what not in [w[0] for w in wrong], what)
for what, code, out in wrong:
    print(f"--- {what} (exit {code}):\n{out}")

# --- a symlinked lockfile ---
code, out = run(repo_with(BASE + "\n" + YOUNG, symlink=True))
ok(code != 0 and "not a regular file" in out, "a Cargo.lock that is a symlink fails")

# --- the line reader alone (as on Python without tomllib) ---
spec0 = importlib.util.spec_from_file_location("lockage0", SCRIPT)
mod0 = importlib.util.module_from_spec(spec0)
spec0.loader.exec_module(mod0)
mod0.tomllib = None
ok(mod0.parse_lock(BASE) == {("old", "1.0.0"), ("bumped", "1.0.0")}, "without tomllib, the line reader reads a good lockfile")
with open(os.path.join(root, "Cargo.lock")) as f:
    real = f.read()
try:
    n = len(mod0.parse_lock(real))
except mod0.CheckError as error:
    n = str(error)
ok(isinstance(n, int) and n > 100, f"without tomllib, this repository's Cargo.lock reads ({n})")
for label, block in BAD_LAYOUTS.items():
    try:
        mod0.parse_lock(BASE + "\n" + block)
        refused = False
    except mod0.CheckError:
        refused = True
    ok(refused, f"without tomllib, a {label} is refused")

# --- --from-event picks the base ---
def linear_repo(lock_at_head):
    """main: A (BASE) then H (lock_at_head). Returns (repo, A, H)."""
    repo = repo_with(lock_at_head)
    return repo, git(repo, "rev-parse", "HEAD^1").strip(), git(repo, "rev-parse", "HEAD").strip()


def from_event(repo, **env):
    full = dict(os.environ, CRATES_API="file://" + api, LOCKFILE_AGE_NOW=NOW, LOCKFILE_AGE_PAUSE="0")
    for k in ("EVENT", "MERGE_GROUP_BASE", "PUSH_BEFORE"):
        full.pop(k, None)
    full.update(env)
    r = subprocess.run([sys.executable, SCRIPT, "--from-event"], cwd=repo, env=full, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


# A pull request's test merge commit: first parent main (M), second the PR (P).
counter[0] += 1
pr = os.path.join(work, f"r{counter[0]}")
os.makedirs(pr)
git(pr, "init", "-q", "-b", "main")
with open(os.path.join(pr, "Cargo.lock"), "w") as f:
    f.write(BASE)
git(pr, "add", "-A"); git(pr, "commit", "-q", "-m", "A")
git(pr, "checkout", "-q", "-b", "pr")
with open(os.path.join(pr, "Cargo.lock"), "w") as f:
    f.write(BASE + "\n" + YOUNG)
git(pr, "commit", "-q", "-am", "P")
git(pr, "checkout", "-q", "main")
with open(os.path.join(pr, "README"), "w") as f:
    f.write("m\n")
git(pr, "add", "-A"); git(pr, "commit", "-q", "-m", "M")
main_tip = git(pr, "rev-parse", "HEAD").strip()
git(pr, "merge", "-q", "--no-ff", "-m", "merge", "pr")
code, out = from_event(pr, EVENT="pull_request")
ok(code != 0 and "young 0.1.0" in out and f"comparing {main_tip}" in out,
   "pull_request: the base is the merge commit's first parent")
git(pr, "checkout", "-q", "pr")
code, out = from_event(pr, EVENT="pull_request")
ok(code != 0 and "two-parent" in out, "pull_request: a single-parent HEAD fails")

repo, a, h = linear_repo(BASE + "\n" + YOUNG)
for event, var in (("merge_group", "MERGE_GROUP_BASE"), ("push", "PUSH_BEFORE")):
    code, out = from_event(repo, EVENT=event, **{var: a})
    ok(code != 0 and "young 0.1.0" in out and f"comparing {a}" in out, f"{event}: the base is {var}")
    code, out = from_event(repo, EVENT=event, **{var: h})
    ok(code == 0 and f"comparing {h}" in out, f"{event}: {var} at HEAD finds nothing new")
    for bad in ("", "0" * 40, a[:12], a.upper(), a[:39] + "g"):
        code, out = from_event(repo, EVENT=event, **{var: bad})
        ok(code != 0 and "no usable base" in out, f"{event}: {var}={bad!r} fails")
code, out = from_event(repo, EVENT="workflow_dispatch", MERGE_GROUP_BASE=a, PUSH_BEFORE=a)
ok(code != 0 and "unexpected event" in out, "another event fails")
code, out = from_event(repo, EVENT="push", MERGE_GROUP_BASE=a)
ok(code != 0, "push does not read MERGE_GROUP_BASE")

# --- URL encoding: the version's `+` must reach the API as %2B ---
spec = importlib.util.spec_from_file_location("lockage", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
seen = []


class Answer:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return b'{"version":{"created_at":"2026-01-01T00:00:00Z"}}'


def fake_urlopen(request, timeout=None):
    seen.append((request.full_url, request.get_header("User-agent")))
    return Answer()


mod.urllib.request.urlopen = fake_urlopen
mod.fetch_created_at("https://crates.io/api/v1", "toml_edit", "0.25.21+spec-1.1.0")
ok(seen and seen[0][0] == "https://crates.io/api/v1/crates/toml_edit/0.25.21%2Bspec-1.1.0",
   "the version is URL-encoded")
ok(seen and seen[0][1] and "@" not in seen[0][1], "requests carry a User-Agent with no address in it")

# --- EXCEPTIONS validation and API fail-closed checks ---
no_ecdsa_api = os.path.join(work, "api-no-ecdsa")
os.makedirs(os.path.join(no_ecdsa_api, "crates"), exist_ok=True)
code_missing_exc, out_missing_exc = run(repo_with(BASE + "\n" + pkg("ecdsa", "0.17.1")), api_dir=no_ecdsa_api)
ok(code_missing_exc != 0 and "cannot check" in out_missing_exc,
   "an excepted package missing from the API still fails closed")
for bad_label, bad_exc in [
    ("undated reason", {("ecdsa", "0.17.1"): "yanked upstream"}),
    ("empty reason", {("ecdsa", "0.17.1"): "2026-12-10:   "}),
    ("bad key", {("ecdsa",): "2026-12-10: reason"}),
]:
    try:
        mod0.validate_exceptions(bad_exc)
        rejected = False
    except mod0.CheckError:
        rejected = True
    ok(rejected, f"EXCEPTIONS with {bad_label} is refused")

# --- weakened copies must fail ---
with open(SCRIPT) as f:
    source = f.read()
MUTANTS = {
    "13-day floor": ("MIN_DAYS = 14", "MIN_DAYS = 13"),
    "keyed by name only": ('return (fields["name"], fields["version"])', 'return (fields["name"], "")'),
    "unknown registries skipped": ("    if source not in CRATES_IO_SOURCES:\n        raise",
                                   "    if source not in CRATES_IO_SOURCES:\n        return None\n        raise"),
    "API errors ignored": ("        raise CheckError(f\"{name} {version}: {url}: {error}\")",
                           "        return datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc)"),
    "only the root lockfile": ('p == "Cargo.lock" or p.endswith("/Cargo.lock")', 'p == "Cargo.lock"'),
    "unknown lines skipped": ('        raise CheckError(f"line {number}: not in cargo\'s lockfile layout: {line!r}")\n    if in_deps',
                              '        continue\n    if in_deps'),
    "a checksum without source allowed": ('        if "checksum" in fields:\n            raise', '        if False:\n            raise'),
    "quoted paths": ('git("diff", "-z", ', 'git("diff", '),
    "exception matches any version of crate": ("exceptions.get((name, version))", 'next((v for (k, v) in exceptions.items() if k[0] == name), None)'),
}
for label, (old, new) in MUTANTS.items():
    if old not in source:
        ok(False, f"mutant '{label}': its pattern is no longer in the script")
        continue
    path = os.path.join(work, f"mutant-{label.replace(' ', '-')}.py")
    with open(path, "w") as f:
        f.write(source.replace(old, new, 1))
    ok(run_cases(path), f"mutant '{label}' fails")

# --- the ci.yml job ---
with open(CI) as f:
    ci = f.read()
m = re.search(r"^  lockfile-age:\n((?:    .*\n|\s*\n)+)", ci, flags=re.M)
ok(m is not None, "ci.yml has a lockfile-age job")
job = m.group(1) if m else ""
ok("needs: changes" not in job and "needs.changes" not in job, "lockfile-age is not gated on the changes job")
ok(re.search(r"^    runs-on: ubuntu-latest$", job, flags=re.M) is not None, "lockfile-age runs on ubuntu-latest")
ok(re.search(r"^    permissions:\n      contents: read\n(?!      )", job, flags=re.M) is not None,
   "lockfile-age has only contents: read")
ok("persist-credentials: false" in job, "lockfile-age checks out without persisted credentials")
ok("secrets." not in job, "lockfile-age reads no secrets")
ok("run: python3 scripts/check-lockfile-age.py --from-event" in job, "lockfile-age runs the script with --from-event")
ok(re.search(r"^    if:", job, flags=re.M) is None, "lockfile-age has no job-level condition")

print(f"\n{passed} passed, {len(failures)} failed")
sys.exit(1 if failures else 0)
PY
