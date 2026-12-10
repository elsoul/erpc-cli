# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
"""Refuse a crates.io release younger than 14 days in a Cargo.lock.

    python3 scripts/check-lockfile-age.py BASE_REV [HEAD_REV]
    python3 scripts/check-lockfile-age.py --from-event

CONTRIBUTING.md: a release must be public on crates.io for at least 14 days
before it enters Cargo.lock. Dependabot's cooldown covers only the version
it targets; the lockfile it writes can still resolve fresh transitive
releases (on 2026-12-05 a toml_edit bump brought in two 10-day-old crates).
This gate checks what the lockfile actually holds.

For every tracked Cargo.lock that differs between BASE_REV and HEAD_REV
(default HEAD), it lists the (name, version) pairs from the crates.io
registry that HEAD_REV has and BASE_REV does not: a new crate, or a new
version of one already there. Each is looked up on the crates.io API and
must have been published at least MIN_DAYS (14) days before now, unless
EXCEPTIONS carries an explicit YYYY-MM-DD dated reason for that exact
(name, version) pair (for example, when every older compatible release on
crates.io was yanked). Excepted packages are still looked up on the API so
a missing or unreadable answer fails closed. Removed
packages, packages with no source (workspace and path members) and git
packages are not checked; cargo-deny refuses git and unknown-registry
sources. A lockfile missing at BASE_REV counts every crates.io package in
it as new.

It fails closed. A lockfile must be in the exact layout cargo writes: any
line outside that grammar (another quoting, a trailing comment, a spaced
table header, a quoted key, an escape), a duplicate key, a checksum with
no source, an unknown source or a lockfile that is a symlink fails the
check, because cargo would read such a file and this parser might not.
Where tomllib exists (Python 3.11+, as on the CI runner) the file is also
parsed as TOML and the two readings must agree. An unreadable revision,
an API answer without a usable `created_at`, or a network error fails too.
With no new packages it makes no requests.

--from-event picks BASE_REV for the `lockfile-age` job in
.github/workflows/ci.yml from EVENT (github.event_name): for pull_request
the first parent of the test merge commit HEAD (which must have exactly
two), for merge_group MERGE_GROUP_BASE (merge_group.base_sha), for push
PUSH_BEFORE (event.before). It must be a full hex SHA and not all zeros;
when the checkout lacks it, it is fetched from origin.

scripts/tests/check-lockfile-age.test.sh checks all of this offline.
Environment, for that test: CRATES_API (the API base, default
https://crates.io/api/v1; a file:// base reads <base>/crates/<name>/<version>),
LOCKFILE_AGE_NOW (an ISO-8601 time to use as now) and LOCKFILE_AGE_PAUSE
(seconds between requests, default 1, per the crates.io crawler policy).
"""

import datetime
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import tomllib
except ImportError:  # Python < 3.11 (macOS's /usr/bin/python3)
    tomllib = None

MIN_DAYS = 14
RE_REASON = re.compile(r"\d{4}-\d{2}-\d{2}: \S.*")
# Dated exceptions to MIN_DAYS where no older compatible release exists on
# crates.io (for example, every older compatible release was yanked). Each
# package is still looked up on the crates.io API so a missing or unreadable
# answer fails closed, and its dated reason must match RE_REASON.
EXCEPTIONS = {
    ("ecdsa", "0.17.1"): (
        "2026-12-10: ecdsa 0.17.0, the only older 0.17 release required by "
        "k256 0.14.0, was yanked on crates.io on 2026-12-09"
    ),
}
CRATES_IO_SOURCES = {
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
}
DEFAULT_API = "https://crates.io/api/v1"
USER_AGENT = "erpc-cli-lockfile-age-check (+https://github.com/elsoul/erpc-cli)"

# The layout cargo writes. A string holds no quote and no backslash.
STR = r'"[^"\\]*"'
RE_COMMENT = re.compile(r"#.*")
RE_LOCK_VERSION = re.compile(r"version = \d+")
RE_HEADER = re.compile(r"\[\[package\]\]|\[metadata\]|\[\[patch\.unused\]\]")
RE_FIELD = re.compile(r'(name|version|source|checksum|replace) = "([^"\\]*)"')
RE_DEPS_OPEN = re.compile(r"dependencies = \[")
RE_DEPS_ITEM = re.compile(r" " + STR + ",")
RE_DEPS_CLOSE = re.compile(r"\]")
RE_METADATA = re.compile(STR + " = " + STR)


class CheckError(Exception):
    """Anything that stops the check from establishing an answer."""


def _package(fields, where):
    """(name, version) of a block from crates.io, or None; raises on doubt."""
    if "name" not in fields or "version" not in fields:
        raise CheckError(f"{where}: a [[package]] without a name and version")
    source = fields.get("source")
    if source is None:
        if "checksum" in fields:
            raise CheckError(f"{where}: {fields['name']} has a checksum but no source")
        return None
    if source.startswith("git+"):
        return None
    if source not in CRATES_IO_SOURCES:
        raise CheckError(f"{where}: {fields['name']} {fields['version']}: unknown source {source}")
    return (fields["name"], fields["version"])


def parse_lock_lines(text):
    """The crates.io (name, version) set, read line by line in cargo's grammar."""
    packages = set()
    section = None  # None (top), "package", "metadata", "patch"
    fields = None
    in_deps = False
    start = 0

    def close():
        if section == "package":
            pkg = _package(fields, f"line {start}")
            if pkg:
                packages.add(pkg)

    for number, line in enumerate(text.split("\n"), 1):
        if in_deps:
            if RE_DEPS_ITEM.fullmatch(line):
                continue
            if RE_DEPS_CLOSE.fullmatch(line):
                in_deps = False
                continue
            raise CheckError(f"line {number}: not in cargo's lockfile layout: {line!r}")
        if line == "" or (section is None and RE_COMMENT.fullmatch(line)):
            continue
        if RE_HEADER.fullmatch(line):
            close()
            section = {"[[package]]": "package", "[metadata]": "metadata"}.get(line, "patch")
            fields, start = {}, number
            continue
        if section is None and RE_LOCK_VERSION.fullmatch(line):
            continue
        if section in ("package", "patch"):
            m = RE_FIELD.fullmatch(line)
            if m:
                if m.group(1) in fields:
                    raise CheckError(f"line {number}: duplicate {m.group(1)}")
                fields[m.group(1)] = m.group(2)
                continue
            if section == "package" and RE_DEPS_OPEN.fullmatch(line):
                if "dependencies" in fields:
                    raise CheckError(f"line {number}: duplicate dependencies")
                fields["dependencies"] = ""
                in_deps = True
                continue
        if section == "metadata" and RE_METADATA.fullmatch(line):
            continue
        raise CheckError(f"line {number}: not in cargo's lockfile layout: {line!r}")
    if in_deps:
        raise CheckError("unterminated dependencies list")
    close()
    return packages


def parse_lock_toml(text):
    """The same set read by a real TOML parser, or None without tomllib."""
    if tomllib is None:
        return None
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise CheckError(f"not TOML: {error}")
    packages = set()
    for i, entry in enumerate(doc.get("package", [])):
        if not isinstance(entry, dict):
            raise CheckError("a [[package]] that is not a table")
        fields = {k: v for k, v in entry.items() if k != "dependencies"}
        if not all(isinstance(v, str) for v in fields.values()):
            raise CheckError(f"package {i}: a field that is not a string")
        pkg = _package(fields, f"package {i}")
        if pkg:
            packages.add(pkg)
    return packages


def parse_lock(text):
    """The set of (name, version) from crates.io in a Cargo.lock's text."""
    lines = parse_lock_lines(text)
    toml = parse_lock_toml(text)
    if toml is not None and toml != lines:
        raise CheckError("the TOML and line readings of the lockfile disagree")
    return lines


def new_packages(base_text, head_text):
    """The sorted crates.io packages in head that base lacks."""
    base = parse_lock(base_text) if base_text is not None else set()
    head = parse_lock(head_text) if head_text is not None else set()
    return sorted(head - base)


def parse_time(value):
    """A UTC datetime from crates.io's created_at (Z, optional fraction)."""
    m = re.fullmatch(
        r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]00:?00)",
        value or "",
    )
    if not m:
        raise CheckError(f"unreadable time {value!r}")
    parts = [int(x) for x in m.groups()[:6]]
    return datetime.datetime(*parts, tzinfo=datetime.timezone.utc)


def too_young(published, now, min_days=MIN_DAYS):
    """True when published is less than min_days before now."""
    return now - published < datetime.timedelta(days=min_days)


def fetch_created_at(api, name, version):
    url = "{}/crates/{}/{}".format(
        api.rstrip("/"),
        urllib.parse.quote(name, safe=""),
        urllib.parse.quote(version, safe=""),
    )
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
    except (urllib.error.URLError, OSError) as error:
        raise CheckError(f"{name} {version}: {url}: {error}")
    try:
        created = json.loads(body)["version"]["created_at"]
    except (ValueError, KeyError, TypeError):
        raise CheckError(f"{name} {version}: no created_at in the answer from {url}")
    return parse_time(created)


def git(*args):
    result = subprocess.run(["git", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise CheckError(f"git {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def file_at(rev, path):
    """The file's text at rev, or None when rev does not have it."""
    listed = git("ls-tree", "-z", rev, "--", path)
    if not listed:
        return None
    mode, kind = listed.split(" ", 2)[:2]
    if kind != "blob" or mode not in ("100644", "100755"):
        raise CheckError(f"{path} at {rev} is not a regular file (mode {mode})")
    return git("show", f"{rev}:{path}")


def changed_locks(base, head):
    out = git("diff", "-z", "--no-renames", "--name-only", base, head, "--")
    paths = [p for p in out.split("\0") if p]
    return sorted(p for p in paths if p == "Cargo.lock" or p.endswith("/Cargo.lock"))


def is_sha(value):
    return bool(re.fullmatch(r"[0-9a-f]{40}", value or "")) and set(value) != {"0"}


def base_from_event(env):
    """The base commit for the CI event in env; see the module docstring."""
    event = env.get("EVENT", "")
    if event == "pull_request":
        parents = git("rev-list", "--parents", "-n", "1", "HEAD").split()
        if len(parents) != 3:
            raise CheckError("HEAD is not a two-parent merge commit")
        return parents[1]
    if event == "merge_group":
        base = env.get("MERGE_GROUP_BASE", "")
    elif event == "push":
        base = env.get("PUSH_BEFORE", "")
    else:
        raise CheckError(f"unexpected event {event!r}")
    if not is_sha(base):
        raise CheckError(f"no usable base commit for {event}: {base!r}")
    if subprocess.run(["git", "cat-file", "-e", f"{base}^{{commit}}"], capture_output=True).returncode != 0:
        git("fetch", "--no-tags", "--depth=1", "origin", base)
    return base


def now_utc():
    override = os.environ.get("LOCKFILE_AGE_NOW")
    if override:
        return parse_time(override)
    return datetime.datetime.now(datetime.timezone.utc)


def validate_exceptions(exceptions):
    if not isinstance(exceptions, dict):
        raise CheckError("EXCEPTIONS is not a dict")
    for key, reason in exceptions.items():
        if (
            not isinstance(key, tuple)
            or len(key) != 2
            or not all(isinstance(part, str) and part for part in key)
        ):
            raise CheckError(f"invalid exception key {key!r}")
        if not isinstance(reason, str) or not RE_REASON.fullmatch(reason):
            raise CheckError(f"exception {key[0]} {key[1]} lacks a YYYY-MM-DD: dated reason")


def check(base, head, api, pause, now, exceptions=EXCEPTIONS):
    """Exit status message, or None on pass. Raises CheckError."""
    validate_exceptions(exceptions)
    git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    git("rev-parse", "--verify", "--quiet", f"{head}^{{commit}}")
    todo = []
    for path in changed_locks(base, head):
        for pkg in new_packages(file_at(base, path), file_at(head, path)):
            todo.append((path, pkg))
    if not todo:
        print("lockfile age: no new crates.io packages")
        return None
    young = []
    for i, (path, (name, version)) in enumerate(todo):
        if i and pause > 0:
            time.sleep(pause)
        published = fetch_created_at(api, name, version)
        age = (now - published).total_seconds() / 86400
        too_new = too_young(published, now)
        reason = exceptions.get((name, version)) if too_new else None
        mark = "EXCEPT" if reason else ("TOO NEW" if too_new else "ok")
        line = f"{mark:7} {path}: {name} {version} published {published:%Y-%m-%d %H:%M}Z ({age:.1f} days)"
        if reason:
            line += f" — {reason}"
        print(line)
        if too_new and not reason:
            young.append(f"{name} {version}")
    if young:
        return (
            f"lockfile age: published less than {MIN_DAYS} days ago: "
            + ", ".join(young)
            + "\nPin an older version (cargo update -p NAME --precise VERSION) until it is old enough."
        )
    print(f"lockfile age: every new package is at least {MIN_DAYS} days old (or carries an audited exception)")
    return None


def main(argv):
    api = os.environ.get("CRATES_API", DEFAULT_API)
    pause = float(os.environ.get("LOCKFILE_AGE_PAUSE", "1"))
    try:
        now = now_utc()
        if argv[1:] == ["--from-event"]:
            base, head = base_from_event(os.environ), "HEAD"
        elif len(argv) in (2, 3) and not argv[1].startswith("-"):
            base = argv[1]
            head = argv[2] if len(argv) == 3 else "HEAD"
        else:
            sys.exit("usage: check-lockfile-age.py BASE_REV [HEAD_REV] | --from-event")
        print(f"lockfile age: comparing {base} .. {head}")
        failure = check(base, head, api, pause, now)
    except CheckError as error:
        sys.exit(f"lockfile age: cannot check: {error}")
    if failure:
        sys.exit(failure)


if __name__ == "__main__":
    main(sys.argv)
