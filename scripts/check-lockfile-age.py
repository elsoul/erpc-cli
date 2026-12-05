# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
"""Refuse a crates.io release younger than 14 days in a Cargo.lock.

    python3 scripts/check-lockfile-age.py BASE_REV [HEAD_REV]

CONTRIBUTING.md: a release must be public on crates.io for at least 14 days
before it enters Cargo.lock. Dependabot's cooldown covers only the version
it targets; the lockfile it writes can still resolve fresh transitive
releases (on 2026-12-05 a toml_edit bump brought in two 10-day-old crates).
This gate checks what the lockfile actually holds.

For every tracked Cargo.lock that differs between BASE_REV and HEAD_REV
(default HEAD), it lists the (name, version) pairs from the crates.io
registry that HEAD_REV has and BASE_REV does not: a new crate, or a new
version of one already there. Each is looked up on the crates.io API and
must have been published at least MIN_DAYS (14) days before now. Removed
packages and packages from git or path sources are not checked; cargo-deny
refuses git and unknown-registry sources. A lockfile missing at BASE_REV
counts every crates.io package in it as new.

It fails closed: an unreadable lockfile or revision, an API answer other
than a usable `created_at`, or a network error fails the check. With no new
packages it makes no requests.

The `lockfile-age` job in .github/workflows/ci.yml runs it with BASE_REV
set to the commit the change applies to. scripts/tests/check-lockfile-age.test.sh
checks it offline. Environment, for that test: CRATES_API (the API base,
default https://crates.io/api/v1; a file:// base reads
<base>/crates/<name>/<version>), LOCKFILE_AGE_NOW (an ISO-8601 time to use
as now) and LOCKFILE_AGE_PAUSE (seconds between requests, default 1, per
the crates.io crawler policy).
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

MIN_DAYS = 14
CRATES_IO_SOURCES = {
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
}
DEFAULT_API = "https://crates.io/api/v1"
USER_AGENT = "erpc-cli-lockfile-age-check (+https://github.com/elsoul/erpc-cli)"


class CheckError(Exception):
    """Anything that stops the check from establishing an answer."""


def parse_lock(text):
    """The set of (name, version) from crates.io in a Cargo.lock's text.

    A line parser, not TOML: macOS's python3 may predate tomllib, and the
    lockfile format is fixed and machine-written. A [[package]] block with
    a name and version but an unknown source raises, rather than being
    skipped, unless it has no source (a path or workspace member) or a git
    one.
    """
    packages = set()
    blocks = re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)
    for block in blocks[1:]:
        # The block ends at the next table header.
        block = re.split(r"^\[", block, maxsplit=1, flags=re.M)[0]
        fields = dict(re.findall(r'^(name|version|source) = "([^"]*)"\s*$', block, flags=re.M))
        if "name" not in fields or "version" not in fields:
            raise CheckError("a [[package]] without a name and version")
        source = fields.get("source")
        if source is None or source.startswith("git+"):
            continue
        if source not in CRATES_IO_SOURCES:
            raise CheckError(f"{fields['name']} {fields['version']}: unknown source {source}")
        packages.add((fields["name"], fields["version"]))
    return packages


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
    listed = git("ls-tree", "--name-only", rev, "--", path).strip()
    if not listed:
        return None
    return git("show", f"{rev}:{path}")


def changed_locks(base, head):
    paths = git("diff", "--no-renames", "--name-only", base, head, "--").splitlines()
    return sorted(p for p in paths if p == "Cargo.lock" or p.endswith("/Cargo.lock"))


def now_utc():
    override = os.environ.get("LOCKFILE_AGE_NOW")
    if override:
        return parse_time(override)
    return datetime.datetime.now(datetime.timezone.utc)


def main(argv):
    if len(argv) not in (2, 3):
        sys.exit("usage: check-lockfile-age.py BASE_REV [HEAD_REV]")
    base = argv[1]
    head = argv[2] if len(argv) == 3 else "HEAD"
    api = os.environ.get("CRATES_API", DEFAULT_API)
    pause = float(os.environ.get("LOCKFILE_AGE_PAUSE", "1"))
    now = now_utc()
    try:
        git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
        git("rev-parse", "--verify", "--quiet", f"{head}^{{commit}}")
        todo = []
        for path in changed_locks(base, head):
            for pkg in new_packages(file_at(base, path), file_at(head, path)):
                todo.append((path, pkg))
        if not todo:
            print("lockfile age: no new crates.io packages")
            return
        young = []
        for i, (path, (name, version)) in enumerate(todo):
            if i and pause > 0:
                time.sleep(pause)
            published = fetch_created_at(api, name, version)
            age = (now - published).total_seconds() / 86400
            mark = "TOO NEW" if too_young(published, now) else "ok"
            print(f"{mark:7} {path}: {name} {version} published {published:%Y-%m-%d %H:%M}Z ({age:.1f} days)")
            if too_young(published, now):
                young.append(f"{name} {version}")
    except CheckError as error:
        sys.exit(f"lockfile age: cannot check: {error}")
    if young:
        sys.exit(
            f"lockfile age: published less than {MIN_DAYS} days ago: "
            + ", ".join(young)
            + "\nPin an older version (cargo update -p NAME --precise VERSION) until it is old enough."
        )
    print(f"lockfile age: every new package is at least {MIN_DAYS} days old")


if __name__ == "__main__":
    main(sys.argv)
