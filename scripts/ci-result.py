# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
"""The verdict of the `ci result` job in .github/workflows/ci.yml.

main's ruleset is to require that one check. It reads the `needs` context
(NEEDS, as JSON) and the `changes` job's answer (RUST). It passes only when
every needed job succeeded, or is one of RUST_JOBS and was skipped because
`changes` answered exactly `false`. Anything else fails it: a failed,
cancelled or otherwise skipped job, a `changes` job that did not succeed,
or a context that does not list every job in EXPECTED.

scripts/tests/ci-result.test.sh checks that RUST_JOBS and EXPECTED match
ci.yml: RUST_JOBS the jobs gated on `changes`, EXPECTED every job the
`result` job needs.
"""

import json
import os
import sys

RUST_JOBS = {
    "fmt",
    "clippy",
    "test",
    "ansible",
    "worker-agents",
    "template",
    "template-hello",
    "deny",
    "audit",
    "dist-plan",
}
EXPECTED = RUST_JOBS | {
    "changes",
    "maintenance",
    "federation-action",
    "reuse",
    "secrets",
    "gates-bash32",
    "lockfile-age",
    "zizmor",
}


def verdict(needs, rust):
    """The jobs that did not pass, as a sorted list; empty means pass."""
    skip_ok = rust == "false"
    bad = sorted(EXPECTED - set(needs))
    for job, need in sorted(needs.items()):
        result = need.get("result") if isinstance(need, dict) else None
        if result == "success":
            continue
        if result == "skipped" and skip_ok and job in RUST_JOBS:
            continue
        bad.append(job)
    return sorted(set(bad))


def main():
    try:
        needs = json.loads(os.environ["NEEDS"])
    except (KeyError, ValueError) as error:
        sys.exit(f"cannot read NEEDS: {error}")
    if not isinstance(needs, dict):
        sys.exit("NEEDS is not an object")
    for job, need in sorted(needs.items()):
        result = need.get("result") if isinstance(need, dict) else need
        print(f"{job}: {result}")
    bad = verdict(needs, os.environ.get("RUST", ""))
    if bad:
        sys.exit("not passed: " + ", ".join(bad))
    print("ci result: pass")


if __name__ == "__main__":
    main()
