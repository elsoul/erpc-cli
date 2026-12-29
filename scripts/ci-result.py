# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
"""The verdict of the `ci result` job in .github/workflows/ci.yml.

main's ruleset is to require that one check. It reads the `needs` context
(NEEDS, as JSON) and the `changes` job's scope answers (`RUST`, `ANSIBLE`,
`TEMPLATES`). It passes only when every needed job succeeded, or belongs to a
scoped group in `SCOPED_JOBS` whose corresponding `changes` output answered
exactly `false` and was skipped. Anything else fails it: a failed, cancelled
or otherwise skipped job, an always-required job that skipped, a `changes` job
that did not succeed, or a context that does not list every job in `EXPECTED`.

scripts/tests/ci-result.test.sh checks that `SCOPED_JOBS`, `RUST_JOBS` and
`EXPECTED` match ci.yml: each scoped job gated on its exact `changes` output,
and `EXPECTED` every job the `result` job needs.
"""

import json
import os
import sys

SCOPED_JOBS = {
    "rust": {
        "fmt",
        "clippy",
        "test",
        "worker-agents",
        "deny",
        "audit",
        "dist-plan",
    },
    "ansible": {
        "ansible",
    },
    "templates": {
        "template",
        "template-hello",
    },
}

RUST_JOBS = SCOPED_JOBS["rust"] | SCOPED_JOBS["ansible"] | SCOPED_JOBS["templates"]

ALWAYS_JOBS = {
    "changes",
    "maintenance",
    "federation-action",
    "reuse",
    "secrets",
    "gates-bash32",
    "lockfile-age",
    "zizmor",
}

EXPECTED = RUST_JOBS | ALWAYS_JOBS

JOB_SCOPE = {
    job: scope
    for scope, jobs in SCOPED_JOBS.items()
    for job in jobs
}


def verdict(needs, rust, ansible="true", templates="true"):
    """The jobs that did not pass, as a sorted list; empty means pass."""
    scopes = {
        "rust": rust,
        "ansible": ansible,
        "templates": templates,
    }
    bad = sorted(EXPECTED - set(needs))
    for job, need in sorted(needs.items()):
        result = need.get("result") if isinstance(need, dict) else None
        if result == "success":
            continue
        scope = JOB_SCOPE.get(job)
        if result == "skipped" and scope is not None and scopes.get(scope) == "false":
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
    bad = verdict(
        needs,
        os.environ.get("RUST", ""),
        os.environ.get("ANSIBLE", ""),
        os.environ.get("TEMPLATES", ""),
    )
    if bad:
        sys.exit("not passed: " + ", ".join(bad))
    print("ci result: pass")


if __name__ == "__main__":
    main()
