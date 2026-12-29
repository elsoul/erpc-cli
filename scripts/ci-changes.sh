#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Prints `false` when a CI scope may skip on this run, `true` otherwise.
# The `changes` job in .github/workflows/ci.yml runs it for each scope;
# scripts/ci-result.py and scripts/tests/ci-result.test.sh hold the rest of
# the contract.
#
#   scripts/ci-changes.sh [--scope <rust|ansible|templates|gate-tests>]
#
# Without `--scope`, answers for `rust`. Any unknown option or scope answers
# `true`.
#
# Every scope answers `false` only for a pull request into the default branch
# whose every changed path falls inside that scope's explicit non-impact
# allowlist. The paths come from the commit being tested: for a pull request,
# actions/checkout gives the test merge commit, whose first parent is the base
# branch, so `git diff HEAD^1 HEAD` is exactly what the pull request changes
# there. `--no-renames` lists a rename as a deletion and an addition, so a
# file moved out of a watched path still triggers that scope.
#
# Merge queue (`merge_group`), push, manual runs, another base branch, a HEAD
# that is not a two-parent merge, a git error, or an empty diff always answer
# `true` for every scope, so the full suite runs before anything lands on the
# default branch.
#
# Scopes:
#   - rust: skips fmt, clippy, test, worker-agents, deny, audit and dist-plan
#     only when every changed path is under maintenance/, installer/,
#     .github/actions/federation/, .github/actions/maintenance/, or .claude/.
#   - ansible: skips the pinned-Ansible play-harness job only when every
#     changed path is in non-node surfaces that carry no Python or Ansible
#     playbooks and call no Ansible test harness (checked against the live
#     tree by scripts/tests/ci-result.test.sh).
#   - templates: skips the rendered worker-template jobs (`template` and
#     `template-hello`) only when every changed path is outside erpc-worker,
#     its internal dependencies, and the CLI's worker/entry modules (checked
#     against erpc-worker's Cargo.toml by scripts/tests/ci-result.test.sh).
#   - gate-tests: skips only the `/bin/bash` 3.2 self-test suite step in
#     `gates-bash32` (the live hygiene, endpoint and chain-import scans on
#     macOS bash 3.2 still run on every pull request, and the full self-test
#     suite always runs on Linux in `secrets` and on macOS in `merge_group`)
#     when every changed path is in crates/, maintenance/ or prose docs and
#     touches no `.sh`, `.py`, endpoint allowlist, pinned node requirements or
#     release-verification doc.
#
# Environment: EVENT (github.event_name), BASE_REF (the pull request's base
# branch) and DEFAULT_BRANCH (the repository's default branch).
set -uo pipefail
export LC_ALL=C

scope="rust"
if [ "$#" -eq 2 ] && [ "$1" = "--scope" ]; then
  scope="$2"
elif [ "$#" -ne 0 ]; then
  echo true
  exit 0
fi

case "$scope" in
  rust|ansible|templates|gate-tests) ;;
  *)
    echo true
    exit 0
    ;;
esac

pr_paths() {
  [ "${EVENT:-}" = pull_request ] || return 1
  [ -n "${DEFAULT_BRANCH:-}" ] && [ "${BASE_REF:-}" = "$DEFAULT_BRANCH" ] || return 1
  local parents
  parents=$(git rev-list --parents -n 1 HEAD) || return 1
  # The commit and exactly two parents.
  set -- $parents
  [ "$#" -eq 3 ] || return 1
  paths=$(git diff --no-renames --name-only HEAD^1 HEAD) || return 1
  [ -n "$paths" ]
}

decide() {
  local paths outside
  pr_paths || return 1
  case "$scope" in
    rust)
      outside=$(printf '%s\n' "$paths" | awk '
        !/^(maintenance\/|installer\/|\.github\/actions\/(federation|maintenance)\/|\.claude\/)/ { n++ }
        END { print n + 0 }
      ') || return 1
      ;;
    ansible)
      outside=$(printf '%s\n' "$paths" | awk '
        !/^(maintenance\/|installer\/|\.github\/actions\/(federation|maintenance)\/|\.claude\/|docs\/|(README|CHANGELOG|SECURITY|CONTRIBUTING|CODE_OF_CONDUCT|GOVERNANCE)\.md$|crates\/erpc-(core|secret|auth|api|wallet|x402|ai|skills|worker|worker-agent)\/|crates\/erpc\/locales\/|crates\/erpc\/src\/(account|ai|cli|federation|gpu|rpc|runner|storage|worker)\/|crates\/erpc\/src\/main\.rs$)/ { n++ }
        END { print n + 0 }
      ') || return 1
      ;;
    templates)
      outside=$(printf '%s\n' "$paths" | awk '
        !/^(maintenance\/|installer\/|\.github\/actions\/(federation|maintenance)\/|\.claude\/|docs\/|(README|CHANGELOG|SECURITY|CONTRIBUTING|CODE_OF_CONDUCT|GOVERNANCE)\.md$|crates\/erpc-(chain|chain-[a-z0-9-]+|ops|ssh|ai|skills|api|wallet|x402|worker-agent)\/|crates\/erpc\/src\/(account|ai|chains|federation|gpu|node|rpc|runner|storage)\/)/ { n++ }
        END { print n + 0 }
      ') || return 1
      ;;
    gate-tests)
      outside=$(printf '%s\n' "$paths" | awk '
        /(\.sh$|\.py$|^crates\/erpc-core\/src\/endpoints\.rs$|^crates\/erpc-ops\/node\/requirements\.txt$|^docs\/(public-hosts|verify-release)\.md$)/ { n++; next }
        !/^(maintenance\/|crates\/|docs\/|(README|CHANGELOG|SECURITY|CONTRIBUTING|CODE_OF_CONDUCT|GOVERNANCE)\.md$)/ { n++ }
        END { print n + 0 }
      ') || return 1
      ;;
  esac
  [ "$outside" = 0 ]
}

if decide; then
  echo false
else
  echo true
fi
