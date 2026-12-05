#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Prints `false` when this CI run may skip the Rust jobs, `true` otherwise.
# The `changes` job in .github/workflows/ci.yml runs it; ci-result.py and
# scripts/tests/ci-result.test.sh hold the rest of the contract.
#
# It answers `false` only for a pull request into the default branch whose
# every changed path is under maintenance/ (the Node.js maintenance agent,
# tested by the `maintenance` job, which always runs). The paths come from
# the commit being tested: for a pull request, actions/checkout gives the
# test merge commit, whose first parent is the base branch, so
# `git diff HEAD^1 HEAD` is exactly what the pull request changes there.
# --no-renames lists a rename as a deletion and an addition, so a file moved
# out of a Rust path counts as a Rust change.
#
# Anything it cannot establish answers `true`: another event, another base
# branch (a pull request retargeted to the default branch later is not
# rerun), a HEAD that is not a two-parent merge, a git error, or an empty
# list.
#
# Environment: EVENT (github.event_name), BASE_REF (the pull request's base
# branch) and DEFAULT_BRANCH (the repository's default branch).
set -uo pipefail

decide() {
  [ "${EVENT:-}" = pull_request ] || return 1
  [ -n "${DEFAULT_BRANCH:-}" ] && [ "${BASE_REF:-}" = "$DEFAULT_BRANCH" ] || return 1
  local parents paths outside
  parents=$(git rev-list --parents -n 1 HEAD) || return 1
  # The commit and exactly two parents.
  set -- $parents
  [ "$#" -eq 3 ] || return 1
  paths=$(git diff --no-renames --name-only HEAD^1 HEAD) || return 1
  [ -n "$paths" ] || return 1
  outside=$(printf '%s\n' "$paths" | awk '!/^maintenance\// { n++ } END { print n + 0 }') || return 1
  [ "$outside" = 0 ]
}

if decide; then
  echo false
else
  echo true
fi
