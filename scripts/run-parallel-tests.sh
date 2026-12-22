#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Runs isolated self-test scripts across a fixed worker pool (default 4 workers)
# under the same bash interpreter (`$BASH`) that started this script, printing
# each script's output in deterministic argument order and failing if any fails.
# Compatible with bash 3.2 (macOS /bin/bash).

set -uo pipefail

sh_bin="${BASH:-/bin/bash}"
max_jobs="${PARALLEL_JOBS:-4}"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

count=$#
[ "$count" -gt 0 ] || exit 0

idx=0
for script in "$@"; do
  idx=$((idx + 1))
  printf '%s\n' "$script" >"$scratch/$idx.script"
done

worker() {
  local n=1 script rc
  while [ "$n" -le "$count" ]; do
    if mkdir "$scratch/claim-$n" 2>/dev/null; then
      script="$(cat "$scratch/$n.script")"
      "$sh_bin" "$script" >"$scratch/$n.out" 2>&1
      rc=$?
      printf '%s\n' "$rc" >"$scratch/$n.rc"
    fi
    n=$((n + 1))
  done
}

w=1
pids=""
while [ "$w" -le "$max_jobs" ] && [ "$w" -le "$count" ]; do
  worker &
  pids="$pids $!"
  w=$((w + 1))
done

for pid in $pids; do
  wait "$pid" 2>/dev/null || true
done

failed=0
j=1
while [ "$j" -le "$count" ]; do
  script="$(cat "$scratch/$j.script")"
  rc="$(cat "$scratch/$j.rc" 2>/dev/null || printf '1')"
  printf '=== [%s/%s] %s (exit %s) ===\n' "$j" "$count" "$script" "$rc"
  cat "$scratch/$j.out" 2>/dev/null || true
  if [ "$rc" != "0" ]; then
    failed=1
  fi
  j=$((j + 1))
done

exit "$failed"
