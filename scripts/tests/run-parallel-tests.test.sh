#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Self-test for scripts/run-parallel-tests.sh under bash (including bash 3.2).

set -uo pipefail

export LC_ALL=C

repo_root="$(git rev-parse --show-toplevel)"
runner="$repo_root/scripts/run-parallel-tests.sh"
sh_bin="${BASH:-/bin/bash}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail=0
bad() { echo "FAIL: $*" >&2; fail=1; }

# 1. Empty argument list exits 0.
"$sh_bin" "$runner" >/dev/null 2>&1 || bad "empty invocation failed"

# 2. Runs scripts concurrently and prints output in deterministic argument order.
cat >"$work/slow.sh" <<'EOF'
#!/usr/bin/env bash
sleep 0.2
echo "OUT-1"
EOF
cat >"$work/fast.sh" <<'EOF'
#!/usr/bin/env bash
echo "OUT-2"
EOF
chmod +x "$work/slow.sh" "$work/fast.sh"

out=$("$sh_bin" "$runner" "$work/slow.sh" "$work/fast.sh") || bad "passing scripts exited non-zero"
order=$(printf '%s\n' "$out" | grep '^OUT-' | tr '\n' ' ')
[ "$order" = "OUT-1 OUT-2 " ] || bad "unexpected output order: '$order'"

# 3. Propagates non-zero exit when any child script fails.
cat >"$work/fail.sh" <<'EOF'
#!/usr/bin/env bash
echo "OUT-FAIL"
exit 7
EOF
chmod +x "$work/fail.sh"
if "$sh_bin" "$runner" "$work/fast.sh" "$work/fail.sh" >/dev/null 2>&1; then
  bad "runner succeeded despite a failing child script"
fi

[ "$fail" -eq 0 ] || exit 1
echo "run-parallel-tests: deterministic output order and fail-closed exit verified"
