#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Run by action.yml. Does nothing where unzip is on PATH; otherwise puts the
# `unzip` next to this script (which uses 7z when present, or Python 3's
# stdlib `zipfile` module otherwise) in a directory under RUNNER_TEMP and adds
# that directory to GITHUB_PATH. Fails when none of unzip, 7z or Python 3 is
# on PATH.
set -euo pipefail

if found=$(type -P unzip); then
  echo "unzip is on PATH ($found); nothing to provide"
  exit 0
fi

backend=""
if sevenzip=$(type -P 7z); then
  backend="7z ($sevenzip)"
elif py=$(type -P python) && "$py" -c 'import sys, zipfile; raise SystemExit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1; then
  backend="python3 zipfile ($py)"
else
  echo "::error::neither unzip, 7z nor Python 3 is on PATH, so install-action cannot extract a .zip release"
  exit 1
fi

here=${BASH_SOURCE[0]%/*}
bin="$RUNNER_TEMP/windows-unzip/bin"
mkdir -p -- "$bin"
cp -- "$here/unzip" "$bin/unzip"
chmod +x "$bin/unzip"
# GITHUB_PATH takes the runner's own path form: a Windows path there.
if type -P cygpath >/dev/null; then
  entry=$(cygpath -w "$bin")
else
  entry=$bin
fi
printf '%s\n' "$entry" >>"$GITHUB_PATH"
echo "no unzip on PATH: $entry/unzip runs $backend for the steps after this one"
