#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Run by action.yml. Does nothing where unzip is on PATH; otherwise puts the
# `unzip` next to this script, which runs 7z, in a directory under
# RUNNER_TEMP and adds that directory to GITHUB_PATH, so the steps after it
# find it. Fails when neither unzip nor 7z is on PATH.
set -euo pipefail

if found=$(type -P unzip); then
  echo "unzip is on PATH ($found); nothing to provide"
  exit 0
fi
if ! sevenzip=$(type -P 7z); then
  echo "::error::neither unzip nor 7z is on PATH, so install-action cannot extract a .zip release"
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
echo "no unzip on PATH: $entry/unzip runs $sevenzip for the steps after this one"
