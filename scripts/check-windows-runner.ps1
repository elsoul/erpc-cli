# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that the elsoul self-hosted Windows runner has what the Windows test
# leg of ci.yml needs and GitHub's Windows image provides, so that a missing
# tool fails here, by name, instead of as a test failure further on.
#
#   pwsh scripts/check-windows-runner.ps1
#
# It installs nothing.

$missing = 0
function Need($what, $fix) {
  $script:missing++
  Write-Output "::error::self-hosted Windows: $what ($fix)"
}

# erpc-chain-polygon, erpc-chain-sui and erpc-chain-tron run their offline
# fixtures with `python`, which must be Python 3 (not the Microsoft Store stub).
$py = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $py) {
  Need 'no python on PATH' 'Python 3, installed for all users, on the machine PATH'
} else {
  $major = & $py.Source -c 'import sys; print(sys.version_info[0])' 2>$null
  if ("$major".Trim() -ne '3') { Need "python on PATH is not Python 3: $($py.Source)" 'Python 3 ahead of it on PATH' }
}

# erpc-chain-tron compiles its adapter with javac and runs it with java.
foreach ($tool in 'javac', 'java') {
  if (-not (Get-Command $tool -CommandType Application -ErrorAction SilentlyContinue)) {
    Need "no $tool on PATH" 'a JDK on the machine PATH'
  }
}

if ($missing -gt 0) { exit 1 }
Write-Output 'self-hosted Windows: has what the tests need'
