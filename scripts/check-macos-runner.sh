#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that the elsoul self-hosted macOS runner has what the macOS test
# leg of ci.yml needs and GitHub's macOS image provides, so that a missing
# tool fails here, by name, instead of as a test failure further on.
#
#   scripts/check-macos-runner.sh            # what the tests need
#   scripts/check-macos-runner.sh --rosetta  # also Rosetta 2 (Intel binaries)
#
# Under GitHub Actions it also puts Homebrew's bin directory on PATH for the
# steps after it, as GitHub's image has it. It installs nothing.

set -uo pipefail

rosetta=no
[ "${1:-}" = "--rosetta" ] && rosetta=yes

missing=0
need() { # $1 what is missing, $2 what to do about it
  missing=$((missing + 1))
  echo "::error::self-hosted Mac: $1 ($2)"
}

if [ -d /opt/homebrew/bin ]; then
  PATH="/opt/homebrew/bin:$PATH"
  [ -n "${GITHUB_PATH:-}" ] && echo /opt/homebrew/bin >> "$GITHUB_PATH"
fi

# erpc-chain-bitcoin looks for GnuPG in /usr/bin, /opt/homebrew/bin and
# /usr/local/bin; erpc-chain-avax runs `gpg` from PATH.
for tool in gpg gpgv; do
  found=no
  for dir in /usr/bin /opt/homebrew/bin /usr/local/bin; do
    [ -x "$dir/$tool" ] && found=yes
  done
  [ "$found" = yes ] || need "no $tool in a standard location" "Homebrew gnupg"
done

# The Ed25519 derivation in erpc-chain-solana-native's custody.py needs an
# OpenSSL that loads Ed25519 keys; /usr/bin/openssl is LibreSSL and cannot.
openssl=""
for candidate in /opt/homebrew/opt/openssl@4/bin/openssl /opt/homebrew/opt/openssl@3/bin/openssl; do
  if [ -z "$openssl" ] && [ -x "$candidate" ]; then openssl="$candidate"; fi
done
if [ -z "$openssl" ]; then
  need "no Homebrew OpenSSL (openssl@3 or openssl@4)" "Homebrew openssl@3"
elif ! "$openssl" genpkey -algorithm ed25519 >/dev/null 2>&1; then
  need "$openssl cannot make an Ed25519 key" "reinstall Homebrew openssl@3"
fi

# erpc-chain-tron compiles its native adapter with javac. /usr/bin/javac is a
# stub that fails without an installed JDK.
if ! javac -version >/dev/null 2>&1; then
  need "javac does not run" "install a JDK that /usr/bin/javac or PATH finds"
fi

# erpc's tests clear the environment, and erpc then takes the language of the
# account (defaults read -g AppleLanguages). GitHub's image is in English.
first=$(/usr/bin/defaults read -g AppleLanguages 2>/dev/null | tr -d ' \n"()' | cut -d, -f1)
case "$first" in
  en|en-*) ;;
  *) need "the runner account's first language is '${first:-unset}', not English" \
          "make English the first preferred language of the account the runner runs as" ;;
esac

if [ "$rosetta" = yes ] && ! arch -x86_64 /usr/bin/true 2>/dev/null; then
  need "Rosetta 2 is not installed" "softwareupdate --install-rosetta"
fi

if [ "$missing" -gt 0 ]; then
  echo "self-hosted Mac: $missing prerequisite(s) missing; set CI_MACOS_GITHUB_HOSTED=true to fall back to GitHub-hosted runners meanwhile"
  exit 1
fi
echo "self-hosted Mac: prerequisites present"
