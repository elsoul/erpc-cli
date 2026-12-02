#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Installs the pinned toolchain of rust-toolchain.toml on the elsoul
# self-hosted Mac, with every target and component its CI jobs use, without
# `rustup default` (the machine is shared; rust-toolchain.toml selects the
# toolchain in the checkout).
#
#   scripts/install-macos-toolchain.sh
#
# Two runners share the machine's rustup. rustup does not lock its download
# directory, so two jobs adding the same target at once can fail with
# "could not rename 'downloaded' file". Installing everything here, and
# again after a pause when that happens, leaves the later `rustup target
# add` calls of the jobs with nothing to download.

set -euo pipefail

toolchain=1.98.0
attempt=1
until rustup toolchain install "$toolchain" --profile minimal \
  --component clippy,rustfmt \
  --target aarch64-apple-darwin,x86_64-apple-darwin,aarch64-unknown-linux-musl,x86_64-unknown-linux-musl; do
  if [ "$attempt" -ge 5 ]; then
    echo "::error::rustup could not install $toolchain after $attempt attempts"
    exit 1
  fi
  echo "rustup failed (the other runner on this Mac may be installing the same files); retrying in 20s"
  attempt=$((attempt + 1))
  sleep 20
done
