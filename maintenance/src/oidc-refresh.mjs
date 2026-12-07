#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * Keeps the GitHub OIDC token that Claude Code exchanges through Workload
 * Identity Federation fresh while it runs. Claude Code reads
 * ANTHROPIC_IDENTITY_TOKEN_FILE again at each exchange, and a GitHub OIDC
 * token expires long before a fix can finish, so this writes a new one every
 * few minutes until it is stopped. It prints nothing about the token.
 *
 *   node src/oidc-refresh.mjs &
 */

import { writeIdentityTokenFile } from "./claude.mjs";

const EVERY_MS = 4 * 60 * 1000;

for (;;) {
  try {
    await writeIdentityTokenFile(process.env);
  } catch (error) {
    console.error(`maintenance: could not refresh the OIDC token: ${error.message}`);
  }
  await new Promise((resolve) => setTimeout(resolve, EVERY_MS));
}
