// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * The RFC 9116 contact file served at /.well-known/security.txt.
 *
 * The mailto Contact and Expires match ELSOUL LABO B.V.'s own security.txt;
 * renew Expires in both places together (a test fails 30 days before it
 * passes). The second Contact and Policy are this project's own: GitHub
 * private vulnerability reporting and SECURITY.md as GitHub shows it.
 */
export const SECURITY_TXT = [
  "Contact: mailto:security@elsoul.nl",
  "Contact: https://github.com/elsoul/erpc-cli/security/advisories/new",
  "Expires: 2027-11-23T00:00:00.000Z",
  "Preferred-Languages: en, ja, nl",
  "Canonical: https://install.erpc.global/.well-known/security.txt",
  "Policy: https://github.com/elsoul/erpc-cli/security/policy",
  "",
].join("\n");
