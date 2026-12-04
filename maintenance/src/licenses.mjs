// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * The npm side of the licence gate. deny.toml's [licenses] allow list,
 * which governs the Rust workspace, is read rather than copied, so the two
 * cannot drift apart. A package outside it passes only if it is named in
 * the exceptions with exactly its licence.
 */

/** The `allow = [...]` list of deny.toml's [licenses] table. */
export function allowedLicences(denyToml) {
  const block = denyToml.match(/^\[licenses\][\s\S]*?^allow = \[([\s\S]*?)^\]/m);
  if (!block) throw new Error("deny.toml has no [licenses] allow list");
  return new Set([...block[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]));
}

/**
 * Packages in an npm v3 lockfile whose licence is neither allowed nor an
 * exception, as "name@version: licence".
 *
 * @param {{ packages: Record<string, { version?: string, license?: string }> }} lock
 * @param {Set<string>} allowed
 * @param {Record<string, string>} exceptions package name -> its accepted licence
 */
export function refusedPackages(lock, allowed, exceptions = {}) {
  const refused = [];
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (!path) continue;
    const name = path.replace(/^.*node_modules\//, "");
    const license = entry.license;
    if (license && (allowed.has(license) || exceptions[name] === license)) continue;
    refused.push(`${name}@${entry.version}: ${license ?? "no licence"}`);
  }
  return refused;
}
