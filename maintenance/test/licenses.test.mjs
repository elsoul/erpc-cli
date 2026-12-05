// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { allowedLicences, refusedPackages } from "../src/licenses.mjs";

// Each entry is a maintainer's recorded acceptance of a licence outside
// deny.toml's list, for this CI-only tool.
const EXCEPTIONS = {
  // A public-domain dedication (OSI-approved), pulled in by the Anthropic
  // SDK through standardwebhooks. Used only by this CI tool, never shipped.
  "fast-sha256": "Unlicense",
};

const readJson = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const allowed = allowedLicences(readFileSync(new URL("../../deny.toml", import.meta.url), "utf8"));

test("the gate refuses a licence outside the list and passes one inside it", () => {
  const lock = {
    packages: {
      "": {},
      "node_modules/good": { version: "1.0.0", license: "MIT" },
      "node_modules/bad": { version: "2.0.0", license: "GPL-3.0" },
      "node_modules/a/node_modules/none": { version: "3.0.0" },
      "node_modules/excepted": { version: "4.0.0", license: "Unlicense" },
    },
  };
  assert.deepEqual(refusedPackages(lock, new Set(["MIT"]), { excepted: "Unlicense" }), [
    "bad@2.0.0: GPL-3.0",
    "none@3.0.0: no licence",
  ]);
  assert.deepEqual(refusedPackages(lock, new Set(["MIT"]), { excepted: "MIT" }).length, 3, "an exception names the exact licence");
});

test("deny.toml's list is read, not assumed", () => {
  assert.ok(allowed.has("Apache-2.0") && allowed.has("MIT"));
  assert.ok(!allowed.has("GPL-3.0"));
  assert.throws(() => allowedLicences("[bans]\nallow = []\n"), /no \[licenses\]/);
});

test("every locked npm package has an allowed licence", () => {
  assert.deepEqual(refusedPackages(readJson("../package-lock.json"), allowed, EXCEPTIONS), []);
});

test("an exception names a package that is still locked, with its licence", () => {
  const lock = readJson("../package-lock.json");
  for (const [name, license] of Object.entries(EXCEPTIONS)) {
    const entry = lock.packages[`node_modules/${name}`];
    assert.ok(entry, `${name} is no longer locked: remove its exception`);
    assert.equal(entry.license, license);
  }
});

// The fix job's Claude Code is Anthropic's proprietary CLI, run in CI under
// Anthropic's terms and never shipped. Its lockfile may hold that package and
// its platform binaries at one exact version, and nothing else.
test("the fixer lockfile holds only the pinned Claude Code and its binaries", () => {
  const manifest = readJson("../fixer/package.json");
  const version = manifest.dependencies["@anthropic-ai/claude-code"];
  assert.match(version, /^\d+\.\d+\.\d+$/, "an exact version");
  assert.deepEqual(Object.keys(manifest.dependencies), ["@anthropic-ai/claude-code"]);
  const lock = readJson("../fixer/package-lock.json");
  const names = Object.keys(lock.packages).filter((path) => path !== "");
  assert.ok(names.includes("node_modules/@anthropic-ai/claude-code-linux-x64"));
  for (const path of names) {
    assert.match(path, /^node_modules\/@anthropic-ai\/claude-code(?:-[a-z0-9-]+)?$/, path);
    const entry = lock.packages[path];
    assert.equal(entry.version, version, path);
    assert.match(entry.integrity ?? "", /^sha512-/, `${path} is locked by hash`);
    assert.ok(String(entry.resolved).startsWith("https://registry.npmjs.org/"), path);
  }
});
