// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { mkdtempSync, readdirSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { prepareFederation } from "../src/claude.mjs";

const JWT = "aaa.bbb.ccc";

test("in Actions, the OIDC token is requested for Anthropic's audience and stored privately", async () => {
  const dir = mkdtempSync(join(tmpdir(), "fed-"));
  const env = {
    GITHUB_ACTIONS: "true",
    RUNNER_TEMP: dir,
    ACTIONS_ID_TOKEN_REQUEST_URL: "https://api.github.com/oidc-request?api-version=2.0",
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req",
    ANTHROPIC_FEDERATION_RULE_ID: "fdrl_1",
    ANTHROPIC_ORGANIZATION_ID: "org",
    ANTHROPIC_API_KEY: "should-be-dropped",
    ANTHROPIC_BASE_URL: "https://erpc.global",
  };
  let asked;
  const fakeFetch = async (url, init) => {
    asked = { url: new URL(url), auth: init.headers.authorization };
    return { ok: true, json: async () => ({ value: JWT }) };
  };
  assert.equal(await prepareFederation(env, fakeFetch), "federation");
  assert.equal(asked.url.searchParams.get("audience"), "https://api.anthropic.com");
  assert.equal(asked.url.searchParams.get("api-version"), "2.0");
  assert.equal(asked.auth, "Bearer req");
  assert.equal(env.ANTHROPIC_API_KEY, undefined);
  assert.equal(env.ANTHROPIC_BASE_URL, undefined);
  assert.equal(readFileSync(env.ANTHROPIC_IDENTITY_TOKEN_FILE, "utf8"), JWT);
  assert.equal(statSync(env.ANTHROPIC_IDENTITY_TOKEN_FILE).mode & 0o777, 0o600);
});

test("the fix job's named token file is replaced whole, with no partial file left", async () => {
  const dir = mkdtempSync(join(tmpdir(), "fed-"));
  const file = join(dir, "identity.jwt");
  const env = {
    RUNNER_TEMP: dir,
    MAINTENANCE_IDENTITY_TOKEN_FILE: file,
    ACTIONS_ID_TOKEN_REQUEST_URL: "https://api.github.com/oidc-request",
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req",
    ANTHROPIC_FEDERATION_RULE_ID: "fdrl_1",
    ANTHROPIC_ORGANIZATION_ID: "org",
  };
  let n = 0;
  const fakeFetch = async () => ({ ok: true, json: async () => ({ value: `a${++n}.b.c` }) });
  await prepareFederation(env, fakeFetch);
  await prepareFederation(env, fakeFetch);
  assert.equal(env.ANTHROPIC_IDENTITY_TOKEN_FILE, file);
  assert.equal(readFileSync(file, "utf8"), "a2.b.c");
  assert.deepEqual(readdirSync(dir), ["identity.jwt"]);
});

test("in Actions without a rule, the run stops instead of looking for other credentials", async () => {
  await assert.rejects(prepareFederation({ GITHUB_ACTIONS: "true" }, fetch), /ANTHROPIC_FEDERATION_RULE_ID/);
});

test("a job without id-token permission is a clear error", async () => {
  await assert.rejects(
    prepareFederation({ ANTHROPIC_FEDERATION_RULE_ID: "fdrl_1", ANTHROPIC_ORGANIZATION_ID: "o" }, fetch),
    /id-token: write/,
  );
});

test("off Actions with no rule, the SDK's own credential chain is used", async () => {
  assert.equal(await prepareFederation({}, fetch), "local");
});
