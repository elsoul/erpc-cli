// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { mkdtempSync, readdirSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { connect, writeIdentityTokenFile } from "../src/claude.mjs";

const ERPC_RULE = "erpcfr_abcdefghijklmnopqrstuvwxyz";
const ANTHROPIC_RULE = "fdrl_1";
const OIDC_REQUEST_URL = "https://api.github.com/oidc-request?api-version=2.0";

/** An Actions job's environment with a federation rule. */
function actionsEnv(ruleId, extra = {}) {
  return {
    GITHUB_ACTIONS: "true",
    ACTIONS_ID_TOKEN_REQUEST_URL: OIDC_REQUEST_URL,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req",
    ANTHROPIC_FEDERATION_RULE_ID: ruleId,
    ANTHROPIC_ORGANIZATION_ID: "12345",
    ...extra,
  };
}

/** A fetch that answers GitHub's OIDC request and a token exchange, and records each call. */
function fakeNetwork() {
  const calls = [];
  let issued = 0;
  const fetchImpl = async (input, init = {}) => {
    const url = new URL(String(input));
    calls.push({ url, init });
    if (url.pathname === "/oidc-request") return Response.json({ value: `a${++issued}.b.c` });
    if (url.pathname === "/v1/oauth/token") {
      return Response.json({ access_token: "issued", token_type: "Bearer", expires_in: 900 });
    }
    throw new Error(`unexpected request to ${url}`);
  };
  return { calls, fetch: fetchImpl };
}

test("the rule ID's form picks the OIDC audience and the SDK's host; any other form stops before an exchange", async () => {
  for (const [ruleId, host] of [
    [ERPC_RULE, "https://ai.erpc.global"],
    [ANTHROPIC_RULE, "https://api.anthropic.com"],
  ]) {
    const net = fakeNetwork();
    const { auth, apiUrl, client } = await connect(actionsEnv(ruleId), net.fetch);
    assert.equal(auth, "federation");
    assert.equal(apiUrl, host);
    assert.equal(client.baseURL, host);
    // One exchange, as the client makes it before its first request.
    await client.credentials();
    assert.deepEqual(
      net.calls.map(({ url }) => `${url.origin}${url.pathname}`),
      ["https://api.github.com/oidc-request", `${host}/v1/oauth/token`],
    );
    assert.equal(net.calls[0].url.searchParams.get("audience"), host);
    assert.equal(net.calls[0].url.searchParams.get("api-version"), "2.0");
    assert.equal(net.calls[0].init.headers.authorization, "Bearer req");
  }
  for (const ruleId of ["erpc_1", "FDRL_1", "erpcfr", "rule_1"]) {
    const net = fakeNetwork();
    await assert.rejects(connect(actionsEnv(ruleId), net.fetch), /neither an ERPC rule \(erpcfr_\.\.\.\) nor an Anthropic rule \(fdrl_\.\.\.\)/);
    assert.equal(net.calls.length, 0);
  }
});

test("a key, token, profile or base URL in the environment is dropped, whichever the host", async () => {
  for (const ruleId of [ERPC_RULE, ANTHROPIC_RULE]) {
    const env = actionsEnv(ruleId, {
      ANTHROPIC_API_KEY: "should-be-dropped",
      ANTHROPIC_AUTH_TOKEN: "should-be-dropped",
      ANTHROPIC_PROFILE: "should-be-dropped",
      ANTHROPIC_BASE_URL: "https://erpc.global",
    });
    const { client } = await connect(env, fakeNetwork().fetch);
    for (const name of ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE", "ANTHROPIC_BASE_URL"]) {
      assert.equal(env[name], undefined, name);
    }
    assert.notEqual(client.baseURL, "https://erpc.global");
  }
});

test("for the fix stage, an Anthropic rule's OIDC token is requested for Anthropic's audience and stored privately", async () => {
  const dir = mkdtempSync(join(tmpdir(), "fed-"));
  const env = actionsEnv(ANTHROPIC_RULE, { RUNNER_TEMP: dir, ANTHROPIC_API_KEY: "should-be-dropped" });
  const net = fakeNetwork();
  assert.equal(await writeIdentityTokenFile(env, net.fetch), "federation");
  assert.equal(net.calls.length, 1);
  assert.equal(net.calls[0].url.searchParams.get("audience"), "https://api.anthropic.com");
  assert.equal(net.calls[0].init.headers.authorization, "Bearer req");
  assert.equal(env.ANTHROPIC_API_KEY, undefined);
  assert.equal(readFileSync(env.ANTHROPIC_IDENTITY_TOKEN_FILE, "utf8"), "a1.b.c");
  assert.equal(statSync(env.ANTHROPIC_IDENTITY_TOKEN_FILE).mode & 0o777, 0o600);
});

test("the fix job's named token file is replaced whole, with no partial file left", async () => {
  const dir = mkdtempSync(join(tmpdir(), "fed-"));
  const file = join(dir, "identity.jwt");
  const env = actionsEnv(ANTHROPIC_RULE, { RUNNER_TEMP: dir, MAINTENANCE_IDENTITY_TOKEN_FILE: file });
  const net = fakeNetwork();
  await writeIdentityTokenFile(env, net.fetch);
  await writeIdentityTokenFile(env, net.fetch);
  assert.equal(env.ANTHROPIC_IDENTITY_TOKEN_FILE, file);
  assert.equal(readFileSync(file, "utf8"), "a2.b.c");
  assert.deepEqual(readdirSync(dir), ["identity.jwt"]);
});

test("the fix stage's token file is never written for an ERPC rule", async () => {
  const dir = mkdtempSync(join(tmpdir(), "fed-"));
  const net = fakeNetwork();
  await assert.rejects(writeIdentityTokenFile(actionsEnv(ERPC_RULE, { RUNNER_TEMP: dir }), net.fetch), /Anthropic only/);
  assert.equal(net.calls.length, 0);
  assert.deepEqual(readdirSync(dir), []);
});

test("a rule without its organization stops before anything is fetched, whichever the host", async () => {
  for (const ruleId of [ERPC_RULE, ANTHROPIC_RULE]) {
    const net = fakeNetwork();
    const dir = mkdtempSync(join(tmpdir(), "fed-"));
    const env = actionsEnv(ruleId, { ANTHROPIC_ORGANIZATION_ID: "", RUNNER_TEMP: dir });
    await assert.rejects(connect(env, net.fetch), /ANTHROPIC_ORGANIZATION_ID is not set/);
    await assert.rejects(writeIdentityTokenFile(env, net.fetch), /ANTHROPIC_ORGANIZATION_ID is not set/);
    assert.equal(net.calls.length, 0);
    assert.deepEqual(readdirSync(dir), []);
  }
});

test("in Actions without a rule, the run stops instead of looking for other credentials", async () => {
  await assert.rejects(connect({ GITHUB_ACTIONS: "true" }, fetch), /ANTHROPIC_FEDERATION_RULE_ID is not set/);
  await assert.rejects(writeIdentityTokenFile({ GITHUB_ACTIONS: "true" }, fetch), /ANTHROPIC_FEDERATION_RULE_ID is not set/);
});

test("a job without id-token permission is a clear error", async () => {
  await assert.rejects(
    connect({ ANTHROPIC_FEDERATION_RULE_ID: ERPC_RULE, ANTHROPIC_ORGANIZATION_ID: "1" }, fetch),
    /id-token: write/,
  );
});

test("off Actions with no rule, the SDK's own credential chain is used against Anthropic", async () => {
  const net = fakeNetwork();
  const { auth, apiUrl, client } = await connect({}, net.fetch);
  assert.equal(auth, "local");
  assert.equal(apiUrl, "https://api.anthropic.com");
  assert.equal(client.baseURL, "https://api.anthropic.com");
  assert.equal(net.calls.length, 0);
  assert.equal(await writeIdentityTokenFile({}, net.fetch), "local");
});
