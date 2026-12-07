// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

// The pinned SDK against a fake ERPC AI on loopback HTTP: what the
// exchange and the Messages call actually send. The fake also stands in for
// GitHub's OIDC token endpoint. Only the origin of ERPC's declared host is
// swapped for the fake's, so the paths, headers and bodies are the SDK's own.

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { after, before, test } from "node:test";

import { askForJson, connect } from "../src/claude.mjs";

const ERPC = "https://ai.erpc.global";
const RULE = "erpcfr_abcdefghijklmnopqrstuvwxyz";
const ORGANIZATION = "12345";

let server;
let local;
let fake;

/** One answer of the Messages API as server-sent events: the text `{"ok":true}`. */
function messageEvents() {
  const events = [
    ["message_start", { type: "message_start", message: { id: "msg_1", type: "message", role: "assistant", model: "claude-opus-5-5", content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 3, output_tokens: 0 } } }],
    ["content_block_start", { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } }],
    ["content_block_delta", { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: '{"ok":true}' } }],
    ["content_block_stop", { type: "content_block_stop", index: 0 }],
    ["message_delta", { type: "message_delta", delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 4 } }],
    ["message_stop", { type: "message_stop" }],
  ];
  return events.map(([event, data]) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`).join("");
}

before(async () => {
  server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const text = Buffer.concat(chunks).toString("utf8");
    const url = new URL(req.url, local);
    fake.seen.push({ method: req.method, path: url.pathname, query: url.searchParams, headers: req.headers, body: text ? JSON.parse(text) : null });
    if (url.pathname === "/oidc") {
      fake.assertions += 1;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ value: `header.assertion${fake.assertions}.signature` }));
    } else if (url.pathname === "/v1/oauth/token") {
      fake.credentials += 1;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ access_token: `erpcwif_${fake.credentials}`, token_type: "Bearer", expires_in: fake.expiresIn, scope: "ai.messages" }));
    } else if (url.pathname === "/v1/messages") {
      res.setHeader("content-type", "text/event-stream");
      res.end(messageEvents());
    } else {
      res.statusCode = 404;
      res.end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  local = new URL("http://127.0.0.1/");
  local.port = String(server.address().port);
});

after(() => {
  server.closeAllConnections();
  server.close();
});

/** A run in Actions with an ERPC rule, whose requests to ERPC reach the fake. */
async function erpcRun(expiresIn) {
  fake = { seen: [], assertions: 0, credentials: 0, expiresIn };
  const env = {
    GITHUB_ACTIONS: "true",
    ACTIONS_ID_TOKEN_REQUEST_URL: new URL("/oidc?api-version=2.0", local).href,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req",
    ANTHROPIC_FEDERATION_RULE_ID: RULE,
    ANTHROPIC_ORGANIZATION_ID: ORGANIZATION,
  };
  const toFake = (input, init) => {
    const target = String(input);
    assert.ok(target.startsWith(`${ERPC}/`) || target.startsWith(`${local.origin}/oidc`), `unexpected request to ${target}`);
    return fetch(target.startsWith(`${ERPC}/`) ? local.origin + target.slice(ERPC.length) : target, init);
  };
  const { client } = await connect(env, toFake);
  const ask = () => askForJson({ system: "s", data: "d", schema: { type: "object" }, client });
  const at = (path) => fake.seen.filter((request) => request.path === path);
  return { ask, at };
}

test("what the pinned SDK sends ERPC for the exchange and the Messages call", async () => {
  const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
  const pinned = read("../package.json").dependencies["@anthropic-ai/sdk"];
  assert.equal(read("../node_modules/@anthropic-ai/sdk/package.json").version, pinned);

  const { ask, at } = await erpcRun(900);
  const answer = await ask();
  assert.deepEqual(answer.json, { ok: true });

  const [oidc] = at("/oidc");
  assert.equal(oidc.query.get("audience"), ERPC);
  assert.equal(oidc.headers.authorization, "Bearer req");

  const exchanges = at("/v1/oauth/token");
  assert.equal(exchanges.length, 1);
  const [exchange] = exchanges;
  assert.equal(exchange.method, "POST");
  assert.match(exchange.headers["content-type"], /^application\/json/);
  // Exactly these four keys (no service account or workspace), with the run's rule and organization.
  assert.deepEqual(exchange.body, {
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion: "header.assertion1.signature",
    federation_rule_id: RULE,
    organization_id: ORGANIZATION,
  });

  const calls = at("/v1/messages");
  assert.equal(calls.length, 1);
  const [call] = calls;
  assert.equal(call.method, "POST");
  assert.equal(call.headers.authorization, "Bearer erpcwif_1");
  assert.equal(call.headers["x-api-key"], undefined);
  assert.match(call.headers["content-type"], /^application\/json/);
  assert.equal(call.body.model, "claude-opus-5-5");
  assert.equal(call.body.stream, true);
  assert.deepEqual(call.body.output_config.format, { type: "json_schema", schema: { type: "object" } });
});

test("each exchange asks GitHub for a new OIDC token and sends that assertion", async () => {
  // A credential that is already due for renewal: the next call exchanges again.
  const { ask, at } = await erpcRun(1);
  await ask();
  await ask();
  assert.equal(at("/oidc").length, 2);
  assert.deepEqual(
    at("/v1/oauth/token").map((exchange) => exchange.body.assertion),
    ["header.assertion1.signature", "header.assertion2.signature"],
  );
  assert.deepEqual(
    at("/v1/messages").map((call) => call.headers.authorization),
    ["Bearer erpcwif_1", "Bearer erpcwif_2"],
  );
});
