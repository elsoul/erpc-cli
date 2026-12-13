// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

// The Action's tests run against loopback fakes. The fetch handed to the
// Action maps the one constant origin to a fake server and refuses every
// other host, so no test can reach a real one. Credentials and tokens are
// built at run time; no key-shaped literal is in this file.

import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { run } from "../exchange.mjs";

const MAIN = join(dirname(fileURLToPath(import.meta.url)), "..", "main.mjs");
const CONSTANT_ORIGIN = "https://ai.erpc.global";
const CONSTANT_EXCHANGE_URL = "https://ai.erpc.global/v1/oauth/token";
const WORKER_ORIGIN = "https://user-api.erpc.global";
const WORKER_EXCHANGE_URL = "https://user-api.erpc.global/v1/oauth/token";
const RULE_ID = "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa";
const ACCOUNT_ID = "1234";
const SENTINEL = "SENTINEL=1\n";

const credential = () => `erpcwif_${randomBytes(32).toString("base64url")}`;
const part = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
// Distinctive on purpose: a search for it in the output means something.
const identityToken = () =>
  `${part({ alg: "RS256", typ: "JWT" })}.${part({ marker: randomBytes(12).toString("hex") })}.${randomBytes(24).toString("base64url")}`;

const json = (status, body, headers = {}) => ({
  status,
  headers: { "content-type": "application/json", ...headers },
  body: typeof body === "string" ? body : JSON.stringify(body),
});
const issued = (token, over = {}) =>
  json(200, { access_token: token, token_type: "Bearer", expires_in: 900, scope: "ai.messages", ...over });

async function listen(handler) {
  // A handler that throws is a bug in the test: drop the connection so the
  // test fails at once instead of waiting on a request nobody answers.
  const server = createServer((req, res) => {
    Promise.resolve()
      .then(() => handler(req, res))
      .catch(() => res.destroy());
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = new URL("http://127.0.0.1");
  origin.port = String(server.address().port);
  return {
    origin: origin.origin,
    port: server.address().port,
    close() {
      // Keep-alive sockets and hung requests would hold the test runner open.
      server.closeAllConnections();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

const bodyOf = (request) =>
  new Promise((resolve) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });

/**
 * A GitHub OIDC fake, an ERPC AI fake and a third server that must never be
 * contacted, plus the files a runner gives the Action. `reply` decides what
 * each fake answers.
 */
async function world(t, { oidc, exchange, jwt = identityToken(), cred = credential() } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "federation-action-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const envFile = join(dir, "github_env");
  const outputFile = join(dir, "github_output");
  writeFileSync(envFile, SENTINEL);
  writeFileSync(outputFile, SENTINEL);

  const requests = { oidc: [], exchange: [], target: [] };
  const seen = [];
  const oidcServer = await listen((req, res) => {
    requests.oidc.push({ url: new URL(req.url, "http://127.0.0.1"), headers: req.headers });
    const reply = typeof oidc === "function" ? oidc() : (oidc ?? json(200, { value: jwt }));
    if (reply.hang) return;
    res.writeHead(reply.status, reply.headers);
    res.end(reply.body);
  });
  const targetServer = await listen((req, res) => {
    requests.target.push(req.url);
    res.writeHead(200);
    res.end("{}");
  });
  const exchangeServer = await listen(async (req, res) => {
    const record = { method: req.method, path: req.url, headers: req.headers, body: await bodyOf(req) };
    requests.exchange.push(record);
    const config = typeof exchange === "function" ? exchange(record, { target: targetServer.origin }) : exchange;
    const reply = config ?? issued(cred);
    if (reply.hang) return;
    res.writeHead(reply.status, reply.headers);
    res.end(reply.body);
  });
  t.after(() => Promise.all([oidcServer.close(), targetServer.close(), exchangeServer.close()]));

  // What the constant URL would have received goes to the exchange fake.
  // Anything that is not a declared constant origin or loopback is refused.
  const fetchImpl = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : (input.url ?? String(input)));
    seen.push(url.href);
    if (url.origin === CONSTANT_ORIGIN || url.origin === WORKER_ORIGIN) {
      const mapped = new URL(url);
      mapped.protocol = "http:";
      mapped.hostname = "127.0.0.1";
      mapped.port = String(exchangeServer.port);
      return fetch(mapped, init);
    }
    if (url.hostname === "127.0.0.1") return fetch(url, init);
    throw new Error(`the test fetch refuses ${url.origin}`);
  };

  const oidcUrl = new URL("/token", oidcServer.origin);
  oidcUrl.searchParams.set("api-version", "2.0");
  const baseEnv = {
    "INPUT_RULE-ID": RULE_ID,
    "INPUT_ACCOUNT-ID": ACCOUNT_ID,
    ACTIONS_ID_TOKEN_REQUEST_URL: oidcUrl.href,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runner-request-token",
    GITHUB_ENV: envFile,
    GITHUB_OUTPUT: outputFile,
  };

  const w = {
    dir,
    envFile,
    outputFile,
    requests,
    seen,
    jwt,
    cred,
    baseEnv,
    targetOrigin: targetServer.origin,
    exchangePort: exchangeServer.port,
    files: () => ({ env: readFileSync(envFile, "utf8"), output: readFileSync(outputFile, "utf8") }),
    async go(envOverrides = {}, options = {}) {
      const env = { ...baseEnv, ...envOverrides };
      for (const [key, value] of Object.entries(env)) if (value === undefined) delete env[key];
      const lines = [];
      const code = await run({ env, fetchImpl, log: (line) => lines.push(line), ...options });
      return { code, lines, text: lines.join("\n") };
    },
  };
  return w;
}

// The same address over plain http, built here so that no such URL is written out.
const plainHttp = (httpsUrl) => {
  const url = new URL(httpsUrl);
  url.protocol = "http:";
  return url.href;
};

const nothingSent = (w) => {
  assert.deepEqual(w.seen, [], "no request of any kind");
  assert.equal(w.requests.oidc.length + w.requests.exchange.length + w.requests.target.length, 0);
};
const nothingWritten = (w) => assert.deepEqual(w.files(), { env: SENTINEL, output: SENTINEL });
const errorLines = (lines) => lines.filter((line) => line.startsWith("::error::"));
const parseEnvFile = (text) =>
  Object.fromEntries(
    text
      .split("\n")
      .filter((line) => line.includes("=") && !line.startsWith("SENTINEL"))
      .map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)]),
  );

// 1 -------------------------------------------------------------------------

test("the exchange goes to the constant endpoint with exactly four keys, and the identity token is asked for the constant audience", async (t) => {
  const w = await world(t);
  const oidcUrl = new URL(w.baseEnv.ACTIONS_ID_TOKEN_REQUEST_URL);
  oidcUrl.searchParams.set("audience", "https://api.anthropic.com");
  const { code } = await w.go({ ACTIONS_ID_TOKEN_REQUEST_URL: oidcUrl.href });
  assert.equal(code, 0);

  assert.equal(w.requests.oidc.length, 1);
  const asked = w.requests.oidc[0];
  assert.deepEqual(asked.url.searchParams.getAll("audience"), ["https://ai.erpc.global"]);
  assert.equal(asked.url.searchParams.get("api-version"), "2.0", "the runner's own parameters are kept");
  assert.equal(asked.headers.authorization, "Bearer runner-request-token");

  // Every request there was, in order: the runner's identity-token URL with
  // the audience replaced, then the constant exchange URL, and no other.
  const identityRequest = new URL(oidcUrl);
  identityRequest.searchParams.set("audience", "https://ai.erpc.global");
  assert.deepEqual(w.seen, [identityRequest.href, CONSTANT_EXCHANGE_URL]);
  assert.equal(w.requests.exchange.length, 1);
  const sent = w.requests.exchange[0];
  assert.equal(sent.method, "POST");
  assert.equal(sent.path, "/v1/oauth/token");
  assert.match(sent.headers["content-type"], /^application\/json\b/);
  assert.equal(sent.headers.authorization, undefined, "the runner's request token never goes to ERPC AI");
  assert.deepEqual(JSON.parse(sent.body), {
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion: w.jwt,
    federation_rule_id: RULE_ID,
    organization_id: ACCOUNT_ID,
  });
});

test("inputs are trimmed, and the largest account id the server accepts goes through", async (t) => {
  const w = await world(t);
  const { code } = await w.go({ "INPUT_RULE-ID": ` ${RULE_ID}\n`, "INPUT_ACCOUNT-ID": " 2147483647 " });
  assert.equal(code, 0);
  const body = JSON.parse(w.requests.exchange[0].body);
  assert.equal(body.federation_rule_id, RULE_ID);
  assert.equal(body.organization_id, "2147483647");
});

// 2 -------------------------------------------------------------------------

test("a credential is exported to the steps after it, masked before it is written or printed anywhere", async (t) => {
  const w = await world(t);
  const before = Date.now();
  const snapshots = [];
  const { code } = await w.go({}, { log: (line) => snapshots.push({ line, ...w.files() }) });
  const after = Date.now();
  assert.equal(code, 0);

  const lineTexts = snapshots.map((s) => s.line);
  const first = lineTexts.findIndex((line) => line.includes(w.cred));
  assert.notEqual(first, -1, "the credential is masked");
  assert.equal(lineTexts[first], `::add-mask::${w.cred}`);
  assert.equal(lineTexts.filter((line) => line.includes(w.cred)).length, 1, "and printed nowhere else");
  assert.ok(!snapshots[first].env.includes(w.cred), "not yet in GITHUB_ENV when the mask line is printed");
  assert.ok(!snapshots[first].output.includes(w.cred), "not in GITHUB_OUTPUT either");
  for (const s of snapshots.slice(0, first)) assert.ok(!s.env.includes(w.cred) && !s.output.includes(w.cred));

  const { env, output } = w.files();
  assert.deepEqual(parseEnvFile(env), {
    ANTHROPIC_BASE_URL: "https://ai.erpc.global",
    ANTHROPIC_AUTH_TOKEN: w.cred,
    ERPC_AI_TOKEN: w.cred,
  });
  assert.ok(env.startsWith(SENTINEL), "appended, not overwritten");
  assert.ok(!output.includes(w.cred), "outputs carry no secret");
  const outputs = parseEnvFile(output);
  assert.deepEqual(Object.keys(outputs).sort(), ["expires-at", "scope"]);
  assert.equal(outputs.scope, "ai.messages");
  assert.match(outputs["expires-at"], /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  const expires = Date.parse(outputs["expires-at"]);
  assert.ok(expires >= before + 900_000 && expires <= after + 900_000, "now plus expires_in");
  assert.ok(lineTexts.some((line) => line.includes("ai.messages") && line.includes(outputs["expires-at"])), "a success line");
});

test("the identity token is masked as soon as it is read, and printed nowhere else", async (t) => {
  const w = await world(t);
  const { lines } = await w.go();
  assert.equal(lines.indexOf(`::add-mask::${w.jwt}`), 0);
  assert.equal(lines.filter((line) => line.includes(w.jwt)).length, 1);
});

// 3 -------------------------------------------------------------------------

for (const [label, value] of [["non-empty", "not-a-real-key"], ["empty", ""]]) {
  test(`ANTHROPIC_API_KEY set (${label}) stops the Action before any request`, async (t) => {
    const w = await world(t);
    const { code, lines } = await w.go({ ANTHROPIC_API_KEY: value });
    assert.notEqual(code, 0);
    nothingSent(w);
    nothingWritten(w);
    assert.equal(errorLines(lines).length, 1);
    assert.match(errorLines(lines)[0], /ANTHROPIC_API_KEY/);
    assert.ok(!lines.join("\n").includes("not-a-real-key"), "the value is never echoed");
  });
}

// 4 -------------------------------------------------------------------------

for (const [label, env, named] of [
  ["another host", { ANTHROPIC_BASE_URL: "https://api.anthropic.com" }, /ANTHROPIC_BASE_URL/],
  ["the right host with a trailing slash", { ANTHROPIC_BASE_URL: "https://ai.erpc.global/" }, /ANTHROPIC_BASE_URL/],
  ["empty", { ANTHROPIC_BASE_URL: "" }, /ANTHROPIC_BASE_URL/],
  ["a token that is not a credential", { ANTHROPIC_AUTH_TOKEN: "some-other-token" }, /ANTHROPIC_AUTH_TOKEN/],
  ["empty token", { ANTHROPIC_AUTH_TOKEN: "" }, /ANTHROPIC_AUTH_TOKEN/],
]) {
  test(`ANTHROPIC_BASE_URL or ANTHROPIC_AUTH_TOKEN already set to ${label} stops the Action before any request`, async (t) => {
    const w = await world(t);
    const { code, lines } = await w.go(env);
    assert.notEqual(code, 0);
    nothingSent(w);
    nothingWritten(w);
    assert.equal(errorLines(lines).length, 1);
    assert.match(errorLines(lines)[0], named);
    assert.ok(!lines.join("\n").includes("some-other-token"), "the value is never echoed");
  });
}

test("a second call in the same job sees what the first one exported and proceeds", async (t) => {
  const w = await world(t);
  assert.equal((await w.go()).code, 0);
  const exported = parseEnvFile(w.files().env);
  assert.equal(exported.ANTHROPIC_BASE_URL, "https://ai.erpc.global");
  const second = await w.go(exported);
  assert.equal(second.code, 0);
  assert.equal(w.requests.exchange.length, 2);
  assert.ok(second.lines.includes(`::add-mask::${w.cred}`));
});

// 5 -------------------------------------------------------------------------

for (const [label, env] of [
  ["a rule id of 25 characters", { "INPUT_RULE-ID": "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaa" }],
  ["a rule id of 27 characters", { "INPUT_RULE-ID": "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaaa" }],
  ["an upper-case rule id", { "INPUT_RULE-ID": "erpcfr_AAAAAAAAAAAAAAAAAAAAAAAAAA" }],
  ["a rule id with a digit base32 does not have", { "INPUT_RULE-ID": "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaa1" }],
  ["a rule id with another prefix", { "INPUT_RULE-ID": "fdrl_aaaaaaaaaaaaaaaaaaaaaaaaaa" }],
  ["a rule id followed by text", { "INPUT_RULE-ID": `${RULE_ID} x` }],
  ["no rule id", { "INPUT_RULE-ID": "" }],
  ["an account id above 2147483647", { "INPUT_ACCOUNT-ID": "2147483648" }],
  ["an account id of eleven digits", { "INPUT_ACCOUNT-ID": "12345678901" }],
  ["an account id of zero", { "INPUT_ACCOUNT-ID": "0" }],
  ["an account id with a leading zero", { "INPUT_ACCOUNT-ID": "01" }],
  ["a negative account id", { "INPUT_ACCOUNT-ID": "-1" }],
  ["an account id that is not decimal", { "INPUT_ACCOUNT-ID": "12a" }],
  ["an account id of several lines", { "INPUT_ACCOUNT-ID": "12\n34" }],
  ["no account id", { "INPUT_ACCOUNT-ID": undefined }],
]) {
  test(`${label} stops the Action before any request`, async (t) => {
    const w = await world(t);
    const { code, lines } = await w.go(env);
    assert.notEqual(code, 0);
    nothingSent(w);
    nothingWritten(w);
    assert.equal(errorLines(lines).length, 1);
  });
}

// 6 -------------------------------------------------------------------------

for (const [label, env, named] of [
  ["no ACTIONS_ID_TOKEN_REQUEST_URL", { ACTIONS_ID_TOKEN_REQUEST_URL: undefined }, /id-token: write/],
  ["no ACTIONS_ID_TOKEN_REQUEST_TOKEN", { ACTIONS_ID_TOKEN_REQUEST_TOKEN: undefined }, /id-token: write/],
  ["no GITHUB_ENV", { GITHUB_ENV: undefined }, /GITHUB_ENV/],
  ["no GITHUB_OUTPUT", { GITHUB_OUTPUT: undefined }, /GITHUB_OUTPUT/],
  ["a GITHUB_ENV that cannot be written", { GITHUB_ENV: join(tmpdir(), "federation-action-no-such-dir", "env") }, /GITHUB_ENV/],
  ["an identity-token URL that is plain http and not loopback", { ACTIONS_ID_TOKEN_REQUEST_URL: plainHttp("https://api.anthropic.com/token") }, /ACTIONS_ID_TOKEN_REQUEST_URL/],
  ["an identity-token URL that is not a URL", { ACTIONS_ID_TOKEN_REQUEST_URL: "not a url" }, /ACTIONS_ID_TOKEN_REQUEST_URL/],
]) {
  test(`${label} stops the Action before any request and says what to change`, async (t) => {
    const w = await world(t);
    const { code, lines } = await w.go(env);
    assert.notEqual(code, 0);
    nothingSent(w);
    nothingWritten(w);
    assert.equal(errorLines(lines).length, 1);
    assert.match(errorLines(lines)[0], named);
  });
}

// 7 -------------------------------------------------------------------------

test("an invalid_grant refusal fails the step, points the owner at `erpc federation events`, and writes nothing", async (t) => {
  const w = await world(t, {
    exchange: json(400, { error: "invalid_grant", error_description: "the assertion was not accepted" }),
  });
  const { code, lines, text } = await w.go();
  assert.notEqual(code, 0);
  nothingWritten(w);
  assert.equal(errorLines(lines).length, 1);
  assert.match(errorLines(lines)[0], /invalid_grant/);
  assert.ok(errorLines(lines)[0].includes(`erpc federation events ${RULE_ID}`));
  assert.match(errorLines(lines)[0], /not recorded/);
  // The identity token's own mask line is the one place it may appear: GitHub
  // needs it there to mask it. Nothing else in the output or the files has it.
  const others = lines.filter((line) => line !== `::add-mask::${w.jwt}`);
  assert.ok(!others.join("\n").includes(w.jwt), "the assertion is in no output line");
  assert.ok(!text.includes(w.requests.exchange[0].body), "the request body is never printed");
  const { env, output } = w.files();
  assert.ok(!env.includes(w.jwt) && !output.includes(w.jwt), "nor in a file");
});

test("what a refusal carries is cleaned before it is printed", async (t) => {
  const hostile = `first\n::add-mask::injected\u001b[31m red\u202e 100%0A::add-mask::second ${"x".repeat(5000)}`;
  const w = await world(t, {
    exchange: json(403, { error: "access_denied", error_description: hostile, reason: "payment_auth_required\r\n::error::fake" }),
  });
  const { code, lines } = await w.go();
  assert.notEqual(code, 0);
  nothingWritten(w);
  assert.equal(errorLines(lines).length, 1);
  const own = lines.filter((line) => line !== `::add-mask::${w.jwt}`);
  assert.equal(own.length, 1, "one line, not several");
  assert.ok(!/[\u0000-\u001f\u007f-\u009f\u202a-\u202e]/u.test(own[0]), "no control or bidirectional characters");
  assert.ok(own[0].length < 1000, "capped");
  assert.ok(!own[0].replaceAll("%25", "").includes("%0A"), "a percent escape from the network is not left for the runner to decode");
  assert.match(own[0], /access_denied/);
  assert.match(own[0], /payment_auth_required/);
  assert.ok(!lines.some((line) => line.startsWith("::add-mask::injected")), "no workflow command of the network's making");
});

test("a refusal that is not a JSON object is reported by status alone", async (t) => {
  const w = await world(t, { exchange: json(502, "<html>\u001b[31mgateway</html>") });
  const { code, lines } = await w.go();
  assert.notEqual(code, 0);
  nothingWritten(w);
  assert.match(errorLines(lines)[0], /502/);
  assert.ok(!lines.join("\n").includes("gateway"), "an unparsed body is never echoed");
});

test("a rate limit says when to retry, and an outage says to run the job again", async (t) => {
  let w = await world(t, { exchange: json(429, { error: "rate_limited", error_description: "slow down" }, { "retry-after": "42" }) });
  let result = await w.go();
  assert.notEqual(result.code, 0);
  nothingWritten(w);
  assert.match(errorLines(result.lines)[0], /rate_limited/);
  assert.match(errorLines(result.lines)[0], /42 seconds/);
  assert.match(errorLines(result.lines)[0], /spent the run's limit on credentials, only a new run exchanges again.*re-run of the job/);

  w = await world(t, { exchange: json(429, { error: "rate_limited" }, { "retry-after": "tomorrow" }) });
  result = await w.go();
  assert.notEqual(result.code, 0);
  assert.ok(!errorLines(result.lines)[0].includes("tomorrow"), "an odd retry-after is not echoed");

  w = await world(t, { exchange: json(503, { error: "temporarily_unavailable", error_description: "try later" }) });
  result = await w.go();
  assert.notEqual(result.code, 0);
  nothingWritten(w);
  assert.match(errorLines(result.lines)[0], /temporarily_unavailable/);
  assert.match(errorLines(result.lines)[0], /again/);
});

// 8 -------------------------------------------------------------------------

const wrongAnswers = [
  ["a credential that is too short", { access_token: `erpcwif_${"A".repeat(42)}` }],
  ["a credential that is too long", { access_token: `erpcwif_${"A".repeat(44)}` }],
  ["a credential with another prefix", { access_token: `erpcxyz_${"A".repeat(43)}` }],
  ["a credential with a character outside the alphabet", { access_token: `erpcwif_${"A".repeat(42)}=` }],
  ["a credential with a newline", { access_token: `erpcwif_${"A".repeat(43)}\nX=1` }],
  ["a credential that is not a string", { access_token: 12345 }],
  ["no credential", { access_token: undefined }],
  ["a token type that is not bearer", { token_type: "mac" }],
  ["no token type", { token_type: undefined }],
  ["a lifetime of zero", { expires_in: 0 }],
  ["a negative lifetime", { expires_in: -5 }],
  ["a lifetime above an hour", { expires_in: 3601 }],
  ["a lifetime that is not an integer", { expires_in: 1.5 }],
  ["a lifetime that is a string", { expires_in: "900" }],
  ["no lifetime", { expires_in: undefined }],
  ["a scope with a newline", { scope: "ai.messages\nX=1" }],
  ["a scope that is too long", { scope: "a".repeat(300) }],
  ["a scope that is empty", { scope: "" }],
  ["a scope that is not a string", { scope: ["ai.messages"] }],
  ["no scope", { scope: undefined }],
];
for (const [label, over] of wrongAnswers) {
  test(`a 200 with ${label} fails the step and writes nothing`, async (t) => {
    const cred = credential();
    const w = await world(t, { cred, exchange: issued(cred, over) });
    const { code, lines } = await w.go();
    assert.notEqual(code, 0);
    nothingWritten(w);
    assert.equal(errorLines(lines).length, 1);
    assert.ok(!lines.some((line) => line.includes("X=1")), "nothing the network sent is echoed");
    assert.ok(!lines.some((line) => line.startsWith("::add-mask::erpcwif_")), "a rejected credential is not announced");
  });
}

test("a 200 whose body is not JSON fails the step and writes nothing", async (t) => {
  const w = await world(t, { exchange: { status: 200, headers: {}, body: "not json" } });
  const { code, lines } = await w.go();
  assert.notEqual(code, 0);
  assert.equal(w.requests.exchange.length, 1);
  nothingWritten(w);
  assert.equal(errorLines(lines).length, 1);
});

test("a token type written in any case is a bearer", async (t) => {
  const w = await world(t, { exchange: issued(credential(), { token_type: "bearer" }) });
  assert.equal((await w.go()).code, 0);
});

test("an answer past the size bound fails the step and writes nothing", async (t) => {
  const cred = credential();
  const w = await world(t, { cred, exchange: issued(cred, { scope: "ai.messages", padding: "x".repeat(70_000) }) });
  const { code, lines } = await w.go();
  assert.notEqual(code, 0);
  assert.equal(w.requests.exchange.length, 1);
  nothingWritten(w);
  assert.equal(errorLines(lines).length, 1);
});

// 9 -------------------------------------------------------------------------

test("the exchange answering with a redirect is refused and the target is never contacted", async (t) => {
  const w = await world(t, {
    exchange: (_request, { target }) => ({ status: 307, headers: { location: `${target}/collect` }, body: "" }),
  });
  const { code, lines } = await w.go();
  assert.notEqual(code, 0);
  assert.equal(w.requests.target.length, 0, "the redirect target saw nothing");
  assert.equal(w.requests.exchange.length, 1, "the exchange was not repeated");
  nothingWritten(w);
  assert.equal(errorLines(lines).length, 1);
  assert.match(errorLines(lines)[0], /ERPC AI.*redirect/);
});

// A failed write -----------------------------------------------------------------

// A directory passes the check that a file can be written, and fails the write.
test("a failed write of the outputs exports nothing, and a failed write of the environment file can leave the outputs", async (t) => {
  const first = await world(t);
  const failedFirst = await first.go({ GITHUB_OUTPUT: first.dir });
  assert.notEqual(failedFirst.code, 0);
  assert.equal(errorLines(failedFirst.lines).length, 1);
  assert.equal(first.files().env, SENTINEL, "the environment file was not touched");

  const second = await world(t);
  const failedSecond = await second.go({ GITHUB_ENV: second.dir });
  assert.notEqual(failedSecond.code, 0);
  assert.equal(errorLines(failedSecond.lines).length, 1);
  assert.ok(!errorLines(failedSecond.lines)[0].includes(second.cred), "the error does not carry the credential");
  const { output } = second.files();
  assert.match(output, /^expires-at=\d{4}-\d\d-\d\dT[\d:.]+Z$/m);
  assert.match(output, /^scope=ai\.messages$/m);
  assert.ok(!output.includes(second.cred), "the credential is not in the outputs");
});

// The identity token request and the exchange ----------------------------------

test("a refused identity-token request ends the run before the exchange, whatever its body holds", async (t) => {
  const w = await world(t, { oidc: json(500, { value: identityToken() }) });
  const { code, lines } = await w.go();
  assert.notEqual(code, 0);
  assert.equal(w.requests.exchange.length, 0);
  nothingWritten(w);
  assert.equal(errorLines(lines).length, 1);
});

test("an identity-token service that cannot be reached ends the run before the exchange, and its message does not speak of a redirect", async (t) => {
  const w = await world(t);
  // A port nothing listens on: opened, then closed, after the fakes took theirs.
  const gone = await listen(() => {});
  const url = new URL("/token", gone.origin);
  await gone.close();
  const { code, lines } = await w.go({ ACTIONS_ID_TOKEN_REQUEST_URL: url.href });
  assert.notEqual(code, 0);
  assert.equal(w.requests.oidc.length, 0);
  assert.equal(w.requests.exchange.length, 0);
  nothingWritten(w);
  assert.equal(errorLines(lines).length, 1);
  assert.match(errorLines(lines)[0], /could not be reached/);
  assert.doesNotMatch(lines.join("\n"), /redirect/i);
});

for (const [label, value] of [
  ["two parts", "aaa.bbb"],
  ["four parts", "aaa.bbb.ccc.ddd"],
  ["a part with a newline", "aaa.bbb.ccc\n::add-mask::x"],
  ["an empty part", "aaa..ccc"],
  ["characters outside base64url", "aaa.b b.ccc"],
  ["more than 16384 characters", `${"a".repeat(16_384)}.bbb.ccc`],
  ["no value at all", undefined],
]) {
  test(`an identity token of ${label} ends the run before the exchange`, async (t) => {
    const w = await world(t, { oidc: json(200, { value }) });
    const { code, lines } = await w.go();
    assert.notEqual(code, 0);
    assert.equal(w.requests.exchange.length, 0);
    nothingWritten(w);
    assert.equal(errorLines(lines).length, 1);
    assert.ok(!lines.some((line) => line.startsWith("::add-mask::")), "a value that is not a token is not announced as one");
  });
}

test("an identity-token request that does not answer in time ends the run before the exchange", { timeout: 10_000 }, async (t) => {
  const w = await world(t, { oidc: { hang: true } });
  const { code, lines } = await w.go({}, { timeoutMs: 300 });
  assert.notEqual(code, 0);
  assert.equal(w.requests.exchange.length, 0);
  nothingWritten(w);
  assert.match(errorLines(lines)[0], /did not answer/);
});

test("an exchange that does not answer in time fails the step and writes nothing", { timeout: 10_000 }, async (t) => {
  const w = await world(t, { exchange: { hang: true } });
  const started = Date.now();
  const { code, lines } = await w.go({}, { timeoutMs: 300 });
  assert.notEqual(code, 0);
  assert.ok(Date.now() - started < 5000);
  nothingWritten(w);
  assert.match(errorLines(lines)[0], /did not answer/);
});

// The entry file -------------------------------------------------------------

function runEntry(env, preload) {
  return new Promise((resolve, reject) => {
    const args = preload ? ["--import", preload, MAIN] : [MAIN];
    const child = spawn(process.execPath, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

test("the entry file stops with a non-zero exit and one error line", async () => {
  const { code, stdout } = await runEntry({ ANTHROPIC_API_KEY: "" });
  assert.notEqual(code, 0);
  const errors = stdout.split("\n").filter((line) => line.startsWith("::error::"));
  assert.equal(errors.length, 1);
  assert.match(errors[0], /ANTHROPIC_API_KEY/);
});

test("the entry file runs the exchange with the process environment and the global fetch", async (t) => {
  const w = await world(t);
  const preload = join(w.dir, "preload.mjs");
  // Maps the constant origin to the fake, as the unit tests' fetch does.
  writeFileSync(
    preload,
    [
      "const real = globalThis.fetch;",
      "globalThis.fetch = async (input, init) => {",
      "  const url = new URL(typeof input === 'string' ? input : (input.url ?? String(input)));",
      "  if (url.origin === 'https://ai.erpc.global') {",
      "    url.protocol = 'http:'; url.hostname = '127.0.0.1'; url.port = process.env.FAKE_EXCHANGE_PORT;",
      "    return real(url, init);",
      "  }",
      "  if (url.hostname === '127.0.0.1') return real(url, init);",
      "  throw new Error('refused');",
      "};",
    ].join("\n"),
  );
  const { code, stdout } = await runEntry(
    { ...w.baseEnv, FAKE_EXCHANGE_PORT: String(w.exchangePort), PATH: process.env.PATH ?? "" },
    preload,
  );
  assert.equal(code, 0);
  assert.equal(w.requests.exchange.length, 1);
  assert.ok(stdout.split("\n").includes(`::add-mask::${w.cred}`));
  assert.equal(parseEnvFile(w.files().env).ERPC_AI_TOKEN, w.cred);
});

// worker.deploy scope --------------------------------------------------------

test("scope worker.deploy requests audience https://user-api.erpc.global and exports ERPC_WORKER_DEPLOY_TOKEN", async (t) => {
  const cred = credential();
  const w = await world(t, { cred, exchange: issued(cred, { scope: "worker.deploy" }) });
  const snapshots = [];
  const { code } = await w.go(
    { INPUT_SCOPE: " worker.deploy " },
    { log: (line) => snapshots.push({ line, ...w.files() }) },
  );
  assert.equal(code, 0);

  assert.equal(w.requests.oidc.length, 1);
  assert.deepEqual(w.requests.oidc[0].url.searchParams.getAll("audience"), [WORKER_ORIGIN]);
  const identityRequest = new URL(w.baseEnv.ACTIONS_ID_TOKEN_REQUEST_URL);
  identityRequest.searchParams.set("audience", WORKER_ORIGIN);
  assert.deepEqual(w.seen, [identityRequest.href, WORKER_EXCHANGE_URL]);

  // Credential masked before writing to GITHUB_OUTPUT or GITHUB_ENV.
  const lineTexts = snapshots.map((s) => s.line);
  const firstMask = lineTexts.findIndex((line) => line.includes(cred));
  assert.notEqual(firstMask, -1);
  assert.equal(lineTexts[firstMask], `::add-mask::${cred}`);
  assert.ok(!snapshots[firstMask].env.includes(cred));
  assert.ok(!snapshots[firstMask].output.includes(cred));

  const { env, output } = w.files();
  assert.deepEqual(parseEnvFile(env), {
    ERPC_WORKER_DEPLOY_TOKEN: cred,
  });
  const outputs = parseEnvFile(output);
  assert.equal(outputs.scope, "worker.deploy");
  assert.match(outputs["expires-at"], /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);

  // Second call in the same job with ERPC_WORKER_DEPLOY_TOKEN already set to an erpcwif_ credential succeeds.
  const second = await w.go({ INPUT_SCOPE: "worker.deploy", ERPC_WORKER_DEPLOY_TOKEN: cred });
  assert.equal(second.code, 0);
  assert.equal(w.requests.exchange.length, 2);
});

test("unknown scope, non-erpcwif ERPC_WORKER_DEPLOY_TOKEN, and returned scope mismatch are refused", async (t) => {
  // Unknown scope stops before any request.
  const wUnknown = await world(t);
  const badScope = await wUnknown.go({ INPUT_SCOPE: "admin.all" });
  assert.notEqual(badScope.code, 0);
  nothingSent(wUnknown);
  nothingWritten(wUnknown);
  assert.match(errorLines(badScope.lines)[0], /scope/);

  // Non-erpcwif ERPC_WORKER_DEPLOY_TOKEN stops before any request.
  const wBadEnv = await world(t);
  const badToken = await wBadEnv.go({
    INPUT_SCOPE: "worker.deploy",
    ERPC_WORKER_DEPLOY_TOKEN: "not-a-wif-token",
  });
  assert.notEqual(badToken.code, 0);
  nothingSent(wBadEnv);
  nothingWritten(wBadEnv);
  assert.match(errorLines(badToken.lines)[0], /ERPC_WORKER_DEPLOY_TOKEN/);
  assert.ok(!badToken.lines.join("\n").includes("not-a-wif-token"));

  // Scope mismatch in exchange response fails and writes nothing for both scopes.
  const cred = credential();
  const wMismatch = await world(t, { cred, exchange: issued(cred, { scope: "ai.messages" }) });
  const mismatch = await wMismatch.go({ INPUT_SCOPE: "worker.deploy" });
  assert.notEqual(mismatch.code, 0);
  nothingWritten(wMismatch);
  assert.ok(!mismatch.lines.some((line) => line.startsWith("::add-mask::erpcwif_")));

  const credAiMismatch = credential();
  const wAiMismatch = await world(t, {
    cred: credAiMismatch,
    exchange: issued(credAiMismatch, { scope: "worker.deploy" }),
  });
  const aiMismatch = await wAiMismatch.go({});
  assert.notEqual(aiMismatch.code, 0);
  nothingWritten(wAiMismatch);
  assert.ok(!aiMismatch.lines.some((line) => line.startsWith("::add-mask::erpcwif_")));
});
