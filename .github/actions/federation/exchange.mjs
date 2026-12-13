// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * The exchange behind the federation Action (action.yml): the job's GitHub
 * identity token for a short-lived ERPC federated credential (`erpcwif_`).
 *
 * The optional `scope` input (`INPUT_SCOPE`, defaulting to `ai.messages`)
 * selects one of two frozen entries in `TARGETS` (`ai.messages` at
 * `https://ai.erpc.global`, or `worker.deploy` at `https://user-api.erpc.global`).
 * Every target's exchange URL, identity-token audience and base URL are
 * constants here: this code reads no URL, host or endpoint override from any
 * input, environment variable or argument. `run` takes the environment and a
 * fetch only so that a test can hand it a loopback fake. The README says what
 * this does not hold against.
 *
 * Everything is checked before the first request. A refused exchange or a
 * wrong-shaped answer exits non-zero and exports nothing. The credential is
 * masked before it is written or shown anywhere, and the log never shows it:
 * the mask command is the one line that carries it. The two outputs, which
 * hold no secret, are written before the job's environment file, which holds
 * the credential. A failed write exits non-zero. A failed write of the outputs
 * exports nothing; a failed write of the environment file can leave the
 * outputs.
 */

import { accessSync, appendFileSync, constants } from "node:fs";

const TARGETS = Object.freeze({
  "ai.messages": Object.freeze({
    audience: "https://ai.erpc.global",
    exchangeUrl: "https://ai.erpc.global/v1/oauth/token",
    baseUrl: "https://ai.erpc.global",
    serviceName: "ERPC AI",
  }),
  "worker.deploy": Object.freeze({
    audience: "https://user-api.erpc.global",
    exchangeUrl: "https://user-api.erpc.global/v1/oauth/token",
    serviceName: "ERPC",
  }),
});
const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";

const RULE_ID = /^erpcfr_[a-z2-7]{26}$/;
const ACCOUNT_ID = /^[1-9][0-9]{0,9}$/;
const MAX_ACCOUNT_ID = 2147483647;
const CREDENTIAL = /^erpcwif_[A-Za-z0-9_-]{43}$/;
const IDENTITY_TOKEN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const MAX_IDENTITY_TOKEN = 16384;
const SCOPE = /^[A-Za-z0-9._:-]+(?: [A-Za-z0-9._:-]+)*$/;
const MAX_SCOPE = 128;
const MAX_LIFETIME_SECONDS = 3600;
const MAX_BODY_BYTES = 65536;
const MAX_QUOTED = 200;
const DEFAULT_TIMEOUT_MS = 30_000;

/** A refusal whose message is safe to print and says what to change. */
class Stop extends Error {}

const defaultLog = (line) => process.stdout.write(`${line}\n`);

// Workflow commands are read from stdout line by line. A `%` or a line break
// in a message would be read as an escape or as a second command.
const escapeData = (text) => text.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");

/** What the network sent, made safe to print: no control characters, one line, capped. */
function clean(value, max = MAX_QUOTED) {
  if (typeof value !== "string") return "";
  const flat = value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ").replace(/ {2,}/g, " ").trim();
  const points = [...flat];
  return points.length > max ? `${points.slice(0, max).join("")}...` : flat;
}

const isLoopback = (url) => ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);

/** Every check that needs no request. Throws a Stop; returns what the exchange needs. */
function checkBeforeAnyRequest(env) {
  const requestedScope = (env.INPUT_SCOPE ?? "").trim() || "ai.messages";
  if (!Object.hasOwn(TARGETS, requestedScope)) {
    throw new Stop('scope must be "ai.messages" or "worker.deploy".');
  }
  const target = TARGETS[requestedScope];

  if (requestedScope === "ai.messages") {
    if (env.ANTHROPIC_API_KEY !== undefined) {
      throw new Stop(
        "ANTHROPIC_API_KEY is set in this step's environment. Given both it and ANTHROPIC_AUTH_TOKEN, " +
          "the Anthropic TypeScript SDK sends the API key to the base URL, which here is ERPC AI. " +
          "Remove it from the workflow, job and step env, and from any earlier write to GITHUB_ENV.",
      );
    }
    if (env.ANTHROPIC_BASE_URL !== undefined && env.ANTHROPIC_BASE_URL !== target.baseUrl) {
      throw new Stop(
        `ANTHROPIC_BASE_URL is already set to something other than ${target.baseUrl}. ` +
          "This Action sets it for the steps after it; remove the earlier value.",
      );
    }
    if (env.ANTHROPIC_AUTH_TOKEN !== undefined && !CREDENTIAL.test(env.ANTHROPIC_AUTH_TOKEN)) {
      throw new Stop(
        "ANTHROPIC_AUTH_TOKEN is already set, and it is not an ERPC AI federated credential. " +
          "This Action sets it for the steps after it; remove the earlier value.",
      );
    }
  } else if (requestedScope === "worker.deploy") {
    if (env.ERPC_WORKER_DEPLOY_TOKEN !== undefined && !CREDENTIAL.test(env.ERPC_WORKER_DEPLOY_TOKEN)) {
      throw new Stop(
        "ERPC_WORKER_DEPLOY_TOKEN is already set, and it is not an ERPC federated credential. " +
          "This Action sets it for the steps after it; remove the earlier value.",
      );
    }
  }

  const ruleId = (env["INPUT_RULE-ID"] ?? "").trim();
  if (!RULE_ID.test(ruleId)) {
    throw new Stop(
      "rule-id is not a federation rule id (erpcfr_ and 26 of a-z and 2-7). " +
        "Set it from the repository variable ERPC_FEDERATION_RULE_ID: rule-id: ${{ vars.ERPC_FEDERATION_RULE_ID }}.",
    );
  }
  const accountId = (env["INPUT_ACCOUNT-ID"] ?? "").trim();
  if (!ACCOUNT_ID.test(accountId) || Number(accountId) > MAX_ACCOUNT_ID) {
    throw new Stop(
      "account-id is not an ERPC account id (a decimal number up to 2147483647). " +
        "Set it from the repository variable ERPC_ACCOUNT_ID: account-id: ${{ vars.ERPC_ACCOUNT_ID }}.",
    );
  }

  const requestUrl = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl || !requestToken) {
    throw new Stop("the job has no GitHub identity token to ask for: give it `permissions: id-token: write`.");
  }
  let identityUrl;
  try {
    identityUrl = new URL(requestUrl);
  } catch {
    throw new Stop("ACTIONS_ID_TOKEN_REQUEST_URL is not a URL.");
  }
  if (identityUrl.protocol !== "https:" && !(identityUrl.protocol === "http:" && isLoopback(identityUrl))) {
    throw new Stop("ACTIONS_ID_TOKEN_REQUEST_URL is not an https URL.");
  }

  for (const name of ["GITHUB_ENV", "GITHUB_OUTPUT"]) {
    try {
      accessSync(env[name], constants.W_OK);
    } catch {
      throw new Stop(`${name} is not a file this step can write: run it as a step of a GitHub Actions job.`);
    }
  }
  return { requestedScope, target, ruleId, accountId, identityUrl, requestToken };
}

/** The body of an answer, read up to a bound. */
async function readBounded(response) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new Stop(`an answer was larger than ${MAX_BODY_BYTES} bytes; nothing was exported.`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

const parseObject = (text) => {
  try {
    const parsed = JSON.parse(text);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
};

/**
 * A failed request, reported without the network's own words. `refusesRedirects`
 * is for the request that is sent with `redirect: "error"`: only its failure
 * can be a refused redirect.
 */
function transportFailure(who, error, { refusesRedirects = false } = {}) {
  if (error instanceof Stop) return error;
  if (error?.name === "TimeoutError" || error?.name === "AbortError") {
    return new Stop(`${who} did not answer in time; nothing was exported.`);
  }
  const reason = refusesRedirects ? "could not be reached, or answered with a redirect, which is refused" : "could not be reached";
  return new Stop(`${who} ${reason}; nothing was exported.`);
}

async function fetchIdentityToken(identityUrl, requestToken, audience, { fetchImpl, timeoutMs, log }) {
  const url = new URL(identityUrl);
  url.searchParams.set("audience", audience);
  let response;
  let text;
  try {
    response = await fetchImpl(url, {
      headers: { authorization: `Bearer ${requestToken}`, accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    text = await readBounded(response);
  } catch (error) {
    throw transportFailure("GitHub's identity token service", error);
  }
  if (!response.ok) {
    throw new Stop(`GitHub's identity token service answered ${response.status}; the job needs \`permissions: id-token: write\`.`);
  }
  const value = parseObject(text).value;
  if (typeof value !== "string" || value.length > MAX_IDENTITY_TOKEN || !IDENTITY_TOKEN.test(value)) {
    throw new Stop("GitHub's identity token service did not return a token of the expected shape.");
  }
  // The token is never printed, but a mask costs nothing.
  log(`::add-mask::${value}`);
  return value;
}

function refusal(response, text, ruleId, serviceName) {
  const body = parseObject(text);
  const code = typeof body.error === "string" && /^[a-z_]{1,40}$/.test(body.error) ? body.error : null;
  const detail = clean(body.error_description);
  const reason = clean(body.reason, 60);
  const said = [detail, reason && `reason: ${reason}`].filter(Boolean).join("; ");
  const quoted = said ? ` (${said})` : "";

  if (response.status === 429) {
    const after = response.headers.get("retry-after") ?? "";
    const wait = /^\d{1,5}$/.test(after) ? `${after} seconds` : "a while";
    return new Stop(`${serviceName} is rate limiting this exchange (${code ?? "rate_limited"}). Run the job again in ${wait}. If this run has spent the run's limit on credentials, only a new run exchanges again: a re-run of the job and the jobs of a matrix count as the same run.`);
  }
  if (response.status === 503) {
    return new Stop(`${serviceName} is temporarily unavailable (${code ?? "temporarily_unavailable"}). Run the job again later.`);
  }
  if (code === "invalid_grant") {
    return new Stop(
      `${serviceName} refused the exchange: invalid_grant${quoted}. Every mismatch of identity or rule gets this answer. ` +
        `The rule's owner can read the reason with \`erpc federation events ${ruleId}\`. ` +
        "A refusal before the rule is found (the token's audience, signature or age, or a rule id and account id " +
        "that do not belong together) is not recorded there and shows only in this log.",
    );
  }
  return new Stop(`${serviceName} refused the exchange with HTTP ${response.status}: ${code ?? "no error code"}${quoted}.`);
}

function readCredential(text, requestedScope, serviceName) {
  const body = parseObject(text);
  const { access_token: token, token_type: type, expires_in: lifetime, scope } = body;
  let wrong = null;
  if (typeof token !== "string" || !CREDENTIAL.test(token)) wrong = "access_token";
  else if (typeof type !== "string" || type.toLowerCase() !== "bearer") wrong = "token_type";
  else if (!Number.isInteger(lifetime) || lifetime < 1 || lifetime > MAX_LIFETIME_SECONDS) wrong = "expires_in";
  else if (typeof scope !== "string" || scope.length > MAX_SCOPE || !SCOPE.test(scope)) wrong = "scope";
  else if (scope !== requestedScope) wrong = "scope";
  if (wrong) throw new Stop(`${serviceName}'s answer has an ${wrong} of an unexpected shape; nothing was exported.`);
  return { token, lifetime, scope };
}

async function exchange(env, { fetchImpl, timeoutMs, log }) {
  const { requestedScope, target, ruleId, accountId, identityUrl, requestToken } = checkBeforeAnyRequest(env);
  const assertion = await fetchIdentityToken(identityUrl, requestToken, target.audience, { fetchImpl, timeoutMs, log });

  const startedAt = Date.now();
  let response;
  let text;
  try {
    response = await fetchImpl(target.exchangeUrl, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({
        grant_type: GRANT_TYPE,
        assertion,
        federation_rule_id: ruleId,
        organization_id: accountId,
      }),
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });
    text = await readBounded(response);
  } catch (error) {
    throw transportFailure(target.serviceName, error, { refusesRedirects: true });
  }
  if (response.status !== 200) throw refusal(response, text, ruleId, target.serviceName);

  const { token, lifetime, scope } = readCredential(text, requestedScope, target.serviceName);
  // Masked before it is written or printed anywhere.
  log(`::add-mask::${token}`);
  const expiresAt = new Date(startedAt + lifetime * 1000).toISOString();
  const envPayload =
    requestedScope === "worker.deploy"
      ? `ERPC_WORKER_DEPLOY_TOKEN=${token}\n`
      : `ANTHROPIC_BASE_URL=${target.baseUrl}\nANTHROPIC_AUTH_TOKEN=${token}\nERPC_AI_TOKEN=${token}\n`;
  try {
    appendFileSync(env.GITHUB_OUTPUT, `expires-at=${expiresAt}\nscope=${scope}\n`);
    appendFileSync(env.GITHUB_ENV, envPayload);
  } catch {
    throw new Stop("could not write the credential to GITHUB_ENV or GITHUB_OUTPUT.");
  }
  log(`${target.serviceName} credential issued for scope ${scope}, valid until ${expiresAt}. It is masked in this log.`);
}

/**
 * Runs the exchange. Returns the exit code: 0 when the credential was
 * exported, 1 otherwise. Never throws.
 *
 * @param {{ env: Record<string, string | undefined>, fetchImpl: typeof fetch, log?: (line: string) => void, timeoutMs?: number }} args
 */
export async function run({ env, fetchImpl, log = defaultLog, timeoutMs = DEFAULT_TIMEOUT_MS }) {
  try {
    await exchange(env, { fetchImpl, timeoutMs, log });
    return 0;
  } catch (error) {
    const message = error instanceof Stop ? error.message : `the exchange failed unexpectedly (${clean(error?.name, 40) || "error"}).`;
    log(`::error::${escapeData(message)}`);
    return 1;
  }
}
