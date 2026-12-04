// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * A notice to a Discord channel through an incoming webhook, so that the
 * people who act on a report hear about it: GitHub sends nothing when an
 * issue's body is edited, and the report issue is edited in place.
 *
 * The notice carries no model-written text: its title, counts and link are
 * built by the task's code from what the job collected. Mentions are
 * switched off with `allowed_mentions`, so nothing in it can ping anyone.
 * The webhook URL is a secret (whoever holds it can post to the channel):
 * it is checked against Discord's webhook form and never printed.
 */

// The one host notices go to (declared in crates/erpc-core/src/endpoints.rs).
const HOST = "discord.com";
const WEBHOOK_PATH = /^\/api\/webhooks\/\d{1,20}\/[A-Za-z0-9_-]{1,100}$/;
const TIMEOUT_MS = 15_000;

/**
 * True when `url` is exactly a Discord incoming-webhook URL: https, the
 * host discord.com with no port or credentials, the webhook path, and no
 * query or fragment.
 */
export function isWebhookUrl(url) {
  const text = String(url ?? "");
  if (/\s/.test(text)) return false;
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    return false;
  }
  return (
    parsed.protocol === "https:" &&
    parsed.hostname === HOST &&
    parsed.port === "" &&
    parsed.username === "" &&
    parsed.password === "" &&
    parsed.search === "" &&
    parsed.hash === "" &&
    `${parsed.origin}${parsed.pathname}` === text &&
    WEBHOOK_PATH.test(parsed.pathname)
  );
}

/**
 * @param {{ title: string, url: string, lines: string[], footer?: string }} notice
 *   Text written by the task's code, not by the model.
 */
export function payload({ title, url, lines, footer }) {
  if (/\s/.test(url) || !URL.canParse(url) || new URL(url).protocol !== "https:") {
    throw new Error("the notice needs an https link");
  }
  return {
    allowed_mentions: { parse: [] },
    embeds: [
      {
        title: title.slice(0, 256),
        url,
        description: lines.join("\n").slice(0, 4000),
        ...(footer ? { footer: { text: footer.slice(0, 2048) } } : {}),
      },
    ],
  };
}

/**
 * Posts a notice. Errors name the HTTP status only: the URL is a secret,
 * and Discord's error body is not needed to see what went wrong.
 *
 * @param {string} webhookUrl
 * @param {ReturnType<typeof payload>} body
 * @param {{ fetchImpl?: typeof fetch }} [opts]
 */
export async function postNotice(webhookUrl, body, { fetchImpl = fetch } = {}) {
  if (!isWebhookUrl(webhookUrl)) {
    throw new Error("the Discord webhook URL does not have Discord's webhook form");
  }
  let response;
  try {
    response = await fetchImpl(`${webhookUrl}?wait=true`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    throw new Error(`the Discord notice was not sent (${error.name})`);
  }
  if (!response.ok) throw new Error(`Discord answered ${response.status} to the notice`);
}
