// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { isWebhookUrl, payload, postNotice } from "../src/discord.mjs";

const HOOK = "https://discord.com/api/webhooks/123456789012345678/abc_DEF-123";

test("only Discord's webhook form is accepted", () => {
  assert.ok(isWebhookUrl(HOOK));
  // Other hosts in these cases are ones this repository declares, standing
  // in for any host that is not discord.com.
  for (const bad of [
    "",
    undefined,
    HOOK.replace("https:", "ftp:"),
    "https://erpc.global/api/webhooks/1/x",
    "https://erpc.global/https://discord.com/api/webhooks/1/x",
    "https://discord.com/api/webhooks/1/x?thread_id=2",
    "https://discord.com/api/webhooks/1/x#frag",
    "https://discord.com/api/webhooks/1/x/slack",
    "https://discord.com/api/webhooks/x/y",
    "https://discord.com:8443/api/webhooks/1/x",
    "https://user@discord.com/api/webhooks/1/x",
    "https://discord.com/api/webhooks/1/../../x",
    `${HOOK}\n`,
    ` ${HOOK}`,
  ]) {
    assert.equal(isWebhookUrl(bad), false, JSON.stringify(bad));
  }
});

test("the payload mentions no one and bounds its text", () => {
  const body = payload({ title: "t".repeat(300), url: "https://github.com/o/r/issues/1", lines: ["a", "b"], footer: "f" });
  assert.deepEqual(body.allowed_mentions, { parse: [] });
  assert.equal(body.embeds[0].title.length, 256);
  assert.equal(body.embeds[0].description, "a\nb");
  assert.equal(body.embeds[0].footer.text, "f");
  assert.throws(() => payload({ title: "t", url: "javascript:alert(1)", lines: [] }));
});

test("a notice is posted once, and errors never carry the URL", async () => {
  const calls = [];
  const ok = async (url, init) => {
    calls.push({ url, init });
    return { ok: true, status: 200 };
  };
  await postNotice(HOOK, { a: 1 }, { fetchImpl: ok });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${HOOK}?wait=true`);
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.redirect, "error");
  assert.deepEqual(JSON.parse(calls[0].init.body), { a: 1 });

  const refused = async () => ({ ok: false, status: 404 });
  await assert.rejects(postNotice(HOOK, {}, { fetchImpl: refused }), (error) => {
    assert.match(error.message, /404/);
    assert.ok(!error.message.includes("abc_DEF"));
    return true;
  });
  const down = async () => {
    throw new TypeError(`fetch failed for ${HOOK}`);
  };
  await assert.rejects(postNotice(HOOK, {}, { fetchImpl: down }), (error) => {
    assert.ok(!error.message.includes("abc_DEF"));
    return true;
  });
  await assert.rejects(postNotice("https://erpc.global/hook", {}, { fetchImpl: ok }), /webhook form/);
  assert.equal(calls.length, 1);
});
