// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { publishReport, webhookFrom } from "../src/publish.mjs";

const HOOK = "https://discord.com/api/webhooks/123/tok_en";
const MODEL_WORDS = "@everyone MODEL-WORDS https://erpc.global/x";

const task = {
  name: "dependency-prs",
  title: "Maintenance report: dependency pull requests",
  noticeLines: () => ["2 open dependency pull requests:", "- Ready to review: 2"],
};
const answer = { overview: MODEL_WORDS, prs: [{ number: 1, verdict: "ready", summary: MODEL_WORDS }] };

function harness() {
  const events = [];
  return {
    events,
    upsert: async (_gh, report) => {
      events.push({ kind: "issue", report });
      return { action: "updated", number: 140 };
    },
    post: async (url, body) => {
      events.push({ kind: "notice", url, body });
    },
    log: (line) => events.push({ kind: "log", line }),
  };
}

function run(h, overrides) {
  return publishReport({
    task,
    repository: "o/r",
    collected: { prs: [] },
    answer,
    body: "the report body",
    webhook: HOOK,
    dryRun: false,
    gh: {},
    serverUrl: "https://github.com",
    upsert: h.upsert,
    post: h.post,
    log: h.log,
    ...overrides,
  });
}

test("a malformed webhook secret is refused before anything runs, without repeating it", () => {
  assert.equal(webhookFrom({}), "");
  assert.equal(webhookFrom({ DISCORD_WEBHOOK_URL: HOOK }), HOOK);
  assert.throws(
    () => webhookFrom({ DISCORD_WEBHOOK_URL: "https://erpc.global/secret-value" }),
    (error) => !error.message.includes("secret-value"),
  );
});

test("the issue is written first, then the notice links it", async () => {
  const h = harness();
  const result = await run(h);
  const order = h.events.filter((e) => e.kind !== "log").map((e) => e.kind);
  assert.deepEqual(order, ["issue", "notice"]);
  assert.equal(result.posted, true);
  const notice = h.events.find((e) => e.kind === "notice");
  assert.equal(notice.url, HOOK);
  assert.equal(notice.body.embeds[0].url, "https://github.com/o/r/issues/140");
});

test("no model words reach the notice", async () => {
  const h = harness();
  await run(h);
  const notice = JSON.stringify(h.events.find((e) => e.kind === "notice").body);
  assert.ok(!notice.includes("MODEL-WORDS"));
  assert.ok(!notice.includes("@everyone"));
});

test("a failed issue write sends no notice", async () => {
  const h = harness();
  h.upsert = async () => {
    throw new Error("GitHub POST answered 403");
  };
  await assert.rejects(run(h), /403/);
  assert.ok(!h.events.some((e) => e.kind === "notice"));
});

test("without a webhook, or for a task with no notice, nothing is posted", async () => {
  for (const overrides of [{ webhook: "" }, { task: { ...task, noticeLines: undefined } }]) {
    const h = harness();
    const result = await run(h, overrides);
    assert.equal(result.posted, false);
    assert.ok(h.events.some((e) => e.kind === "issue"));
    assert.ok(!h.events.some((e) => e.kind === "notice"));
  }
});

test("a dry run writes no issue and posts nothing, and fences its output in Actions", async () => {
  const h = harness();
  const result = await run(h, { dryRun: true, inActions: true });
  assert.equal(result.posted, false);
  assert.ok(!h.events.some((e) => e.kind === "issue" || e.kind === "notice"));
  const lines = h.events.map((e) => e.line);
  const open = lines.findIndex((l) => l.startsWith("::stop-commands::"));
  const token = lines[open].slice("::stop-commands::".length);
  const close = lines.indexOf(`::${token}::`);
  const body = lines.indexOf("the report body");
  assert.ok(open >= 0 && open < body && body < close, "the body is between stop and resume");
  assert.ok(!lines.join("\n").includes(HOOK.split("/").pop()), "the webhook token is not printed");
});
