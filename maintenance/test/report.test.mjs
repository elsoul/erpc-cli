// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { BOT_LOGIN, marker, upsertReport } from "../src/report.mjs";

function fakeGitHub(issues) {
  const calls = [];
  return {
    calls,
    repo: (p) => `/repos/o/r${p}`,
    list: async () => issues,
    request: async (method, path, opts) => {
      calls.push({ method, path, body: opts?.body });
      return { number: 77 };
    },
  };
}

test("the bot's own marked issue is updated in place", async () => {
  const gh = fakeGitHub([
    { number: 4, user: { login: "someone" }, body: `${marker("dependency-prs")}\nmine` },
    { number: 9, user: { login: BOT_LOGIN }, body: `${marker("dependency-prs")}\nold` },
  ]);
  const result = await upsertReport(gh, { key: "dependency-prs", title: "T", body: "new" });
  assert.deepEqual(result, { action: "updated", number: 9 });
  assert.equal(gh.calls[0].method, "PATCH");
  assert.equal(gh.calls[0].path, "/repos/o/r/issues/9");
});

test("a person's issue carrying the marker is never overwritten", async () => {
  const gh = fakeGitHub([{ number: 4, user: { login: "someone" }, body: `${marker("dependency-prs")}\nmine` }]);
  const result = await upsertReport(gh, { key: "dependency-prs", title: "T", body: "new" });
  assert.equal(result.action, "created");
  assert.equal(gh.calls[0].method, "POST");
  assert.ok(gh.calls[0].body.body.startsWith(marker("dependency-prs")));
});

test("a pull request is not mistaken for the report issue", async () => {
  const gh = fakeGitHub([{ number: 6, pull_request: {}, user: { login: BOT_LOGIN }, body: marker("dependency-prs") }]);
  assert.equal((await upsertReport(gh, { key: "dependency-prs", title: "T", body: "b" })).action, "created");
});
