// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { APP_LOGIN, ciState, commentBody, due, fixedPr, marker, ready, reviewNotice } from "../src/review.mjs";

const HEAD = "c".repeat(40);
const ci = (name, status, conclusion, slug = "github-actions") => ({ name, status, conclusion, app: { slug } });

test("only the App's fix branches name the PR they fix", () => {
  assert.equal(fixedPr("maintenance-fix/34-6abcbb43de63"), 34);
  assert.equal(fixedPr("maintenance-fix/34-6abcbb43de63x"), null);
  assert.equal(fixedPr("dependabot/cargo/x"), null);
  assert.equal(fixedPr("maintenance-fix/34-6abc"), null);
});

test("ci result is read from GitHub Actions only, and pending until it finished", () => {
  assert.equal(ciState([]), "pending");
  assert.equal(ciState([ci("ci result", "in_progress", null)]), "pending");
  assert.equal(ciState([ci("ci result", "completed", "success")]), "success");
  assert.equal(ciState([ci("ci result", "completed", "failure")]), "failure");
  assert.equal(ciState([ci("ci result", "completed", "success", "someone-else")]), "pending");
  assert.equal(ciState([ci("ci result", "completed", "success"), ci("ci result", "completed", "cancelled")]), "failure");
});

const item = { number: 160, fixed: 34, head_sha: HEAD, ci: "success", node_id: "PR_x" };

test("auto-merge only when CI passed and Claude raised no concerns", () => {
  assert.equal(ready(item, { verdict: "pass" }), true);
  assert.equal(ready(item, { verdict: "concerns" }), false);
  assert.equal(ready({ ...item, ci: "failure" }, { verdict: "pass" }), false);
});

test("the comment carries the head's marker and Claude's words made inert", () => {
  const body = commentBody(item, { verdict: "pass", summary: "@everyone https://erpc.global/x #12" });
  assert.ok(body.startsWith(marker(HEAD)));
  assert.ok(!body.includes("@everyone"));
  assert.ok(!body.includes("https://erpc.global"));
  assert.throws(() => marker("main"));
});

test("the notice links the diff when ready and the PR otherwise, with no model words", () => {
  const readyNotice = reviewNotice("o/r", item, { verdict: "pass", summary: "MODEL-WORDS" });
  assert.equal(readyNotice.embeds[0].url, "https://github.com/o/r/pull/160/files");
  assert.match(readyNotice.embeds[0].title, /ready: approve/);
  const person = reviewNotice("o/r", item, { verdict: "concerns", summary: "MODEL-WORDS" });
  assert.equal(person.embeds[0].url, "https://github.com/o/r/pull/160");
  assert.match(person.embeds[0].title, /needs a person/);
  assert.ok(!JSON.stringify([readyNotice, person]).includes("MODEL-WORDS"));
  assert.deepEqual(readyNotice.allowed_mentions, { parse: [] });
});

test("due: the App's open fix PRs with CI finished and no review for the head", async () => {
  const pr = (number, extra = {}) => ({
    number,
    node_id: `PR_${number}`,
    user: { login: APP_LOGIN },
    head: { ref: `maintenance-fix/${number}-aaaaaaaaaaaa`, sha: HEAD, repo: { full_name: "o/r" } },
    ...extra,
  });
  const pulls = [
    pr(1),
    pr(2, { user: { login: "someone" } }),
    pr(3, { head: { ref: "feature/x", sha: HEAD, repo: { full_name: "o/r" } } }),
    pr(4, { head: { ref: "maintenance-fix/4-aaaaaaaaaaaa", sha: HEAD, repo: { full_name: "fork/r" } } }),
    pr(5),
    pr(6),
  ];
  const gh = {
    repository: "o/r",
    repo: (p) => `/repos/o/r${p}`,
    list: async (path) => {
      if (path.startsWith("/repos/o/r/pulls")) return pulls;
      if (path.includes("/check-runs")) return [ci("ci result", "completed", "success")];
      if (path.includes("/issues/5/")) return [{ user: { login: APP_LOGIN }, body: `${marker(HEAD)}\nold` }];
      if (path.includes("/issues/6/")) return [{ user: { login: "someone" }, body: marker(HEAD) }];
      return [];
    },
  };
  const numbers = (await due(gh)).map((i) => i.number);
  assert.deepEqual(numbers, [1, 6], "a marker from anyone but the App does not count");
});
