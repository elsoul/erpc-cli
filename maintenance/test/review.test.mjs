// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { APP_LOGIN, assessItems, ciState, commentBody, due, fixDiff, fixedPr, marker, postOne, ready, reviewNotice } from "../src/review.mjs";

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

test("auto-merge only when CI passed, Claude raised no concerns and saw the whole fix", () => {
  assert.equal(ready(item, { verdict: "pass", whole: true }), true);
  assert.equal(ready(item, { verdict: "pass", whole: false }), false);
  assert.equal(ready(item, { verdict: "pass" }), false);
  assert.equal(ready(item, { verdict: "concerns", whole: true }), false);
  assert.equal(ready({ ...item, ci: "failure" }, { verdict: "pass", whole: true }), false);
});

test("the comment carries the head's marker and Claude's words made inert", () => {
  const body = commentBody(item, { verdict: "pass", summary: "@everyone https://erpc.global/x #12" });
  assert.ok(body.startsWith(marker(HEAD)));
  assert.doesNotMatch(body, /@everyone/);
  assert.doesNotMatch(body, /erpc\.global/);
  assert.throws(() => marker("main"));
});

test("the notice links the diff when ready and the PR otherwise, with no model words", () => {
  const readyNotice = reviewNotice("o/r", item, { verdict: "pass", summary: "MODEL-WORDS", whole: true }, true);
  assert.equal(readyNotice.embeds[0].url, "https://github.com/o/r/pull/160/files");
  assert.match(readyNotice.embeds[0].title, /ready: approve/);
  const person = reviewNotice("o/r", item, { verdict: "concerns", summary: "MODEL-WORDS", whole: true }, false);
  assert.equal(person.embeds[0].url, "https://github.com/o/r/pull/160");
  assert.match(person.embeds[0].title, /needs a person/);
  assert.ok(!JSON.stringify([readyNotice, person]).includes("MODEL-WORDS"));
  assert.deepEqual(readyNotice.allowed_mentions, { parse: [] });
  const refused = reviewNotice("o/r", item, { verdict: "pass", summary: "x", whole: true }, false);
  assert.match(refused.embeds[0].title, /needs a person/);
  assert.match(JSON.stringify(refused), /refused to turn on auto-merge/);
  const partial = reviewNotice("o/r", item, { verdict: "pass", summary: "x", whole: false }, false);
  assert.match(JSON.stringify(partial), /did not see the whole fix/);
});

test("Claude sees the App's commit alone, and only when it sits on Dependabot's head", async () => {
  const D = "d".repeat(40);
  const make = (parents, dependabotHead, diff = "diff --git a/x b/x") => ({
    repository: "o/r",
    repo: (p) => `/repos/o/r${p}`,
    get: async (path, opts) => {
      if (path === `/repos/o/r/commits/${HEAD}`) return { parents: parents.map((sha) => ({ sha })) };
      if (path === "/repos/o/r/pulls/34") return { head: { sha: dependabotHead } };
      if (path === `/repos/o/r/compare/${D}...${HEAD}` && opts?.raw) return diff;
      throw new Error(`unexpected ${path}`);
    },
  });
  assert.deepEqual(await fixDiff(make([D], D), item), { diff: "diff --git a/x b/x", whole: true });
  assert.equal((await fixDiff(make([D], "e".repeat(40)), item)).whole, false);
  assert.equal((await fixDiff(make([D, "e".repeat(40)], D), item)).whole, false);
  assert.equal((await fixDiff(make([D], D, "x".repeat(60_001)), item)).whole, false);
});

function postingGitHub(pr, { refuse = false } = {}) {
  const calls = [];
  return {
    calls,
    repository: "o/r",
    repo: (p) => `/repos/o/r${p}`,
    get: async () => pr,
    request: async (method, path, { body }) => {
      calls.push(path === "/graphql" ? `graphql:${body.variables.head}` : `${method} ${path}`);
      if (path === "/graphql" && refuse) return { errors: [{ message: "auto-merge is not allowed" }] };
      return {};
    },
  };
}

test("posting turns on auto-merge for the head, notifies, and comments last", async () => {
  const pr = { state: "open", node_id: "PR_x", head: { sha: HEAD }, user: { login: APP_LOGIN } };
  const notices = [];
  const notify = async (_hook, notice) => notices.push(notice.embeds[0].title);
  const options = { webhook: "w", serverUrl: "https://github.com", dryRun: false, notify };
  const result = { item, review: { verdict: "pass", summary: "s", whole: true } };

  const gh = postingGitHub(pr);
  assert.match(await postOne(gh, result, options), /auto-merge on, notified/);
  assert.deepEqual(gh.calls, [`graphql:${HEAD}`, "POST /repos/o/r/issues/160/comments"]);
  assert.match(notices.pop(), /ready/);

  const refusing = postingGitHub(pr, { refuse: true });
  assert.match(await postOne(refusing, result, options), /^commented, notified$/);
  assert.match(notices.pop(), /needs a person/);
  assert.equal(refusing.calls.at(-1), "POST /repos/o/r/issues/160/comments");

  const moved = postingGitHub({ ...pr, head: { sha: "b".repeat(40) } });
  assert.match(await postOne(moved, result, options), /changed since the review/);
  assert.deepEqual(moved.calls, []);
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

test("the comment says what Claude saw: the fix commit, a cut diff, or nothing", () => {
  assert.match(commentBody(item, { verdict: "pass", summary: "s", whole: true }), /no concerns on the fix commit \(not Dependabot's/);
  assert.match(commentBody(item, { verdict: "pass", summary: "s", whole: false }), /diff cut short, so it did not see the whole fix/);
  const notAsked = commentBody(item, { verdict: "concerns", summary: "", whole: false, asked: false });
  assert.match(notAsked, /Claude was not asked/);
  assert.doesNotMatch(notAsked, /raised/);
  assert.doesNotMatch(notAsked, /\n\n\n/);
  const notice = reviewNotice("o/r", item, { verdict: "concerns", summary: "", whole: false, asked: false }, false);
  assert.match(JSON.stringify(notice), /was not asked/);
  assert.doesNotMatch(JSON.stringify(notice), /raised/);
  const ok = reviewNotice("o/r", item, { verdict: "pass", summary: "", whole: true }, true);
  assert.match(JSON.stringify(ok), /did not read Dependabot's manifest and lockfile changes/);
});

test("an empty compare diff is not a whole fix", async () => {
  const D = "d".repeat(40);
  const gh = {
    repo: (p) => `/repos/o/r${p}`,
    get: async (path) => (path.includes("/commits/") ? { parents: [{ sha: D }] } : path.includes("/pulls/") ? { head: { sha: D } } : ""),
  };
  assert.deepEqual(await fixDiff(gh, item), { diff: "", whole: false });
});

test("a failed notice still leaves the marker; a failed comment is an error", async () => {
  const pr = { state: "open", node_id: "PR_x", head: { sha: HEAD }, user: { login: APP_LOGIN } };
  const result = { item, review: { verdict: "pass", summary: "s", whole: true } };
  const gh = postingGitHub(pr);
  const failing = async () => {
    gh.calls.push("notify");
    throw new Error("discord down");
  };
  assert.match(await postOne(gh, result, { webhook: "w", dryRun: false, notify: failing }), /^commented, auto-merge on$/);
  assert.deepEqual(gh.calls, [`graphql:${HEAD}`, "notify", "POST /repos/o/r/issues/160/comments"]);

  const noComment = postingGitHub(pr);
  noComment.request = async (method, path) => {
    if (path.endsWith("/comments")) throw new Error("GitHub answered 502");
    return {};
  };
  await assert.rejects(postOne(noComment, result, { webhook: undefined, dryRun: false }), /502/);
});

test("one PR that throws is left out; the others are still reviewed", async () => {
  const D = "d".repeat(40);
  const good = { ...item, number: 161, fixed: 35 };
  const gh = {
    repo: (p) => `/repos/o/r${p}`,
    get: async (path, opts) => {
      if (path === "/repos/o/r/pulls/34") throw new Error("GitHub answered 502");
      if (path.includes("/commits/")) return { parents: [{ sha: D }] };
      if (path.includes("/pulls/")) return { head: { sha: D } };
      if (opts?.raw) return "diff --git a/x b/x";
      throw new Error(`unexpected ${path}`);
    },
  };
  const ask = async () => ({ json: { verdict: "pass", summary: "fine" } });
  const { results, failures } = await assessItems(gh, [item, good], { ask });
  assert.equal(failures, 1);
  assert.deepEqual(results.map((r) => r.item.number), [161]);
  assert.equal(results[0].review.whole, true);
});
