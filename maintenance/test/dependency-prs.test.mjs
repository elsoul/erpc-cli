// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { isDependencyPr, splitList } from "../tasks/dependency-prs/collect.mjs";
import { configFrom, render, schema, system, VERDICTS } from "../tasks/dependency-prs/index.mjs";

const collected = {
  task: "dependency-prs",
  repository: "octo-org/example",
  collected_at: "2026-12-04T00:00:00.000Z",
  base_branch: "main",
  base_sha: "0123456789abcdef0123456789abcdef01234567",
  open_dependency_prs: 3,
  truncated: false,
  prs: [
    { number: 3, title: "bump a" },
    { number: 5, title: "bump b @someone" },
    { number: 8, title: "bump c" },
  ],
};

test("configuration lists split on commas and newlines", () => {
  assert.deepEqual(splitList(" a[bot], b\nc ,,"), ["a[bot]", "b", "c"]);
  assert.deepEqual(configFrom({ MAINTENANCE_PR_AUTHORS: "dependabot[bot]" }), {
    authors: ["dependabot[bot]"],
    headPrefixes: [],
  });
});

test("a PR counts only when its branch is here and its author, and any configured prefix, match", () => {
  const repo = "octo-org/example";
  const pr = (login, ref, from = repo) => ({ user: { login }, head: { ref, repo: from && { full_name: from } } });
  const anyBranch = { authors: ["dependabot[bot]"], headPrefixes: [] };
  assert.equal(isDependencyPr(pr("dependabot[bot]", "dependabot/cargo/x"), anyBranch, repo), true);
  assert.equal(isDependencyPr(pr("someone", "dependabot/cargo/x"), anyBranch, repo), false);
  const managed = { authors: ["github-actions[bot]"], headPrefixes: ["bot/deps"] };
  assert.equal(isDependencyPr(pr("github-actions[bot]", "bot/deps-weekly"), managed, repo), true);
  assert.equal(isDependencyPr(pr("github-actions[bot]", "bot/release"), managed, repo), false);
  assert.equal(isDependencyPr(pr("dependabot[bot]", "dependabot/cargo/x"), anyBranch, "Octo-Org/Example"), true);
  // A branch from a fork, or from a fork since deleted, is never counted.
  assert.equal(isDependencyPr(pr("github-actions[bot]", "bot/deps-weekly", "mallory/example"), managed, repo), false);
  assert.equal(isDependencyPr(pr("dependabot[bot]", "dependabot/cargo/x", null), anyBranch, repo), false);
});

test("the report shows only collected PRs, once each, and flags any the answer skipped", () => {
  const body = render(collected, {
    overview: "Three PRs.",
    prs: [
      { number: 5, verdict: "ready", summary: "fine", cause: "", next_step: "merge after review" },
      { number: 5, verdict: "investigate", summary: "dup", cause: "", next_step: "" },
      { number: 999, verdict: "ready", summary: "invented", cause: "", next_step: "" },
      { number: 3, verdict: "needs_code_change", summary: "breaks", cause: "E0599 in crate x", next_step: "port" },
    ],
  });
  assert.ok(!body.includes("#999") && !body.includes("invented") && !body.includes("dup"));
  assert.ok(body.includes("| #8 | Not assessed |"));
  assert.ok(body.indexOf("| #3 |") < body.indexOf("| #5 |"), "worst verdict first");
  assert.ok(!/@[a-z]/.test(body), "the PR title's mention is neutralised");
});

test("the schema and prompt agree on the verdicts", () => {
  assert.deepEqual(schema.properties.prs.items.properties.verdict.enum, VERDICTS);
  for (const verdict of VERDICTS) assert.ok(system.includes(`\`${verdict}\``), verdict);
  assert.ok(!system.startsWith("<!--"), "the licence comment is not sent to the model");
});
