// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * Task: triage open dependency-update pull requests and keep one report
 * issue current. Prepare and report only: it never merges, approves,
 * comments on a PR, or pushes.
 */

import { readFileSync } from "node:fs";

import { plain } from "../../src/text.mjs";
import { collect, splitList } from "./collect.mjs";

export const name = "dependency-prs";
export const title = "Maintenance report: dependency pull requests";

export const system = readFileSync(new URL("./prompt.md", import.meta.url), "utf8").replace(
  /^<!--[\s\S]*?-->\s*/,
  "",
);

export const VERDICTS = [
  "needs_code_change",
  "major_decision",
  "needs_rebase",
  "investigate",
  "superseded",
  "ready",
];

export const schema = {
  type: "object",
  properties: {
    overview: { type: "string" },
    prs: {
      type: "array",
      items: {
        type: "object",
        properties: {
          number: { type: "integer" },
          verdict: { type: "string", enum: VERDICTS },
          summary: { type: "string" },
          cause: { type: "string" },
          next_step: { type: "string" },
        },
        required: ["number", "verdict", "summary", "cause", "next_step"],
        additionalProperties: false,
      },
    },
  },
  required: ["overview", "prs"],
  additionalProperties: false,
};

/** @param {Record<string, string | undefined>} env */
export function configFrom(env) {
  return {
    authors: splitList(env.MAINTENANCE_PR_AUTHORS),
    headPrefixes: splitList(env.MAINTENANCE_PR_HEAD_PREFIXES),
  };
}

export { collect };

const LABEL = {
  needs_code_change: "Needs a code change",
  major_decision: "Major upgrade: decide",
  needs_rebase: "Needs a rebase",
  investigate: "Investigate",
  superseded: "Superseded",
  ready: "Ready to review",
  not_assessed: "Not assessed",
};

/**
 * One row per collected PR, in report order. Only PR numbers that were
 * collected are kept; a collected PR the answer left out, or gave an
 * unknown verdict, is listed as not assessed.
 *
 * @param {{ prs: Array<{ number: number }> }} collected
 * @param {{ prs?: Array<{ number: number, verdict: string, summary: string, cause: string, next_step: string }> }} answer
 */
export function assess(collected, answer) {
  const known = new Set(collected.prs.map((pr) => pr.number));
  const assessed = new Map();
  for (const item of answer.prs ?? []) {
    if (known.has(item.number) && !assessed.has(item.number) && VERDICTS.includes(item.verdict)) {
      assessed.set(item.number, item);
    }
  }
  const rows = collected.prs.map(
    (pr) =>
      assessed.get(pr.number) ?? {
        number: pr.number,
        verdict: "not_assessed",
        summary: "The model's answer did not cover this PR.",
        cause: "",
        next_step: "Look at it by hand.",
      },
  );
  const order = [...VERDICTS, "not_assessed"];
  rows.sort((a, b) => order.indexOf(a.verdict) - order.indexOf(b.verdict) || a.number - b.number);
  return rows;
}

/**
 * The lines of the chat notice: how many PRs got each verdict. Built from
 * the verdict enum and counts only, never from the model's words.
 *
 * @param {Parameters<typeof assess>[0]} collected
 * @param {Parameters<typeof assess>[1]} answer
 */
export function noticeLines(collected, answer) {
  const rows = assess(collected, answer);
  if (rows.length === 0) return ["No open dependency pull requests."];
  const counts = new Map();
  for (const row of rows) counts.set(row.verdict, (counts.get(row.verdict) ?? 0) + 1);
  const lines = [`${rows.length} open dependency pull request${rows.length === 1 ? "" : "s"}:`];
  for (const verdict of [...VERDICTS, "not_assessed"]) {
    if (counts.has(verdict)) lines.push(`- ${LABEL[verdict]}: ${counts.get(verdict)}`);
  }
  return lines;
}

/** At most this many fix attempts per run. */
export const MAX_FIXES = 2;

/**
 * Paths a fix candidate's own changes may not touch: workflows and actions
 * are release and signing paths, which no automated fix should change.
 */
const NOT_FIXABLE_PATHS = [".github/"];

/**
 * Mergeability GitHub reports once it has computed it, without a conflict.
 * Anything else, including "unknown" while it is still computing, is not
 * a candidate.
 */
const MERGEABLE_STATES = ["clean", "blocked", "unstable", "has_hooks", "behind"];

/**
 * The dependency PRs a fix stage may try: the model's verdict, filtered by
 * code against the collected facts. Only the verdict, one of VERDICTS, is
 * read from the answer; its words play no part.
 *
 * A PR is a candidate when all of these hold:
 * - the model says it needs a code change;
 * - one of its own Actions jobs failed (collection read a failed log), so a
 *   green PR is never one, whatever the model says;
 * - its branch is in this repository (collection checks that);
 * - its complete list of changed files, with the old name of every renamed
 *   file, touches nothing under .github/;
 * - GitHub has computed that it merges without a conflict;
 * - it is not a draft;
 * - no fix branch exists for it, and the list of fix branches is complete.
 *
 * Lowest numbers first, at most `max`.
 *
 * @param {{ prs: Array<{ number: number, changed_files: string[], changed_files_complete?: boolean, mergeable?: boolean | null, mergeable_state?: string, draft?: boolean, failed_logs?: unknown[] }>, fix_branches_for?: number[], fix_branches_complete?: boolean }} collected
 * @param {Parameters<typeof assess>[1]} answer
 * @param {{ max?: number }} [opts]
 * @returns {number[]}
 */
export function fixCandidates(collected, answer, { max = MAX_FIXES } = {}) {
  if (collected.fix_branches_complete !== true) return [];
  const known = new Map(collected.prs.map((pr) => [pr.number, pr]));
  const fixing = new Set(collected.fix_branches_for ?? []);
  return assess(collected, answer)
    .filter((row) => row.verdict === "needs_code_change")
    .map((row) => known.get(row.number))
    .filter(
      (pr) =>
        (pr.failed_logs ?? []).length > 0 &&
        pr.changed_files_complete === true &&
        !pr.changed_files.some((file) => NOT_FIXABLE_PATHS.some((path) => file.startsWith(path))) &&
        pr.mergeable === true &&
        MERGEABLE_STATES.includes(pr.mergeable_state) &&
        pr.draft === false &&
        !fixing.has(pr.number),
    )
    .map((pr) => pr.number)
    .sort((a, b) => a - b)
    .slice(0, max);
}

/**
 * Builds the issue body from the collected facts and Claude's answer.
 * Every model-written field passes through `plain`.
 *
 * @param {ReturnType<typeof collect> extends Promise<infer T> ? T : never} collected
 * @param {{ overview: string, prs: Array<{ number: number, verdict: string, summary: string, cause: string, next_step: string }> }} answer
 * @param {{ runUrl?: string, model?: string }} meta
 */
export function render(collected, answer, meta = {}) {
  const known = new Map(collected.prs.map((pr) => [pr.number, pr]));
  const rows = assess(collected, answer);

  const lines = [];
  lines.push(`Updated ${collected.collected_at} for \`${collected.base_branch}\` at \`${collected.base_sha.slice(0, 12)}\`.`);
  lines.push("");
  lines.push(plain(answer.overview, { maxChars: 800 }));
  lines.push("");
  if (rows.length === 0) {
    lines.push("No open dependency pull requests.");
  } else {
    lines.push("| PR | Verdict | Summary | Next step |");
    lines.push("| --- | --- | --- | --- |");
    for (const row of rows) {
      lines.push(
        `| #${row.number} | ${LABEL[row.verdict]} | ${plain(row.summary, { inline: true, maxChars: 200 })} | ${plain(row.next_step, { inline: true, maxChars: 200 })} |`,
      );
    }
    lines.push("");
    const candidates = fixCandidates(collected, answer);
    if (candidates.length > 0) {
      const list = candidates.map((number) => `#${number}`).join(", ");
      lines.push(
        `Fix candidates: ${list}. The model's verdict, filtered by code: a job failed, the PR changes no workflow or action, it merges without a conflict, and it has no fix branch. When the fix stage is on, it tries each one.`,
      );
      lines.push("");
    }
    lines.push("<details><summary>Causes</summary>");
    lines.push("");
    for (const row of rows) {
      if (!row.cause) continue;
      const pr = known.get(row.number);
      lines.push(`- **#${row.number}** (${plain(pr.title, { inline: true, maxChars: 120 })}): ${plain(row.cause, { inline: true, maxChars: 600 })}`);
    }
    lines.push("");
    lines.push("</details>");
  }
  if (collected.truncated) {
    lines.push("");
    lines.push(`Only the first ${collected.prs.length} of ${collected.open_dependency_prs} matching PRs were read.`);
  }
  lines.push("");
  lines.push("---");
  lines.push(
    "Written by the scheduled maintenance workflow. Its token can read pull requests and write issues, and it edits only this one. " +
      "The verdicts are Claude's reading of CI results and logs: check before acting." +
      (meta.model ? ` Model: ${plain(meta.model, { maxChars: 60 })}.` : "") +
      (meta.runUrl ? ` Run: ${meta.runUrl}` : ""),
  );
  return lines.join("\n");
}
