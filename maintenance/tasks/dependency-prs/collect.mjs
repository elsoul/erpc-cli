// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * Collects the facts about each open dependency-update pull request.
 *
 * Read-only, and it runs no pull request code: the builds were already run
 * by the repository's own CI, and this reads their results and the tail of
 * each failed job's log. What counts as a dependency PR is the caller's
 * configuration: an author list and, optionally, head-branch prefixes.
 */

import { boundInput, logTail } from "../../src/text.mjs";

const MAX_PRS = 30;
const MAX_FAILED_LOGS_PER_PR = 3;
const MAX_BODY_CHARS = 2_000;
const MAX_FILES = 40;

/** The branch prefix of the maintenance agent's own fix pull requests. */
export const FIX_BRANCH_PREFIX = "maintenance-fix/";
// Past this many fix branches the list is not trusted to be complete.
const MAX_FIX_BRANCHES = 200;

/**
 * The dependency PR numbers that have a fix branch, from the branch names
 * maintenance-fix/<number>-<sha>. These are refs of this repository, so a
 * fork's branches are not among them. A branch left by a closed fix PR still
 * counts, so a rejected fix is not tried again.
 *
 * @param {Array<{ ref: string }>} refs
 */
export function fixBranchesFor(refs) {
  const pattern = new RegExp(`^refs/heads/${FIX_BRANCH_PREFIX.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}(\\d+)-[0-9a-f]+$`);
  const numbers = refs.map((ref) => pattern.exec(ref.ref ?? "")).filter(Boolean).map((match) => Number(match[1]));
  return [...new Set(numbers)].sort((a, b) => a - b);
}

/** @param {string | undefined} value comma- or newline-separated */
export function splitList(value) {
  return String(value ?? "")
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * A PR counts when its branch is in this repository, its author is one of
 * the configured bots, and, if prefixes are configured, its branch name
 * starts with one. A fork can name its branch anything, so the branch's
 * repository is checked before its name means anything.
 *
 * @param {{ user: { login: string }, head: { ref: string, repo: { full_name: string } | null } }} pr
 * @param {{ authors: string[], headPrefixes: string[] }} config
 * @param {string} repository owner/name of the repository being triaged
 */
export function isDependencyPr(pr, { authors, headPrefixes }, repository) {
  if (pr.head?.repo?.full_name?.toLowerCase() !== repository.toLowerCase()) return false;
  if (!authors.includes(pr.user?.login)) return false;
  if (headPrefixes.length === 0) return true;
  return headPrefixes.some((prefix) => pr.head?.ref?.startsWith(prefix));
}

/**
 * @param {import("../../src/github.mjs").GitHub} gh
 * @param {{ authors: string[], headPrefixes: string[] }} config
 */
export async function collect(gh, config, { sleep = wait } = {}) {
  if (config.authors.length === 0) throw new Error("no PR authors configured (input pr-authors)");
  const repo = await gh.get(gh.repo(""));
  const base = repo.default_branch;
  const branch = await gh.get(gh.repo(`/branches/${encodeURIComponent(base)}`));
  const open = await gh.list(gh.repo(`/pulls?state=open&base=${encodeURIComponent(base)}`));
  const matching = open.filter((pr) => isDependencyPr(pr, config, gh.repository));
  // Read from the repository's own refs, not from the open PR list, which
  // a fork can flood. Not paginated: the endpoint answers every match.
  const fixRefs = await gh.get(gh.repo(`/git/matching-refs/heads/${FIX_BRANCH_PREFIX}`));
  if (!Array.isArray(fixRefs)) throw new Error("GitHub did not answer a list of fix branches");

  const prs = [];
  // One waiting budget for the whole run, so thirty slow PRs cannot use up the job's time.
  const budget = { ms: MAX_MERGEABLE_WAIT_MS };
  for (const summary of matching.slice(0, MAX_PRS)) {
    prs.push(await collectOne(gh, summary.number, base, { sleep, budget }));
  }
  return {
    task: "dependency-prs",
    repository: gh.repository,
    collected_at: new Date().toISOString(),
    base_branch: base,
    base_sha: branch.commit.sha,
    open_dependency_prs: matching.length,
    truncated: matching.length > MAX_PRS,
    fix_branches_for: fixBranchesFor(fixRefs),
    fix_branches_complete: fixRefs.length < MAX_FIX_BRANCHES,
    prs,
  };
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const MAX_MERGEABLE_WAIT_MS = 60_000;

/**
 * The PR, read again while GitHub is still computing whether it merges:
 * the first read of a PR nobody opened lately answers `mergeable: null`,
 * which would keep it out of the fix candidates.
 */
export async function readPr(gh, number, { sleep = wait, delays = [2000, 4000, 8000], budget = { ms: Infinity } } = {}) {
  let pr = await gh.get(gh.repo(`/pulls/${number}`));
  for (const ms of delays) {
    if (pr.mergeable !== null || budget.ms < ms) break;
    budget.ms -= ms;
    await sleep(ms);
    pr = await gh.get(gh.repo(`/pulls/${number}`));
  }
  return pr;
}

async function collectOne(gh, number, base, { sleep, budget }) {
  const pr = await readPr(gh, number, { sleep, budget });
  const compare = await gh.get(
    gh.repo(`/compare/${encodeURIComponent(base)}...${pr.head.sha}`),
  );
  const files = await gh.list(gh.repo(`/pulls/${number}/files`), { max: MAX_FILES });
  const runs = await gh.list(gh.repo(`/commits/${pr.head.sha}/check-runs`), {
    key: "check_runs",
    max: 100,
  });

  // One "name: result" line per check keeps 30-odd checks cheap to read.
  const checks = runs.map((run) => `${run.name}: ${run.conclusion ?? run.status}`);
  // Earliest to finish first: the job that failed first is usually the
  // cause, and gate jobs that only report another job's result end last.
  const failed = runs
    .filter((run) => run.app?.slug === "github-actions" && ["failure", "timed_out"].includes(run.conclusion))
    .sort((a, b) => String(a.completed_at).localeCompare(String(b.completed_at)));
  const failed_logs = [];
  for (const run of failed.slice(0, MAX_FAILED_LOGS_PER_PR)) {
    let log;
    try {
      // For an Actions check run, the check run id is the job id.
      log = logTail(await gh.get(gh.repo(`/actions/jobs/${run.id}/logs`), { raw: true }));
    } catch (error) {
      log = `[log unavailable: ${error.message}]`;
    }
    failed_logs.push({ check: run.name, log_tail: log });
  }

  return {
    number: pr.number,
    title: boundInput(pr.title, 300),
    author: pr.user.login,
    head_ref: pr.head.ref,
    head_sha: pr.head.sha,
    created_at: pr.created_at,
    updated_at: pr.updated_at,
    draft: pr.draft,
    labels: (pr.labels ?? []).map((label) => label.name),
    mergeable: pr.mergeable,
    mergeable_state: pr.mergeable_state,
    // The PR's base commit is how far behind it was built; behind_by is
    // how many commits the default branch has gained since.
    commits_behind_base: compare.behind_by,
    // Both names of a renamed file, so a move out of a directory still
    // shows the directory.
    changed_files: [...new Set(files.flatMap((file) => [file.filename, file.previous_filename].filter(Boolean)))],
    // At the cap, the list may be incomplete.
    changed_files_complete: files.length < MAX_FILES,
    body: boundInput(pr.body, MAX_BODY_CHARS),
    checks,
    failed_logs,
  };
}
