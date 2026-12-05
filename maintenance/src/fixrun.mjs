#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * Entry point for the fix stage (see fix.mjs and maintenance/README.md).
 *
 *   node src/fixrun.mjs prepare <plan.json> <number> <out-dir>
 *       In the fix job, before Claude Code runs, with a read-only
 *       GITHUB_TOKEN. Stops if the PR is closed or its head moved since the
 *       report; otherwise writes prompt.txt and meta.json to <out-dir>.
 *   node src/fixrun.mjs publish <artifacts-dir> [--dry-run]
 *       In the publish job, with the App's installation token as
 *       GITHUB_TOKEN. Each subdirectory holds meta.json and fix.patch from
 *       one fix job. Each patch is applied to a clean copy of the PR head,
 *       checked, and turned into a commit on a new branch through the API,
 *       and a pull request is opened. Nothing from the patch is run.
 *       With --dry-run it prints what it would open.
 */

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { checkPatch, commitMessage, fixBranch, fixPrompt, planEntry, pullRequestText } from "./fix.mjs";
import { GitHub } from "./github.mjs";

const SHA = /^[0-9a-f]{40}$/;
const DEPENDABOT = "dependabot[bot]";
const MAX_PATCH_BYTES = 200_000;

/** Reads a PR and returns why it may not be fixed now, or "" when it may. */
export async function stale(gh, number, headSha) {
  const pr = await gh.get(gh.repo(`/pulls/${number}`));
  if (pr.state !== "open") return `#${number} is ${pr.state}`;
  if (pr.head.sha !== headSha) return `#${number} moved to ${pr.head.sha.slice(0, 12)} since the report`;
  if (pr.user.login !== DEPENDABOT) return `#${number} is not Dependabot's`;
  if (pr.head.repo?.full_name !== gh.repository) return `#${number} is not from this repository`;
  return "";
}

async function prepare(gh, [planFile, numberText, outDir]) {
  const number = Number(numberText);
  if (!Number.isInteger(number) || number <= 0) throw new Error("the PR number is not a positive integer");
  const entry = planEntry(JSON.parse(readFileSync(planFile, "utf8")), number);
  const why = await stale(gh, number, entry.head_sha);
  if (why) throw new Error(`not fixing: ${why}`);
  writeFileSync(join(outDir, "prompt.txt"), fixPrompt(entry));
  writeFileSync(join(outDir, "meta.json"), JSON.stringify({ number, head_sha: entry.head_sha, title: entry.title }));
  console.log(`prepared #${number} at ${entry.head_sha.slice(0, 12)}`);
}

/**
 * git with no global or system configuration, so that no filter, hook or
 * helper from the runner's setup runs on the patched tree.
 */
function git(dir, home, args, opts = {}) {
  return execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "core.fsmonitor=false", ...args], {
    cwd: dir,
    env: { PATH: process.env.PATH, HOME: home, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0" },
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
    ...opts,
  });
}

/** Applies a patch to a fresh copy of the PR head and checks the result. */
export function applyAndCheck({ repository, serverUrl, headSha, patch }) {
  const root = mkdtempSync(join(tmpdir(), "maintenance-fix-"));
  // HOME is an empty directory of its own, outside the patched tree.
  const home = join(root, "home");
  const dir = join(root, "repo");
  mkdirSync(home);
  mkdirSync(dir);
  try {
    git(dir, home, ["init", "-q"]);
    // A public repository: the fetch needs no credentials.
    git(dir, home, ["fetch", "-q", "--depth=1", `${serverUrl}/${repository}`, headSha]);
    git(dir, home, ["checkout", "-q", "--detach", headSha]);
    git(dir, home, ["apply", "--index", "--whitespace=nowarn", "-"], { input: patch });
    const raw = git(dir, home, ["diff", "--cached", "--raw", "--no-renames", "-z", "--no-abbrev"]);
    const numstat = git(dir, home, ["diff", "--cached", "--numstat", "--no-renames", "-z"]);
    const check = checkPatch(raw, numstat);
    const contents = check.ok
      ? Object.fromEntries(check.files.map((path) => [path, readFileSync(join(dir, path)).toString("base64")]))
      : {};
    return { check, contents };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

export async function openFix(gh, { meta, check, contents, summary, dryRun, runUrl }) {
  const branch = fixBranch(meta.number, meta.head_sha);
  const text = pullRequestText({ number: meta.number, title: meta.title, headSha: meta.head_sha, check, summary, runUrl });
  if (dryRun) {
    console.log(`would open ${branch}: ${text.title}\n${text.body}`);
    return;
  }
  const head = await gh.get(gh.repo(`/git/commits/${meta.head_sha}`));
  const tree = [];
  for (const [path, content] of Object.entries(contents)) {
    const blob = await gh.request("POST", gh.repo("/git/blobs"), { body: { content, encoding: "base64" } });
    tree.push({ path, mode: "100644", type: "blob", sha: blob.sha });
  }
  const newTree = await gh.request("POST", gh.repo("/git/trees"), { body: { base_tree: head.tree.sha, tree } });
  const commit = await gh.request("POST", gh.repo("/git/commits"), {
    body: { message: commitMessage(meta.number), tree: newTree.sha, parents: [meta.head_sha] },
  });
  await gh.request("POST", gh.repo("/git/refs"), { body: { ref: `refs/heads/${branch}`, sha: commit.sha } });
  let pr;
  try {
    pr = await gh.request("POST", gh.repo("/pulls"), {
      body: { title: text.title, body: text.body, head: branch, base: "main", maintainer_can_modify: false },
    });
  } catch (error) {
    // A branch with no PR would make every later run skip this one.
    await gh.request("DELETE", gh.repo(`/git/refs/heads/${branch}`)).catch(() => {});
    throw error;
  }
  console.log(`opened #${pr.number} from ${branch}`);
}

/** The report job's fix candidates, a JSON list of PR numbers. */
export function expectedCandidates(raw) {
  let list;
  try {
    list = JSON.parse(raw ?? "");
  } catch {
    throw new Error("FIX_CANDIDATES is not set to the report job's list");
  }
  if (!Array.isArray(list) || !list.every((n) => Number.isInteger(n) && n > 0)) {
    throw new Error("FIX_CANDIDATES is not a list of PR numbers");
  }
  return new Set(list);
}

/** Artifact directories that are not `maintenance-fix-<n>` for a candidate n. */
export function unexpectedArtifacts(names, candidates) {
  return names.filter((name) => !candidates.has(Number(/^maintenance-fix-([1-9]\d*)$/.exec(name)?.[1])));
}

export async function publish(gh, [dir, ...flags]) {
  const dryRun = flags.includes("--dry-run");
  const serverUrl = process.env.GITHUB_SERVER_URL || "https://github.com";
  const runUrl = process.env.GITHUB_RUN_ID
    ? `${serverUrl}/${gh.repository}/actions/runs/${process.env.GITHUB_RUN_ID}`
    : undefined;
  // The PR numbers the report job chose, passed by the workflow, not read from the artifacts.
  const candidates = expectedCandidates(process.env.FIX_CANDIDATES);
  const existing = await gh.get(gh.repo("/git/matching-refs/heads/maintenance-fix/"));
  if (!Array.isArray(existing)) throw new Error("GitHub did not list the fix branches");
  // Fail closed: an artifact for a PR the report did not name stops everything.
  const names = readdirSync(dir).sort();
  const unexpected = unexpectedArtifacts(names, candidates);
  if (unexpected.length) throw new Error(`unexpected fix artifacts: ${unexpected.join(", ")}`);
  let failures = 0;
  for (const name of names) {
    try {
      const meta = JSON.parse(readFileSync(join(dir, name, "meta.json"), "utf8"));
      if (!Number.isInteger(meta.number) || meta.number <= 0 || !SHA.test(meta.head_sha)) {
        throw new Error("meta.json is not a PR number and a head SHA");
      }
      if (name !== `maintenance-fix-${meta.number}`) throw new Error(`${name} does not match #${meta.number}`);
      if (!candidates.has(meta.number)) throw new Error(`#${meta.number} is not one of the report's candidates`);
      const branch = fixBranch(meta.number, meta.head_sha);
      if (existing.some((ref) => ref.ref.startsWith(`refs/heads/maintenance-fix/${meta.number}-`))) {
        console.log(`#${meta.number}: a fix branch exists already, skipped`);
        continue;
      }
      const why = await stale(gh, meta.number, meta.head_sha);
      if (why) throw new Error(why);
      const patch = readFileSync(join(dir, name, "fix.patch"));
      if (patch.length === 0) {
        console.log(`#${meta.number}: Claude Code changed nothing`);
        continue;
      }
      if (patch.length > MAX_PATCH_BYTES) throw new Error(`the patch is ${patch.length} bytes`);
      // The title comes from GitHub, not from the artifact.
      const pr = await gh.get(gh.repo(`/pulls/${meta.number}`));
      const { check, contents } = applyAndCheck({ repository: gh.repository, serverUrl, headSha: meta.head_sha, patch });
      if (!check.ok) throw new Error(`the patch was refused: ${check.problems.join("; ")}`);
      let summary = "";
      try {
        summary = readFileSync(join(dir, name, "summary.txt"), "utf8");
      } catch {
        // No summary: the PR says so.
      }
      await openFix(gh, { meta: { ...meta, title: pr.title }, check, contents, summary, dryRun, runUrl });
      console.log(`#${meta.number}: ${branch}, ${check.files.length} file(s), ${check.lines} line(s)`);
    } catch (error) {
      failures += 1;
      console.error(`${name}: ${error.message}`);
    }
  }
  if (failures) throw new Error(`${failures} fix(es) not opened`);
}

async function main(argv) {
  const [command, ...rest] = argv;
  const repository = process.env.MAINTENANCE_REPOSITORY || process.env.GITHUB_REPOSITORY;
  const gh = new GitHub({ token: process.env.GITHUB_TOKEN, repository });
  if (command === "prepare") return prepare(gh, rest);
  if (command === "publish") return publish(gh, rest);
  throw new Error("usage: fixrun.mjs prepare <plan.json> <number> <out-dir> | publish <dir> [--dry-run]");
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(`maintenance: ${error.message}`);
    process.exit(1);
  });
}
