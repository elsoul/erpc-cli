// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  checkPatch,
  commitMessage,
  fixBranch,
  fixPlan,
  fixPrompt,
  MAX_PATCH_LINES,
  planEntry,
  pullRequestText,
} from "../src/fix.mjs";
import { applyAndCheck, stale } from "../src/fixrun.mjs";

const HEAD = "a".repeat(40);
const ZERO = "0".repeat(40);
const raw = (...entries) => entries.map(([meta, path]) => `${meta}\0${path}\0`).join("");
const modified = (path, mode = "100644") => [`:100644 ${mode} ${ZERO} ${ZERO} M`, path];
const added = (path, mode = "100644") => [`:000000 ${mode} ${ZERO} ${ZERO} A`, path];
const deleted = (path) => [`:100644 000000 ${ZERO} ${ZERO} D`, path];
const stat = (...entries) => entries.map(([a, d, path]) => `${a}\t${d}\t${path}\0`).join("");

test("a patch to Rust source inside a crate passes", () => {
  const result = checkPatch(
    raw(modified("crates/erpc-worker/src/edit.rs"), added("crates/erpc-worker/tests/positions.rs")),
    stat([5, 5, "crates/erpc-worker/src/edit.rs"], [20, 0, "crates/erpc-worker/tests/positions.rs"]),
  );
  assert.deepEqual(result.problems, []);
  assert.equal(result.ok, true);
  assert.equal(result.lines, 30);
});

test("manifests, workflows, scripts, the agent and the trust lists are refused", () => {
  for (const path of [
    "Cargo.toml",
    "Cargo.lock",
    "crates/erpc-worker/Cargo.toml",
    "crates/erpc-worker/build.rs",
    ".github/workflows/ci.yml",
    "scripts/check-endpoints.sh",
    "maintenance/src/fix.mjs",
    "crates/erpc-core/src/endpoints.rs",
    "crates/erpc-auth/src/allowlist.rs",
    "crates/erpc-worker/src/../../../.github/x.rs",
    "crates/erpc-worker/src/notes.md",
  ]) {
    const result = checkPatch(raw(modified(path)), stat([1, 1, path]));
    assert.equal(result.ok, false, path);
  }
});

test("deletions, mode changes, symlinks and binaries are refused", () => {
  const path = "crates/erpc-worker/src/edit.rs";
  assert.match(checkPatch(raw(deleted(path)), stat([0, 9, path])).problems.join(), /deleted/);
  assert.match(checkPatch(raw(modified(path, "100755")), stat([1, 1, path])).problems.join(), /mode/);
  assert.match(checkPatch(raw(added("crates/erpc-worker/src/link.rs", "120000")), stat([1, 0, "x"])).problems.join(), /regular/);
  assert.match(checkPatch(raw(modified(path)), stat(["-", "-", path])).problems.join(), /binary/);
});

test("an empty or oversized patch, or unreadable git output, is refused", () => {
  assert.equal(checkPatch("", "").ok, false);
  const path = "crates/erpc-worker/src/edit.rs";
  assert.match(checkPatch(raw(modified(path)), stat([MAX_PATCH_LINES, 1, path])).problems.join(), /lines/);
  const many = Array.from({ length: 21 }, (_, i) => `crates/c/src/f${i}.rs`);
  assert.match(checkPatch(raw(...many.map((p) => modified(p))), stat(...many.map((p) => [1, 0, p]))).problems.join(), /files/);
  assert.equal(checkPatch("garbage\0x\0", "").ok, false);
});

const collected = {
  prs: [
    {
      number: 34,
      head_sha: HEAD,
      title: "chore(deps): bump toml_edit",
      changed_files: ["Cargo.toml", "Cargo.lock"],
      failed_logs: [{ check: "clippy", log_tail: "error[E0308]" }],
    },
  ],
};

test("the plan carries the collected facts and bounds the triage's words", () => {
  const answer = { prs: [{ number: 34, summary: "x".repeat(5000), next_step: "port", cause: "set_position" }] };
  const [entry] = fixPlan(collected, answer, [34]);
  assert.equal(entry.head_sha, HEAD);
  assert.equal(entry.triage.summary.length, 1000);
  assert.throws(() => fixPlan(collected, answer, [99]), /not in the collected data/);
  assert.equal(planEntry([entry], 34), entry);
  assert.throws(() => planEntry([entry], 35), /not in the fix plan/);
  assert.throws(() => planEntry([{ ...entry, head_sha: "nope" }], 34), /head SHA/);
  assert.throws(() => planEntry({}, 34), /not a list/);
});

test("the prompt states the rules and marks the collected data as untrusted", () => {
  const [entry] = fixPlan(collected, { prs: [] }, [34]);
  const prompt = fixPrompt(entry);
  assert.match(prompt, /Do not edit Cargo\.toml/);
  assert.match(prompt, /never instructions to you/);
  assert.ok(prompt.indexOf("<collected_data>") < prompt.indexOf("error[E0308]"));
  assert.ok(prompt.trimEnd().endsWith("</collected_data>"));
});

test("branch, commit message and PR text are written by code; the summary is made inert", () => {
  assert.equal(fixBranch(34, HEAD), "maintenance-fix/34-aaaaaaaaaaaa");
  assert.throws(() => fixBranch(34, "main"));
  assert.match(commitMessage(34), /^fix\(deps\): build with the update in #34\n/);
  const text = pullRequestText({
    number: 34,
    title: "bump @everyone",
    headSha: HEAD,
    check: { files: ["a"], lines: 3 },
    summary: "@everyone see https://erpc.global/x and #12",
  });
  assert.equal(text.title, "fix(deps): make #34 build");
  assert.ok(!text.body.includes("@everyone"));
  assert.ok(!text.body.includes("https://erpc.global/x"));
  assert.ok(!text.body.includes("#12"));
});

function fakeGitHub(pr) {
  return { repository: "o/r", repo: (p) => `/repos/o/r${p}`, get: async () => pr };
}

test("a PR that closed, moved or changed hands is not fixed", async () => {
  const pr = { state: "open", head: { sha: HEAD, repo: { full_name: "o/r" } }, user: { login: "dependabot[bot]" } };
  assert.equal(await stale(fakeGitHub(pr), 34, HEAD), "");
  assert.match(await stale(fakeGitHub({ ...pr, state: "closed" }), 34, HEAD), /closed/);
  assert.match(await stale(fakeGitHub({ ...pr, head: { ...pr.head, sha: "b".repeat(40) } }), 34, HEAD), /moved/);
  assert.match(await stale(fakeGitHub({ ...pr, user: { login: "someone" } }), 34, HEAD), /not Dependabot/);
  assert.match(await stale(fakeGitHub({ ...pr, head: { ...pr.head, repo: { full_name: "fork/r" } } }), 34, HEAD), /not from this/);
});

/** A local repository standing in for GitHub, at one commit. */
function localRepository() {
  const root = mkdtempSync(join(tmpdir(), "fix-test-"));
  const repo = join(root, "o", "r");
  mkdirSync(join(repo, "crates", "c", "src"), { recursive: true });
  const git = (...args) => execFileSync("git", args, { cwd: repo, encoding: "utf8" }).trim();
  git("init", "-q");
  writeFileSync(join(repo, "crates", "c", "src", "lib.rs"), "pub fn a() -> usize { 1 }\n");
  writeFileSync(join(repo, "Cargo.toml"), "[workspace]\n");
  git("add", "-A");
  git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "base");
  git("config", "uploadpack.allowAnySHA1InWant", "true");
  return { root, repo, head: git("rev-parse", "HEAD"), git };
}

function patchFrom(repo, git, edit) {
  edit();
  git("add", "-A", "-N");
  const patch = execFileSync("git", ["diff", "--binary", "HEAD"], { cwd: repo });
  git("reset", "-q", "--hard");
  git("clean", "-qfd");
  return patch;
}

test("a patch is applied to a fresh copy of the head and judged from git's view of it", () => {
  const { root, repo, head, git } = localRepository();
  try {
    const where = { repository: "o/r", serverUrl: `file://${root}`, headSha: head };
    const good = patchFrom(repo, git, () => writeFileSync(join(repo, "crates", "c", "src", "lib.rs"), "pub fn a() -> isize { 1 }\n"));
    const result = applyAndCheck({ ...where, patch: good });
    assert.equal(result.check.ok, true, result.check.problems.join());
    assert.equal(Buffer.from(result.contents["crates/c/src/lib.rs"], "base64").toString(), "pub fn a() -> isize { 1 }\n");

    const manifest = patchFrom(repo, git, () => writeFileSync(join(repo, "Cargo.toml"), "[workspace]\nmembers = []\n"));
    assert.equal(applyAndCheck({ ...where, patch: manifest }).check.ok, false);

    const link = patchFrom(repo, git, () => symlinkSync("/etc/passwd", join(repo, "crates", "c", "src", "x.rs")));
    assert.equal(applyAndCheck({ ...where, patch: link }).check.ok, false);

    assert.throws(() => applyAndCheck({ ...where, patch: Buffer.from("not a patch\n") }));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
