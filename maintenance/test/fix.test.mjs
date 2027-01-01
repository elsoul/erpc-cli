// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
import { applyAndCheck, expectedCandidates, openFix, publish, stale, unexpectedArtifacts } from "../src/fixrun.mjs";

const HEAD = "a".repeat(40);
// git hooks export GIT_DIR and friends; a test repository must not inherit them.
const GIT_ENV = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("GIT_")));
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
    "crates/erpc-core/src/endpoints/validate.rs",
    "crates/erpc-auth/src/allowlist.rs",
    "crates/erpc-auth/src/allowlist/sub.rs",
    "crates/erpc-auth/src/lib.rs",
    "crates/erpc-wallet/src/lib.rs",
    "crates/erpc-x402/tests/pay.rs",
    "crates/erpc-secret/src/store.rs",
    "crates/erpc-worker/src/../../../.github/x.rs",
    "crates/erpc-worker/src/notes.md",
  ]) {
    const result = checkPatch(raw(modified(path)), stat([1, 1, path]));
    assert.equal(result.ok, false, path);
  }
  const addedSubmodule = checkPatch(
    raw(added("crates/erpc-core/src/endpoints/extra.rs")),
    stat([10, 0, "crates/erpc-core/src/endpoints/extra.rs"]),
  );
  assert.equal(addedSubmodule.ok, false);
  assert.match(addedSubmodule.problems.join(), /only a person changes/);
});

test("deletions, mode changes, symlinks and binaries are refused", () => {
  const path = "crates/erpc-worker/src/edit.rs";
  assert.match(checkPatch(raw(deleted(path)), stat([0, 9, path])).problems.join(), /deleted/);
  assert.match(checkPatch(raw(modified(path, "100755")), stat([1, 1, path])).problems.join(), /mode/);
  assert.match(checkPatch(raw(added("crates/erpc-worker/src/link.rs", "120000")), stat([1, 0, "x"])).problems.join(), /regular/);
  assert.match(checkPatch(raw(modified(path)), stat(["-", "-", path])).problems.join(), /binary/);
});

test("gitlinks and renames are refused", () => {
  const path = "crates/erpc-worker/src/edit.rs";
  assert.match(checkPatch(raw(added("crates/erpc-worker/src/sub", "160000")), stat(["-", "-", "crates/erpc-worker/src/sub"])).problems.join(), /regular/);
  // A rename carries two paths; the reader takes one per entry and refuses the rest.
  const renamed = `:100644 100644 ${ZERO} ${ZERO} R100\0crates/erpc-worker/src/old.rs\0${path}\0`;
  const result = checkPatch(renamed, stat([0, 0, path]));
  assert.equal(result.ok, false);
  assert.match(result.problems.join(), /could not be read|status R100/);
});

test("publish takes only the PR numbers the report job named", () => {
  assert.deepEqual([...expectedCandidates("[34,35]")], [34, 35]);
  assert.throws(() => expectedCandidates(undefined), /FIX_CANDIDATES/);
  assert.throws(() => expectedCandidates("{}"), /list of PR numbers/);
  assert.throws(() => expectedCandidates('["34"]'), /list of PR numbers/);
  assert.throws(() => expectedCandidates("[0]"), /list of PR numbers/);
  const names = ["maintenance-fix-34", "maintenance-fix-99", "maintenance-fix-034", "other"];
  assert.deepEqual(unexpectedArtifacts(names, new Set([34])), ["maintenance-fix-99", "maintenance-fix-034", "other"]);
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
  assert.doesNotMatch(text.body, /@everyone/);
  assert.doesNotMatch(text.body, /erpc\.global/);
  assert.doesNotMatch(text.body, /#12/);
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
  const git = (...args) => execFileSync("git", args, { cwd: repo, encoding: "utf8", env: GIT_ENV }).trim();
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
  const patch = execFileSync("git", ["diff", "--binary", "HEAD"], { cwd: repo, env: GIT_ENV });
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

test("a nested repository in the patched tree is refused as a gitlink", () => {
  const { root, repo, head, git } = localRepository();
  try {
    const where = { repository: "o/r", serverUrl: `file://${root}`, headSha: head };
    // Named like Rust source, so only the mode refuses it.
    const sub = join(repo, "crates", "c", "src", "sub.rs");
    const gitlink = patchFrom(repo, git, () => {
      mkdirSync(sub);
      execFileSync("git", ["init", "-q"], { cwd: sub, env: GIT_ENV });
      writeFileSync(join(sub, "a.rs"), "\n");
      execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", "-A"], { cwd: sub, env: GIT_ENV });
      execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "s"], { cwd: sub, env: GIT_ENV });
    });
    const { check } = applyAndCheck({ ...where, patch: gitlink });
    assert.equal(check.ok, false);
    assert.match(check.problems.join(), /not a regular file \(mode 160000\)/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

const WORKFLOW = readFileSync(new URL("../../.github/workflows/maintenance-agent-dependency-prs.yml", import.meta.url), "utf8");

/** The lines of one job, from its key to the next job's. */
function job(name) {
  const start = WORKFLOW.indexOf(`\n  ${name}:\n`);
  assert.ok(start >= 0, name);
  const rest = WORKFLOW.slice(start + 1);
  const next = rest.slice(1).search(/\n {2}[a-z-]+:\n/);
  return next < 0 ? rest : rest.slice(0, next + 1);
}

test("the fix job runs Claude Code in a container that sees no runner token", () => {
  const fix = job("fix");
  assert.match(fix, /contents: read/);
  assert.doesNotMatch(fix, /contents: write|pull-requests: write|secrets\./);
  const run = fix.slice(fix.indexOf("docker run"), fix.indexOf('"$IMAGE" sh /opt/fix.sh'));
  assert.match(run, /--user "\$\(id -u\):\$\(id -g\)"/);
  assert.match(run, /claude-code-linux-x64:\/opt\/claude:ro/);
  assert.match(run, /"\$oidc:\/oidc:ro"/);
  assert.doesNotMatch(run, /--privileged|--cap-add|docker\.sock|ACTIONS_|GITHUB_TOKEN|--network[= ]host|pr\/\.git|"pr:/);
  assert.match(fix, /rust:[0-9.]+-bookworm@sha256:[0-9a-f]{64}/);
});

test("only the publish job holds the App's token, and it has no OIDC", () => {
  const publish = job("publish");
  assert.match(publish, /needs: \[report, fix\]/);
  assert.match(publish, /FIX_CANDIDATES: \$\{\{ needs\.report\.outputs\.fix-candidates \}\}/);
  assert.doesNotMatch(publish, /id-token/);
  assert.doesNotMatch(job("fix"), /MAINTENANCE_APP_PRIVATE_KEY/);
});

test("publish stops before anything when an artifact is not a candidate's", async () => {
  const dir = mkdtempSync(join(tmpdir(), "fixes-"));
  const saved = process.env.FIX_CANDIDATES;
  try {
    for (const n of [34, 99]) {
      mkdirSync(join(dir, `maintenance-fix-${n}`));
      writeFileSync(join(dir, `maintenance-fix-${n}`, "meta.json"), JSON.stringify({ number: n, head_sha: HEAD }));
    }
    const asked = [];
    const gh = { repository: "o/r", repo: (p) => `/repos/o/r${p}`, get: async (p) => (asked.push(p), []) };
    process.env.FIX_CANDIDATES = "[34]";
    await assert.rejects(publish(gh, [dir, "--dry-run"]), /unexpected fix artifacts: maintenance-fix-99/);
    assert.ok(!asked.some((p) => p.includes("/pulls/")), "no PR was read");
    delete process.env.FIX_CANDIDATES;
    await assert.rejects(publish(gh, [dir, "--dry-run"]), /FIX_CANDIDATES/);
  } finally {
    if (saved === undefined) delete process.env.FIX_CANDIDATES;
    else process.env.FIX_CANDIDATES = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a branch whose PR could not be opened is deleted", async () => {
  const calls = [];
  const gh = {
    repo: (p) => `/repos/o/r${p}`,
    get: async () => ({ tree: { sha: "t" } }),
    request: async (method, path) => {
      calls.push(`${method} ${path}`);
      if (path.endsWith("/pulls")) throw new Error("GitHub answered 422");
      return { sha: "s" };
    },
  };
  const meta = { number: 34, head_sha: HEAD, title: "bump" };
  const check = { files: ["crates/c/src/lib.rs"], lines: 2 };
  await assert.rejects(openFix(gh, { meta, check, contents: { "crates/c/src/lib.rs": "eA==" }, summary: "", dryRun: false }), /422/);
  assert.equal(calls.at(-1), "DELETE /repos/o/r/git/refs/heads/maintenance-fix/34-aaaaaaaaaaaa");
});
