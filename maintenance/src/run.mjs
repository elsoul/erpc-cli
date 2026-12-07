#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * Entry point for scheduled maintenance tasks. Two phases, run in two jobs:
 *
 *   node src/run.mjs collect <task> <out.json>
 *       GITHUB_TOKEN with read permissions. No Anthropic access.
 *   node src/run.mjs report <task> <in.json> [--dry-run]
 *       Claude via Workload Identity Federation (ERPC AI or Anthropic, by
 *       the federation rule; src/claude.mjs), then the one report issue
 *       is created or updated with GITHUB_TOKEN (issues: write). If
 *       DISCORD_WEBHOOK_URL is set and the task has noticeLines, a notice
 *       linking the issue is posted to that Discord webhook. With
 *       --dry-run the body and the notice are printed, and neither GitHub
 *       nor Discord is written to. With MAINTENANCE_FIX_PLAN set, the
 *       fix candidates are written there for the fix stage (fixrun.mjs)
 *       and named in the step output fix-candidates.
 *
 * A task is a directory under tasks/ exporting name, title, system,
 * schema, configFrom(env), collect(gh, config) and
 * render(collected, answer, meta), and optionally
 * noticeLines(collected, answer). See maintenance/README.md.
 */

import { readFileSync, writeFileSync } from "node:fs";

import { askForJson, connect, DEFAULT_MODEL } from "./claude.mjs";
import { fixPlan } from "./fix.mjs";
import { GitHub } from "./github.mjs";
import { publishReport, webhookFrom } from "./publish.mjs";

const TASKS = {
  "dependency-prs": () => import("../tasks/dependency-prs/index.mjs"),
};

const MAX_COLLECTED_BYTES = 400_000;

async function main(argv) {
  const [phase, taskName, file, ...flags] = argv;
  const load = TASKS[taskName];
  if (!load || !["collect", "report"].includes(phase) || !file) {
    throw new Error(
      `usage: run.mjs collect|report <task> <file> [--dry-run]; tasks: ${Object.keys(TASKS).join(", ")}`,
    );
  }
  const task = await load();
  const repository = process.env.MAINTENANCE_REPOSITORY || process.env.GITHUB_REPOSITORY;
  const gh = new GitHub({ token: process.env.GITHUB_TOKEN, repository });

  if (phase === "collect") {
    const collected = await task.collect(gh, task.configFrom(process.env));
    const text = JSON.stringify(collected, null, 1);
    if (Buffer.byteLength(text) > MAX_COLLECTED_BYTES) {
      throw new Error(`collected data is ${Buffer.byteLength(text)} bytes, over ${MAX_COLLECTED_BYTES}`);
    }
    writeFileSync(file, text);
    console.log(`collected ${collected.prs?.length ?? 0} item(s) for ${task.name} in ${repository}`);
    return;
  }

  const dryRun = flags.includes("--dry-run");
  const webhook = webhookFrom(process.env);
  const collected = JSON.parse(readFileSync(file, "utf8"));
  if (collected.task !== task.name || collected.repository !== repository) {
    throw new Error("the collected data is for another task or repository");
  }
  const { auth, apiUrl, client } = await connect();
  const model = process.env.MAINTENANCE_MODEL || DEFAULT_MODEL;
  console.log(`asking ${model} at ${apiUrl} (${auth} credentials)`);
  const answer = await askForJson({
    system: task.system,
    data: JSON.stringify(collected, null, 1),
    schema: task.schema,
    model,
    client,
  });
  console.log(
    `usage: ${answer.usage.input_tokens} input, ${answer.usage.output_tokens} output tokens`,
  );
  const serverUrl = process.env.GITHUB_SERVER_URL || "https://github.com";
  const runUrl = process.env.GITHUB_RUN_ID
    ? `${serverUrl}/${repository}/actions/runs/${process.env.GITHUB_RUN_ID}`
    : undefined;
  const body = task.render(collected, answer.json, { runUrl, model: answer.model });
  // The fix stage's input: the candidates the task's code picked, with the
  // facts the fix jobs need. Written in a dry run too.
  if (task.fixCandidates && process.env.MAINTENANCE_FIX_PLAN) {
    const numbers = task.fixCandidates(collected, answer.json);
    writeFileSync(process.env.MAINTENANCE_FIX_PLAN, JSON.stringify(fixPlan(collected, answer.json, numbers), null, 1));
    if (process.env.GITHUB_OUTPUT) {
      writeFileSync(process.env.GITHUB_OUTPUT, `fix-candidates=${JSON.stringify(numbers)}\n`, { flag: "a" });
    }
    console.log(`fix candidates: ${numbers.length ? numbers.map((n) => `#${n}`).join(", ") : "none"}`);
  }
  const { issue } = await publishReport({
    task,
    repository,
    collected,
    answer: answer.json,
    body,
    webhook,
    dryRun,
    gh,
    serverUrl,
    inActions: process.env.GITHUB_ACTIONS === "true",
  });
  if (issue && process.env.GITHUB_STEP_SUMMARY) {
    writeFileSync(process.env.GITHUB_STEP_SUMMARY, `${task.title}: #${issue.number}\n`, { flag: "a" });
  }
}

main(process.argv.slice(2)).catch((error) => {
  console.error(`maintenance: ${error.message}`);
  process.exit(1);
});
