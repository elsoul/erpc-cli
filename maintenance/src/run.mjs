#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * Entry point for scheduled maintenance tasks. Two phases, run in two jobs:
 *
 *   node src/run.mjs collect <task> <out.json>
 *       GITHUB_TOKEN with read permissions. No Anthropic access.
 *   node src/run.mjs report <task> <in.json> [--dry-run]
 *       Claude via Workload Identity Federation, then the one report issue
 *       is created or updated with GITHUB_TOKEN (issues: write). If
 *       DISCORD_WEBHOOK_URL is set and the task has noticeLines, a notice
 *       linking the issue is posted to that Discord webhook. With
 *       --dry-run the body and the notice are printed, and neither GitHub
 *       nor Discord is written to.
 *
 * A task is a directory under tasks/ exporting name, title, system,
 * schema, configFrom(env), collect(gh, config) and
 * render(collected, answer, meta), and optionally
 * noticeLines(collected, answer). See maintenance/README.md.
 */

import { randomUUID } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

import { askForJson, DEFAULT_MODEL, prepareFederation } from "./claude.mjs";
import { isWebhookUrl, payload, postNotice } from "./discord.mjs";
import { GitHub } from "./github.mjs";
import { upsertReport } from "./report.mjs";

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
  const collected = JSON.parse(readFileSync(file, "utf8"));
  if (collected.task !== task.name || collected.repository !== repository) {
    throw new Error("the collected data is for another task or repository");
  }
  const auth = await prepareFederation();
  const model = process.env.MAINTENANCE_MODEL || DEFAULT_MODEL;
  console.log(`asking ${model} (${auth} credentials)`);
  const answer = await askForJson({
    system: task.system,
    data: JSON.stringify(collected, null, 1),
    schema: task.schema,
    model,
  });
  console.log(
    `usage: ${answer.usage.input_tokens} input, ${answer.usage.output_tokens} output tokens`,
  );
  const runUrl =
    process.env.GITHUB_SERVER_URL && process.env.GITHUB_RUN_ID
      ? `${process.env.GITHUB_SERVER_URL}/${repository}/actions/runs/${process.env.GITHUB_RUN_ID}`
      : undefined;
  const body = task.render(collected, answer.json, { runUrl, model: answer.model });
  const webhook = process.env.DISCORD_WEBHOOK_URL ?? "";
  if (webhook && !isWebhookUrl(webhook)) {
    // Checked before anything is written, so a bad secret fails the run early.
    throw new Error("DISCORD_WEBHOOK_URL does not have Discord's webhook form");
  }
  const notice = (issueUrl) =>
    payload({
      title: `${task.title}: ${repository}`,
      url: issueUrl,
      lines: task.noticeLines(collected, answer.json),
      footer: "Verdicts are Claude's reading of CI results: check the report before acting.",
    });

  if (dryRun) {
    console.log(`\n--- ${task.title} (dry run, not posted) ---\n`);
    // In Actions, a log line starting with :: is a command to the runner;
    // the model's words must not be able to issue one.
    const stop = randomUUID();
    if (process.env.GITHUB_ACTIONS === "true") console.log(`::stop-commands::${stop}`);
    console.log(body);
    if (task.noticeLines) {
      const where = webhook ? "would be posted to the configured webhook" : "no webhook is configured";
      console.log(`\n--- Discord notice (${where}) ---\n`);
      console.log(JSON.stringify(notice(`${process.env.GITHUB_SERVER_URL ?? "https://github.com"}/${repository}/issues`), null, 1));
    }
    if (process.env.GITHUB_ACTIONS === "true") console.log(`::${stop}::`);
    return;
  }
  const issue = await upsertReport(gh, { key: task.name, title: task.title, body });
  console.log(`${issue.action} issue #${issue.number}`);
  if (process.env.GITHUB_STEP_SUMMARY) {
    writeFileSync(process.env.GITHUB_STEP_SUMMARY, `${task.title}: #${issue.number}\n`, { flag: "a" });
  }
  if (webhook && task.noticeLines) {
    const issueUrl = `${process.env.GITHUB_SERVER_URL ?? "https://github.com"}/${repository}/issues/${issue.number}`;
    await postNotice(webhook, notice(issueUrl));
    console.log("posted the Discord notice");
  }
}

main(process.argv.slice(2)).catch((error) => {
  console.error(`maintenance: ${error.message}`);
  process.exit(1);
});
