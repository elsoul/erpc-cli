// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * The end of the report phase: write the report issue, then announce it.
 * Kept apart from run.mjs so that the order and the dry-run behaviour are
 * tested with the writers replaced.
 */

import { randomUUID } from "node:crypto";

import { isWebhookUrl, payload, postNotice } from "./discord.mjs";
import { upsertReport } from "./report.mjs";

/**
 * The Discord webhook URL from the environment, or "" when none is set.
 * Called at the start of the report phase, before Claude is asked, so a
 * malformed secret fails the run before it costs anything or writes
 * anything. The error does not repeat the value.
 *
 * @param {Record<string, string | undefined>} env
 */
export function webhookFrom(env) {
  const webhook = env.DISCORD_WEBHOOK_URL ?? "";
  if (webhook && !isWebhookUrl(webhook)) {
    throw new Error("DISCORD_WEBHOOK_URL does not have Discord's webhook form");
  }
  return webhook;
}

/**
 * The notice for a report: the task's title and repository, a link, and
 * the task's own lines. Nothing in it comes from the model's answer except
 * through `task.noticeLines`, which builds counts from the verdict enum.
 */
export function noticeFor(task, repository, collected, answer, issueUrl) {
  return payload({
    title: `${task.title}: ${repository}`,
    url: issueUrl,
    lines: task.noticeLines(collected, answer),
    footer: "Verdicts are Claude's reading of CI results: check the report before acting.",
  });
}

/**
 * @param {{
 *   task: { name: string, title: string, noticeLines?: Function },
 *   repository: string,
 *   collected: object,
 *   answer: object,
 *   body: string,
 *   webhook: string,
 *   dryRun: boolean,
 *   gh: object,
 *   serverUrl?: string,
 *   inActions?: boolean,
 *   upsert?: typeof upsertReport,
 *   post?: typeof postNotice,
 *   log?: (line: string) => void,
 * }} opts
 * @returns {Promise<{ issue?: { action: string, number: number }, posted: boolean }>}
 */
export async function publishReport({
  task,
  repository,
  collected,
  answer,
  body,
  webhook,
  dryRun,
  gh,
  serverUrl = "https://github.com",
  inActions = false,
  upsert = upsertReport,
  post = postNotice,
  log = console.log,
}) {
  const announce = Boolean(webhook && task.noticeLines);
  if (dryRun) {
    log(`\n--- ${task.title} (dry run, not posted) ---\n`);
    // In Actions, a log line starting with :: is a command to the runner;
    // the model's words must not be able to issue one.
    const stop = randomUUID();
    if (inActions) log(`::stop-commands::${stop}`);
    log(body);
    if (task.noticeLines) {
      const where = webhook ? "would be posted to the configured webhook" : "no webhook is configured";
      log(`\n--- Discord notice (${where}) ---\n`);
      log(JSON.stringify(noticeFor(task, repository, collected, answer, `${serverUrl}/${repository}/issues`), null, 1));
    }
    if (inActions) log(`::${stop}::`);
    return { posted: false };
  }
  const issue = await upsert(gh, { key: task.name, title: task.title, body });
  log(`${issue.action} issue #${issue.number}`);
  if (!announce) return { issue, posted: false };
  await post(webhook, noticeFor(task, repository, collected, answer, `${serverUrl}/${repository}/issues/${issue.number}`));
  log("posted the Discord notice");
  return { issue, posted: true };
}
