// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * One report issue per task, rewritten in place each run, so a weekly job
 * leaves one current page rather than a trail of comments. The issue is
 * found by a marker line in its body, and only among open issues that the
 * workflow's own bot account opened: a person's issue that happens to carry
 * the marker is never overwritten.
 */

export const BOT_LOGIN = "github-actions[bot]";

export function marker(key) {
  if (!/^[a-z0-9-]+$/.test(key)) throw new Error(`bad report key ${JSON.stringify(key)}`);
  return `<!-- maintenance-report:${key} -->`;
}

/**
 * @param {import("./github.mjs").GitHub} gh
 * @param {{ key: string, title: string, body: string }} report
 */
export async function upsertReport(gh, { key, title, body }) {
  const tag = marker(key);
  const full = `${tag}\n${body}`;
  const open = await gh.list(
    gh.repo(`/issues?state=open&creator=${encodeURIComponent(BOT_LOGIN)}`),
    { max: 200 },
  );
  const existing = open.find(
    (issue) => !issue.pull_request && issue.user?.login === BOT_LOGIN && issue.body?.startsWith(tag),
  );
  if (existing) {
    await gh.request("PATCH", gh.repo(`/issues/${existing.number}`), { body: { title, body: full } });
    return { action: "updated", number: existing.number };
  }
  const created = await gh.request("POST", gh.repo("/issues"), { body: { title, body: full } });
  return { action: "created", number: created.number };
}
