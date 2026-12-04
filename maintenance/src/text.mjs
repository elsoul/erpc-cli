// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/**
 * Text handling for what goes in and what comes out.
 *
 * In: collected text (PR bodies, CI logs) is untrusted, so it is bounded
 * and stripped of terminal escapes before the model reads it.
 *
 * Out: the model's words land in a GitHub issue. They are written there as
 * plain text: no mention can notify anyone, no link, image or HTML can
 * render, nothing autolinks (not even to this repository's own PRs), and
 * every field has a length limit. A report steered by a hostile PR body can
 * therefore be wrong, but it cannot ping people, carry a link, or hide
 * content.
 */

const ANSI = /\u001b\[[0-9;?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g;
// GitHub's log lines start with an ISO timestamp; it costs tokens and says nothing.
const LOG_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z ?/gm;
// Characters that change how text is read without being seen.
const INVISIBLE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;

/** Keeps the last `maxLines` lines before the runner's post-job cleanup, and at most `maxChars` characters of a log. */
export function logTail(text, { maxLines = 80, maxChars = 8_000 } = {}) {
  const clean = String(text).replace(ANSI, "").replace(LOG_TIMESTAMP, "").replace(INVISIBLE, "");
  let lines = clean.split(/\r?\n/);
  // The runner's own cleanup after a failed step says nothing about why it failed.
  const cleanup = lines.findIndex((line) => line.startsWith("Post job cleanup."));
  if (cleanup > 0) lines = lines.slice(0, cleanup);
  let tail = lines.slice(-maxLines).join("\n");
  if (tail.length > maxChars) tail = tail.slice(-maxChars);
  return tail;
}

/** Bounds an untrusted text field for the model's input. */
export function boundInput(text, maxChars) {
  const clean = String(text ?? "").replace(ANSI, "").replace(INVISIBLE, "");
  return clean.length > maxChars ? `${clean.slice(0, maxChars)}\n[... truncated]` : clean;
}

/**
 * Makes one model-written field safe to place in a markdown issue.
 *
 * Nothing is stripped by pattern: every ASCII punctuation character is
 * backslash-escaped, which CommonMark defines as "show this character",
 * so no link, image, reference definition, emphasis, table cell break or
 * HTML can form, however the text nests its brackets. GitHub's own
 * autolinks are made of letters and digits as well, so they are broken
 * explicitly: URL schemes, bare www. hosts, @mentions, issue references
 * (#12, GH-12, owner/repo#12) and commit SHAs (7 or more hex digits).
 *
 * @param {unknown} text
 * @param {{ maxChars?: number, inline?: boolean }} [opts]
 *   inline: for a table cell, newlines are flattened to spaces.
 */
export function plain(text, { maxChars = 600, inline = false } = {}) {
  let s = String(text ?? "").replace(ANSI, "").replace(INVISIBLE, "");
  if (inline) s = s.replace(/\s*\r?\n\s*/g, " ");
  s = s.trim();
  if (s.length > maxChars) s = `${s.slice(0, maxChars - 3)}...`;
  const JOIN = "\u2060";
  s = s.replace(/([a-z][a-z0-9+.-]*):(?=\/\/)/gi, `$1${JOIN}:`);
  s = s.replace(/\b(www)\./gi, `$1${JOIN}.`);
  s = s.replace(/@(?=[A-Za-z0-9_-])/g, `@${JOIN}`);
  s = s.replace(/#(?=\d)/g, `#${JOIN}`);
  s = s.replace(/\b(GH)-(?=\d)/gi, `$1-${JOIN}`);
  // A run of 7 or more hex digits is read as a commit SHA and linked.
  s = s.replace(/[0-9a-f]{7,}/gi, (run) => run.match(/.{1,6}/g).join(JOIN));
  return s.replace(/[!-\/:-@[-`{-~]/g, "\\$&");
}
