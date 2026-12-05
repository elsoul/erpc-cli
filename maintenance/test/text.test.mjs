// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { boundInput, logTail, plain } from "../src/text.mjs";

const ZWJ = String.fromCharCode(0x2060);

const HOSTILE = [
  "[x\\]](//erpc.global/a)",
  "[[y]](//erpc.global/b)",
  "see [r]\n\n[r]: //erpc.global/ref",
  "![i\\]](//erpc.global/p.png)",
  "[a](https://erpc.global/x) https://erpc.global/y <a href=x>h</a> <img src=x> <!-- c -->",
  "www.github.com and WWW.github.com",
  "ping @octocat @octo-org/maintainers, mail a@erpc.global",
  "refs #12 GH-13 octo-org/other#8, commit aa7b2cd and aa7b2cd6abcdef0123456789",
  "**bold** _it_ `code` ~~s~~ | pipe | &amp;",
  "line\n# heading\n> quote\n- item\n```\nfence\n```",
];

/** Every ASCII punctuation character is escaped, so markdown can form nothing. */
function inert(out) {
  const punct = /[!-\/:-@[-`{-~]/;
  for (let i = 0; i < out.length; i += 1) {
    if (out[i] === "\\") {
      assert.ok(punct.test(out[i + 1] ?? ""), `a lone backslash at ${i} in ${out}`);
      i += 1;
    } else {
      assert.ok(!punct.test(out[i]), `unescaped ${out[i]} at ${i} in ${out}`);
    }
  }
}

test("hostile markdown comes out with every metacharacter escaped", () => {
  for (const sample of HOSTILE) inert(plain(sample));
});

test("GitHub's letter-and-digit autolinks are broken", () => {
  const out = plain(HOSTILE.slice(4, 8).join(" ")).replaceAll("\\", "");
  assert.ok(!/[a-z]:\/\//i.test(out), "a scheme");
  assert.ok(!/\bwww\./i.test(out), "a www. host");
  assert.ok(!/@[A-Za-z0-9]/.test(out), "a mention or e-mail address");
  assert.ok(!/#\d/.test(out) && !/GH-\d/i.test(out), "an issue reference");
  assert.ok(!/\b[0-9a-f]{7,}\b/i.test(out), "a commit SHA");
  assert.ok(out.includes(`@${ZWJ}octocat`), "still readable");
});

test("invisible and bidi characters are removed", () => {
  const sneaky = ["a", 0x200b, "b", 0x202e, "c", 0xfeff, "d"].map((x) => (typeof x === "number" ? String.fromCharCode(x) : x)).join("");
  assert.equal(plain(sneaky), "abcd");
});

test("inline fields stay on one line and cannot break a table row", () => {
  assert.equal(plain("a | b\n\nc", { inline: true }), "a \\| b c");
});

test("every field has a length limit", () => {
  assert.equal(plain("x".repeat(1000), { maxChars: 50 }), `${"x".repeat(47)}\\.\\.\\.`);
  assert.ok(boundInput("y".repeat(5000), 100).length < 130);
});

test("a log tail stops before the runner's cleanup and drops timestamps and colour", () => {
  const log = [
    "2026-12-01T10:00:00.1234567Z \u001b[31merror[E0599]\u001b[0m: no method named `finalize`",
    "2026-12-01T10:00:01.0000000Z ##[error]Process completed with exit code 101.",
    "2026-12-01T10:00:02.0000000Z Post job cleanup.",
    "2026-12-01T10:00:03.0000000Z [command]/usr/bin/git version",
  ].join("\n");
  const tail = logTail(log);
  assert.equal(tail, "error[E0599]: no method named `finalize`\n##[error]Process completed with exit code 101.");
});

test("a log tail is bounded in lines and characters", () => {
  const log = Array.from({ length: 500 }, (_, i) => `line ${i} ${"z".repeat(200)}`).join("\n");
  const tail = logTail(log);
  assert.ok(tail.length <= 8000);
  assert.ok(tail.endsWith("line 499 " + "z".repeat(200)));
});
