#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Self-test for .claude/hooks/oss-review-variant.sh, the hook that assigns
# each branch's reviews to one version of the review gate. Each case feeds
# the hook a PreToolUse input from a scratch repository and checks what it
# prints. Also checks that the hook is registered, and that the baseline
# variant has the same instructions as oss-review.
set -uo pipefail

source_root="$(git rev-parse --show-toplevel)" || exit 1
hook="$source_root/.claude/hooks/oss-review-variant.sh"
agents="$source_root/.claude/agents"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is not installed, so the hook's redirections cannot be verified here." >&2
  exit 1
fi

work="$(mktemp -d)" || exit 1
trap 'rm -rf "$work"' EXIT
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE
repo="$work/repo"
git init -q -b main "$repo" || exit 1
git -C "$repo" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m init || exit 1
# The hook keeps its per-session markers under TMPDIR; give it its own.
export TMPDIR="$work/tmp"
mkdir -p "$TMPDIR" || exit 1
markers="$TMPDIR/erpc-oss-review-variant-$(id -u)"
session=s-0123

fail=0
pass=0
ok() { pass=$((pass + 1)); }
bad() { printf 'FAIL: %s\n' "$1"; fail=1; }

# input <agent> [cwd] [session]: a PreToolUse input for an Agent launch.
input() {
  jq -cn --arg agent "$1" --arg cwd "${2:-$repo}" --arg session "${3:-$session}" \
    '{hook_event_name: "PreToolUse", session_id: $session, tool_name: "Agent", cwd: $cwd,
      tool_input: {subagent_type: $agent, description: "Review", prompt: "Review the branch. Target abc."}}'
}

# start [cwd] [session]: the SessionStart input.
start() {
  jq -cn --arg cwd "${1:-$repo}" --arg session "${2:-$session}" \
    '{hook_event_name: "SessionStart", session_id: $session, source: "startup", cwd: $cwd}' | sh "$hook"
}

# expect <name> <agent> <expected agent, or "none"> [PATH]
expect() {
  local name="$1" agent="$2" want="$3" path="${4:-$PATH}" out rc got
  out="$(input "$agent" | PATH="$path" sh "$hook")"
  rc=$?
  if [ "$rc" -ne 0 ]; then bad "$name: exit $rc"; return; fi
  if [ "$want" = none ]; then
    if [ -n "$out" ]; then bad "$name: expected no output, got $out"; else ok; fi
    return
  fi
  got="$(printf '%s' "$out" | jq -r '.hookSpecificOutput.updatedInput.subagent_type')"
  if [ "$got" != "$want" ]; then bad "$name: expected $want, got $got"; return; fi
  # Only the agent's name changes: the rest of the input is kept, and the
  # hook neither approves nor denies the launch.
  if [ "$(printf '%s' "$out" | jq -c '.hookSpecificOutput.updatedInput | del(.subagent_type)')" != \
       '{"description":"Review","prompt":"Review the branch. Target abc."}' ]; then
    bad "$name: other input fields changed: $out"; return
  fi
  if [ "$(printf '%s' "$out" | jq -c '.hookSpecificOutput | keys')" != '["hookEventName","updatedInput"]' ]; then
    bad "$name: output carries more than the new input: $out"; return
  fi
  ok
}

on() { git -C "$repo" checkout -q -B "$1" || exit 1; }

# A session that started before the variant definitions existed may not
# know them, so it is never redirected.
on feat/example-a
start
[ ! -e "$markers/$session" ] && ok || bad "marker written although the variants do not exist"
expect "session without a marker" oss-review none
mkdir -p "$repo/.claude/agents" || exit 1
: > "$repo/.claude/agents/oss-review--baseline.md"
start
[ ! -e "$markers/$session" ] && ok || bad "marker written with only one variant present"
: > "$repo/.claude/agents/oss-review--tiered.md"
start
[ -e "$markers/$session" ] && ok || bad "no marker although both variants exist"
out="$(input oss-review "$repo" s-other | sh "$hook")"
[ $? -eq 0 ] && [ -z "$out" ] && ok || bad "another session's marker counted: '$out'"
# The variants are checked where the launch happens, too: a session that
# started with them must not be sent to them from a tree without them.
mv "$repo/.claude/agents/oss-review--tiered.md" "$work/tiered.md" || exit 1
expect "marker, but a variant missing from the tree" oss-review none
mv "$work/tiered.md" "$repo/.claude/agents/oss-review--tiered.md" || exit 1
# A marker directory that is a symlink is never written to or read from,
# whoever owns its target.
mv "$markers" "$work/real-markers" || exit 1
ln -s "$work/real-markers" "$markers" || exit 1
expect "marker directory replaced by a symlink" oss-review none
start "$repo" s-link
[ ! -e "$work/real-markers/s-link" ] && ok || bad "a marker was written through a symlinked directory"
rm "$markers" && mv "$work/real-markers" "$markers" || exit 1
# Markers are private to the user.
start "$repo" s-mode
case "$(ls -l "$markers/s-mode" 2>/dev/null)" in
  -rw-------*) ok ;;
  *) bad "marker is not mode 600: $(ls -l "$markers/s-mode" 2>/dev/null)" ;;
esac
# A session id is a file name here, so anything else is ignored.
start "$repo" "../escape"
[ ! -e "$TMPDIR/escape" ] && [ ! -e "$markers/../escape" ] && ok || bad "a session id with a path in it reached the file system"

# The assignment is fixed by cksum, so these two names land in different
# variants on every platform.
expect "even branch to baseline" oss-review oss-review--baseline
expect "even branch, already baseline" oss-review--baseline none
expect "even branch, tiered asked" oss-review--tiered oss-review--baseline
on feat/example-b
expect "odd branch to tiered" oss-review oss-review--tiered
expect "odd branch, baseline asked" oss-review--baseline oss-review--tiered
expect "odd branch, already tiered" oss-review--tiered none

on main
expect "default branch left alone" oss-review none
expect "default branch, variant asked" oss-review--tiered oss-review

# A default branch other than main is read from origin/HEAD.
git -C "$repo" update-ref refs/remotes/origin/trunk HEAD || exit 1
git -C "$repo" symbolic-ref refs/remotes/origin/HEAD refs/remotes/origin/trunk || exit 1
on trunk
expect "origin/HEAD names the default branch" oss-review none
on main
expect "main is a feature branch when origin/HEAD is trunk" oss-review oss-review--baseline
git -C "$repo" symbolic-ref --delete refs/remotes/origin/HEAD || exit 1

git -C "$repo" checkout -q --detach || exit 1
expect "detached HEAD left alone" oss-review none
expect "detached HEAD, variant asked" oss-review--baseline oss-review
on feat/example-a

expect "other agents untouched" general-purpose none
expect "similar names untouched" oss-review-extra none

# Not a repository: no branch can be named, so nothing changes.
mkdir -p "$work/plain" || exit 1
out="$(input oss-review "$work/plain" | sh "$hook")"
[ $? -eq 0 ] && [ -z "$out" ] && ok || bad "outside a repository: '$out'"

# Unreadable input.
out="$(printf 'not json' | sh "$hook")"
[ $? -eq 0 ] && [ -z "$out" ] && ok || bad "unreadable input: '$out'"

# Without jq the hook prints nothing and the launch goes ahead as asked.
nojq="$work/nojq"
mkdir -p "$nojq" || exit 1
for tool in sh cat git cksum awk; do
  p="$(command -v "$tool")" || { echo "$tool not found" >&2; exit 1; }
  ln -s "$p" "$nojq/$tool" || exit 1
done
expect "without jq" oss-review none "$nojq"

# The hook is registered for both events in the project settings: without
# SessionStart no marker is ever written and the trial silently stops.
settings="$source_root/.claude/settings.json"
if jq -e '.hooks.PreToolUse[] | select(.matcher | split("|") | index("Agent")) | .hooks[] |
          select(.command | contains(".claude/hooks/oss-review-variant.sh"))' "$settings" >/dev/null 2>&1; then
  ok
else
  bad "the hook is not registered for the Agent tool in .claude/settings.json"
fi
if jq -e '.hooks.SessionStart[] | .hooks[] |
          select(.command | contains(".claude/hooks/oss-review-variant.sh"))' "$settings" >/dev/null 2>&1; then
  ok
else
  bad "the hook is not registered for SessionStart in .claude/settings.json"
fi

# Each variant is oss-review with its recorded changes applied: for baseline
# its name and the Variant line in its verdict block. The check applies the
# recorded diff to oss-review.md with patch and compares the result with the
# variant byte for byte, so it does not depend on how a given diff program
# lays out the same change. A change to oss-review.md that the variant does
# not carry, or a change to the variant that is not recorded, fails it.
fixtures="$source_root/scripts/tests/fixtures/oss-review-variant"
pinned() {
  rm -f "$work/applied.md" "$work/applied.md.rej" "$work/applied.md.orig"
  patch -f -s -o "$work/applied.md" "$1" "$fixtures/$3.diff" </dev/null >/dev/null 2>&1 &&
    cmp -s "$work/applied.md" "$2"
}
command -v patch >/dev/null 2>&1 || { echo "patch is not installed, so the variant pins cannot be verified here." >&2; exit 1; }
for v in baseline tiered; do
  if pinned "$agents/oss-review.md" "$agents/oss-review--$v.md" "$v"; then
    ok
  else
    bad "oss-review--$v.md differs from oss-review.md beyond scripts/tests/fixtures/oss-review-variant/$v.diff"
  fi
done
# The checks bite: a rule added to the gate and not to a variant is caught,
# and so is a baseline that lost its Variant line.
sed '/^## Verdict$/i\
- A new rule.\
' "$agents/oss-review.md" > "$work/oss-review.md" || exit 1
for v in baseline tiered; do
  if pinned "$work/oss-review.md" "$agents/oss-review--$v.md" "$v"; then
    bad "a rule added to oss-review.md only was not caught for $v"
  else
    ok
  fi
done
# An edit to oss-review.md inside a region a variant rewrites is caught by
# patch itself: the hunk no longer finds the lines it replaces.
sed 's/^Keep reviewing rounds until there are no Blocking findings/Keep reviewing until there are no Blocking findings/' \
  "$agents/oss-review.md" > "$work/oss-review-rounds.md" || exit 1
if cmp -s "$work/oss-review-rounds.md" "$agents/oss-review.md"; then
  bad "the edit to a rewritten line of oss-review.md did not apply"
elif pinned "$work/oss-review-rounds.md" "$agents/oss-review--tiered.md" tiered; then
  bad "an edit to oss-review.md inside a region tiered rewrites was not caught"
else
  ok
fi
sed '2s/^name: oss-review$/name: oss-review-renamed/' "$agents/oss-review.md" > "$work/oss-review-name.md" || exit 1
if cmp -s "$work/oss-review-name.md" "$agents/oss-review.md"; then
  bad "the edit to the name line of oss-review.md did not apply"
elif pinned "$work/oss-review-name.md" "$agents/oss-review--baseline.md" baseline; then
  bad "an edit to the name line of oss-review.md was not caught for baseline"
else
  ok
fi
sed '/^Variant: baseline$/d' "$agents/oss-review--baseline.md" > "$work/baseline.md" || exit 1
if pinned "$agents/oss-review.md" "$work/baseline.md" baseline; then
  bad "a baseline without its Variant line was not caught"
else
  ok
fi

# Each variant's name matches what the hook redirects to.
for v in baseline tiered; do
  if [ "$(sed -n 2p "$agents/oss-review--$v.md")" = "name: oss-review--$v" ]; then ok; else bad "oss-review--$v.md does not declare name: oss-review--$v"; fi
done

printf '%d passed\n' "$pass"
exit "$fail"
