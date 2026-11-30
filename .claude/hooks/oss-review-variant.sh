#!/bin/sh
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Hook that assigns each review of a branch to one of two versions of the
# review gate, so that the two can be compared.
#
#   oss-review--baseline   the same instructions as oss-review
#   oss-review--tiered     scales the checks it runs to the risk tier
#
# SessionStart: if both variant definitions exist in the repository when a
# session starts, records that for the session in a marker file under
# ${TMPDIR:-/tmp}/erpc-oss-review-variant-<uid>/. In one observed session,
# Claude Code applied these settings while the session was running, some
# minutes before it listed the newly added variant agents, and redirected
# launches failed with "Agent type not found" in between. A session without a
# marker is therefore never redirected.
#
# PreToolUse on the Agent tool, in a session with a marker and while both
# variant definitions exist in the checked-out tree: a launch of oss-review
# or either variant from a branch other than the default branch is
# redirected to the variant its branch name selects: the POSIX cksum of the
# name, even for baseline and odd for tiered. Every review of the same
# branch therefore uses the same variant. On the default branch or a
# detached HEAD, a launch of either variant is redirected to oss-review, and
# a launch of oss-review is left as it is.
#
# The trial ends when this hook's entries are removed from
# .claude/settings.json; the variant definitions can then be removed too.
#
# The hook only ever changes the agent's name. It returns no permission
# decision; in auto mode Claude Code may then refuse the changed launch, and
# the launch has to be made again with the variant's name. When jq is
# missing, the input cannot be read, the session has no marker, a variant
# definition is missing, or git cannot name the branch, it prints nothing
# and the launch goes ahead as asked.

input=$(cat) || exit 0
command -v jq >/dev/null 2>&1 || exit 0

event=$(printf '%s' "$input" | jq -r '.hook_event_name // empty' 2>/dev/null) || exit 0
session=$(printf '%s' "$input" | jq -r '.session_id // empty' 2>/dev/null) || exit 0
case "$session" in
  ''|*[!A-Za-z0-9_-]*) exit 0 ;;
esac
dir=$(printf '%s' "$input" | jq -r '.cwd // empty' 2>/dev/null) || exit 0
[ -n "$dir" ] || dir=.
uid=$(id -u 2>/dev/null) || exit 0
markers="${TMPDIR:-/tmp}/erpc-oss-review-variant-$uid"

root=$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null) || exit 0
[ -f "$root/.claude/agents/oss-review--baseline.md" ] || exit 0
[ -f "$root/.claude/agents/oss-review--tiered.md" ] || exit 0

# The marker directory must be a real directory owned by this user, not a
# symlink another user could have planted. The self-test covers the symlink
# case; the ownership test (-O) is not covered, since that needs a directory
# owned by another user. The directory's mode is not checked.
own_dir() { [ -d "$markers" ] && [ ! -L "$markers" ] && [ -O "$markers" ]; }

if [ "$event" = SessionStart ]; then
  (umask 077 && mkdir -p "$markers") 2>/dev/null || exit 0
  own_dir || exit 0
  (umask 077 && : > "$markers/$session") 2>/dev/null
  # Markers of sessions older than 30 days are no longer needed.
  find "$markers" -type f -mtime +30 -exec rm -f {} + 2>/dev/null
  exit 0
fi

[ "$event" = PreToolUse ] || exit 0
own_dir || exit 0
[ -f "$markers/$session" ] || exit 0

agent=$(printf '%s' "$input" | jq -r '.tool_input.subagent_type // empty' 2>/dev/null) || exit 0
case "$agent" in
  oss-review|oss-review--baseline|oss-review--tiered) ;;
  *) exit 0 ;;
esac

branch=$(git -C "$dir" symbolic-ref --short -q HEAD 2>/dev/null) || branch=""
default=$(git -C "$dir" symbolic-ref --short -q refs/remotes/origin/HEAD 2>/dev/null) || default=""
default=${default#origin/}
[ -n "$default" ] || default=main

if [ -z "$branch" ] || [ "$branch" = "$default" ]; then
  target=oss-review
else
  sum=$(printf '%s' "$branch" | cksum | awk '{print $1}') || exit 0
  case "$sum" in
    ''|*[!0-9]*) exit 0 ;;
  esac
  if [ $((sum % 2)) -eq 0 ]; then
    target=oss-review--baseline
  else
    target=oss-review--tiered
  fi
fi

[ "$agent" = "$target" ] && exit 0

printf '%s' "$input" | jq -c --arg target "$target" \
  '{hookSpecificOutput: {hookEventName: "PreToolUse", updatedInput: (.tool_input + {subagent_type: $target})}}' \
  2>/dev/null || exit 0
