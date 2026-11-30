#!/bin/sh
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# PreToolUse hook for the Agent tool: assigns each review of a branch to one
# of two versions of the review gate, so that the two can be compared.
#
#   oss-review--baseline   the same instructions as oss-review
#   oss-review--tiered     scales the checks it runs to the risk tier
#
# A launch of oss-review or either variant from a branch other than the
# default branch is redirected to the variant its branch name selects:
# the POSIX cksum of the name, even for baseline and odd for tiered. Every
# review of the same branch therefore uses the same variant. On the default
# branch or a detached HEAD, a launch of either variant is redirected to
# oss-review, and a launch of oss-review is left as it is.
#
# The hook only ever changes the agent's name. It does not approve or deny
# the launch. When jq is missing, the input cannot be read, or git cannot
# name the branch, it prints nothing and the launch goes ahead as asked.

input=$(cat) || exit 0
command -v jq >/dev/null 2>&1 || exit 0

agent=$(printf '%s' "$input" | jq -r '.tool_input.subagent_type // empty' 2>/dev/null) || exit 0
case "$agent" in
  oss-review|oss-review--baseline|oss-review--tiered) ;;
  *) exit 0 ;;
esac

dir=$(printf '%s' "$input" | jq -r '.cwd // empty' 2>/dev/null) || exit 0
[ -n "$dir" ] || dir=.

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
