#!/bin/sh
# SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Runs inside the fix job's container (maintenance-agent-dependency-prs.yml),
# mounted read-only from main's checkout. /work is a copy of the PR's files,
# /opt/claude the pinned Claude Code, /prompt.txt the task. Settings come
# from the user scope only, an empty HOME, so no project file in the PR can
# add hooks, permissions or MCP servers.
set -eu
mkdir -p "$HOME"
exec /opt/claude/claude -p "$(cat /prompt.txt)" \
  --model claude-opus-5-5 \
  --setting-sources user \
  --permission-mode dontAsk \
  --max-turns 60 \
  --output-format json \
  --allowedTools "Read" "Glob" "Grep" "Edit" "Bash(cargo check *)" "Bash(cargo clippy *)" "Bash(cargo test *)" \
  --disallowedTools "WebFetch" "WebSearch" "Write" "NotebookEdit" "Task" "Agent"
