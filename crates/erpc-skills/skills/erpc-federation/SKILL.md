---
name: erpc-federation
description: Calling ERPC AI from GitHub Actions with no API key in the repository, through a federation rule: erpc federation setup (guided), create, list, show, update, revoke and events; the workflow lines, the spending caps, what a person must run, and what to read when a run is refused.
---

# Federation: ERPC AI from GitHub Actions, no key stored

A federation rule lets one workflow of one repository exchange the identity token GitHub gives
its job for a short-lived ERPC AI credential. No API key is stored in the repository. The rule
names the repository, the branches, the workflow file and the events a run may come from, and
the most weighted tokens one run and one UTC month may use. `erpc federation` needs `erpc login`
first.

## When to use it

- A GitHub Actions job should call ERPC AI (an agent, a triage run, a scheduled summary) and the
  repository holds no key for it.
- Not for the person's own machine: there `erpc ai` uses their sign-in.

## Set one up

1. `erpc whoami` shows whether the person is signed in; if not, they run `erpc login`.
2. The person runs `erpc federation setup` in the repository's checkout. It reads the repository
   from the git remote, asks for the workflow file, the branch, the events and the two caps,
   shows the whole rule, and asks before making it (the default is no). It needs a terminal and
   edits no file. `erpc federation setup --wait` then waits for the rule's first run and says how
   it went.
3. It prints two `gh variable set` commands, a `gh api` command that reads the commit the
   Action's release tag points to, and the lines for the workflow: the permissions (`contents`
   set to `read` and `id-token` set to `write`) and a step that uses the federation Action,
   pinned to that commit (a tag can be moved, and the job has the `id-token` permission set to
   `write`). The person puts the commit in the step, adds the lines to the workflow file, commits
   and pushes it to the rule's branch, and runs the two `gh variable set` commands.
4. Start one run by hand: `gh workflow run <file> --ref <branch>` (the rule must allow
   `workflow_dispatch`).
5. Read how it went with `erpc federation events <rule id>`.

Later steps of that job get `ANTHROPIC_BASE_URL` and `ANTHROPIC_AUTH_TOKEN`, which the Anthropic
SDKs read, and `ERPC_AI_TOKEN` for the job's own calls to ERPC AI.

## What to run and what to hand over

`run_command` runs erpc with no terminal, so `setup` cannot ask there: it refuses, and a person
runs it.

- **Reading is yours:** `erpc federation list`, `erpc federation show <id>` and `erpc federation
  events <id>` change nothing. Inside `erpc ai`, `run_command` asks the person before it runs
  them, as it does for any command it does not know to be a look.
- **Creating, changing and ending are the person's:** `erpc federation setup`, `create`,
  `update` and `revoke` (which cannot be undone). Show the whole command with every value, say
  what it spends or ends, and have the person run it or approve it. Never add `--yes` or `-y`:
  the yes is theirs.
- **The caps are spending ceilings,** one for a run and one for a month, in weighted tokens.
  `setup` shows a suggested value for each and asks. Do not pick them for the person; do not
  raise them to make a run pass. `erpc federation update <id> --per-run-cap <tokens>
  --monthly-cap <tokens>` changes them later, and `--ttl <seconds>` the credential's lifetime.
- `erpc federation create` takes every value on the command line, for scripts. The repository,
  branches, workflows, events, environment and runner of a rule cannot change: make a new rule
  and revoke the old one.

## When a run is refused

- The workflow sees the same message for every mismatch. The reason is read by the rule's
  owner: `erpc federation events <rule id>` lists each exchange, issued or refused, with a
  reason code and the run's ref, event and workflow.
- A refusal before the rule is found is not recorded there and shows only in the run's log: a
  wrong audience, a bad signature, an expired token, an unknown rule id, an account id that does
  not belong to the rule, or a job without the `id-token` permission set to `write`. Read the
  Action's log.
- `ANTHROPIC_API_KEY` in the job stops the Action before any request. That is the one case it
  can see: it reads the workflow's `env`, the job's `env`, its own step's `env` and what earlier
  steps wrote to the job's environment, not a later step's own `env`, a key under another name or
  a key passed in code. The Action makes ERPC AI the default base URL of every later step, and the
  Anthropic TypeScript SDK sends a key it holds, from the environment or given in code, to that
  base URL. So no Anthropic API key, however it is passed, belongs in a job that runs the Action:
  keep it out of the job and say so when asked for a workflow that mixes the two.

## Secrets and long jobs

- The rule id and the account id are not secrets; they live in repository variables.
- The credential exists only inside the run, masked in its log. Never ask the person for it,
  never print it, and never put an API key beside it.
- The credential lasts the rule's lifetime, 300 to 3600 seconds (900 by default). A job that runs
  longer uses the Action again in a later step.
