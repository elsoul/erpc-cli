<!--
SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
SPDX-License-Identifier: Apache-2.0
-->

# Maintenance agent

Scheduled maintenance tasks for ELSOUL repositories, run in GitHub Actions,
in which Claude reads facts that the job collected and writes one report.
Every task **prepares and reports only**: it never merges, approves,
comments on a pull request, pushes, or runs pull request code. A person
acts on the report.

The first task is `dependency-prs`: a weekly triage of open dependency-update
pull requests (any bot, chosen by author and branch prefix) that says, for
each one, whether it is ready, stale, broken by the update, a major upgrade
to decide, superseded, or needs a closer look.

The report also names **fix candidates**: the model's verdict, filtered by
code (`fixCandidates`). A candidate is a PR the model judged to need a code
change, with all of these true:

- one of its Actions jobs failed;
- its branch is in this repository;
- its complete list of changed files, with the old name of every renamed
  file, touches nothing under `.github/`;
- GitHub has computed that it merges without a conflict;
- it is not a draft;
- no `maintenance-fix/<number>-<sha>` branch exists for it, read from the
  repository's refs.

There are at most two per run.

### Fix stage

When the stage is on, each candidate gets a **fix job** and then the
**publish job** opens a fix pull request for a person to approve.

The fix job (`maintenance/src/fixrun.mjs prepare`, then Claude Code):

- stops if the PR closed or its head moved since the report;
- checks out `main` for the runner code and the PR head into `pr/`;
- copies the PR's files (no `.git`) into a work directory and runs the
  Claude Code pinned in `fixer/` (installed with `--ignore-scripts`, the
  native binary run directly) in a container from a digest-pinned Rust
  image (`fixer/in-container.sh`). The container runs as the runner's
  user, unprivileged, and sees only the work directory, the read-only
  binary, the prompt and the Anthropic identity token file: not the PR's
  `.git`, not the Actions runtime or OIDC request tokens, no GitHub
  token, no secret. Claude Code authenticates through the Anthropic
  federation rule, whichever provider the report job used (see
  [What a repository needs](#what-a-repository-needs));
  `src/oidc-refresh.mjs`, outside the container, renews the token
  file while it runs. Settings come from the user scope only
  (`--setting-sources user`, an empty `HOME`), so the PR's
  `.claude/settings.json` is not read; a local run with a planted
  settings hook, `.mcp.json` server and `CLAUDE.md` started none of them. Its tools are reading, editing, and
  `cargo check`, `cargo clippy` and `cargo test`; web tools and `Write`
  are off; 60 turns and 40 minutes at most;
- outside the container, takes the diff of the work directory against
  the PR's `.git`, with git's global and system configuration and hooks
  off, and keeps it and Claude Code's summary as an artifact.

Running cargo runs the updated crate's build scripts and proc macros, and
`cargo test` runs code the model can edit, so the model can in effect run
code in the container. Egress from the container is not restricted. The
identity token file is renewed for the whole run, so code there can
exchange it under the federation rule for up to 40 minutes, and send the
resulting Anthropic token elsewhere; the Anthropic workspace's spend limit
bounds what that could cost. The patch is untrusted: the publish job
checks it.

The publish job (`fixrun.mjs publish`) runs no model and no PR code. For
each patch it:

- reads the PR again and skips it if it moved, closed, is not Dependabot's,
  or already has a fix branch;
- applies the patch to a fresh copy of the PR head, with git's global and
  system configuration and hooks off, and judges git's own view of the
  result (`checkPatch` in `src/fix.mjs`): only `.rs` files under a crate's
  `src`, `tests`, `benches` or `examples`, modified or added, regular
  files, no binaries, at most 20 files and 600 lines, never
  `endpoints.rs`, and nothing in the money and secret-custody crates
  (`erpc-wallet`, `erpc-x402`, `erpc-secret`, `erpc-auth`). Manifests and
  `Cargo.lock` are a person's change;
- takes only the PR numbers the report job named (`FIX_CANDIDATES`), not
  whatever artifacts exist;
- creates the commit through the API, so GitHub signs it, on
  `maintenance-fix/<number>-<sha>` from the PR head, and opens a pull
  request to `main`. The title and commit message are code-written; Claude
  Code's summary goes into the body through `plain()`.

The repository's ruleset requires a maintainer's approval to merge. The
App authors the fix PR and so cannot approve it, the workflows' own token
may not approve pull requests (a repository setting), and the publish code
submits no reviews.

### Review stage

`maintenance-agent-review.yml` runs every hour (`src/review.mjs`). For
each open pull request the App opened from a fix branch, once `ci result`
has finished on its head and the App has not reviewed that head yet:

- Claude reads the diff and the CI result, with no tools, and answers
  `pass` or `concerns`;
- Claude sees only the App's fix commit, not Dependabot's manifest and
  lockfile changes; a fix PR with more than that one commit, or a diff cut
  short, is "needs a person" whatever Claude says;
- when CI passed and Claude raised no concerns, the App turns on
  auto-merge (squash) for that head; a maintainer's approval then merges
  it once it is up to date with `main`;
- a Discord notice, built by code: "ready: approve to merge" linking the
  diff when auto-merge is on, "needs a person" otherwise, including when
  GitHub refused auto-merge;
- last, the App posts one plain comment, marked with the head SHA, never a
  review or an approval, so no review thread waits on a resolution. The
  marker is what stops the next run reviewing the head again.

The review is advice. The approval is the control.

## How a run works

Each task is two jobs in its caller's workflow
([`maintenance-agent-dependency-prs.yml`](../.github/workflows/maintenance-agent-dependency-prs.yml)),
both through the composite action
[`.github/actions/maintenance`](../.github/actions/maintenance/action.yml):

1. **collect**: `GITHUB_TOKEN` with read permissions only, no Claude
   access. It reads pull requests, their check results and the tail of
   each failed job's log, and uploads them as an artifact.
2. **report**: `contents: read`, `id-token: write` and `issues: write`,
   nothing else. It
   exchanges the job's GitHub OIDC token for a short-lived ERPC AI or
   Anthropic token (Workload Identity Federation; the rule decides which),
   sends the collected data to Claude with a
   fixed JSON schema, and creates or rewrites one issue that carries the
   task's marker and was opened by `github-actions[bot]`. If the caller
   passes a Discord webhook, it then posts a notice that links the issue,
   because GitHub notifies no one when an issue's body is edited.

What bounds a run:

- **No stored API key or GitHub secret.** No ERPC or Anthropic API key
  and no personal access token exist anywhere. The one optional secret is the
  Discord webhook URL: whoever holds it can post to one channel, edit or
  delete the messages that webhook posted (past notices included), and
  edit or delete the webhook itself, and nothing else. It is checked before
  Claude is asked, so a malformed value fails the run before it costs or
  writes anything. The ERPC or Anthropic token is minted per run under a
  federation rule that matches one repository's `main`, the `schedule` and
  `workflow_dispatch` events, and its maintenance workflow files. The
  GitHub token is the job's own, limited by the workflow's `permissions:`.
- **The model has no tools.** It answers in a JSON schema; the task's code
  decides what is written. A pull request body or log that tries to steer it
  can at worst produce a wrong report.
- **The report is plain text.** Every model-written field is length-limited,
  and every markdown metacharacter in it is backslash-escaped, so no link,
  image, HTML or formatting can form; mentions, URL schemes, `www.` hosts
  and issue references are broken so that nothing notifies anyone or
  autolinks ([`src/text.mjs`](src/text.mjs)). The PR numbers in the table
  are the ones the job collected, written by the task's code.
- **The Discord notice holds no model text.** Its title, verdict counts
  and issue link are built by the task's code (`noticeLines`), mentions are
  switched off with `allowed_mentions`, and the webhook URL is checked
  against Discord's form and never printed
  ([`src/discord.mjs`](src/discord.mjs)). `discord.com` is declared in
  `CI_HOSTS` (`crates/erpc-core/src/endpoints.rs`): the endpoint gate
  accepts it only in `maintenance/` code, and erpc never contacts it.
- **Untrusted input is bounded.** Bodies, titles and log tails are cut to
  fixed sizes and stripped of terminal escapes and invisible characters
  before Claude sees them, and are passed as data inside a delimited block.

## What a repository needs

Claude is reached through one of two providers, chosen by the federation
rule's ID: an ERPC rule (`erpcfr_...`) sends the call to ERPC AI at
`ai.erpc.global`, an Anthropic rule (`fdrl_...`) to Anthropic. The host is
also the GitHub OIDC token's audience. Both hosts are declared in
[`src/claude.mjs`](src/claude.mjs), nothing in the environment changes
them, and any other form of rule ID stops the run before an exchange. Each
exchange takes a new GitHub OIDC token, so a run that outlives its
short-lived token exchanges again.

| Stage | Job | Provider |
| --- | --- | --- |
| Report | `report` in `maintenance-agent-dependency-prs.yml` | ERPC AI when `ERPC_MAINTENANCE_FEDERATION_RULE_ID` is set, Anthropic otherwise |
| Review | `review` in `maintenance-agent-review.yml` | the same as the report |
| Fix | `fix` in `maintenance-agent-dependency-prs.yml` | Anthropic always: the fix stage keeps Claude Code on Anthropic |

So the Anthropic side below is needed in any case while the fix stage
runs, and the ERPC side is optional.

### ERPC side

An ERPC federation rule lets one repository's workflow runs use one ERPC
account's AI. Creating rules is a feature of the ERPC account, not yet open
to every account; this repository's own rule is made by its maintainers.
The rule must match:

- this repository;
- the branch `main`;
- the two workflow files `.github/workflows/maintenance-agent-dependency-prs.yml`
  and `.github/workflows/maintenance-agent-review.yml`;
- the events `schedule` and `workflow_dispatch`;
- GitHub-hosted runners.

A rule also carries two usage caps, one for a single run and one for a
month; past either, ERPC refuses further calls under that rule.

GitHub side: two repository variables, which are identifiers, not secrets:
`ERPC_MAINTENANCE_FEDERATION_RULE_ID` (the rule's ID, `erpcfr_...`) and
`ERPC_ORGANIZATION_ID` (the ERPC account ID the rule belongs to, a number).
Setting them moves the report and review jobs to ERPC AI from their next
run; deleting `ERPC_MAINTENANCE_FEDERATION_RULE_ID` moves them back to
Anthropic, so keep the Anthropic variables in place. The organization is
always taken from the same side as the rule: an ERPC rule without
`ERPC_ORGANIZATION_ID` stops the run instead of falling back. Then one
manual run with **dry-run** ticked shows the provider in the job log
(`asking <model> at <host>`).

### Anthropic side

An organization admin, with an `org:admin` login:

1. A service account for the runs to act as, with the `developer` role.
   It is a member of the organization's default workspace from the start;
   if the rules name any other workspace, add it there as a
   `workspace_user`, or every exchange is refused with `no_workspace`:

   ```bash
   ant organization:workspaces:service-accounts add \
     --workspace-id <wrkspc_...> --service-account-id <svac_...> \
     --workspace-role workspace_user
   ```

2. GitHub Actions' OIDC issuer registered as a federation issuer:

   ```bash
   ant beta:organization:federation:issuers create \
     --name github-actions \
     --issuer-url https://token.actions.githubusercontent.com \
     --jwks '{type: discovery}'
   ```

3. One federation rule per repository. The rule is the security boundary,
   so make it as narrow as this: the repository's `main`, a scheduled or
   manual run, a `maintenance-agent-*.yml` workflow, the repository's
   numeric ID (`gh api repos/<owner>/<repo> -q .id`, so a renamed or
   recreated repository of the same name does not match), inference only,
   and short-lived tokens.

   The subject must be the one GitHub actually issues. A repository that
   uses immutable subjects gets `repo:<owner>@<owner id>/<repo>@<repo id>:...`
   rather than `repo:<owner>/<repo>:...`; read the prefix from
   `gh api repos/<owner>/<repo>/actions/oidc/customization/sub` and use its
   `sub_claim_prefix` when `use_immutable_subject` is true.

   ```bash
   REPO=<owner>/<repo> REPO_ID=<numeric id>
   SUB_PREFIX="repo:${REPO}"   # or the immutable sub_claim_prefix
   ant beta:organization:federation:rules create \
     --name "maintenance-agent-${REPO#*/}" \
     --issuer-id <fdis_...> \
     --target '{type: service_account, service_account_id: <svac_...>}' \
     --workspace-id <wrkspc_...> \
     --oauth-scope workspace:inference \
     --token-lifetime-seconds 900 \
     --match.audience https://api.anthropic.com \
     --match.subject-prefix "${SUB_PREFIX}:ref:refs/heads/main" \
     --match.condition "claims.repository_id == '${REPO_ID}' && claims.event_name in ['schedule', 'workflow_dispatch'] && claims.workflow_ref.startsWith('${REPO}/.github/workflows/maintenance-agent-') && claims.workflow_ref.endsWith('.yml@refs/heads/main')"
   ```

   `ant organization:federation:rules update` replaces a rule's whole
   `match` object, so pass every matcher again when changing one. When a
   run is refused, the Authentication events tab of the Workload identity
   page in Claude Console names the check that failed and the token's
   claims. The workspace the rule names holds the usage, so its spend limit
   is the agent's cost limit.

GitHub side: two repository variables, which are identifiers, not secrets:
`ANTHROPIC_MAINTENANCE_FEDERATION_RULE_ID` and `ANTHROPIC_ORGANIZATION_ID`.

### Notices and the fix stage

For the Discord notice, an Actions secret `DISCORD_MAINTENANCE_WEBHOOK`
holding the channel's incoming-webhook URL (Channel settings, Integrations,
Webhooks); without it the report is written and no notice is sent. Then one
manual run with **dry-run** ticked prints the report and the notice in the
job log without writing the issue or posting.

For the fix stage: the GitHub App's ID in the repository variable
`MAINTENANCE_APP_ID` and its private key in the secret
`MAINTENANCE_APP_PRIVATE_KEY`. The App needs Contents and Pull requests
(read and write) on the repository, and no Workflows permission. The
ruleset on `main` must require an approving review, and "Allow GitHub
Actions to create and approve pull requests" must be off, or a workflow
token could approve a fix. "Allow auto-merge" must be on for the review
stage to turn it on. A fix PR carries a dependency update plus
model-written code, so before `open` each repository decides whether its
self-hosted runners may run the App's PRs, `maintenance-fix/` branches and
merge queue runs, and routes its jobs to match. This repository decided on
2026-12-06 that they may: its pull requests come only from its maintainers
and the agents they run, so only a fork's pull request, and on the Linux
runners Dependabot's and Renovate's pull request runs, are kept off its
self-hosted runners (`ci.yml`, `release-preflight.yml` and
`release-publish.yml`). A manual run with **fix** set to `dry-run` runs
the fix jobs and prints what it would open; `open` opens the PRs. The
schedule follows the repository variable `MAINTENANCE_FIX_MODE` (`skip`,
`dry-run` or `open`; unset is `skip`).

## Running it on another repository

A repository does not copy this code. It adds a workflow named
`maintenance-agent-<task>.yml`, shaped like this repository's, whose two
jobs use this action pinned to a commit. The runner code is read from the
same commit as the action, so pinning the action pins the runner.

```yaml
      - uses: elsoul/erpc-cli/.github/actions/maintenance@<commit sha> # <version>
        with:
          phase: collect            # and `report` in the second job
          task: dependency-prs
          pr-authors: dependabot[bot]
          pr-head-prefixes: dependabot/   # optional; empty means any branch
          # report job only, optional:
          # discord-webhook: ${{ secrets.DISCORD_MAINTENANCE_WEBHOOK }}
```

Keep `permissions: {}` at the top and both jobs' `if:` limited to that
repository and `refs/heads/main`. A caller that does not check itself out
needs no `contents` permission in the report job: give `collect` read access
to `contents`, `pull-requests`, `actions` and `checks`, and `report` only
`id-token: write` and `issues: write`.

Only PRs whose branch lives in the repository itself are read, so a fork
cannot get a PR into the report by naming its branch like a bot's.

Nothing updates the pin for you: a version-tracking bot reads the comment
as a release tag, and this repository's tags are for the CLI. When
`maintenance/` or the action changes here, move each caller's pin to the
new commit on `main` in a pull request of its own, and run it once with
**dry-run** after it merges.

## Adding a task

A task is a directory under [`tasks/`](tasks/) whose `index.mjs` exports:

| Export | What it is |
| --- | --- |
| `name`, `title` | The task's key (also the report marker) and its issue title |
| `configFrom(env)` | Reads the task's inputs from the environment |
| `collect(gh, config)` | Read-only collection; returns JSON with `task` and `repository` |
| `system`, `schema` | The prompt, and the JSON schema Claude must answer in |
| `render(collected, answer, meta)` | The issue body; every model field through `plain()` |
| `noticeLines(collected, answer)` | Optional: the chat notice's lines, from the task's own data, never the model's words |

Register it in `TASKS` in [`src/run.mjs`](src/run.mjs), add any inputs it
needs to the action, add a `maintenance-agent-<task>.yml` workflow, and give
it tests under [`test/`](test/). A task that must build or run code from a
pull request does it in a job of its own with `permissions: {}`, and the
jobs after it treat that job's output as untrusted data, as they treat PR
text.

## Local dry run

With an `ant auth login` profile and the `gh` CLI, from this directory:

```bash
npm ci --ignore-scripts
export GITHUB_TOKEN="$(gh auth token)" MAINTENANCE_REPOSITORY=elsoul/erpc-cli
MAINTENANCE_PR_AUTHORS='dependabot[bot]' node src/run.mjs collect dependency-prs /tmp/collected.json
node src/run.mjs report dependency-prs /tmp/collected.json --dry-run
```

A dry run calls Claude (about 80k input tokens for 14 PRs) and prints the
report; it writes nothing to GitHub. Off Actions it always uses Anthropic,
with the SDK's usual credentials. Unit tests: `npm test`.

Dependencies follow the project's 14-day rule; refresh the lockfile with
`npm install --before=<date 14 days ago>`.
