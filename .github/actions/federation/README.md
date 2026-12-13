<!--
SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
SPDX-License-Identifier: Apache-2.0
-->

# ERPC federation Action

This Action gives a GitHub Actions job a short-lived ERPC credential
(`erpcwif_`) for ERPC AI (`ai.messages`, the default) or for deploying an ERPC
Worker environment (`worker.deploy`). No secret is stored anywhere: the job
proves who it is with the identity token GitHub issues to it, and ERPC answers
with a credential bound to one federation rule.

The optional `scope` input selects one of two closed targets compiled into the
Action:
- `ai.messages` (default): asks GitHub for an identity token with audience
  `https://ai.erpc.global`, exchanges it at
  `https://ai.erpc.global/v1/oauth/token`, and exports `ANTHROPIC_BASE_URL`,
  `ANTHROPIC_AUTH_TOKEN` and `ERPC_AI_TOKEN`.
- `worker.deploy`: asks GitHub for an identity token with audience
  `https://user-api.erpc.global`, exchanges it at
  `https://user-api.erpc.global/v1/oauth/token`, and exports
  `ERPC_WORKER_DEPLOY_TOKEN` for `erpc worker deploy`.

Every target's audience, exchange URL and base URL are constants inside the
Action: `scope` only selects between those two entries, and the Action reads no
URL, host or endpoint override from any input, environment variable or
argument.

This is a source gate, not a sandbox. Node reads `NODE_OPTIONS` from the
step's environment, and its `--import` option can load code that replaces
`fetch` before the Action runs. Node's proxy and certificate variables
(`HTTPS_PROXY` with `NODE_USE_ENV_PROXY`, and `NODE_EXTRA_CA_CERTS`) change
where a request is sent through and whom it trusts, with no line of the Action
changed. Whoever can set the step's environment already runs code in a job
that has `id-token: write`, and can ask GitHub for an identity token without
this Action, so none of this gives that person more than the job has. The
constants keep an input, or a value passed in by mistake, from changing where
the token goes. They do not hold against a person who controls the job.

## Use

Create a federation rule for the workflow with `erpc federation setup`. It
asks step by step, then prints the two `gh variable set` commands and the
workflow lines below. `erpc federation create` makes the same rule from the
command line, for scripts. The rule's id and your ERPC account id are kept in
two repository variables, `ERPC_FEDERATION_RULE_ID` and `ERPC_ACCOUNT_ID`.
Neither is a secret.

A tag can be moved, and the job that runs the Action has `id-token: write`, so
the step names a commit and not the tag. This command prints the commit the tag
of the release you want points to:

```sh
gh api repos/elsoul/erpc-cli/commits/v<version> --jq .sha
```

`<version>` is the version of the `erpc` release you want, and the name of its
tag. Then write the step with that commit, and the tag as a comment:

```yaml
permissions:
  contents: read
  id-token: write

steps:
  - uses: elsoul/erpc-cli/.github/actions/federation@<the sha from the command> # v<version>
    with:
      rule-id: ${{ vars.ERPC_FEDERATION_RULE_ID }}
      account-id: ${{ vars.ERPC_ACCOUNT_ID }}
```

`id-token: write` is what lets the job ask GitHub for an identity token.
Without it the Action stops and says so. `@v<version>` also resolves, but it
follows the tag.

## What the Action exports

To every step after it in the same job, as environment variables. The two that
hold the credential are masked; `ANTHROPIC_BASE_URL` is a constant, and is not:

| Variable | Value |
| --- | --- |
| `ANTHROPIC_BASE_URL` | `https://ai.erpc.global` |
| `ANTHROPIC_AUTH_TOKEN` | the credential, which is what the Anthropic SDKs read |
| `ERPC_AI_TOKEN` | the same credential, for the job's own calls to ERPC AI |

When `scope: worker.deploy` is passed, the Action requests an identity token
for audience `https://user-api.erpc.global`, exchanges it at
`https://user-api.erpc.global/v1/oauth/token`, and exports:

| Variable | Value |
| --- | --- |
| `ERPC_WORKER_DEPLOY_TOKEN` | the masked `erpcwif_...` credential consumed in memory by `erpc worker deploy` |

The step's outputs carry no secret:

| Output | Value |
| --- | --- |
| `expires-at` | when the credential expires, as an ISO 8601 UTC time |
| `scope` | what the credential may be used for |

The credential is masked in the log before it is written anywhere. It appears
in the log only in the command that masks it. It is written only to the file
GitHub provides for the job's environment. Every later step of the job can
read it, so run only steps you trust in a job that has it.

## Before it sends anything

The Action stops, with one `::error::` line that says what to change, before
any request when:

- when `scope` is `ai.messages` (the default): `ANTHROPIC_API_KEY` is set in its
  environment, with any value, empty included; or `ANTHROPIC_BASE_URL` is set to
  anything but `https://ai.erpc.global`, or `ANTHROPIC_AUTH_TOKEN` is set to
  anything but an ERPC AI credential;
- when `scope` is `worker.deploy`: `ERPC_WORKER_DEPLOY_TOKEN` is already set in
  its environment to anything other than a valid `erpcwif_` credential (`ANTHROPIC_*`
  variables are neither read nor modified);
- `scope` is anything other than `ai.messages` or `worker.deploy`;
- `rule-id` is not an `erpcfr_` id, or `account-id` is not a decimal number up
  to 2147483647;
- the job has no identity token to ask for, because it lacks
  `id-token: write`;
- the files GitHub provides for the job's environment and outputs do not exist
  or are not writable by this step.

Nothing has been fetched when one of these stops it. The last check only tests
that the two files are writable. A write that fails after the exchange still
fails the step: a failed write of the outputs exports nothing, and a failed
write of the environment file can leave the outputs written.

### The API key

Do not use an Anthropic API key in a job that runs this Action, however it is
passed: in the environment, under another variable name, or in code. The Action
writes `ANTHROPIC_BASE_URL` to the job's environment, so the default base URL
of every client in a later step is ERPC AI, and a key such a client holds goes
there. It is not where an Anthropic API key belongs.

The Anthropic TypeScript SDK (measured with 1.11.0 and 1.18.0), with
`ANTHROPIC_BASE_URL` and `ANTHROPIC_AUTH_TOKEN` set as this Action sets them:

- Given `ANTHROPIC_API_KEY` as well, it warns that both are set and sends the
  API key as the bearer to the base URL.
- Given a key in code, as the client's `apiKey` option, it sends that key as the
  bearer to the base URL.

With this Action the base URL is ERPC AI, so in both cases the key would go
there and the credential would not be used.

The Action stops on the one case it can see, `ANTHROPIC_API_KEY` in its own
environment. That environment is the workflow `env`, the job `env`, its own
step's `env` and what earlier steps wrote to `$GITHUB_ENV`. It cannot see the
`env:` of a later step, a key under another name, or a key passed in code, and
does not stop on them.

## Jobs longer than the credential

The credential lives for the rule's lifetime, between 300 and 3600 seconds,
900 by default. `expires-at` says when. A longer job calls the Action again in
a later step. The second call sees the variables the first wrote, accepts
them, and replaces them with a new credential.

Each call that issues a credential counts against the run's limit of 20,
counted by rule and run id. A re-run of the job and every job of a matrix are
the same run, so a run that calls the Action many times can be refused with
`rate_limited` until a new run starts.

## When it is refused

A refused exchange fails the step. The Action prints the error code ERPC AI
answered with, and the description and reason it sent after removing control
characters and cutting them short. For an answer of HTTP 429 or 503 it prints
only the code and what to do.

- `invalid_grant`: every mismatch of identity or rule gets this same answer.
  The rule's owner reads the reason with `erpc federation events <rule-id>`.
  A refusal before the rule is found is not recorded there and shows only in
  the workflow's log: a wrong audience, a bad signature, an expired token, an
  unknown rule id, or an account id that does not belong to the rule.
- `access_denied` with a `reason`: the account side refuses, for example
  `payment_auth_required`.
- `rate_limited`: the Action says how long to wait before running the job
  again. A run may have only 20 credentials issued, counted by rule and run
  id, and the same 429 and `retry-after: 60` answer a run that has used them
  up. Then waiting does not help and only a new run exchanges again: a re-run
  of the job and the jobs of a matrix count as the same run.
- `temporarily_unavailable`: run the job again later.

The Action does not follow a redirect from ERPC AI, gives each request 30
seconds and reads at most 64 KiB of any answer. The log never shows the
request body as a whole. Of its fields the log can show the rule id, which the
`invalid_grant` message names and which is not a secret. The identity token,
which is another field, and the credential each appear in the log only in the
`::add-mask::` command that hides them. Of an answer's body the log shows only
the scope and expiry of an issued credential and, for a refusal, the error
code and the `error_description` and `reason`, cleaned as above.
