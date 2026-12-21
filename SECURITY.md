<!--
SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
SPDX-License-Identifier: Apache-2.0
-->

# Security Policy

`erpc-cli` is developed and maintained by ELSOUL LABO B.V. (Netherlands), the
operator of the ERPC service.

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/elsoul/erpc-cli/security/advisories/new).
Do not open a public issue for security problems.

You can also write to ELSOUL's security mailbox, security@elsoul.nl, under
ELSOUL LABO B.V.'s
[vulnerability disclosure policy](https://labo.elsoul.nl/en/legal/vulnerability-disclosure-policy/).
From the first release after 0.1.0-rc.10, the installer host also serves an
RFC 9116 contact file at `https://install.erpc.global/.well-known/security.txt`
that names both ways and points back to this page.

Include the affected version (`erpc version --json`), the platform, steps to
reproduce, and the impact you observed. Encrypted reports are not required.

We acknowledge reports within 5 business days and aim to publish a fix or a
mitigation within 90 days of confirmation. We follow coordinated disclosure:
we will agree a publication date with you and credit you in the advisory
unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes. Every release so far is a
pre-release.

## Scope

In scope: the `erpc` binary and the crates in this repository, the GitHub
Action in `.github/actions/federation`, the installer script served at
`install.erpc.global`, the release artifacts and their signatures.

Out of scope: the ERPC backend services (report those through the ERPC
dashboard support channel), third-party node clients that `erpc` installs on
your servers, and issues that require physical access to an operator machine.

## Verifying releases

Every release ships a signed `release-manifest.json` (minisign), a CycloneDX
SBOM and GitHub build provenance attestations. See `docs/verify-release.md`.

## Secret handling

On the operator's machine `erpc` keeps these secrets:

- the session for your ERPC account, an access token and a refresh token obtained
  through the OAuth device authorization grant, in the store described below;
- the storage and backup secrets listed under the storage section below, in the
  same store, and a machine's own backup keys in `~/.erpc/backup.env`;
- an `erpc worker` app's trading key and secret settings, in 1Password, the
  keychain or, on a machine with neither, the worker keystore described below.

Minted worker `[access]` credentials (an `erpcat_` ERPC AI token and an
IP-restricted shared RPC API key) and federated CI `erpcwif_` (`worker.deploy`)
credentials are held in memory only and never written to disk on either machine.

Node keys that erpc holds for you, and the `erpc wallet` key, are made or read in
memory and stored in 1Password; `docs/nodes.md` lists the keys that stay on node
hosts instead. One command writes them to disk: `erpc validator vote-account` writes
the identity and vote keys to 0600 files under the state directory while the
Solana CLI runs, and wipes them afterwards. A process that dies can leave a file
until a later run sweeps it. Adding a restic key also keeps its password in a
temporary file in the configuration directory while restic runs, and a process that dies can leave that file behind.

When it uses a 1Password
service account, it reads `OP_SERVICE_ACCOUNT_TOKEN` from its environment and
passes it to the `op` processes it starts. It does not write that token
anywhere. A session the operator opened with `op signin`, on a machine without
the 1Password app, is passed to `op` the same way, as its
`OP_SESSION_<account>` variable. `op` gets an environment `erpc` builds: `HOME`,
`PATH`, `USER`, `LANG`, `TMPDIR`, `XDG_CONFIG_HOME` and `OP_ACCOUNT` where set,
`OP_CACHE` set to `false`, and what the mode in use needs.

A process `erpc` starts inherits its environment as the operator's shell has
it, `OP_` variables included, unless the code clears or filters it. It filters
the browser `erpc` opens (for `erpc login`, `erpc runner link`, the ERPC
dashboard, or X account linking), which is started without any variable whose
name begins with `OP_`, in any case. It clears the environment of the OpenSSH tools,
`restic`, the `gpg` and `gpgv` that check a Bitcoin node download, and the app
`erpc worker run` starts, and builds a new one with no `OP_` variable taken from
its own. The processes that inherit it include the commands `erpc ai` runs for
the assistant; the `cargo`, `rustup`, `rustc` and `git` that `erpc worker`
starts, and the build command an app's manifest names; the `git` that `erpc
federation setup` starts; the Solana CLI; and small system tools such as
`hostname` and `mkfifo`, and on macOS `security`, `launchctl`, `defaults` and
`scutil`.

### Where the session is kept

The session is kept in one store. `erpc login` at a terminal asks which: the
operating system's keychain, which is the default, or 1Password when it
answers -- the desktop app, or without it an `op signin` session that `op
whoami` accepts -- followed by which vault. `--store` (and
`--vault`) choose without asking. The choice is recorded as `credential_store`
(and `credential_vault`) in `config.toml` beside the state directory, and the
other commands use it.

Without a choice, given or recorded, the store is the first of these that
applies:

1. a 1Password service account, when `OP_SERVICE_ACCOUNT_TOKEN` is set;
2. the operating system's keychain, when there is one;
3. a file in the erpc state directory.

`erpc doctor` reports which store is in use and why.

On Linux the keychain is the Secret Service where one answers on the session
bus, and otherwise the kernel's persistent keyring for the user: in memory,
never on disk, kept across logins until a reboot or a few days unused, after
which `erpc login` is asked for again. The kernel lets a process use that
keyring only when it holds one of the user's keyrings, which a login gives
it; a process started without one (`su` without `-`, `sudo -E`) is refused
and told so.

On macOS the keychain is reached through Apple's `/usr/bin/security`, not
the keychain API directly. An erpc built on the operator's machine has no
lasting code signature, so an item it made itself asked for the login
password on every read and write. The item therefore trusts `security`, and
with it any other program running as the same user, which can read the
session by running `security` too; this is the trade other command-line
tools make. The keychain still keeps the session encrypted at rest and away
from other users, which the file store cannot (`crates/erpc-auth/src/store/security_cli.rs`).

The 1Password item is titled with the machine's name, so that two machines
never share, and keep rotating, one session. `ERPC_HOST_LABEL` overrides the
name.

### When the session is on disk in cleartext

The erpc state directory is `$ERPC_HOME/state` or, without `ERPC_HOME`,
`.erpc/state` in your home directory. `erpc` will not use a state directory
that is not an absolute path.

`erpc` writes a session to that directory in the following cases, and
`erpc doctor` reports each file for as long as it exists:

- **The file store.** `erpc login` warns when the session is going there. If
  the file cannot be parsed, nothing in it can be read: `erpc login` replaces
  it and `erpc logout` removes it, as a whole, and `erpc login` says so.
- **A parked session.** If the issuer has rotated a refresh token and the
  new one cannot reach the store, it is written here so that it is not lost.
  That happens when the store refuses it; when `erpc` is asked to stop
  (Ctrl-C, and on Unix also SIGTERM and the terminal closing) and the store
  has not taken it within ten seconds, or a second request to stop comes
  first; and when `erpc` panics before the store has it. A save that lands
  after all leaves a copy of what the store already holds, which the next
  command removes. The next command that reads the session, such as `erpc
  whoami`, moves it into the store if the store still holds the session it
  replaced. `erpc login` and `erpc logout` revoke it and remove it, and say
  so when they could not.
- **An interrupted write.** The two files above are written to a temporary
  file first and then renamed into place. A crash between the two steps
  leaves that temporary file behind.

On Unix these files are created with mode `0600`. On Windows `erpc` sets no
permissions of its own, so the files have the permissions of the directory
they are in.

### Where the session is sent

- The access token is sent as a bearer token only to the hosts listed for its
  audience in `crates/erpc-auth/src/allowlist.rs`.
- The refresh token is sent only to its issuer's token and revoke endpoints,
  checked against the issuer's host before each request.
- Every request that carries the session has a URL whose host is a
  compile-time constant, and so is its path up to the values a path may
  carry: a storage access key id, an integer; a gasless session id,
  checked to be a UUID before the URL is built; a federation rule id,
  checked to be `erpcfr_` and 26 of `a-z` and `2-7`; a worker app name
  (1 to 32 lowercase letters, digits and single hyphens, starting with a
  letter) and environment name (1 to 16 of the same); a GitHub App
  installation id on ERPC Runner unlink, checked to be an integer from 1 to
  9,007,199,254,740,991; or a linked X account
  selector, checked to be `acct_` and 24 of `0-9` and `a-f` or an X
  username of 1 to 15 ASCII letters, digits and `_`. Query values are
  percent-encoded. On the account routes they are a region, a bare metal
  category, a page cursor or a product id, and are letters, digits, `-`
  and `_` only, checked before the request is sent (on ERPC Runner runs
  they are `limit` from 1 to 100 and `cursor` from 1 to 2,147,483,647,
  integers checked before the request is sent);
  `erpc storage` sends the file path or prefix the operator named, encoded.
- Federated CI `erpc worker deploy`: when `ERPC_WORKER_DEPLOY_TOKEN` is set in
  the environment (checked to be `erpcwif_` and 43 of `A-Z`, `a-z`, `0-9`, `_`
  and `-`), or when `ERPC_FEDERATION_RULE_ID`, `ERPC_ACCOUNT_ID`,
  `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN` are set,
  `erpc worker deploy` holds the short-lived `erpcwif_` (`worker.deploy`)
  credential in memory only (writing no session file or SSH host pin to disk)
  and sends it as a bearer token only to `user-api.erpc.global` (`AuthClient` /
  `AUTH_API_TOKEN_DESTINATIONS`). When `erpc` exchanges the job's GitHub OIDC
  token directly without the GitHub Action, `ACTIONS_ID_TOKEN_REQUEST_TOKEN` is
  sent as a bearer token only to `ACTIONS_ID_TOKEN_REQUEST_URL` (supplied by
  the GitHub Actions runner; checked to be `https` with no userinfo; redirects
  disabled, with `audience` set to `https://user-api.erpc.global`), and the
  returned GitHub identity token is sent in the JSON body, with no
  `Authorization` header, to the compile-time constant
  `https://user-api.erpc.global/v1/oauth/token` (`https` required, redirects
  disabled; a `#[cfg(test)]`-only entry point permits loopback `http` in unit
  tests). Unlike the GitHub Action, direct
  exchange inside `erpc` does not emit GitHub Actions `::add-mask::` workflow
  commands to standard output.
- Worker `[access]` minted credentials: when `[access]` is enabled on an
  environment kept in the ERPC account (`account = true`), `erpc worker deploy`
  and `erpc worker start` / `restart` receive the minted `erpcat_` ERPC AI
  token and IP-restricted shared RPC API key in memory (`Zeroizing`) from
  `POST /v3/worker/apps/<app>/envs/<env>/access` on `user-api.erpc.global` and
  stream them over SSH standard input to `erpc-worker-agent` (`unlock` or
  `patch-secrets`), never writing them to disk on either machine.
- `erpc federation create` reads a repository's ids from GitHub's API with
  no credential: no token from the environment or `gh`, and no
  `Authorization` header. A test checks the headers the request itself
  adds (`Accept` and `X-GitHub-Api-Version`, and no other). The URL's path
  carries the owner and repository the operator named, checked to be
  letters, digits, `_`, `.` and `-`. A redirect is followed only to
  another `https://api.github.com/` URL, at most three times (tested with
  a stand-in for GitHub). The client is configured with a `User-Agent` and
  no other header of its own, to accept `https` only, and not to follow
  redirects itself. None of those three settings is covered by a test,
  since a client applies them only when a request is sent; the reasons are
  given beside them in `crates/erpc/src/federation/github.rs`. A private
  repository's ids are given with `--repository-id` and
  `--repository-owner-id` instead.
- `erpc federation setup` reads the repository from git, in the directory
  it is run in, with `git rev-parse --show-toplevel`, `git remote`, `git
  remote get-url -- <name>` and `git symbolic-ref --short
  refs/remotes/<name>/HEAD`. The arguments are fixed, `<name>` is a remote
  name from git's own list that does not start with `-`, git is started
  without a shell and with no input, and its error output is discarded.
  They read and change nothing, and git runs with the environment `erpc`
  has, so the operator's git configuration applies. A remote's URL can
  carry a token. It is held as a secret value, and nothing is taken from it
  but the github.com `owner/repo` it names: no other part of the URL is
  printed, logged, put in an error or sent, and a remote that is not on
  github.com is named, never shown. The `owner/repo` is shown, and sent to
  GitHub's API and to the account as `erpc federation create` sends it.
  Tests cover reading each form of URL, that the URL is in no message,
  error or `Debug` output, and the filter on remote names; a test that runs
  git for real, and is ignored by default, covers the arguments. No test
  covers the discarded error output. The lookup of the ids and the request
  that makes the rule are `create`'s, and `setup` writes no file.
- The HTTP client is configured to accept `https` only and not to follow
  redirects. Neither setting is covered by a test; the reasons are given
  beside them in `crates/erpc-auth/src/client.rs`.

### Storage and backup secrets

- `erpc storage put` encrypts files with an account key before they leave the
  machine; `docs/storage-encryption.md` describes the format. With the file
  store that key sits in `~/.erpc/storage-key` (0600), not encrypted, and the
  backup secrets below are not encrypted either.
- `erpc backup` keeps the restic repository's master password and a
  `read_write` storage access key in the store `erpc login` chose. Each
  machine gets its own `append_only` access key and its own restic key, kept
  in `~/.erpc/backup.env` (0600). `docs/backup.md` sets out who holds what.
  The `append_only` key keeps a machine from deleting backups only where the
  machine holds neither the erpc session nor the account's backup secrets,
  which the machine `erpc backup init` ran on does; `docs/backup.md` explains
  ("What the append-only key protects, and when").
- A storage access key is sent only by the restic that `erpc backup` runs,
  as Basic authentication, to user-api's `/v3/storage/restic`. restic gets
  it, and the repository password, from its environment, never from its
  command line or a URL, and runs with an otherwise cleared environment.
- The restic program is a pinned version. Both the release archive and the
  program inside it are checked against SHA-256 digests compiled into erpc,
  and a newer digest is never read from the network.

### The worker keystore

`erpc worker key new`, `key import` and `secret put` keep an app's trading
key and secret settings in 1Password or the operating system's keychain.
Where `erpc login` does not keep the session in 1Password and the keychain
cannot keep a value past a reboot (Linux with no Secret Service), and
wherever `--store keystore` asks for it, they write them to disk instead,
encrypted: the keystore, the directory `keystore` beside `config.toml`
(`~/.erpc/keystore`). No key or secret value in it is in cleartext. Its
format is set out at the top of `crates/erpc-auth/src/store/keystore.rs`,
and `docs/worker.md` ("The keystore") says how it is used.

- **What is written.** `master.json`: a random 32-byte master key, sealed
  with ChaCha20-Poly1305 under a key that PBKDF2-HMAC-SHA256 (600,000
  iterations, a random 32-byte salt) derives from a passphrase the operator
  chooses. One file per value: the value sealed with ChaCha20-Poly1305
  under a key that HKDF-SHA256 derives from the master key and a salt of
  the entry's own, with the entry's name and its kind (a trading key, or a
  secret) in the associated data. On Unix the directories are created with
  mode `0700` and the files with `0600`; on Windows `erpc` sets no
  permissions of its own. Each file is written under a temporary name and
  renamed into place; a crash between the two steps leaves the temporary
  file, which holds the same sealed text.
- **The passphrase** is read from a hidden prompt at a terminal and from
  nowhere else: not from an argument, an environment variable or a pipe. It
  is not stored. `erpc` cannot recover it, or a keystore whose files are
  lost. On Unix the terminal's echo is held off from the first prompt until
  the last attempt has been checked, so an attempt typed ahead while one is
  checked is not shown; what was typed and not read is discarded.
- **The unlock.** On Linux the unwrapped master key is kept in the kernel's
  persistent keyring for the user, in memory, so that the passphrase is not
  asked for by every command. It stays until a reboot, until that keyring
  has gone unused for the time in
  `/proc/sys/kernel/keys/persistent_keyring_expiry`, or until `erpc worker
  secret lock`, which drops every unlock `erpc` keeps for the user,
  whichever keystore it opens. While it is there, any process running as
  the same user can read it (one whose session does not hold the user's
  keyring can link it in), and with it open every entry. On other systems
  nothing is kept, and each command asks.
- **What it does not protect against.** Someone who has the files and the
  passphrase. A passphrase that can be guessed: PBKDF2 makes each guess
  slow, and no more. A process running as the operator while the keystore
  is unlocked, or one that reads the terminal the passphrase is typed at.
  The names of the entries and the lengths of their values are not hidden,
  and an entry replaced by an older copy of itself opens.
- **The trading key's gate is separate.** `erpc` reads the key that
  `[wallet]` names only for a person at a terminal, and not for an AI tool
  or with a 1Password service account, in whichever store it is kept
  (`crates/erpc-secret/src/gate.rs`). An unlocked keystore does not change
  that. A secret setting is read with no such gate, so a key is kept from
  being read as one:
  - In the keystore, each entry is sealed as a trading key or as a secret.
    One kept as a key (by `key new` or `key import`) opens only as the key
    `[wallet]` names, and not as a secret, whatever names it; a secret does
    not open as a key.
  - `erpc.toml` is refused when a `[secrets]` line names the entry
    `[wallet]` names, or a keychain or keystore account ending in `.wallet`
    (where `erpc` files a key), and `erpc worker bench --url` refuses such
    a reference too.
  - That leaves a key in 1Password, or under a keychain account that does
    not end in `.wallet`: nothing in such a reference says that it is a
    key's. An `erpc.toml` with no `[wallet]` that names it under
    `[secrets]` has it read as a secret, with no gate.

  The gate and the kinds are what `erpc` does; they do not bind other
  programs.
- **One spelling of a name.** An entry's file is named after its service
  and account as they are written. Where file names ignore case (the
  defaults of macOS and Windows) `<app>.WALLET.json` is the file of
  `<app>.wallet.json`, the trading key's. So `erpc worker secret put` keeps
  no setting called `WALLET`, in any case, in the keychain or the keystore,
  `secret rm` removes none, and the keystore reads its directory before
  every read, write and removal: where it holds another spelling of the
  name, it does none of them.

### What the assistant reads

Everything a tool returns is sent to the model, through the ERPC AI
gateway, as part of the conversation. The tools are in
`crates/erpc-ai/src/tools.rs`; besides those below, the assistant reads
ERPC's documentation (`read_skill`), asks the person to choose
(`ask_choice`), and keeps notes between conversations (`remember`,
`forget`), which refuse anything that looks like a secret.

- **Tools that read user-api** with the session: the signed-in account's
  credit balance and history, card subscriptions, RPC and AI usage and the
  services it runs, and what ERPC offers -- the server catalogue, servers in
  stock by region, plan prices, hourly products and the health of each
  region. Each passes on only the fields it names in
  `crates/erpc-ai/src/tools.rs` and `services.rs`: figures, product names,
  plans, regions, states and dates, and a service endpoint only when it is
  an ERPC host with no query, fragment or user in it; for each of the
  account's VPSs, its IP and login user, so the person can ask where it is;
  for each of its GPUs that is being set up, running or stopping, its id,
  what it is, what it has cost and may cost, when it ends, where it is
  logged in to (`sshHost`, as `user@ip`), until when room for it is looked
  for while it is being set up, and why one that did not start did not, and
  nothing of the machine under it;
  for each of its UDP Forwarding lines, its id, where it sends to (the
  `destination`, the user's server and port), the addresses ERPC sends it
  from (`sourceIp`, `sourceIps`) and user-api's last error text for it
  (`lastError`), so the person can point it and open their firewall. A
  UDP Forwarding list user-api refuses is passed on with its refusal, not
  as a session to sign in again.
  From these tools, server passwords, IP whitelists, endpoints that carry a key,
  payment details, Stripe ids and metadata, API keys and the session never
  reach the model. None calls the `/list` catalogues, which open a Stripe
  checkout session each time they are read.
- **`x_search`** searches public X posts through `POST /v3/ai/x/search` on
  `user-api.erpc.global` with the session, spending the account's ERPC AI
  tokens (available on paid ERPC AI plans and accounts with a purchased ERPC
  AI token pack). Unlike the account-reading tools above, `user-api` forwards
  the search `query` and any optional public X filters (`allowedHandles`,
  `excludedHandles`, `fromDate`, `toDate`) to an external X search provider;
  the conversation history and the ERPC session are not forwarded. Before
  sending, `crates/erpc-ai/src/x_search.rs` trims `query`, refuses control
  characters (other than tab, LF and CR) and Unicode bidi embedding, override
  and isolate characters, and refuses any `query` that matches the text rules
  in `crates/erpc-ai/src/secrets.rs`, a token starting with `erpcat_`,
  `erpcwif_` or `xai-` followed by 16 or more token characters, or twelve or
  more consecutive words of 3 to 8 lowercase ASCII letters; a secret in any
  other form is not recognised. From `user-api`'s reply it passes on only
  `text`, up to 50 `citations` (`url`, `postId`, `handle`), and `usage`
  (`xSearchCalls`, `xPostsFetched`, `xUsersFetched`, `chargedErpcAiTokens`);
  refusals are built from the HTTP status and cleaned `error` code (plus
  numeric token figures on a token-limit refusal), never from upstream
  provider error text.
- **Linked X account and X API v2 tools**: `x_list_accounts` reads the
  account's linked X summaries (`accountRef`, `username`, `displayName`,
  `scopes`, `isDefault`, `linkedAtMs`, `updatedAtMs`, `tokenStatus`; never X
  tokens or numeric X user IDs) from `GET /v3/ai/x/accounts` on
  `user-api.erpc.global`. `x_get_post`, `x_get_posts`, `x_get_user_posts` and
  `x_get_user` call `/v3/ai/x/posts/*` and `/v3/ai/x/users/*` on `user-api`,
  spending the account's ERPC AI tokens, and pass on only the projected post,
  profile, media (`media_key` renamed to `mediaId`), pagination cursor
  (`nextPaginationToken` renamed to `nextCursor`) and `usage` fields. They
  read with the linked account's own authorization, without asking each
  time, so what that account can see on X, its own protected posts
  included, can reach the conversation and the AI model provider that
  answers. user-api leaves out other accounts' protected posts and refuses
  another account's protected timeline (`x_protected_account`).
  `x_link_account` runs OAuth 2.0 + PKCE after terminal confirmation: it
  checks that `POST /v3/ai/x/oauth/start` returned an `http://127.0.0.1:<port>`
  callback URI and an `https://x.com/i/oauth2/authorize` URL requesting only
  allowed public scopes (`tweet.read`, `users.read`, `tweet.write`,
  `like.write`, `follows.write`, `offline.access`; never `dm.*`), binds that
  `127.0.0.1` port, opens a single-use `/start?nonce=…` link in the browser
  that redirects once to X's authorization page, verifies `state` first on
  `/callback`, and exchanges `code` directly with `POST /v3/ai/x/oauth/callback`
  on `user-api` without exposing the authorization code or OAuth tokens to the
  model or writing them to disk on this machine (`user-api` stores the X
  tokens). `x_set_default_account`, `x_unlink_account` and every X write tool
  (`x_create_post`, `x_delete_post`, `x_like_post`, `x_unlike_post`,
  `x_repost_post`, `x_unrepost_post`) require an explicit `account` selector
  (`@username` or `acct_…`), resolve it from `GET /v3/ai/x/accounts` first, and
  ask the person at the terminal before sending; `x_create_post` applies the
  same text secret checks as `x_search`, shows the complete post text without
  truncation (escaping control and invisible characters), and shows the
  estimated ERPC AI token cost: `75,000` when it sees a URL or bare domain,
  and both `5,625` and `75,000` when it sees none, since `user-api` may count
  a link `erpc` does not.
- **Tools that act**: `start_hourly_product`, `end_hourly_product`,
  `extend_gpu`, `point_udp_line`, `top_up_credit`, `create_credit_wallet`,
  `secure_vps` and `restrict_ssh` change the account, spend credit or EURC,
  or change a server. A GPU's start shows the person how long it runs and
  the most it may cost, and sends that budget; `extend_gpu` adds time to a
  GPU that is being set up or running, which is charged for it.
  `point_udp_line` sends one of the account's UDP Forwarding lines
  to a public IPv4 address and port the person confirms (pointing it changes
  where the line sends, not what it costs: the account bills a UDP
  Forwarding line, Standard or Premium, from its purchase); it changes no
  firewall. Each asks
  the person first, with the cursor on no, every time; allowing every
  command (below) does not change that.
- **A new VPS's or GPU's address reaches the model.** `wait_until_ready`
  returns the VPS's or GPU's state and, once it is ready, its IP and login
  user (never a password; a GPU has none and takes the SSH keys registered
  on the account, which `erpc ai` neither reads nor sets; `erpc gpu start`
  reads `GET /v3/billing/user-ssh` locally to check that at least one
  compatible OpenSSH public key is registered before asking confirmation, and
  never sets or prints the keys). `secure_vps` returns the server as `user@ip`, its host key
  fingerprint and the user's own public address; `restrict_ssh` returns
  the addresses SSH is allowed from, the user's included.
- **`run_command`** runs a command on the user's own computer, and **what it
  prints goes to the model**, whatever the command: one that only looks
  and runs without asking (`journalctl`, `docker logs`, `systemctl status`
  among them, so whatever a service logged), one the person said yes to,
  or any command once the person allowed every command for the
  conversation. Every tool's result and error is masked first by the
  rules in the module doc of `crates/erpc-ai/src/secrets.rs`, which list
  all it recognises, as a best effort. A secret in any other form, a key
  file in a format not listed there for one, goes to the model as it is.
  Once every command is allowed, nothing is asked before a command runs,
  including one that spends money or changes a server when given `--yes`,
  until erpc ai ends or a new conversation starts (`/new`, `/clear`).

### The GitHub Action

The Action in `.github/actions/federation` gives a job a short-lived ERPC
credential (`erpcwif_`) in exchange for the identity token GitHub issues to
that job. Its optional `scope` input selects one of two closed targets, and its
`README.md` has the details.

- It reads `scope` as either `ai.messages` (the default when unset) or
  `worker.deploy`, and refuses any other value before making a request:
  - For `ai.messages`, it asks GitHub for the job's identity token with the
    audience `https://ai.erpc.global` and sends the identity token, the rule id
    and the account id to `https://ai.erpc.global/v1/oauth/token`.
  - For `worker.deploy`, it asks GitHub for the job's identity token with the
    audience `https://user-api.erpc.global` and sends the identity token, the
    rule id and the account id to `https://user-api.erpc.global/v1/oauth/token`.
  Both exchange addresses and audiences are compile-time constants in the
  Action's code: beyond selecting between the two closed `scope` entries, the
  Action reads no input, environment variable or argument to choose a host or
  URL. The request token the runner gives the job goes only to the identity
  token URL the runner gives it (`https`, or loopback `http` in tests); the
  exchange request carries no `Authorization` header and does not follow
  redirects. The identity token is masked as soon as it is read, is written to
  no file, and appears in the log only in its mask command.
- That is a source gate, not a sandbox. Node reads `NODE_OPTIONS` from the
  step's environment, and `--import` can load code that replaces `fetch` before
  the Action runs. Node's proxy and certificate variables (`HTTPS_PROXY` with
  `NODE_USE_ENV_PROXY`, and `NODE_EXTRA_CA_CERTS`) change where a request is
  sent through and whom it trusts. Whoever can set the step's environment
  already runs code in a job that has `id-token: write`, so this gives that
  person nothing the job does not already have.
- The credential is verified against the requested `scope` and masked before it
  is written. It is written only to the job's environment file (`GITHUB_ENV`)
  and appears in the log only in its mask command:
  - For `ai.messages`, it writes `ANTHROPIC_BASE_URL`
    (`https://ai.erpc.global`), `ANTHROPIC_AUTH_TOKEN` and `ERPC_AI_TOKEN`.
  - For `worker.deploy`, it writes `ERPC_WORKER_DEPLOY_TOKEN` only (it neither
    checks nor writes `ANTHROPIC_*`).
  Every later step of the job can read what was written to `GITHUB_ENV`. The
  step's outputs, `expires-at` and `scope`, carry no secret.
- For `ai.messages`, it stops before any request when `ANTHROPIC_API_KEY` is set
  in its environment (or when `ANTHROPIC_BASE_URL` or `ANTHROPIC_AUTH_TOKEN` is
  already set to another host or a value that is not an `erpcwif_` credential).
  It sees only its own environment, which is the workflow's, the job's, its own
  step's and what earlier steps wrote to `GITHUB_ENV`, not the `env:` of a
  later step, another variable name or code. Because `ai.messages` writes
  `ANTHROPIC_BASE_URL` for every later step, and the Anthropic TypeScript SDK
  (measured with 1.11.0 and 1.18.0) sent a key given to it in code to that base
  URL, which is ERPC AI, no Anthropic API key, however it is passed, belongs
  in a job that runs the Action with `ai.messages`. The README says what that
  leaves. For `worker.deploy`, it stops before any request when
  `ERPC_WORKER_DEPLOY_TOKEN` is already set in its environment to a value that
  is not an `erpcwif_` credential.
- Tests with loopback fakes, in `.github/actions/federation/test/`, cover both
  scopes and their audiences and exchange endpoints, the mask coming before the
  write, the credential and the identity token each appearing once in the log,
  the refusal of a redirect or scope mismatch, and the pre-flight stops on
  `ANTHROPIC_API_KEY` and `ERPC_WORKER_DEPLOY_TOKEN`. They run in the
  `federation action tests` job of `.github/workflows/ci.yml`, which the
  `ci result` check waits for, so a change that breaks them does not merge.

### What to report

Report any of the following as a vulnerability, through the channel above:

- secret material written to disk in any way not described above;
- secret material in a log, an error message, or other output;
- a token sent anywhere not described above;
- the federation Action sending or writing a credential or an identity token
  anywhere not described under "The GitHub Action", showing one in the log other
  than in its mask command, going on to an `ai.messages` request while
  `ANTHROPIC_API_KEY` is set in its environment, or going on to a
  `worker.deploy` request while `ERPC_WORKER_DEPLOY_TOKEN` is set to a
  non-`erpcwif_` value.

Do not infer from this repository which protections are already in force. What
the code does today is what the code in this repository does today.
