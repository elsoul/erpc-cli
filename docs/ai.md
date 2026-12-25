<!--
SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
SPDX-License-Identifier: Apache-2.0
-->

# The assistant: `erpc ai`

`erpc ai` opens a conversation with the ERPC assistant. It answers from
ERPC's documentation and your account, and with your approval it can act:

- start and end hourly products, and point a UDP Forwarding line at a
  server (it changes no firewall: `erpc worker deploy --udp` does both for
  an app of erpc worker's);
- buy ERPC Credit with EURC from your wallet;
- start an ERPC GPU (an NVIDIA GPU machine by the hour, for training and
  fine-tuning models) for the time and budget you name, add time to it, and
  end it; before a start it shows the price, how long it runs, the most it
  may cost and that its disk is deleted when it ends (a time outside 30 to
  1440 minutes, or a budget below one hour's price, is refused before it
  asks), before more time the price, when it ends as it is now and the most
  it may cost, and before an end the price per hour, that its disk is deleted
  and that an hour that has begun is not given back;
- wait for a new VPS or GPU to come up;
- log in to the VPS once with the password ERPC set, put your key in place
  and turn password logins off for good;
- allow SSH only from your address;
- link one or more X accounts via OAuth 2.0 + PKCE and publish, reply, quote,
  delete, like or repost on X from a chosen `@username` (spending ERPC AI
  tokens, asking first on every action).

Whenever it needs a decision it offers choices to pick with the arrow keys
and Enter. The assistant's own actions above ask first, every time, with the
cursor on "Stop". Its tools that read your account pass on only the fields
SECURITY.md lists; `x_search` looks up live public X posts, and `x_get_post`,
`x_get_posts`, `x_get_user_posts` and `x_get_user` read X posts, timelines and
profiles through your linked X accounts on `user-api` (available on paid ERPC
AI plans and accounts with a purchased token pack, spending ERPC AI tokens).

It can also run commands on your own computer, and what any command prints
goes to the assistant, logs included. Secrets of the kinds listed in the
module doc of `crates/erpc-ai/src/secrets.rs` are masked first, and the
assistant is sent REDACTED where they were; a secret in any other form goes
as it is.
Commands that only look run at once; any other is shown word
for word and asks each time. You may allow that exact command, or every
command, scripts included, behind a second question. Once every command is
allowed, until erpc ai ends or `/new` (or `/clear`) starts a new
conversation, nothing is asked before a command runs: one given `--yes` that
spends money or changes a server (`erpc v vote-account --yes` pays to create
the vote account) runs too, and one that prints a key file or a password
in a form not listed in `secrets.rs` hands it to the assistant (and the
listed forms are a best effort). [SECURITY.md](../SECURITY.md#what-the-assistant-reads)
says what each of its tools passes on.

More about conversations:

- **Model size**: each turn's words decide it, small for a greeting and
  large for the rest. `erpc ai --model xlarge` (also with `-m` or `-c`)
  or `/model xlarge` in the console puts every turn on one size instead:
  `small`, `medium`, `large`, which uses your tokens at 1.5x, or `xlarge`,
  the most capable, which uses them at 3x. `/model auto` goes back, and
  `/model` alone says which size is in use. Changing it in a conversation
  reads the whole conversation again at the new size once.
- **Conversations** are saved under `~/.erpc/conversations/`, readable by
  you alone. `erpc ai -c` continues the last one (also with `-m` or a
  question piped in), and `erpc resume` picks any of them. A single
  question (`-m` without `-c`) is not saved, unless it leaves an hourly
  start whose outcome is not known; then it says how to continue it.
- **Suggested next message**: after each answer, the box shows dimmed the
  message you are likely to send next, and Tab puts it in the box for you to
  edit or send; nothing is sent until you press Enter. Each suggestion is one
  extra small request to the assistant, sent the words of the last two turns
  only, never tool results.
- **Long conversations** are summarised automatically to keep them
  affordable. The summarised turns stay on disk.
- **Memory**: the assistant can remember short facts about you, such as your
  hosts, chains and preferences, from one conversation to the next. They are
  kept in `~/.erpc/memory.json`, and nothing that looks like a secret is
  saved. `erpc memory list`, `forget <n>` and `clear` show and delete them.
- **Skills**: what the assistant knows about each chain and service.
  `erpc skills install` (or `erpc skills sync`) writes it out for another AI
  agent to use, `--agent claude` for Claude Code. The skills ship inside erpc,
  checked against its commands, so they always match the version you run.
  After an upgrade `erpc doctor` warns while the copies on disk are older,
  and the next command says so once.

## ERPC Server Security Check

Official binary releases built with the Security Check feature expose
`--security-check` in `erpc ai --help` and include it in generated shell
completions. The ERPC service determines whether the signed-in account and
its rentals are eligible. For a source build or `cargo install erpc`, add
`--features security-check-pilot`. The older `node-check-pilot` feature
name is also supported.

After `erpc login`, run `erpc ai --security-check` from your terminal to
select an eligible VPS or bare-metal rental. The selector starts on
**Cancel**. Use `erpc ai --security-check --list --json` to list rentals,
or add `--kind vps --id 123` or `--kind bare-metal --id 456` to select one
directly. Inspection requires a terminal. In every build, input whose first
word is `/security-check` stays local in the console, with `--message`, and
on standard input. In builds with the feature it points to the terminal command.
`/node-check` locally displays the migration message.

The CLI logs in with the `.pub` the `ssh_key` setting names, or
`~/.ssh/id_ed25519.pub` when it is unset, as `erpc worker` does. The
private half comes from the first SSH agent that holds the key, asked in
the order `erpc worker` asks them: the 1Password SSH agent, then the
`SSH_AUTH_SOCK` agent; otherwise from the file beside the `.pub`. The CLI checks the
server against the host key erpc pinned when it made that VPS key-only
(by `erpc ai`, or by the `erpc worker deploy` that started it as a server
kept in the ERPC account, whose pin is found at the address the account
lists for the rental),
or against an independently verified Ed25519 host public key you supply
with `--host-key '<public-key>' --ssh-user '<login>'` for this check.
Bare-metal rentals have no pin, so they need those two options. Once a
rental is selected, before the first question, the CLI checks on this
machine that it has both the key's `.pub` and the host key. When either
is missing, it stops before anything is quoted or reserved and says which:
for the key, how to set it with `erpc config set ssh_key`; for the host
key, the command to run again with `--host-key` and `--ssh-user`.

Before inspection, confirm that you own the selected server or have
authorization to assess it and agree to use the check without reselling
it. ERPC then revalidates the rental, provisioning state and public IPv4
assignment before any SSH connection.

The collector reads bounded evidence from the remote Linux SSH login's
network namespace and available system configuration.

- TCP listeners and bound UDP ports grouped by bind scope, with service
  classifications when available. External reachability is outside the
  scope of this check.
- SSH password and keyboard-interactive settings from OpenSSH's default
  on-disk configuration, evaluated for the SSH connection. The running
  daemon may use different options or configuration. A configured
  `no` is reported as unknown for billing. The check also reads nftables
  input filter evidence and fail2ban's sshd jail status.
- Non-interactive sudo (`sudo -n`), only after the login's own read of the
  same thing was denied or left incomplete, and only for a fixed list of
  reads, run without a shell: the nftables ruleset, fail2ban's status, the
  OpenSSH settings above (`sshd -T -G -C` for this connection, which a
  root-only drop-in such as Ubuntu's `50-cloud-init.conf` denies to other
  logins) and the listening sockets with their processes (`ss -p`, which
  leaves out other accounts' processes without root). When sudo asks for a
  password or is refused, the login's own result stands. The key search
  never runs with sudo.
- File mode counts for systemd environment and credential source references.
  The collector checks a fixed systemd unit allowlist and eligible ERPC
  units that own sockets in the sampled namespace. It follows nested
  socket cgroups to their owning service. The collector counts distinct
  source values separately for `LoadCredential` and
  `LoadCredentialEncrypted`, deduplicating repeated values within each
  kind. Incomplete socket attribution, cgroup discovery
  or systemd reads leave missing evidence unknown. An observed
  `EnvironmentFile` declaration produces a local SSH policy finding
  regardless of its file mode. JSON reports include that finding in
  `localFindings`, alongside any metered findings. For the report on your
  screen only, the collector also lists up to 8 of the references to the
  paths the count judged (at most 64 of each kind), the files whose mode
  lets other accounts in first: the unit, the path, and whether it is a
  file or a directory with its permission bits. Each comes from the one
  `lstat` the count makes of that path, without following a link, so the
  list reads nothing the count does not. All the paths together are at
  most 1,536 characters, and the collector says how many references to
  an absolute path of each kind it leaves out, judged or not and of any
  mode, without reading the unjudged ones. These are `metadata.files` and
  `metadata.files_more` in the collector's output. The CLI shows them
  and sends them nowhere: the billed request and `--json` are the same
  with them as without. Under the files listed, the report's "and N
  more" is that count of references, so it can differ from the count of
  files in the sentence above it, which counts paths by their mode.
- Security update counts from the local Debian or Ubuntu package cache.
- Private keys and secrets kept in plain text. This part reads file
  contents: files under `/root`, `/home`, `/etc`, `/opt`, `/srv`,
  `/var/lib` (with Docker's volumes), `/tmp` and `/var/tmp`, shell
  histories, and the environments of running processes. It looks for:
  - Solana CLI keypair files (a JSON array of 64 numbers from 0 to 255);
  - files whose name contains `key`, `private` or `wallet` in any case and
    that hold only 64 hexadecimal digits, with or without `0x` (`.pem`
    files excepted);
  - BIP-39 English seed phrases of 12, 15, 18, 21 or 24 lower-case words
    and nothing else;
  - JSON keystores with a private key field (`privateKey`, `private_key`,
    `secretKey` and similar spellings) and no `crypto` object;
  - lines of `.env`, `*.env` and `environment` files that set a variable
    whose name contains `PRIVATE_KEY`, `SECRET_KEY`, `MNEMONIC`,
    `SEED_PHRASE`, `KEYPAIR` or `WALLET_KEY` to a value written out, rather
    than an `op://`, `keychain:`, `keystore:` or `$` reference or a path
    starting with `/`, `~/`, `./` or `../`. A name ending in `_PATH`,
    `_FILE` or `_DIR` is not counted;
  - the same variables, set to a value, in the environments of running
    processes;
  - lines of bash, zsh and fish histories that hold 64 hexadecimal digits
    in a row, 87 or 88 base58 characters in a row (the length of a Solana
    secret key), or set one of those variables. A transaction signature,
    hash or digest of the same length is counted too.

The key search runs on the server in a child process of the collector,
beside the other reads, as the SSH login and with no `sudo`. It opens each
directory and file relative to the directory it was listed in, first as a
path only (`O_PATH`, `O_NOFOLLOW`), so it learns an entry's type, owner,
size and filesystem before opening anything to read. It does not follow
symbolic links, opens no device and waits on no pipe, and does not cross
into another filesystem, though each directory in `/home` may be one of its
own; that is decided before a directory is opened to read. It skips Docker's
`overlay2` image layers and every directory named `ledger`, `accounts`,
`snapshots`, `rocksdb`, `chaindata`, `geth`, `nodes` or `data`, where chains
keep their databases, so a key kept in one of those is not found. It reads
files of up to 64 KiB, the last 1 MiB of a history and process environments
of up to 1 MiB, goes at most 48 directories deep, and stops after 200,000
entries or 20 seconds from the collector's start, counted between one entry
and the next. It opens files and directories without updating their access
times where the system allows it. Nothing is written on the server.

The search reports itself as partial when it ran out of time or entries,
met a deeper tree, a larger environment, a starting directory that is a
symbolic link, a validator whose identity file it cannot tell (Firedancer
among them), or a directory, file, environment or identity file this login
may not read. As an ordinary user it cannot read other users' processes, so
it is partial there. It reports no result when it could read none of its
starting directories, nor found anything. When it fails or stalls, it
reports what it had found so far as partial, or no result if it had read
nothing: the child gets one second past its deadline to report, and the
rest of the report does not wait on it. A child still running four to five
seconds past its deadline is ended by an alarm, and one whose report cannot be
delivered exits at once; only a read the kernel will not interrupt (a hung
network filesystem) can keep it longer.

A Solana keypair counts as the validator identity when its 64 bytes are
those of the identity file a running `agave-validator` or
`solana-validator` was given (`--identity`), found from the command lines
and working directories of running processes. That file is read where the
validator reads it, through symbolic links and on any filesystem, only if
it is a regular file of 1 byte to 64 KiB, not on a kernel filesystem such
as `/proc` or `/sys`, and owned by the validator's user unless the
validator runs as root. Who can read a key is judged from the permission
bits and groups of the file and of the directories above it: everyone when
others may pass every directory and read the file, its group when the
group may read it and pass every directory, and otherwise its owner. That
is an approximation: an account that owns a directory above the file, and
access control lists, are not taken into account.

The key search's results stay on your screen. The report lists, under
each finding, the paths of its keys with who can read each: up to ten
for each group of keys of one kind, role, kind of place and access, then
"and N more". `--details` lists those groups by kind, role, kind of
place, who can read them and how many, with the same paths. Paths are
escaped so that a file's name cannot drive the terminal, and the
collector keeps all the paths it sends to 6 KiB. Each group raises one
local finding:
`plaintext_wallet_key` (other keypairs and hexadecimal keys),
`validator_identity_permissions` (the identity keypair, when others than
its owner can read it), `mnemonic_on_disk`, `unencrypted_keystore`,
`secret_in_env_file`, `secret_in_process_env` or `secret_in_shell_history`,
and `key_world_readable` when every account can read one. `--json` lists
those findings in `localFindings` and the groups' counts and classes under
`posture.keys`, without paths. None of it is sent to ERPC or counted in
the billed request. The collector reads contents into bounded buffers and
only classifications, counts and paths leave its child process; Python
cannot wipe memory, so what it read stays in that process until it exits,
right after reporting.

### The report

The report starts with the rental and a line of counts: how many results
need a look, how many are fine and how many could not be checked. The
three groups follow in that order, each left out when it is empty.

- **Needs a look**: each result in a plain sentence, then where (the
  ports, the service and its file with the file's mode, the paths of
  keys found) and what to do, as a command when one fits. `sudo chmod
  600` and the paths are given only when every file it is about is
  listed, is a regular file and has a path of letters, digits and
  `/._-+,:@=` alone; otherwise the report says it in words. Beside a
  chmod it says that an app reading the file through its group, or as
  another account, may need that access. An environment file under
  `/etc/default` (a distribution's defaults for a service) gets no
  chmod, which can break the service, neither as a command nor in the
  words, which then name the files not under `/etc/default`: only a look
  at whether it holds secrets. SSH's advice is to check the setting SSH
  uses with `sudo sshd -T`, to set it in a file under
  `/etc/ssh/sshd_config.d/` that sorts first (SSH keeps the first value
  it reads), and to check with `sudo sshd -t` before reloading `ssh`
  (Debian, Ubuntu) or `sshd`. Private keys, seed phrases and secrets the
  key search found in plain text come first, since they can lose funds at
  once (they are never sent to ERPC, so ERPC cannot rank them). When a
  report completed, the other results follow the order of the findings
  ERPC ranked, and a ranked finding that no result here speaks to is
  listed in its own words. What it did not rank follows in a fixed
  order: service environment files, credential sources, Redis or Valkey,
  listening ports, SSH passwords, the firewall, fail2ban, security
  updates and programs erpc does not recognize. Without a completed
  report that fixed order follows the keys.
- **Fine**: a few short lines, such as the firewall dropping incoming
  connections by default, fail2ban watching SSH logins, ports that
  listen only inside the server, no security updates waiting, and no
  plain-text keys found where the search looked. Each says only what was
  read: ports are inside the server only when no binding of them listens
  beyond it and the list of sockets was read whole; the services'
  credential sources are their owners' only when the mode of each was
  read and every service's settings were. "Where the search looked" is
  the key search's own reach, described above: its starting directories,
  without crossing into another filesystem, without the directories it
  skips (`data`, `ledger` and the other names above) and without files
  over 64 KiB, so a key kept in those places is not found. When the
  search could not read everything, the line says "where readable"
  instead, beside what could not be read. No line calls the validator
  identity keypair fine: the search judges only the copies its walk
  finds, and the file the validator was given only when the walk
  reaches it. A copy others can read is a finding.
- **Could not check**: what is unknown and why (such as: this SSH login
  could not read it, the settings did not say, or the check reached a
  limit), each with what would let it be checked, as a command to run
  on the server when one fits. SSH's settings turning password login
  off for this login are listed here, not as fine: the running server
  and other logins are not checked. A ranked finding about something
  listed here adds nothing to the first group.

The report keeps to the evidence: a port is named by a service only when
the collector saw that service on it, a port that listens beyond the
server is said to listen, never to be reachable, and the line under such
ports says the firewall drops what it does not allow only when both the
IPv4 and the IPv6 input filters were read and drop by default. fail2ban's
missing jail is said as seen (no jail named `sshd`), and a firewall whose
default lets connections in but whose rules drop some is said as that. The
last line is the charge and the most a report may reserve (28,160 ERPC AI
tokens), or, when nothing was charged or the charge could not be
confirmed, the same lines as before (the latter with the request ID).

The marks before the groups' headings (⚠, ✓, ?) and the colours are
drawn only when standard output is a terminal that is not `TERM=dumb`;
`NO_COLOR` turns the colours off and keeps the marks. Off a terminal the
report is plain text. Words are wrapped to the terminal's width, from 40
to 100 columns, or to 80 in plain text, each line under its result's
indent, the title and the counts too. A command on its own line after
→, or a path, is never wrapped, so that it pastes whole, nor is a word
longer than a line; a command named inside a sentence wraps with it.

`--details` prints, after the report, every result the check read as a
detailed list, the way the report printed them before it was grouped:
the ports by where they listen, each setting, the file mode counts and
the groups of keys found with their paths. `--json` is the same with or
without it, and the same as before.

The inventory accepts up to 256 rentals and a 128 KiB reply. Quote and
rental verification replies are capped at 4 KiB each. An oversized reply
stops the check before SSH.

The pricing prompt asks to run the report with ERPC AI and shows the
maximum reservation of 28,160 ERPC AI tokens and the rate for a completed
report. It names no model. The current rate is 512 tokens plus 3 per
model input token and 12 per model output token. The CLI checks every
rate and limit in the quote against its own copy, and each model name the
quote gives against a fixed form (a lower-case letter followed by up to
63 lower-case letters, digits, dots and hyphens); a completed report must
name a model the quote offered, at that model's rate. No model name is
printed, on screen or in `--json`: the questions and the charge name
none, and `modelReport` in `--json` carries the receipt's status,
findings and billing without its `model`. The check requires approval of
a verified quote before opening SSH.
When there is none, the message says why:
- `HTTP <status> (<code>)` when the service refuses. The code is the
  service's error code if the reply is exactly one code the CLI knows for
  that status, such as `posture_report_not_funded` with 403, and
  `unknown_response` otherwise.
- `[request_timeout]`, `[request_transport]`, `[unreadable_reply]` or
  `HTTP <status> (response_limit)` when the request did not complete.
- `[quote_not_verified]` when the quote's terms do not match the CLI's.
- `[request_id]` when the CLI could not make the request's ID after you
  approved the quote.

Nothing else from the reply is shown. A 401, or an access token the CLI
cannot get, asks you to sign in again.
The billed request contains fixed posture classifications, the rental and
request IDs, and billing parameters. The CLI keeps detailed socket and
file-mode observations in the operator's report. It shows the settled
charge, reports when no tokens were charged, or flags an unconfirmed
settlement.

For customer access, the quote also asks for consent to inspect the
selected rental and process the results. For each customer invocation,
ERPC sends its AI model provider fixed finding IDs for ranking, the
provider's customer profile ID linked to the ERPC account, and a stable
pseudonymous actor ID for the same user across runs. The
provider's standard retention policy applies to the data it receives.
ERPC separately keeps the account, individual user, invocation time and
outcome for at least 90 days for attribution and audit. The approval
applies to that run only. If the quote offers a fallback model, the same
approval covers that rate of 512 tokens plus 1 per input token and 3 per
output token, up to 9,472 tokens. ERPC may use it if the request could
not be sent to the primary model. The overall reservation remains at
most 28,160 tokens. A completed report is charged for one model only.
The screen and `modelReport` in `--json` show the charge and the token
counts, without the model.

## Wallet: `erpc wallet`

`erpc wallet create` sets up your one Base wallet. It uses the ERPC wallet
already in 1Password if there is one, on this machine or another, and makes a
new one only when there is none, so wallets do not multiply. A new wallet's
private key goes straight to 1Password and is never written to disk or shown. Fund the wallet with EURC,
and the assistant can buy ERPC Credit from it after you approve each
purchase (`--no-ai` keeps the assistant from asking). `--vault` takes the
vault's id or name. `erpc wallet show` shows the wallet's address.

