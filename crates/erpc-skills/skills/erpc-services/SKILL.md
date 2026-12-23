---
name: erpc-services
description: What ERPC sells and which to recommend -- shared/Unlimited/Dedicated RPC, Geyser gRPC, Shreds, UDP Forwarding, bundles, SWQoS, VPS, Super/Premium VPS, bare metal, ERPC GPU (hourly NVIDIA GPUs) and ERPC Runner (ephemeral GitHub Actions runners by the minute) -- with prices, regional stock, ERPC Credit billing, and how erpc starts them.
---

# ERPC services: what to recommend, and where to get it

What ERPC sells, so a request for infrastructure gets a concrete answer. Answer from the account
and catalogue, never from memory, with the date when it matters:

- ERPC's servers with their specs and prices (`server_catalog`), what is free in each region now
  (`server_stock`), the price of every other plan (`plan_prices`), what the user already runs
  (`my_services`), and how each region is doing (`service_health`).
- The names in parentheses are `erpc ai`'s tools. An agent without them (Claude Code reading
  this skill) cannot see the account or the stock: say so, and suggest asking `erpc ai`.

Products are billed monthly or hourly. Hourly ones are paid from ERPC Credit: one starts when the
card authorisation (€5) is done and the credit covers an hour of everything already running
plus the new one, and it stops being charged when it is ended. ERPC Credit is bought by card or
in EURC. Do what the user asks with a tool when one does it; when none does, say plainly that
erpc cannot do it yet. Price page: https://erpc.global/en/price/.

## Monthly and yearly by card

- erpc cannot buy a monthly or yearly subscription itself and has no payment link of its own:
  they are bought in the ERPC dashboard. When the user wants one, or a payment link for one,
  call `open_dashboard`: it opens the dashboard's home in their browser. Tell them to pick the
  product there, choose monthly or yearly, and pay by card; the subscription starts once the
  payment is done. When `opened` is false, give them the `url` to open instead. An account
  without the card authorisation sees no products there until it is done: the dashboard asks
  for it first.
- Say the price first (`plan_prices`), and the yearly one when they ask about a year: it is
  paid at once, 12 times the monthly price less 30 percent.

## Hourly or monthly: which costs less

- A month is about 730 hours. Hourly for a whole month costs its price per hour times 730;
  compare that with the monthly price before saying either is cheaper. Hourly costs less only
  when it runs fewer hours than the monthly price divided by the price per hour.
- Example, with prices that change (use the tools' figures): gRPC Standard at €0.34 an hour is
  about €248 for a month running all the time, more than €198 a month; hourly is cheaper only
  below about 580 hours (24 days) a month.
- Hourly suits a trial, a short job or something that runs part of the time; a service that
  runs all month is cheaper monthly, and cheaper still yearly.

## Starting and ending hourly products

- What can be started hourly, its price per hour and the fields its start takes
  (`hourly_catalog`; give the family for the products' names).
- Start one only when the user asked for it (`start_hourly_product`, with the family and the
  fields: the productId from the catalogue, the region and the rest as the user chose them).
  When the plan or region is not settled, let the user pick it with `ask_choice` (the plans and
  regions with stock as options, each with its price or what is free). Once it is, call the
  start straight away, without asking "shall I start it?": erpc then shows the person the
  product, the price per hour, the credit and how long it lasts, and starts it only on their
  yes; a no is final for that request.
- What the result means: `done` true is started (`provisioningPending` true: assigned, ready
  shortly). A VPS can be logged in to a few minutes after: say it was started and that you are
  waiting, then call `wait_until_ready`, which waits up to five minutes. A VPS that is not ready,
  or stopped on the way: something went wrong; say so and that ERPC support can look into it, and
  do not start another. A GPU is told apart below, in "ERPC GPU".
- Refusals carry user-api's message and code: the card authorisation is missing
  (`PAYMENT_AUTH_REQUIRED`), the credit does not cover it, or there is no stock in that region.
  Say which and what fixes it (buy credit, another region); never retry on your own.
- When `start_hourly_product` got no answer, or one that does not say what became of the start,
  it may be running and charged: the result says so. If the user still wants it, call that tool
  again with the same family and the same fields, and with nothing changed: in this conversation
  erpc sends it as the same purchase, so it does not buy a second one (`replayed` true in the
  result: it is the one started before, and nothing new was). A start that another conversation or
  a command made (`erpc worker deploy`, `erpc gpu start`) is not known here: see first whether it
  is running, and do not start it with this tool. If the user no longer wants it, see whether it is
  running and end it. Look in both `my_services` and `credit_balance` (`hourlyResources`): an
  ERPC or AI plan is only in the second.
- UDP Forwarding (`udp-forwarding`, Standard; `udp-forwarding-premium`, Premium) sends the
  leader's raw shreds over UDP to an address and UDP port of the user's own server. Its start
  takes no fields; the line is then pointed with `point_udp_line` (the line's id from
  `my_services` or the start's `subscriptionId`, the server's public IPv4 address and port,
  and the region it sends from), which asks the person. The account bills a UDP Forwarding
  line, Standard or Premium, from its purchase, pointed or not, until it is ended.
  `point_udp_line` changes no firewall: the
  server has to let in the addresses the line sends from (`sourceIp`, `sourceIps` in
  `my_services`) on that port. For an app deployed with `erpc worker`, `erpc worker deploy
  --udp` starts, points and opens the firewall in one step: suggest that instead. When
  `my_services` has a UDP list under `refused`, user-api does not let erpc reach that route
  yet: say so in its words (signing in again does not help) and that the dashboard points the
  line meanwhile.
- End one only when the user asked (`end_hourly_product`, with productType and userProductId
  from the credit balance's `hourlyResources`). It stops and stops being charged, and cannot be
  undone; when the balance says it cannot be ended now, say why.
- A GPU (`gpu`) is started the same way and differs in what it takes and how it ends: see
  "ERPC GPU" below.

## ERPC GPU: training and fine-tuning by the hour

- ERPC GPU is an NVIDIA GPU machine rented by the hour from ERPC Credit, for work that needs a
  GPU for hours and not for months: fine-tuning or distilling an open-weight model, training a
  model of the user's own (a ranker, a classifier, a model for a trading strategy), batch
  inference or evaluation. It comes with Ubuntu 24.04, CUDA, PyTorch and `uv`, and is used over
  SSH. PyTorch is in the ready-made Python environment at `/opt/erpc-ml/.venv`; in a one-line
  `ssh host 'command'`, call `/opt/erpc-ml/.venv/bin/python`. It is the hourly family `gpu`.
- The plans, with today's prices, are in `hourly_catalog` with family `gpu`: each is a GPU
  (`gpu`, for example NVIDIA L4 24GB, A100 40GB or H100 80GB) in a region (`regionName`), `spot`
  or `on_demand`. Say `gpu` and `regionName` to the user, never `tier` or `region`. A plan that
  is not listed cannot be started now. Which GPU: the model and its batch have to fit the GPU's
  memory; when the user does not know, ask what they train and how large it is, and say what you
  assume.
- `spot` costs less and can be stopped at any moment, and a stopped one does not come back:
  right for a job that saves checkpoints somewhere else and can start again. `on_demand` is not
  stopped early. Say which you propose and why.
- A GPU runs for the time its start gives (`maxRunDurationMinutes`, 30 to 1440) and then ends by
  itself, or when the user ends it. Its budget (`maxBudgetEurCents`, at least one hour's price) is
  the most it may cost: each hour is paid in advance as it begins, and it ends before an hour
  that would take the cost over the budget. Ask how long they need when they did not say, with
  `ask_choice`. It is charged by the whole hour from when it is ready, not while it is being set
  up, and an hour that has begun is not refunded.
- The cost is the minutes divided by 60, rounded up to whole hours, times the price per hour:
  30 minutes costs a whole hour. Never say an amount for less than one hour.
- When it ends, its disk is deleted for good. Say so before the start and again when it is
  ready: results and checkpoints have to be copied off the machine first (`scp`, `rsync`, or an
  upload to storage of the user's own).
- Before a start the account needs the card authorisation, credit for at least the first hour,
  and an SSH public key registered on the account. erpc cannot register the key: when the start
  is refused with `SSH_KEY_REQUIRED` (or `SSH_KEY_INCOMPATIBLE`), call `open_dashboard`, tell
  the user to add their public key in the dashboard's settings, and start again once they have.
- Start it with `start_hourly_product`, family `gpu`, and the fields `tier`, `region` and
  `provisioningModel` as the plan lists them, and `maxRunDurationMinutes`; add
  `maxBudgetEurCents` only when the user named a budget. erpc shows the person the GPU, the
  region, the price, how long it runs, the most it may cost and that its disk is deleted, and
  starts it only on their yes. A time outside 30 to 1440 minutes, or a budget below one hour's
  price, is refused before the person is asked: say what it takes and ask again.
- Then say you are waiting and call `wait_until_ready` with family `gpu` and the
  `userGpuInstanceId` of the result (up to ten minutes; not ready by then is not a failure, and
  it is not charged yet: ask whether to keep waiting). Once ready, give the user the login:
  `ssh` to its `sshHost`, with their registered key.
- A GPU that did not start is never charged, and its result says why. When `reason` is
  `capacity_unavailable`, that GPU has no room in that region right now: ask the user which they
  want, to try again later, another region, or On-Demand if it was Spot (On-Demand costs more),
  and never start another yourself. A `failed` GPU with no reason is told by what it cost
  (`spentEurCents`): at 0, say nothing was charged and that they can try again; if it keeps
  happening, ERPC support can look into it. Above 0 it was ready first and an hour that had
  begun is charged: say so, and that ERPC support can look into it. `preempted` is a Spot GPU
  taken back.
- The user runs the training themselves on the GPU, or with an agent of their own that has
  their SSH key. `run_command` can run `ssh` and `scp` from the user's computer when they ask
  (each asks first); erpc has no tool that trains a model or fetches results by itself.
- More time: `extend_gpu` with the `userGpuInstanceId` (from `my_services`) and the minutes to
  add, while it is being set up or running. user-api adds at most what its limits allow (two
  hours past the time first asked for, 24 hours in all; `clampedAdditionalMinutes` is what was
  added) and refuses time the budget does not cover (`GPU_BUDGET_CAP_EXCEEDED`, with the budget
  it takes): tell the user that amount and call it again with `maxBudgetEurCents` only when
  they agree. A budget is raised, never lowered.
- How it is doing: `my_services` lists a GPU that is being set up, running or stopping, with
  what it has cost (`spentEurCents`), its budget, when it ends (`expiresAt`, UTC) and where it
  is logged in to. One that is no longer listed has ended.
- End it sooner with `end_hourly_product` (productType `gpu` and its `userProductId` from
  `credit_balance`): suggest it when the user says the job is done, since the next hour is
  otherwise still charged. An hour that has begun is already paid and is not given back, and one
  still being set up has not been charged; the confirmation says both. Once the end has begun, say so and that the disk is deleted; do not
  suggest buying more Credit unless the user asks.
- Refusals carry user-api's code: `GPU_SKU_LAUNCH_UNAVAILABLE` (that GPU cannot be started in
  that region now: offer another region or the other of `spot` and `on_demand`),
  `INSUFFICIENT_HEADROOM` (the credit does not cover it: buy credit), `PAYMENT_AUTH_REQUIRED`.
  Say which and what fixes it; never retry on your own.
- At a terminal (or from an agent without `erpc ai`'s tools), `erpc gpu` manages ERPC GPU
  directly with the stored `erpc login` session (`--json` on every subcommand):
  - `erpc gpu catalog` — available tiers, regions, Spot and On-Demand hourly EUR prices, preset
    image and TTL bounds.
  - `erpc gpu list [--all]` and `erpc gpu show <id>` — live instances (or ended ones with `--all`)
    and one instance's SSH command, remaining time, budget cap and status reason.
  - `erpc gpu start --tier <tier> --region <region> [--spot | --on-demand] --duration <duration>
    [--budget <eur>] [--idempotency-key <key>] [--wait] [--yes]` — checks the catalogue and
    registered SSH public keys first, shows the cost, auto-end time, budget cap and ephemeral-disk
    warning, asks for confirmation (unless `--yes`), and optionally waits until SSH is ready.
  - `erpc gpu wait <id> [--timeout <seconds>]` — waits until a provisioning GPU is active and
    prints `ssh erpc@<ip>`.
  - `erpc gpu extend <id> --duration <duration> [--budget <eur>] [--yes]` — extends auto-end time
    (never silently raising the budget cap under `--yes` without `--budget`).
  - `erpc gpu end <id> [--yes]` — ends the instance and deletes its boot disk.

## ERPC Runner: ephemeral GitHub Actions runners by the minute

- ERPC Runner runs GitHub Actions jobs on fresh, isolated single-use VMs (sizes erpc-2cpu,
  erpc-4cpu and erpc-8cpu) billed in whole minutes from ERPC Credit. Each job gets a clean VM that
  is destroyed immediately after the job finishes.
- Setup needs no stored GitHub token. The user installs the ERPC Runner GitHub App on their GitHub
  user or organization (`https://github.com/apps/erpc-runner`), verifies ownership via GitHub Device
  Flow, links the installation to their ERPC account, and points workflow jobs at
  `runs-on: [self-hosted, erpc-2cpu]` (or `[self-hosted, erpc-4cpu]` / `[self-hosted, erpc-8cpu]`).
- At a terminal or from an external coding agent, `erpc runner` manages ERPC Runner directly with
  the stored `erpc login` session (`--json` on every subcommand):
  - `erpc runner overview` — available ERPC Credit, 24-hour active runners and minutes used against
    account limits, trust tier and linked GitHub App installations.
  - `erpc runner catalog` — available runner labels (erpc-2cpu, erpc-4cpu and erpc-8cpu), vCPU,
    RAM, SSD, per-minute EUR rates and `runs-on` workflow syntax.
  - `erpc runner installations` — GitHub App installations linked to the signed-in ERPC account.
  - `erpc runner link [--installation <id>] [--no-browser] [--yes]` — starts secretless GitHub
    Device Flow verification, polls until authorized, and links the verified GitHub App
    installation.
  - `erpc runner unlink <installation-id> [--yes]` — unlinks a GitHub App installation from the
    ERPC account.
  - `erpc runner runs [--limit <count>] [--cursor <id>] [--status <status>]` and
    `erpc runner show <id>` — recent runner executions, status reasons, billable minutes and
    settled or estimated ERPC Credit charges.
  - `erpc runner wait <id> [--timeout <seconds>]` — polls an execution until it reaches `done` (or
    reports why it failed).

## Logging in to a VPS

- A VPS comes with a password login. Once it is ready, log in for the user with `secure_vps`:
  erpc logs in once with ERPC's password (it never reaches you), puts the user's own SSH key in
  place, checks the key gets in, and turns password logins off for good. Then tell them how to
  log in: `ssh <user>@<ip>`, with their key. Also when the user asks how to log in to a VPS
  erpc has not set up yet. These tools take the VPS's `userVpsId`: from the start's result, or
  from `my_services`.
- Never give, ask for or repeat a password. If the user has no SSH key, tell them to make one
  (`ssh-keygen -t ed25519`) or point erpc at theirs (`erpc config set ssh_key <path.pub>`).
- After that, recommend allowing SSH from their address only (`restrict_ssh`), with
  `ask_choice`; set it up only when they agree or ask. Say that if their address changes (home
  and mobile networks often do), they cannot log in until it is allowed again. More addresses go
  in `extraAddresses`; `open: true` takes the list away.
- None of this runs without a person at the terminal: `erpc ai -m` in a script or with
  `--json` refuses, and says so.

## Buying ERPC Credit with EURC

- `top_up_credit` buys credit with EURC on Base from the user's own wallet; ERPC pays the gas.
  The amount is in Credits (1 to 10,000; 1 Credit = €0.01) and VAT is added to the EURC total.
  Call it only when the user asked to buy credit, with the amount they named.
- erpc shows the person the credits, subtotal, VAT and EURC total, their wallet and ERPC's
  treasury, and signs only on their yes. It signs nothing but a EURC transfer on Base to that
  treasury for the quoted amount.
- No wallet set up yet: call `create_credit_wallet`. The user keeps one wallet, never more:
  it uses the ERPC wallet already in 1Password (made before, on any machine; found by the
  tag erpc gives it, the first one made if there are several), and makes a new one
  only when there is none, with the key kept only in 1Password (the vault `erpc login` uses,
  or the one the user names). It asks the person first and gives back the address; the user
  then sends EURC on Base to it (no ETH needed). At a terminal the same is `erpc wallet create
  [--vault <id or name>]` (`--no-ai` keeps erpc ai from asking to pay from it), and `erpc
  wallet show` shows the address. A wallet the user already has elsewhere can be pointed at
  instead: `erpc config set credit_wallet op://<vault-id>/<item-id>/<field>`, `erpc config set
  credit_wallet_address 0x…`, and `erpc config set credit_wallet_ai on`.
  Never ask for, show or handle a private key.
- The result says whether the credit was granted (`done`); a refusal names why (no card
  authorisation, an address or country user-api will not invoice, not enough EURC). The user
  can also buy credit by card.

## Getting data from a chain (no server of their own)

- Shared RPC (`plan_prices` family `erpc_plan`): Solana RPC over HTTP and WebSocket in many
  regions; Ethereum and Avalanche too. Plans free, developer, business and pro, each a monthly
  allowance of RPC credits (`rpc_usage` shows what is used). Calls carry the account's API
  key. https://erpc.global/en/rpc/
- Unlimited RPC (`unlimited_rpc`): an endpoint of their own on a dedicated VPS, HTTP/WS without TLS
  for speed, no credit allowance, reached from IPs they whitelist. Standard and Pro.
- Dedicated RPC (`dedicated_rpc`): a Solana RPC node on its own bare metal, run by ERPC.
- Geyser gRPC, shared (`grpc`): pushed streams of accounts, transactions, slots and blocks, from
  a whitelisted IP. Standard: 10 streams per IP; Premium: 50. https://erpc.global/en/grpc/
- Geyser gRPC, dedicated (`dedicated_grpc`): Geyser on a bare metal server of their own. By the
  hour it is the family `geyser-grpc`: its start takes `whitelistIp`, the one public IPv4 address
  allowed to reach it at first, which is the address of the user's own machine or server: ask for
  it, never guess it. The server is already running, so it is ready within minutes: `my_services`
  shows its status, and it is charged once that is `active`. Its endpoint and more allowed
  addresses are in the dashboard (`open_dashboard`).
- Shreds (`shreds`): Solana shreds, before a block is assembled, a step ahead of gRPC; shared,
  from a whitelisted IP. Direct / dedicated shreds run on a VPS or bare metal of their own. Epic
  Shreds Direct is closed to new orders. https://erpc.global/en/shreds/
- Bundles (`bundle`): an RPC plan with shared shreds and gRPC together. By the hour it starts
  without an IP address; the user then registers one for its gRPC and one for its Shreds in the
  dashboard (`open_dashboard`).
- SWQoS: a stake-backed connection that gives transactions priority bandwidth.
  https://erpc.global/en/staked-connection/
- Enterprise and custom needs: https://erpc.global/en/enterprise/

## Servers

- VPS (`server_catalog` kind `vps`): EPYC, 1 to 8 vCPU, for bots, gateways and monitoring.
- Super VPS (`super_vps`): 5.7 GHz cores, 4 to 16, for latency-sensitive bots.
- Premium VPS (`premium_vps`): 5.7 GHz Ryzen on the same network as the Solana shreds sources.
- Bare metal (`bare_metal`), by type: APP for apps, bots and testnet validators; MV for Solana
  mainnet validators; RPC for Solana RPC nodes; UT for 48 cores and more; LG for large.
- A year paid at once is 12 times the monthly price, less 30 percent.
- Recommend only what `server_stock` shows free in the region asked for; when there is none, say
  so and name the regions that have it.
- What a node needs (CPU, RAM, disk) is in the skill for that chain and role: read it, then
  compare with the specs `server_catalog` gives, RAM and disk above all, and say plainly when no
  product meets them. A VPS is never enough for a Solana mainnet validator or RPC node.

## Common requests

- "I want to run a bot on a server", a trading bot, "deploy my app": that is `erpc worker`, in
  the skill `erpc-worker`: it makes the app, buys the VPS and the lines it needs, and runs it.
- "I want an RPC node." Ask which they mean, or answer both: RPC access for an app or bot needs
  no node (shared RPC, or Unlimited / Dedicated RPC for more), with gRPC or shreds when they need
  data streamed or sooner; running their own node needs bare metal RPC, from `server_stock`
  (skill `solana-rpc-mainnet`).
- "I want a VPS." Ask what it is for and where; show the tier that fits and its stock there.
- "I want to run a validator." Testnet first is the usual path. Check `server_stock` for bare
  metal APP (testnet) or MV (mainnet) in the region they want; then the skill for that chain and
  network.
- "What do I have?" `my_services`. Passwords and API keys are secrets: never ask for them or
  repeat them.
