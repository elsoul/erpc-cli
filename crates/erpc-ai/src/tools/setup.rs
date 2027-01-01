// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::Tool;

pub(super) const TOOLS: &[Tool] = &[
    Tool {
        name: "run_command",
        description: "Runs a command on the user's own computer, where erpc runs (not on a \
                      server), and returns its exit code and output. Use it to look for \
                      yourself instead of asking the user to run something and paste the \
                      output. Give argv, the program and each argument as its own item, with \
                      no shell; or shell, a script for sh -c (cmd /C on Windows), when pipes, \
                      &&, redirection or globs are really needed. A script always asks, \
                      unless the user allowed that exact script or every command. \
                      Commands that only look run at once: uname, hostname, whoami, id, \
                      uptime, nproc, arch, free, df, du, lscpu, lsblk, ls, pwd, which, date, \
                      sysctl (reading), sw_vers, vm_stat, lsb_release, timedatectl, \
                      hostnamectl, ip (show, list, get), ss, systemctl (status, is-active, \
                      is-enabled, is-failed, list-units, list-unit-files, list-timers), \
                      journalctl (not -f), docker (ps, images, version, info, logs without \
                      -f, stats --no-stream), solana reads (balance, epoch-info, validators, \
                      ...) against its configured RPC or -u m, t or d, cat of \
                      /etc/os-release and /proc/cpuinfo, meminfo or loadavg, curl -q \
                      ifconfig.me or curl -q api.ipify.org (-q first), and --version of \
                      git, docker, solana, agave-validator and jq. Options outside the usual \
                      reading ones make a command ask. Anything else is shown to the person word for word and runs only \
                      on their yes; they may allow that exact command, or every command \
                      (scripts too), for the rest of the session. Standard input is empty, so nothing interactive works \
                      (sudo asking for a password, editors); a command is stopped after 30 \
                      seconds, or 5 minutes once agreed; erpc worker deploy, erpc worker \
                      build, erpc worker run --check and a node's deploy (erpc validator deploy, \
                      erpc rpc deploy) get 90 minutes when given as argv, since a build and a \
                      new server take longer: run those as they are, never in the background \
                      and never inside a script, where they keep 5 minutes. Never use it to \
                      print secrets: key \
                      files, .env files, env, shell history.",
    },
    Tool {
        name: "remember",
        description: "Saves one short fact about the user for later conversations: their hosts \
                      and node names, chains and networks, plans, preferences, decisions. Save \
                      what will still matter next time, not one-off details; save it when you \
                      learn it or the user asks you to remember. Never save secrets (passwords, \
                      keys, tokens, seed phrases); they are refused.",
    },
    Tool {
        name: "forget",
        description: "Drops a remembered fact, by its number: when the user asks you to forget \
                      it, or it is no longer true.",
    },
    Tool {
        name: "secure_vps",
        description: "Logs in to the user's running VPS for them, once, with the password ERPC \
                      set (erpc reads it; you never see it), puts the user's own SSH key in \
                      place and turns password logins off for good, after the person says yes. \
                      Use it right after a VPS is ready, or when the user asks how to log in. \
                      Never give or ask for a password.",
    },
    Tool {
        name: "restrict_ssh",
        description: "Allows SSH to a VPS made key-only by secure_vps from the user's own \
                      address only (erpc reads it from the connection; extraAddresses adds \
                      others they name), after the person says yes; undone by itself if erpc \
                      cannot get back in. open: true takes it away. Recommend it after \
                      secure_vps; call it only when the user agrees or asks.",
    },
    Tool {
        name: "wait_until_ready",
        description: "Waits for a VPS (up to five minutes) or a GPU (up to ten) just started to \
                      be ready, reading its state every 15 seconds; the result says whether it \
                      is ready (with its IP and login user) or what went wrong. Call it right \
                      after start_hourly_product starts a VPS with provisioningPending or a \
                      GPU, having told the user in a sentence that you are waiting. The \
                      password is never given.",
    },
    Tool {
        name: "ask_choice",
        description: "Asks the person a question they answer by picking from options (up and \
                      down, then Enter; several with Space when multiSelect), instead of typing. \
                      Use it whenever you need the user to choose or decide: a plan, a region, \
                      an amount, which of several, whether to go on. The result is the labels \
                      picked; carry on from them. Do not also ask in text. A tool that changes \
                      the account asks its own yes or no, so do not ask for a go-ahead before \
                      calling one.",
    },
    Tool {
        name: "read_skill",
        description: "The text of one of the skills listed in the system prompt: what erpc and \
                      ERPC offer on that subject and how to answer about it. Read the one that \
                      fits before answering about a chain, a node, ERPC's services or signing in.",
    },
    Tool {
        name: "credit_balance",
        description: concat!(
            "The signed-in account's ERPC Credit balance, what is drawing on it (hourly resources, \
             monthly plans paid in Credits), the burn rate, how many hours it lasts \
             (timeToZeroHours), the alert level, and the forecast of upcoming charges.",
            credits!()
        ),
    },
    Tool {
        name: "credit_history",
        description: concat!(
            "Credits added and spent by the signed-in account, by month, for the last three months.",
            credits!()
        ),
    },
    Tool {
        name: "card_subscriptions",
        description: "The signed-in account's subscriptions paid by card (Stripe): status, price, \
                      interval and renewal. Plans paid in ERPC Credits are in credit_balance, not here.",
    },
    Tool {
        name: "open_dashboard",
        description: "Opens the ERPC dashboard's home in the user's browser and returns its \
                      address. Monthly and yearly card subscriptions are bought there: the user \
                      picks the product, monthly or yearly, and pays by card, and the \
                      subscription starts when the payment is done; erpc cannot buy one itself. \
                      Call it when the user wants a monthly or yearly plan or a payment link for \
                      one. When opened is false, give the user the url to open.",
    },
    Tool {
        name: "rpc_usage",
        description: "The signed-in account's ERPC RPC usage this month (UTC), across all its API \
                      keys: total calls and RPC credits, and the methods that used the most RPC \
                      credits, by chain. RPC credits are the units the RPC plan's allowance is \
                      counted in; they are not ERPC Credits and not money, so never convert them \
                      to euros. A method's credits can differ from count times creditCost, which \
                      is today's rate.",
    },
    Tool {
        name: "ai_usage",
        description: "The signed-in account's ERPC AI plan: the plan, tokens left and the allowance, \
                      bonus and token packs, when the allowance resets, and whether AI use is \
                      suspended.",
    },
    Tool {
        name: "x_search",
        description: "Searches live public X posts and threads for recent announcements, network \
                      incidents, client releases or community discussion, returning a grounded \
                      summary, post citations (url, postId, handle) and the ERPC AI tokens \
                      charged. Requires a paid ERPC AI plan or a purchased ERPC AI token pack, \
                      and spends ERPC AI tokens based on the search's upstream cost. Call it \
                      when fresh public information from X helps answer the user's question. \
                      Optional filters narrow by X handles (allowed_x_handles or \
                      excluded_x_handles, never both) and UTC date range (from_date, to_date in \
                      YYYY-MM-DD). Never put secrets, API keys, tokens or private account data \
                      in query.",
    },
    Tool {
        name: "x_list_accounts",
        description: "Lists the X accounts linked to the signed-in ERPC account (user-api sets the limit and returns it as maxAccounts): each \
                      account's @username, displayName, accountRef (acct_…), granted scopes, \
                      whether it is the default for X reads, and its tokenStatus. Call it before \
                      an X write action so you know which linked @username or acct_… to pass.",
    },
    Tool {
        name: "x_link_account",
        description: "Links an X account to the signed-in ERPC account using OAuth 2.0 + PKCE \
                      after the person approves at the terminal: opens the user's browser to X \
                      and completes the callback over local loopback without exposing tokens or \
                      authorization codes to the conversation. Grants read of the posts and \
                      profiles the account can see (its own protected posts included, other \
                      people's protected posts left out by user-api), post/like/repost write and follow/unfollow scopes, kept until the account \
                      is unlinked (offline access; never direct messages).",
    },
    Tool {
        name: "x_set_default_account",
        description: "Sets which linked X account (@username or acct_… from x_list_accounts) is \
                      used by default when x_get_post, x_get_posts, x_get_user_posts or \
                      x_get_user is called without an explicit account, after the person says yes.",
    },
    Tool {
        name: "x_unlink_account",
        description: "Unlinks a linked X account (@username or acct_… from x_list_accounts) after \
                      the person says yes: user-api deletes its stored OAuth tokens and asks X \
                      to revoke them.",
    },
    Tool {
        name: "x_get_post",
        description: "Fetches one X post by numeric post_id using a linked X account (defaults to \
                      the default linked account when account is omitted), spending 1,875 ERPC AI \
                      tokens when found (0 if not found; another account's protected post \
                      reads as not found). Requires a paid ERPC AI plan or a purchased ERPC AI \
                      token pack.",
    },
    Tool {
        name: "x_get_posts",
        description: "Fetches 1 to 20 X posts by numeric post_ids in one batch using a linked X \
                      account, spending 1,875 ERPC AI tokens per post returned. Other \
                      accounts' protected posts are left out and not charged.",
    },
    Tool {
        name: "x_get_user_posts",
        description: "Fetches recent X posts from a timeline (5 to 25 posts, default 10): omit \
                      both username and user_id to read the linked account's own timeline (375 \
                      ERPC AI tokens per post returned), or pass username or user_id to read \
                      another user's timeline (1,875 tokens per post returned, plus 3,750 \
                      tokens when resolving @username). Another account's protected timeline is \
                      refused (x_protected_account), and other accounts' protected posts are \
                      left out of a public timeline. Pass next_cursor from nextCursor to page.",
    },
    Tool {
        name: "x_get_user",
        description: "Fetches one X user profile by @username or numeric user_id using a linked X \
                      account, spending 3,750 ERPC AI tokens when found.",
    },
    Tool {
        name: "x_create_post",
        description: "Publishes a new X post, reply (reply_to_post_id) or quote post \
                      (quote_post_id) from the explicitly named linked X account (`account` is \
                      mandatory). erpc shows the person the @username, post text and estimated \
                      token cost (5,625 ERPC AI tokens for plain text, or 75,000 ERPC AI tokens \
                      when the post contains any URL or bare domain) and publishes only on their \
                      yes. Never include secrets, keys or tokens in text. \
                      If erpc says the outcome is unknown, ask the person to check X before \
                      calling it again.",
    },
    Tool {
        name: "x_delete_post",
        description: "Deletes an X post (post_id) owned by the explicitly named linked X account \
                      (`account` is mandatory), spending 3,750 ERPC AI tokens, only after the \
                      person says yes. If erpc says the outcome is unknown, ask the person to \
                      check X before calling it again.",
    },
    Tool {
        name: "x_like_post",
        description: "Likes an X post (post_id) from the explicitly named linked X account \
                      (`account` is mandatory), spending 3,750 ERPC AI tokens, only after the \
                      person says yes. If erpc says the outcome is unknown, ask the person to \
                      check X before calling it again.",
    },
    Tool {
        name: "x_unlike_post",
        description: "Removes a like on an X post (post_id) from the explicitly named linked X \
                      account (`account` is mandatory), spending 3,750 ERPC AI tokens, only after \
                      the person says yes. If erpc says the outcome is unknown, ask the person to \
                      check X before calling it again.",
    },
    Tool {
        name: "x_repost_post",
        description: "Reposts an X post (post_id) from the explicitly named linked X account \
                      (`account` is mandatory), spending 3,750 ERPC AI tokens, only after the \
                      person says yes. If erpc says the outcome is unknown, ask the person to \
                      check X before calling it again.",
    },
    Tool {
        name: "x_unrepost_post",
        description: "Removes a repost on an X post (post_id) from the explicitly named linked X \
                      account (`account` is mandatory), spending 3,750 ERPC AI tokens, only after \
                      the person says yes. If erpc says the outcome is unknown, ask the person to \
                      check X before calling it again.",
    },
    Tool {
        name: "my_services",
        description: "Every service the signed-in account runs, by kind: VPS, bare metal, GPU \
                      (gpu: one being set up, running or stopping, with what it has cost and \
                      may cost, when it ends by itself and where it is logged in to), Unlimited \
                      RPC, dedicated RPC, shared and dedicated Geyser gRPC, shared and dedicated \
                      shreds, Epic Shreds Direct, UDP Forwarding Standard and Premium \
                      (udp_forwarding, udp_forwarding_premium). Product, plan, region, status and \
                      dates; for a shared gRPC or shreds slot, any penalty; for a VPS its address \
                      and login user; for a UDP Forwarding line its id, where it sends to \
                      (destination) and the addresses it sends from (sourceIp, sourceIps). No \
                      passwords or keys: those are in the dashboard. A list user-api would not \
                      give erpc is in refused, in user-api's words: signing in again does not \
                      change that.",
    },
    Tool {
        name: "server_catalog",
        description: "The servers ERPC rents, of one kind, with monthly prices in euros and specs \
                      (CPU, RAM, disk, network). vps: shared EPYC VPS. super_vps: 5.7 GHz cores. \
                      premium_vps: 5.7 GHz Ryzen on the network of the Solana shreds sources. \
                      bare_metal: dedicated machines, by bare_metal_type (MV for Solana mainnet \
                      validators, RPC for Solana RPC nodes).",
    },
    Tool {
        name: "server_stock",
        description: "Servers of one kind free to rent now, counted by region and spec. Use it \
                      before recommending a region or a machine: a product with none in stock in \
                      a region cannot be had there now.",
    },
    Tool {
        name: "plan_prices",
        description: "Names and prices of the plans of one family, in euros per month and per \
                      year: erpc_plan (shared RPC), unlimited_rpc, dedicated_rpc, grpc (shared \
                      Geyser gRPC), dedicated_grpc, shreds, bundle, storage, slv_ai_plan, and the \
                      server families vps and bare_metal.",
    },
    Tool {
        name: "service_health",
        description: "How each region has answered rpc, grpc or shreds probes over the last 30 \
                      days: success rate, average latency, and its status now. For choosing a \
                      region, or when the user asks whether a service is up.",
    },
    Tool {
        name: "hourly_catalog",
        description: concat!(
            "What can be started hourly from ERPC Credit, by family, with each product's price              per hour in euros and the fields its start takes. Given a family, its products'              names too. Read it before proposing a start. The family gpu is ERPC GPU: NVIDIA GPU machines for training and fine-tuning models, each plan a GPU in a region, spot or on_demand.",
            credits!()
        ),
    },
    Tool {
        name: "start_hourly_product",
        description: "Starts an hourly product for the signed-in account, paid from ERPC Credit \
                      until it is ended. erpc shows the person the product, its price per hour \
                      and how long the credit lasts, and starts it only if they say yes; the \
                      result says whether user-api started it, why not (no card \
                      authorisation, not enough credit, no stock), or that this is not known \
                      and what to do then. Call it only when the user \
                      asked for this product; say what it costs first. A gpu runs for the \
                      minutes given and ends by itself, and erpc shows the person that time, \
                      the most it may cost and that its disk is deleted when it ends.",
    },
    Tool {
        name: "extend_gpu",
        description: "Adds minutes to the time a GPU of the signed-in account runs before it \
                      ends by itself (userGpuInstanceId from my_services), while it is being \
                      set up or running. erpc shows the person the GPU, the price per hour, \
                      when it ends now and its budget, and asks; only a yes adds the time. \
                      user-api may add less than asked (clampedAdditionalMinutes) and refuses \
                      what its budget does not cover (GPU_BUDGET_CAP_EXCEEDED, with the budget \
                      it takes): tell the user that amount and, if they agree, call it again \
                      with maxBudgetEurCents. Call it only when the user asked for more time.",
    },
    Tool {
        name: "point_udp_line",
        description: "Points one of the signed-in account's UDP Forwarding lines (from \
                      my_services) at a server: the public IPv4 address and UDP port the \
                      leader's raw shreds are sent to, and the region they are sent from. erpc \
                      shows the person the line, where it will send and what it is charged, and \
                      points it only if they say yes. The account bills a UDP Forwarding line, \
                      Standard or Premium, by the hour from its purchase, pointed or not: \
                      pointing it changes where it sends, not what it costs. It changes no \
                      firewall: the server has to let in, on that UDP port, the \
                      addresses the line sends from. For an app deployed with erpc worker, \
                      `erpc worker deploy --udp` points the line and opens the server's firewall \
                      in one step: suggest that instead. Call it only when the user asked to \
                      point this line there.",
    },
    Tool {
        name: "end_hourly_product",
        description: "Ends one of the signed-in account's hourly products (from credit_balance's \
                      hourlyResources): it stops and stops being charged, and cannot be undone. \
                      erpc shows the person which product and asks; only a yes ends it. Call it \
                      only when the user asked to end this product.",
    },
    Tool {
        name: "top_up_credit",
        description: "Buys ERPC Credit with EURC on Base from the wallet the user set up for \
                      top-ups (ERPC pays the gas). erpc asks user-api for a quote (VAT added), \
                      shows the person the credits, the EURC total, their wallet and ERPC's \
                      treasury, and signs and sends only on their yes; the result says whether \
                      the credit was granted. Only `paid: false` means nothing was paid. A \
                      result with state `unknown`, `submitted`, `relayed`, `ready` or `stuck` \
                      means the signed transfer may have been or may still be taken: never call \
                      this again for the same purchase until my_account shows the balance or \
                      the person has checked. Call it only when the user asked to buy credit, \
                      with the amount they named.",
    },
    Tool {
        name: "create_credit_wallet",
        description: "Sets up the user's one Base wallet for buying ERPC Credit in EURC: the \
                      one configured stays; else the ERPC wallet already in 1Password (made \
                      before, on any machine) is used; only when there is none is a new one \
                      made, its key kept only in 1Password. Each step asks the person first; \
                      the result is the address to send EURC to. Call it whenever the user \
                      wants to buy credit in EURC and no wallet is set up; never ask for or \
                      handle a private key.",
    },
];
