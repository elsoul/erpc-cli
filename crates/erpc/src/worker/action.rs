// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use clap::Subcommand;
use erpc_worker::manifest::Chain;

use super::action_slot::parse_chain;
use super::deploy_args::DeployArgs;
use super::sub_actions::{
    BackupAction, FirewallAction, KeyAction, MovePlace, SealAction, SecretAction, ServerAction,
};
use super::{App, AppFlag, Dir};

/// What `erpc worker` does.
#[derive(Subcommand, Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "parsed once per run and boxed at the top (Command::Worker); deploy's flags are what make it large"
)]
pub(crate) enum Action {
    /// Make a new app from a template, with its erpc.toml.
    Init {
        /// The chain the app is for.
        #[arg(long, value_parser = parse_chain, default_value = "solana")]
        chain: Chain,
        /// What to make, without asking: helloworld, hft or pumpfun-bot, or a
        /// template id such as pumpfun (default: pick with the arrow keys; in
        /// a script, helloworld).
        #[arg(long, short = 't')]
        template: Option<String>,
        /// The app's name, and its directory's (default: the choice's own,
        /// such as hello-world). When that directory is taken, the default
        /// gets -2, -3… at a terminal; with --yes, --json or no terminal,
        /// init stops and writes nothing.
        #[arg(long, short = 'n')]
        name: Option<String>,
        /// Where to make the app's directory (default: the current directory).
        #[arg(long, value_name = "DIR")]
        into: Option<PathBuf>,
        /// Do not make it a git repository.
        #[arg(long)]
        no_git: bool,
        /// Make it without asking anything.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Take an app you already have into erpc worker: write its erpc.toml
    /// from what its directory holds, without changing its code.
    Import {
        /// The app's directory (default: the current directory).
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,
        /// The app's name (default: the package's, or the binary's).
        #[arg(long, short = 'n')]
        name: Option<String>,
        /// A Linux binary already built, by any toolchain, to ship as it is:
        /// its path inside the app (default: build the Cargo package there).
        #[arg(long, value_name = "PATH", conflicts_with = "bin")]
        binary: Option<String>,
        /// The binary cargo builds, when the package has several.
        #[arg(long, value_name = "NAME")]
        bin: Option<String>,
        /// The TCP port the app listens on (default: the one its .env files
        /// or its Dockerfile name).
        #[arg(long, value_name = "PORT")]
        port: Option<u16>,
        /// A path that answers 2xx once the app is ready, such as /healthz.
        #[arg(long, value_name = "PATH")]
        health: Option<String>,
        /// The chain the app is for.
        #[arg(long, value_parser = parse_chain, default_value = "solana")]
        chain: Chain,
    },
    /// Check erpc.toml and say what it describes, without changing anything.
    Check {
        #[command(flatten)]
        dir: Dir,
        /// Also require this environment to be there: an `[env.<NAME>]` table in erpc.toml, one server the app is deployed to (`deploy --env <NAME>` makes it).
        #[arg(long, short = 'e', value_name = "NAME")]
        env: Option<String>,
    },
    /// The trading key: kept in 1Password, the keychain or erpc's encrypted keystore, never in a file unencrypted.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Secret settings: kept in 1Password, the keychain or erpc's encrypted keystore, named in erpc.toml.
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
    /// This machine's sealing key in the ERPC account, which the app's secrets kept there are to be sealed to.
    Seal {
        #[command(subcommand)]
        action: SealAction,
    },
    /// The ERPC Workers of an environment kept in the ERPC account.
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },
    /// Build the app for this machine and run it here, with its key on a pipe.
    Run {
        #[command(flatten)]
        dir: Dir,
        /// Start it, wait until it is healthy, stop it, and say how it went.
        #[arg(long)]
        check: bool,
        /// Give the app a gRPC line that lets in this machine (--ip) as
        /// `GRPC_ENDPOINT`: one of the account's that lets it in already,
        /// else a new hourly one (its price is shown first).
        #[arg(long, requires = "ip")]
        grpc: bool,
        /// The hourly plan of a new gRPC line, by product id (default: the cheapest).
        #[arg(long, value_name = "PRODUCT_ID", requires = "grpc")]
        grpc_plan: Option<String>,
        /// Give the app a Shreds line that lets in this machine (--ip) as
        /// `SHREDS_ENDPOINT`: one of the account's that lets it in already,
        /// else a new hourly one (its price is shown first).
        #[arg(long, requires = "ip")]
        shreds: bool,
        /// The hourly plan of a new Shreds line, by product id (default: the cheapest).
        #[arg(long, value_name = "PRODUCT_ID", requires = "shreds")]
        shreds_plan: Option<String>,
        /// This machine's public IPv4 address, the one the lines let in
        /// (`curl -4 https://api.ipify.org` shows it).
        #[arg(long, value_name = "IPV4")]
        ip: Option<std::net::Ipv4Addr>,
        /// Keep the lines when the run ends, still charged by the hour; the
        /// next run with the same --ip takes them up (default: they are ended).
        #[arg(long)]
        keep_lines: bool,
    },
    /// Build the app for the servers it deploys to, without deploying.
    Build {
        #[command(flatten)]
        dir: Dir,
    },
    /// Deploy the app to an environment's server: build, upload, firewall, start.
    Deploy(DeployArgs),
    /// Time RPC calls from an environment's server: ERPC's shared RPC, its
    /// Unlimited RPC, and any other, side by side.
    Bench {
        #[command(flatten)]
        app: App,
        /// The JSON-RPC method: getSlot, getBlockHeight, getLatestBlockhash or getHealth.
        #[arg(long, default_value = "getSlot")]
        method: String,
        /// Calls per endpoint, counted after two warm-up calls.
        #[arg(long, default_value_t = 100, value_name = "N")]
        rounds: u32,
        /// A pause between rounds, in milliseconds, for an RPC whose plan
        /// limits calls per second (a shared RPC plan, a free tier).
        #[arg(long, default_value_t = 0, value_name = "MS")]
        interval: u32,
        /// Another endpoint to compare, such as an RPC from another
        /// provider: NAME=URL, NAME=op://…, NAME=keychain:… or NAME=keystore:… (where the URL
        /// is kept, so a key in it stays out of shell history), or NAME=-
        /// to type it unseen. Only its scheme, host and port are shown.
        #[arg(long = "url", value_name = "NAME=URL")]
        urls: Vec<String>,
        /// Leave out ERPC's shared RPC.
        #[arg(long)]
        no_shared: bool,
    },
    /// Show whether the app runs on an environment's server, and which release.
    Status {
        #[command(flatten)]
        app: App,
    },
    /// Show the app's log on an environment's server.
    Logs {
        #[command(flatten)]
        app: App,
        /// Keep showing new lines as they come.
        #[arg(long, short = 'f')]
        follow: bool,
        /// How many recent lines to show.
        #[arg(long, short = 'n', default_value_t = 100)]
        lines: u32,
        /// Show the WAF's log instead: each request it refused, and when it started and stopped.
        #[arg(long)]
        waf: bool,
    },
    /// One request to the app's API on its server, over SSH; the app's
    /// `API_TOKEN`, when it has one, is read here and never shown; prints the
    /// answer.
    Api {
        /// The path, such as /api/trade/status.
        path: String,
        #[command(flatten)]
        app: AppFlag,
        /// GET, POST, PUT or DELETE.
        #[arg(long, short = 'X', default_value = "GET", value_name = "METHOD")]
        method: String,
        /// A JSON body to send.
        #[arg(long, short = 'd', value_name = "JSON")]
        data: Option<String>,
    },
    /// The app's trades on its server: the history, or the profit per trade.
    Trades {
        #[command(flatten)]
        app: App,
        /// The profit per buy→sell pair instead of the history.
        #[arg(long)]
        profit: bool,
    },
    /// Start the app on an environment's server, sending its key if needed.
    Start {
        #[command(flatten)]
        app: App,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Stop the app on an environment's server.
    Stop {
        #[command(flatten)]
        app: App,
        /// Also drop the key from the server's memory; `start` sends it again.
        #[arg(long)]
        lock: bool,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Restart the app on an environment's server.
    Restart {
        #[command(flatten)]
        app: App,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Go back to the previous release, or to the one named.
    Rollback {
        #[command(flatten)]
        app: App,
        /// The release to go back to, as `releases` names it.
        #[arg(long, value_name = "RELEASE")]
        to: Option<String>,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// List the releases an environment's server keeps.
    Releases {
        #[command(flatten)]
        app: App,
    },
    /// Who may reach an environment's server.
    Firewall {
        #[command(subcommand)]
        action: FirewallAction,
    },
    /// Back the app's state up from its server to ERPC Global Storage.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Remove the app from an environment's server.
    Delete {
        #[command(flatten)]
        app: App,
        /// Also end the hourly ERPC Worker it runs on.
        #[arg(long)]
        release_server: bool,
        /// Do not reach the server: the worker no longer runs there (the
        /// server is gone, say), and the record goes without it. An hourly
        /// server never reached goes only once the account you are signed
        /// in to no longer has it, on your yes at a terminal.
        #[arg(long)]
        forget: bool,
        /// Take a data line off the record without ending it, by its id:
        /// one ended outside erpc. Repeatable.
        #[arg(long, value_name = "LINE_ID")]
        forget_line: Vec<String>,
        /// Go ahead without asking: with `--release-server`, the app's hourly
        /// lines and its hourly server are ended too, and each is said (a server
        /// never reached, or one passed with `--forget`, that is not on the
        /// account signed in to is still asked about, at a terminal); the
        /// app's last environment kept in the ERPC account takes the app's
        /// record there with it, and the settings and secrets the account
        /// keeps for the app, which is said too.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Move an environment's server facts from erpc.toml into the ERPC account: its server and lines are taken in there, and erpc.toml keeps only `account = true`. One way: the account does not give the product ids back. Some commands do not work on a moved environment yet; the move says which before it starts.
    Move {
        #[command(flatten)]
        app: App,
        /// Where to: the ERPC account.
        #[arg(long, value_name = "PLACE")]
        to: MovePlace,
        /// Go ahead without asking: a change in the server's price by the hour once
        /// taken in is said on stderr instead; one the ERPC account makes meanwhile
        /// stops the move.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// List the apps on this machine and where each is deployed.
    List {
        /// First take the apps whose erpc.toml is gone off the list. Their
        /// directories and servers are not touched.
        #[arg(long)]
        prune: bool,
    },
}
