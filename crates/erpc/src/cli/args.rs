// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Command-line syntax (`clap` definitions) for `erpc`.

use clap::{Parser, Subcommand, ValueEnum};
use erpc_auth::store::StoreKind;

use super::parse::on_or_off;
use crate::{account, ai, federation, gpu, rpc, runner, storage, worker};

#[derive(Parser)]
#[command(
    name = "erpc",
    version,
    about = "ERPC command line for node operators and ERPC account holders",
    long_about = None,
    propagate_version = true
)]
pub(crate) struct Cli {
    /// Emit machine-readable JSON instead of human-readable text.
    #[arg(long, global = true, env = "ERPC_JSON", value_parser = on_or_off)]
    pub(crate) json: bool,

    /// The language erpc speaks: en, ja, zh or ru (default: the `locale`
    /// setting, else the system's).
    #[arg(long, global = true, value_name = "CODE", value_parser = ["en", "ja", "zh", "ru"])]
    pub(crate) lang: Option<String>,

    /// Without a command, erpc opens the AI console.
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

/// Which credential store to use, when the operator wants to choose.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum StoreChoice {
    /// 1Password through the desktop application.
    #[value(name = "1password-desktop", alias = "1password", alias = "op")]
    OnePasswordDesktop,
    /// 1Password through a service account token.
    #[value(name = "1password-service-account")]
    OnePasswordServiceAccount,
    /// The operating system keychain.
    Keychain,
    /// A file on disk. Leaves a secret on this machine.
    File,
}

impl From<ConfigAction> for account::commands::ConfigRequest {
    fn from(action: ConfigAction) -> Self {
        match action {
            ConfigAction::Get { key } => Self::Get(key),
            ConfigAction::Set { key, value } => Self::Set(key, value),
            ConfigAction::Path => Self::Path,
            ConfigAction::Init => Self::Init,
        }
    }
}

impl From<StoreChoice> for StoreKind {
    fn from(choice: StoreChoice) -> Self {
        match choice {
            StoreChoice::OnePasswordDesktop => Self::OnePasswordDesktop,
            StoreChoice::OnePasswordServiceAccount => Self::OnePasswordServiceAccount,
            StoreChoice::Keychain => Self::OsKeychain,
            StoreChoice::File => Self::File,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Show version, build and workspace component information.
    Version,
    /// Sign in to your ERPC account.
    Login {
        /// Keep the session in this store, without asking. Without it,
        /// erpc asks at a terminal and otherwise uses the keychain.
        #[arg(long, value_enum)]
        store: Option<StoreChoice>,
        /// The 1Password vault id to keep the session in, without asking.
        #[arg(long, value_name = "VAULT_ID")]
        vault: Option<String>,
        /// Print the URL and code instead of opening a browser.
        #[arg(long)]
        no_browser: bool,
    },
    /// Sign out and remove the stored session.
    Logout {
        /// Remove the session from this store instead of the one `erpc login` chose.
        #[arg(long, value_enum)]
        store: Option<StoreChoice>,
    },
    /// Report what this machine is doing with your session.
    Doctor {
        /// Report on this store instead of the one `erpc login` chose.
        #[arg(long, value_enum)]
        store: Option<StoreChoice>,
    },
    /// Validator operations and availability; select the chain with --chain.
    #[command(visible_alias = "v", disable_help_flag = true)]
    Validator {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Send JSON-RPC requests or manage RPC nodes with --chain.
    // `help` goes to the node tree too, as it does for validator and node.
    #[command(
        visible_alias = "r",
        disable_help_flag = true,
        disable_help_subcommand = true
    )]
    Rpc {
        #[command(subcommand)]
        action: Option<RpcAction>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage local RPC subscriptions and deliver events to an HTTP callback.
    Webhook {
        #[command(subcommand)]
        action: rpc::webhook::Action,
    },
    /// Generate a shell completion script on stdout.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Node commands (Avalanche and Sui RPC compatibility aliases).
    #[command(visible_alias = "n", disable_help_flag = true)]
    Node {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Apps you run on your own server: make one from a template, run it here, deploy it.
    #[command(visible_alias = "w")]
    Worker {
        // Boxed: deploy's flags make it the largest command by far.
        #[command(subcommand)]
        action: Box<worker::Action>,
    },
    /// Talk to the ERPC assistant. Without -m, a conversation.
    Ai {
        /// Ask one question and print the answer.
        #[arg(short = 'm', long)]
        message: Option<String>,
        /// Continue the most recent conversation: in the console, or with
        /// `-m` or a question piped in, which is then saved to it.
        #[arg(short = 'c', long = "continue")]
        continue_last: bool,
        /// Put every turn on one model size: small, medium, large or
        /// xlarge, the most capable, which uses tokens at 3x. Without it,
        /// each turn's words decide.
        #[arg(long, value_name = "SIZE", value_parser = |text: &str| text.parse::<erpc_api::ai::Size>())]
        model: Option<erpc_api::ai::Size>,
        #[cfg(feature = "security-check-pilot")]
        #[command(flatten)]
        security: crate::node::server_security::Args,
    },
    /// Continue a saved conversation. Without an id, pick one from a list.
    Resume {
        /// The conversation's id, as printed when the console closes.
        id: Option<String>,
    },
    /// Open the ERPC dashboard's sign-up page.
    Signup {
        /// Print the URL instead of opening a browser.
        #[arg(long)]
        no_browser: bool,
    },
    /// The assistant's skills: list them, or write them to this machine.
    Skills {
        #[command(subcommand)]
        action: SkillsAction,
    },
    /// What erpc ai remembers about you between conversations.
    Memory {
        #[command(subcommand)]
        action: MemoryAction,
    },
    /// The Base wallet that buys ERPC Credit in EURC, kept in 1Password.
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// ERPC Global Storage: usage, files, access keys and the plan.
    #[command(visible_alias = "st")]
    Storage {
        #[command(subcommand)]
        action: storage::Action,
    },
    /// Back this machine up to ERPC Global Storage with restic, encrypted.
    Backup {
        #[command(subcommand)]
        action: storage::backup::Action,
    },
    /// NVIDIA GPUs rented by the hour from ERPC Credit.
    Gpu {
        #[command(subcommand)]
        action: gpu::Action,
    },
    /// Ephemeral GitHub Actions runners billed by the minute from ERPC Credit.
    Runner {
        #[command(subcommand)]
        action: runner::Action,
    },
    /// Rules that let a GitHub Actions workflow exchange its identity token
    /// for a short-lived ERPC credential.
    Federation {
        #[command(subcommand)]
        action: federation::Action,
    },
    /// Read and write ~/.erpc/config.toml (public settings only).
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Show who the stored session belongs to.
    Whoami {
        /// Look in this store instead of the one `erpc login` chose.
        #[arg(long, value_enum)]
        store: Option<StoreChoice>,
    },
}

#[derive(Subcommand)]
pub(crate) enum RpcAction {
    /// Send one JSON-RPC request to a shared, custom or x402 endpoint.
    #[command(arg(rpc_help_arg()))]
    Call(rpc::call::Call),
    /// List the networks with ERPC shared and x402 RPC.
    #[command(arg(rpc_help_arg()))]
    ListNetworks,
}

// The parent rpc command passes help through to its dynamic node tree.
fn rpc_help_arg() -> clap::Arg {
    clap::Arg::new("help")
        .long("help")
        .short('h')
        .action(clap::ArgAction::Help)
        .help("Print help")
}

/// What `erpc wallet` does.
#[derive(Subcommand)]
pub(crate) enum WalletAction {
    /// Set up your one Base wallet: the ERPC wallet already in 1Password
    /// if there is one, else a new one whose key goes only to 1Password.
    /// Fund it with EURC to buy ERPC Credit.
    Create {
        /// The 1Password vault a new wallet goes in, by id or name (default:
        /// the one `erpc login` keeps the session in).
        #[arg(long)]
        vault: Option<String>,
        /// Do not let erpc ai ask to pay from it. Without this it may ask,
        /// and every payment still waits for your yes.
        #[arg(long)]
        no_ai: bool,
    },
    /// The wallet erpc buys credit from, if one is set up.
    Show,
}

/// What `erpc memory` does.
#[derive(Subcommand)]
pub(crate) enum MemoryAction {
    /// Show every remembered fact, with its number.
    List,
    /// Delete one fact, by its number.
    Forget {
        /// The fact's number, as `erpc memory list` shows it.
        id: u32,
    },
    /// Delete every fact.
    Clear,
}

/// What `erpc skills` does.
#[derive(Subcommand)]
pub(crate) enum SkillsAction {
    /// Name every skill, with what it is about.
    List,
    /// Write the skills to ~/.erpc/skills, and to an agent's skills directory.
    #[command(visible_alias = "sync")]
    Install {
        /// Also write them where this agent reads skills. Repeat for more.
        #[arg(long, value_enum)]
        agent: Vec<ai::skills::Agent>,
    },
}

/// What `erpc config` does.
#[derive(Subcommand)]
pub(crate) enum ConfigAction {
    /// Show one setting, or every setting without a key.
    Get {
        /// The setting to show.
        key: Option<String>,
    },
    /// Change a setting, after checking the value.
    Set {
        /// The setting to change.
        key: String,
        /// Its new value.
        value: String,
    },
    /// Print where the configuration file is.
    Path,
    /// Write a commented starting file, unless there is one.
    Init,
}
