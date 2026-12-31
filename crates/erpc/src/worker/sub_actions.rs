// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{App, AppFlag, Dir, DirFlag, PathBuf, StoreFlag, keys};
use clap::{Args, Subcommand};

/// What `erpc worker key` does.
#[derive(Subcommand, Debug)]
pub(crate) enum KeyAction {
    /// Make a new key in memory and keep it only in 1Password, the keychain or erpc's encrypted keystore.
    New {
        #[command(flatten)]
        dir: Dir,
        #[command(flatten)]
        store: StoreArgs,
    },
    /// Move a key file into 1Password, the keychain or erpc's encrypted keystore, then offer to wipe the file.
    Import {
        #[command(flatten)]
        dir: DirFlag,
        /// The key file, as the Solana CLI writes one.
        file: PathBuf,
        #[command(flatten)]
        store: StoreArgs,
        /// Wipe the key file once the key is in the store, without asking.
        #[arg(long)]
        wipe: bool,
    },
    /// Show the key's public key and where it is kept.
    Show {
        #[command(flatten)]
        dir: Dir,
    },
    /// Show the key's balance, through the app's own RPC setting.
    Balance {
        #[command(flatten)]
        dir: Dir,
        /// Ask this RPC instead of the app's.
        #[arg(long, value_name = "URL")]
        rpc: Option<String>,
    },
    /// Send SOL out of the trading wallet to one address, after your yes;
    /// the key is read here and the transfer signed in memory.
    Send {
        #[command(flatten)]
        dir: Dir,
        /// The address to send to.
        #[arg(long, value_name = "PUBKEY")]
        to: String,
        /// How much, in SOL.
        #[arg(long, value_name = "AMOUNT", conflicts_with = "all")]
        sol: Option<f64>,
        /// Everything but the fee.
        #[arg(long)]
        all: bool,
        /// Send through this RPC instead of the app's.
        #[arg(long, value_name = "URL")]
        rpc: Option<String>,
    },
}

/// Where a new key or secret is kept.
#[derive(Args, Debug, Clone, Default)]
pub(crate) struct StoreArgs {
    /// 1Password, the keychain or the keystore (default: 1Password when
    /// `erpc login` keeps the session there, else the keychain, else, where
    /// the keychain forgets at a reboot, the keystore: an encrypted file on
    /// this machine).
    #[arg(long, value_enum)]
    pub(super) store: Option<StoreFlag>,
    /// The 1Password vault, by id (default: the session's).
    #[arg(long, value_name = "VAULT_ID")]
    pub(super) vault: Option<String>,
}

/// Where a new secret's value comes from, when it is neither typed nor
/// piped in. One of the two at most: clap refuses both together.
#[derive(Args, Debug, Clone, Copy, Default)]
pub(crate) struct ValueArgs {
    /// Make the value here instead of asking for it: 64 random
    /// hexadecimal characters, for a token of the app's own such as
    /// `API_TOKEN`.
    #[arg(long, conflicts_with = "from_account")]
    pub(super) generate: bool,
    /// Take the value from the signed-in ERPC account instead of asking
    /// for it: its RPC API key, for `ERPC_API_KEY`.
    #[arg(long)]
    pub(super) from_account: bool,
}

impl ValueArgs {
    /// The source the flags name: the account, here, or the person.
    pub(super) const fn value(self) -> keys::Value {
        if self.from_account {
            keys::Value::Account
        } else if self.generate {
            keys::Value::Generated
        } else {
            keys::Value::Typed
        }
    }
}

/// What `erpc worker seal` does.
#[derive(Subcommand, Debug)]
pub(crate) enum SealAction {
    /// Show this machine's sealing key by its fingerprint, making it and registering it in the ERPC account first when there is none.
    Show {
        #[command(flatten)]
        store: StoreArgs,
    },
    /// List the ERPC account's sealing keys, this machine's and the ones trusted here marked.
    List,
    /// Trust another machine's sealing key here, by the fingerprint it shows: only at a terminal, after a yes.
    Trust {
        /// The key's fingerprint, as `erpc worker seal show` printed it on that machine.
        fingerprint: String,
    },
    /// Stop trusting a key here, by its fingerprint or id: only this machine's record changes.
    Untrust {
        /// The key's fingerprint or id.
        key: String,
    },
    /// Revoke a sealing key in the ERPC account, by its fingerprint or id: for good, with what was sealed to it.
    Revoke {
        /// The key's fingerprint or id.
        key: String,
        /// Go ahead without asking.
        #[arg(long)]
        yes: bool,
    },
}

/// What `erpc worker server` does.
#[derive(Subcommand, Debug)]
pub(crate) enum ServerAction {
    /// Start a new ERPC Worker, paid for by the hour, for an environment kept in the ERPC account whose record names no server and no address yet: its price is said first.
    Start {
        #[command(flatten)]
        app: App,
        /// Its cores: one of the sizes the ERPC account offers the environment, each said with its price when another is asked for.
        #[arg(long, value_name = "N")]
        cores: u16,
        /// Its region, as the ERPC account names it: amsterdam, frankfurt, ny, tokyo, london, singapore or sydney.
        #[arg(long, value_name = "REGION")]
        region: String,
        /// Start it without asking: the price is said on stderr instead; a price
        /// the ERPC account changes meanwhile stops it.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// End the ERPC Worker an environment kept in the ERPC account uses, when it is the only server on the environment's record and the environment has no line that is not ended, and clear its address from the record: its billing by the hour stops, and what is on it is lost.
    End {
        #[command(flatten)]
        app: App,
        /// End it without asking; refused when this machine's list of apps names others on the server, which are asked about at a terminal only.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// What `erpc worker secret` does.
#[derive(Subcommand, Debug)]
pub(crate) enum SecretAction {
    /// Keep a secret setting and name it in [secrets]: its value piped in, typed unseen, made by erpc (`--generate`) or read from your account (`--from-account`).
    Put {
        #[command(flatten)]
        dir: DirFlag,
        /// The setting's name, such as `X_TOKEN`.
        name: String,
        #[command(flatten)]
        store: StoreArgs,
        /// Keep a new value for a name that is set already.
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        value: ValueArgs,
    },
    /// List the secret settings by name and where each is kept.
    List {
        #[command(flatten)]
        dir: Dir,
    },
    /// Remove a secret setting from erpc.toml; its value stays in 1Password or the keychain, and is deleted from the keystore.
    Rm {
        #[command(flatten)]
        dir: DirFlag,
        /// The setting's name.
        name: String,
    },
    /// Unlock this machine's keystore: type its passphrase once, and the commands after it do not ask (Linux: kept in the kernel keyring until it is locked, the machine restarts or the keyring's idle expiry).
    Unlock,
    /// Lock this machine's keystore: drop the unlock, so the next command that needs it asks for the passphrase.
    Lock,
}

/// Where `erpc worker move` takes an environment's server facts.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MovePlace {
    /// The ERPC account.
    Account,
}

/// Which firewall list an address goes in.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Port {
    /// SSH.
    Ssh,
    /// The app's own port, or its WAF's when it is behind one.
    App,
}

/// What `erpc worker backup` does.
#[derive(Subcommand, Debug)]
pub(crate) enum BackupAction {
    /// Back the app's state up every day, encrypted, with an append-only
    /// key on the server.
    On {
        #[command(flatten)]
        app: App,
        /// The time of day, `HH:MM`, 24-hour, in the server's time.
        #[arg(long, default_value = "03:00")]
        at: String,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Stop backing up, and remove the server's backup keys. The snapshots
    /// stay.
    Off {
        #[command(flatten)]
        app: App,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Whether the app is backed up, when next, and how the last run went.
    Status {
        #[command(flatten)]
        app: App,
    },
    /// Back the app up now, and wait for it.
    Now {
        #[command(flatten)]
        app: App,
    },
}

/// What `erpc worker firewall` does.
#[derive(Subcommand, Debug)]
pub(crate) enum FirewallAction {
    /// Show who may reach the server, as erpc.toml or the ERPC account says and as the server has it.
    List {
        #[command(flatten)]
        app: App,
    },
    /// Let an address or network in, and apply it.
    Allow {
        #[command(flatten)]
        app: AppFlag,
        /// Which port it may reach.
        #[arg(long, value_enum, default_value = "ssh")]
        to: Port,
        /// The addresses, such as 198.51.100.7; a network such as 198.51.100.0/24 only with --to app, since SSH is allowed from single addresses; everyone (`0.0.0.0/0`, `::/0`) only with --to app of an app behind a WAF.
        #[arg(required = true)]
        addresses: Vec<String>,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Stop letting an address or network in, and apply it.
    Deny {
        #[command(flatten)]
        app: AppFlag,
        /// Which port it may no longer reach.
        #[arg(long, value_enum, default_value = "ssh")]
        to: Port,
        /// The addresses or networks.
        #[arg(required = true)]
        addresses: Vec<String>,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Make the server's firewall what erpc.toml, or the ERPC account, says.
    Sync {
        #[command(flatten)]
        app: App,
        /// Go ahead without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}
