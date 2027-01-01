// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Deployed, DeployedApp, Deserialize, Facts, Line, RefStates, Serialize, Server, ServerKind,
    WalletSource, WorkerError, seal,
};

impl ServerKind {
    /// The word the account takes for it, in a body or a query.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vps => "vps",
            Self::SuperVps => "super-vps",
            Self::PremiumVps => "premium-vps",
            Self::BareMetal => "bare-metal",
        }
    }
}

/// The slot a server is taken into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdoptSlot {
    /// As the server the environment runs on.
    Active,
    /// As the server taking over.
    Incoming,
}

/// An app, as the account keeps it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct App {
    /// The app's id in the account: opaque, and the same for as long as
    /// the app is.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The chain it is for.
    pub chain: String,
    /// The template it was made from.
    #[serde(default)]
    pub template: Option<String>,
    /// Its wallet's public side.
    #[serde(default)]
    pub wallet: Option<Wallet>,
    /// The revision of the app's own record.
    pub revision: u64,
    /// When it was made.
    #[serde(default)]
    pub created_at: Option<String>,
    /// When it last changed.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Its environments.
    #[serde(default)]
    pub envs: Vec<EnvSummary>,
    /// Its sealed secrets: names and versions, never values. Only when one
    /// app is read.
    #[serde(default)]
    pub secrets: Vec<SecretSummary>,
}

/// The public side of an app's wallet, as a reply shows it. A write sends
/// a [`PutWallet`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Wallet {
    /// The public key, base58.
    pub pubkey: String,
    /// Where the key is kept. Read leniently: absent when a reply does not
    /// say.
    #[serde(default)]
    pub source_kind: Option<WalletSource>,
}

/// The public side of an app's wallet, as a write sends it: its public key
/// and where the private key is kept, which the account takes only
/// together. Nothing else about the wallet is sent.
///
/// Its fields are set only by [`PutWallet::new`], which checks the key, so
/// a key is checked before it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PutWallet {
    pub(super) pubkey: String,
    pub(super) source_kind: WalletSource,
}

impl PutWallet {
    /// The wallet with public key `pubkey`, its private key kept in
    /// `source_kind`.
    ///
    /// Only the key's shape is checked. A 32-byte secret seed has the same
    /// shape as a public key and is not told from one: `pubkey` is to be
    /// the public key the caller derived or read, never what it was
    /// derived from.
    ///
    /// # Errors
    ///
    /// [`WorkerError::WalletKey`] when `pubkey` is not 32 bytes in base58,
    /// which the account would refuse. The error keeps only its length.
    pub fn new(pubkey: impl Into<String>, source_kind: WalletSource) -> Result<Self, WorkerError> {
        let pubkey = pubkey.into();
        if base58_len(&pubkey) != Some(32) {
            return Err(WorkerError::WalletKey {
                chars: pubkey.chars().count(),
            });
        }
        Ok(Self {
            pubkey,
            source_kind,
        })
    }

    /// The public key: 32 bytes, base58.
    #[must_use]
    pub fn pubkey(&self) -> &str {
        &self.pubkey
    }

    /// Where the private key is kept.
    #[must_use]
    pub const fn source_kind(&self) -> &WalletSource {
        &self.source_kind
    }
}

/// How many bytes `text` is in base58, or `None` when it is not base58 or
/// is longer than a 32-byte key can be (44 characters).
pub(super) fn base58_len(text: &str) -> Option<usize> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if text.len() > 44 {
        return None;
    }
    // The number, little-endian, without the zero bytes the leading `1`s
    // stand for.
    let mut number: Vec<u8> = Vec::with_capacity(33);
    for c in text.bytes() {
        let mut carry = u32::try_from(ALPHABET.iter().position(|&a| a == c)?).ok()?;
        for byte in &mut number {
            carry += u32::from(*byte) * 58;
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        while carry > 0 {
            number.push(carry.to_le_bytes()[0]);
            carry >>= 8;
        }
    }
    let zeros = text.bytes().take_while(|&c| c == b'1').count();
    Some(zeros + number.len())
}

/// A sealed secret's record: never its value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SecretSummary {
    /// The setting's name.
    pub name: String,
    /// Its version.
    pub version: u64,
    /// Who set it: `browser` or `erpc-cli`.
    #[serde(default)]
    pub set_via: Option<seal::SetVia>,
    /// How it was sealed: `base` or `auth`.
    #[serde(default)]
    pub seal_mode: Option<seal::SealMode>,
    /// The key of the machine that sealed it, in `auth` mode.
    #[serde(default)]
    pub sender_seal_key_id: Option<String>,
    /// The keys it is sealed to.
    #[serde(default)]
    pub sealed_key_ids: Vec<String>,
    /// Approved keys it is not sealed to.
    #[serde(default)]
    pub missing_key_ids: Vec<String>,
    /// When it last changed.
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// One environment of an app, as a list shows it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EnvSummary {
    /// Its name.
    pub name: String,
    /// The revision of its record.
    pub revision: u64,
    /// Its servers, by slot.
    #[serde(default)]
    pub servers: Vec<Server>,
    /// The cores asked for.
    #[serde(default)]
    pub desired_cores: Option<u16>,
    /// The cores of the server in use.
    #[serde(default)]
    pub active_cores: Option<u16>,
    /// The sizes the server in use can change to, in cores.
    #[serde(default)]
    pub core_options: Vec<u16>,
    /// The server's address.
    #[serde(default)]
    pub host: Option<String>,
    /// Its data lines.
    #[serde(default)]
    pub lines: Vec<Line>,
    /// Whether a start is not yet on record.
    #[serde(default)]
    pub start_pending: bool,
    /// The last deploy.
    #[serde(default)]
    pub deployed: Option<Deployed>,
}

/// One environment of an app, whole.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EnvDetail {
    /// Its name.
    pub name: String,
    /// The revision of its record.
    pub revision: u64,
    /// The format its facts were read in: [`FACTS_FORMAT`](super::FACTS_FORMAT), or older. A
    /// newer one is refused ([`WorkerError::NewerFormat`]).
    ///
    /// Below [`FACTS_FORMAT`](super::FACTS_FORMAT) the record is not to be written back from
    /// what was read. Format 1 kept the server and the lines inside the
    /// facts, which this version does not read: such an environment reads
    /// with no server and no lines although it may have them, and how the
    /// account carries them over is not up to this client.
    pub facts_format: u32,
    /// What erpc wrote about the server.
    pub facts: Facts,
    /// Its servers, by slot.
    #[serde(default)]
    pub servers: Vec<Server>,
    /// The cores asked for.
    #[serde(default)]
    pub desired_cores: Option<u16>,
    /// The cores of the server in use.
    #[serde(default)]
    pub active_cores: Option<u16>,
    /// The sizes the server in use can change to, in cores.
    #[serde(default)]
    pub core_options: Vec<u16>,
    /// Its data lines, with their endpoints.
    #[serde(default)]
    pub lines: Vec<Line>,
    /// The state of what the facts refer to.
    #[serde(default)]
    pub ref_states: RefStates,
    /// The last deploy.
    #[serde(default)]
    pub deployed: Option<Deployed>,
    /// What the last deploy shipped.
    #[serde(default)]
    pub deployed_app: Option<DeployedApp>,
    /// When it last changed.
    #[serde(default)]
    pub updated_at: Option<String>,
}
