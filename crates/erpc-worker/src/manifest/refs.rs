// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Supported chains, secret store references, wallet sources, and deploy retention.

use core::fmt;

use erpc_secret::OpRef;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The chain an app is written for. Each has its own templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    /// Solana mainnet.
    Solana,
}

impl Chain {
    /// Every chain `erpc worker` has templates for.
    pub const ALL: [Self; 1] = [Self::Solana];

    /// The name the file and `--chain` use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Solana => "solana",
        }
    }

    /// The chain called `name`, if `erpc worker` has templates for it.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == name)
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a secret is read from on the operator's machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef {
    /// A 1Password field, by vault and item id.
    OnePassword(OpRef),
    /// An OS keychain entry.
    Keychain {
        /// The keychain service name.
        service: String,
        /// The account under that service.
        account: String,
    },
    /// An entry of erpc's encrypted keystore on the operator's machine.
    Keystore {
        /// The service the entry is filed under.
        service: String,
        /// The account under that service.
        account: String,
    },
}

/// Whether `account` is one a trading key is filed under in the keychain
/// or the keystore: `<app>.wallet`. Case is not looked at: a file system or
/// a keychain that ignores it takes `<app>.WALLET` for the same entry.
#[must_use]
pub fn is_key_account(account: &str) -> bool {
    account.to_ascii_lowercase().ends_with(".wallet")
}

/// The keychain and keystore service a machine's sealing key is kept
/// under, and the 1Password field it is kept in, and nothing else: an
/// entry there is never a setting or a key.
pub const SEAL_SERVICE: &str = "erpc-worker-seal";

/// Whether `service` is [`SEAL_SERVICE`], in any case (a keychain may fold
/// case).
#[must_use]
fn is_seal_service(service: &str) -> bool {
    service.eq_ignore_ascii_case(SEAL_SERVICE)
}

/// The one name a keychain that files an entry by one name gives it:
/// Windows names a credential `<account>.<service>`, so `keychain:b.c/a`
/// and `keychain:c/a.b` are the same entry there. In lowercase, as such a
/// keychain compares names.
fn keychain_target(service: &str, account: &str) -> String {
    format!("{account}.{service}").to_ascii_lowercase()
}

/// Whether `s` may be the service or the account of a `keychain:` or
/// `keystore:` reference.
fn is_ref_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl SecretRef {
    /// Parses `op://<vault-id>/<item-id>/<field>`,
    /// `keychain:<service>/<account>` or `keystore:<service>/<account>`.
    ///
    /// # Errors
    ///
    /// A message saying which form was expected and what is wrong.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.starts_with("op://") {
            return OpRef::parse(raw)
                .map(Self::OnePassword)
                .map_err(|e| e.to_string());
        }
        if let Some(rest) = raw.strip_prefix("keychain:") {
            let Some((service, account)) = rest.split_once('/') else {
                return Err("a keychain reference is keychain:<service>/<account>".to_owned());
            };
            if !is_ref_part(service) || !is_ref_part(account) {
                return Err(
                    "a keychain service and account are letters, digits, `.`, `_` and `-`"
                        .to_owned(),
                );
            }
            return Ok(Self::Keychain {
                service: service.to_owned(),
                account: account.to_owned(),
            });
        }
        if let Some(rest) = raw.strip_prefix("keystore:") {
            let Some((service, account)) = rest.split_once('/') else {
                return Err("a keystore reference is keystore:<service>/<account>".to_owned());
            };
            // The two name a file, so neither is `.`, `..` or a hidden one.
            let part = |s: &str| is_ref_part(s) && !s.starts_with('.');
            if !part(service) || !part(account) {
                return Err(
                    "a keystore service and account are letters, digits, `.`, `_` and `-`, \
                     and do not start with `.`"
                        .to_owned(),
                );
            }
            return Ok(Self::Keystore {
                service: service.to_owned(),
                account: account.to_owned(),
            });
        }
        Err(
            "a secret is a reference, op://<vault-id>/<item-id>/<field>, \
             keychain:<service>/<account> or keystore:<service>/<account>, never the value \
             itself"
                .to_owned(),
        )
    }

    /// Whether what this names is kept on one machine only, the one that
    /// kept it: its keychain, or its keystore.
    #[must_use]
    pub const fn is_local(&self) -> bool {
        matches!(self, Self::Keychain { .. } | Self::Keystore { .. })
    }

    /// Whether this names an entry filed as a machine's sealing key: a
    /// keychain or keystore entry under [`SEAL_SERVICE`]. A 1Password item
    /// is named by its id, which says nothing of what it holds.
    ///
    /// In 1Password, the field [`SEAL_SERVICE`] names, in any case: 1Password
    /// reads a reference without regard to case. In the keychain, also any
    /// other spelling of the same entry where a keychain files it by one
    /// name (`keychain_target`).
    #[must_use]
    pub fn is_seal_entry(&self) -> bool {
        match self {
            Self::OnePassword(r) => r.field().eq_ignore_ascii_case(SEAL_SERVICE),
            Self::Keychain { service, account } => {
                is_seal_service(service)
                    || keychain_target(service, account).ends_with(&format!(".{SEAL_SERVICE}"))
            }
            Self::Keystore { service, .. } => is_seal_service(service),
        }
    }

    /// Whether this names an entry filed as a trading key: a keychain or
    /// keystore account that [`is_key_account`]. A 1Password item is
    /// named by its id, which says nothing of what it holds.
    ///
    /// In the keychain, also any other spelling of such an entry where a
    /// keychain files it by one name (`keychain_target`): one whose name
    /// there has `.wallet.` in it.
    #[must_use]
    pub fn is_key_entry(&self) -> bool {
        match self {
            Self::OnePassword(_) => false,
            Self::Keychain { service, account } => {
                is_key_account(account) || keychain_target(service, account).contains(".wallet.")
            }
            Self::Keystore { account, .. } => is_key_account(account),
        }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OnePassword(r) => r.fmt(f),
            Self::Keychain { service, account } => write!(f, "keychain:{service}/{account}"),
            Self::Keystore { service, account } => write!(f, "keystore:{service}/{account}"),
        }
    }
}

impl Serialize for SecretRef {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// `[wallet]`: the trading key. Read from `source` when the app starts and
/// handed to it on a pipe. It is never written to a file on the server,
/// and to none unencrypted: a `keystore:` source is a sealed file on the
/// operator's machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wallet {
    /// Where the key is kept on the operator's machine.
    pub source: SecretRef,
    /// Its public key, to show and to check the key read against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
}

/// `[deploy]`: what every environment's deploys share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deploy {
    /// How many releases a server keeps to roll back to, the live one
    /// included.
    #[serde(default = "default_keep")]
    pub keep_releases: u8,
}

impl Default for Deploy {
    fn default() -> Self {
        Self {
            keep_releases: default_keep(),
        }
    }
}

const fn default_keep() -> u8 {
    5
}
