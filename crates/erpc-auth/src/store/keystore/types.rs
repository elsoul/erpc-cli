// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Why the keystore could not do what was asked. No variant carries a
/// passphrase, a key or a value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeystoreError {
    /// There is no keystore in this directory: no `master.json`.
    Missing,
    /// A keystore is here already, so none was made.
    Exists,
    /// A new passphrase has fewer characters than [`MIN_PASSPHRASE_CHARS`].
    PassphraseTooShort,
    /// The passphrase does not open `master.json`, or the file was changed
    /// since it was written: the two cannot be told apart.
    WrongPassphrase,
    /// A file is not what this format says it is.
    Unreadable {
        /// The file.
        path: String,
        /// What is wrong with it; never its contents.
        why: &'static str,
    },
    /// A file is of a version, or uses a derivation or cipher, this build
    /// does not know.
    Unsupported {
        /// The file.
        path: String,
        /// What it asks for.
        what: String,
    },
    /// The entry was sealed under another keystore's master key.
    OtherMaster {
        /// The entry, as `<service>/<account>`.
        name: String,
    },
    /// The entry does not open: it was changed, or it is another entry's
    /// file under this name.
    Changed {
        /// The entry, as `<service>/<account>`.
        name: String,
    },
    /// The entry was written as the other kind: a trading key asked for
    /// as a secret, or a secret asked for as a trading key.
    OtherKind {
        /// The entry, as `<service>/<account>`.
        name: String,
        /// The kind its file says it was written as.
        kept: Kind,
    },
    /// The keystore holds this name in another spelling: one that differs
    /// in the case of its letters, which some file systems take for the
    /// same file. Nothing was read, written or removed.
    OtherSpelling {
        /// The entry asked for, as `<service>/<account>`.
        name: String,
        /// The file or directory that spells it otherwise.
        found: String,
    },
    /// A service or account that cannot name a file here.
    BadName,
    /// The value is longer than [`MAX_VALUE`].
    TooLong,
    /// A file or directory could not be read or written.
    Io(String),
    /// The system gave no randomness.
    NoRandom,
    /// The cryptography library refused to derive a key or to seal.
    Crypto,
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("there is no keystore here"),
            Self::Exists => f.write_str("a keystore is here already"),
            Self::PassphraseTooShort => write!(
                f,
                "a keystore passphrase is {MIN_PASSPHRASE_CHARS} characters or more"
            ),
            Self::WrongPassphrase => f.write_str(
                "that passphrase does not open the keystore, or its master.json was changed",
            ),
            Self::Unreadable { path, why } => write!(f, "{path} is not a keystore file: {why}"),
            Self::Unsupported { path, what } => {
                write!(f, "{path} asks for {what}, which this erpc does not know")
            }
            Self::OtherMaster { name } => {
                write!(f, "{name} was sealed under another keystore's master key")
            }
            Self::Changed { name } => write!(
                f,
                "{name} does not open: its file was changed, or belongs under another name"
            ),
            Self::OtherKind {
                name,
                kept: Kind::Key,
            } => write!(
                f,
                "{name} is kept as a trading key, and is read as nothing else"
            ),
            Self::OtherKind {
                name,
                kept: Kind::Secret,
            } => write!(f, "{name} is kept as a secret, and is read as nothing else"),
            Self::OtherKind {
                name,
                kept: Kind::Seal,
            } => write!(
                f,
                "{name} is kept as a machine's sealing key, and is read as nothing else"
            ),
            Self::OtherSpelling { name, found } => write!(
                f,
                "{name} is in the keystore under another spelling ({found}); the two are one \
                 file where case is ignored, so nothing was done"
            ),
            Self::BadName => f.write_str(
                "a keystore service and account are letters, digits, `.`, `_` and `-`, and do \
                 not start with `.`",
            ),
            Self::TooLong => write!(f, "a keystore value is at most {MAX_VALUE} bytes"),
            Self::Io(message) => f.write_str(message),
            Self::NoRandom => f.write_str("the system gave no randomness"),
            Self::Crypto => f.write_str("the keystore's cryptography could not be run"),
        }
    }
}

impl core::error::Error for KeystoreError {}

/// A keystore's master key, unwrapped. Wiped when dropped.
#[derive(Clone)]
pub struct Master(pub(super) Zeroizing<[u8; KEY]>);

impl Master {
    pub(super) fn generate() -> Result<Self, KeystoreError> {
        let mut bytes = Zeroizing::new([0_u8; KEY]);
        random(bytes.as_mut())?;
        Ok(Self(bytes))
    }

    /// The first 8 bytes of SHA-256 of the key, as hex: names the key
    /// without showing it.
    #[must_use]
    pub fn id(&self) -> String {
        hex(&Sha256::digest(self.0.as_slice())[..8])
    }

    pub(super) fn entry_key(&self, salt: &[u8; SALT]) -> Result<LessSafeKey, KeystoreError> {
        let prk = Salt::new(HKDF_SHA256, salt).extract(self.0.as_slice());
        let okm = prk
            .expand(&[ENTRY_INFO], &CHACHA20_POLY1305)
            .map_err(|_| KeystoreError::Crypto)?;
        Ok(LessSafeKey::new(UnboundKey::from(okm)))
    }
}

impl fmt::Debug for Master {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Master({})", self.id())
    }
}
