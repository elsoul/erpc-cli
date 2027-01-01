// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Approved, Credential, PathBuf, SecretString, SessionError, StoreError};

/// What a sign-in could not do cleanly, for the caller to tell the
/// operator. The default is the clean case.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignInReport {
    /// A parked file that was not both revoked and removed.
    pub parked: Option<ParkedReport>,
    /// The store held a session this build could not read, and why. It was
    /// replaced and could not be revoked. The reason says how much went
    /// with it: for the file store, the whole file.
    pub previous_unreadable: Option<String>,
}

/// A store read, sorted by what a writer can do about it.
pub(super) enum Readable {
    Held(Credential),
    Nothing,
    Unreadable(String),
}

/// Sorts a store read. A record that will not parse, or is from another
/// build, is something a writer can replace; a store that could not be
/// reached is not, because what it holds may be a live session.
pub(super) fn readable(
    read: Result<Option<Credential>, StoreError>,
) -> Result<Readable, SessionError> {
    match read {
        Ok(Some(held)) => Ok(Readable::Held(held)),
        Ok(None) => Ok(Readable::Nothing),
        Err(e @ (StoreError::Corrupt(_) | StoreError::UnknownVersion { .. })) => {
            Ok(Readable::Unreadable(e.to_string()))
        }
        Err(e) => Err(e.into()),
    }
}

/// What a sign-in did with a parked file it found, when that was not the
/// clean case of revoking its token and removing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkedReport {
    /// Where the file is, or was.
    pub path: PathBuf,
    /// Whether the issuer accepted the revocation of the token in it.
    /// False for a file this build could not read.
    pub revoked: bool,
    /// Whether the file is gone.
    pub removed: bool,
}

/// Turns an approved grant into a credential with an absolute expiry.
#[must_use]
pub fn approved_to_credential(approved: Approved, now: i64) -> Credential {
    let lifetime = i64::try_from(approved.expires_in.as_secs()).unwrap_or(i64::MAX);
    Credential {
        access_token: SecretString::from(approved.access_token),
        refresh_token: SecretString::from(approved.refresh_token),
        expires_at: now.saturating_add(lifetime),
    }
}
