// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Which Reth and Lighthouse releases a node runs, and how erpc knows they
//! are those.
//!
//! - **Floor.** Nothing below a client's floor is installed: older releases
//!   do not follow mainnet past its latest hard fork.
//! - **Recommendation.** The newest release that is not a pre-release, at or
//!   above the floor, with an archive for the node's platform.
//! - **Pin.** `init` records each client's tag, the commit it points at, and
//!   the SHA-256 GitHub states for the archive. The node checks the archive
//!   against that digest and against the release's GPG signature, made with
//!   the key whose fingerprint erpc carries ([`Client::fingerprint`]), before
//!   installing it.
//!
//! GitHub is read live; `releases/releases.json`, carried in the binary, is
//! the fallback and says when it was read.

use core::cmp::Ordering;

use core::time::Duration;

use std::collections::BTreeMap;

use serde::Deserialize;

const TIMEOUT: Duration = Duration::from_secs(20);

/// The carried snapshot of the releases.
const SNAPSHOT: &str = include_str!("../releases/releases.json");

/// One of the two clients a node runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    /// The execution layer, which serves JSON-RPC.
    Reth,
    /// The consensus layer.
    Lighthouse,
}

impl Client {
    /// Both, in the order they start.
    pub const ALL: [Self; 2] = [Self::Reth, Self::Lighthouse];

    /// Its name, as the archives and the binaries have it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Reth => "reth",
            Self::Lighthouse => "lighthouse",
        }
    }

    /// The GitHub repository its releases come from.
    #[must_use]
    pub const fn repository(self) -> &'static str {
        match self {
            Self::Reth => "paradigmxyz/reth",
            Self::Lighthouse => "sigp/lighthouse",
        }
    }

    /// GitHub's listing of its releases, with each asset's digest.
    #[must_use]
    pub const fn releases_url(self) -> &'static str {
        match self {
            Self::Reth => "https://api.github.com/repos/paradigmxyz/reth/releases?per_page=100",
            Self::Lighthouse => {
                "https://api.github.com/repos/sigp/lighthouse/releases?per_page=100"
            }
        }
    }

    const fn api(self) -> &'static str {
        match self {
            Self::Reth => "https://api.github.com/repos/paradigmxyz/reth",
            Self::Lighthouse => "https://api.github.com/repos/sigp/lighthouse",
        }
    }

    /// The lowest release erpc installs.
    #[must_use]
    pub const fn floor(self) -> &'static str {
        match self {
            Self::Reth => "v2.8.0",
            Self::Lighthouse => "v8.3.0",
        }
    }

    /// The fingerprint of the key that signs its release archives; the
    /// key itself is carried as `templates/gpg/<name>.asc`.
    #[must_use]
    pub const fn fingerprint(self) -> &'static str {
        match self {
            Self::Reth => "50FB7CC55B2E8AFA59FE03B7AA5ED56A7FBF253E",
            Self::Lighthouse => "15E66D941F697E28F49381F426416DC3F30674B0",
        }
    }
}

/// What went wrong choosing or reading a release.
#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    /// The text is not a release tag erpc reads.
    #[error("{0:?} is not a release tag (vX.Y.Z)")]
    Tag(String),
    /// Below the floor.
    #[error("{tag} is below {floor}, the lowest {client} release erpc installs")]
    BelowFloor {
        /// The client.
        client: &'static str,
        /// The tag asked for.
        tag: String,
        /// The floor.
        floor: &'static str,
    },
    /// No such release, or none that fits.
    #[error("{0}")]
    Missing(String),
    /// The HTTPS client could not start.
    #[error("could not start an HTTPS client: {0}")]
    Client(String),
    /// The URL is not one erpc may contact.
    #[error("{0}")]
    Endpoint(String),
    /// GitHub could not be reached.
    #[error("could not reach GitHub: {0}")]
    Transport(String),
    /// GitHub answered with an error.
    #[error("GitHub answered {status} for {url}")]
    Status {
        /// The HTTP status.
        status: u16,
        /// What was asked.
        url: String,
    },
    /// GitHub's answer was not what it should be.
    #[error("GitHub's answer could not be read: {0}")]
    Malformed(String),
}

/// A release version: `v2.8.1`, or `v8.4.0-rc.0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// X.
    pub major: u64,
    /// Y.
    pub minor: u64,
    /// Z.
    pub patch: u64,
    /// What follows `-`, if anything.
    pub pre: Option<String>,
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                // A pre-release comes before its release.
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Reads a tag; `None` for anything that is not `vX.Y.Z[-pre]` with a plain
/// pre-release part, so a tag can go into a URL and a path unquoted.
#[must_use]
pub fn read(tag: &str) -> Option<Version> {
    let rest = tag.strip_prefix('v')?;
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (rest, None),
    };
    let mut parts = core.split('.');
    let mut number = || -> Option<u64> {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let (major, minor, patch) = (number()?, number()?, number()?);
    if parts.next().is_some() {
        return None;
    }
    if let Some(pre) = pre
        && (pre.is_empty()
            || pre.len() > 32
            || !pre.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'))
    {
        return None;
    }
    Some(Version {
        major,
        minor,
        patch,
        pre: pre.map(str::to_owned),
    })
}

fn floor(client: Client) -> Version {
    // The floors are constants a test reads.
    read(client.floor()).unwrap_or(Version {
        major: u64::MAX,
        minor: 0,
        patch: 0,
        pre: None,
    })
}

/// The node's processor, as the release archives name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// `x86_64`.
    X86_64,
    /// `aarch64`.
    Aarch64,
}

impl Platform {
    /// From `uname -m`.
    #[must_use]
    pub fn from_uname(machine: &str) -> Option<Self> {
        match machine.trim() {
            "x86_64" | "amd64" => Some(Self::X86_64),
            "aarch64" | "arm64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// The target triple in the archive's name.
    #[must_use]
    pub const fn target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-gnu",
            Self::Aarch64 => "aarch64-unknown-linux-gnu",
        }
    }
}

/// The archive of `client`'s `tag` for `platform`; its signature is the
/// same name with `.asc`.
#[must_use]
pub fn archive_name(client: Client, tag: &str, platform: Platform) -> String {
    format!("{}-{tag}-{}.tar.gz", client.name(), platform.target())
}

mod operations;
mod setup;

pub use operations::pin;
pub use setup::{Github, Release, Snapshot, Source, archive_url, choose, is_commit, snapshot};

#[cfg(test)]
mod tests {
    use super::{Client, Platform, Release, ReleaseError, archive_url, choose, read, snapshot};

    fn release(tag: &str, pre: bool, digest: bool) -> Release {
        let mut sha256 = std::collections::BTreeMap::new();
        if digest {
            sha256.insert("x86_64-unknown-linux-gnu".to_owned(), "a".repeat(64));
        }
        Release {
            tag: tag.to_owned(),
            prerelease: pre,
            commit: String::new(),
            sha256,
        }
    }

    #[test]
    fn tags_are_read_strictly_and_the_floors_are_tags() {
        assert!(read("v2.8.1") > read("v2.8.0"));
        assert!(read("v8.4.0-rc.0") < read("v8.4.0"));
        for bad in ["2.8.1", "v2.8", "v2.8.1.2", "v2.8.1-", "v2.8.x", "main"] {
            assert!(read(bad).is_none(), "{bad}");
        }
        for client in Client::ALL {
            assert!(read(client.floor()).is_some(), "{client:?}");
            assert_eq!(client.fingerprint().len(), 40);
        }
    }

    #[test]
    fn the_newest_release_at_or_above_the_floor_with_an_archive_is_chosen() {
        let releases = [
            release("v8.4.0-rc.0", true, true),
            release("v8.3.3", false, false),
            release("v8.3.2", false, true),
            release("v8.2.2", false, true),
        ];
        let x86 = Platform::X86_64;
        let pick = |wanted| choose(Client::Lighthouse, &releases, wanted, x86);
        assert_eq!(pick(None).expect("one").tag, "v8.3.2");
        assert_eq!(pick(Some("v8.4.0-rc.0")).expect("asked").tag, "v8.4.0-rc.0");
        assert!(matches!(
            pick(Some("v8.2.2")),
            Err(ReleaseError::BelowFloor { .. })
        ));
        assert!(matches!(
            pick(Some("v8.3.3")),
            Err(ReleaseError::Missing(_))
        ));
    }

    #[test]
    fn the_carried_snapshot_pins_both_clients() {
        let s = snapshot();
        assert_eq!(s.read, "2026-10-24");
        for (client, tag, digest) in [
            (
                Client::Reth,
                "v2.8.1",
                "466b3fe5a221ccfd40916c8fca1b3a35d986364617fbe3c7469983fd496f697f",
            ),
            (
                Client::Lighthouse,
                "v8.3.2",
                "ea914e932462d6a93ad78c21377d70f995e05ac224248be0b58c2f4d6740439a",
            ),
        ] {
            let chosen = choose(client, s.of(client), None, Platform::X86_64).expect("chosen");
            assert_eq!(chosen.tag, tag);
            assert!(super::is_commit(&chosen.commit));
            assert_eq!(chosen.digest(Platform::X86_64), Some(digest));
        }
    }

    #[test]
    fn every_url_is_an_allowed_destination() {
        for client in Client::ALL {
            assert!(erpc_core::endpoints::ensure_service_url(client.releases_url()).is_ok());
        }
        assert_eq!(
            archive_url(Client::Reth, "v2.8.1", Platform::X86_64),
            "https://github.com/paradigmxyz/reth/releases/download/v2.8.1/reth-v2.8.1-x86_64-unknown-linux-gnu.tar.gz"
        );
    }

    #[tokio::test]
    #[ignore = "reads GitHub"]
    async fn the_live_pins_have_a_commit_and_a_digest() {
        let github = super::Github::new().expect("client");
        for client in Client::ALL {
            let (release, source) = super::pin(&github, client, None, Platform::X86_64)
                .await
                .expect("pinned");
            assert_eq!(source, super::Source::Live);
            assert!(super::is_commit(&release.commit));
            assert!(release.digest(Platform::X86_64).is_some());
        }
    }
}
