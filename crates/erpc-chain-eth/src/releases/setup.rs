// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    BTreeMap, Client, Deserialize, Platform, ReleaseError, SNAPSHOT, TIMEOUT, archive_name, floor,
    read,
};

/// Where the node downloads that archive.
#[must_use]
pub fn archive_url(client: Client, tag: &str, platform: Platform) -> String {
    format!(
        "https://github.com/{}/releases/download/{tag}/{}",
        client.repository(),
        archive_name(client, tag, platform)
    )
}

/// One release.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Release {
    /// Its tag.
    pub tag: String,
    /// Whether GitHub marks it a pre-release.
    #[serde(default)]
    pub prerelease: bool,
    /// The commit the tag points at; empty until read.
    #[serde(default)]
    pub commit: String,
    /// The archive's SHA-256 per target triple.
    #[serde(default)]
    pub sha256: BTreeMap<String, String>,
}

impl Release {
    /// The archive digest for `platform`, if the release has that archive.
    #[must_use]
    pub fn digest(&self, platform: Platform) -> Option<&str> {
        self.sha256
            .get(platform.target())
            .map(String::as_str)
            .filter(|d| is_sha256(d))
    }
}

/// The carried snapshot.
#[derive(Debug, Clone, Deserialize)]
pub struct Snapshot {
    /// When it was read from GitHub.
    pub read: String,
    /// Reth's releases, newest first as GitHub lists them.
    pub reth: Vec<Release>,
    /// Lighthouse's releases, likewise.
    pub lighthouse: Vec<Release>,
}

impl Snapshot {
    /// `client`'s releases.
    #[must_use]
    pub fn of(&self, client: Client) -> &[Release] {
        match client {
            Client::Reth => &self.reth,
            Client::Lighthouse => &self.lighthouse,
        }
    }
}

/// The snapshot carried in the binary.
#[must_use]
pub fn snapshot() -> Snapshot {
    // Fixed at build time and read by a test.
    serde_json::from_str(SNAPSHOT).unwrap_or(Snapshot {
        read: String::new(),
        reth: Vec::new(),
        lighthouse: Vec::new(),
    })
}

pub(super) fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A commit id: 40 lowercase hex digits.
#[must_use]
pub fn is_commit(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The release of `client` to install: `wanted` when given (it must exist,
/// be at or above the floor, and have an archive for `platform`), else the
/// newest that is not a pre-release.
///
/// # Errors
///
/// Returns [`ReleaseError`] naming what does not fit.
pub fn choose<'a>(
    client: Client,
    releases: &'a [Release],
    wanted: Option<&str>,
    platform: Platform,
) -> Result<&'a Release, ReleaseError> {
    let floor = floor(client);
    if let Some(tag) = wanted {
        let version = read(tag).ok_or_else(|| ReleaseError::Tag(tag.to_owned()))?;
        if version < floor {
            return Err(ReleaseError::BelowFloor {
                client: client.name(),
                tag: tag.to_owned(),
                floor: client.floor(),
            });
        }
        let release = releases.iter().find(|r| r.tag == tag).ok_or_else(|| {
            ReleaseError::Missing(format!("{} has no release {tag}", client.name()))
        })?;
        if release.digest(platform).is_none() {
            return Err(ReleaseError::Missing(format!(
                "{} {tag} has no {} archive with a digest",
                client.name(),
                platform.target()
            )));
        }
        return Ok(release);
    }
    releases
        .iter()
        .filter(|r| !r.prerelease && r.digest(platform).is_some())
        .filter_map(|r| read(&r.tag).filter(|v| *v >= floor).map(|v| (v, r)))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, r)| r)
        .ok_or_else(|| {
            ReleaseError::Missing(format!(
                "no {} release at or above {} has a {} archive",
                client.name(),
                client.floor(),
                platform.target()
            ))
        })
}

/// Reads GitHub, anonymously, through the endpoint allowlist, following no
/// redirects.
#[derive(Debug, Clone)]
pub struct Github {
    pub(super) inner: reqwest::Client,
}

#[derive(Deserialize)]
pub(super) struct ApiRelease {
    pub(super) tag_name: String,
    #[serde(default)]
    pub(super) draft: bool,
    #[serde(default)]
    pub(super) prerelease: bool,
    #[serde(default)]
    pub(super) assets: Vec<ApiAsset>,
}

#[derive(Deserialize)]
pub(super) struct ApiAsset {
    pub(super) name: String,
    #[serde(default)]
    pub(super) digest: Option<String>,
}

impl Github {
    /// A client.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError::Client`] when TLS cannot be set up.
    pub fn new() -> Result<Self, ReleaseError> {
        let inner = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("erpc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ReleaseError::Client(e.to_string()))?;
        Ok(Self { inner })
    }

    pub(super) async fn get(&self, url: &str, accept: &str) -> Result<String, ReleaseError> {
        erpc_core::endpoints::ensure_service_url(url)
            .map_err(|e| ReleaseError::Endpoint(e.to_string()))?;
        let response = self
            .inner
            .get(url)
            .header(reqwest::header::ACCEPT, accept)
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|e| ReleaseError::Transport(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(ReleaseError::Status {
                status: status.as_u16(),
                url: url.to_owned(),
            });
        }
        response
            .text()
            .await
            .map_err(|e| ReleaseError::Transport(e.to_string()))
    }

    /// `client`'s releases, with each Linux archive's digest; commits are
    /// not read.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError`] when GitHub cannot be read.
    pub async fn releases(&self, client: Client) -> Result<Vec<Release>, ReleaseError> {
        let text = self
            .get(client.releases_url(), "application/vnd.github+json")
            .await?;
        let listed: Vec<ApiRelease> =
            serde_json::from_str(&text).map_err(|e| ReleaseError::Malformed(e.to_string()))?;
        Ok(listed
            .into_iter()
            .filter(|r| !r.draft)
            .map(|r| from_api(client, r))
            .collect())
    }

    /// The commit `client`'s `tag` points at, through an annotated tag too.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError`] for a tag erpc does not read, or when GitHub
    /// cannot be read or answers with something that is not a commit.
    pub async fn commit(&self, client: Client, tag: &str) -> Result<String, ReleaseError> {
        if read(tag).is_none() {
            return Err(ReleaseError::Tag(tag.to_owned()));
        }
        let sha = self
            .get(
                &format!("{}/commits/{tag}", client.api()),
                "application/vnd.github.sha",
            )
            .await?;
        let sha = sha.trim().to_owned();
        if is_commit(&sha) {
            Ok(sha)
        } else {
            Err(ReleaseError::Malformed(format!(
                "{} {tag} did not resolve to a commit",
                client.name()
            )))
        }
    }
}

pub(super) fn from_api(client: Client, r: ApiRelease) -> Release {
    let mut sha256 = BTreeMap::new();
    for platform in [Platform::X86_64, Platform::Aarch64] {
        let name = archive_name(client, &r.tag_name, platform);
        if let Some(digest) = r
            .assets
            .iter()
            .find(|a| a.name == name)
            .and_then(|a| a.digest.as_deref())
            .and_then(|d| d.strip_prefix("sha256:"))
            .filter(|d| is_sha256(d))
        {
            sha256.insert(platform.target().to_owned(), digest.to_owned());
        }
    }
    Release {
        tag: r.tag_name,
        prerelease: r.prerelease,
        commit: String::new(),
        sha256,
    }
}

/// Where a pin came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// GitHub, read now.
    Live,
    /// The carried snapshot, because GitHub could not be read (the reason).
    Snapshot(String),
}
