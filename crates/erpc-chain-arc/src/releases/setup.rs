// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    API, BTreeMap, Deserialize, FLOOR, Platform, RELEASES_URL, Release, ReleaseError, TIMEOUT,
    archive_name, floor, is_sha256, read, snapshot,
};

/// A commit id: 40 lowercase hex digits.
#[must_use]
pub fn is_commit(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The release to install: `wanted` when given (it must exist, be at or
/// above the floor, and have an archive for `platform`), else the newest
/// that is not a pre-release.
///
/// # Errors
///
/// Returns [`ReleaseError`] naming what does not fit.
pub fn choose<'a>(
    releases: &'a [Release],
    wanted: Option<&str>,
    platform: Platform,
) -> Result<&'a Release, ReleaseError> {
    let floor = floor();
    if let Some(tag) = wanted {
        let version = read(tag).ok_or_else(|| ReleaseError::Tag(tag.to_owned()))?;
        if version < floor {
            return Err(ReleaseError::BelowFloor(tag.to_owned()));
        }
        let release = releases
            .iter()
            .find(|r| r.tag == tag)
            .ok_or_else(|| ReleaseError::Missing(format!("arc-node has no release {tag}")))?;
        if release.digest(platform).is_none() {
            return Err(ReleaseError::Missing(format!(
                "{tag} has no {} archive with a digest",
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
                "no arc-node release at or above {FLOOR} has a {} archive",
                platform.target()
            ))
        })
}

/// A release that changes what is on disk, and the step it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    /// The first release that needs the step.
    pub at: &'static str,
    /// What the step is.
    pub step: &'static str,
}

/// Every release that needs a step of its own when a node moves across it.
pub(super) const MIGRATIONS: &[Migration] = &[Migration {
    at: "v0.8.0",
    step: "the execution layer's storage moves to V2: stop both layers, run \
           `arc-node-execution db --datadir <datadir> --chain <chain> migrate-v2`, \
           start the execution layer alone until eth_syncing is false, then the consensus layer",
}];

/// The migrations a move from `from` to `to` crosses, in either direction.
/// A tag erpc cannot read crosses nothing it knows of.
#[must_use]
pub fn migrations_between(from: &str, to: &str) -> Vec<Migration> {
    let (Some(a), Some(b)) = (read(from), read(to)) else {
        return Vec::new();
    };
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    MIGRATIONS
        .iter()
        .filter(|m| read(m.at).is_some_and(|at| low < at && at <= high))
        .copied()
        .collect()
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

    /// The releases, with each Linux archive's digest; commits are not read.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError`] when GitHub cannot be read.
    pub async fn releases(&self) -> Result<Vec<Release>, ReleaseError> {
        let text = self
            .get(RELEASES_URL, "application/vnd.github+json")
            .await?;
        let listed: Vec<ApiRelease> =
            serde_json::from_str(&text).map_err(|e| ReleaseError::Malformed(e.to_string()))?;
        Ok(listed
            .into_iter()
            .filter(|r| !r.draft)
            .map(from_api)
            .collect())
    }

    /// The commit `tag` points at, through an annotated tag too.
    ///
    /// # Errors
    ///
    /// Returns [`ReleaseError`] for a tag erpc does not read, or when GitHub
    /// cannot be read or answers with something that is not a commit.
    pub async fn commit(&self, tag: &str) -> Result<String, ReleaseError> {
        if read(tag).is_none() {
            return Err(ReleaseError::Tag(tag.to_owned()));
        }
        let sha = self
            .get(
                &format!("{API}/commits/{tag}"),
                "application/vnd.github.sha",
            )
            .await?;
        let sha = sha.trim().to_owned();
        if is_commit(&sha) {
            Ok(sha)
        } else {
            Err(ReleaseError::Malformed(format!(
                "{tag} did not resolve to a commit"
            )))
        }
    }
}

pub(super) fn from_api(r: ApiRelease) -> Release {
    let mut sha256 = BTreeMap::new();
    for platform in [Platform::X86_64, Platform::Aarch64] {
        let name = archive_name(&r.tag_name, platform);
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

/// The release to pin, with its commit: chosen from GitHub, or from the
/// carried snapshot when GitHub cannot be read.
///
/// # Errors
///
/// Returns [`ReleaseError`] when no release fits, or the snapshot's entry
/// has no commit.
pub async fn pin(
    github: &Github,
    wanted: Option<&str>,
    platform: Platform,
) -> Result<(Release, Source), ReleaseError> {
    let live = async {
        let releases = github.releases().await?;
        let mut release = choose(&releases, wanted, platform)?.clone();
        release.commit = github.commit(&release.tag).await?;
        Ok::<_, ReleaseError>(release)
    };
    match live.await {
        Ok(release) => Ok((release, Source::Live)),
        // A release that does not fit is the answer, not a reason to fall back.
        Err(
            e @ (ReleaseError::Tag(_) | ReleaseError::BelowFloor(_) | ReleaseError::Missing(_)),
        ) => Err(e),
        Err(e) => {
            let s = snapshot();
            let release = choose(&s.releases, wanted, platform)?.clone();
            if !is_commit(&release.commit) {
                return Err(ReleaseError::Missing(format!(
                    "the carried copy has no commit for {}",
                    release.tag
                )));
            }
            Ok((release, Source::Snapshot(e.to_string())))
        }
    }
}
