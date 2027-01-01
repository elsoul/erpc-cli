// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Client, Github, Platform, Release, ReleaseError, Source, choose, is_commit, snapshot};

/// `client`'s release to pin, with its commit: chosen from GitHub, or from
/// the carried snapshot when GitHub cannot be read.
///
/// # Errors
///
/// Returns [`ReleaseError`] when no release fits, or the snapshot's entry
/// has no commit.
pub async fn pin(
    github: &Github,
    client: Client,
    wanted: Option<&str>,
    platform: Platform,
) -> Result<(Release, Source), ReleaseError> {
    let live = async {
        let releases = github.releases(client).await?;
        let mut release = choose(client, &releases, wanted, platform)?.clone();
        release.commit = github.commit(client, &release.tag).await?;
        Ok::<_, ReleaseError>(release)
    };
    match live.await {
        Ok(release) => Ok((release, Source::Live)),
        // A release that does not fit is the answer, not a reason to fall back.
        Err(
            e @ (ReleaseError::Tag(_) | ReleaseError::BelowFloor { .. } | ReleaseError::Missing(_)),
        ) => Err(e),
        Err(e) => {
            let s = snapshot();
            let release = choose(client, s.of(client), wanted, platform)?.clone();
            if !is_commit(&release.commit) {
                return Err(ReleaseError::Missing(format!(
                    "the carried copy has no commit for {} {}",
                    client.name(),
                    release.tag
                )));
            }
            Ok((release, Source::Snapshot(e.to_string())))
        }
    }
}
