// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::setup::{FILES_BUDGET, FILES_SHOWN, ModeCounts};
use super::*;

impl Metadata {
    /// The counts of the services' `EnvironmentFile` references (the named
    /// `.env` files alone, from a collector that counted no more).
    pub(in crate::node::server_security) fn environment_files(&self) -> &ModeCounts {
        self.environment_files.as_ref().unwrap_or(&self.service_env)
    }

    pub(in crate::node::server_security) fn has_environment_reference(&self) -> bool {
        self.environment_files().total() > 0 || self.service_env.total() > 0
    }

    /// Whether the listed files keep to their bounds and agree with the
    /// counts: no more paths of a kind, judged a way, than were counted so.
    /// A collector that ran out of room (`truncated`) counted only some.
    pub(in crate::node::server_security) fn files_valid(&self) -> bool {
        let spent: usize = self.files.iter().map(|file| file.path.len() + 3).sum();
        let bounded = self.files.len() <= FILES_SHOWN
            && spent <= FILES_BUDGET
            && self.files.iter().all(ServiceFile::valid)
            && (self.coverage != MetadataCoverage::Unknown
                || (self.files.is_empty()
                    && self.files_more.environment_file == 0
                    && self.files_more.credential == 0));
        bounded
            && (self.truncated
                || [
                    (FileSource::EnvironmentFile, self.environment_files()),
                    (FileSource::Credential, &self.credential_sources),
                ]
                .into_iter()
                .all(|(source, counts)| {
                    let mut paths: Vec<(&str, Option<bool>)> = self
                        .files
                        .iter()
                        .filter(|file| file.source == source)
                        .map(|file| (file.path.as_str(), file.broad()))
                        .collect();
                    paths.sort_unstable();
                    paths.dedup();
                    let judged = |broad| paths.iter().filter(|(_, b)| *b == broad).count();
                    judged(Some(false)) <= usize::from(counts.owner_only)
                        && judged(Some(true)) <= usize::from(counts.group_or_other_access)
                        && judged(None) <= usize::from(counts.unknown)
                }))
    }

    pub(in crate::node::server_security) fn valid(&self) -> bool {
        self.files_valid()
            && self.units_with_evidence <= 16
            && self
                .distinct_credential_sources
                .as_ref()
                .is_none_or(|declarations| {
                    declarations.valid(self.coverage != MetadataCoverage::Unknown)
                })
            && self.environment_files.as_ref().is_none_or(|files| {
                files.total() <= 64 && (self.truncated || self.service_env.total() <= files.total())
            })
            && self.service_env.total() <= 64
            && self.credential_sources.total() <= 64
            && match self.coverage {
                MetadataCoverage::Observed | MetadataCoverage::Partial => {
                    self.units_with_evidence > 0
                }
                MetadataCoverage::Unknown => {
                    self.units_with_evidence == 0
                        && self.service_env.total() == 0
                        && self.credential_sources.total() == 0
                        && self
                            .environment_files
                            .as_ref()
                            .is_none_or(|files| files.total() == 0)
                }
            }
    }

    pub(in crate::node::server_security) fn facts(&self) -> (&'static str, &'static str) {
        let complete = self.coverage == MetadataCoverage::Observed && !self.truncated;
        let environment = self.environment_files();
        (
            // Known owner-only counts describe the observed references. An
            // unreadable mode still prevents a mode classification.
            environment.fact(complete || environment.owner_only > 0),
            self.credential_sources.fact(complete),
        )
    }

    pub(in crate::node::server_security) fn describe(&self, text: &mut String) {
        if self.coverage == MetadataCoverage::Unknown {
            let _ = writeln!(
                text,
                "{} · {}",
                t!("node_check.file_modes"),
                t!("node_check.unknown")
            );
        } else {
            if self.coverage == MetadataCoverage::Partial {
                let _ = writeln!(text, "{}", t!("node_check.metadata_partial"));
            }
            if let Some(environment_files) = &self.environment_files {
                environment_files.describe(text, &t!("node_check.environment_files"));
            }
            self.service_env
                .describe(text, &t!("node_check.service_env"));
            if self.has_environment_reference() {
                let _ = writeln!(text, "{}", t!("node_check.environment_reference_review"));
            }
            self.credential_sources
                .describe(text, &t!("node_check.credential_sources"));
        }
        if let Some(declarations) = &self.distinct_credential_sources {
            declarations.describe(text);
        }
        if self.truncated {
            let _ = writeln!(text, "{}", t!("node_check.remote_truncated"));
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum UpdateStatus {
    Available,
    NoneInCachedCandidates,
    Unknown,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct Updates {
    pub(in crate::node::server_security) status: UpdateStatus,
    pub(in crate::node::server_security) packages: Option<u16>,
}

impl Updates {
    pub(in crate::node::server_security) fn valid(&self) -> bool {
        match self.status {
            UpdateStatus::Available => self.packages.is_some_and(|count| count > 0),
            UpdateStatus::NoneInCachedCandidates => self.packages == Some(0),
            UpdateStatus::Unknown => self.packages.is_none(),
        }
    }

    pub(in crate::node::server_security) fn describe(&self, text: &mut String) {
        let count = self.packages.unwrap_or_default();
        let label = match self.status {
            UpdateStatus::Available => t!("node_check.update_available", count = count),
            UpdateStatus::NoneInCachedCandidates => t!("node_check.update_none_cached"),
            UpdateStatus::Unknown => t!("node_check.unknown"),
        };
        let _ = writeln!(text, "{} · {label}", t!("node_check.update_status"));
    }
}
