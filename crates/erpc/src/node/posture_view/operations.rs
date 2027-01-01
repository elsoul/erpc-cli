// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Access, Coverage, FileSource, Finding, Keys, Line, Metadata, MetadataCoverage, Ports, Row,
    Rows, Service, ServiceFile, Todo, Topic, UpdateStatus, Updates, View, chmod, env_todo,
    file_lines, filtered, listed_refs, more, posture_keys, readable, readable_by, sentence,
};

impl View {
    /// What the listening ports say once read: which listen inside the
    /// server only, whether the list was read whole, and which programs
    /// were not seen.
    pub(super) fn listening(&mut self, ports: &Ports, rows: &Rows<'_>) {
        const OPEN: &[Topic] = &[Topic::Listeners, Topic::Redis, Topic::Unclassified];
        const UNSEEN: &[Topic] = &[Topic::Redis, Topic::Unclassified];
        let sockets = || Todo::Run("sudo ss -tulpn".to_owned());
        let read = [&ports.tcp, &ports.udp].map(|group| group.coverage);
        // Inside the server only: a port no binding of which listens beyond
        // it, in a list of sockets read whole.
        let beyond: Vec<(&str, u16)> = rows
            .all
            .iter()
            .chain(&rows.interface)
            .map(|row| (row.protocol, row.port.port))
            .collect();
        let inside: Vec<&Row> = rows
            .loopback
            .iter()
            .filter(|row| !beyond.contains(&(row.protocol, row.port.port)))
            .collect();
        if !inside.is_empty() && !ports.truncated && read == [Coverage::Complete; 2] {
            self.fine.push(t!(
                "node_check.view_inside_only",
                ports = listed_refs(&inside)
            ));
        }
        if read.contains(&Coverage::Unknown) {
            self.unknown(OPEN, t!("node_check.view_ports_unread"), sockets());
        } else if ports.truncated || read.contains(&Coverage::Partial) {
            self.unknown(OPEN, t!("node_check.view_ports_partial"), sockets());
        } else if rows.is_empty() {
            self.fine.push(t!("node_check.view_no_ports"));
        }
        let unseen = rows.with(Service::Unknown);
        if !unseen.is_empty() {
            self.unknown(
                UNSEEN,
                t!(
                    "node_check.view_programs_unseen",
                    ports = listed_refs(&unseen)
                ),
                sockets(),
            );
        }
    }

    /// The older report's TCP 8899 result, when the collector listed no
    /// ports.
    pub(super) fn rpc_port(
        &mut self,
        listeners: erpc_api::node_check::Finding,
        both_drop: bool,
        firewall_read: bool,
    ) {
        use erpc_api::node_check::Finding as Rpc;

        self.unknown(
            &[Topic::Listeners, Topic::Redis, Topic::Unclassified],
            t!("node_check.view_ports_absent"),
            Todo::Run("sudo ss -tulpn".to_owned()),
        );
        match listeners {
            Rpc::ReviewBinding => self.need(
                Topic::Listeners,
                t!("node_check.view_rpc_open"),
                vec![filtered(both_drop, firewall_read).into()],
                vec![Todo::Run("sudo nft list ruleset".to_owned())],
            ),
            Rpc::LoopbackBinding => self.fine.push(t!("node_check.view_rpc_inside")),
            Rpc::NoListener | Rpc::Inconclusive => {}
        }
    }

    pub(super) fn metadata(&mut self, metadata: Option<&Metadata>) {
        const OPEN: &[Topic] = &[Topic::EnvFiles, Topic::Credentials];
        let services = || Todo::Words(t!("node_check.view_services_fix"));
        let Some(metadata) = metadata else {
            self.unknown(OPEN, t!("node_check.view_services_absent"), services());
            return;
        };
        match metadata.coverage {
            MetadataCoverage::Unknown => {
                self.unknown(OPEN, t!("node_check.view_services_unread"), services());
                return;
            }
            MetadataCoverage::Partial => {
                self.unknown(OPEN, t!("node_check.view_services_partial"), services());
            }
            MetadataCoverage::Observed if metadata.truncated => {
                self.unknown(OPEN, t!("node_check.view_services_partial"), services());
            }
            MetadataCoverage::Observed => {}
        }
        self.service_files(metadata);
        let environment = metadata.environment_files();
        let credentials = &metadata.credential_sources;
        let ls = || Todo::Words(t!("node_check.view_ls_fix"));
        if environment.unknown > 0 {
            self.unknown(
                &[Topic::EnvFiles],
                tn!("node_check.view_env_modes_unknown", environment.unknown),
                ls(),
            );
        }
        if credentials.unknown > 0 {
            self.unknown(
                &[Topic::Credentials],
                tn!("node_check.view_credentials_unknown", credentials.unknown),
                ls(),
            );
        }
        let complete = metadata.coverage == MetadataCoverage::Observed && !metadata.truncated;
        // Owner-only only when every source's mode was read, in metadata
        // read whole.
        if complete
            && credentials.owner_only > 0
            && credentials.group_or_other_access == 0
            && credentials.unknown == 0
        {
            self.fine.push(t!("node_check.view_credentials_owner"));
        }
        if complete && environment.total() == 0 && credentials.total() == 0 {
            self.fine.push(t!("node_check.view_services_none"));
        }
    }

    /// The services' files whose mode opens them to others, and the
    /// environment files they load at all: each with its lines.
    pub(super) fn service_files(&mut self, metadata: &Metadata) {
        let environment = metadata.environment_files();
        let credentials = &metadata.credential_sources;
        let files = |source| -> Vec<&ServiceFile> {
            let mut files: Vec<&ServiceFile> = metadata
                .files
                .iter()
                .filter(|file| file.source == source)
                .collect();
            files.sort_by_key(|file| match file.broad() {
                Some(true) => 0,
                None => 1,
                Some(false) => 2,
            });
            files
        };
        let env_files = files(FileSource::EnvironmentFile);
        if environment.group_or_other_access > 0 {
            let broad = environment.group_or_other_access;
            let text = if readable(&env_files, broad) {
                tn!("node_check.view_env_readable", broad)
            } else {
                tn!("node_check.view_env_open", broad)
            };
            let mut lines = file_lines(&env_files);
            lines.extend(more(metadata.files_more.environment_file));
            self.need(Topic::EnvFiles, text, lines, env_todo(&env_files, broad));
        } else if environment.total() > 0 {
            let mut lines = file_lines(&env_files);
            lines.extend(more(metadata.files_more.environment_file));
            self.need(
                Topic::EnvFiles,
                tn!("node_check.view_env_in_use", environment.total()),
                lines,
                vec![Todo::Words(t!("node_check.view_env_fix"))],
            );
        }
        let credential_files = files(FileSource::Credential);
        if credentials.group_or_other_access > 0 {
            let broad = credentials.group_or_other_access;
            let text = if readable(&credential_files, broad) {
                tn!("node_check.view_credentials_readable", broad)
            } else {
                tn!("node_check.view_credentials_open", broad)
            };
            let mut lines = file_lines(&credential_files);
            lines.extend(more(metadata.files_more.credential));
            self.need(
                Topic::Credentials,
                text,
                lines,
                vec![
                    chmod(&credential_files, broad),
                    Todo::Words(t!("node_check.view_chmod_group")),
                ],
            );
        }
    }

    pub(super) fn updates(&mut self, updates: Option<&Updates>) {
        const OPEN: &[Topic] = &[Topic::Updates];
        let list = || Todo::Run("sudo apt update && apt list --upgradable".to_owned());
        let Some(updates) = updates else {
            self.unknown(OPEN, t!("node_check.view_updates_absent"), list());
            return;
        };
        match updates.status {
            UpdateStatus::Available => self.need(
                Topic::Updates,
                tn!(
                    "node_check.view_updates",
                    updates.packages.unwrap_or_default()
                ),
                Vec::new(),
                vec![Todo::Run("sudo apt update && sudo apt upgrade".to_owned())],
            ),
            UpdateStatus::NoneInCachedCandidates => {
                self.fine.push(t!("node_check.view_updates_none"));
            }
            UpdateStatus::Unknown => {
                self.unknown(OPEN, t!("node_check.view_updates_unknown"), list());
            }
        }
    }

    pub(super) fn keys(&mut self, keys: Option<&Keys>) {
        const OPEN: &[Topic] = &[Topic::Keys];
        let again = || Todo::Words(t!("node_check.view_keys_fix"));
        let Some(keys) = keys else {
            self.unknown(OPEN, t!("node_check.view_keys_absent"), again());
            return;
        };
        for finding in Finding::ALL {
            let groups: Vec<_> = keys
                .groups
                .iter()
                .filter(|group| group.finding() == Some(finding))
                .collect();
            if groups.is_empty() {
                continue;
            }
            let (text, fix) = finding.words();
            let mut lines = Vec::new();
            for group in groups {
                let who = readable_by(group.access);
                lines.extend(
                    group.places.iter().map(|place| {
                        Line::Exact(format!("{} ({who})", posture_keys::shown(place)))
                    }),
                );
                if group.more > 0 {
                    lines.push(t!("node_check.key_more", count = group.more).into());
                }
            }
            self.need(
                Topic::Keys,
                sentence(&text),
                lines,
                vec![Todo::Words(sentence(&fix))],
            );
        }
        if keys
            .groups
            .iter()
            .any(|group| group.access == Access::World)
        {
            self.need(
                Topic::Keys,
                sentence(&t!("node_check.finding_key_world_readable")),
                vec![
                    t!(
                        "node_check.view_world_above",
                        who = readable_by(Access::World)
                    )
                    .into(),
                ],
                vec![Todo::Words(sentence(&t!(
                    "node_check.fix_key_world_readable"
                )))],
            );
        }
        // No line says the validator identity is fine: the search judges
        // only the copies its walk finds, and the file the validator was
        // given only when the walk reaches it. A copy others can read is a
        // finding above; an owner-only copy says nothing.
        match keys.coverage {
            posture_keys::Coverage::Complete => {
                if keys.groups.is_empty() {
                    self.fine.push(t!("node_check.view_keys_none"));
                }
            }
            posture_keys::Coverage::Partial => {
                if keys.groups.is_empty() {
                    self.fine.push(t!("node_check.view_keys_none_readable"));
                }
                self.unknown(OPEN, t!("node_check.view_keys_partial"), again());
            }
            posture_keys::Coverage::Unreadable => {
                self.unknown(OPEN, t!("node_check.view_keys_unreadable"), again());
            }
        }
    }
}
