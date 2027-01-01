// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    FindingId, Firewall, FirewallEvidence, Item, Jail, Line, Nftables, Open, Ports, Posture, Row,
    Rows, Service, Ssh, Switch, Todo, Topic, View, filtered, listed, listed_refs, sentence,
};

impl View {
    /// The three groups, from the evidence, with the first in the order of
    /// `ranked`.
    pub(super) fn of(posture: &Posture, ranked: &[FindingId]) -> Self {
        let mut view = Self::default();
        // Whether both families drop by default, and whether either could
        // be read at all: what the line under open ports may say.
        let families = posture
            .firewall
            .as_ref()
            .filter(|firewall| !firewall.truncated)
            .map(|firewall| [firewall.ipv4, firewall.ipv6]);
        let both_drop = families == Some([FirewallEvidence::InputDefaultDrop; 2]);
        // Without the section, "no nftables tables" is a reading too.
        let firewall_read = match &posture.firewall {
            Some(_) => {
                families.is_some_and(|families| !families.contains(&FirewallEvidence::Unknown))
            }
            None => matches!(posture.nftables, Nftables::NoTablesObserved),
        };
        view.firewall(posture.firewall.as_ref(), &posture.nftables);
        view.jail(posture.fail2ban);
        view.ssh(posture.ssh.as_ref());
        match &posture.ports {
            Some(ports) => view.ports(ports, both_drop, firewall_read),
            None => view.rpc_port(posture.listeners, both_drop, firewall_read),
        }
        view.metadata(posture.metadata.as_ref());
        view.updates(posture.updates.as_ref());
        view.keys(posture.keys.as_ref());
        view.rank(ranked);
        view
    }

    pub(super) fn need(&mut self, topic: Topic, text: String, lines: Vec<Line>, todo: Vec<Todo>) {
        self.look.push(Item {
            topic,
            text,
            lines,
            todo,
        });
    }

    pub(super) fn unknown(&mut self, topics: &'static [Topic], text: String, todo: Todo) {
        self.open.push(Open { topics, text, todo });
    }

    /// Puts what needs a look in order: the key search's findings first
    /// (ERPC never sees them, and a key in plain text can lose funds at
    /// once), then the order of `ranked`, then the rest in the fixed order.
    /// A ranked finding that no result here speaks to is listed in its own
    /// words, so nothing the report ranked is left out.
    pub(super) fn rank(&mut self, ranked: &[FindingId]) {
        for &id in ranked {
            let topics = Topic::of(id);
            let spoken = if topics.is_empty() {
                !self.open.is_empty()
            } else {
                self.look.iter().any(|item| topics.contains(&item.topic))
                    || self
                        .open
                        .iter()
                        .any(|open| open.topics.iter().any(|topic| topics.contains(topic)))
            };
            if !spoken && !self.look.iter().any(|item| item.topic == Topic::Ranked(id)) {
                self.need(
                    Topic::Ranked(id),
                    sentence(&id.label()),
                    Vec::new(),
                    Vec::new(),
                );
            }
        }
        self.look.sort_by_key(|item| {
            (
                item.topic != Topic::Keys,
                ranked
                    .iter()
                    .position(|id| item.topic.named_by(*id))
                    .unwrap_or(usize::MAX),
                item.topic.order(),
            )
        });
    }

    pub(super) fn firewall(&mut self, firewall: Option<&Firewall>, nftables: &Nftables) {
        const OPEN: &[Topic] = &[Topic::Firewall];
        let rules = || Todo::Run("sudo nft list ruleset".to_owned());
        let Some(firewall) = firewall else {
            match nftables {
                Nftables::NoTablesObserved => self.need(
                    Topic::Firewall,
                    t!("node_check.view_firewall_no_tables"),
                    Vec::new(),
                    vec![Todo::Words(t!("node_check.view_firewall_set_up"))],
                ),
                Nftables::TablesPresent | Nftables::NotObserved => {
                    self.unknown(OPEN, t!("node_check.view_firewall_absent"), rules());
                }
            }
            return;
        };
        // A section that ran out of room judges nothing.
        let judged = |evidence| {
            if firewall.truncated {
                FirewallEvidence::Unknown
            } else {
                evidence
            }
        };
        let (ipv4, ipv6) = (judged(firewall.ipv4), judged(firewall.ipv6));
        // One line for both families when they agree.
        let mut said = Vec::new();
        for evidence in [ipv4, ipv6] {
            if said.contains(&evidence) {
                continue;
            }
            said.push(evidence);
            let families = match (ipv4 == evidence, ipv6 == evidence) {
                (true, true) => "IPv4/IPv6",
                (true, false) => "IPv4",
                (false, _) => "IPv6",
            };
            match evidence {
                FirewallEvidence::InputDefaultDrop => self
                    .fine
                    .push(t!("node_check.view_firewall_drops", families = families)),
                FirewallEvidence::NoInputFilterHook => self.need(
                    Topic::Firewall,
                    t!("node_check.view_firewall_none", families = families),
                    Vec::new(),
                    vec![Todo::Words(t!("node_check.view_firewall_set_up"))],
                ),
                FirewallEvidence::InputFilterHook => self.need(
                    Topic::Firewall,
                    t!("node_check.view_firewall_accepts", families = families),
                    Vec::new(),
                    vec![rules()],
                ),
                FirewallEvidence::ConfiguredDropOrRejectRule => self.need(
                    Topic::Firewall,
                    t!("node_check.view_firewall_rules_only", families = families),
                    Vec::new(),
                    vec![rules()],
                ),
                FirewallEvidence::Unknown => self.unknown(
                    OPEN,
                    t!("node_check.view_firewall_unknown", families = families),
                    rules(),
                ),
            }
        }
    }

    pub(super) fn jail(&mut self, jail: Option<Jail>) {
        const OPEN: &[Topic] = &[Topic::Jail];
        let status = || Todo::Run("sudo fail2ban-client status sshd".to_owned());
        match jail {
            Some(Jail::SshdJailObserved) => self.fine.push(t!("node_check.view_jail_ok")),
            Some(Jail::SshdJailNotListed) => self.need(
                Topic::Jail,
                t!("node_check.view_jail_missing"),
                Vec::new(),
                vec![Todo::Words(t!("node_check.view_jail_fix"))],
            ),
            Some(Jail::Unknown) => {
                self.unknown(OPEN, t!("node_check.view_jail_unknown"), status());
            }
            None => self.unknown(OPEN, t!("node_check.view_jail_absent"), status()),
        }
    }

    pub(super) fn ssh(&mut self, ssh: Option<&Ssh>) {
        const OPEN: &[Topic] = &[Topic::SshAuth];
        let dump = || {
            Todo::Run(
                "sudo sshd -T | grep -Ei '^(password|kbdinteractive)authentication'".to_owned(),
            )
        };
        let Some(ssh) = ssh else {
            self.unknown(OPEN, t!("node_check.view_ssh_absent"), dump());
            return;
        };
        let state = |switch| match switch {
            Switch::Enabled => 2,
            Switch::Unknown => 1,
            Switch::Disabled => 0,
        };
        let (password, keyboard) = (state(ssh.password), state(ssh.keyboard_interactive));
        let text = match (password == 2, keyboard == 2) {
            (true, true) => Some(t!("node_check.view_ssh_both")),
            (true, false) => Some(t!("node_check.view_ssh_password")),
            (false, true) => Some(t!("node_check.view_ssh_keyboard")),
            (false, false) => None,
        };
        // Which setting was not read, by name.
        let unread = match (password == 1, keyboard == 1) {
            (true, true) => Some(t!("node_check.view_ssh_unread_both")),
            (true, false) => Some(t!("node_check.view_ssh_unread")),
            (false, true) => Some(t!("node_check.view_ssh_unread_keyboard")),
            (false, false) => None,
        };
        let allowed = text.is_some();
        if let Some(text) = text {
            // What SSH uses is the first value it reads, and it reads the
            // files under sshd_config.d first where sshd_config includes
            // them at its start: a line in sshd_config can change nothing.
            self.need(
                Topic::SshAuth,
                text,
                Vec::new(),
                vec![
                    dump(),
                    Todo::Words(t!("node_check.view_ssh_drop_in")),
                    Todo::Words(t!("node_check.view_ssh_reload")),
                ],
            );
        }
        if let Some(unread) = unread {
            self.unknown(OPEN, unread, dump());
        } else if !allowed {
            // On disk, for this login's connection: the running server and
            // other logins may differ.
            self.unknown(
                OPEN,
                t!("node_check.view_ssh_configured_off"),
                Todo::Words(t!("node_check.view_ssh_try")),
            );
        }
    }

    pub(super) fn ports(&mut self, ports: &Ports, both_drop: bool, firewall_read: bool) {
        let sockets = || Todo::Run("sudo ss -tulpn".to_owned());
        let rows = Rows::of(ports);
        if !rows.all.is_empty() || !rows.interface.is_empty() {
            // A port bound on all addresses and on one counts once.
            let mut distinct: Vec<(&str, u16)> = rows
                .all
                .iter()
                .chain(&rows.interface)
                .map(|row| (row.protocol, row.port.port))
                .collect();
            distinct.sort_unstable();
            distinct.dedup();
            let count = distinct.len();
            let (text, lines) = match (rows.all.as_slice(), rows.interface.as_slice()) {
                ([one], _) if count == 1 => (
                    t!("node_check.view_listening_all_one", port = one.label()),
                    Vec::new(),
                ),
                ([], [one]) => (
                    t!(
                        "node_check.view_listening_interface_one",
                        port = one.label()
                    ),
                    Vec::new(),
                ),
                (all, interface) => (tn!("node_check.view_listening_many", count), {
                    let mut lines = Vec::new();
                    if !all.is_empty() {
                        lines.push(t!("node_check.view_listening_all", ports = listed(all)));
                    }
                    if !interface.is_empty() {
                        lines.push(t!(
                            "node_check.view_listening_interface",
                            ports = listed(interface)
                        ));
                    }
                    lines
                }),
            };
            let mut lines: Vec<Line> = lines.into_iter().map(Line::from).collect();
            lines.push(filtered(both_drop, firewall_read).into());
            self.need(
                Topic::Listeners,
                text,
                lines,
                vec![Todo::Run("sudo nft list ruleset".to_owned())],
            );
        }
        let redis: Vec<&Row> = rows
            .all
            .iter()
            .chain(&rows.interface)
            .filter(|row| {
                row.port
                    .services
                    .iter()
                    .any(|s| matches!(s, Service::Redis | Service::Valkey))
            })
            .collect();
        if !redis.is_empty() {
            self.need(
                Topic::Redis,
                t!("node_check.view_redis"),
                vec![listed_refs(&redis).into()],
                vec![Todo::Words(t!("node_check.view_redis_fix"))],
            );
        }
        let strangers = rows.with(Service::Unclassified);
        if !strangers.is_empty() {
            self.need(
                Topic::Unclassified,
                t!("node_check.view_unclassified"),
                vec![listed_refs(&strangers).into()],
                vec![sockets()],
            );
        }
        self.listening(ports, &rows);
    }
}
