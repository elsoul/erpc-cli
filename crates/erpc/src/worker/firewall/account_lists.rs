// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{ACCOUNT_SSH_MAX, Cidr, CliError, Code, Env, IpAddr, Manifest, Port, failed, kept};

/// The word `--to` takes for `to`.
pub(super) const fn port_arg(to: Port) -> &'static str {
    match to {
        Port::Ssh => "ssh",
        Port::App => "app",
    }
}

/// Whether `cidr` is one address, as SSH takes them.
pub(super) fn is_single(cidr: &Cidr) -> bool {
    cidr.prefix() == if cidr.address().is_ipv4() { 32 } else { 128 }
}

/// `cidr` as the account takes it: an IPv4-mapped IPv6 address in hex
/// (`::ffff:102:304`), which the account's form has, not dotted as Rust
/// writes it; every other address as erpc writes it.
pub(crate) fn account_text(cidr: &Cidr) -> String {
    if let IpAddr::V6(v6) = cidr.address()
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        let [a, b, c, d] = v4.octets();
        return format!(
            "::ffff:{:x}:{:x}/{}",
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
            cidr.prefix()
        );
    }
    cidr.to_string()
}

/// `list` as written to the account: each address the account holds
/// already (`raw`) in its own text, a new one as the account takes it
/// ([`account_text`]).
pub(crate) fn written_text(raw: &[String], list: &[Cidr]) -> Vec<String> {
    list.iter()
        .map(|cidr| {
            raw.iter()
                .find(|e| Cidr::parse_any(e).is_ok_and(|c| c == *cidr))
                .cloned()
                .unwrap_or_else(|| account_text(cidr))
        })
        .collect()
}

/// The entries of the account's lists that erpc does not read as an
/// address with its prefix length (an address with bits set past its
/// prefix, or no address at all), each as the account has it. They are
/// never applied, and never dropped from the account without a word.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Unread {
    /// Of the list of who may reach SSH.
    pub(crate) ssh: Vec<String>,
    /// Of the list of who may reach the app.
    pub(crate) app: Vec<String>,
}

impl Unread {
    /// Those of `record`'s lists.
    pub(crate) fn of(record: &erpc_api::worker::EnvDetail) -> Self {
        let unread = |list: &[String]| -> Vec<String> {
            list.iter()
                .filter(|e| Cidr::parse_any(e).is_err())
                .cloned()
                .collect()
        };
        Self {
            ssh: unread(&record.facts.firewall.ssh_allow),
            app: unread(&record.facts.firewall.app_allow),
        }
    }
}

/// `env`'s lists with each address once, and a line for each list that
/// had one more than once: the meaning is the same, and the account's
/// record is written with each once.
pub(super) fn once_each(env: &Env) -> (Env, Vec<String>) {
    let mut env = env.clone();
    let mut said = Vec::new();
    for (to, list) in [
        (Port::Ssh, &mut env.firewall.ssh_allow),
        (Port::App, &mut env.firewall.app_allow),
    ] {
        let mut seen: Vec<Cidr> = Vec::new();
        let mut twice: Vec<String> = Vec::new();
        for cidr in core::mem::take(list) {
            if seen.contains(&cidr) {
                if !twice.contains(&cidr.to_string()) {
                    twice.push(cidr.to_string());
                }
            } else {
                seen.push(cidr);
            }
        }
        *list = seen;
        if !twice.is_empty() {
            let entries = twice.join(", ");
            said.push(match to {
                Port::Ssh => t!("worker_firewall.account_twice_ssh", entries),
                Port::App => t!("worker_firewall.account_twice_app", entries),
            });
        }
    }
    (env, said)
}

/// What stops the account's lists from being put on the server as they
/// are, all of it at once: for each list, every entry that stops it, as
/// `deny` takes it off; what each kind of problem is, said; and the ways
/// out besides `deny`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Stops {
    /// The entries of the SSH list that stop it, as `deny` takes them.
    pub(crate) ssh: Vec<String>,
    /// The entries of the app's list that stop it, as `deny` takes them.
    pub(crate) app: Vec<String>,
    /// What each kind of problem is.
    pub(super) said: Vec<String>,
    /// The ways out besides `deny`: a WAF, `run.port`.
    pub(super) also: Vec<String>,
}

impl Stops {
    /// Whether nothing stops the lists.
    pub(crate) fn is_empty(&self) -> bool {
        self.said.is_empty()
    }

    /// The `deny` commands that clear it, one per list, each naming every
    /// entry of its list that stops it.
    pub(super) fn commands(&self, scope: &str) -> String {
        [(Port::Ssh, &self.ssh), (Port::App, &self.app)]
            .into_iter()
            .filter(|(_, entries)| !entries.is_empty())
            .map(|(to, entries)| {
                format!(
                    "`erpc worker firewall deny --to {} {}{scope}`",
                    port_arg(to),
                    entries
                        .iter()
                        .map(|e| crate::worker::shell_word(e))
                        .collect::<Vec<_>>()
                        .join(" ")
                )
            })
            .collect::<Vec<_>>()
            .join(&t!("worker_firewall.stop_and"))
    }

    /// What is said of it: every problem, and every way out.
    pub(super) fn hint(&self, scope: &str) -> String {
        let mut hint = t!(
            "worker_firewall.account_stopped_hint",
            commands = self.commands(scope)
        );
        for also in &self.also {
            hint.push_str(&t!("worker_firewall.stop_or", also));
        }
        hint
    }

    /// The refusal: nothing was changed.
    pub(super) fn error(&self, scope: &str) -> CliError {
        failed(t!(
            "worker_firewall.account_stopped",
            problems = self.said.join(&t!("worker_firewall.stop_sep"))
        ))
        .hint(self.hint(scope))
    }
}

/// What stops `env`'s lists, kept in the account (`unread` the entries
/// erpc does not read), from being put on the server: an entry erpc does
/// not read, a network on the SSH list, everyone on the app's list with no
/// WAF in front of the app, and addresses on the app's list with no
/// `run.port` for them to reach. The account holds none of these to
/// erpc.toml's checks where they are written.
pub(crate) fn stops(m: &Manifest, env: &Env, unread: &Unread) -> Stops {
    let mut stops = Stops::default();
    let push = |list: &mut Vec<String>, entry: String| {
        if !list.contains(&entry) {
            list.push(entry);
        }
    };
    if !unread.ssh.is_empty() {
        let shown: Vec<String> = unread.ssh.iter().map(|e| kept::shown(e)).collect();
        stops.said.push(t!(
            "worker_firewall.stop_unread_ssh",
            entries = shown.join(", ")
        ));
        for e in shown {
            push(&mut stops.ssh, e);
        }
    }
    let networks: Vec<String> = env
        .firewall
        .ssh_allow
        .iter()
        .filter(|c| !is_single(c))
        .map(ToString::to_string)
        .collect();
    if !networks.is_empty() {
        stops.said.push(t!(
            "worker_firewall.stop_network",
            entries = networks.join(", ")
        ));
        for e in networks {
            push(&mut stops.ssh, e);
        }
    }
    if !unread.app.is_empty() {
        let shown: Vec<String> = unread.app.iter().map(|e| kept::shown(e)).collect();
        stops.said.push(t!(
            "worker_firewall.stop_unread_app",
            entries = shown.join(", ")
        ));
        for e in shown {
            push(&mut stops.app, e);
        }
    }
    let everyone: Vec<String> = env
        .firewall
        .app_allow
        .iter()
        .filter(|c| c.is_everyone())
        .map(ToString::to_string)
        .collect();
    if m.waf.is_none() && !everyone.is_empty() {
        stops.said.push(t!(
            "worker_firewall.stop_everyone",
            entries = everyone.join(", ")
        ));
        stops.also.push(t!("worker_firewall.stop_also_waf"));
        for e in everyone {
            push(&mut stops.app, e);
        }
    }
    if m.run.port.is_none() && !(env.firewall.app_allow.is_empty() && unread.app.is_empty()) {
        stops.said.push(t!("worker_firewall.stop_no_port"));
        stops.also.push(t!("worker_firewall.stop_also_port"));
        for e in env.firewall.app_allow.iter().map(ToString::to_string) {
            push(&mut stops.app, e);
        }
    }
    stops
}

/// Refuses, before anything is changed or the server asked, lists of an
/// environment kept in the account that erpc would not put on the server
/// as they are ([`stops`], every problem at once, with the `deny` for each
/// list that clears it), and more than the account keeps in a list.
pub(crate) fn account_lists_usable(
    m: &Manifest,
    env: &Env,
    unread: &Unread,
    scope: &str,
) -> Result<(), CliError> {
    let stopped = stops(m, env, unread);
    if !stopped.is_empty() {
        return Err(stopped.error(scope));
    }
    for (to, list) in [
        (Port::Ssh, &env.firewall.ssh_allow),
        (Port::App, &env.firewall.app_allow),
    ] {
        if list.len() > ACCOUNT_SSH_MAX {
            return Err(CliError::new(
                Code::Usage,
                t!(
                    "worker_firewall.account_list_too_long",
                    max = ACCOUNT_SSH_MAX,
                    count = list.len()
                ),
            )
            .hint(t!(
                "worker_firewall.account_list_too_long_hint",
                port = port_arg(to),
                scope
            )));
        }
    }
    Ok(())
}
