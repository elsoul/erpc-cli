// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Posture {
    pub(super) fn valid(&self) -> bool {
        self.ports.as_ref().is_none_or(Ports::valid)
            && self.metadata.as_ref().is_none_or(Metadata::valid)
            && self.updates.as_ref().is_none_or(Updates::valid)
            && self.keys.as_ref().is_none_or(posture_keys::Keys::valid)
    }

    /// The local findings, by id, for `localFindings`: the `EnvironmentFile`
    /// policy review, then those the key search raises.
    pub(super) fn local_findings(&self) -> Vec<&'static str> {
        let mut ids = Vec::new();
        if self
            .metadata
            .as_ref()
            .is_some_and(Metadata::has_environment_reference)
        {
            ids.push("review_env_file_use");
        }
        if let Some(keys) = &self.keys {
            ids.extend(keys.findings());
        }
        ids
    }

    pub(super) fn report(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(
            text,
            "{}\n{}",
            super::super::check::summary(self.listeners),
            self.nftables.report()
        );
        if let Some(ports) = &self.ports {
            ports.describe(&mut text);
        }
        if let Some(ssh) = &self.ssh {
            ssh.describe(&mut text);
        }
        if let Some(firewall) = &self.firewall {
            firewall.describe(&mut text);
        }
        if let Some(jail) = self.fail2ban {
            jail.describe(&mut text);
        }
        if let Some(metadata) = &self.metadata {
            metadata.describe(&mut text);
        }
        if let Some(updates) = &self.updates {
            updates.describe(&mut text);
        }
        if let Some(keys) = &self.keys {
            keys.describe(&mut text);
        }
        text.push_str(&t!("node_check.remote_limits"));
        text
    }

    pub(super) fn billing_facts(&self) -> serde_json::Value {
        let (tcp, udp) = self
            .ports
            .as_ref()
            .map_or(("unknown", "unknown"), Ports::facts);
        let (redis_binding, daemon_review) = self
            .ports
            .as_ref()
            .map_or(("unknown", "unknown"), Ports::category_facts);
        let (service_env, credential_sources) = self
            .metadata
            .as_ref()
            .map_or(("unknown", "unknown"), Metadata::facts);
        serde_json::json!({
            "listeners": self.listeners,
            "nftables": self.nftables,
            "tcp": tcp,
            "udp": udp,
            "redis_binding": redis_binding,
            "daemon_review": daemon_review,
            "ssh_password": self.ssh.as_ref().map_or(Switch::Unknown, |ssh| ssh.password.billing_fact()),
            "ssh_keyboard_interactive": self.ssh.as_ref().map_or(Switch::Unknown, |ssh| ssh.keyboard_interactive.billing_fact()),
            "firewall_ipv4": self.firewall.as_ref().map_or(FirewallEvidence::Unknown, |filter| filter.ipv4),
            "firewall_ipv6": self.firewall.as_ref().map_or(FirewallEvidence::Unknown, |filter| filter.ipv6),
            "fail2ban": self.fail2ban.unwrap_or(Jail::Unknown),
            "service_env": service_env,
            "credential_sources": credential_sources,
            "updates": self.updates.as_ref().map_or(UpdateStatus::Unknown, |updates| updates.status),
        })
    }
}

/// How the check logs in to `rental` at `address`, from `identity` (the
/// key erpc logs in with) and the host key it checks: `--host-key` with
/// `--ssh-user`, else erpc's pin of this VPS (or of the server kept in the
/// ERPC account at its address) from `pinned`. When it cannot,
/// a line for each piece it lacks. Read on this machine only: nothing
/// reaches the server or the account.
pub(super) fn login(
    (rental, address): (Server, Ipv4Addr),
    explicit_key: Option<(&str, &str)>,
    identity: Option<erpc_ssh::Identity>,
    pinned: impl FnOnce(&str, u64) -> Option<HostLogin>,
) -> Result<erpc_ssh::Target, String> {
    let host = address.to_string();
    let host_login = match explicit_key {
        Some((key, user)) => erpc_ssh::HostKey::parse(key)
            .map(|host_key| HostLogin {
                host_key,
                user: user.to_owned(),
                port: 22,
            })
            .map_err(|_| t!("node_check.login_bad_host_key")),
        None => (rental.kind == Kind::Vps)
            .then(|| pinned(&host, rental.id))
            .flatten()
            .ok_or_else(|| {
                t!(
                    "node_check.login_no_pin",
                    kind = rental.kind.flag(),
                    id = rental.id
                )
            }),
    };
    match (identity, host_login) {
        (Some(identity), Ok(host_login)) => Ok(host_login.target(host, identity)),
        (identity, host_login) => {
            let mut missing = Vec::new();
            if identity.is_none() {
                missing.push(t!("node_check.login_no_identity"));
            }
            missing.extend(host_login.err());
            Err(missing.join("\n"))
        }
    }
}

/// [`login`] with this machine's key and pins.
pub(super) fn login_here(
    rental: Server,
    address: Ipv4Addr,
    explicit_key: Option<(&str, &str)>,
) -> Result<erpc_ssh::Target, String> {
    login(
        (rental, address),
        explicit_key,
        crate::ai::vps_access::security_identity(),
        crate::ai::vps_access::security_pin,
    )
}

/// Stops a run that cannot log in to `server` before anything is asked or
/// quoted, saying which piece is missing.
pub(super) fn able_to_log_in(
    server: &EligibleServer,
    login: Result<erpc_ssh::Target, String>,
) -> Result<(), Outcome> {
    login.map(drop).map_err(|missing| {
        Outcome::Failed(format!(
            "{}\n{missing}",
            t!(
                "node_check.login_unavailable",
                server = server.rental.canonical_id()
            )
        ))
    })
}

pub(super) fn observe_remote(
    server: &AuthorizedServer,
    explicit_key: Option<(&str, &str)>,
) -> Result<Posture, Outcome> {
    // Read again for the verified address: what was found before the
    // questions may have changed since.
    let target = login_here(server.rental, server.address, explicit_key).map_err(|missing| {
        Outcome::Failed(format!("{}\n{missing}", t!("node_check.remote_failed")))
    })?;
    collect_posture(&target).map_err(|failure| Outcome::Failed(failure.message()))
}

#[derive(Debug)]
pub(super) enum PostureFailure {
    HostConfig,
    Capture(erpc_ssh::PrivateCaptureError),
    InvalidJson,
    InvalidPosture,
}

impl PostureFailure {
    pub(super) fn message(&self) -> String {
        format!(
            "{}\n{} [{}]",
            t!("node_check.remote_failed"),
            self.reason(),
            self.code()
        )
    }

    pub(super) fn code(&self) -> &'static str {
        match self {
            Self::HostConfig => "ssh_config",
            Self::Capture(failure) => failure.code(),
            Self::InvalidJson => "invalid_json",
            Self::InvalidPosture => "invalid_posture",
        }
    }

    pub(super) fn reason(&self) -> String {
        use erpc_ssh::PrivateCaptureError as Capture;

        match self {
            Self::HostConfig => t!("node_check.diag_config"),
            Self::InvalidJson => t!("node_check.diag_json"),
            Self::InvalidPosture => t!("node_check.diag_posture"),
            Self::Capture(error) => match error {
                Capture::InvalidLimits => t!("node_check.diag_invalid_limits"),
                Capture::Start => t!("node_check.diag_start"),
                Capture::Io => t!("node_check.diag_io"),
                Capture::Timeout => t!("node_check.diag_timeout"),
                Capture::OutputLimit => t!("node_check.diag_output_limit"),
                Capture::HostKey => t!("node_check.diag_host_key"),
                Capture::AgentDenied => t!("node_check.diag_agent"),
                Capture::AuthenticationDenied => t!("node_check.diag_authentication"),
                Capture::TransportTimeout => t!("node_check.diag_transport_timeout"),
                Capture::TransportFailure => t!("node_check.diag_transport_failure"),
                Capture::SshExit => t!("node_check.diag_ssh_exit"),
                Capture::Exit(status) => t!("node_check.diag_exit", status = status),
                Capture::UnexpectedStderr => t!("node_check.diag_stderr"),
            },
        }
    }
}

pub(super) fn decode_posture(output: &[u8]) -> Result<Posture, PostureFailure> {
    let posture: Posture = serde_json::from_slice(output).map_err(|error| {
        if error.is_syntax() || error.is_eof() {
            PostureFailure::InvalidJson
        } else {
            PostureFailure::InvalidPosture
        }
    })?;
    if !posture.valid() {
        return Err(PostureFailure::InvalidPosture);
    }
    Ok(posture)
}

pub(super) fn collect_posture(target: &erpc_ssh::Target) -> Result<Posture, PostureFailure> {
    let session = erpc_ssh::Session::open(target).map_err(|_| PostureFailure::HostConfig)?;
    let result = session.run_posture().map_err(PostureFailure::Capture)?;
    decode_posture(result.expose())
}

pub(super) fn select_server(
    servers: Vec<EligibleServer>,
    selection: Option<(Kind, u64)>,
) -> Result<Option<EligibleServer>, Outcome> {
    let mut servers = servers;
    if let Some((kind, id)) = selection {
        return servers
            .into_iter()
            .find(|server| server.rental == (Server { kind, id }))
            .map(Some)
            .ok_or_else(|| Outcome::Failed(t!("node_check.server_ineligible")));
    }
    let mut picker = cliclack::select(t!("node_check.select_server"))
        .item(None, t!("node_check.cancel"), "")
        .initial_value(None);
    for (index, server) in servers.iter().enumerate() {
        picker = picker.item(Some(index), server.label(), "");
    }
    match picker.interact() {
        Ok(Some(index)) => Ok(Some(servers.swap_remove(index))),
        Ok(None) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Ok(None),
        Err(_) => Err(Outcome::Failed(t!("node_check.menu_failed"))),
    }
}

pub(super) fn inspection_scope(server: &EligibleServer) -> String {
    format!(
        "{}\n{}\n{}\n{}",
        t!("node_check.remote_scope", server = server.label()),
        t!("node_check.keys_scope"),
        t!("node_check.readonly_sudo"),
        t!("node_check.authorization"),
    )
}
