// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Validation of `[env.<name>]` server facts, allowlists, data lines, and pending starts.

use std::collections::{BTreeMap, BTreeSet};

use crate::net::is_host;

use super::{Env, Firewall, Line, LineKind, MAX_ALLOW, Start, StartOf, is_slug};

/// What is wrong with where environment `name`'s server facts are kept,
/// when they are kept in the ERPC account.
fn account_problems(name: &str, env: &Env, out: &mut Vec<String>) {
    if env.account {
        if env.inventory.is_some() {
            out.push(format!(
                "env.{name}: its server facts are kept in the ERPC account (account = true), so \
                 they cannot also be kept in 1Password; remove inventory or account"
            ));
        }
        let written = env.written_facts();
        if !written.is_empty() {
            out.push(format!(
                "env.{name}: its server facts are kept in the ERPC account (account = true), so \
                 {} must not also be written here; remove {}",
                written.join(", "),
                if written.len() == 1 { "it" } else { "them" }
            ));
        }
    }
}

pub(super) fn env_problems(name: &str, env: &Env, out: &mut Vec<String>) {
    let at = |field: &str| format!("env.{name}.{field}");
    account_problems(name, env, out);
    if let Some(inventory) = &env.inventory {
        if !is_vault_id(&inventory.vault) {
            out.push(format!(
                "{}: `{}` must be a 26-character 1Password vault id, not a name: a name can be \
                 reassigned",
                at("inventory.vault"),
                inventory.vault
            ));
        }
        let written = env.written_facts();
        if !written.is_empty() {
            out.push(format!(
                "env.{name}: its server facts are kept in 1Password (inventory), so {} must not \
                 also be written here; remove {}",
                written.join(", "),
                if written.len() == 1 { "it" } else { "them" }
            ));
        }
    }
    if let Some(host) = &env.host
        && !is_host(host)
    {
        out.push(format!(
            "{}: `{host}` is not an IP address or a DNS name",
            at("host")
        ));
    }
    if let Some(user) = &env.ssh_user {
        let ok = !user.is_empty()
            && user.len() <= 32
            && user
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
            && user
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
        if !ok {
            out.push(format!(
                "{}: `{user}` is not a Linux user name",
                at("ssh_user")
            ));
        }
    }
    if env.ssh_port == Some(0) {
        out.push(format!("{}: 0 is not a port", at("ssh_port")));
    }
    if let Some(key) = &env.host_key {
        if env.host.is_none() {
            out.push(format!("{}: a host key needs a host", at("host_key")));
        }
        let shaped = key.lines().count() == 1
            && ["ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "sk-"]
                .iter()
                .any(|p| key.starts_with(p));
        if !shaped {
            out.push(format!(
                "{}: must be one OpenSSH public key line, such as `ssh-ed25519 AAAA…`",
                at("host_key")
            ));
        }
    }
    if let Some(resource) = &env.resource {
        let ok = !resource.id.is_empty()
            && resource.id.len() <= 64
            && resource
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !ok {
            out.push(format!(
                "{}: `{}` is not a resource id",
                at("resource.id"),
                resource.id
            ));
        }
        if let Some(region) = &resource.region
            && !is_slug(region, 32)
        {
            out.push(format!(
                "{}: `{region}` is not a region name",
                at("resource.region")
            ));
        }
    }
}

/// What is wrong with an environment's two allow lists. Everyone
/// (`0.0.0.0/0`, `::/0`) may reach a WAF's port, `behind_waf`, and nothing
/// else: SSH never, and an app's own port never.
pub(super) fn allow_problems(
    name: &str,
    firewall: &Firewall,
    behind_waf: bool,
    out: &mut Vec<String>,
) {
    for (field, list) in [
        ("ssh_allow", &firewall.ssh_allow),
        ("app_allow", &firewall.app_allow),
    ] {
        let at = format!("env.{name}.firewall.{field}");
        if list.len() > MAX_ALLOW {
            out.push(format!("{at}: at most {MAX_ALLOW} entries"));
        }
        let mut seen = BTreeSet::new();
        for cidr in list {
            if !seen.insert(cidr) {
                out.push(format!("{at}: {cidr} is listed twice"));
            }
            if cidr.is_everyone() && field == "app_allow" && !behind_waf {
                out.push(format!(
                    "{at}: {cidr} allows every address, which only an app behind a WAF may \
                     be open to: add [waf], or list the addresses that need access instead"
                ));
            } else if cidr.is_everyone() && field == "ssh_allow" {
                out.push(format!(
                    "{at}: {cidr} allows every address; list the addresses that need access \
                     instead"
                ));
            }
        }
    }
}

/// What is wrong with an environment's data lines, `at` naming them.
pub(super) fn line_problems(at: &str, lines: &[Line], out: &mut Vec<String>) {
    let mut kinds = BTreeSet::new();
    for line in lines {
        let id_ok = !line.id.is_empty() && line.id.bytes().all(|b| b.is_ascii_digit());
        if !id_ok || !(line.is_pending() || line.kind.endpoint_ok(&line.endpoint)) {
            out.push(format!(
                "{at}: a line is a numeric id and its endpoint (https://<host>; \
                 http://<address>:<port> for unlimited; 0.0.0.0:<port> for udp)"
            ));
        }
        if line.kind != LineKind::Udp && !line.sources.is_empty() {
            out.push(format!("{at}: only a UDP Forwarding line has sources"));
        }
        let mut sources = BTreeSet::new();
        for source in &line.sources {
            if !sources.insert(source) {
                out.push(format!("{at}: source {source} is listed twice"));
            }
        }
        if !kinds.insert(line.kind) {
            out.push(format!("{at}: one line of each kind"));
        }
    }
}

/// What is wrong with an environment's starts on record, `at` naming them.
pub(super) fn start_problems(at: &str, starting: &BTreeMap<StartOf, Start>, out: &mut Vec<String>) {
    for (of, start) in starting {
        let key_ok = start.key.len() == 32
            && start
                .key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let product_ok = !start.product.is_empty()
            && start.product.len() <= 128
            && start
                .product
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        let region_ok = start.region.as_deref().is_none_or(|r| is_slug(r, 32));
        let ip_ok = start
            .ip
            .as_deref()
            .is_none_or(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok());
        if !(key_ok && is_slug(&start.family, 32) && product_ok && region_ok && ip_ok) {
            out.push(format!(
                "{at}.{}: a start on record is its request key (32 hex digits), the hourly \
                 family, the product id, and its region or the IPv4 address it lets in",
                of.as_str()
            ));
        }
    }
}

/// A 1Password id: 26 lowercase letters and digits, as `op://` references
/// take them.
fn is_vault_id(s: &str) -> bool {
    s.len() == 26
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}
