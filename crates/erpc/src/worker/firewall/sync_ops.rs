// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_lists::{Unread, account_lists_usable};
use super::decide::{
    Ask, Decision, Held, Why, decide, in_force, say_udp, tcp_part, udp_line, udp_opening,
};
use super::{
    CliError, Env, IpAddr, Manifest, NewConnections, Opening, Say, Server, UdpOpening, addresses,
    ssh_addresses,
};

/// What a sync applied, and what it left for a deploy. Only [`sync`]
/// makes one, and a deploy hands the one its firewall step made to its
/// last step whole ([`open_as_asked`]): what was asked for, held or
/// narrowed cannot be left behind on the way.
pub(crate) struct Synced {
    /// The addresses SSH is allowed from.
    pub(super) ssh_allow: Vec<IpAddr>,
    /// The opening erpc.toml asks for; none when `firewall.app_allow`
    /// lists nobody and no UDP port is opened.
    pub(super) wanted: Option<Opening>,
    /// The worker's opening now in force.
    pub(super) opening: Option<Opening>,
    /// The opening erpc.toml asks for and this sync did not put in force,
    /// with why: a WAF's port, while no WAF listens on it, or while the
    /// one that does runs rules that are not erpc.toml's.
    pub(super) held: Option<Held>,
    /// Whether the environment is kept in the ERPC account, whose lists
    /// these are: said as the account's, not erpc.toml's.
    pub(super) in_account: bool,
}

impl Synced {
    /// The addresses SSH is allowed from.
    pub(crate) fn ssh_allow(&self) -> &[IpAddr] {
        &self.ssh_allow
    }

    /// The limit on new connections this sync left in force on a WAF's
    /// port where it is not the one erpc.toml gives, as (in force,
    /// erpc.toml's), each none for no limit: a change that only narrowed
    /// was applied under rules that are not erpc.toml's ([`decide`]).
    /// None when the limit in force is erpc.toml's, when the port is
    /// closed, and when the opening was held, which is said as that.
    pub(super) fn limit_kept(&self) -> Option<(Option<NewConnections>, Option<NewConnections>)> {
        let (wanted, now) = (
            tcp_part(self.wanted.as_ref())?,
            tcp_part(self.opening.as_ref())?,
        );
        (self.held.is_none() && wanted.limit != now.limit).then_some((now.limit, wanted.limit))
    }
}

/// What is said of an opening's limit on new connections, after its
/// addresses; nothing without one.
pub(super) fn limit_said(opening: &Opening) -> String {
    opening.limit.map_or_else(String::new, |limit| {
        t!(
            "worker_firewall.waf_limit",
            per_second = limit.per_second,
            burst = limit.burst
        )
    })
}

/// What a port left as it is under rules that are not erpc.toml's is
/// said to be: open to those it was open to, or closed.
pub(super) fn kept(waf_port: u16, in_force: Option<&Opening>) -> String {
    match in_force {
        Some(o) => t!(
            "worker_firewall.kept_open",
            port = o.port,
            addresses = addresses(&o.allow)
        ),
        None => t!("worker_firewall.kept_closed", port = waf_port),
    }
}

/// What a sync says it does about the worker's port: `waf_port` is the
/// WAF's when the app has one.
pub(super) fn dropping(
    waf_port: Option<u16>,
    decided: &Decision,
    in_account: bool,
    scope: &str,
) -> String {
    let opening = decided.apply.as_ref();
    let why = decided.held.as_ref().map(|held| held.why);
    match (waf_port, opening, why) {
        (None, Some(o), _) => t!(
            "worker_firewall.dropping_open",
            port = o.port,
            addresses = addresses(&o.allow)
        ),
        (None, None, _) => t!("worker_firewall.dropping_closed"),
        (Some(port), _, Some(Why::NoWaf)) => t!("worker_firewall.dropping_waf_held", port),
        (Some(port), in_force, Some(why)) => t!(
            "worker_firewall.dropping_waf_kept",
            rules = why.rules_said(),
            now = kept(port, in_force)
        ),
        (Some(_), Some(o), None) => t!(
            "worker_firewall.dropping_waf_open",
            port = o.port,
            addresses = addresses(&o.allow),
            limit = limit_said(o)
        ),
        (Some(port), None, None) if in_account => {
            t!("worker_firewall.dropping_waf_nobody_account", port, scope)
        }
        (Some(port), None, None) => t!("worker_firewall.dropping_waf_nobody", port),
    }
}

/// What the last firewall step of a deploy says it does, where it does
/// something ([`open_as_asked`]): that it opens the port a sync held, now
/// that a WAF listens there, or now that the one there runs erpc.toml's
/// rules; or, for a port open to the same addresses already, what becomes
/// of its limit on new connections. None where the opening in force is
/// the one erpc.toml asks for, and where erpc.toml lists nobody.
pub(super) fn asked_said(synced: &Synced) -> Option<String> {
    let wanted = tcp_part(synced.wanted.as_ref());
    let o = wanted
        .as_ref()
        .filter(|o| Some(*o) != tcp_part(synced.opening.as_ref()).as_ref())?;
    let (port, addresses) = (o.port, addresses(&o.allow));
    Some(match synced.held.as_ref().map(|held| held.why) {
        Some(Why::NoWaf) => {
            let limit = limit_said(o);
            t!("worker_firewall.opening_waf", port, addresses, limit)
        }
        Some(
            Why::OtherRules
            | Why::UnsaidRules
            | Why::EarlierAgent
            | Why::BeforeConfig
            | Why::NoteKept,
        ) => {
            let limit = limit_said(o);
            t!("worker_firewall.opening_waf_rules", port, addresses, limit)
        }
        None => {
            let limit = if o.limit.is_some() {
                limit_said(o)
            } else {
                t!("worker_firewall.limit_off")
            };
            t!("worker_firewall.limit_waf", port, addresses, limit)
        }
    })
}

/// The firewall step that ends a deploy, taken once `waf-apply` has
/// answered `ok`: the WAF listens on its port with erpc.toml's rules, so
/// the opening erpc.toml asks for is put in force wherever it is not the
/// one `synced`, the deploy's firewall step, left in force. That is an
/// opening that step held, and one it narrowed with the limit on new
/// connections then in force, where erpc.toml gives another or none.
/// Where the two are the same the server is asked nothing.
///
/// Returns the worker's opening in force after it.
pub(crate) fn open_as_asked(
    server: &dyn Server,
    synced: &Synced,
    say: &Say,
) -> Result<Option<Opening>, CliError> {
    if synced.wanted == synced.opening {
        return Ok(synced.opening.clone());
    }
    if let Some(said) = asked_said(synced) {
        say.line(&said);
    }
    server.apply(synced.wanted.clone())?;
    Ok(synced.wanted.clone())
}

/// Makes the server's firewall what `env`, `m`'s environment `env_name`,
/// says: the SSH allow list, then the worker's ports. An app's own port is
/// opened as erpc.toml asks. A WAF's is opened as [`decide`] has it, from
/// what the server says of its WAF and of the opening in force. The UDP
/// Forwarding line's port is opened as its record says ([`udp_opening`]),
/// whatever is decided of the TCP port.
pub(crate) fn sync(
    server: &dyn Server,
    m: &Manifest,
    env_name: &str,
    env: &Env,
    me: Option<IpAddr>,
    ask: Ask<'_>,
    say: &Say,
) -> Result<Synced, CliError> {
    sync_preserving_ssh(server, m, env_name, env, me, ask, say, false)
}

/// [`sync`], leaving the server's live SSH allowlist (`inet erpc_ssh`)
/// untouched when `preserve_ssh` is `true` (federated CI `worker.deploy`
/// deploys, which must neither persist an ephemeral CI runner IP on the server
/// nor mutate the ERPC account's `ssh_allow` list).
#[allow(
    clippy::too_many_arguments,
    reason = "shares sync's inputs plus the federation SSH-preservation flag"
)]
pub(crate) fn sync_preserving_ssh(
    server: &dyn Server,
    m: &Manifest,
    env_name: &str,
    env: &Env,
    me: Option<IpAddr>,
    ask: Ask<'_>,
    say: &Say,
    preserve_ssh: bool,
) -> Result<Synced, CliError> {
    // The account's lists are not held to erpc.toml's checks where they
    // are written: checked before anything ([`account_lists_usable`]), and
    // again here, before the firewall is changed. Entries erpc does not
    // read are not in `env`, so they are not checked here.
    if env.account {
        account_lists_usable(m, env, &Unread::default(), ask.scope)?;
    }
    let ssh_allow = if preserve_ssh {
        env.firewall
            .ssh_allow
            .iter()
            .map(erpc_worker::net::Cidr::address)
            .collect()
    } else {
        let addresses = ssh_addresses(env, me, say, ask.scope)?;
        say.line(&t!(
            "worker_firewall.allowing_ssh",
            addresses = addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
        server.allow_ssh(addresses.clone())?;
        addresses
    };
    // The app's port, or its WAF's: the app's own is never opened then.
    let wanted = Opening::for_app(m, env);
    let waf_port = m.waf.as_ref().map(|waf| waf.port);
    let decided = match m.waf_config(env_name) {
        Some(config) => {
            let shown = server.shown()?;
            let in_force = in_force(&shown, &m.unit_id(env_name))?;
            let in_force = tcp_part(in_force.as_ref());
            decide(wanted.clone(), &config, &shown["waf"], in_force.as_ref())
        }
        // An app with no WAF: its own port, as erpc.toml asks. (A `[waf]`
        // makes no config only without `run.port`, which no checked
        // erpc.toml has; its port would stay closed.)
        None => Decision {
            apply: wanted.clone().filter(|_| m.waf.is_none()),
            held: None,
        },
    };
    say.line(&dropping(waf_port, &decided, env.account, ask.scope));
    if udp_line(env).is_some() {
        say.line(&say_udp(env, ask));
    }
    let Decision {
        apply: opening,
        held,
    } = decided;
    let udp = udp_opening(env, ask.udp_any_source);
    let opening = Opening::with_udp(opening, udp.clone());
    let wanted = Opening::with_udp(wanted, udp);
    server.apply(opening.clone())?;
    // What a person needs to know once it is in force: an open port reaches
    // an app that may still listen on loopback (a WAF listens beyond it),
    // and the SSH list outlives the address it was made from.
    if let (Some(o), None) = (tcp_part(opening.as_ref()), waf_port) {
        say.line(&t!("worker_firewall.app_loopback", port = o.port));
    }
    if !preserve_ssh {
        say.line(&if env.account {
            t!("worker_firewall.lockout_note_account")
        } else {
            t!("worker_firewall.lockout_note")
        });
    }
    Ok(Synced {
        ssh_allow,
        wanted,
        opening,
        held,
        in_account: env.account,
    })
}

/// Applies the worker's opening again with `udp` as its UDP port, once a
/// deploy's lines have changed what that port should let in: a UDP
/// Forwarding line pointed at the server just now, one whose addresses
/// changed, or one that left the record. The TCP port stays as the sync
/// that made `synced` left it, held or narrowed: this never opens it, nor
/// changes its limit. `said` is what that does to the line's port
/// ([`say_udp`]). The server is asked nothing when the opening in force has
/// that UDP port already.
pub(crate) fn reopen(
    server: &dyn Server,
    synced: &mut Synced,
    udp: Option<UdpOpening>,
    said: &str,
    say: &Say,
) -> Result<(), CliError> {
    let opening = Opening::with_udp(tcp_part(synced.opening.as_ref()), udp.clone());
    if opening == synced.opening {
        return Ok(());
    }
    say.line(said);
    server.apply(opening.clone())?;
    synced.opening = opening;
    synced.wanted = Opening::with_udp(tcp_part(synced.wanted.as_ref()), udp);
    Ok(())
}
