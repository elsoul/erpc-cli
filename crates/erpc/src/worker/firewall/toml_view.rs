// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_lists::is_single;
use super::decide::{senders, udp_line};
use super::{
    App, Cidr, CliError, Code, Env, Manifest, Outcome, Port, Target, UnitId, Value, Verb,
    addresses, ctl, failed, json, load_env, open, target,
};

pub(super) fn reach(
    app: &App,
) -> Result<(std::path::PathBuf, Manifest, Env, Target, UnitId), CliError> {
    let (path, m) = load_env(app)?;
    let env = crate::worker::env_of(&m, app)?.clone();
    let target = target(app, &env)?;
    let id = UnitId::new(&m.unit_id(&app.env)).map_err(failed)?;
    Ok((path, m, env, target, id))
}

/// Who a list lets in, or that it lets nobody in.
pub(super) fn allowed(list: &[Cidr]) -> String {
    if list.is_empty() {
        t!("worker_firewall.describe.nobody")
    } else {
        addresses(list)
    }
}

/// The firewall's lines: SSH, then `port`, what is said of the worker's
/// own port, then its UDP Forwarding line's port, then everything else.
pub(super) fn table(env: &Env, port: Vec<String>) -> Vec<String> {
    let ssh = t!(
        "worker_firewall.describe.ssh",
        list = allowed(&env.firewall.ssh_allow)
    );
    let mut lines = vec![format!("  {ssh}")];
    lines.extend(port);
    // As the record says it: a line that names no address has its port
    // closed by anything that applies the record.
    if let Some((line, port)) = udp_line(env) {
        let from = if line.sources.is_empty() && env.account {
            t!("worker_firewall.describe.udp_unnamed_account")
        } else if line.sources.is_empty() {
            t!("worker_firewall.describe.udp_unnamed")
        } else {
            senders(&line.sources)
        };
        lines.push(format!("  udp {port:<5} {from}"));
    }
    lines.push(format!("  {}", t!("worker_firewall.describe.all_else")));
    lines
}

pub(super) fn describe(env: &Env, run_port: Option<u16>) -> Vec<String> {
    let app = match run_port {
        Some(port) => format!("  app {port:<5} {}", allowed(&env.firewall.app_allow)),
        None => format!("  {}", t!("worker_firewall.describe.app_closed")),
    };
    table(env, vec![app])
}

/// The firewall erpc.toml asks for, as `list`, `allow`, `deny` and `sync`
/// show it: [`describe`], or, for an app behind a WAF, the WAF's port in
/// the app's place, with where the WAF forwards to and the firewall's
/// limit.
pub(super) fn plan(env: &Env, m: &Manifest) -> Vec<String> {
    let (Some(waf), Some(app)) = (&m.waf, m.run.port) else {
        return describe(env, m.run.port);
    };
    let limit = waf.new_connections().map_or_else(String::new, |limit| {
        t!(
            "worker_firewall.describe.waf_limit",
            per_second = limit.per_second,
            burst = limit.burst
        )
    });
    let port = format!("  waf {:<5} {}", waf.port, allowed(&env.firewall.app_allow));
    let forwards = t!("worker_firewall.describe.waf", app, limit);
    table(env, vec![port, format!("            {forwards}")])
}

/// What `firewall list` shows of `m`'s environment `env_name` on `host`:
/// the firewall erpc.toml asks for, the table the server has (`server` is
/// the agent's `firewall-show`), and the WAF: how it is, what it blocked
/// by rule, and whether the rules it runs are erpc.toml's.
pub(super) fn listed(
    m: &Manifest,
    env_name: &str,
    host: &str,
    server: &Value,
    scope: &str,
) -> String {
    let worker = m.unit_id(env_name);
    let default = Env::default();
    let env = m.env.get(env_name).unwrap_or(&default);
    let mut lines = vec![t!("worker_firewall.list.title", worker, host)];
    lines.extend(plan(env, m));
    lines.push(String::new());
    lines.push(t!("worker_firewall.list.on_server"));
    if let Some(table) = server["table"].as_str() {
        lines.extend(table.lines().map(|l| format!("  {l}")));
    } else {
        lines.push(format!(
            "  {}",
            t!(
                "worker_firewall.list.none_yet",
                command = format!("erpc worker firewall sync{scope}")
            )
        ));
    }
    match crate::worker::waf::said(&server["waf"], scope) {
        Some(waf) => {
            lines.push(waf);
            if let Some(blocked) = crate::worker::waf::blocked_by_rule(&server["waf"]) {
                lines.push(format!("  {blocked}"));
            }
        }
        None if m.waf.is_some() => lines.push(crate::worker::waf::absent(scope)),
        None => {}
    }
    lines.extend(crate::worker::waf::out_of_step(
        m,
        env_name,
        &server["waf"],
        scope,
    ));
    if server["pending"] == json!(true) {
        lines.push(format!("warning: {}", t!("worker_firewall.list.pending")));
    }
    lines.join("\n")
}

/// The refusal for "everyone" (`0.0.0.0/0`, `::/0`) given to `--to app`
/// of an app that has no WAF: only a WAF's port is opened to everyone.
pub(super) fn refuse_everyone(to: Port, given: &[Cidr], behind_waf: bool) -> Option<CliError> {
    let everyone = given.iter().find(|c| c.is_everyone())?;
    (to == Port::App && !behind_waf).then(|| {
        CliError::new(
            Code::Usage,
            t!("worker_firewall.everyone_needs_waf", address = everyone),
        )
        .hint(t!("worker_firewall.everyone_hint"))
    })
}

/// `erpc worker firewall list`: what erpc.toml says, and what the server has.
pub(crate) fn list(json: bool, app: &App) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let (_, m, env, target, id) = reach(app)?;
        let server = ctl(&open(&target)?, &id, Verb::FirewallShow, None)?;
        if json {
            crate::print_json(&json!({
                "erpc_toml": env.firewall,
                "run_port": m.run.port,
                "waf_port": m.waf.as_ref().map(|waf| waf.port),
                // The UDP Forwarding line's port and who sends to it, as
                // the record has them.
                "udp": udp_line(&env).map(|(line, port)| {
                    json!({ "port": port, "sources": line.sources })
                }),
                // Whether the WAF on the server runs erpc.toml's rules.
                "waf_rules": crate::worker::waf::rules_named(&m, &app.env, &server["waf"]),
                "server": server,
            }));
            return Ok(Outcome::Done(String::new()));
        }
        let text = listed(&m, &app.env, &target.host, &server, &app.scope());
        Ok(Outcome::Done(crate::cli::ui::decorate(&text, "🛡️")))
    };
    run().unwrap_or_else(Into::into)
}

/// The environment's lists once `addresses` are let in to `to` (`allow`)
/// or taken off its list: none when that changes nothing.
///
/// # Errors
///
/// Before anything is changed or the server asked: something that is not
/// an address, everyone (`0.0.0.0/0`, `::/0`) to the port of an app that
/// is not `behind_waf` ([`refuse_everyone`]), and a network to SSH.
pub(super) fn edited(
    behind_waf: bool,
    env: &Env,
    to: Port,
    addresses: &[String],
    allow: bool,
) -> Result<Option<Env>, CliError> {
    let parsed = addresses
        .iter()
        .map(|a| Cidr::parse_any(a).map_err(|e| CliError::new(Code::Usage, e)))
        .collect::<Result<Vec<_>, _>>()?;
    if allow && let Some(refused) = refuse_everyone(to, &parsed, behind_waf) {
        return Err(refused);
    }
    // Refused here, before the plan is shown: the SSH allow list
    // (`ssh_addresses`) takes single addresses only.
    // A network the account's SSH list holds is taken off by `deny`, which
    // is the way out its refusal names.
    if to == Port::Ssh
        && (allow || !env.account)
        && let Some(network) = parsed.iter().find(|c| !is_single(c))
    {
        return Err(CliError::new(
            Code::Usage,
            t!("worker_firewall.ssh_network_given", network),
        )
        .hint(t!("worker_firewall.ssh_network_hint")));
    }
    let mut env = env.clone();
    let list = match to {
        Port::Ssh => &mut env.firewall.ssh_allow,
        Port::App => &mut env.firewall.app_allow,
    };
    let before = list.clone();
    for cidr in parsed {
        if allow {
            if !list.contains(&cidr) {
                list.push(cidr);
            }
        } else {
            list.retain(|c| *c != cidr);
        }
    }
    let changed = *list != before;
    Ok(changed.then_some(env))
}
