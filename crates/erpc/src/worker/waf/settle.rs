// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Cidr, CliError, Lang, Manifest, Opening, Say, Server, Synced, Value, WafConfig, addresses,
    failed, json, note_said, said_in,
};

/// What a `--prepare` says of the WAF it did not touch; none without
/// `[waf]`.
pub(crate) fn prepared(lang: Lang, m: &Manifest) -> Option<String> {
    let port = m.waf.as_ref()?.port;
    Some(said_in!(lang, t!("worker_waf.done.prepared", port)))
}

/// A deploy, as far as the WAF is concerned.
pub(crate) struct Deploy<'a> {
    /// The worker's server.
    pub(crate) server: &'a dyn Server,
    /// What a hint adds to a command so that it acts on this app.
    pub(crate) scope: &'a str,
    /// The language of the summary: English under `--json`.
    pub(crate) lang: Lang,
    /// Where progress is said.
    pub(crate) say: &'a Say,
}

/// What a deploy did about the WAF.
pub(crate) struct Settled {
    /// For `--json`, as `waf`: null when the app has no WAF and the server
    /// had none.
    pub(crate) json: Value,
    /// The lines of the deploy's summary.
    pub(crate) text: Vec<String>,
}

impl Deploy<'_> {
    /// Makes the server's WAF what `m` says, once `release` is active and
    /// healthy. With `[waf]`: the config is applied and the proxy waited
    /// for, and only once the agent has answered that it listens is the
    /// firewall made what erpc.toml asks, where `synced`, what this
    /// deploy's firewall step did, left it otherwise
    /// ([`crate::worker::firewall::open_as_asked`]): an opening it held (no
    /// WAF listened on the port, or the one that did ran other rules), or
    /// one it narrowed with the limit on new connections then in force.
    /// Where the opening in force is erpc.toml's already, the firewall is
    /// asked nothing more. Without `[waf]`: a WAF an earlier deploy left
    /// is removed.
    ///
    /// # Errors
    ///
    /// When the proxy does not come up, with the agent's words for why
    /// (what systemd calls its unit, and the end of its journal). The
    /// release runs all the same, and the firewall is not touched: the
    /// port stays as the firewall step left it, closed or open to those
    /// it was open to, under the rules from before, which the agent has
    /// put back.
    pub(crate) fn settle(
        &self,
        m: &Manifest,
        env: &str,
        release: &str,
        synced: &Synced,
    ) -> Result<Settled, CliError> {
        let Some(config) = m.waf_config(env) else {
            return Ok(self.remove());
        };
        let (port, upstream) = (config.listen.port(), config.upstream);
        self.say
            .line(&t!("worker_waf.deploy.applying", port, upstream));
        let answer = self.server.waf_apply(&config)?;
        if answer["ok"] != json!(true) && answer["note_error"].is_string() {
            // The files could not be changed for a note no apply can
            // remove: said as `status` says it, with who removes it. Not
            // "deploy again", which meets it again.
            return Err(failed(t!(
                "worker_waf.deploy.note_unwritten",
                release,
                error = note_said(&answer)
            ))
            .hint(t!(
                "worker_waf.deploy.note_unwritten_hint",
                scope = self.scope
            )));
        }
        if answer["ok"] != json!(true) {
            // The agent's words, with the end of the proxy's journal in
            // them: on one line, and nothing a terminal acts on.
            let why = answer["error"]
                .as_str()
                .map_or_else(|| t!("worker_waf.deploy.no_reason"), crate::storage::clean);
            return Err(failed(t!("worker_waf.deploy.failed", release, why))
                .hint(t!("worker_waf.deploy.failed_hint", scope = self.scope)));
        }
        let changed = answer["changed"] == json!(true);
        self.say.line(&applied_said(port, &answer));
        // As erpc.toml asks, now that the WAF listens there with
        // erpc.toml's rules, where the firewall step left it otherwise:
        // the first deploy with a WAF, one that moved its port, one that
        // changed its rules and widened who is let in, or one that
        // changed its rules and the firewall's limit on new connections.
        let opening = crate::worker::firewall::open_as_asked(self.server, synced, self.say)?;
        let open_to: &[Cidr] = opening.as_ref().map_or(&[], |o| &o.allow);
        Ok(Settled {
            json: json!({
                "port": port,
                "listen": config.listen,
                "upstream": upstream,
                "changed": changed,
                "proxy": answer["proxy"],
                "restarted_because": answer["restarted_because"],
                "note_error": answer["note_error"].as_str(),
                "open_to": open_to,
                "new_connections": opening.as_ref().and_then(|o| o.limit),
            }),
            text: summary(self.lang, &config, opening.as_ref(), self.scope),
        })
    }

    /// Removes the WAF an earlier deploy left for an app that no longer
    /// has `[waf]`. One that cannot be removed is said and does not fail
    /// the deploy: the firewall no longer opens its port.
    pub(super) fn remove(&self) -> Settled {
        let removed = self.server.waf_remove().and_then(|answer| {
            if answer["ok"] == json!(true) {
                Ok(answer["removed"] == json!(true))
            } else {
                // The agent's words, on one line as in `settle`.
                Err(failed(answer["error"].as_str().map_or_else(
                    || t!("worker_waf.deploy.no_reason"),
                    crate::storage::clean,
                )))
            }
        });
        match removed {
            Ok(false) => Settled {
                json: Value::Null,
                text: Vec::new(),
            },
            Ok(true) => {
                self.say.line(&t!("worker_waf.deploy.removed"));
                Settled {
                    json: json!({ "removed": true }),
                    text: vec![said_in!(self.lang, t!("worker_waf.done.removed"))],
                }
            }
            Err(e) => {
                let error = e.message;
                self.say
                    .line(&t!("worker_waf.deploy.not_removed", error = &error));
                let said = said_in!(self.lang, t!("worker_waf.deploy.not_removed", error));
                Settled {
                    json: json!({ "removed": false, "error": error }),
                    text: vec![format!("warning: {said}")],
                }
            }
        }
    }
}

/// What a deploy says once `waf-apply` has answered `ok`, from that
/// `answer`: that the WAF listens on `port`; and, where neither of its
/// files was written, that it does as before, or that it was restarted
/// and for what. Restarted for its start: it had been started before its
/// config or its unit last changed, or the server could not tell when,
/// so it runs the two as they are from now on, which it may not have.
/// Restarted for its agent: it was a proxy of an agent from before
/// the one installed, or the server could not tell, and its rules are as
/// they were. Where the agent could not remove the note it leaves while it
/// writes the files (`note_error`), that instead, with what to do: every
/// deploy restarts the WAF until root removes it.
pub(super) fn applied_said(port: u16, answer: &Value) -> String {
    // A note it could not remove: said in its place, whatever was done
    // with the WAF, since the reasons the rest would give are not so.
    if answer["note_error"].is_string() {
        return t!(
            "worker_waf.deploy.note_kept",
            port,
            error = note_said(answer)
        );
    }
    let changed = answer["changed"] == json!(true);
    let restarted = !changed && answer["proxy"] == json!("restarted");
    let because = answer["restarted_because"].as_str();
    let for_its_start = matches!(because, Some("older_than_config" | "unknown_start"));
    if changed {
        t!("worker_waf.deploy.listening", port)
    } else if restarted && for_its_start {
        t!("worker_waf.deploy.restarted_config", port)
    } else if restarted {
        t!("worker_waf.deploy.restarted", port)
    } else {
        t!("worker_waf.deploy.unchanged", port)
    }
}

/// What the end of a deploy says of the WAF: where it listens and
/// forwards, who is let in (`opening`, none for nobody) with the command
/// that lets someone in, and how to see what it blocks.
pub(super) fn summary(
    lang: Lang,
    config: &WafConfig,
    opening: Option<&Opening>,
    scope: &str,
) -> Vec<String> {
    let (port, upstream) = (config.listen.port(), config.upstream);
    let first = match opening {
        Some(open) => {
            let limit = open.limit.map_or_else(String::new, |limit| {
                said_in!(
                    lang,
                    t!("worker_waf.done.limit", per_second = limit.per_second)
                )
            });
            said_in!(
                lang,
                t!(
                    "worker_waf.done.open",
                    port,
                    upstream,
                    addresses = addresses(&open.allow),
                    limit
                )
            )
        }
        None => said_in!(lang, t!("worker_waf.done.nobody", port, upstream, scope)),
    };
    let see = said_in!(lang, t!("worker_waf.done.see", scope));
    vec![first, see]
}

/// What the WAF `m` asks for will do, in two lines: what it listens on and
/// forwards, then what it holds each client address to. None when the app
/// has no `[waf]`.
pub(crate) fn described(m: &Manifest) -> Option<[String; 2]> {
    let waf = m.waf.as_ref()?;
    // The worker's id is in the config only as the name of its stats file.
    let config = waf.config(&m.name, m.run.port?);
    Some([
        listens(&config),
        limits(&config, waf.new_connections().as_ref()),
    ])
}

pub(super) fn listens(config: &WafConfig) -> String {
    let every = t!("worker_waf.check.every_path");
    let allowed = if config.allow_paths.is_empty() {
        every
    } else {
        t!(
            "worker_waf.check.allowed",
            paths = config.allow_paths.join(", ")
        )
    };
    let paths = if config.deny_paths.is_empty() {
        allowed
    } else {
        t!(
            "worker_waf.check.denied",
            allowed,
            paths = config.deny_paths.join(", ")
        )
    };
    t!(
        "worker_waf.check.listens",
        port = config.listen.port(),
        upstream = config.upstream.port(),
        methods = config.methods.join(", "),
        paths,
        body = config.max_body_bytes,
        body_secs = config.body_timeout_secs
    )
}

pub(super) fn limits(
    config: &WafConfig,
    new_connections: Option<&erpc_worker::server::NewConnections>,
) -> String {
    let rate = config.rate.map_or_else(
        || t!("worker_waf.check.rate_off"),
        |r| {
            t!(
                "worker_waf.check.rate",
                per_second = r.per_second,
                burst = r.burst
            )
        },
    );
    let connections = config.max_connections_per_address.map_or_else(
        || t!("worker_waf.check.connections_off"),
        |n| t!("worker_waf.check.connections", n),
    );
    let ban = config.ban.map_or_else(
        || t!("worker_waf.check.ban_off"),
        |b| {
            t!(
                "worker_waf.check.ban",
                after = b.after,
                window_secs = b.window_secs,
                for_secs = b.for_secs
            )
        },
    );
    let probes = if config.block_probes {
        t!("worker_waf.check.probes")
    } else {
        t!("worker_waf.check.probes_off")
    };
    let firewall = new_connections.map_or_else(
        || t!("worker_waf.check.firewall_off"),
        |limit| {
            t!(
                "worker_waf.check.firewall",
                per_second = limit.per_second,
                burst = limit.burst
            )
        },
    );
    t!(
        "worker_waf.check.limits",
        rate,
        connections,
        ban,
        probes,
        firewall
    )
}
