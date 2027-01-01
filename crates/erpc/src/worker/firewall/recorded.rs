// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! A server for the tests of what is asked of one, and in which order.

use std::cell::RefCell;
use std::net::IpAddr;

use erpc_worker::server::Opening;
use erpc_worker::waf::WafConfig;
use serde_json::{Value, json};

use super::Server;
use crate::cli::error::CliError;
use crate::worker::remote::failed;
use crate::worker::waf::addresses;

/// A server that changes nothing: it writes down what it was asked, in
/// order, and answers as the test has it.
pub(crate) struct Recorded {
    asked: RefCell<Vec<String>>,
    /// What `firewall-show` answers.
    pub(crate) shown: Value,
    /// What `waf-apply` answers.
    pub(crate) waf_applied: Value,
    /// What `waf-remove` answers.
    pub(crate) waf_removed: Value,
    /// What it does not do: a request written down as one of these
    /// fails, as one the server could not be reached for does.
    pub(crate) fails: Vec<&'static str>,
}

impl Recorded {
    /// One whose `firewall-show` answers `shown`, and whose WAF verbs
    /// answer that they did what they were asked.
    pub(crate) fn showing(shown: Value) -> Self {
        Self {
            asked: RefCell::new(Vec::new()),
            shown,
            waf_applied: json!({ "ok": true, "changed": true, "proxy": "started" }),
            waf_removed: json!({ "ok": true, "removed": true }),
            fails: Vec::new(),
        }
    }

    /// One whose `firewall-show` says the worker's WAF is as `waf` has
    /// it, and `worker`'s opening in force is `in_force` (none when
    /// its port is closed).
    pub(crate) fn with(waf: &Value, worker: &str, in_force: Option<&Opening>) -> Self {
        let mut openings = serde_json::Map::new();
        if let Some(opening) = in_force {
            openings.insert(worker.to_owned(), json!(opening));
        }
        Self::showing(json!({
            "ok": true,
            "table": null,
            "openings": openings,
            "pending": false,
            "waf": waf,
        }))
    }

    /// What it was asked since the last time this was asked, in order.
    pub(crate) fn asked(&self) -> Vec<String> {
        core::mem::take(&mut *self.asked.borrow_mut())
    }

    /// Writes down `what` it was asked, and fails where the test has
    /// it fail ([`Self::fails`]), saying what it did not do.
    fn note(&self, what: String) -> Result<(), CliError> {
        let done = if self.fails.contains(&what.as_str()) {
            Err(failed(format!("the server did not do it: {what}")))
        } else {
            Ok(())
        };
        self.asked.borrow_mut().push(what);
        done
    }
}

impl Server for Recorded {
    fn allow_ssh(&self, addresses: Vec<IpAddr>) -> Result<(), CliError> {
        let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
        self.note(format!("allow-ssh {}", list.join(", ")))
    }

    fn shown(&self) -> Result<Value, CliError> {
        self.note("firewall-show".to_owned())?;
        Ok(self.shown.clone())
    }

    fn apply(&self, opening: Option<Opening>) -> Result<(), CliError> {
        self.note(match opening {
            Some(o) => format!(
                "open {} to {}{}{}",
                o.port,
                addresses(&o.allow),
                o.limit.map_or_else(String::new, |limit| format!(
                    ", limit {}/{}",
                    limit.per_second, limit.burst
                )),
                o.udp.map_or_else(String::new, |udp| if udp.any_source {
                    format!(", udp {} from any", udp.port)
                } else {
                    let from: Vec<String> = udp.allow.iter().map(ToString::to_string).collect();
                    format!(", udp {} from {}", udp.port, from.join(", "))
                })
            ),
            None => "close".to_owned(),
        })
    }

    fn waf_apply(&self, config: &WafConfig) -> Result<Value, CliError> {
        self.note(format!("waf-apply {}", config.listen))?;
        Ok(self.waf_applied.clone())
    }

    fn waf_remove(&self) -> Result<Value, CliError> {
        self.note("waf-remove".to_owned())?;
        Ok(self.waf_removed.clone())
    }
}

/// What a server's agent reports of a WAF that runs `config`.
pub(crate) fn running(config: &WafConfig) -> Value {
    json!({
        "unit": "erpc-waf-bot-prod.service",
        "state": "active",
        "active": true,
        "listen": config.listen,
        "port": config.listen.port(),
        "upstream": config.upstream,
        "config": config,
        "started": "after_config",
        "binary": "installed",
        "config_error": null,
        "stats": null,
        "stats_error": null,
    })
}
