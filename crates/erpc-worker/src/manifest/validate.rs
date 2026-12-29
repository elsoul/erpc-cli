// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Whole-manifest validation across `[build]`, `[run]`, `[waf]`, `[access]`, and settings.

use std::collections::BTreeSet;
use std::path::{Component, Path};

#[cfg(doc)]
use crate::server::NewConnections;
use crate::waf::MIN_LISTEN_PORT;
#[cfg(doc)]
use crate::waf::WafConfig;

use super::build_run::default_command;
use super::validate_env::{allow_problems, env_problems, line_problems, start_problems};
use super::{
    Chain, MAX_ACCESS_CAP_TOKENS, Manifest, Requirement, SEAL_SERVICE, check_env_name,
    check_var_value, is_slug,
};

impl Manifest {
    /// Every problem with what the manifest says.
    pub(super) fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !is_slug(&self.name, 32) {
            out.push(format!(
                "name `{}` must be 1 to 32 lowercase letters, digits and single hyphens, \
                 starting with a letter",
                self.name
            ));
        }
        if let Some(template) = &self.template
            && let Err(problem) = check_template(template, self.chain)
        {
            out.push(format!("template: {problem}"));
        }
        self.build_problems(&mut out);
        self.run_problems(&mut out);
        self.waf_problems(&mut out);
        self.access_problems(&mut out);
        for (name, value) in &self.vars {
            if let Err(problem) = check_env_name(name) {
                out.push(format!("vars.{name}: {problem}"));
            }
            if let Err(problem) = check_var_value(value) {
                out.push(format!("vars.{name}: {problem}"));
            }
        }
        for (name, reference) in &self.secrets {
            if let Err(problem) = check_env_name(name) {
                out.push(format!("secrets.{name}: {problem}"));
            }
            if self.vars.contains_key(name) {
                out.push(format!("{name} is in both [vars] and [secrets]"));
            }
            if let Some(problem) = self.key_as_setting(reference) {
                out.push(format!("secrets.{name}: {problem}; remove the line"));
            }
        }
        if let Some(w) = self.wallet.as_ref()
            && w.source.is_seal_entry()
        {
            out.push(format!(
                "wallet.source {} is filed as a machine's sealing key (under the name \
                 {SEAL_SERVICE}), not a trading key",
                w.source
            ));
        }
        if let Some(pubkey) = self.wallet.as_ref().and_then(|w| w.pubkey.as_deref())
            && !is_pubkey(self.chain, pubkey)
        {
            out.push(format!(
                "wallet.pubkey `{pubkey}` is not a {} public key",
                self.chain
            ));
        }
        if !(1..=20).contains(&self.deploy.keep_releases) {
            out.push("deploy.keep_releases must be 1 to 20".to_owned());
        }
        for (name, env) in &self.env {
            if !is_slug(name, 16) {
                out.push(format!(
                    "env.{name}: an environment name is 1 to 16 lowercase letters, digits and \
                     single hyphens, starting with a letter"
                ));
            }
            env_problems(name, env, &mut out);
            allow_problems(name, &env.firewall, self.waf.is_some(), &mut out);
            line_problems(&format!("env.{name}.lines"), &env.lines, &mut out);
            start_problems(&format!("env.{name}.starting"), &env.starting, &mut out);
            for (setting, _) in env.line_vars() {
                if self.secrets.contains_key(setting) {
                    out.push(format!(
                        "env.{name}.lines sets {setting}, which is also in [secrets]"
                    ));
                }
            }
            if !env.firewall.app_allow.is_empty() && self.run.port.is_none() {
                out.push(format!(
                    "env.{name}.firewall.app_allow needs run.port: the port it opens"
                ));
            }
        }
        if let Some(port) = self.run.port
            && (port == 0 || self.env.values().any(|e| e.ssh_port() == port))
        {
            out.push(format!(
                "run.port {port} is not a port the app can be given: not 0, nor SSH's"
            ));
        }
        out
    }

    /// What is wrong with `[waf]`, each problem naming its key. The
    /// ports are this file's to check; the rest is the proxy's config the
    /// table makes, checked by the proxy's own rules ([`WafConfig`]), and
    /// the firewall's limit by its own ([`NewConnections`]).
    fn waf_problems(&self, out: &mut Vec<String>) {
        let Some(waf) = &self.waf else {
            return;
        };
        let port = waf.port;
        match self.run.port {
            None => out.push(
                "waf needs run.port: the port the app listens on, on loopback, where the WAF \
                 forwards to"
                    .to_owned(),
            ),
            Some(app) if app == port => out.push(format!(
                "waf.port {port} is run.port too: the WAF listens on waf.port, and the app \
                 behind it on a port of its own"
            )),
            Some(_) => {}
        }
        if port < MIN_LISTEN_PORT {
            out.push(format!(
                "waf.port {port} is below {MIN_LISTEN_PORT}: the WAF runs without the \
                 privilege a lower port takes"
            ));
        }
        if self.env.values().any(|e| e.ssh_port() == port) {
            out.push(format!("waf.port {port} is SSH's port"));
        }
        let probed = self.run.health.as_ref().and_then(|h| h.http.as_deref());
        if probed
            .and_then(crate::server::health_address)
            .is_some_and(|address| address.port() == port)
        {
            out.push(format!(
                "waf.port {port} is the port run.health.http asks: the health check is the \
                 app's own, on run.port"
            ));
        }
        let config = waf.config(&self.name, self.run.port.unwrap_or(0));
        out.extend(config.rule_problems().iter().map(|p| format!("waf.{p}")));
        if let Some(limit) = waf.new_connections() {
            let problems = limit.problems();
            out.extend(problems.iter().map(|p| format!("waf.new_connections.{p}")));
        }
    }

    fn build_problems(&self, out: &mut Vec<String>) {
        if self.build.command.is_empty()
            || self.build.command.iter().any(std::string::String::is_empty)
        {
            out.push("build.command must be a list of non-empty words".to_owned());
        }
        if self.build.command.iter().any(|w| w.contains('\0')) {
            out.push("build.command has a NUL byte".to_owned());
        }
        if let Some(prebuilt) = &self.build.prebuilt {
            // A path a deploy can read from the app's directory, by the
            // rule `run.files` goes by.
            let plain = crate::release::is_inside(prebuilt)
                && prebuilt
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b));
            if !is_relative_inside(prebuilt) || !plain {
                out.push(format!(
                    "build.prebuilt: `{prebuilt}` must be a path inside the app in plain parts \
                     (letters, digits, `.`, `_`, `-`), without `..`"
                ));
            }
            if self.build.command != default_command() {
                out.push(
                    "build.prebuilt and build.command: one or the other; a prebuilt binary is \
                     shipped as it is"
                        .to_owned(),
                );
            }
        }
        if let Some(bin) = &self.build.bin {
            let ok = !bin.is_empty()
                && bin.len() <= 64
                && bin
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if !ok {
                out.push(format!(
                    "build.bin `{bin}` must be 1 to 64 letters, digits, `-` and `_`"
                ));
            }
        }
    }

    fn run_problems(&self, out: &mut Vec<String>) {
        if self.run.args.len() > 64 || self.run.args.iter().any(|a| a.contains('\0')) {
            out.push("run.args: at most 64 arguments, none with a NUL byte".to_owned());
        }
        for req in &self.run.requires {
            if matches!(req, Requirement::AnyOf(names) if names.len() < 2) {
                out.push("run.requires: a set of settings needs two or more names".to_owned());
            }
            for name in req.names() {
                if let Err(problem) = check_env_name(name) {
                    out.push(format!("run.requires: {name}: {problem}"));
                }
            }
        }
        if self.run.files.len() > 64 {
            out.push("run.files: at most 64 files".to_owned());
        }
        let mut seen = BTreeSet::new();
        for file in &self.run.files {
            // What a deploy can upload (`RemotePath`) and the agent install
            // (`release::is_inside`): plain parts, no `..`, `.` or empty ones.
            let plain = crate::release::is_inside(file)
                && file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b));
            if !is_relative_inside(file) || !plain {
                out.push(format!(
                    "run.files: `{file}` must be a path inside the app in plain parts (letters, \
                     digits, `.`, `_`, `-`), without `..`"
                ));
            } else if !seen.insert(file) {
                out.push(format!("run.files: `{file}` is listed twice"));
            }
        }
        if let Some(health) = &self.run.health {
            if let Some(url) = &health.http
                && !is_loopback_url(url)
            {
                out.push(format!(
                    "run.health.http `{url}` must be http://127.0.0.1:<port>/…, \
                         http://localhost:<port>/… or http://[::1]:<port>/…: it is checked on \
                         the server itself"
                ));
            }
            if !(1..=600).contains(&health.timeout_secs) {
                out.push("run.health.timeout_secs must be 1 to 600".to_owned());
            }
        }
    }

    fn access_problems(&self, out: &mut Vec<String>) {
        let top_ai = self.access.as_ref().is_some_and(|a| a.ai);
        let top_cap = self.access.as_ref().and_then(|a| a.ai_monthly_cap_tokens);
        if let Some(access) = &self.access {
            if let Some(cap) = access.ai_monthly_cap_tokens
                && !(1..=MAX_ACCESS_CAP_TOKENS).contains(&cap)
            {
                out.push(format!(
                    "access.ai_monthly_cap_tokens must be 1 to {MAX_ACCESS_CAP_TOKENS}"
                ));
            }
            if !access.ai && access.ai_monthly_cap_tokens.is_some() {
                out.push("access.ai_monthly_cap_tokens requires access.ai = true".to_owned());
            }
            if access.ai && access.ai_monthly_cap_tokens.is_none() {
                out.push(
                    "access.ai_monthly_cap_tokens is required when access.ai = true".to_owned(),
                );
            }
        }
        for (name, env) in &self.env {
            let Some(ea) = &env.access else {
                continue;
            };
            if let Some(cap) = ea.ai_monthly_cap_tokens
                && !(1..=MAX_ACCESS_CAP_TOKENS).contains(&cap)
            {
                out.push(format!(
                    "env.{name}.access.ai_monthly_cap_tokens must be 1 to {MAX_ACCESS_CAP_TOKENS}"
                ));
            }
            let effective_ai = ea.ai.unwrap_or(top_ai);
            if !effective_ai && ea.ai_monthly_cap_tokens.is_some() {
                out.push(format!(
                    "env.{name}.access.ai_monthly_cap_tokens requires ai = true"
                ));
            }
            if effective_ai && ea.ai_monthly_cap_tokens.or(top_cap).is_none() && !top_ai {
                out.push(format!(
                    "env.{name}.access.ai_monthly_cap_tokens is required when env.{name}.access.ai = true"
                ));
            }
        }
        if self.any_access_ai() {
            for key in ["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "ERPC_AI_TOKEN"] {
                if self.vars.contains_key(key) {
                    out.push(format!(
                        "vars.{key} conflicts with [access] ai = true, which mints ERPC AI credentials"
                    ));
                }
            }
        }
        if self.any_access_rpc() && self.vars.contains_key("ERPC_API_KEY") {
            out.push(
                "vars.ERPC_API_KEY conflicts with [access] rpc = true, which mints ERPC_API_KEY"
                    .to_owned(),
            );
        }
        for key in [
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_API_KEY",
            "ERPC_AI_TOKEN",
            "ANTHROPIC_BASE_URL",
            "ERPC_API_KEY",
            "SOLANA_RPC_ENDPOINT",
        ] {
            if self.secrets.contains_key(key)
                && let Some(problem) = self.access_secret_conflict(key)
            {
                out.push(problem);
            }
        }
    }
}

fn check_template(template: &str, chain: Chain) -> Result<(), String> {
    let shape =
        || format!("`{template}` is not <chain>/<template>@<version>, such as solana/pumpfun@1");
    let (path, version) = template.split_once('@').ok_or_else(shape)?;
    let (of, name) = path.split_once('/').ok_or_else(shape)?;
    if !is_slug(name, 32) || version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return Err(shape());
    }
    if of != chain.as_str() {
        return Err(format!(
            "`{template}` is for {of}, and this app is for {chain}"
        ));
    }
    Ok(())
}

fn is_relative_inside(path: &str) -> bool {
    let path = Path::new(path);
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

fn is_loopback_url(url: &str) -> bool {
    ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"]
        .iter()
        .find_map(|prefix| url.strip_prefix(prefix))
        .is_some_and(|rest| {
            let port: String = rest.chars().take_while(char::is_ascii_digit).collect();
            let after = &rest[port.len()..];
            port.parse::<u16>().is_ok_and(|p| p != 0)
                && (after.is_empty() || after.starts_with('/'))
        })
}

fn is_pubkey(chain: Chain, key: &str) -> bool {
    match chain {
        // Base58 of 32 bytes: 32 to 44 characters, without 0, O, I or l.
        Chain::Solana => {
            (32..=44).contains(&key.len())
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
        }
    }
}
