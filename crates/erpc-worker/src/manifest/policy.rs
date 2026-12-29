// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Effective `[access]` resolution, key/setting separation, missing requirements, and warnings.

#[cfg(doc)]
use super::Env;
use super::{
    Credential, DEFAULT_ENV, EnvAccess, LineKind, Manifest, Requirement, ResolvedAccess,
    SEAL_SERVICE, SecretRef, credential_in, looks_secret,
};

impl Manifest {
    /// Resolves top-level `[access]` merged with `env_access`.
    ///
    /// Returns `None` when both `ai` and `rpc` resolve to `false`. When
    /// `ai` resolves to `false`, `ai_monthly_cap_tokens` is `None`.
    #[must_use]
    pub fn resolve_access_for(&self, env_access: Option<&EnvAccess>) -> Option<ResolvedAccess> {
        let top_ai = self.access.as_ref().is_some_and(|a| a.ai);
        let top_cap = self.access.as_ref().and_then(|a| a.ai_monthly_cap_tokens);
        let top_rpc = self.access.as_ref().is_some_and(|a| a.rpc);
        let raw_ai = env_access.and_then(|e| e.ai).unwrap_or(top_ai);
        let ai_monthly_cap_tokens = if raw_ai {
            env_access.and_then(|e| e.ai_monthly_cap_tokens).or(top_cap)
        } else {
            None
        };
        let ai = raw_ai && ai_monthly_cap_tokens.is_some();
        let rpc = env_access.and_then(|e| e.rpc).unwrap_or(top_rpc);
        if !ai && !rpc {
            return None;
        }
        Some(ResolvedAccess {
            ai,
            ai_monthly_cap_tokens,
            rpc,
        })
    }

    /// The effective `[access]` policy for `env_name`, merging `[access]`
    /// with `[env.<env_name>.access]`.
    #[must_use]
    pub fn effective_access(&self, env_name: &str) -> Option<ResolvedAccess> {
        self.resolve_access_for(self.env.get(env_name).and_then(|e| e.access.as_ref()))
    }

    /// Why `name` cannot be stored under `[secrets]` alongside this manifest's
    /// `[access]` / `[env.<name>.access]` configuration, if any environment
    /// enables the conflicting `[access]` capability.
    #[must_use]
    pub fn access_secret_conflict(&self, name: &str) -> Option<String> {
        if self.any_access_ai() {
            if matches!(
                name,
                "ANTHROPIC_AUTH_TOKEN" | "ANTHROPIC_API_KEY" | "ERPC_AI_TOKEN"
            ) {
                return Some(format!(
                    "secrets.{name} conflicts with [access] ai = true, which mints ERPC AI credentials"
                ));
            }
            if name == "ANTHROPIC_BASE_URL" {
                return Some(
                    "secrets.ANTHROPIC_BASE_URL conflicts with [access] ai = true; override ANTHROPIC_BASE_URL in [vars] instead"
                        .to_owned(),
                );
            }
        }
        if self.any_access_rpc() {
            if name == "ERPC_API_KEY" {
                return Some(
                    "secrets.ERPC_API_KEY conflicts with [access] rpc = true, which mints ERPC_API_KEY"
                        .to_owned(),
                );
            }
            if name == "SOLANA_RPC_ENDPOINT" {
                return Some(
                    "secrets.SOLANA_RPC_ENDPOINT conflicts with [access] rpc = true; override SOLANA_RPC_ENDPOINT in [vars] instead"
                        .to_owned(),
                );
            }
        }
        None
    }

    /// The environment variables `[access]` provides across every environment
    /// (or `default` when no `[env.*]` table is present yet).
    #[must_use]
    pub fn access_everywhere_vars(&self) -> Vec<&'static str> {
        let mut everywhere = Vec::new();
        self.extend_access_everywhere(&mut everywhere);
        everywhere
    }

    pub(super) fn any_access_ai(&self) -> bool {
        self.access.as_ref().is_some_and(|a| a.ai)
            || self
                .env
                .values()
                .any(|e| e.access.as_ref().and_then(|a| a.ai) == Some(true))
    }

    pub(super) fn any_access_rpc(&self) -> bool {
        self.access.as_ref().is_some_and(|a| a.rpc)
            || self
                .env
                .values()
                .any(|e| e.access.as_ref().and_then(|a| a.rpc) == Some(true))
    }

    /// Why `reference` may not be read as a setting, when it may not: it
    /// is the trading key's. None for any other reference.
    ///
    /// For a `[secrets]` line, and for anything else read the way one is
    /// (a URL `erpc worker bench` is given by reference).
    #[must_use]
    pub fn key_as_setting(&self, reference: &SecretRef) -> Option<String> {
        const WHY: &str = "erpc hands the trading key to the app through [wallet] alone, on a \
                           pipe and only for a person at a terminal, and never reads it as a \
                           setting";
        if self.wallet.as_ref().is_some_and(|w| w.source == *reference) {
            return Some(format!(
                "{reference} is wallet.source, the trading key: {WHY}"
            ));
        }
        if reference.is_seal_entry() {
            return Some(format!(
                "{reference} is filed as a machine's sealing key (under the name \
                 {SEAL_SERVICE}), which is never read as a setting"
            ));
        }
        reference.is_key_entry().then(|| {
            format!(
                "{reference} is an entry filed as a trading key (its account ends in \
                 `.wallet`): {WHY}; a key is named under [wallet], and a setting is kept \
                 under another name"
            )
        })
    }

    /// The requirements in `run.requires` that neither `[vars]` nor
    /// `[secrets]` meets.
    #[must_use]
    pub fn missing(&self) -> Vec<&Requirement> {
        self.missing_besides(&[])
    }

    /// The requirements in `run.requires` that neither `[vars]`,
    /// `[secrets]` nor `provided` meets: `provided` are the settings a data
    /// line sets on the server ([`Env::line_vars`]). A set is met when any
    /// of its names is set.
    #[must_use]
    pub fn missing_besides(&self, provided: &[&str]) -> Vec<&Requirement> {
        let services = self.services.vars();
        self.run
            .requires
            .iter()
            .filter(|req| {
                !req.met(|n| {
                    self.vars.contains_key(n)
                        || self.secrets.contains_key(n)
                        || provided.contains(&n)
                        || services.iter().any(|(name, _)| *name == n)
                })
            })
            .collect()
    }

    /// The plain settings whose values carry a credential, with what kind
    /// each is: `[vars]` reach the server, and the repository, as written.
    /// Only the kinds that are seldom anything else ([`Credential::sure`]).
    /// `check` warns of each in the language of the run. A setting whose
    /// name already says it is a secret is in [`Self::warnings`] instead.
    #[must_use]
    pub fn credentials_in_vars(&self) -> Vec<(&str, Credential)> {
        self.vars
            .iter()
            .filter(|(name, _)| !looks_secret(name))
            .filter_map(|(name, value)| {
                // Only what is seldom anything else: see `Credential::sure`.
                let kind = credential_in(value).filter(|kind| kind.sure())?;
                Some((name.as_str(), kind))
            })
            .collect()
    }

    /// Things that are allowed but probably not meant. A credential in a
    /// `[vars]` value is one more, told by [`Self::credentials_in_vars`].
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for name in self.vars.keys() {
            if looks_secret(name) {
                out.push(format!(
                    "vars.{name} looks like a secret; [vars] reach the server as written, \
                     so move it to [secrets] as a reference"
                ));
            }
        }
        // A setting every environment's data line or `[access]` policy sets
        // is not missing.
        let mut everywhere: Vec<&str> = LineKind::ALL
            .into_iter()
            .filter(|kind| {
                !self.env.is_empty()
                    && self
                        .env
                        .values()
                        .all(|e| e.lines.iter().any(|l| l.kind == *kind))
            })
            .map(LineKind::setting)
            .collect();
        self.extend_access_everywhere(&mut everywhere);
        for req in self.missing_besides(&everywhere) {
            // A line's setting comes from the line: say so, rather than
            // send the reader to [vars] for an endpoint erpc provides.
            let line = LineKind::ALL
                .into_iter()
                .find(|k| k.setting() == req.first());
            out.push(match line {
                Some(kind) if !kind.on_run() => format!(
                    "{req} is required (run.requires) and not set; `--{}` on deploy starts a \
                     line that provides it, or add it to [vars]",
                    kind.flag()
                ),
                Some(kind) => format!(
                    "{req} is required (run.requires) and not set; `--{flag}` on deploy, or on \
                     run with `--ip <IPV4>`, starts a line that provides it; or add it to [vars]",
                    flag = kind.flag()
                ),
                None => format!(
                    "{req} is required (run.requires) and not set; add it to [vars], or to \
                     [secrets] as a reference"
                ),
            });
        }
        if self.wallet.as_ref().is_some_and(|w| w.pubkey.is_none()) {
            out.push(
                "wallet.pubkey is not set, so the key read cannot be checked against it".to_owned(),
            );
        }
        for (name, env) in &self.env {
            if !env.account && self.effective_access(name).is_some() {
                out.push(format!(
                    "env.{name}: [access] requires account = true; deploy to `{name}` will refuse \
                     until the environment is kept in the ERPC account (account = true) or \
                     `[env.{name}.access]` disables `ai` and `rpc`"
                ));
            }
            if env.host.is_some() && env.firewall.ssh_allow.is_empty() {
                out.push(format!(
                    "env.{name}.firewall.ssh_allow is empty; deploy will allow SSH only from \
                     the address it runs from"
                ));
            }
        }
        // Opening the port does nothing for an app that listens on loopback,
        // which is where the templates listen unless told otherwise. Behind
        // a WAF loopback is where it should listen.
        if self.waf.is_none()
            && self.env.values().any(|e| !e.firewall.app_allow.is_empty())
            && !self.vars.keys().any(|k| k.ends_with("BIND"))
        {
            out.push(
                "firewall.app_allow opens run.port, and the app still listens on loopback only \
                 unless a setting says otherwise (the pumpfun template: API_BIND = \"0.0.0.0\")"
                    .to_owned(),
            );
        }
        // An app whose servers are reached from any machine through
        // 1Password still cannot start from another machine if its keys are
        // in this one's keychain or keystore.
        if self.env.values().any(|e| e.inventory.is_some()) {
            let local = self
                .secrets
                .iter()
                .map(|(name, r)| (format!("secrets.{name}"), r))
                .chain(
                    self.wallet
                        .iter()
                        .map(|w| ("wallet.source".to_owned(), &w.source)),
                )
                .filter(|(_, r)| r.is_local());
            for (at, reference) in local {
                out.push(format!(
                    "{at} is {reference}, which only this machine has; the servers are in \
                     1Password, so keep it in 1Password too or another machine cannot start \
                     the app"
                ));
            }
        }
        out
    }

    fn extend_access_everywhere(&self, everywhere: &mut Vec<&'static str>) {
        let ai_everywhere = if self.env.is_empty() {
            self.effective_access(DEFAULT_ENV).is_some_and(|a| a.ai)
        } else {
            self.env
                .keys()
                .all(|k| self.effective_access(k).is_some_and(|a| a.ai))
        };
        if ai_everywhere {
            everywhere.extend([
                "ANTHROPIC_AUTH_TOKEN",
                "ERPC_AI_TOKEN",
                "ANTHROPIC_BASE_URL",
            ]);
        }
        let rpc_everywhere = if self.env.is_empty() {
            self.effective_access(DEFAULT_ENV).is_some_and(|a| a.rpc)
        } else {
            self.env
                .keys()
                .all(|k| self.effective_access(k).is_some_and(|a| a.rpc))
        };
        if rpc_everywhere {
            everywhere.extend(["ERPC_API_KEY", "SOLANA_RPC_ENDPOINT"]);
        }
    }
}
