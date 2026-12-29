// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::session_ops::planned;
use super::{Outcome, ParkedReport, Revocation, SignInReport, StoreKind, browser, session};

/// Seconds since the Unix epoch.
///
/// A clock before 1970 would make every session look expired, which is the
/// safe direction, so this saturates rather than failing.
pub(crate) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The dashboard's sign-up page, in the operator's language.
pub(super) fn signup_url(locale: Option<&str>) -> &'static str {
    if locale.is_some_and(|l| l.starts_with("ja")) {
        "https://dashboard.erpc.global/ja/signup"
    } else {
        "https://dashboard.erpc.global/en/signup"
    }
}

/// Opens the sign-up page. An account is made there, not here: erpc never
/// sees a password.
pub(crate) fn signup(json: bool, no_browser: bool) -> Outcome {
    let configured = session::config_path()
        .ok()
        .and_then(|path| crate::account::config::get(&path, "locale").ok().flatten());
    let from_env = std::env::var("LC_ALL")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var("LANG").ok());
    let url = signup_url(configured.as_deref().or(from_env.as_deref()));
    let opened = match browser::decide(no_browser, |n| std::env::var_os(n)) {
        Ok(()) => browser::open(url).is_ok(),
        Err(_) => false,
    };
    if json {
        crate::print_json(&serde_json::json!({ "url": url, "browser_opened": opened }));
        return Outcome::Done(String::new());
    }
    let first = if opened {
        "A browser is opening the sign-up page."
    } else {
        "Open the sign-up page:"
    };
    Outcome::Done(format!(
        "{first}\n  {url}\nWhen your account is ready, run `erpc login`."
    ))
}

/// What `erpc config` was asked to do.
pub(crate) enum ConfigRequest {
    /// Show one setting, or all of them.
    Get(Option<String>),
    /// Change a setting.
    Set(String, String),
    /// Print the file's path.
    Path,
    /// Write a starting file.
    Init,
}

/// Reads or writes the configuration.
pub(crate) fn config(json: bool, request: ConfigRequest) -> Outcome {
    let path = match session::config_path() {
        Ok(path) => path,
        Err(e) => return Outcome::Failed(e),
    };
    let result = match request {
        ConfigRequest::Path => Ok(if json {
            crate::print_json(&serde_json::json!({ "path": path }));
            String::new()
        } else {
            path.display().to_string()
        }),
        ConfigRequest::Init => crate::account::config::init(&path).map(|wrote| {
            if wrote {
                format!("Wrote {}.", path.display())
            } else {
                format!("{} already exists; it was left as it is.", path.display())
            }
        }),
        ConfigRequest::Set(key, value) => crate::account::config::set(&path, &key, &value)
            .map(|()| format!("{key} = \"{value}\"")),
        ConfigRequest::Get(Some(key)) => crate::account::config::get(&path, &key).map(|value| {
            if json {
                crate::print_json(&serde_json::json!({ key.as_str(): value }));
                String::new()
            } else {
                value.unwrap_or_default()
            }
        }),
        ConfigRequest::Get(None) => crate::account::config::all(&path).map(|pairs| {
            if json {
                let map: serde_json::Map<String, serde_json::Value> = pairs
                    .into_iter()
                    .map(|(k, v)| (k, serde_json::Value::String(v)))
                    .collect();
                crate::print_json(&serde_json::Value::Object(map));
                String::new()
            } else if pairs.is_empty() {
                format!("No settings in {}.", path.display())
            } else {
                pairs
                    .iter()
                    .map(|(k, v)| format!("{k} = \"{v}\""))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        }),
    };
    match result {
        Ok(text) => Outcome::Done(text),
        Err(e) => Outcome::Failed(e),
    }
}

/// Reports what this machine is doing with your session.
///
/// Synchronous on purpose: it looks at this machine and asks nothing of
/// the network, so it works when nothing else does.
pub(crate) fn doctor(json: bool, requested: Option<StoreKind>) -> Outcome {
    let (selection, vault) = match planned(requested) {
        Ok(planned) => planned,
        Err(e) => return Outcome::Failed(e),
    };
    let state_dir = match session::state_dir() {
        Ok(dir) => dir,
        Err(e) => return Outcome::Failed(e),
    };
    let on_disk = crate::account::doctor::secrets_on_disk(&state_dir);
    let mut found = crate::account::doctor::findings(selection, &on_disk);
    // Which vault, for a 1Password store: the first thing to check when a
    // session is not where the operator expected it.
    if matches!(
        selection.kind,
        StoreKind::OnePasswordDesktop | StoreKind::OnePasswordServiceAccount
    ) {
        let overridden = std::env::var("ERPC_CREDENTIAL_VAULT")
            .ok()
            .filter(|v| !v.is_empty());
        found.insert(
            1,
            match (overridden, vault) {
                (Some(id), _) => crate::account::doctor::Finding::ok(
                    "1Password vault",
                    format!("{id} (from ERPC_CREDENTIAL_VAULT)"),
                ),
                (None, Some(id)) => crate::account::doctor::Finding::ok(
                    "1Password vault",
                    format!("{id} (chosen at `erpc login`)"),
                ),
                (None, None) => crate::account::doctor::Finding::warn(
                    "1Password vault",
                    "none chosen; run `erpc login` and pick one".to_owned(),
                ),
            },
        );
    }
    // Signer key files nothing could wipe: erpc wipes those it finds when
    // it starts, so any here are ones it could not.
    let left = erpc_chain_solana::cli::leftovers(&state_dir);
    if !left.is_empty() {
        let dirs: Vec<String> = left.iter().map(|d| d.display().to_string()).collect();
        found.push(crate::account::doctor::Finding::warn(
            "Solana signer files",
            format!(
                "{} — left by an erpc that was stopped during a command, and they may hold keys \
                 in cleartext. erpc could not remove them; check the permissions and delete them.",
                dirs.join(", ")
            ),
        ));
    }
    if let Some(skills) = crate::ai::skills::finding() {
        found.push(skills);
    }
    let found = found;
    let worst = crate::account::doctor::worst(&found);

    if json {
        crate::print_json(&serde_json::json!({
            "status": match worst {
                crate::account::doctor::Level::Ok => "ok",
                crate::account::doctor::Level::Note => "note",
                crate::account::doctor::Level::Warn => "warn",
            },
            "state_dir": state_dir,
            "config": session::config_path().ok(),
            "findings": found,
        }));
        return doctor_outcome(worst);
    }

    let mut lines = Vec::new();
    for finding in &found {
        lines.push(format!(
            "{} {}: {}",
            crate::account::doctor::marker(finding.level),
            finding.subject,
            finding.detail
        ));
    }
    // Printed here rather than returned, because a report is not an
    // error message: `Outcome::Failed` prefixes "error:" and writes to
    // stderr, which is right for a failure and wrong for a page of
    // findings. The outcome then carries only the exit status.
    println!("{}", lines.join("\n"));
    doctor_outcome(worst)
}

/// A warning exits non-zero.
///
/// A cron or a CI job that runs `erpc doctor` to assert this machine is
/// clean has to be able to tell, and a command that always exits 0 can
/// say nothing to one.
pub(super) fn doctor_outcome(worst: crate::account::doctor::Level) -> Outcome {
    if worst == crate::account::doctor::Level::Warn {
        Outcome::Problems(String::new())
    } else {
        Outcome::Done(String::new())
    }
}

/// What `logout` says, from what happened at the issuer.
pub(super) const fn sign_out_message(revocation: Revocation) -> &'static str {
    match revocation {
        Revocation::Confirmed => "Signed out, and the session was revoked at the issuer.",
        // Worth saying: the local copy is gone either way, but a token
        // that was not revoked is still live until it expires.
        Revocation::NotConfirmed => {
            "Signed out locally. The issuer did not confirm the revocation, so the session may \
             stay valid until it expires."
        }
        Revocation::NothingToRevoke => {
            "There was no session on this machine; nothing to sign out of."
        }
    }
}

/// What `login` says about what it could not do cleanly.
pub(super) fn sign_in_warnings(report: &SignInReport) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(why) = &report.previous_unreadable {
        out.push(format!(
            "the session stored before this one could not be read ({why}), so it was replaced \
             without being revoked and may stay valid until it expires."
        ));
    }
    if let Some(parked) = &report.parked {
        out.push(parked_warning(parked));
    }
    out
}

/// What `login` says about a parked file it could not deal with cleanly.
///
/// Each sentence is conditional on what actually happened: "revoked" only
/// when the issuer accepted it, "deleted" only when the file is gone.
pub(super) fn parked_warning(report: &ParkedReport) -> String {
    let path = report.path.display();
    let token = if report.revoked {
        "the older session in it was revoked"
    } else {
        "the older session in it could NOT be revoked and may stay valid until it expires"
    };
    if report.removed {
        format!("removed {path}; {token}.")
    } else {
        format!(
            "could not delete {path}; {token}. erpc will not use it. Check the permissions on \
             its directory and delete it yourself."
        )
    }
}
