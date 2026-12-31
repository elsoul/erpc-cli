// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use super::init_cmd::{describe, lacks_its_key};
use super::locate::locate;
use super::{
    CliError, Code, DEFAULT_ENV, Dir, Manifest, ManifestError, Outcome, json, manifest,
    manifest_scope,
};

/// The `name` in the erpc.toml in `dir`, when it can be read.
pub(super) fn manifest_name(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join(manifest::FILE_NAME)).ok()?;
    let table: toml::Table = text.parse().ok()?;
    table.get("name")?.as_str().map(ToOwned::to_owned)
}

pub(super) fn manifest_error(path: &Path, error: &ManifestError) -> CliError {
    let message = match error {
        ManifestError::Read(_) => error.to_string(),
        ManifestError::Syntax(_) | ManifestError::Invalid(_) => {
            format!("{}: {error}", path.display())
        }
    };
    let dir_scope = manifest_scope(path);
    CliError::new(Code::Failed, message).hint(t!(
        "worker.manifest.fix",
        file = manifest::FILE_NAME,
        dir_scope
    ))
}

/// What a deploy from this machine would lack, as `check` says it, for the
/// app whose erpc.toml is at `path`: looked for, and nothing run. `check`
/// runs nothing in the app's directory, since `erpc ai` runs it without
/// asking, in a directory that may be anyone's.
pub(crate) fn deploy_needs(manifest: &Manifest, path: &Path) -> Vec<String> {
    let root = crate::worker::build::app_root(path);
    let probe = crate::worker::build::Probe::Look;
    let mut needs: Vec<String> = crate::worker::build::missing_tools(manifest, &root, probe)
        .into_iter()
        .map(|(what, hint)| {
            if hint.is_empty() {
                what
            } else {
                format!("{what}; {hint}")
            }
        })
        .collect();
    if let Err(no_key) = crate::ai::vps_access::login_key() {
        needs.push(no_key);
    }
    needs
}

/// `erpc worker check`: what erpc.toml describes, or every problem with it.
pub(super) fn check(json: bool, dir: &Dir, env: Option<&str>) -> Outcome {
    let path = match locate(dir) {
        Ok(path) => path,
        Err(e) => return e.into(),
    };
    let manifest = match Manifest::load(&path) {
        Ok(manifest) => manifest,
        Err(ManifestError::Invalid(problems)) => {
            return problems_found(json, &path, &problems);
        }
        Err(e) => return manifest_error(&path, &e).into(),
    };
    if let Some(env) = env
        && let Err(message) = manifest.env(env)
    {
        return problems_found(json, &path, &[message]);
    }
    let mut warnings = manifest.warnings();
    // A credential written under [vars] is in the file that is committed
    // and reaches the server as text: said, and the app still deploys.
    let dir_scope = manifest_scope(&path);
    for (name, kind) in manifest.credentials_in_vars() {
        let what = credential_said(kind);
        warnings.push(t!("worker.check.var_credential", name, what, dir_scope));
    }
    // What a deploy from this machine would lack, said now rather than
    // after a server is bought.
    for what in deploy_needs(&manifest, &path) {
        warnings.push(t!("worker.check.deploy_needs", what));
    }
    warnings.extend(keystore_warnings(&manifest));
    if json {
        crate::print_json(&json!({
            "path": path,
            "valid": true,
            "manifest": manifest,
            "warnings": warnings,
        }));
        return Outcome::Done(String::new());
    }
    Outcome::Done(
        describe_drawn(&path, &manifest, &warnings, &manifest_scope(&path))
            .or_plain(describe(&path, &manifest, &warnings)),
    )
}

/// A warning for each `keystore:` reference this machine's keystore has no
/// entry for: the value was kept on another machine, and nothing here can
/// start the app with it. Looked for, not read: no passphrase is asked.
pub(super) fn keystore_warnings(m: &Manifest) -> Vec<String> {
    m.secrets
        .iter()
        .map(|(name, r)| (format!("secrets.{name}"), r))
        .chain(
            m.wallet
                .iter()
                .map(|w| ("wallet.source".to_owned(), &w.source)),
        )
        .filter_map(|(at, reference)| {
            let manifest::SecretRef::Keystore { service, account } = reference else {
                return None;
            };
            match crate::worker::keystore::has(service, account) {
                Ok(true) => None,
                Ok(false) => Some(t!("worker.check.keystore_missing", at, reference)),
                Err(error) => Some(t!("worker.check.keystore_unread", at, reference, error)),
            }
        })
        .collect()
}

/// What kind of credential a `[vars]` value carries, in the words of the
/// run.
pub(super) fn credential_said(kind: manifest::Credential) -> String {
    use manifest::Credential;
    match kind {
        Credential::UrlUserinfo => t!("worker.check.credential.url_userinfo"),
        Credential::PrivateKey => t!("worker.check.credential.private_key"),
        Credential::Authorization => t!("worker.check.credential.authorization"),
        Credential::Jwt => t!("worker.check.credential.jwt"),
        Credential::Token => t!("worker.check.credential.token"),
        Credential::Parameter => t!("worker.check.credential.parameter"),
        Credential::WalletKey => t!("worker.check.credential.wallet_key"),
        Credential::Phrase => t!("worker.check.credential.phrase"),
        Credential::UrlPath => t!("worker.check.credential.url_path"),
    }
}

pub(super) fn problems_found(json: bool, path: &Path, problems: &[String]) -> Outcome {
    if json {
        crate::print_json(&json!({
            "path": path,
            "valid": false,
            "problems": problems,
        }));
        return Outcome::Problems(String::new());
    }
    let head = tn!(
        "worker.check.problems",
        problems.len(),
        path = path.display()
    );
    let mut report = head.clone();
    for problem in problems {
        report.push_str("\n  - ");
        report.push_str(problem);
    }
    let drawn = problems.iter().fold(
        crate::cli::ui::Report::new().marked("🩺", head),
        |r, p| r.detail(format!("• {p}")),
    );
    Outcome::Problems(drawn.or_plain(report))
}

/// The services a deploy puts on the server, with what each gives the app;
/// none when `[services]` names none.
pub(super) fn services_named(m: &Manifest) -> Option<String> {
    let names: Vec<String> = m
        .services
        .vars()
        .iter()
        .map(|(var, _)| {
            let service = if *var == "REDIS_URL" {
                "redis"
            } else {
                "postgres"
            };
            format!("{service} ({var})")
        })
        .collect();
    (!names.is_empty()).then(|| names.join(", "))
}

/// What `check` shows at a terminal: the app, then its settings aligned.
pub(super) fn describe_drawn(
    path: &Path,
    m: &Manifest,
    warnings: &[String],
    dir_scope: &str,
) -> crate::cli::ui::Report {
    let scope = format!(" --env {DEFAULT_ENV}{dir_scope}");
    let mut fields: Vec<(String, String)> = vec![("chain".into(), m.chain.to_string())];
    if let Some(template) = &m.template {
        fields.push(("template".into(), template.clone()));
    }
    fields.push((
        "build".into(),
        match &m.build.prebuilt {
            Some(prebuilt) => t!("worker.check.prebuilt_drawn", prebuilt, bin = m.bin()),
            None => format!("{}  → {}", m.build.command.join(" "), m.bin()),
        },
    ));
    if !m.vars.is_empty() {
        fields.push((
            "vars".into(),
            m.vars
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", "),
        ));
    }
    if let Some(services) = services_named(m) {
        fields.push(("services".into(), services));
    }
    if let Some([listens, limits]) = crate::worker::waf::described(m) {
        fields.push(("waf".into(), listens));
        fields.push((String::new(), limits));
    }
    for (name, reference) in &m.secrets {
        fields.push(("secret".into(), format!("{name} ← {reference}")));
    }
    if let Some(wallet) = &m.wallet {
        fields.push((
            "wallet".into(),
            wallet
                .pubkey
                .as_deref()
                .map_or_else(|| t!("worker.check.no_pubkey"), ToOwned::to_owned),
        ));
    }
    for (name, env) in &m.env {
        let place = if env.account {
            t!("worker.check.in_account")
        } else if env.inventory.is_some() {
            t!("worker.check.in_1password")
        } else {
            env.host
                .clone()
                .unwrap_or_else(|| t!("worker.check.no_server"))
        };
        fields.push(("env".into(), format!("{name}: {place}")));
    }
    // "Ready" only when nothing is left to set.
    let head = crate::cli::ui::Report::new();
    let head = if warnings.is_empty() {
        head.done(t!("worker.check.ready", name = m.name))
    } else {
        head.marked("📦", m.name.clone())
    };
    let mut report = head.detail(crate::cli::ui::tidy(path)).fields(fields);
    for warning in warnings {
        report = report.warning(warning.clone());
    }
    let mut next = Vec::new();
    if lacks_its_key(m) {
        next.push(format!("erpc worker key new{dir_scope}"));
    }
    if m.env.is_empty() {
        next.push(format!("erpc worker deploy{scope}"));
    }
    report.next(next)
}
