// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use super::check_cmd::services_named;
use super::init_repo::{Repository, app_name, choose, draw_made, near, next_steps, repository};
use super::list_cmd::index_path;
use super::{
    Chain, CliError, Code, DEFAULT_ENV, Manifest, Outcome, by_name, dir_scope_of, index, json,
    manifest, manifest_scope, name_scopes, prompt, template,
};

/// Whether the app trades with a key and has none yet: one made from a
/// template that does. An app that needs no key (the hello app, one made by
/// hand) is not told to make one.
pub(crate) fn lacks_its_key(m: &Manifest) -> bool {
    m.wallet.is_none()
        && m.template
            .as_deref()
            .and_then(template::of_tag)
            .is_some_and(|made_from| made_from.wallet)
}

/// The flag `erpc worker secret put` takes for `setting` of app `m`, with
/// its leading space, when the value need not be typed: what the template
/// the app was made from says of the setting ([`Template::secret_flag`]),
/// which is the choice `init`'s next steps make. Empty for a secret the
/// operator has to give, and for an app made by hand or from a template
/// this erpc does not carry.
pub(crate) fn secret_flag(m: &Manifest, setting: &str) -> &'static str {
    m.template
        .as_deref()
        .and_then(template::of_tag)
        .map_or("", |made_from| made_from.secret_flag(setting))
}

/// How the app's binary comes to be, as `check` says it: the command that
/// builds it, or the prebuilt binary shipped as it is.
pub(super) fn built_as(m: &Manifest) -> String {
    match &m.build.prebuilt {
        Some(prebuilt) => t!(
            "worker.check.prebuilt",
            prebuilt,
            bin = m.bin(),
            target = m.build.target.triple()
        ),
        None => t!(
            "worker.check.build",
            command = m.build.command.join(" "),
            bin = m.bin(),
            target = m.build.target.triple()
        ),
    }
}

/// What `check` says of environment `name` when its server facts are kept
/// elsewhere than in erpc.toml: in the ERPC account, or in 1Password.
pub(super) fn kept_elsewhere(m: &Manifest, name: &str, env: &manifest::Env) -> Option<String> {
    if env.account {
        return Some(t!(
            "worker.check.env_in_account",
            name,
            service = m.unit_id(name)
        ));
    }
    env.inventory.as_ref().map(|inventory| {
        t!(
            "worker.check.env_in_1password",
            name,
            vault = inventory.vault,
            service = m.unit_id(name)
        )
    })
}

/// The human-readable summary `check` prints.
pub(super) fn describe(path: &Path, m: &Manifest, warnings: &[String]) -> String {
    let dir_scope = manifest_scope(path);
    let scope = format!(" --env {DEFAULT_ENV}{dir_scope}");
    let mut lines = vec![
        format!("{}  ({})", m.name, path.display()),
        format!("  chain     {}", m.chain),
    ];
    if let Some(template) = &m.template {
        lines.push(format!("  template  {template}"));
    }
    lines.push(format!("  build     {}", built_as(m)));
    if !m.vars.is_empty() {
        let names: Vec<&str> = m.vars.keys().map(String::as_str).collect();
        lines.push(format!("  vars      {}", names.join(", ")));
    }
    if let Some(services) = services_named(m) {
        lines.push(format!("  services  {services}"));
    }
    if let Some([listens, limits]) = crate::worker::waf::described(m) {
        lines.push(format!("  waf       {listens}"));
        lines.push(format!("            {limits}"));
    }
    for (name, reference) in &m.secrets {
        lines.push(format!("  secret    {name} ← {reference}"));
    }
    match &m.wallet {
        Some(wallet) => lines.push(format!(
            "  wallet    {} ← {}",
            wallet
                .pubkey
                .clone()
                .unwrap_or_else(|| t!("worker.check.no_pubkey")),
            wallet.source
        )),
        None if lacks_its_key(m) => lines.push(format!(
            "  wallet    {}",
            t!("worker.check.no_wallet", dir_scope)
        )),
        None => {}
    }
    if m.env.is_empty() {
        lines.push(format!("  env       {}", t!("worker.check.no_env", scope)));
    }
    for (name, env) in &m.env {
        if let Some(kept) = kept_elsewhere(m, name, env) {
            lines.push(format!("  env       {kept}"));
            continue;
        }
        let host = env
            .host
            .clone()
            .unwrap_or_else(|| t!("worker.check.no_server"));
        let resource = env.resource.as_ref().map_or_else(String::new, |r| {
            format!(
                "  [{}{}{}]",
                r.kind.as_str(),
                r.region
                    .as_ref()
                    .map_or_else(String::new, |g| format!(" {g}")),
                if r.hourly {
                    t!("worker.check.hourly")
                } else {
                    String::new()
                }
            )
        });
        lines.push(format!(
            "  env       {}",
            t!(
                "worker.check.env",
                name,
                host,
                resource,
                service = m.unit_id(name)
            )
        ));
    }
    for warning in warnings {
        lines.push(format!("warning: {warning}"));
    }
    lines.join("\n")
}

/// What `erpc worker init` was asked for.
pub(super) struct InitRequest<'a> {
    pub(super) chain: Chain,
    pub(super) template: Option<&'a str>,
    pub(super) name: Option<&'a str>,
    pub(super) into: Option<&'a Path>,
    pub(super) git: bool,
    /// Whether a person is there to pick.
    pub(super) ask: bool,
}

/// `erpc worker init`: a new app directory from a template, its erpc.toml
/// included, entered in this machine's index.
pub(super) fn init(json: bool, req: &InitRequest<'_>) -> Outcome {
    // A person at a terminal sees the exchange drawn: a heading, the picker,
    // a spinner while the app is made, and the next steps in a box. A
    // script (--yes, --json, no terminal) gets plain lines or JSON.
    // Drawn only when the result goes to a terminal too: `init > log` keeps
    // the plain lines on stdout.
    let drawn = req.ask && crate::cli::ui::stdout_drawn();
    if drawn {
        prompt::intro("erpc worker init");
    }
    let (template, name, dest) = match choose(req).and_then(|(template, default_name)| {
        let (name, dest) = app_name(req, default_name)?;
        Ok((template, name, dest))
    }) {
        Ok(chosen) => chosen,
        Err(e) => {
            if drawn {
                prompt::outro_cancel(&t!("worker.init.nothing_made"));
            }
            return e.into();
        }
    };
    let spinner = drawn.then(|| {
        prompt::Spinner::start(&t!("worker.init.making", name, template = template.tag()))
    });
    let files = match template.write(&name, &dest) {
        Ok(files) => files,
        Err(e) => {
            if let Some(spinner) = spinner {
                spinner.error(&e);
                prompt::outro_cancel(&t!("worker.init.nothing_made"));
            }
            return CliError::new(Code::Failed, e)
                .hint(t!("worker.init.pick_another"))
                .into();
        }
    };
    let dest = std::fs::canonicalize(&dest).unwrap_or(dest);
    let git = if req.git {
        repository(&dest)
    } else {
        Repository::Skipped("--no-git")
    };
    // The app is made; an index that cannot be written only costs `list`.
    let indexed = index_path()
        .and_then(|p| {
            index::update(&p, |i| Ok(((), i.remember(&name, &dest)?)))
                .map_err(|e| CliError::new(Code::Failed, e))
        })
        .err();
    // Each step names the new app, wherever it is run from: by its name
    // when erpc knows it, else by its directory.
    let by_its_name = indexed.is_none() && by_name(&name).is_ok_and(|d| d == dest);
    let (dir_scope, flag_scope) = if by_its_name {
        name_scopes(&name)
    } else {
        let by_dir = dir_scope_of(&dest);
        (by_dir.clone(), by_dir)
    };
    let next = next_steps(&dest, &dir_scope, &flag_scope, &template);
    if json {
        crate::print_json(&json!({
            "name": name,
            "dir": dest,
            "template": template.tag(),
            "files": files,
            "repository": git.json(),
            "indexed": indexed.is_none(),
            "next": next,
        }));
        return Outcome::Done(String::new());
    }
    // An app that trades is warned about its funds; one with nothing to set
    // up is told so, since that is the news.
    let closing = if template.wallet {
        Closing::Funds(t!("worker.init.funds", dir_scope))
    } else {
        Closing::Ready(t!("worker.init.ready"))
    };
    if let Some(spinner) = spinner {
        spinner.stop(&tn!(
            "worker.init.made",
            files.len(),
            name,
            template = template.tag()
        ));
        prompt::info(&t!("worker.init.at", dir = near(&dest).display()));
        draw_made(&git, indexed.as_ref(), &next, &closing);
        return Outcome::Done(String::new());
    }
    let made = tn!(
        "worker.init.made_in",
        files.len(),
        name,
        template = template.tag(),
        dir = dest.display()
    );
    let mut lines = vec![made, git.text()];
    if let Some(e) = indexed {
        lines.push(format!(
            "warning: {}",
            t!("worker.init.unlisted", error = e.message)
        ));
    }
    lines.push(String::new());
    lines.push("Next:".to_owned());
    lines.extend(next.iter().map(|step| format!("  {step}")));
    lines.push(String::new());
    lines.push(closing.text().to_owned());
    Outcome::Done(lines.join("\n"))
}

/// The last word `init` has on the app it made.
pub(super) enum Closing {
    /// It trades: what that means for the funds in its wallet.
    Funds(String),
    /// It needs nothing set up first.
    Ready(String),
}

impl Closing {
    pub(super) fn text(&self) -> &str {
        match self {
            Self::Funds(text) | Self::Ready(text) => text,
        }
    }
}
