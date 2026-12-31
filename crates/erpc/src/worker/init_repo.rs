// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use super::init_cmd::{Closing, InitRequest};
use super::{
    CliError, Code, LineKind, Manifest, Template, json, manifest, prompt, shell_word, template,
};

/// `dir` as short as it can be said from here: relative when it is under
/// the current directory.
pub(super) fn near(dir: &Path) -> PathBuf {
    std::env::current_dir()
        .ok()
        .and_then(|cwd| dir.strip_prefix(&cwd).ok().map(Path::to_path_buf))
        .filter(|rel| !rel.as_os_str().is_empty())
        .unwrap_or_else(|| dir.to_path_buf())
}

/// What to do next, from what the new app's erpc.toml says it lacks: the
/// key when its template trades with one, a `secret put` for each setting
/// nothing provides (with the flag that gives its value, when nobody has
/// to type it), the check, a run with the flag of each line whose setting
/// it needs, then the deploy with the same flags. The same order as
/// `docs/worker.md` and the erpc-worker skill give.
///
/// `dir_scope` names the app after a verb that takes it as its argument,
/// and `flag_scope` after `secret put`, whose own argument comes first and
/// which takes the app by `--dir` only.
pub(super) fn next_steps(
    dest: &Path,
    dir_scope: &str,
    flag_scope: &str,
    made_from: &Template,
) -> Vec<String> {
    let trades = made_from.wallet;
    let manifest = std::fs::read_to_string(dest.join(manifest::FILE_NAME))
        .ok()
        .and_then(|text| Manifest::parse(&text).ok());
    let mut next = vec![format!("cd {}", shell_word(&near(dest).to_string_lossy()))];
    if trades && manifest.as_ref().is_none_or(|m| m.wallet.is_none()) {
        next.push(format!("erpc worker key new{dir_scope}"));
    }
    let mut run_flags = String::new();
    for req in manifest.iter().flat_map(Manifest::missing) {
        match LineKind::ALL
            .into_iter()
            .find(|k| k.setting() == req.first())
        {
            Some(kind) if !kind.on_run() => {}
            Some(kind) => {
                run_flags.push_str(" --");
                run_flags.push_str(kind.flag());
            }
            None => {
                let dir_scope = flag_scope;
                let (setting, how) = (req.first(), made_from.secret_flag(req.first()));
                next.push(format!("erpc worker secret put {setting}{how}{dir_scope}"));
            }
        }
    }
    next.push(format!("erpc worker check{dir_scope}"));
    if run_flags.is_empty() {
        next.push(format!("erpc worker run{dir_scope}"));
    } else {
        next.push(format!("erpc worker run{dir_scope}{run_flags} --ip <IPV4>"));
    }
    // With no server named, deploy lists the account's and offers a new
    // hourly one, its price asked first. A new app has no environment but
    // the default one, which a deploy without `--env` means: its scope is
    // the app's.
    let scope = dir_scope;
    next.push(format!("erpc worker deploy{scope}{run_flags}"));
    next
}

/// The rest of `init`'s exchange at a terminal, once the spinner stopped:
/// the repository, a list that could not be updated, the next steps in a
/// box, and the warning about funds.
pub(super) fn draw_made(
    git: &Repository,
    indexed: Option<&CliError>,
    next: &[String],
    closing: &Closing,
) {
    match git {
        Repository::Failed(why) => {
            prompt::warning(&t!("worker.init.git.failed_drawn", why));
        }
        _ => prompt::info(&git.text()),
    }
    if let Some(e) = indexed {
        prompt::warning(&t!("worker.init.unlisted", error = e.message));
    }
    prompt::note("Next", &next.join("\n"));
    match closing {
        Closing::Funds(text) => prompt::warning(text),
        Closing::Ready(text) => prompt::info(text),
    }
    prompt::outro(&t!("worker.init.done"));
}

/// The app's name and directory: `--name`'s, or the choice's own. For a
/// person picking, -2, -3… when a directory of that name is there already;
/// nothing else is asked, the picker is the one question. With nobody to
/// ask, the name is the choice's own, and one that is taken fails as it
/// did, so that a script running init again does not make another app.
pub(super) fn app_name(
    req: &InitRequest<'_>,
    default_name: &str,
) -> Result<(String, PathBuf), CliError> {
    let parent = parent_dir(req)?;
    let name = match req.name {
        Some(name) => name.to_owned(),
        None if req.ask => free_name(default_name, |n| parent.join(n).exists()),
        None => default_name.to_owned(),
    };
    if manifest::is_slug(&name, 32) {
        let dest = parent.join(&name);
        Ok((name, dest))
    } else {
        Err(CliError::new(Code::Usage, t!("worker.init.bad_name", name)))
    }
}

/// `base`, or `base-2`, `base-3`… up to `base-99`: the first that `taken`
/// does not report. When all are, `base`, which then fails as taken.
pub(super) fn free_name(base: &str, taken: impl Fn(&str) -> bool) -> String {
    std::iter::once(base.to_owned())
        .chain((2..100).map(|n| format!("{base}-{n}")))
        .find(|n| !taken(n))
        .unwrap_or_else(|| base.to_owned())
}

/// Where the app's directory goes: `--into`, or the current directory.
pub(super) fn parent_dir(req: &InitRequest<'_>) -> Result<PathBuf, CliError> {
    let parent = match req.into {
        Some(dir) => dir.to_owned(),
        None => std::env::current_dir()
            .map_err(|e| CliError::new(Code::Failed, t!("worker.find.no_cwd", error = e)))?,
    };
    Ok(parent)
}

/// The template to make the app from, and the name it is given: what
/// `--template` names (a choice, such as hft, or a template id), the one
/// picked with the arrow keys, or, with nobody to ask, the first template:
/// the one to start from, which needs nothing set up.
pub(super) fn choose(req: &InitRequest<'_>) -> Result<(Template, &'static str), CliError> {
    if let Some(asked) = req.template {
        if let Some(kind) = template::find_kind(req.chain, asked) {
            let made = kind.template().map_err(|e| CliError::new(Code::Usage, e))?;
            return Ok((made, kind.default_name));
        }
        let made = template::find(req.chain, asked).map_err(|_| {
            let kinds: Vec<&str> = template::kinds_for(req.chain)
                .iter()
                .filter(|k| k.template.is_some())
                .map(|k| k.label)
                .collect();
            let ids: Vec<&str> = template::for_chain(req.chain)
                .iter()
                .map(|t| t.id)
                .collect();
            let or = format!(" {} ", t!("worker.init.or"));
            CliError::new(
                Code::Usage,
                t!(
                    "worker.init.nothing_called",
                    chain = req.chain,
                    asked,
                    kinds = kinds.join(&or),
                    ids = ids.join(&or)
                ),
            )
        })?;
        return Ok((made, made.default_name));
    }
    let kinds = template::kinds_for(req.chain);
    if req.ask && !kinds.is_empty() {
        return pick_kind(&kinds);
    }
    template::for_chain(req.chain)
        .first()
        .map(|first| (*first, first.default_name))
        .ok_or_else(|| {
            CliError::new(
                Code::Failed,
                t!("worker.init.no_templates", chain = req.chain),
            )
        })
}

/// What to make, picked with the arrow keys. One that is coming soon says
/// so, and the list comes back with the cursor where it was.
pub(super) fn pick_kind(kinds: &[template::Kind]) -> Result<(Template, &'static str), CliError> {
    let options: Vec<(&str, &str)> = kinds.iter().map(|k| (k.label, k.about)).collect();
    let mut at = 0;
    loop {
        at = prompt::pick_described(&t!("worker.init.what"), &options, Some(at))
            .map_err(|e| CliError::new(Code::Failed, e))?;
        match kinds[at].template() {
            Ok(made) => return Ok((made, kinds[at].default_name)),
            Err(soon) => prompt::info(&soon),
        }
    }
}

/// What `init` did about a repository for the app.
pub(super) enum Repository {
    Made,
    Skipped(&'static str),
    Failed(String),
}

impl Repository {
    pub(super) fn json(&self) -> serde_json::Value {
        match self {
            Self::Made => json!("initialized"),
            Self::Skipped(why) => json!({ "skipped": why }),
            Self::Failed(why) => json!({ "failed": why }),
        }
    }

    pub(super) fn text(&self) -> String {
        match self {
            Self::Made => t!("worker.init.git.made"),
            Self::Skipped(why) => t!("worker.init.git.skipped", why = skipped(why)),
            Self::Failed(why) => format!("warning: {}", t!("worker.init.git.failed", why)),
        }
    }
}

/// Why no repository was made, as a person reads it; `--no-git` as it is.
/// (The JSON keeps the English the variant holds.)
pub(super) fn skipped(why: &str) -> String {
    match why {
        "git is not installed" => t!("worker.init.git.not_installed"),
        "it is inside a git repository already" => t!("worker.init.git.inside"),
        other => other.to_owned(),
    }
}

/// Makes `dir` a git repository, unless git is missing or `dir` is already
/// inside one (an app in a monorepo belongs to that repository).
pub(super) fn repository(dir: &Path) -> Repository {
    let vcs = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
    };
    match vcs(&["rev-parse", "--is-inside-work-tree"]) {
        Err(_) => return Repository::Skipped("git is not installed"),
        Ok(out) if out.status.success() => {
            return Repository::Skipped("it is inside a git repository already");
        }
        Ok(_) => {}
    }
    match vcs(&["init", "-q"]) {
        Ok(out) if out.status.success() => Repository::Made,
        Ok(out) => Repository::Failed(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        Err(e) => Repository::Failed(e.to_string()),
    }
}
