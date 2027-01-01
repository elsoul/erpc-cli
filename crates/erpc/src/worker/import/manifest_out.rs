// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::write_report::{as_json, report, written};
use super::{
    Build, Chain, CliError, Found, Outcome, Path, Request, failed, index, shell_word, usage,
};

/// A TOML basic string holding `value`, on one line: a line break in a
/// value is written as `\n`, so that no line of a value is a line of the
/// file, and a control character as its escape.
pub(super) fn quoted(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The `erpc.toml` `found` describes.
pub(super) fn manifest_text(found: &Found, chain: Chain) -> String {
    use std::fmt::Write as _;
    let name = &found.name;
    let mut out = format!(
        "# {name}: an erpc worker app, taken in by erpc worker import.\n\
         # Run erpc worker check to see what it describes and what is missing.\n\
         # erpc copied no value into it that it recognised as a secret. The file is\n\
         # meant to be committed, and is yours to read before you commit it: a\n\
         # secret in a shape erpc does not know would be under [vars] as written.\n\n\
         name  = {}\nchain = \"{chain}\"\n",
        quoted(name)
    );
    match &found.build {
        Build::Cargo { bin: Some(bin) } => {
            let _ = write!(
                out,
                "\n# Built with `cargo build --release`; the binary cargo makes is named\n\
                 # after its package, not the app.\n[build]\nbin = {}\n",
                quoted(bin)
            );
        }
        Build::Cargo { bin: None } => {}
        Build::Prebuilt(path) => {
            let _ = write!(
                out,
                "\n# A Linux binary built outside erpc: `build` and `deploy` ship it as it is.\n\
                 # Build it again before a deploy that should carry a change.\n\
                 [build]\nprebuilt = {}\n",
                quoted(path)
            );
        }
    }
    if let Some(port) = found.port {
        out.push_str(
            "\n[run]\n# The port the app listens on, which [env.<name>.firewall] app_allow opens on\n\
             # the server. It stays closed until app_allow lists someone.\n",
        );
        let _ = writeln!(out, "port = {port}");
        if let Some(path) = &found.health {
            // The host and port first, then the path: a loopback address.
            let mut url = format!("http://127.0.0.1:{port}");
            url.push_str(path);
            let _ = writeln!(
                out,
                "# How a fresh start is judged healthy: this answers 2xx once the app is ready.\n\
                 health = {{ http = {}, timeout_secs = 30 }}",
                quoted(&url)
            );
        }
    }
    out.push_str(
        "\n# What else an app can have, each a table of its own:\n#\n\
         # [secrets]    secret settings, as references to where they are kept, never the\n\
         #              values themselves. The secret put verb keeps a value and writes\n\
         #              its reference; the app reads it as an environment variable.\n\
         # [services]   `redis = true` or `postgres = true`: a local Redis or PostgreSQL\n\
         #              on the server, installed and started by deploy (REDIS_URL,\n\
         #              DATABASE_URL).\n\
         # [wallet]     a trading key, taken in by the key import verb and handed to\n\
         #              the app on a pipe when it starts.\n\
         # [env.<name>] where it is deployed; written by a deploy.\n",
    );
    served_text(found, &mut out);
    secrets_text(found, &mut out);
    vars_text(found, &mut out);
    out
}

/// The settings taken for secrets, as comments in the `erpc.toml` `found`
/// describes. What import says is said once; the file is what is read
/// before a deploy, and a setting that is in neither `[vars]` nor
/// `[secrets]` is one the app is deployed without.
pub(super) fn secrets_text(found: &Found, out: &mut String) {
    use std::fmt::Write as _;
    if found.secrets.is_empty() {
        return;
    }
    out.push_str(
        "\n# Taken for secrets, by their name or by what an example gave them, so no\n\
         # value is in this file. The app is deployed without each until it is kept:\n\
         # the secret put verb keeps a value and writes its reference under [secrets].\n\
         # One that is no secret after all is set under [vars].\n",
    );
    for setting in &found.secrets {
        let _ = writeln!(out, "#   {setting}");
    }
}

/// The `[vars]` table of the `erpc.toml` `found` describes: the values
/// copied, then, as comments, the settings none was copied for, under
/// the reason: the example had none to copy, or only `.env` names it.
pub(super) fn vars_text(found: &Found, out: &mut String) {
    use std::fmt::Write as _;
    if found.vars.is_empty() && found.unset.is_empty() {
        return;
    }
    out.push_str("\n# Plain settings, given to the app as environment variables.\n[vars]\n");
    for (setting, value) in &found.vars {
        let _ = writeln!(out, "{setting} = {}", quoted(value));
    }
    let (in_env, in_examples): (Vec<_>, Vec<_>) =
        found.unset.iter().partition(|(_, file)| *file == ".env");
    for (settings, why) in [
        (
            in_examples,
            "# In an example file with no value erpc could copy (none, one of several\n\
             # lines, or one longer than 4096 bytes): set each here when it is not a\n\
             # secret, or keep it with the secret put verb when it is.\n",
        ),
        (
            in_env,
            "# Named only where erpc reads no values (.env, or an example file that is\n\
             # one file with another name): set each here when it is not a secret, or\n\
             # keep it with the secret put verb when it is.\n",
        ),
    ] {
        if !settings.is_empty() {
            out.push_str(why);
        }
        for (setting, _) in settings {
            let _ = writeln!(out, "# {setting} = \"\"");
        }
    }
}

/// The `[services]` table of the `erpc.toml` `found` describes, and the
/// settings left out of `[vars]` because the server is given them: by a
/// service there, or by a data line.
pub(super) fn served_text(found: &Found, out: &mut String) {
    use std::fmt::Write as _;
    if !found.services.is_empty() {
        out.push_str("\n# The compose file runs these beside the app; deploy puts them on the server.\n[services]\n");
        if found.services.redis {
            out.push_str("redis    = true\n");
        }
        if found.services.postgres {
            out.push_str("postgres = true\n");
        }
    }
    if !found.served.is_empty() || !found.lines.is_empty() {
        out.push_str(
            "\n# Not under [vars], where a value would be used in place of the one the\n\
             # server is given:\n",
        );
        for (setting, service) in &found.served {
            let _ = writeln!(
                out,
                "#   {setting}: set by the {service} service above, for the one deploy installs."
            );
        }
        for (setting, flag) in &found.lines {
            let _ = writeln!(
                out,
                "#   {setting}: set by an ERPC data line, which --{flag} on deploy starts."
            );
        }
    }
}

/// The commands to run next, in order, for the app at `root`. `app_scope`
/// names the app after a verb that takes it as its argument; `flag_scope`
/// after one whose own arguments come first (`key import`, `secret put`),
/// which take it by `--dir`.
///
/// A key file is named by its whole path, quoted for the shell: `key
/// import` reads the file from the directory the command is run in, which
/// need not be the app's, and then wipes it. A name is whatever the
/// directory holds, so nothing of it is left for a shell to act on.
pub(super) fn next_steps(
    found: &Found,
    root: &Path,
    app_scope: &str,
    flag_scope: &str,
) -> Vec<String> {
    use std::fmt::Write as _;
    let mut next = Vec::new();
    {
        let dir_scope = flag_scope;
        next.extend(found.key_files.iter().map(|file| {
            let file = shell_word(&root.join(file).to_string_lossy());
            format!("erpc worker key import {file} --wipe{dir_scope}")
        }));
        next.extend(
            found
                .secrets
                .iter()
                .map(|setting| format!("erpc worker secret put {setting}{dir_scope}")),
        );
    }
    let dir_scope = app_scope;
    next.push(format!("erpc worker check{dir_scope}"));
    if matches!(found.build, Build::Cargo { .. }) {
        next.push(format!("erpc worker run{dir_scope}"));
    }
    let flags = found
        .lines
        .iter()
        .fold(String::new(), |mut flags, (_, flag)| {
            let _ = write!(flags, " --{flag}");
            flags
        });
    // A new app has no environment but the default one, which a deploy
    // without `--env` means: its scope is the app's.
    let scope = app_scope;
    next.push(format!("erpc worker deploy{scope}{flags}"));
    next
}

/// How the next steps name the app at `root`: after a verb that takes the
/// app as its argument, and after one that takes it by `--dir`. `listed`
/// is the directory erpc's list has under the app's name, when it has
/// exactly one: by its name when that is this app, else by its directory.
/// Another app of the same name on the list makes the name ambiguous, and
/// a step that used it would fail.
pub(super) fn scopes(name: &str, root: &Path, listed: Option<&Path>) -> (String, String) {
    if listed == Some(root) {
        crate::worker::name_scopes(name)
    } else {
        let by_dir = crate::worker::Dir::at(root).scope();
        (by_dir.clone(), by_dir)
    }
}

/// `erpc worker import`.
pub(crate) fn import(json: bool, req: &Request<'_>) -> Outcome {
    match imported(json, req) {
        Ok(outcome) => outcome,
        Err(e) => e.into(),
    }
}

pub(super) fn imported(json: bool, req: &Request<'_>) -> Result<Outcome, CliError> {
    let root = match req.dir {
        Some(dir) => dir.to_owned(),
        None => std::env::current_dir().map_err(|e| failed(t!("worker.find.no_cwd", error = e)))?,
    };
    let root = std::fs::canonicalize(&root)
        .map_err(|e| usage(t!("worker_import.no_dir", dir = root.display(), error = e)))?;
    let (found, path) = written(&root, req)?;
    let indexed = crate::account::session::beside_config(index::FILE_NAME)
        .and_then(|p| index::update(&p, |i| Ok(((), i.remember(&found.name, &root)?))))
        .err();
    let listed = indexed
        .is_none()
        .then(|| crate::worker::by_name(&found.name).ok())
        .flatten();
    let (app_scope, flag_scope) = scopes(&found.name, &root, listed.as_deref());
    let next = next_steps(&found, &root, &app_scope, &flag_scope);
    if json {
        crate::print_json(&as_json(&found, &root, &path, indexed.is_none(), &next));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(
        report(&found, &path, indexed.as_deref(), &next, &flag_scope).text(),
    ))
}
