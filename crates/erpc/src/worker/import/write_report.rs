// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::manifest_out::manifest_text;
use super::survey::survey;
use super::{
    BTreeSet, Build, CliError, Found, Manifest, ManifestError, Path, PathBuf, Request, failed,
    json, manifest, shown,
};

/// What `import` found and wrote, for a script.
pub(super) fn as_json(
    found: &Found,
    root: &Path,
    path: &Path,
    indexed: bool,
    next: &[String],
) -> serde_json::Value {
    let names = |pairs: &[(String, &'static str)]| -> Vec<String> {
        pairs.iter().map(|(name, _)| name.clone()).collect()
    };
    json!({
        "name": found.name,
        "dir": root,
        "manifest": path,
        "build": match &found.build {
            Build::Cargo { bin } => json!({ "cargo": true, "bin": bin }),
            Build::Prebuilt(binary) => json!({ "prebuilt": binary }),
        },
        "vars": found.vars.iter().map(|(n, _)| n).collect::<Vec<_>>(),
        "unset": names(&found.unset),
        "unset_from": found.unset.iter().cloned().collect::<std::collections::BTreeMap<_, _>>(),
        "secrets": found.secrets,
        "lines": names(&found.lines),
        "services": found.services.provided().iter().map(|(s, _)| s).collect::<Vec<_>>(),
        "served": names(&found.served),
        "port": found.port,
        "ports_skipped": found.bad_ports.iter().map(|(name, file)| {
            json!({ "file": file, "name": name })
        }).collect::<Vec<_>>(),
        "health": found.health,
        "key_files": found.key_files,
        "key_files_unnamed": found.odd_keys,
        "unread": found.unread.iter().map(|(file, why)| {
            json!({ "file": file, "why": why.code() })
        }).collect::<Vec<_>>(),
        "unclosed": found.unclosed.iter().map(|(name, file)| {
            json!({ "file": file, "name": name })
        }).collect::<Vec<_>>(),
        "names_only": found.names_only,
        "names_skipped": found.skipped.iter().map(|(file, count)| {
            json!({ "file": file, "count": count })
        }).collect::<Vec<_>>(),
        "indexed": indexed,
        "next": next,
    })
}

/// Reads the app at `root` and writes the `erpc.toml` it describes, which
/// must not be there yet.
pub(super) fn written(root: &Path, req: &Request<'_>) -> Result<(Found, PathBuf), CliError> {
    let path = root.join(manifest::FILE_NAME);
    nothing_at(&path)?;
    let found = survey(root, req)?;
    let text = manifest_text(&found, req.chain);
    // What is written is what `check` reads: a file it would refuse is a
    // fault here, said before anything is written.
    Manifest::parse(&text).map_err(|e| {
        let error = match &e {
            ManifestError::Invalid(problems) => problems.join("; "),
            other => other.to_string(),
        };
        failed(t!("worker_import.invalid", error = shown(&error)))
    })?;
    write_new(&path, &text)?;
    Ok((found, path))
}

/// Refuses when anything is at `path`, said before the app is read: an
/// `erpc.toml`, or a link (one that leads nowhere too), a directory or a
/// pipe under its name. `exists` would follow a link and call one that
/// leads nowhere absent.
pub(super) fn nothing_at(path: &Path) -> Result<(), CliError> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(there) if there.is_file() => {
            let dir_scope = crate::worker::manifest_scope(path);
            Err(failed(t!("worker_import.exists", path = path.display()))
                .hint(t!("worker_import.exists_hint", dir_scope)))
        }
        Ok(_) => Err(in_the_way(path)),
        Err(e) => Err(not_written(path, &e)),
    }
}

pub(super) fn in_the_way(path: &Path) -> CliError {
    failed(t!("worker_import.in_the_way", path = path.display()))
        .hint(t!("worker_import.in_the_way_hint"))
}

pub(super) fn not_written(path: &Path, error: &std::io::Error) -> CliError {
    failed(t!(
        "worker_import.not_written",
        path = path.display(),
        error
    ))
}

/// Writes `text` to a file made new at `path`. Making it new fails on
/// anything that is there and follows no link, so one planted at the path,
/// or put there since [`nothing_at`] looked, is never written through: a
/// cloned repository cannot aim this file at one outside it.
pub(super) fn write_new(path: &Path, text: &str) -> Result<(), CliError> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => in_the_way(path),
            _ => not_written(path, &e),
        })?;
    file.write_all(text.as_bytes()).map_err(|e| {
        // The file is this run's own: half an erpc.toml is not left
        // behind to be read as one.
        let _ = std::fs::remove_file(path);
        not_written(path, &e)
    })
}

/// What `import` says it found and wrote.
pub(super) fn report(
    found: &Found,
    path: &Path,
    unlisted: Option<&str>,
    next: &[String],
    dir_scope: &str,
) -> crate::cli::ui::Report {
    let built = match &found.build {
        Build::Cargo { bin } => t!(
            "worker_import.built.cargo",
            bin = bin.as_deref().unwrap_or(&found.name)
        ),
        Build::Prebuilt(binary) => t!("worker_import.built.prebuilt", binary),
    };
    let mut fields = vec![(t!("worker_import.field.build"), built)];
    if let Some(port) = found.port {
        fields.push((t!("worker_import.field.port"), port.to_string()));
    }
    if !found.vars.is_empty() {
        let names: Vec<&str> = found.vars.iter().map(|(n, _)| n.as_str()).collect();
        fields.push((t!("worker_import.field.vars"), names.join(", ")));
    }
    let mut out = crate::cli::ui::Report::new()
        .done(t!("worker_import.done", name = found.name))
        .detail(crate::cli::ui::tidy(path))
        .fields(fields);
    if !found.secrets.is_empty() {
        out = out.warning(t!(
            "worker_import.secrets",
            names = found.secrets.join(", ")
        ));
    }
    let (in_env, in_examples): (Vec<_>, Vec<_>) =
        found.unset.iter().partition(|(_, file)| *file == ".env");
    let names = |settings: &[&(String, &str)]| -> String {
        let names: Vec<&str> = settings.iter().map(|(name, _)| name.as_str()).collect();
        names.join(", ")
    };
    if !in_examples.is_empty() {
        let files: BTreeSet<&str> = in_examples.iter().map(|(_, file)| *file).collect();
        let files = files.into_iter().collect::<Vec<_>>().join(", ");
        out = out.warning(t!(
            "worker_import.unset_example",
            files,
            names = names(&in_examples)
        ));
    }
    if !in_env.is_empty() {
        out = out.warning(t!("worker_import.unset", names = names(&in_env)));
    }
    for (name, file) in &found.bad_ports {
        out = out.warning(t!("worker_import.bad_port", file, name));
    }
    for (file, why) in &found.unread {
        out = out.warning(why.said(file));
    }
    for (name, file) in &found.unclosed {
        out = out.warning(match name {
            Some(name) => t!("worker_import.unclosed", file, name = shown(name)),
            None => t!("worker_import.unclosed_line", file),
        });
    }
    for file in &found.names_only {
        out = out.warning(t!("worker_import.names_only", file));
    }
    for (file, count) in &found.skipped {
        out = out.warning(tn!("worker_import.skipped", *count, file));
    }
    if !found.key_files.is_empty() {
        out = out.warning(t!(
            "worker_import.key_files",
            files = found.key_files.join(", "),
            dir_scope
        ));
    }
    if !found.odd_keys.is_empty() {
        out = out.warning(t!(
            "worker_import.key_files_odd",
            files = found.odd_keys.join(", "),
            dir_scope
        ));
    }
    if !found.lines.is_empty() {
        let names: Vec<&str> = found.lines.iter().map(|(n, _)| n.as_str()).collect();
        out = out.info(t!("worker_import.lines", names = names.join(", ")));
    }
    if !found.served.is_empty() {
        let names: Vec<String> = found
            .served
            .iter()
            .map(|(setting, service)| format!("{setting} ({service})"))
            .collect();
        out = out.info(t!("worker_import.served", names = names.join(", ")));
    }
    if found.docker {
        out = out.info(t!("worker_import.docker"));
    }
    if matches!(found.build, Build::Prebuilt(_)) {
        out = out.info(t!("worker_import.prebuilt_note"));
    }
    out = out.info(t!("worker_import.state"));
    if let Some(error) = unlisted {
        out = out.warning(t!("worker.init.unlisted", error));
    }
    out.next(next.iter().cloned())
}
