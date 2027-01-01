// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::files::{Files, cargo_package};
use super::{
    BTreeSet, Build, CliError, EXAMPLES, Found, LineKind, PORT_NAMES, Path, Request, Services,
    dotenv, manifest, secret_name, shown, slug, unprintable, usage,
};

/// Whether a file in the app's directory looks like a key by its name.
pub(super) fn key_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(lower.as_str(), "wallet.json" | "id.json" | "keypair.json")
        || lower.ends_with(".keypair.json")
        || lower.ends_with("-keypair.json")
}

/// The files in the app's directory that look like a key: the ones that
/// can be named in a command, and the others, each as [`shown`] shows it.
/// A name with a character that is not printed, or that is not UTF-8, is
/// not put into a command: what is printed would not be the file's name.
pub(super) fn key_files(root: &Path) -> (Vec<String>, Vec<String>) {
    let (mut named, mut odd) = (Vec::new(), Vec::new());
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let lossy = name.to_string_lossy();
        if !key_file(&lossy) {
            continue;
        }
        match name.to_str() {
            Some(name) if !name.chars().any(unprintable) => named.push(name.to_owned()),
            _ => odd.push(shown(&lossy)),
        }
    }
    named.sort();
    odd.sort();
    (named, odd)
}

/// A port an app can listen on, from the text that names it: 1 to 65535.
pub(super) fn port_of(text: &str) -> Option<u16> {
    text.trim().parse().ok().filter(|port| *port != 0)
}

/// The first port a Dockerfile exposes, and whether an `EXPOSE` names,
/// before it, something that is not one: `0`, a number past 65535, a
/// variable.
pub(super) fn exposed(dockerfile: &str) -> (Option<u16>, bool) {
    let mut odd = false;
    for line in dockerfile.lines() {
        let mut words = line.split_whitespace();
        if !words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("EXPOSE"))
        {
            continue;
        }
        for word in words {
            match port_of(word.split('/').next().unwrap_or_default()) {
                Some(port) => return (Some(port), odd),
                None => odd = true,
            }
        }
    }
    (None, odd)
}

/// The names a compose file goes by, in the order compose looks for them.
pub(super) const COMPOSE: [&str; 4] = [
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

/// The local services a compose file runs beside the app: Redis and
/// PostgreSQL, each told by an entry under the top-level `services:`
/// whose `image:` is one, or which is named as one. The word anywhere
/// else says nothing: in a comment, in a `depends_on`, in a URL another
/// service is given, in a volume's name.
///
/// Read by its indentation, as compose files are written, not as YAML in
/// full: a file in flow style names no service here.
pub(super) fn composed(text: &str) -> Services {
    let mut found = Services::default();
    let mut note = |name: &str| match name.to_ascii_lowercase().as_str() {
        "redis" | "redis-stack" | "redis-stack-server" => found.redis = true,
        "postgres" | "postgresql" => found.postgres = true,
        _ => {}
    };
    // Whether the line is under `services:`, and how far its entries and
    // each entry's own keys are indented.
    let (mut inside, mut entry, mut key) = (false, None, None);
    for line in text.lines() {
        let line = line.split(" #").next().unwrap_or_default().trim_end();
        let body = line.trim_start();
        let indent = line.len() - body.len();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        if indent == 0 {
            (inside, entry, key) = (body == "services:", None, None);
        } else if inside && indent <= *entry.get_or_insert(indent) {
            // An entry: its name, before the colon.
            key = None;
            let name = body.split(':').next().unwrap_or_default();
            note(name.trim().trim_matches(['"', '\'']));
        } else if inside && indent <= *key.get_or_insert(indent) {
            // One of the entry's keys. An image is `[host/]name[:tag]`
            // or `name@digest`: the name is its last part.
            let image = ["image: ", "image:\t"]
                .iter()
                .find_map(|key| body.strip_prefix(key))
                .map(|image| image.trim().trim_matches(['"', '\'']));
            if let Some(image) = image {
                let image = image.split('@').next().unwrap_or_default();
                let last = image.rsplit('/').next().unwrap_or_default();
                note(last.split(':').next().unwrap_or_default());
            }
        }
    }
    found
}

/// The app's settings, as its dotenv files name them.
#[derive(Default)]
pub(super) struct Settings {
    pub(super) vars: Vec<(String, String)>,
    pub(super) unset: Vec<(String, &'static str)>,
    pub(super) secrets: Vec<String>,
    pub(super) lines: Vec<(String, &'static str)>,
    pub(super) served: Vec<(String, &'static str)>,
    pub(super) port: Option<u16>,
    pub(super) bad_ports: Vec<(String, &'static str)>,
    pub(super) unclosed: Vec<(Option<String>, &'static str)>,
    pub(super) skipped: Vec<(&'static str, usize)>,
}

/// Reads the settings: values from the example files, names from `.env`.
/// `asked` is the port given on the command line, which wins; `services`
/// are the ones the app's erpc.toml will ask for.
///
/// Whose values are copied is decided by the file that was read, not by
/// the name it was asked for under: an example is read only when it is a
/// file itself, and one that is one file with another name is read as
/// `.env` is ([`Files::example`]).
pub(super) fn settings(files: &mut Files, asked: Option<u16>, services: Services) -> Settings {
    let mut out = Settings {
        port: asked,
        ..Settings::default()
    };
    // Each setting with the file that names it, the examples first: the
    // first file to name one is where it is from.
    let mut named = Vec::new();
    for file in EXAMPLES.into_iter().chain([".env"]) {
        let (text, from) = if file == ".env" {
            (files.text(file), file)
        } else {
            match files.example(file) {
                Some((text, true)) => (Some(text), file),
                Some((text, false)) => (Some(text), ".env"),
                None => (None, file),
            }
        };
        let mut unnamed = 0;
        for (name, value) in text.iter().flat_map(|text| dotenv(text)) {
            // What stands before a line's first `=` is a setting's name
            // only when it can be one (capital letters, digits and `_`,
            // not one erpc or the server sets itself). Anything else is
            // text of the file: counted, and neither kept nor shown.
            let nameable = manifest::check_setting_name(&name).is_ok();
            if value.is_none() {
                out.unclosed.push((nameable.then(|| name.clone()), file));
            }
            if nameable {
                named.push((from, name, value));
            } else {
                unnamed += 1;
            }
        }
        if unnamed > 0 {
            out.skipped.push((file, unnamed));
        }
    }
    let provided = services.provided();
    let mut seen = BTreeSet::new();
    for (file, setting, value) in named {
        if !seen.insert(setting.clone()) {
            continue;
        }
        // What a port's setting gives: a port, or something that is none.
        let port = value
            .as_deref()
            .filter(|v| !v.is_empty() && PORT_NAMES.contains(&setting.as_str()))
            .map(port_of);
        match port {
            Some(Some(port)) => out.port = out.port.or(Some(port)),
            Some(None) => out.bad_ports.push((setting.clone(), file)),
            None => {}
        }
        // Out of `.env` nothing is taken but a port: a number, not a
        // secret, and the one value read there.
        let value = value.filter(|_| file != ".env" || matches!(port, Some(Some(_))));
        if let Some(kind) = LineKind::ALL.into_iter().find(|k| k.setting() == setting) {
            out.lines.push((setting, kind.flag()));
        } else if let Some((service, _)) = provided.iter().find(|(_, set)| *set == setting) {
            // The service on the server sets it. One written under [vars]
            // is used in its place, and would point the app at the
            // database of the machine the example was written on.
            out.served.push((setting, *service));
        } else if secret_name(&setting)
            || value.as_deref().is_some_and(|value| {
                // Only a value `[vars]` could hold is read for a
                // credential: a longer one is not copied whatever it is,
                // and reading for shapes takes longer than the value is
                // long.
                value.len() <= manifest::MAX_VAR_VALUE && manifest::carries_credential(value)
            })
        {
            // A credential in an example's value says what the setting is
            // for, placeholder or not: it is kept as a secret, not copied.
            out.secrets.push(setting);
        } else {
            // Copied when there is a value and `[vars]` can hold it: one
            // of several lines is named, as an empty one is.
            match value.filter(|v| !v.is_empty() && manifest::check_var_value(v).is_ok()) {
                Some(value) => out.vars.push((setting, value)),
                None => out.unset.push((setting, file)),
            }
        }
    }
    out
}

/// How the app is built and what it is called: the binary `--binary`
/// names, else the Cargo package in its directory.
pub(super) fn built(
    root: &Path,
    req: &Request<'_>,
    files: &mut Files,
) -> Result<(String, Build), CliError> {
    let (build, default_name) = if let Some(path) = req.binary {
        let full = root.join(path);
        // A file of the app: one a link under that name leads to elsewhere
        // is refused here as `check` and a deploy refuse it.
        let inside = match (std::fs::canonicalize(root), std::fs::canonicalize(&full)) {
            (Ok(root), Ok(real)) => real.starts_with(root),
            _ => false,
        };
        if Path::new(path).is_absolute() || !full.is_file() || !inside {
            return Err(
                usage(t!("worker_import.no_binary", path, full = full.display()))
                    .hint(t!("worker_import.no_binary_hint")),
            );
        }
        let stem = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        (Build::Prebuilt(path.to_owned()), stem)
    } else if let Some(cargo) = files.text("Cargo.toml") {
        let has_main = root.join("src/main.rs").is_file();
        let (package, bin) = cargo_package(&cargo, has_main, req.bin).map_err(usage)?;
        (Build::Cargo { bin: Some(bin) }, package)
    } else if let Some((file, why)) = files.unread.first() {
        // A Cargo.toml that is there and was not read: said for what it
        // is, not as an app without one.
        return Err(usage(why.said(file)).hint(t!("worker_import.no_cargo_hint")));
    } else {
        return Err(usage(t!("worker_import.no_cargo", dir = root.display()))
            .hint(t!("worker_import.no_cargo_hint")));
    };
    let name = match req.name {
        Some(name) if manifest::is_slug(name, 32) => name.to_owned(),
        Some(name) => return Err(usage(t!("worker.init.bad_name", name))),
        None => slug(&default_name).ok_or_else(|| {
            usage(t!("worker_import.no_name", from = shown(&default_name)))
                .hint(t!("worker_import.no_name_hint"))
        })?,
    };
    // The binary is named only when it is not the app's own name.
    let build = match build {
        Build::Cargo { bin } => Build::Cargo {
            bin: bin.filter(|b| *b != name),
        },
        prebuilt @ Build::Prebuilt(_) => prebuilt,
    };
    Ok((name, build))
}

/// Reads the app's directory.
pub(super) fn survey(root: &Path, req: &Request<'_>) -> Result<Found, CliError> {
    if req.port == Some(0) {
        return Err(usage(t!("worker_import.bad_port_flag")));
    }
    let mut files = Files::of(root);
    let (name, build) = built(root, req, &mut files)?;
    // What runs it today: the services beside it decide which settings
    // the server gives it.
    let dockerfile = files.text("Dockerfile");
    let compose = COMPOSE.iter().find_map(|file| files.text(file));
    let services = compose.as_deref().map(composed).unwrap_or_default();
    let Settings {
        vars,
        unset,
        secrets,
        lines,
        served,
        port,
        mut bad_ports,
        unclosed,
        skipped,
    } = settings(&mut files, req.port, services);
    // The Dockerfile's port when no setting names one.
    let port = port.or_else(|| {
        let (port, odd) = exposed(dockerfile.as_deref()?);
        bad_ports.extend(odd.then(|| ("EXPOSE".to_owned(), "Dockerfile")));
        port
    });
    let (key_files, odd_keys) = key_files(root);
    let health = match (req.health, port) {
        (Some(path), Some(_)) if path.starts_with('/') => Some(path.to_owned()),
        (Some(path), _) => return Err(usage(t!("worker_import.bad_health", path))),
        (None, _) => None,
    };
    Ok(Found {
        name,
        build,
        vars,
        unset,
        secrets,
        lines,
        served,
        port,
        bad_ports,
        health,
        key_files,
        odd_keys,
        services,
        docker: dockerfile.is_some() || compose.is_some(),
        unread: files.unread,
        unclosed,
        names_only: files.names_only,
        skipped,
    })
}
