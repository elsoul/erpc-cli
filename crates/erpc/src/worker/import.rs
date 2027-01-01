// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker import`: an app the operator already has, taken into erpc
//! worker as it is.
//!
//! An app made by `init` comes with its `erpc.toml`. One that exists
//! already has a directory, a way to build it and, usually, a `.env` file
//! and a note on how to run it. `import` reads that directory and writes
//! the `erpc.toml` it describes, so that `check`, `run` and `deploy` work
//! on it without a line of its code changed:
//!
//! - **How it is built:** a Cargo package is built as `deploy` builds any
//!   app. Anything else is built the operator's way, and the Linux binary
//!   that comes out is named with `--binary` (`build.prebuilt`): erpc ships
//!   it as it is.
//! - **Its settings:** the names in `.env.example` (and its like) and in
//!   `.env`. Values are copied only from the example files, which are
//!   written to be shared, and only where neither the name nor the value
//!   looks like a secret. Nothing is read out of `.env` but its names, and
//!   one port.
//! - **What needs a person:** a setting that looks like a secret, by its
//!   name or by a credential in its example's value, is named with the
//!   command that keeps it (`erpc worker secret put`), and a key file with
//!   the one that takes it in and wipes it.
//!
//! Nothing but `erpc.toml` is written in the app, and nothing in it is run.
//! The file is made new: when anything is at its path, a link included,
//! `import` refuses rather than write over it or through it.
//!
//! The directory may be anyone's, a repository cloned a minute ago. What
//! is read in it is a regular file inside it, up to [`MAX_TEXT`]: a link
//! that leads out of the directory, a pipe, a device and a file larger
//! than that are left unread, and each is said.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use erpc_worker::index;
use erpc_worker::manifest::{self, Chain, LineKind, Manifest, ManifestError, Services};
use serde_json::json;

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::worker::shell_word;

/// What `erpc worker import` was asked for.
pub(crate) struct Request<'a> {
    pub(crate) dir: Option<&'a Path>,
    pub(crate) name: Option<&'a str>,
    pub(crate) binary: Option<&'a str>,
    pub(crate) bin: Option<&'a str>,
    pub(crate) port: Option<u16>,
    pub(crate) health: Option<&'a str>,
    pub(crate) chain: Chain,
}

fn failed(message: impl Into<String>) -> CliError {
    CliError::new(Code::Failed, message)
}

fn usage(message: impl Into<String>) -> CliError {
    CliError::new(Code::Usage, message)
}

/// How the app's binary comes to be.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Build {
    /// `cargo build --release`, and the binary's name when it is not the
    /// app's.
    Cargo { bin: Option<String> },
    /// A Linux binary built another way: its path inside the app.
    Prebuilt(String),
}

/// What the app's directory says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    name: String,
    build: Build,
    /// Plain settings and their values, from the example files.
    vars: Vec<(String, String)>,
    /// Settings with no value copied, each with the file that names it:
    /// an example with none to copy, or `.env`, whose values are not read.
    unset: Vec<(String, &'static str)>,
    /// Settings that look like secrets, by their name or by a credential
    /// in the example's value.
    secrets: Vec<String>,
    /// Settings a data line provides, with the flag that starts it.
    lines: Vec<(String, &'static str)>,
    /// Settings a service in `services` sets on the server, with the
    /// service: left out of `[vars]`, where one would be used in its place.
    served: Vec<(String, &'static str)>,
    port: Option<u16>,
    /// What gives the port something that is not one, and is not used:
    /// the setting (or `EXPOSE`) and its file.
    bad_ports: Vec<(String, &'static str)>,
    health: Option<String>,
    /// Files that look like a key, by name.
    key_files: Vec<String>,
    /// Files that look like a key and whose names are not printed, each
    /// as [`shown`] shows it.
    odd_keys: Vec<String>,
    /// Local services the app's compose file runs beside it.
    services: Services,
    /// Whether a Dockerfile or a compose file is there.
    docker: bool,
    /// The files that were there and were not read, each with why.
    unread: Vec<(String, Unread)>,
    /// Where a quoted value never closes, by its file: nothing after it
    /// was read there. With the setting's name when what stands before
    /// the `=` is one; text that is no name is not kept.
    unclosed: Vec<(Option<String>, &'static str)>,
    /// The example files read for their names only, being one file with
    /// another name.
    names_only: Vec<String>,
    /// How many lines of each dotenv file have, before their `=`, what no
    /// setting can be named: left out, and said by their number. What
    /// stands there is text of the file, in `.env` text that may be
    /// anything (a URL with its password, a line of a key), and is never
    /// shown.
    skipped: Vec<(&'static str, usize)>,
}

/// The files settings are read from: the ones written to be shared, whose
/// values are copied, then `.env`, whose are not.
const EXAMPLES: [&str; 5] = [
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    "env.example",
];

/// The settings that say which port an app listens on.
const PORT_NAMES: [&str; 6] = [
    "PORT",
    "API_PORT",
    "HTTP_PORT",
    "SERVER_PORT",
    "LISTEN_PORT",
    "APP_PORT",
];

/// The `NAME=value` settings of a dotenv file, with nothing expanded or
/// run: comments and blank lines skipped, a leading `export` taken off. A
/// name that is not one is left out.
///
/// A value that opens with a quote runs to the quote that closes it, over
/// as many lines as that takes: a line inside it is the value's, and is
/// never read as a setting of its own, whatever it is shaped like. A
/// quote that never closes takes the rest of the file, which then names
/// no setting, and its value is given as `None`: where it would have
/// ended is not known, so it is not a value to copy.
///
/// A byte order mark at the start, which editors on Windows write, is not
/// part of the first name.
fn dotenv(text: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    while !rest.is_empty() {
        let end = rest.find('\n').unwrap_or(rest.len());
        let after_line = rest.get(end + 1..).unwrap_or_default();
        let line = rest[..end].trim_start();
        let line = match line.strip_prefix("export") {
            Some(named) if named.starts_with([' ', '\t']) => named.trim_start(),
            _ => line,
        };
        let Some((name, value)) = line.split_once('=').filter(|_| !line.starts_with('#')) else {
            rest = after_line;
            continue;
        };
        // The value where it starts, with all that follows it: it may
        // run past the end of its line.
        let from = &rest[end - value.trim_start().len()..];
        let (value, after) = match from.chars().next() {
            Some(quote @ ('"' | '\'')) => quoted_value(&from[1..], quote),
            _ => unquoted_value(from),
        };
        rest = after;
        let name = name.trim();
        if !name.is_empty() {
            out.push((name.to_owned(), value));
        }
    }
    out
}

/// A quoted value, read from after the quote that opens it, and the text
/// after the line it closes on (what follows the closing quote there is a
/// comment). In double quotes a backslash keeps the character after it,
/// so `\"` does not close the value, and `\n` is a line break; in single
/// quotes nothing is special but the quote. `None` and no text left when
/// the quote never closes.
fn quoted_value(from: &str, quote: char) -> (Option<String>, &str) {
    let mut value = String::new();
    let mut chars = from.char_indices();
    while let Some((at, c)) = chars.next() {
        if c == quote {
            let after = from[at + 1..].split_once('\n').map_or("", |(_, rest)| rest);
            return (Some(value), after);
        }
        if c == '\\' && quote == '"' {
            match chars.next() {
                Some((_, 'n')) => value.push('\n'),
                Some((_, kept @ ('"' | '\\' | '$' | '`'))) => value.push(kept),
                Some((_, other)) => value.extend(['\\', other]),
                None => {}
            }
        } else {
            value.push(c);
        }
    }
    (None, "")
}

/// An unquoted value and the text after it: to the end of its line or to
/// a comment (` #`), and on to the next line when the line ends with a
/// backslash, as a shell joins them.
fn unquoted_value(from: &str) -> (Option<String>, &str) {
    let mut value = String::new();
    let mut rest = from;
    loop {
        let (line, after) = rest.split_once('\n').unwrap_or((rest, ""));
        rest = after;
        let line = line.trim_end();
        if let Some((text, _comment)) = line.split_once(" #") {
            value.push_str(text);
            break;
        }
        match line.strip_suffix('\\') {
            Some(joined) if !rest.is_empty() => value.push_str(joined),
            _ => {
                value.push_str(line);
                break;
            }
        }
    }
    (Some(value.trim_end().to_owned()), rest)
}

/// Whether a setting's name says its value is a secret. Wider than the
/// rule `check` warns by: a name taken for a secret costs one `secret put`,
/// and one missed puts a credential in a file that is committed.
fn secret_name(name: &str) -> bool {
    manifest::looks_secret(name)
        || [
            "KEY",
            "PASS",
            "CREDENTIAL",
            "WEBHOOK",
            "AUTH",
            "DSN",
            "COOKIE",
            "SIGNING",
        ]
        .iter()
        .any(|word| name.contains(word))
}

/// `text` as an app's name: lowercase letters, digits and single hyphens.
fn slug(text: &str) -> Option<String> {
    let mut out = String::new();
    for c in text.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_end_matches('-').to_owned();
    let out = out
        .trim_start_matches(|c: char| c.is_ascii_digit())
        .to_owned();
    manifest::is_slug(&out, 32).then_some(out)
}

/// Whether a terminal acts on `c` rather than shows it, or `c` changes
/// how the text around it is shown: a control character (an escape, a
/// line break), or a Unicode format character that hides or reorders
/// text. A file's name is whatever the repository's author made it.
fn unprintable(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// `text` as it is printed: each character a terminal would not show as
/// itself is a `?`.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| if unprintable(c) { '?' } else { c })
        .collect()
}

mod files;
mod manifest_out;
mod survey;
#[cfg(test)]
mod tests;
mod write_report;

use files::Unread;
#[cfg(test)]
use files::{Links, MAX_TEXT, cargo_package, read_text};
pub(crate) use manifest_out::import;
#[cfg(test)]
use manifest_out::{manifest_text, next_steps, quoted, scopes};
#[cfg(test)]
use survey::{composed, exposed, port_of, survey};
#[cfg(test)]
use write_report::{as_json, report, written};
