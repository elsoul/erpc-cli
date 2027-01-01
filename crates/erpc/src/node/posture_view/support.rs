// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Access, FileType, Line, Port, PortGroups, Ports, Service, ServiceFile, Todo, posture_keys,
};

/// The context line under ports that listen beyond the server: what the
/// firewall was seen to do, never whether anyone can reach them.
pub(super) fn filtered(both_drop: bool, firewall_read: bool) -> String {
    if both_drop {
        t!("node_check.view_firewall_filters")
    } else if firewall_read {
        t!("node_check.view_firewall_lets_in")
    } else {
        t!("node_check.view_firewall_unread")
    }
}

/// Who can read a key's file, as the key search judged it.
pub(super) fn readable_by(access: Access) -> String {
    match access {
        Access::OwnerOnly => t!("node_check.view_readable_owner"),
        Access::Group => t!("node_check.view_readable_group"),
        Access::World => t!("node_check.view_readable_world"),
    }
}

/// A sentence used as a line of its own: without its closing full stop.
pub(super) fn sentence(text: &str) -> String {
    text.trim_end_matches(['.', '。']).to_owned()
}

/// A listening port and the services seen on it.
pub(super) struct Row<'a> {
    pub(super) protocol: &'static str,
    pub(super) port: &'a Port,
}

impl Row<'_> {
    /// `TCP 22`, with the services seen on it when they are known:
    /// `TCP 6379 (Redis)`. A port is never named by a service it was not
    /// seen to have.
    pub(super) fn label(&self) -> String {
        format!("{} {}", self.protocol, self.short())
    }

    /// [`Self::label`] without the protocol.
    pub(super) fn short(&self) -> String {
        let known: Vec<String> = self
            .port
            .services
            .iter()
            .filter(|service| **service != Service::Unknown)
            .map(|service| service.label())
            .collect();
        if known.is_empty() {
            self.port.port.to_string()
        } else {
            format!("{} ({})", self.port.port, known.join(" / "))
        }
    }
}

/// The listening ports by where they listen.
pub(super) struct Rows<'a> {
    pub(super) all: Vec<Row<'a>>,
    pub(super) interface: Vec<Row<'a>>,
    pub(super) loopback: Vec<Row<'a>>,
}

impl<'a> Rows<'a> {
    pub(super) fn of(ports: &'a Ports) -> Self {
        let rows = |pick: fn(&'a PortGroups) -> &'a Vec<Port>| -> Vec<Row<'a>> {
            [("TCP", &ports.tcp), ("UDP", &ports.udp)]
                .into_iter()
                .flat_map(move |(protocol, group)| {
                    pick(group).iter().map(move |port| Row { protocol, port })
                })
                .collect()
        };
        Self {
            all: rows(|group| &group.wildcard),
            interface: rows(|group| &group.interface),
            loopback: rows(|group| &group.loopback),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.all.is_empty() && self.interface.is_empty() && self.loopback.is_empty()
    }

    /// The ports, wherever they listen, that `service` was seen on.
    pub(super) fn with(&self, service: Service) -> Vec<&Row<'a>> {
        self.all
            .iter()
            .chain(&self.interface)
            .chain(&self.loopback)
            .filter(|row| row.port.services.contains(&service))
            .collect()
    }
}

/// How many ports a line names before "and N more".
pub(super) const PORTS_SHOWN: usize = 12;

pub(super) fn listed(rows: &[Row<'_>]) -> String {
    listed_refs(&rows.iter().collect::<Vec<_>>())
}

/// The ports by protocol, each once: `TCP 22, 53, 3000 / UDP 53`, then
/// "and N more" past [`PORTS_SHOWN`].
pub(super) fn listed_refs(rows: &[&Row<'_>]) -> String {
    let mut rows = rows.to_vec();
    rows.sort_by_key(|row| (row.protocol, row.port.port));
    rows.dedup_by_key(|row| (row.protocol, row.port.port));
    let shown = &rows[..rows.len().min(PORTS_SHOWN)];
    let mut text = ["TCP", "UDP"]
        .into_iter()
        .filter_map(|protocol| {
            let ports: Vec<String> = shown
                .iter()
                .filter(|row| row.protocol == protocol)
                .map(|row| row.short())
                .collect();
            (!ports.is_empty()).then(|| format!("{protocol} {}", ports.join(", ")))
        })
        .collect::<Vec<_>>()
        .join(" / ");
    if rows.len() > shown.len() {
        text.push_str(", ");
        text.push_str(&t!(
            "node_check.view_more",
            count = rows.len() - shown.len()
        ));
    }
    text
}

/// A service's file as a line: `example.service → /etc/example.env (0644)`.
pub(super) fn file_lines(files: &[&ServiceFile]) -> Vec<Line> {
    files
        .iter()
        .map(|file| {
            let mode = match (file.kind, file.mode) {
                (Some(FileType::File), Some(mode)) => format!("{mode:04o}"),
                (Some(FileType::Directory), Some(mode)) => {
                    t!(
                        "node_check.view_file_directory",
                        mode = format!("{mode:04o}")
                    )
                }
                (Some(FileType::Other), _) => t!("node_check.view_file_other"),
                (Some(FileType::File | FileType::Directory) | None, _) => {
                    t!("node_check.view_file_unknown")
                }
            };
            Line::Exact(format!(
                "{} → {} ({mode})",
                file.unit,
                posture_keys::shown(&file.path)
            ))
        })
        .collect()
}

/// "and N more", under the files listed, for references not listed.
pub(super) fn more(count: u16) -> Option<Line> {
    (count > 0).then(|| t!("node_check.view_more", count = count).into())
}

/// Whether a path is a distribution's defaults for a service, under
/// `/etc/default/`: its mode is the distribution's, and changing it can
/// break the service.
pub(super) fn distribution_default(file: &ServiceFile) -> bool {
    posture_keys::decode(&file.path).is_some_and(|path| path.starts_with(b"/etc/default/"))
}

/// What to do about environment files others can open: `chmod` for those
/// that are not a distribution's defaults (with what it may take from an
/// app that reads the file through its group), for those that are only a
/// look at what they hold, then keeping secrets out of such files.
pub(super) fn env_todo(files: &[&ServiceFile], broad: u16) -> Vec<Todo> {
    let defaults: Vec<&ServiceFile> = files
        .iter()
        .copied()
        .filter(|file| distribution_default(file))
        .collect();
    let others: Vec<&ServiceFile> = files
        .iter()
        .copied()
        .filter(|file| !distribution_default(file))
        .collect();
    let open_defaults = u16::try_from(open_paths(&defaults).len()).unwrap_or(u16::MAX);
    let listed = u16::try_from(open_paths(files).len()).unwrap_or(u16::MAX);
    let mut todo = Vec::new();
    if broad > open_defaults {
        // Words that leave out /etc/default whenever such a file is listed,
        // or files are not all listed (one of those might be).
        let step = match chmod(&others, broad - open_defaults) {
            Todo::Words(_) if open_defaults > 0 || listed < broad => {
                Todo::Words(t!("node_check.view_chmod_words_not_defaults"))
            }
            step => step,
        };
        todo.push(step);
        todo.push(Todo::Words(t!("node_check.view_chmod_group")));
        todo.push(Todo::Words(t!("node_check.view_env_fix")));
    }
    if open_defaults > 0 {
        todo.push(Todo::Words(t!("node_check.view_env_default_fix")));
    }
    todo
}

/// Whether a path pastes into a shell as it is: only letters, digits and
/// `/._-+,:@=` (so no space, quote, `$`, glob or control character).
pub(super) fn shell_plain(path: &str) -> bool {
    posture_keys::decode(path).is_some_and(|bytes| {
        bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+,:@=".contains(b))
    })
}

/// The paths of the files whose mode opens them to others, each once.
pub(super) fn open_paths<'a>(files: &[&'a ServiceFile]) -> Vec<&'a str> {
    let mut paths: Vec<&str> = files
        .iter()
        .filter(|file| file.broad() == Some(true))
        .map(|file| file.path.as_str())
        .collect();
    paths.sort_unstable();
    paths.dedup();
    paths
}

/// Whether the mode of every file counted as open to others (all `broad`
/// of them listed) lets its group or others read it: what "can read" may
/// say. Otherwise their modes only give others some access.
pub(super) fn readable(files: &[&ServiceFile], broad: u16) -> bool {
    open_paths(files).len() == usize::from(broad)
        && files
            .iter()
            .filter(|file| file.broad() == Some(true))
            .all(|file| file.mode.is_some_and(|mode| mode & 0o044 != 0))
}

/// What to do about the files others can read: `sudo chmod 600` and their
/// paths when every one of them is listed, is a regular file and pastes
/// into a shell as it is; words otherwise (a directory needs its search
/// bit, and a path that is not plain is no command to paste).
pub(super) fn chmod(files: &[&ServiceFile], broad: u16) -> Todo {
    let paths = open_paths(files);
    let commandable = paths.len() == usize::from(broad)
        && files
            .iter()
            .filter(|file| file.broad() == Some(true))
            .all(|file| file.kind == Some(FileType::File) && shell_plain(&file.path));
    if commandable {
        Todo::Run(format!("sudo chmod 600 {}", paths.join(" ")))
    } else {
        Todo::Words(t!("node_check.view_chmod_words"))
    }
}

/// `n` with its digits grouped as the language writes them: `2,408`, and
/// `2 408` (a no-break space) in Russian.
pub(super) fn grouped(n: u32) -> String {
    let separator = match crate::cli::i18n::lang() {
        erpc_core::i18n::Lang::Ru => '\u{a0}',
        erpc_core::i18n::Lang::En | erpc_core::i18n::Lang::Ja | erpc_core::i18n::Lang::Zh => ',',
    };
    let digits = n.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(separator);
        }
        out.push(digit);
    }
    out
}
