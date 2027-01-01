// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Atom, CATALOG, Command, Lang};

pub(super) fn wrap_line(line: &str, width: usize, out: &mut String) {
    let glyphs = glyphs(line);
    let total: usize = glyphs.iter().map(|g| g.2).sum();
    if total <= width || width < 20 {
        out.push_str(line);
        return;
    }
    // Where the description starts: after the leading spaces, the first
    // gap of two spaces past some text; else the leading spaces.
    let lead = glyphs.iter().take_while(|g| g.1 == ' ').count();
    let mut start = lead;
    let mut seen_text = false;
    let mut k = lead;
    while k < glyphs.len() {
        if glyphs[k].1 == ' ' && glyphs.get(k + 1).is_some_and(|g| g.1 == ' ') && seen_text {
            let mut j = k;
            while glyphs.get(j).is_some_and(|g| g.1 == ' ') {
                j += 1;
            }
            start = j;
            break;
        }
        seen_text |= glyphs[k].1 != ' ';
        k += 1;
    }
    let col: usize = glyphs[..start].iter().map(|g| g.2).sum();
    let head_end = glyphs.get(start).map_or(line.len(), |g| g.0);
    let (head, body) = line.split_at(head_end);
    // A description that would start too far right goes on the next line,
    // as clap puts it.
    let indent = if col > width * 2 / 3 {
        out.push_str(head.trim_end());
        out.push('\n');
        out.push_str(&" ".repeat(lead + 10));
        lead + 10
    } else {
        out.push_str(head);
        col
    };
    let room = width.saturating_sub(indent).max(10);
    let mut used = 0;
    for atom in atoms(body) {
        if atom.space {
            if used > 0 && used + atom.width <= room {
                out.push_str(atom.text);
                used += atom.width;
            } else if used > 0 {
                // A break: the space goes, its colour does not.
                out.push_str(&escapes_of(atom.text));
                out.push('\n');
                out.push_str(&" ".repeat(indent));
                used = 0;
            }
            continue;
        }
        if used > 0 && used + atom.width > room {
            while out.ends_with(' ') {
                out.pop();
            }
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            used = 0;
        }
        out.push_str(atom.text);
        used += atom.width;
    }
}

/// Each visible character of `line`: its byte offset (escapes before it
/// included), the character and its width.
pub(super) fn glyphs(line: &str) -> Vec<(usize, char, usize)> {
    use unicode_width::UnicodeWidthChar as _;
    let mut out = Vec::new();
    let mut chars = line.char_indices().peekable();
    let mut pending: Option<usize> = None;
    while let Some((at, c)) = chars.next() {
        if c == '\x1b' {
            pending.get_or_insert(at);
            for (_, e) in chars.by_ref() {
                if e.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push((pending.take().unwrap_or(at), c, c.width().unwrap_or(0)));
    }
    out
}

pub(super) fn escapes_of(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in text.chars() {
        if c == '\x1b' {
            inside = true;
        }
        if inside {
            out.push(c);
            if c.is_ascii_alphabetic() {
                inside = false;
            }
        }
    }
    out
}

/// Whether a line may break before `c`.
pub(super) fn closes(c: char) -> bool {
    "、。，．,.）)」』】〕〉》！？!?：:；;ー・…％%".contains(c)
}

/// Whether a line may break after `c`.
pub(super) fn opens(c: char) -> bool {
    "（(「『【〔〈《".contains(c)
}

pub(super) fn wide(c: char) -> bool {
    use unicode_width::UnicodeWidthChar as _;
    c.width() == Some(2)
}

/// `text` cut where a line may break.
pub(super) fn atoms(text: &str) -> Vec<Atom<'_>> {
    let glyphs = glyphs(text);
    let mut out: Vec<Atom<'_>> = Vec::new();
    let mut i = 0;
    while i < glyphs.len() {
        let begin = glyphs[i].0;
        let c = glyphs[i].1;
        let mut j = i + 1;
        let space = c == ' ';
        if space {
            while glyphs.get(j).is_some_and(|g| g.1 == ' ') {
                j += 1;
            }
        } else if wide(c) && !opens(c) {
            // One CJK character, with the closing marks after it.
            while glyphs.get(j).is_some_and(|g| closes(g.1)) {
                j += 1;
            }
        } else {
            // A word: up to a space or a CJK character, keeping opening
            // marks with what follows and closing marks with what precedes.
            while let Some(g) = glyphs.get(j) {
                let prev = glyphs[j - 1].1;
                if g.1 == ' ' || (wide(g.1) && !closes(g.1) && !opens(prev)) {
                    break;
                }
                j += 1;
            }
        }
        let end = glyphs.get(j).map_or(text.len(), |g| g.0);
        let width = glyphs[i..j].iter().map(|g| g.2).sum();
        out.push(Atom {
            text: &text[begin..end],
            width,
            space,
        });
        i = j;
    }
    out
}

/// clap's words, and the catalog lookups for a command's help.
pub(super) struct Words {
    pub(super) lang: Lang,
    pub(super) usage: String,
    pub(super) options: String,
    pub(super) arguments: String,
    pub(super) commands: String,
    pub(super) help: String,
    pub(super) version: String,
    pub(super) help_command: String,
}

impl Words {
    pub(super) fn new(lang: Lang) -> Self {
        let word = |key: &str| CATALOG.text(lang, key, &[]);
        Self {
            lang,
            usage: word("clap.usage"),
            options: word("clap.options"),
            arguments: word("clap.arguments"),
            commands: word("clap.commands"),
            help: word("clap.help"),
            version: word("clap.version"),
            help_command: word("clap.help_command"),
        }
    }

    /// The translation of `key` in the help catalog of the top command
    /// `path` is under, or of the shared `cli` catalog.
    pub(super) fn lookup(&self, path: &[&str], key: &str) -> Option<String> {
        path.first()
            .and_then(|top| CATALOG.get(self.lang, &format!("cli_{top}.{key}"), &[]))
            .or_else(|| CATALOG.get(self.lang, &format!("cli.{key}"), &[]))
    }

    pub(super) fn apply(&self, command: &mut Command, path: &[&str]) {
        let name = path.join(" ");
        let at = |suffix: &str| {
            if name.is_empty() {
                suffix.trim_start().to_owned()
            } else {
                format!("{name}{suffix}")
            }
        };
        let header = command.get_styles().get_header();
        let template = format!(
            "{{before-help}}{{about-with-newline}}\n{header}{}{header:#} {{usage}}\n\n{{all-args}}{{after-help}}",
            self.usage
        );
        let mut c = std::mem::take(command)
            .help_template(template)
            .subcommand_help_heading(self.commands.clone());
        // The tree's own name where the path is empty: a chain's tree
        // (`crate::node::tree`) is not `erpc`, and keeps its own about.
        let about_key = if name.is_empty() {
            c.get_name().to_owned()
        } else {
            name.clone()
        };
        if let Some(about) = self.lookup(path, &about_key) {
            c = c.about(about);
        }
        if let Some(long) = self.lookup(path, &format!("{about_key} @long")) {
            c = c.long_about(long);
        }
        let ids: Vec<(String, Option<String>, bool, Option<String>)> = c
            .get_arguments()
            .map(|a| {
                (
                    a.get_id().to_string(),
                    a.get_long().map(str::to_owned),
                    a.is_positional(),
                    a.get_help_heading().map(str::to_owned),
                )
            })
            .collect();
        for (id, long, positional, heading) in ids {
            let arg_key = long
                .as_ref()
                .map_or_else(|| format!("<{id}>"), |l| format!("--{l}"));
            let translated = match id.as_str() {
                "help" => Some(self.help.clone()),
                "version" => Some(self.version.clone()),
                _ => self
                    .lookup(path, &at(&format!(" {arg_key}")))
                    .or_else(|| self.lookup(&[], &arg_key)),
            };
            let long_help = self.lookup(path, &at(&format!(" {arg_key} @long")));
            let heading = match heading {
                Some(english) => self.lookup(path, &at(&format!(" @heading {english}"))),
                None if positional => Some(self.arguments.clone()),
                None => Some(self.options.clone()),
            };
            c = c.mut_arg(id, |mut a| {
                if let Some(help) = translated {
                    a = a.help(help);
                }
                if let Some(long) = long_help {
                    a = a.long_help(long);
                }
                if let Some(heading) = heading {
                    a = a.help_heading(heading);
                }
                a
            });
        }
        for sub in c.get_subcommands_mut() {
            let sub_name = sub.get_name().to_owned();
            if sub_name == "help" {
                let taken = std::mem::take(sub);
                *sub = taken.about(self.help_command.clone());
                continue;
            }
            let mut deeper: Vec<&str> = path.to_vec();
            deeper.push(&sub_name);
            self.apply(sub, &deeper);
        }
        *command = c;
    }
}
