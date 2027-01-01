// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A shell script as one line a person can read: line breaks and tabs as
/// `\n` and `\t`, every other character that does not show as `\u{…}`,
/// and a backslash as `\\`, so that a `\n` written in the script is not
/// shown the same as a line break.
pub(super) fn shown_script(script: &str) -> String {
    let mut out = String::with_capacity(script.len());
    for c in script.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || hidden(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// `argv` as one line a person can read: each argument quoted when it has
/// to be, and every character that does not show (a control character,
/// a bidirectional mark, a zero-width space) written out as `\u{…}` and
/// a backslash as `\\`, so what is shown is what runs.
#[must_use]
pub fn shown(argv: &[String]) -> String {
    let quoted: Vec<String> = argv.iter().map(|a| quote(a)).collect();
    quoted.join(" ")
}

pub(super) fn quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%^".contains(c))
    {
        return arg.to_owned();
    }
    let mut out = String::from("'");
    for c in arg.chars() {
        match c {
            '\'' => out.push_str("'\\''"),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() || hidden(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Whether `c` takes no room, breaks the line, or reorders the text
/// around it.
pub(crate) const fn hidden(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// The tools whose `--version` runs without asking. Not the ones a
/// version manager usually puts on the path (cargo and rustc through
/// rustup, node, npm, python): those read the folder's toolchain file and
/// may run or install what it names.
pub(super) const VERSIONED: &[&str] = &[
    "agave-validator",
    "curl",
    "docker",
    "erpc",
    "fdctl",
    "git",
    "jq",
    "solana",
    "solana-keygen",
];

/// The files `cat` may print without asking: what the system is, never
/// what it keeps.
pub(super) const READABLE_FILES: &[&str] = &[
    "/etc/hostname",
    "/etc/lsb-release",
    "/etc/os-release",
    "/proc/cpuinfo",
    "/proc/loadavg",
    "/proc/meminfo",
    "/proc/uptime",
    "/proc/version",
];

/// The `erpc worker` verbs that only look: the app's state, its log (not
/// followed), what it keeps and what it lacks. With them may come the
/// global flags, `--dir`/`--env` and their values, `-n`/`--lines` for the
/// log and `--waf` for its WAF's, and the app's name. Not `list --prune`,
/// which drops entries from the app index.
pub(super) fn erpc_looks(args: &[&str]) -> bool {
    const VERBS: &[&[&str]] = &[
        &["worker", "check"],
        &["worker", "list"],
        &["worker", "status"],
        &["worker", "logs"],
        &["worker", "releases"],
        &["worker", "key", "show"],
        &["worker", "key", "balance"],
        &["worker", "secret", "list"],
        &["worker", "firewall", "list"],
        &["worker", "backup", "status"],
    ];
    const WITH_VALUE: &[&str] = &["--dir", "--env", "-e", "-n", "--lines", "--lang"];
    const ALONE: &[&str] = &["--json", "--waf"];
    // Global flags before the verb are fine; `--help` is a look too.
    let mut words = args.iter().copied().filter(|a| *a != "--json");
    let mut verb = Vec::new();
    let mut tail = Vec::new();
    while let Some(word) = words.next() {
        if word == "--lang" {
            words.next();
            continue;
        }
        if word.starts_with("--lang=") {
            continue;
        }
        if verb.len() < 3
            && VERBS
                .iter()
                .any(|v| v.starts_with(&verb) && v.get(verb.len()) == Some(&word))
        {
            verb.push(word);
            if VERBS.contains(&verb.as_slice()) {
                tail.extend(words.by_ref());
                break;
            }
            continue;
        }
        return matches!(word, "--help" | "-h") && (verb.is_empty() || verb[0] == "worker");
    }
    if !VERBS.contains(&verb.as_slice()) {
        return false;
    }
    let mut rest = tail.iter().copied();
    let mut named = false;
    while let Some(word) = rest.next() {
        if WITH_VALUE.contains(&word) {
            if rest.next().is_none_or(|v| v.starts_with('-')) {
                return false;
            }
        } else if let Some((flag, _)) = word.split_once('=') {
            if !WITH_VALUE.contains(&flag) {
                return false;
            }
        } else if ALONE.contains(&word) || matches!(word, "--help" | "-h") {
        } else if word.starts_with('-') || named {
            // -f/--follow keeps running; a second positional is not an app.
            return false;
        } else {
            named = true;
        }
    }
    true
}

/// Whether `command` only looks, and so runs without asking.
#[must_use]
pub fn only_looks(command: &[String]) -> bool {
    let Some((program, args)) = command.split_first() else {
        return false;
    };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let args = args.as_slice();
    if args == ["--version"] && VERSIONED.contains(&program.as_str()) {
        return true;
    }
    match program.as_str() {
        "erpc" => erpc_looks(args),
        "df" | "free" | "id" | "ls" | "lsb_release" | "nproc" | "pwd" | "sw_vers" | "uname"
        | "uptime" | "vm_stat" | "which" | "whoami" => true,
        "du" => du(args),
        // Not --sysroot, which reads the system's files from another
        // folder.
        "lsblk" | "lscpu" => !args
            .iter()
            .any(|a| a.starts_with("--sysroot") || *a == "-s"),
        // With an argument, macOS's `arch` runs a command.
        "arch" => args.is_empty(),
        // Not -f, -i or -d, which ask the resolver.
        "hostname" => matches!(args, [] | ["-I"]),
        "date" => args.iter().all(|a| {
            a.starts_with('+')
                || ["-u", "--utc", "-R", "--rfc-email"].contains(a)
                || a.starts_with("-I")
                || a.starts_with("--iso-8601")
                || a.starts_with("--rfc-3339=")
        }),
        // Dotted names only: some sysctl builds open `/proc/sys/<name>`
        // as given, so a name with `/` in it reads any file. Not -a, which
        // prints keys as root.
        "sysctl" => {
            let mut names = args
                .iter()
                .skip_while(|a| ["-n", "-N", "-e"].contains(a))
                .peekable();
            names.peek().is_some() && names.all(|a| sysctl_name(a))
        }
        "timedatectl" | "hostnamectl" => matches!(args, [] | ["status"]),
        "cat" => !args.is_empty() && args.iter().all(|a| READABLE_FILES.contains(a)),
        "curl" => curl(args),
        "ip" => ip(args),
        "ss" => ss(args),
        "systemctl" => systemctl(args),
        "journalctl" => journalctl(args),
        "docker" => docker(args),
        "solana" => solana(args),
        _ => false,
    }
}

/// Whether `name` is a sysctl name: words of letters, digits, `_` and `-`,
/// joined by dots. Not a key (`net.ipv4.tcp_fastopen_key`), which root
/// can read.
pub(super) fn sysctl_name(name: &str) -> bool {
    !name.to_ascii_lowercase().contains("key")
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.split('.').all(|word| {
            !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
}

/// The arguments that are not options, if every option is one of `plain`
/// or `valued`. A valued option takes its own value after `=`, or the next
/// argument unless that looks like an option and is not a number (`-b -1`).
pub(super) fn positionals<'a>(
    args: &[&'a str],
    plain: &[&str],
    valued: &[&str],
) -> Option<Vec<&'a str>> {
    let mut found = Vec::new();
    let mut args = args.iter().copied().peekable();
    while let Some(arg) = args.next() {
        let named = arg
            .split_once('=')
            .filter(|_| arg.starts_with("--"))
            .map(|(name, _)| name);
        if !arg.starts_with('-') || arg == "-" {
            found.push(arg);
        } else if valued.contains(&arg) {
            if args
                .peek()
                .is_some_and(|next| !next.starts_with('-') || next.parse::<i64>().is_ok())
            {
                args.next();
            }
        } else if !plain.contains(&arg) && !named.is_some_and(|name| valued.contains(&name)) {
            return None;
        }
    }
    Some(found)
}

/// `du` with the options that say how to count and nothing more: not
/// `--files0-from` or `-X`, which read a file and can print it.
pub(super) fn du(args: &[&str]) -> bool {
    const LONG: &[&str] = &[
        "--summarize",
        "--human-readable",
        "--total",
        "--one-file-system",
        "--all",
        "--si",
        "--apparent-size",
    ];
    let mut rest = args.iter();
    while let Some(&arg) = rest.next() {
        let fits = if arg == "-d" || arg == "--max-depth" {
            rest.next().is_some_and(|n| n.parse::<u32>().is_ok())
        } else if let Some(depth) = arg.strip_prefix("--max-depth=") {
            depth.parse::<u32>().is_ok()
        } else if arg.starts_with("--") {
            LONG.contains(&arg)
        } else if let Some(letters) = arg.strip_prefix('-') {
            !letters.is_empty() && letters.chars().all(|c| "achkmsx".contains(c))
        } else {
            true
        };
        if !fits {
            return false;
        }
    }
    true
}
