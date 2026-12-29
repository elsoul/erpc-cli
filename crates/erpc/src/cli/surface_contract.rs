// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Golden contract test locking the public CLI command tree, argument syntax,
//! dynamic per-chain node command trees and JSON/exit error codes across
//! refactoring pull requests.
//!
//! Run with `ERPC_WRITE_CLI_SURFACE=1` to regenerate the fixture after an
//! intentional CLI change.

use core::fmt::Write as _;
use std::path::Path;

use clap::{Arg, Command, CommandFactory};
use erpc_core::chain::{Chain, Role};

use super::args::Cli;
use super::error::{CliError, Code};

const PILOT_AI_ARGS: &[&str] = &[
    "security_check",
    "list",
    "kind",
    "id",
    "host_key",
    "ssh_user",
    "details",
];

#[cfg(feature = "security-check-pilot")]
const EXPECTED_PILOT_AI_SURFACE: &str = "\
arg erpc ai :: security_check short=- long=--security-check env=- flags=[] choices=-
arg erpc ai :: list short=- long=--list env=- flags=[] choices=-
arg erpc ai :: kind short=- long=--kind env=- flags=[val] choices=vps,bare-metal
arg erpc ai :: id short=- long=--id env=- flags=[val] choices=-
arg erpc ai :: host_key short=- long=--host-key env=- flags=[val] choices=-
arg erpc ai :: ssh_user short=- long=--ssh-user env=- flags=[val] choices=-
arg erpc ai :: details short=- long=--details env=- flags=[] choices=-
";

fn format_arg(out: &mut String, path: &str, arg: &Arg) {
    let id = arg.get_id().as_str();
    let short = arg
        .get_short()
        .map_or_else(|| "-".to_owned(), |c| format!("-{c}"));
    let long = arg
        .get_long()
        .map_or_else(|| "-".to_owned(), |l| format!("--{l}"));
    let env = arg
        .get_env()
        .map_or_else(|| "-".to_owned(), |e| e.to_string_lossy().into_owned());
    let takes = arg.get_num_args().is_some_and(|n| n.takes_values());
    let mut flags = Vec::new();
    if arg.is_positional() {
        flags.push("pos");
    }
    if arg.is_required_set() {
        flags.push("req");
    }
    if arg.is_global_set() {
        flags.push("global");
    }
    if takes {
        flags.push("val");
    }
    let values: Vec<String> = arg
        .get_possible_values()
        .into_iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_owned())
        .collect();
    let choices = if values.is_empty() {
        "-".to_owned()
    } else {
        values.join(",")
    };
    let _ = writeln!(
        out,
        "arg {path} :: {id} short={short} long={long} env={env} flags=[{}] choices={choices}",
        flags.join(",")
    );
}

fn write_arg(out: &mut String, path: &str, arg: &Arg) {
    let id = arg.get_id().as_str();
    if matches!(id, "help" | "version") {
        return;
    }
    if path == "erpc ai" && PILOT_AI_ARGS.contains(&id) {
        return;
    }
    format_arg(out, path, arg);
}

fn walk_command(out: &mut String, path: &str, cmd: &Command) {
    let mut aliases: Vec<&str> = cmd.get_visible_aliases().collect();
    aliases.sort_unstable();
    let alias_str = if aliases.is_empty() {
        "-".to_owned()
    } else {
        aliases.join(",")
    };
    let _ = writeln!(out, "cmd {path} aliases={alias_str}");
    for arg in cmd.get_arguments() {
        write_arg(out, path, arg);
    }
    let mut subs: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help" && !s.is_hide_set())
        .collect();
    subs.sort_by_key(|s| s.get_name());
    for sub in subs {
        let child = format!("{path} {}", sub.get_name());
        walk_command(out, &child, sub);
    }
}

fn render_surface() -> String {
    let mut out = String::from(concat!(
        "# SPDX-File",
        "CopyrightText: 2026 ELSOUL LABO B.V.\n",
        "# SPDX-License-",
        "Identifier: Apache-2.0\n",
        "# Generated CLI surface contract (static clap tree, per-chain trees, error codes).\n",
    ));
    let mut root = Cli::command();
    root.build();
    walk_command(&mut out, "erpc", &root);

    for role in [Role::Validator, Role::Rpc, Role::Node] {
        for chain in Chain::ALL {
            if !chain.roles().contains(&role) {
                continue;
            }
            let mut tree = crate::node::tree::command(role, chain);
            tree.build();
            let prefix = format!("node-tree {role} --chain {chain}");
            walk_command(&mut out, &prefix, &tree);
        }
    }

    for code in Code::ALL {
        let sample = CliError::new(code, "m").hint("h").json();
        let mut keys: Vec<&str> = sample["error"]
            .as_object()
            .expect("error object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let _ = writeln!(
            out,
            "err {} exit={} json_keys=[{}]",
            code.as_str(),
            code.exit(),
            keys.join(",")
        );
    }
    out
}

#[test]
fn cli_surface_matches_golden_contract() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cli-surface.txt");
    let actual = render_surface();
    if std::env::var_os("ERPC_WRITE_CLI_SURFACE").is_some_and(|v| v == "1") {
        if let Some(parent) = fixture.parent() {
            std::fs::create_dir_all(parent).expect("create fixture dir");
        }
        std::fs::write(&fixture, &actual).expect("write cli-surface.txt");
    }
    let expected = std::fs::read_to_string(&fixture).unwrap_or_else(|e| {
        panic!(
            "missing {}; run with ERPC_WRITE_CLI_SURFACE=1 to generate: {e}",
            fixture.display()
        )
    });
    if actual != expected {
        let a_lines: Vec<&str> = actual.lines().collect();
        let e_lines: Vec<&str> = expected.lines().collect();
        let mismatch = a_lines
            .iter()
            .zip(e_lines.iter())
            .enumerate()
            .find(|(_, (a, e))| a != e);
        if let Some((idx, (got, want))) = mismatch {
            panic!(
                "CLI surface drifted at line {}:\n  expected: {want}\n  actual:   {got}",
                idx + 1
            );
        }
        panic!(
            "CLI surface line count drifted: expected {}, got {}",
            e_lines.len(),
            a_lines.len()
        );
    }

    #[cfg(feature = "security-check-pilot")]
    {
        let mut root = Cli::command();
        root.build();
        let ai = root.find_subcommand("ai").expect("ai subcommand");
        let mut pilot_actual = String::new();
        for pilot_id in PILOT_AI_ARGS {
            let arg = ai
                .get_arguments()
                .find(|a| a.get_id().as_str() == *pilot_id)
                .unwrap_or_else(|| {
                    panic!("security-check-pilot arg {pilot_id} missing from `erpc ai`")
                });
            format_arg(&mut pilot_actual, "erpc ai", arg);
        }
        assert_eq!(pilot_actual, EXPECTED_PILOT_AI_SURFACE);
    }
}
