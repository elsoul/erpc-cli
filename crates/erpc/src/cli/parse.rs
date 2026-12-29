// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Localized argument parsing, `ERPC_JSON` flag parsing and the assistant's
//! generated command reference.

use super::args::{Cli, Command};
use super::{i18n, ui};
use crate::worker;

/// Every command and option, one line each, for the assistant's system
/// prompt. Made from the same definition as `--help`, so it cannot list a
/// command this binary does not have.
#[must_use]
pub(crate) fn command_reference() -> String {
    use core::fmt::Write as _;
    fn walk(command: &clap::Command, path: &str, out: &mut Vec<String>) {
        for sub in command.get_subcommands() {
            let name = sub.get_name();
            if name == "help" {
                continue;
            }
            let full = format!("{path} {name}");
            let mut usage = full.clone();
            for arg in sub.get_arguments() {
                let id = arg.get_id().as_str();
                // The node check is an operator-only action, outside the assistant's prompt.
                if matches!(id, "json" | "help" | "version" | "args")
                    || (name == "ai"
                        && matches!(
                            id,
                            "security_check"
                                | "list"
                                | "kind"
                                | "id"
                                | "host_key"
                                | "ssh_user"
                                | "details"
                        ))
                {
                    continue;
                }
                if let Some(long) = arg.get_long() {
                    let takes = arg.get_num_args().is_some_and(|n| n.takes_values());
                    let _ = if takes {
                        write!(usage, " [--{long} <{}>]", id.to_uppercase())
                    } else {
                        write!(usage, " [--{long}]")
                    };
                } else {
                    let _ = write!(usage, " <{}>", id.to_uppercase());
                }
            }
            let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
            out.push(format!("- `{usage}` — {about}"));
            walk(sub, &full, out);
        }
    }
    let mut out = Vec::new();
    walk(&<Cli as clap::CommandFactory>::command(), "erpc", &mut out);
    out.join("\n")
}

/// The command line `args`, in `lang`. `any_source_alone`: with `erpc
/// worker deploy --udp-any-source` not requiring `--udp`
/// ([`worker::any_source_alone`]), which a command line is parsed with only
/// once it was refused with the requirement.
pub(crate) fn parse<I, T>(
    args: I,
    lang: erpc_core::i18n::Lang,
    any_source_alone: bool,
) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let mut command = <Cli as clap::CommandFactory>::command().styles(ui::help_styles());
    if any_source_alone {
        command = worker::any_source_alone(command);
    }
    i18n::localized(command, lang)
        .try_get_matches_from(args)
        .and_then(|mut m| <Cli as clap::FromArgMatches>::from_arg_matches_mut(&mut m))
}

/// Whether `cli` is `erpc worker deploy --udp-any-source` without `--udp`
/// for an environment kept in the ERPC account
/// ([`worker::any_source_for_account`]).
pub(crate) fn any_source_for_account(cli: &Cli) -> bool {
    matches!(&cli.command, Some(Command::Worker { action }) if worker::any_source_for_account(action))
}

/// What `ERPC_JSON` says: the usual words for on and off, in any case.
pub(crate) fn on_or_off(text: &str) -> Result<bool, String> {
    match text.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(
            "the variable ERPC_JSON takes 1, true, yes or on, and 0, false, no or off".to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::Cli;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn udp_any_source_alone_is_read_for_an_environment_kept_in_the_account_and_nowhere_else() {
        use erpc_core::i18n::Lang;
        let apps = tempfile::tempdir().expect("a directory");
        let app = |name: &str, env: &str| {
            let dir = apps.path().join(name);
            std::fs::create_dir(&dir).expect("a directory");
            std::fs::write(
                dir.join("erpc.toml"),
                format!("name = \"bot\"\nchain = \"solana\"\n[env.prod]\n{env}\n"),
            )
            .expect("erpc.toml");
            dir
        };
        let kept = app("kept", "account = true");
        let in_toml = app("toml", "host = \"203.0.113.10\"");
        let none = apps.path().join("none");
        std::fs::create_dir(&none).expect("a directory");
        let line = |dir: &std::path::Path, more: &[&str]| -> Vec<std::ffi::OsString> {
            let mut args: Vec<std::ffi::OsString> = ["erpc", "worker", "deploy", "--env", "prod"]
                .iter()
                .map(Into::into)
                .collect();
            args.extend(more.iter().map(Into::into));
            args.push("--dir".into());
            args.push(dir.as_os_str().to_owned());
            args
        };
        for (dir, taken) in [(&kept, true), (&in_toml, false), (&none, false)] {
            let args = line(dir, &["--udp-any-source"]);
            // As clap reads it with --udp required: refused, every time.
            let Err(e) = super::parse(args.clone(), Lang::En, false) else {
                panic!("{dir:?}: read with --udp required");
            };
            assert_eq!(
                e.kind(),
                clap::error::ErrorKind::MissingRequiredArgument,
                "{dir:?}"
            );
            // Read again without it: taken only for the account's.
            let cli = super::parse(args, Lang::En, true).expect("read");
            assert_eq!(super::any_source_for_account(&cli), taken, "{dir:?}");
        }
        // The other UDP options still need --udp, read either way.
        for more in [
            &["--udp-any-source", "--udp-port", "20000"][..],
            &["--udp-region", "tokyo"],
            &["--udp-plan", "p"],
        ] {
            assert!(
                super::parse(line(&kept, more), Lang::En, true).is_err(),
                "{more:?}"
            );
        }
        // With --udp, as before; and that is no account's flag alone.
        let cli = super::parse(line(&kept, &["--udp", "--udp-any-source"]), Lang::En, false)
            .expect("read");
        assert!(!super::any_source_for_account(&cli));
    }
}
