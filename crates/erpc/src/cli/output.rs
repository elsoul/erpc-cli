// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Standard output writes, JSON line rendering and command outcome exit codes.

use std::process::ExitCode;
use std::sync::OnceLock;

use super::parse::on_or_off;
use super::{error, interrupt, ui};
use crate::account;

/// Exit statuses outside a failure's own ([`error::Code::exit`]).
pub(crate) mod exit {
    /// The command did what was asked.
    pub(crate) const OK: u8 = 0;
    /// erpc itself could not run or write its output.
    pub(crate) const FAILURE: u8 = 1;
}

/// Prints one compact JSON record, or fails loudly if it cannot be rendered.
/// Embedded line breaks are escaped so streaming logs and their final outcome
/// can be consumed one stdout line at a time.
pub(crate) fn print_json(body: &serde_json::Value) {
    if let Err(e) = emit_json_record(body, print_line) {
        interrupt::say(&format!("could not render JSON: {e}"));
    }
}

pub(crate) fn emit_json_record(
    body: &serde_json::Value,
    mut line: impl FnMut(&str),
) -> Result<(), serde_json::Error> {
    line(&serde_json::to_string(body)?);
    Ok(())
}

/// The first write to stdout that failed, if one did. `main` then fails.
static LOST_OUTPUT: OnceLock<String> = OnceLock::new();

/// Returns the first stdout write failure recorded during the run, if any.
pub(crate) fn lost_output() -> Option<&'static str> {
    LOST_OUTPUT.get().map(String::as_str)
}

/// Writes a line to stdout, and notes it in [`LOST_OUTPUT`] if it could not.
///
/// `println!` panics when it cannot write -- a full disk, a closed pipe, a
/// closed terminal -- and a release build aborts on a panic. A session
/// rotation still waiting for the issuer would go with it. [`interrupt::say`]
/// is the same for stderr, where nothing is noted: there is nowhere left to
/// report it.
pub(crate) fn print_line(line: &str) {
    use std::io::Write as _;
    if let Err(e) = writeln!(std::io::stdout(), "{line}") {
        let _ = LOST_OUTPUT.set(e.to_string());
    }
}

/// Prints an outcome and turns it into an exit status: the one place a
/// failure is shown, so every command shows it the same way
/// ([`error::CliError`]). With `--json` a failure is a JSON object on
/// standard output; otherwise it is `error:` and `hint:` lines on standard
/// error. An empty message means the command printed its own report.
pub(crate) fn finish(outcome: account::commands::Outcome) -> ExitCode {
    match outcome {
        account::commands::Outcome::Done(message) => {
            if !message.is_empty() {
                print_line(&message);
            }
            ExitCode::from(exit::OK)
        }
        account::commands::Outcome::Problems(report) => {
            if !report.is_empty() {
                print_line(&report);
            }
            ExitCode::from(error::Code::ProblemsFound.exit())
        }
        failure => {
            let Some(failure) = failure.error() else {
                return ExitCode::from(exit::OK);
            };
            if !failure.message.is_empty() {
                if json_mode() {
                    print_json(&failure.json());
                } else if ui::stderr_drawn() {
                    interrupt::say(&failure.drawn());
                } else {
                    interrupt::say(&failure.text());
                }
            }
            ExitCode::from(failure.code.exit())
        }
    }
}

/// Whether output is JSON: `--json` or `ERPC_JSON`, read as clap reads
/// them, for the failures reported before or outside a command.
pub(crate) fn json_mode() -> bool {
    *JSON.get_or_init(|| {
        std::env::args_os().skip(1).any(|a| a == "--json")
            || std::env::var("ERPC_JSON").is_ok_and(|v| on_or_off(&v) == Ok(true))
    })
}

static JSON: OnceLock<bool> = OnceLock::new();

#[cfg(test)]
mod tests {
    #[test]
    fn machine_log_completion_and_errors_are_independent_json_lines() {
        let mut records = vec![
            serde_json::json!({"log": {"message": "line one\nline two\r\n\t\"quoted\"\\path", "nested": [1, {"ok": true}]}}),
            serde_json::json!({"ok": true, "action": "logs", "result": {"lines": 1}}),
        ];
        records.extend(super::error::Code::ALL.into_iter().map(|code| {
            super::error::CliError::new(code, "operation failed\nwith details")
                .hint("retry\nafter inspection")
                .json()
        }));
        let mut stdout = String::new();
        for record in &records {
            super::emit_json_record(record, |line| {
                stdout.push_str(line);
                stdout.push('\n');
            })
            .expect("JSON record");
        }
        let decoded: Vec<serde_json::Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).expect("each line is a complete JSON record"))
            .collect();
        assert_eq!(decoded, records);
        assert_eq!(
            stdout.bytes().filter(|byte| *byte == b'\n').count(),
            records.len()
        );
        assert!(!stdout.contains('\r'));
    }
}
