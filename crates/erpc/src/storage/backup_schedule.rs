// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc backup schedule` and `erpc backup status`: `erpc backup run` on a
//! timer, and what the last run did.
//!
//! - Linux: a systemd service and timer in `/etc/systemd/system`, run as
//!   root, at the lowest CPU and I/O priority so a validator beside it is
//!   not slowed. A run missed while the machine was off runs when it is back
//!   (`Persistent=`). Its output goes to the journal.
//! - macOS: a launchd agent in `~/Library/LaunchAgents`, run as the person
//!   who scheduled it, writing to `~/.erpc/state/backup.log`.
//!
//! The unit files hold no secret: the run reads this machine's credentials
//! from `backup.env`, as it does by hand.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// How often a scheduled backup runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub(crate) enum Every {
    /// Every day.
    Daily,
    /// Every Sunday.
    Weekly,
    /// No more scheduled backups.
    Off,
}

/// The name of the systemd units and the launchd job.
const UNIT: &str = "erpc-backup";
const LABEL: &str = "global.erpc.backup";
const SYSTEMD_DIR: &str = "/etc/systemd/system";

/// What a scheduled run does.
pub(crate) struct Plan {
    /// The erpc program the timer runs.
    pub program: PathBuf,
    /// When, as hour and minute.
    pub at: (u8, u8),
    /// Daily or weekly.
    pub every: Every,
    /// What to back up; empty means the default.
    pub paths: Vec<PathBuf>,
    /// What else to leave out.
    pub exclude: Vec<String>,
    /// Where erpc's state is: the home directory, and `ERPC_HOME` if set.
    pub home: PathBuf,
    /// `ERPC_HOME`, when it is set.
    pub erpc_home: Option<PathBuf>,
}

/// `HH:MM`, 24-hour.
///
/// # Errors
///
/// When it is not a time of day.
pub(crate) fn parse_at(text: &str) -> Result<(u8, u8), String> {
    let bad = || format!("--at {text:?} is not a time of day such as 03:00");
    let (h, m) = text.split_once(':').ok_or_else(bad)?;
    let h: u8 = h.parse().map_err(|_| bad())?;
    let m: u8 = m.parse().map_err(|_| bad())?;
    if h > 23 || m > 59 {
        return Err(bad());
    }
    Ok((h, m))
}

/// The arguments after the program: `backup run`, the excludes, the paths.
fn run_args(plan: &Plan) -> Vec<String> {
    let mut args = vec!["backup".to_owned(), "run".to_owned()];
    for e in &plan.exclude {
        args.push("--exclude".to_owned());
        args.push(e.clone());
    }
    if !plan.paths.is_empty() {
        args.push("--".to_owned());
        args.extend(plan.paths.iter().map(|p| p.display().to_string()));
    }
    args
}

/// One word of a systemd command line, quoted.
fn systemd_word(word: &str) -> String {
    let mut out = String::from("\"");
    for c in word.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The service and the timer, as systemd reads them.
#[must_use]
pub(crate) fn systemd_units(plan: &Plan) -> (String, String) {
    let mut exec = systemd_word(&plan.program.display().to_string());
    for a in run_args(plan) {
        exec.push(' ');
        exec.push_str(&systemd_word(&a));
    }
    let mut env = format!(
        "Environment={}\n",
        systemd_word(&format!("HOME={}", plan.home.display()))
    );
    if let Some(erpc_home) = &plan.erpc_home {
        let _ = writeln!(
            env,
            "Environment={}",
            systemd_word(&format!("ERPC_HOME={}", erpc_home.display()))
        );
    }
    let service = format!(
        "# Written by `erpc backup schedule`; `erpc backup schedule off` removes it.\n\
         [Unit]\n\
         Description=erpc backup\n\
         Wants=network-online.target\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         User=root\n\
         {env}\
         ExecStart={exec}\n\
         Nice=19\n\
         CPUSchedulingPolicy=batch\n\
         IOSchedulingClass=idle\n"
    );
    let calendar = match plan.every {
        Every::Weekly => format!("Sun *-*-* {:02}:{:02}:00", plan.at.0, plan.at.1),
        _ => format!("*-*-* {:02}:{:02}:00", plan.at.0, plan.at.1),
    };
    let timer = format!(
        "# Written by `erpc backup schedule`; `erpc backup schedule off` removes it.\n\
         [Unit]\n\
         Description=erpc backup, {}\n\
         \n\
         [Timer]\n\
         OnCalendar={calendar}\n\
         RandomizedDelaySec=30min\n\
         Persistent=true\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n",
        if plan.every == Every::Weekly {
            "weekly"
        } else {
            "daily"
        }
    );
    (service, timer)
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The launchd job, as a property list.
#[must_use]
pub(crate) fn launchd_plist(plan: &Plan, log: &Path) -> String {
    let mut args = format!(
        "    <string>{}</string>\n",
        xml(&plan.program.display().to_string())
    );
    for a in run_args(plan) {
        let _ = writeln!(args, "    <string>{}</string>", xml(&a));
    }
    let weekday = if plan.every == Every::Weekly {
        "    <key>Weekday</key><integer>0</integer>\n"
    } else {
        ""
    };
    let mut env = format!(
        "    <key>HOME</key><string>{}</string>\n",
        xml(&plan.home.display().to_string())
    );
    if let Some(erpc_home) = &plan.erpc_home {
        let _ = writeln!(
            env,
            "    <key>ERPC_HOME</key><string>{}</string>",
            xml(&erpc_home.display().to_string())
        );
    }
    let log = xml(&log.display().to_string());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!-- Written by `erpc backup schedule`; `erpc backup schedule off` removes it. -->\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \x20 <key>Label</key><string>{LABEL}</string>\n\
         \x20 <key>ProgramArguments</key>\n\
         \x20 <array>\n{args}  </array>\n\
         \x20 <key>StartCalendarInterval</key>\n\
         \x20 <dict>\n\
         \x20   <key>Hour</key><integer>{}</integer>\n\
         \x20   <key>Minute</key><integer>{}</integer>\n\
         {weekday}  </dict>\n\
         \x20 <key>EnvironmentVariables</key>\n\
         \x20 <dict>\n{env}  </dict>\n\
         \x20 <key>StandardOutPath</key><string>{log}</string>\n\
         \x20 <key>StandardErrorPath</key><string>{log}</string>\n\
         \x20 <key>ProcessType</key><string>Background</string>\n\
         \x20 <key>LowPriorityIO</key><true/>\n\
         \x20 <key>Nice</key><integer>10</integer>\n\
         </dict>\n\
         </plist>\n",
        plan.at.0, plan.at.1
    )
}

mod apply;
#[cfg(test)]
use apply::utc;
pub(crate) use apply::{apply, record, status};
#[cfg(all(test, unix))]
use apply::{root_only, root_paths};

#[cfg(test)]
mod tests;
