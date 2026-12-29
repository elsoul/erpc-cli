// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use secrecy::SecretString;
use serde_json::json;

use super::{
    Done, Failure, Host, PASSWORD, admin_key, backup_excludes, done, kept_admin_key, signed_in,
};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::storage::restic::{self, Credentials};

pub(super) async fn prune(
    json: bool,
    [daily, weekly, monthly]: [u32; 3],
    host: Option<&str>,
    dry_run: bool,
    yes: bool,
) -> Done {
    let name = host.map_or_else(crate::account::session::host_label, ToOwned::to_owned);
    let (Some(password), _) = PASSWORD.read()? else {
        return Err(Failure(
            CliError::new(
                Code::Failed,
                "the backup repository password is not kept here",
            )
            .hint("prune from the machine `erpc backup init` was first run on"),
        ));
    };
    let program = restic::ensure().await?;
    // A dry run changes nothing, so it does not make an admin key either.
    let (key_id, key_secret) = if dry_run {
        kept_admin_key()?.ok_or_else(|| {
            Failure(
                CliError::new(Code::Failed, "there is no backup admin access key here")
                    .hint("`erpc backup init` makes one"),
            )
        })?
    } else {
        let (client, token) = signed_in().await?;
        admin_key(&client, &token).await?
    };
    let admin = Credentials {
        key_id,
        key_secret,
        password: SecretString::from(password.to_string()),
    };
    if !dry_run {
        crate::cli::interrupt::say(&format!(
            "Forget {name}'s snapshots beyond the last {daily} daily, {weekly} weekly and \
             {monthly} monthly ones, and delete the data only they held."
        ));
        crate::node::common::go_ahead(yes, "nothing was pruned")?;
    }
    let mut command = restic::command(&program, &admin);
    command.args([
        "forget",
        "--host",
        &name,
        "--keep-daily",
        &daily.to_string(),
        "--keep-weekly",
        &weekly.to_string(),
        "--keep-monthly",
        &monthly.to_string(),
        "--prune",
    ]);
    if dry_run {
        command.arg("--dry-run");
    }
    if json {
        command.arg("--json");
    }
    let status = restic::loud(command)?;
    if status.success() {
        Ok(Outcome::Done(String::new()))
    } else {
        Err("pruning failed (restic said why, above)".into())
    }
}

pub(super) fn schedule(
    json: bool,
    every: crate::storage::backup_schedule::Every,
    at: &str,
    paths: Vec<PathBuf>,
    exclude: Vec<String>,
) -> Done {
    use crate::storage::backup_schedule::{Every, Plan};
    let at =
        crate::storage::backup_schedule::parse_at(at).map_err(|e| CliError::new(Code::Usage, e))?;
    if every != Every::Off {
        Host::require()?;
        backup_excludes(paths.is_empty(), &exclude)?;
        if paths.is_empty() && !cfg!(target_os = "linux") {
            return Err(Failure(
                CliError::new(Code::Usage, "name what to back up")
                    .hint("for example `erpc backup schedule daily ~/Documents`"),
            ));
        }
    }
    // A newline or other control character would end the unit file's line
    // and start another.
    if paths
        .iter()
        .map(|p| p.display().to_string())
        .chain(exclude.iter().cloned())
        .any(|v| v.chars().any(char::is_control))
    {
        return Err(Failure(CliError::new(
            Code::Usage,
            "a path or an exclude holds a control character",
        )));
    }
    // Paths as the timer will see them: it does not start in this directory.
    let paths = paths
        .into_iter()
        .map(|p| std::path::absolute(&p).map_err(|e| format!("{}: {e}", p.display())))
        .collect::<Result<Vec<_>, _>>()?;
    let plan = Plan {
        // Where the program really is, so the unit does not run whatever a
        // link is later pointed at.
        program: std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("could not tell where erpc is: {e}"))?,
        at,
        every,
        paths,
        exclude,
        home: std::env::home_dir().ok_or("no home directory")?,
        erpc_home: std::env::var_os("ERPC_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
    };
    let said = crate::storage::backup_schedule::apply(&plan)?;
    Ok(done(
        json,
        &json!({ "every": format!("{every:?}").to_lowercase(), "at": format!("{:02}:{:02}", at.0, at.1) }),
        said,
    ))
}

pub(super) fn password(json: bool, show: bool) -> Done {
    if !show {
        return Err(Failure(
            CliError::new(Code::Usage, "the password is printed only with --show")
                .hint("anyone who has it and can sign in to this account can read every backup"),
        ));
    }
    let (Some(password), kind) = PASSWORD.read()? else {
        return Err(
            "there is no backup repository password here; `erpc backup init` makes one".into(),
        );
    };
    Ok(done(
        json,
        &json!({ "password": password.as_str() }),
        format!(
            "{}\n\nThe backup repository password, kept in {}. Keep a copy away from this machine.",
            password.as_str(),
            PASSWORD.place(kind)
        ),
    ))
}
