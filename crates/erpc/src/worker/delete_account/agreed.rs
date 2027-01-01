// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Account, App, BTreeMap, CliError, Code, Deleting, Deserialize, Duration, EnvDetail, Next, Path,
    PathBuf, Say, Seen, Serialize, TRIES, WorkerError, after_refusal, ended_ids, failed, failing,
    ids, not_found, said_as,
};

/// Ends everything environment `app.env` of the app named `name` holds (a
/// Bundle's line is taken off instead) and deletes its record. The first delete goes at `asked`, the record the
/// person was asked about; later ones at the revision the record then has,
/// refused when it holds a server or line the question did not name.
/// `pause` is the wait after an end under way. An environment the account
/// no longer has is already deleted. When it stops, the record is read
/// again to say whether part may be ended.
pub(crate) async fn end_and_delete(
    api: &impl Account,
    app: &App,
    name: &str,
    asked: &EnvDetail,
    pause: Duration,
    say: &Say,
) -> Result<(), CliError> {
    let env = app.env.as_str();
    let named = ids(asked);
    let mut revision = asked.revision;
    let mut seen = Seen {
        ended_some: false,
        clean: true,
    };
    let (why, before_ends) = 'rounds: {
        for round in 0..TRIES {
            let last = round + 1 == TRIES;
            if round > 0 {
                match api.env(name, env).await {
                    Ok(record) => {
                        if ids(&record).iter().any(|id| !named.contains(id)) {
                            break 'rounds (
                                failed(t!("worker_delete_account.grew", env))
                                    .hint(t!("worker_delete_account.again", scope = app.scope())),
                                true,
                            );
                        }
                        revision = record.revision;
                    }
                    Err(e) if not_found(&e) => return Ok(()),
                    Err(e) => break 'rounds (failing(name, app, &e), false),
                }
            }
            match api.delete_env_ending(name, env, revision).await {
                Ok(Deleting::Deleted(_)) => return Ok(()),
                // An end is under way: asked again after a wait, not at once.
                Ok(_) => {
                    seen.ended_some = true;
                    seen.clean = false;
                    // The last round stops at once: nothing more is sent.
                    if !last {
                        say.line(&t!(
                            "worker_delete_account.waiting",
                            env,
                            secs = pause.as_secs()
                        ));
                        tokio::time::sleep(pause).await;
                    }
                }
                Err(WorkerError::Refused(r)) => match after_refusal(r, &mut seen, pause, name, app)
                {
                    Next::Done => return Ok(()),
                    Next::Again(wait, ending) => {
                        if !last {
                            if !wait.is_zero() {
                                say.line(&if ending {
                                    t!("worker_delete_account.waiting", env, secs = wait.as_secs())
                                } else {
                                    t!("worker_delete_account.busy", secs = wait.as_secs())
                                });
                            }
                            tokio::time::sleep(wait).await;
                        }
                    }
                    Next::Stop(e, before) => break 'rounds (e, before),
                },
                // Out of reach, or failing: whether it ended anything is not
                // known.
                Err(e) => break 'rounds (failing(name, app, &e), false),
            }
        }
        let why = if seen.ended_some {
            t!("worker_delete_account.still_ending", env)
        } else {
            t!("worker_delete_account.busy_throughout", env)
        };
        (
            failed(why).hint(t!("worker_delete_account.again", scope = app.scope())),
            true,
        )
    };
    // What became of the rest, from the record: an id asked about that it
    // no longer holds, or holds as ended, was ended.
    let changed = match api.env(name, env).await {
        Ok(now) => {
            let left = ids(&now);
            let ended = ended_ids(&now);
            named
                .iter()
                .any(|id| !left.contains(id) || ended.contains(id))
        }
        Err(e) if not_found(&e) => return Ok(()),
        Err(_) => true,
    };
    let part = !(seen.clean && before_ends) || changed;
    Err(said_as(why, part, app))
}

// ------------------------------------------------- what was agreed to

/// What the person agreed to end for an environment, recorded on this
/// machine before a delete of it was sent: so that the same command, run
/// again after the account took a server it ended off the record, finishes
/// it. Not a record of trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Agreed {
    /// The app's id in the account: made again, the app has another.
    pub(crate) app_id: String,
    /// The address the record named.
    pub(crate) host: Option<String>,
    /// The servers and lines agreed to.
    pub(crate) ids: Vec<String>,
    /// Those of them that are lines bought as part of a Bundle, which the
    /// delete takes off without ending: one gone since was not ended.
    #[serde(default)]
    pub(crate) parts: Vec<String>,
    /// Whether the person was told the environment is the app's last in
    /// the account, and agreed to the app's record going with it.
    #[serde(default)]
    pub(crate) app_too: bool,
}

/// What was agreed to, by environment.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Agreements {
    #[serde(default)]
    pub(super) agreed: BTreeMap<String, Agreed>,
}

pub(super) fn load_agreed(path: &Path) -> Result<Agreements, String> {
    let unreadable = |error: String| {
        t!(
            "worker_delete_account.agreed_unreadable",
            path = path.display(),
            error
        )
    };
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| unreadable(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Agreements::default()),
        Err(e) => Err(unreadable(e.to_string())),
    }
}

/// What `path` records as agreed to for `key`.
pub(super) fn agreed(path: &Path, key: &str) -> Result<Option<Agreed>, String> {
    Ok(load_agreed(path)?.agreed.remove(key))
}

/// Records `what` for `key` in `path`, or forgets it (`None`), under the
/// lock.
pub(super) fn record_agreed(path: &Path, key: &str, what: Option<&Agreed>) -> Result<(), String> {
    if what.is_none() && !path.exists() {
        return Ok(());
    }
    erpc_core::private_file::locked(path, || {
        let mut all = load_agreed(path)?;
        match what {
            Some(what) => {
                all.agreed.insert(key.to_owned(), what.clone());
            }
            None => {
                if all.agreed.remove(key).is_none() {
                    return Ok(());
                }
            }
        }
        let text = serde_json::to_vec_pretty(&all).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

/// Whether `agreed` covers `record` of the app `app_id`: the same app, the
/// same address, and nothing on the record the person did not agree to.
pub(super) fn covers(agreed: Option<&Agreed>, app_id: &str, record: &EnvDetail) -> bool {
    agreed.is_some_and(|a| {
        a.app_id == app_id
            && a.host == record.facts.host
            && ids(record).iter().all(|id| a.ids.iter().any(|x| x == id))
    })
}

// ------------------------------------------------------------ asking

/// Who says yes to the delete, which cannot be undone.
#[derive(Clone, Copy)]
pub(super) struct Asking {
    /// `--yes`.
    pub(super) yes: bool,
    /// `--json`: nobody is asked.
    pub(super) json: bool,
    /// A terminal to ask at.
    pub(super) terminal: bool,
}

/// Asks `question` before the delete: at a terminal, unless `yes` and
/// `yes_will_do`; with nobody to ask, refused with `nobody`.
pub(super) fn ask(
    asking: Asking,
    yes_will_do: bool,
    question: &str,
    nobody: CliError,
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(), CliError> {
    if asking.yes && yes_will_do {
        return Ok(());
    }
    if asking.json || !asking.terminal {
        return Err(nobody);
    }
    if confirm(question).map_err(failed)? {
        Ok(())
    } else {
        Err(CliError::new(
            Code::Declined,
            t!("worker_delete_account.declined"),
        ))
    }
}

/// What the delete keeps on this machine, and puts away after.
pub(crate) struct Local<'a> {
    /// This machine's record of what it trusts.
    pub(crate) pins: PathBuf,
    /// The key the environment is kept under in it, and in `agreed`.
    pub(crate) pin_key: String,
    /// What was agreed to ([`Agreed`]).
    pub(crate) agreed: PathBuf,
    /// The host keys pinned at a first login (`vps_hosts.json`), of which
    /// those of the servers it ends go.
    pub(crate) hosts: PathBuf,
    /// `erpc.toml`.
    pub(crate) path: &'a Path,
    /// The other environments on this machine's list that are, or may be,
    /// on the server at an address, by name.
    pub(crate) sharing: &'a dyn Fn(&str) -> Result<crate::worker::remote::Sharing, CliError>,
}
