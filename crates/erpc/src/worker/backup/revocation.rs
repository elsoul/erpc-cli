// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Revoked {
    /// Its access keys revoked: the one on record and any labelled for it,
    /// but `keep`.
    pub(super) async fn access(
        &mut self,
        client: &AuthClient,
        token: &SecretString,
        whose: &Whose,
        recorded: Option<u64>,
        keep: Option<u64>,
    ) {
        let keys = match api::access_keys(client, token).await {
            Ok(keys) => keys,
            Err(e) => {
                // The one on record is revoked all the same; the ones a lost
                // record would leave cannot be looked for.
                let on_record: Vec<u64> = recorded
                    .filter(|id| Some(*id) != keep)
                    .into_iter()
                    .collect();
                let (revoked, left) = revoke_all(client, token, &on_record).await;
                self.access += revoked;
                self.left.extend(left);
                self.left.push(t!(
                    "worker_backup.left.not_looked_for",
                    label = whose.label(),
                    error = e
                ));
                return;
            }
        };
        let listed: Vec<(u64, Option<&str>)> =
            keys.iter().map(|k| (k.id, k.label.as_deref())).collect();
        let (chosen, elsewhere) = access_to_revoke(&listed, whose, recorded, keep);
        self.elsewhere += elsewhere;
        let (revoked, left) = revoke_all(client, token, &chosen).await;
        self.access += revoked;
        self.left.extend(left);
    }

    /// Its access keys revoked, signed in first.
    pub(super) async fn access_signed_in(&mut self, whose: &Whose, recorded: Option<u64>) {
        match backup::signed_in().await {
            Ok((client, token)) => self.access(&client, &token, whose, recorded, None).await,
            Err(f) => self.left.push(t!(
                "worker_backup.left.not_revoked_label",
                label = whose.label(),
                reason = f.0.message
            )),
        }
    }

    /// Its restic keys removed: the one on record and any named for it, but
    /// `keep`.
    pub(super) fn restic(
        &mut self,
        program: &std::path::Path,
        admin: &Credentials,
        host: &str,
        recorded: Option<&str>,
        keep: &str,
    ) {
        let listing = match restic_listing(program, admin) {
            Ok(listing) => listing,
            Err(e) => {
                self.restic_left
                    .push(t!("worker_backup.restic.its_key", host, error = e));
                return;
            }
        };
        for key in restic_to_remove(&listing, host, recorded, keep) {
            match backup::remove_restic_key(program, admin, &key) {
                Ok(()) => self.restic += 1,
                Err(e) => {
                    self.restic_left
                        .push(t!("worker_backup.restic.key", key, host, error = e));
                }
            }
        }
    }

    /// Its restic keys removed, with the account's secrets this machine
    /// keeps.
    pub(super) async fn restic_kept(&mut self, host: &str, recorded: Option<&str>) {
        let admin = match kept_admin() {
            Ok(Some(admin)) => admin,
            Ok(None) => {
                self.restic_left
                    .push(t!("worker_backup.restic.no_admin", host));
                return;
            }
            Err(e) => {
                self.restic_left
                    .push(t!("worker_backup.restic.its_key", host, error = e));
                return;
            }
        };
        match restic::ensure().await {
            Ok(program) => self.restic(&program, &admin, host, recorded, ""),
            Err(e) => self
                .restic_left
                .push(t!("worker_backup.restic.its_key", host, error = e)),
        }
    }

    /// The lines that say what is left.
    pub(super) fn lines(&self, id: &UnitId) -> Vec<String> {
        let mut lines: Vec<String> = self
            .left
            .iter()
            .map(|what| t!("worker_backup.left.line", what))
            .collect();
        lines.extend(
            self.restic_left
                .iter()
                .map(|what| t!("worker_backup.left.kept", what)),
        );
        if self.elsewhere > 0 {
            lines.push(tn!(
                "worker_backup.left.elsewhere",
                self.elsewhere,
                id = id.as_str()
            ));
        }
        lines
    }
}

/// The access keys `delete` revokes: the one on record, listed or not,
/// since one revoked before settles as gone once the list no longer shows
/// it ([`settle`]); and any labelled for
/// the worker on this server, which a record lost would leave out.
pub(super) fn delete_revokes(
    listed: &[(u64, Option<&str>)],
    whose: Option<&Whose>,
    recorded: Option<u64>,
) -> Vec<u64> {
    match whose {
        Some(w) => access_to_revoke(listed, w, recorded, None).0,
        None => recorded.into_iter().collect(),
    }
}

/// `erpc worker delete`'s part: the worker's backup keys revoked, the ones
/// on record (`keys`) and any labelled for it on the server whose host key
/// is `host_key`. Says what was done, or, when an access key is not
/// revoked, what is left; a restic key that stays is said, and holds
/// nothing up. Without a record, keys are looked for only when a session
/// can list them, so a worker that never had backups is not held up.
pub(crate) async fn forget(
    id: &UnitId,
    host_key: Option<&HostKey>,
    keys: Option<&Backup>,
) -> Result<Vec<String>, Vec<String>> {
    let whose = host_key.map(|k| Whose::new(id.clone(), k));
    let recorded = keys.map(|k| k.access_key);
    let mut gone = Revoked::default();
    let mut said = Vec::new();
    match backup::signed_in().await {
        Err(f) => match recorded {
            Some(n) => gone.left.push(t!(
                "worker_backup.left.not_revoked",
                id = n,
                reason = f.0.message
            )),
            None => return Ok(Vec::new()),
        },
        Ok((client, token)) => {
            let listed = match api::access_keys(&client, &token).await {
                Ok(listed) => listed,
                Err(e) if recorded.is_some() => {
                    said.push(t!("worker_backup.forget.not_looked_for", error = e));
                    Vec::new()
                }
                Err(_) => return Ok(Vec::new()),
            };
            let pairs: Vec<(u64, Option<&str>)> =
                listed.iter().map(|k| (k.id, k.label.as_deref())).collect();
            let chosen = delete_revokes(&pairs, whose.as_ref(), recorded);
            let (revoked, left) = revoke_all(&client, &token, &chosen).await;
            gone.access += revoked;
            gone.left.extend(left);
        }
    }
    let host = keys
        .map(|k| k.host.clone())
        .or_else(|| whose.as_ref().map(Whose::host));
    if let Some(host) = host
        && (keys.is_some() || gone.access > 0)
    {
        gone.restic_kept(&host, keys.map(|k| k.restic_key.as_str()))
            .await;
        if gone.access > 0 {
            said.insert(0, t!("worker_backup.forget.revoked", host));
        }
    }
    let notes = gone
        .restic_left
        .iter()
        .map(|what| t!("worker_backup.left.kept", what));
    if gone.left.is_empty() {
        said.extend(notes);
        Ok(said)
    } else {
        Err(gone.left.into_iter().chain(notes).collect())
    }
}

/// The credentials the server gets, written into room made first, so no
/// copy is left behind unwiped.
pub(super) fn credentials(
    key_id: &str,
    key_secret: &str,
    password: &str,
    host: &str,
) -> Zeroizing<String> {
    let parts = [
        ("RESTIC_REPOSITORY", restic::REPOSITORY),
        ("RESTIC_REST_USERNAME", key_id),
        ("RESTIC_REST_PASSWORD", key_secret),
        ("RESTIC_PASSWORD", password),
        ("RESTIC_HOST", host),
    ];
    let room = parts.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
    let mut env = Zeroizing::new(String::with_capacity(room));
    for (key, value) in parts {
        env.push_str(key);
        env.push('=');
        env.push_str(value);
        env.push('\n');
    }
    env
}

/// The worker, and its environment as erpc.toml or its item has it. Its
/// keys are named from the pinned host key alone, so `off` revokes them
/// before it needs anything to reach the server with.
pub(super) struct Place {
    pub(super) path: PathBuf,
    pub(super) app_name: String,
    pub(super) env: Env,
    pub(super) whose: Whose,
    /// What a deploy puts on the server beside the app, whose data a
    /// backup leaves out.
    pub(super) services: erpc_worker::manifest::Services,
}

impl Place {
    pub(super) fn of(app: &App) -> Result<Self, CliError> {
        let (path, m) = load_env(app)?;
        let env = crate::worker::env_of(&m, app)?.clone();
        let host_key = env
            .host_key
            .as_deref()
            .ok_or_else(|| failed(t!("worker_backup.no_host_key", env = app.env)))
            .and_then(|k| HostKey::parse(k).map_err(|e| failed(e.to_string())))?;
        let id = UnitId::new(&m.unit_id(&app.env)).map_err(failed)?;
        Ok(Self {
            path,
            services: m.services,
            app_name: m.name,
            env,
            whose: Whose::new(id, &host_key),
        })
    }

    /// The server, to reach it with.
    pub(super) fn server(&self, app: &App) -> Result<Target, CliError> {
        target(app, &self.env)
    }

    /// Keeps `backup` on record for the environment.
    pub(super) fn record(&self, app: &App, backup: Option<Backup>) -> Result<(), String> {
        let env = Env {
            backup,
            ..self.env.clone()
        };
        crate::worker::EnvRecord {
            path: &self.path,
            app: &self.app_name,
            env: &app.env,
        }
        .save(&env, None)
    }
}

/// What to keep of the repository password, said where it was made or
/// first kept, whether or not the rest of `on` goes through.
pub(super) fn custody(made_repository: bool, kind: erpc_auth::store::StoreKind) -> String {
    let place = backup::PASSWORD.place(kind);
    if made_repository {
        t!("worker_backup.custody.made", place)
    } else {
        t!("worker_backup.custody.kept", place)
    }
}

/// Revokes what `on` made when it cannot go on, and says what it could not.
pub(super) async fn undo(
    client: &AuthClient,
    token: &SecretString,
    access_key: u64,
    restic_key: Option<(&std::path::Path, &Credentials, &str)>,
    e: CliError,
) -> CliError {
    let mut left = Vec::new();
    if let Some((program, admin, key)) = restic_key
        && let Err(why) = backup::remove_restic_key(program, admin, key)
    {
        left.push(why);
    }
    left.extend(revoke_all(client, token, &[access_key]).await.1);
    if left.is_empty() {
        e
    } else {
        let more = t!(
            "worker_backup.undo.left",
            reasons = left.join("; "),
            by_hand = by_hand()
        );
        let hint = match e.hint.clone() {
            Some(h) => both(&h, &more),
            None => more,
        };
        e.hint(hint)
    }
}
