// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::revocation::{Place, credentials, custody, undo};
use super::*;

fn confirm_backup_on(place: &Place, at: &TimeOfDay, yes: bool) -> Result<(), CliError> {
    let whose = &place.whose;
    crate::cli::interrupt::say(&t!(
        "worker_backup.on.ask",
        id = whose.id.as_str(),
        at = at.as_str(),
        host = whose.host()
    ));
    let services: Vec<&str> = place
        .services
        .vars()
        .iter()
        .map(|(var, _)| {
            if *var == "REDIS_URL" {
                "Redis"
            } else {
                "PostgreSQL"
            }
        })
        .collect();
    if !services.is_empty() {
        crate::cli::interrupt::say(&t!(
            "worker_backup.on.services_excluded",
            names = services.join(" and ")
        ));
    }
    go_ahead(yes, &t!("worker_backup.nothing_changed"))
}

async fn install_remote_restic(place: &Place, app: &App) -> Result<Session, CliError> {
    let session = open(&place.server(app)?)?;
    let machine = machine(&session)?;
    let (bytes, digest) = restic::linux_program(&machine).await.map_err(failed)?;
    let staged = format!("{}/restic/restic", crate::worker::deploy::UPLOADS);
    crate::worker::deploy::upload(&session, &staged, &bytes)?;
    session
        .run(
            &RemoteCommand::Worker(Worker::InstallRestic {
                staged: erpc_ssh::RemotePath::new(&staged).map_err(|e| failed(e.to_string()))?,
                sha256: Digest::new(digest).map_err(failed)?,
            }),
            None,
        )
        .map_err(|e| failed(t!("worker_backup.on.install_failed", error = e)))?;
    Ok(session)
}

async fn revoke_previous_backup(
    place: &Place,
    client: &erpc_auth::AuthClient,
    bearer: &secrecy::SecretString,
    program: &std::path::Path,
    admin: &Credentials,
) -> Result<(Revoked, bool), CliError> {
    let before = place.env.backup.clone();
    let mut old = Revoked::default();
    old.access(
        client,
        bearer,
        &place.whose,
        before.as_ref().map(|b| b.access_key),
        None,
    )
    .await;
    if !old.left.is_empty() {
        let hint = if old.access > 0 {
            t!("worker_backup.on.old_partly_revoked", by_hand = by_hand())
        } else {
            by_hand()
        };
        return Err(failed(t!(
            "worker_backup.on.old_left",
            reasons = old.left.join("; ")
        ))
        .hint(hint));
    }
    let host = place.whose.host();
    old.restic(
        program,
        admin,
        &host,
        before.as_ref().map(|b| b.restic_key.as_str()),
        "",
    );
    let replaced = before.is_some() || old.access > 0;
    Ok((old, replaced))
}

async fn provision_worker_backup(
    (json, app, at): (bool, &App, &TimeOfDay),
    (place, session): (&Place, &Session),
    (client, bearer): (&erpc_auth::AuthClient, &secrecy::SecretString),
    (program, admin): (&std::path::Path, &Credentials),
    (kind, made_repository, kept_flag, told): (erpc_auth::store::StoreKind, bool, bool, bool),
    old: &Revoked,
) -> Result<Outcome, CliError> {
    let whose = &place.whose;
    let id = &whose.id;
    let host = whose.host();
    let made = api::create_access_key(client, bearer, Some(&whose.label()), Permission::AppendOnly)
        .await
        .map_err(crate::storage::refused)?;
    if made.key.id == 0 {
        return Err(failed(t!("worker_backup.on.no_number")));
    }
    let labelled = api::access_keys(client, bearer)
        .await
        .map_err(|e| e.to_string())
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.id == made.key.id)
                .map(|k| k.label.as_deref() == Some(whose.label().as_str()))
                .ok_or_else(|| t!("worker_backup.on.not_in_list"))
        });
    match labelled {
        Ok(true) => {}
        Ok(false) => {
            let e = failed(t!("worker_backup.on.label_lost"));
            return Err(undo(client, bearer, made.key.id, None, e).await);
        }
        Err(why) => {
            let e = failed(t!("worker_backup.on.unchecked", why));
            return Err(undo(client, bearer, made.key.id, None, e).await);
        }
    }
    let repo_entry = backup::random_secret().map_err(failed)?;
    let restic_key = match backup::add_restic_key(program, admin, &host, &repo_entry) {
        Ok(key) => key,
        Err(e) => return Err(undo(client, bearer, made.key.id, None, failed(e)).await),
    };
    let made_keys = Some((program, admin, restic_key.as_str()));
    if let Err(why) = place.record(
        app,
        Some(Backup {
            access_key: made.key.id,
            restic_key: restic_key.clone(),
            host: host.clone(),
        }),
    ) {
        let e = failed(t!("worker_backup.on.not_recorded", why));
        return Err(undo(client, bearer, made.key.id, made_keys, e).await);
    }
    let env = credentials(
        &made.key.access_key_id,
        made.secret.expose_secret(),
        &repo_entry,
        &host,
    );
    let set = if server::backup_env_ok(id.as_str(), &env) {
        ctl_ok(
            session,
            id,
            Verb::BackupSetup(at.clone()),
            Some(env.as_bytes()),
        )
        .map(|_| ())
    } else {
        Err(failed(t!("worker_backup.on.bad_credentials")))
    };
    if let Err(e) = set {
        return Err(undo(client, bearer, made.key.id, made_keys, e).await);
    }
    Ok(backup_done_outcome(
        (json, app, at),
        place,
        (kind, made_repository, kept_flag, told),
        old,
    ))
}

fn backup_done_outcome(
    (json, app, at): (bool, &App, &TimeOfDay),
    place: &Place,
    (kind, made_repository, kept_flag, told): (erpc_auth::store::StoreKind, bool, bool, bool),
    old: &Revoked,
) -> Outcome {
    let id = &place.whose.id;
    let host = place.whose.host();
    let kept_in = if place.env.inventory.is_some() {
        t!("worker_backup.on.kept_in_item")
    } else {
        t!("worker_backup.on.kept_in_toml")
    };
    let mut text = t!(
        "worker_backup.on.done",
        id = id.as_str(),
        at = at.as_str(),
        host,
        scope = app.scope(),
        source = server::backup_source(id.as_str()).display(),
        env = app.env,
        kept_in,
        place = backup::PASSWORD.place(kind),
    );
    for line in old.lines(id) {
        text.push('\n');
        text.push_str(&line);
    }
    done(
        json,
        &json!({
            "worker": id.as_str(),
            "on": true,
            "at": at.as_str(),
            "host": host,
            "repository": if made_repository { "made" } else { "ready" },
            "password_kept_now": kept_flag,
            "custody_said": told,
            "kept": old.restic_left,
        }),
        text,
    )
}

/// `erpc worker backup on`.
pub(crate) async fn on(json: bool, app: &App, at: &str, yes: bool) -> Outcome {
    let run = async || -> Result<Outcome, CliError> {
        let at =
            TimeOfDay::new(at).map_err(|e| CliError::new(crate::cli::error::Code::Usage, e))?;
        let place = Place::of(app)?;
        confirm_backup_on(&place, &at, yes)?;
        let session = install_remote_restic(&place, app).await?;
        let program = restic::ensure().await.map_err(failed)?;
        let (client, bearer) = backup::signed_in().await.map_err(from)?;
        let Account {
            admin,
            kind,
            made_repository,
            kept_password,
        } = backup::account(&program, &client, &bearer, None)
            .await
            .map_err(from)?;
        let told = kept_password || made_repository;
        if told {
            crate::cli::interrupt::say(&custody(made_repository, kind));
        }
        let (old, replaced) =
            revoke_previous_backup(&place, &client, &bearer, &program, &admin).await?;
        let set_up = provision_worker_backup(
            (json, app, &at),
            (&place, &session),
            (&client, &bearer),
            (program.as_path(), &admin),
            (kind, made_repository, kept_password, told),
            &old,
        )
        .await;
        set_up.map_err(|e| {
            if !replaced {
                return e;
            }
            let off = t!("worker_backup.on.replaced");
            let hint = match e.hint.clone() {
                Some(h) => both(&off, &h),
                None => off,
            };
            e.hint(hint)
        })
    };
    run().await.unwrap_or_else(Into::into)
}
