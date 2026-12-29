// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, CliError, Code, CredKey, Destination, Outcome, Prompt, Revocation, Selection,
    StoreKind, StoreReport, approved_to_credential, auth_session, now, prepare_login, session,
    sign_in_warnings, sign_out_message, store_for,
};

/// Signs in.
pub(crate) async fn login(
    json: bool,
    requested: Option<StoreKind>,
    vault: Option<String>,
    no_browser: bool,
) -> Outcome {
    if no_browser || session::has_terminal() {
        // Fine: either a person is here, or they asked for the code.
    } else {
        return Outcome::NeedsTerminal(
            "erpc login needs a terminal, or --no-browser to print the code instead".to_owned(),
        );
    }

    // Before the operator is sent to a browser: a sign-in that cannot be
    // kept anywhere should not be approved first and revoked after. That
    // covers the state directory and the store itself -- a 1Password store
    // with no vault configured, say.
    let (state_dir, config_path, config, chosen) = match prepare_login(json, requested, vault) {
        Ok(prepared) => prepared,
        Err(e) => return Outcome::Failed(e),
    };
    let report = StoreReport::from(chosen.selection);
    let key = CredKey::new(session::LOGIN_AUDIENCE, session::local_account());
    let store = match store_for(chosen.selection.kind, chosen.vault.as_deref()) {
        Ok(store) => store,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };
    let client = match AuthClient::new() {
        Ok(client) => client,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };
    let prompt = Prompt { json, no_browser };

    let approved =
        match auth_session::run_device_grant(&client, session::LOGIN_AUDIENCE, &prompt).await {
            Ok(approved) => approved,
            Err(e) => return crate::cli::error::classify(&e).into(),
        };
    let credential = approved_to_credential(approved, now());

    // Confirm the account before storing anything. A session saved for an
    // account that does not exist turns into a puzzling failure later, and
    // the operator's next step here is `erpc signup`, not `erpc login`.
    let user = match erpc_api::get_user(&client, &credential.access_token).await {
        Ok(user) => user,
        Err(e) => return Outcome::Failed(revoke_and_report(&client, &credential, e).await),
    };

    // Store under the refresh lock, and revoke the previous session only
    // once the new one is safely in place. A failure to read what was
    // there is reported rather than passed over: it means an old refresh
    // token is live and about to become unreachable.
    let leftover = match auth_session::store_new_session(
        &client,
        store.as_ref(),
        &key,
        &state_dir,
        &credential,
    )
    .await
    {
        Ok(leftover) => leftover,
        Err(e) => {
            // Nothing is holding the new tokens either, so do not leave them
            // live. Whether the issuer accepted the revocation is reported,
            // because an operator whose failed sign-in left a live token has
            // no other way to find out.
            let revoked = client
                .revoke(session::LOGIN_AUDIENCE, &credential.refresh_token)
                .await;
            return Outcome::Failed(if revoked {
                format!("{e}; the new session was revoked at the issuer")
            } else {
                format!(
                    "{e}; the new session could NOT be revoked at the issuer and may stay valid \
                 until it expires"
                )
            });
        }
    };

    let (notes, moved_from) =
        record_choice(&client, &chosen, &config, &config_path, &key, &state_dir).await;

    if json {
        crate::print_json(&serde_json::json!({
            "status": "signed-in",
            "account": user.label(),
            "uid": user.uid,
            "store": report,
            "moved_from": moved_from.map(|k| k.to_string()),
            "notes": notes,
            "previous_session_unreadable": leftover.previous_unreadable,
            "parked_file": leftover.parked.as_ref().map(|r| serde_json::json!({
                "path": r.path.display().to_string(),
                "revoked_at_issuer": r.revoked,
                "removed": r.removed,
            })),
        }));
        Outcome::Done(String::new())
    } else {
        let mut lines = vec![format!("Signed in as {}.", user.label_for_display())];
        lines.push(format!("  session kept in the {} store", report.store));
        if report.writes_to_disk {
            lines.push(format!("  warning: {}", session::DISK_WARNING));
        }
        // Said now, not left to `erpc doctor`: the sign-in is fine, but
        // something about the parked file it found did not go cleanly.
        for warning in sign_in_warnings(&leftover) {
            lines.push(format!("  warning: {warning}"));
        }
        for note in notes {
            lines.push(format!("  {note}"));
        }
        Outcome::Done(lines.join("\n"))
    }
}

/// After a sign-in is stored: records where it went, and signs out of the
/// store the operator moved away from. Returns what to tell the operator,
/// and the store moved from, if any.
///
/// Recorded only now, once the session is in the store: a sign-in that
/// failed should not change where the next command looks.
pub(super) async fn record_choice(
    client: &AuthClient,
    chosen: &Destination,
    config: &crate::account::config::Config,
    config_path: &std::path::Path,
    key: &CredKey,
    state_dir: &std::path::Path,
) -> (Vec<String>, Option<StoreKind>) {
    let mut notes = Vec::new();
    if chosen.record
        && let Err(e) = crate::account::config::save_store(
            config_path,
            chosen.selection.kind,
            chosen.vault.as_deref(),
        )
    {
        notes.push(format!(
            "could not record the choice ({e}); pass --store {} to the next command",
            chosen.selection.kind
        ));
    }
    // The store the other commands used until now. A session left there
    // is a second live session nobody will use, so it is signed out.
    let previous = session::plan_store(None, config.credential_store).kind;
    let moved_from = (chosen.record && previous != chosen.selection.kind).then_some(previous);
    if let Some(previous) = moved_from {
        notes.push(
            sign_out_of_previous(
                client,
                previous,
                config.credential_vault.as_deref(),
                key,
                state_dir,
            )
            .await,
        );
    }
    (notes, moved_from)
}

/// Signs out of the session kept in the store the operator just moved
/// away from, and says what happened.
pub(super) async fn sign_out_of_previous(
    client: &AuthClient,
    previous: StoreKind,
    vault: Option<&str>,
    key: &CredKey,
    state_dir: &std::path::Path,
) -> String {
    let store = match store_for(previous, vault) {
        Ok(store) => store,
        Err(e) => {
            return format!(
                "a session may still be kept in the {previous} store, which could not be opened \
                 ({e}); `erpc logout --store {previous}` removes it"
            );
        }
    };
    match auth_session::sign_out(client, store.as_ref(), key, state_dir).await {
        Ok(Revocation::Confirmed) => {
            format!("signed out of the session kept in the {previous} store")
        }
        Ok(Revocation::NotConfirmed) => format!(
            "removed the session kept in the {previous} store; the issuer did not confirm its \
             revocation"
        ),
        Ok(Revocation::NothingToRevoke) => format!("the {previous} store held no session"),
        Err(e) => format!(
            "could not sign out of the session kept in the {previous} store ({e}); \
             `erpc logout --store {previous}` removes it"
        ),
    }
}

/// The store a command uses, and the vault for it: `--store` if given,
/// otherwise what `erpc login` recorded, otherwise the default.
pub(super) fn planned(requested: Option<StoreKind>) -> Result<(Selection, Option<String>), String> {
    let config = crate::account::config::load(&session::config_path()?)?;
    Ok((
        session::plan_store(requested, config.credential_store),
        config.credential_vault,
    ))
}

/// Signs out.
pub(crate) async fn logout(json: bool, requested: Option<StoreKind>) -> Outcome {
    let (selection, vault) = match planned(requested) {
        Ok(planned) => planned,
        Err(e) => return Outcome::Failed(e),
    };
    let store = match store_for(selection.kind, vault.as_deref()) {
        Ok(store) => store,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };
    let key = CredKey::new(session::LOGIN_AUDIENCE, session::local_account());

    let client = match AuthClient::new() {
        Ok(client) => client,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };
    let state_dir = match session::state_dir() {
        Ok(dir) => dir,
        Err(e) => return Outcome::Failed(e),
    };
    match auth_session::sign_out(&client, store.as_ref(), &key, &state_dir).await {
        Ok(revocation) => {
            if json {
                crate::print_json(&serde_json::json!({
                    "status": "signed-out",
                    "revoked_at_issuer": revocation == Revocation::Confirmed,
                    "had_session": revocation != Revocation::NothingToRevoke,
                    "store": StoreReport::from(selection),
                }));
                Outcome::Done(String::new())
            } else {
                Outcome::Done(sign_out_message(revocation).to_owned())
            }
        }
        Err(e) => crate::cli::error::classify(&e).into(),
    }
}

/// Shows who the stored session belongs to.
pub(crate) async fn whoami(json: bool, requested: Option<StoreKind>) -> Outcome {
    let (selection, vault) = match planned(requested) {
        Ok(planned) => planned,
        Err(e) => return Outcome::Failed(e),
    };
    let store = match store_for(selection.kind, vault.as_deref()) {
        Ok(store) => store,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };
    let key = CredKey::new(session::LOGIN_AUDIENCE, session::local_account());
    let client = match AuthClient::new() {
        Ok(client) => client,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };

    let state_dir = match session::state_dir() {
        Ok(dir) => dir,
        Err(e) => return Outcome::Failed(e),
    };
    let credential =
        match auth_session::current_session(&client, &store, &key, &state_dir, now()).await {
            Ok(credential) => credential,
            Err(erpc_auth::SessionError::NoSession) => {
                return no_session("not signed in");
            }
            Err(erpc_auth::SessionError::Expired) => {
                return no_session("the session has expired or was signed out elsewhere");
            }
            Err(e) => return crate::cli::error::classify(&e).into(),
        };

    match erpc_api::get_user(&client, &credential.access_token).await {
        Ok(user) => {
            if json {
                crate::print_json(&serde_json::json!({
                    "status": "signed-in",
                    "account": user.label(),
                    "uid": user.uid,
                    "email": user.email,
                    "store": StoreReport::from(selection),
                }));
                Outcome::Done(String::new())
            } else {
                Outcome::Done(format!(
                    "{}\n  session kept in the {} store",
                    user.label_for_display(),
                    selection.kind
                ))
            }
        }
        Err(erpc_api::ApiError::Unauthorized) => {
            no_session("the session was refused by the account API")
        }
        Err(e) => crate::cli::error::classify(&e).into(),
    }
}

/// Revokes a session nobody will hold, and says whether that worked.
///
/// Attempting a revocation and not checking it would let a failed sign-in
/// leave a live token with no sign of it. The caller's error is kept
/// first, because that is what the operator has to fix.
pub(super) async fn revoke_and_report(
    client: &AuthClient,
    credential: &erpc_auth::credential::Credential,
    cause: impl core::fmt::Display,
) -> String {
    let revoked = client
        .revoke(session::LOGIN_AUDIENCE, &credential.refresh_token)
        .await;
    if revoked {
        format!("{cause}; the sign-in was revoked at the issuer")
    } else {
        format!(
            "{cause}; the sign-in could NOT be revoked at the issuer and may stay valid until \
             it expires"
        )
    }
}

/// The "no session" outcome: [`crate::finish`] shows it in either output
/// mode, with the hint to sign in.
pub(super) fn no_session(reason: &str) -> Outcome {
    CliError::new(Code::NotSignedIn, reason).into()
}
