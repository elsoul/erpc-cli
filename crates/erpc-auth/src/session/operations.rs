// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Arc, CredKey, Credential, CredentialStore, IN_FLIGHT, InFlight, ParkedReport, Path, Readable,
    Revoker, SessionError, SignInReport, StoreError, parked_path, readable, refresh_lock_path,
};

pub(super) async fn wait_for(done: impl FnMut(&InFlight) -> bool) {
    let mut watching = IN_FLIGHT.subscribe();
    // The sender is a static and is never dropped.
    let _ = watching.wait_for(done).await;
}

/// Runs store work on the blocking pool, and waits for it without
/// holding up the caller's task.
///
/// The stores are synchronous, and the slow ones are processes waited on:
/// `op` takes seconds while the 1Password app asks for approval, and
/// `security` can sit behind a keychain prompt. The refresh lock can wait
/// on another erpc. Waited on in the task, that stopped the task, and on
/// erpc's single-threaded runtime every other task with it: the console's
/// splash drew nothing until 1Password had answered.
///
/// Work that has started runs to the end even if the caller stops
/// waiting, unless the process leaves first; a rotation's save is kept
/// from that by [`Leaving`](super::Leaving).
pub(super) async fn off_thread<S, T>(
    store: &Arc<S>,
    work: impl FnOnce(&S) -> Result<T, SessionError> + Send + 'static,
) -> Result<T, SessionError>
where
    S: CredentialStore + Send + Sync + ?Sized + 'static,
    T: Send + 'static,
{
    let kind = store.kind();
    let store = Arc::clone(store);
    match tokio::task::spawn_blocking(move || work(store.as_ref())).await {
        Ok(done) => done,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // Only when the runtime shuts down before the work started.
        Err(_) => Err(SessionError::Store(StoreError::Unavailable {
            kind,
            reason: "erpc was shutting down".to_owned(),
        })),
    }
}

/// Takes the refresh lock, files away a parked session that is newer than
/// the stored one, and reads the store. The first half of
/// [`current_session`](super::current_session), and blocking.
pub(super) fn read_locked<S: CredentialStore + ?Sized>(
    store: &S,
    key: &CredKey,
    state_dir: &Path,
) -> Result<(crate::lock::ExclusiveLock, Option<Credential>), SessionError> {
    let lock_path = refresh_lock_path(state_dir, key.audience());
    let guard = crate::lock::ExclusiveLock::acquire(&lock_path)?;

    // A session parked by an earlier rotation is newer than what the
    // store holds while the store still holds the token that rotation
    // spent. File it away before reading, or the older copy would be
    // refreshed with a spent token and the issuer would revoke the family.
    //
    // Only then. Once anything else has written the store -- a sign-in,
    // which revoked the parked token, or another store's session sharing
    // this path -- the parked file is the older one, and filing it away
    // overwrote a fresh sign-in with a revoked token. That happened
    // whenever a sign-in could not unlink the file, so the decision rests
    // on what the file says it replaced, not on whether it still exists.
    //
    // Read, save, then clear, in that order. Clearing first and then
    // failing to save destroys the only copy -- and the store failing is
    // exactly the condition that created the file.
    let parked_at = parked_path(state_dir, key.audience());
    // A file this build cannot read is a reason to skip the recovery, not
    // to fail the command. Failing wedged every session read behind a
    // file that nothing cleared: the error said to sign in again, and
    // signing in left it exactly where it was. The file stays, and `erpc
    // doctor` reports it.
    if let Ok(Some(parked)) = crate::lock::read_parked(&parked_at) {
        let held = store.load(key)?;
        if parked.supersedes(held.as_ref()) {
            store.save(key, &parked.credential)?;
            // Saved, so the file no longer supersedes anything: the store
            // now holds the rotation's own token, not the one it replaced.
            // An unlink that fails leaves a file nothing will act on, and
            // `erpc doctor` reports it; failing the command over it would
            // only hide a session that is in fact fine.
            let _ = crate::lock::clear_parked(&parked_at);
        } else if parked.is_held_in(held.as_ref()) {
            // The save that parked it had in fact landed. The store has
            // this session already; the cleartext copy has no purpose.
            let _ = crate::lock::clear_parked(&parked_at);
        }
    }

    // Read inside the lock, not before it. A session read before waiting
    // is a session that may already have been replaced.
    let held = store.load(key)?;
    Ok((guard, held))
}

/// Saves a rotated session, or parks it if the store refuses. The last
/// step of [`current_session`](super::current_session), and blocking.
pub(super) fn file_rotation<S: CredentialStore + ?Sized>(
    store: &S,
    key: &CredKey,
    state_dir: &Path,
    rotated: Credential,
    existing: &Credential,
) -> Result<Credential, SessionError> {
    if let Err(e) = store.save(key, &rotated) {
        // The issuer has already rotated: the old refresh token is spent
        // and the new one exists only here. Losing it now would mean a
        // forced sign-in, so it is parked where the next run can pick it
        // up, and the operator is told where.
        let parked = parked_path(state_dir, key.audience());
        crate::lock::park_credential(&parked, &rotated, existing)?;
        return Err(SessionError::SavedToFallback {
            store: store.kind().to_string(),
            reason: e.to_string(),
            parked,
        });
    }
    Ok(rotated)
}

/// Signs out: revokes the refresh token and removes the stored session.
///
/// Revocation is attempted first and its failure does not stop the
/// removal. A token left in a store that the operator believes they have
/// signed out of is worse than one revoked at the issuer but still on
/// disk, and the reverse order risks exactly that.
///
/// Holds the same lock a refresh does, for the whole sequence, and owns
/// the parked file as the other two writers do. Without it, a refresh running concurrently rotates the token
/// this function is about to revoke: sign-out then revokes the spent one,
/// reports success, and leaves the rotated token live at the issuer with
/// nobody holding it -- or writes it back into the store after the delete,
/// so a sign-out that reported success leaves a usable session behind.
///
/// Returns what became of the session at the issuer.
///
/// # Errors
///
/// Returns [`SessionError::Store`] when the lock cannot be taken, or when
/// either the stored session or the parked file could not be removed --
/// after both removals have been attempted.
pub async fn sign_out<R: Revoker>(
    client: &R,
    store: &dyn CredentialStore,
    key: &CredKey,
    state_dir: &Path,
) -> Result<Revocation, SessionError> {
    let _guard =
        crate::lock::ExclusiveLock::acquire(&refresh_lock_path(state_dir, key.audience()))?;
    let stored_revoked = match readable(store.load(key))? {
        Readable::Held(existing) => {
            Some(client.revoke(key.audience(), &existing.refresh_token).await)
        }
        Readable::Nothing => None,
        // A record this build cannot read still has to go: refusing to
        // sign out over it left the operator no way out at all, since
        // signing in failed on the same read. Its token cannot be revoked,
        // and nothing may say it was.
        Readable::Unreadable(_) => Some(false),
    };

    // A parked session is a live refresh token in cleartext on this
    // machine. Signing out has to revoke it and remove it, or `erpc
    // logout` reports success while leaving a usable session on disk that
    // the next command would reinstate.
    let parked_at = parked_path(state_dir, key.audience());
    let parked_revoked = match crate::lock::read_parked(&parked_at) {
        Ok(Some(parked)) => Some(
            client
                .revoke(key.audience(), &parked.credential.refresh_token)
                .await,
        ),
        Ok(None) => None,
        // There is a file and this build cannot read the token in it, so
        // it cannot be revoked and nothing may say it was. It is removed
        // below all the same.
        Err(_) => Some(false),
    };

    // Both removals are attempted whatever the other one does. Stopping
    // at the first failure meant a parked file that could not be unlinked
    // -- a read-only state directory does it -- also left the session in
    // the store, so `erpc logout` reported a failure having removed
    // nothing. The failure is still returned afterwards: something is
    // left on this machine and the operator has to be told.
    let cleared = crate::lock::clear_parked(&parked_at);
    let deleted = store.delete(key);
    cleared?;
    deleted?;

    // Every revocation this attempted has to have been accepted before
    // the caller may say the session was revoked at the issuer. Reporting
    // the disjunction let a failed revocation of the session the operator
    // was actually using be masked by a successful one of a parked
    // leftover: `erpc logout` said the session was revoked while it
    // stayed valid.
    let attempted: Vec<bool> = [stored_revoked, parked_revoked]
        .into_iter()
        .flatten()
        .collect();
    Ok(if attempted.is_empty() {
        Revocation::NothingToRevoke
    } else if attempted.contains(&false) {
        Revocation::NotConfirmed
    } else {
        Revocation::Confirmed
    })
}

/// What a sign-out did at the issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// Every token it found was revoked, and the issuer said so.
    Confirmed,
    /// At least one token it found was not revoked: the issuer refused, or
    /// the token could not be read to be presented.
    NotConfirmed,
    /// There was no session on this machine to revoke.
    NothingToRevoke,
}

/// Stores a freshly obtained session, revoking whatever it replaces.
///
/// Under the same lock as a refresh and a sign-out, for the same reason:
/// these are the three writers of one key, and a sign-in that overlaps a
/// refresh can otherwise overwrite the rotated token and strand it live at
/// the issuer.
///
/// The previous session is revoked only after the new one is stored. The
/// other order risks leaving the operator with neither.
///
/// Returns what happened to a parked file, when anything about it needs
/// saying, so the caller can tell the operator at once rather than leave
/// it to `erpc doctor`. A file that stays is harmless to this session:
/// it no longer names the session the store holds, so nothing files it
/// away. Whether its token was revoked is reported, not assumed.
///
/// # Errors
///
/// Returns [`SessionError`] when the lock cannot be taken or the session
/// cannot be stored. A failure to read what was there before is reported
/// rather than passed over: it means an old refresh token is still live
/// and is about to become unreachable.
pub async fn store_new_session<R: Revoker>(
    client: &R,
    store: &dyn CredentialStore,
    key: &CredKey,
    state_dir: &Path,
    credential: &Credential,
) -> Result<SignInReport, SessionError> {
    let _guard =
        crate::lock::ExclusiveLock::acquire(&refresh_lock_path(state_dir, key.audience()))?;
    let (previous, previous_unreadable) = match readable(store.load(key))? {
        Readable::Held(previous) => (Some(previous), None),
        Readable::Nothing => (None, None),
        // Replaced all the same, and said so: a record this build cannot
        // read is one nobody can use, and refusing the sign-in over it
        // left the operator no way past it.
        Readable::Unreadable(why) => (None, Some(why)),
    };
    store.save(key, credential)?;

    // The parked file is only newer than the store, never newer than a
    // fresh sign-in. Leaving it would let the next command overwrite this
    // session with a stale one and strand this one live at the issuer.
    let parked_at = parked_path(state_dir, key.audience());
    let parked_revoked = match crate::lock::read_parked(&parked_at) {
        Ok(Some(parked)) => Some(
            client
                .revoke(key.audience(), &parked.credential.refresh_token)
                .await,
        ),
        Ok(None) => None,
        // A file this build cannot read holds a token it cannot present to
        // the issuer. It is removed all the same, and said so.
        Err(_) => Some(false),
    };
    // The session is durable the moment `store.save` returns, so nothing
    // after that point may turn this into an error. `login` answers an
    // error by revoking the token it just obtained, which would leave the
    // operator told the sign-in failed, a revoked token in the store, and
    // the previous session alive with nobody holding it.
    //
    // A file that cannot be unlinked -- a read-only state directory, or a
    // directory sitting where the file belongs -- is not a threat to this
    // session: it names the session it replaced, which is no longer the
    // one the store holds, so `current_session` leaves it alone. It is
    // handed back so the operator hears about it now.
    let removed = crate::lock::clear_parked(&parked_at).is_ok();

    if let Some(previous) = previous {
        client.revoke(key.audience(), &previous.refresh_token).await;
    }
    Ok(SignInReport {
        parked: match parked_revoked {
            Some(revoked) if !(revoked && removed) => Some(ParkedReport {
                path: parked_at,
                revoked,
                removed,
            }),
            _ => None,
        },
        previous_unreadable,
    })
}
