// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Arc, AtomicU64, BTreeMap, CredKey, Credential, CredentialStore, HttpError, LazyLock, Ordering,
    Path, PathBuf, Refresher, SessionError, StoreError, file_rotation, off_thread, parked_path,
    read_locked, wait_for, watch,
};

/// Returns a session that is usable now, refreshing it if it is about to
/// expire.
///
/// The whole read-check-rotate-write sequence happens under an exclusive
/// lock, and the store is read again inside the lock. Another process may
/// have refreshed while this one was waiting, and rotating a second time
/// would present the issuer with a token it has already seen, which
/// revokes the family and signs the operator out everywhere.
///
/// Taking the lock and every store call run on the blocking pool, so the
/// caller's task keeps running while 1Password or the keychain answers.
///
/// A rotation -- the refresh and the save of what it returns -- runs as a
/// task of its own once it starts. A caller that stops waiting, as Ctrl-C
/// on the console's splash does, cannot cut it off between spending the
/// old refresh token and saving the new one; that would leave the store
/// holding a spent token, and the next refresh would revoke the family.
/// A process leaves through [`Leaving`], which waits for a rotation under
/// way or parks what it has not saved, and starts no new one.
///
/// # Errors
///
/// Returns [`SessionError::NoSession`] when nothing is stored,
/// [`SessionError::Expired`] when the issuer refuses the refresh token,
/// [`SessionError::SavedToFallback`] when the new session could not be
/// written to the store, and [`SessionError::Leaving`] when it needed
/// refreshing after the process had begun to leave.
pub async fn current_session<R, S>(
    client: &R,
    store: &Arc<S>,
    key: &CredKey,
    state_dir: &Path,
    now: i64,
) -> Result<Credential, SessionError>
where
    R: Refresher + Clone + Send + Sync + 'static,
    S: CredentialStore + Send + Sync + ?Sized + 'static,
{
    let (guard, held) = {
        let (key, state_dir) = (key.clone(), state_dir.to_owned());
        off_thread(store, move |store| read_locked(store, &key, &state_dir)).await?
    };
    let Some(existing) = held else {
        return Err(SessionError::NoSession);
    };
    if !existing.needs_refresh(now) {
        return Ok(existing);
    }

    // Counted before it starts, and refused once the process has begun to
    // leave: a process on its way out neither misses one nor sees one
    // start after it has decided.
    let Some(counted) = Rotating::begin() else {
        return Err(SessionError::Leaving);
    };
    let rotation = Rotation {
        client: client.clone(),
        store: Arc::clone(store),
        key: key.clone(),
        state_dir: state_dir.to_owned(),
        existing,
        lock: guard,
        counted,
    };
    match tokio::spawn(rotation.run(now)).await {
        Ok(done) => done,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // Only when the runtime shuts down before the rotation finished.
        Err(_) => Err(SessionError::Leaving),
    }
}

/// A rotation under way: what it needs to refresh `existing` and file what
/// comes back.
pub(super) struct Rotation<R, S: ?Sized> {
    pub(super) client: R,
    pub(super) store: Arc<S>,
    pub(super) key: CredKey,
    pub(super) state_dir: PathBuf,
    pub(super) existing: Credential,
    /// The refresh lock, held until the save is done.
    pub(super) lock: crate::lock::ExclusiveLock,
    /// Counts it as under way, for a process about to leave.
    pub(super) counted: Rotating,
}

impl<R, S> Rotation<R, S>
where
    R: Refresher,
    S: CredentialStore + Send + Sync + ?Sized + 'static,
{
    /// Refreshes, then saves or parks what comes back.
    pub(super) async fn run(self, now: i64) -> Result<Credential, SessionError> {
        let Self {
            client,
            store,
            key,
            state_dir,
            existing,
            lock,
            mut counted,
        } = self;
        let rotated = match client
            .refresh(key.audience(), &existing.refresh_token, now)
            .await
        {
            Ok(rotated) => rotated,
            // 400 is what RFC 6749 specifies for invalid_grant, but an
            // issuer that answers 401 or 403 to a spent refresh token means
            // the same thing to the operator: sign in again.
            Err(HttpError::Status {
                status: 400 | 401 | 403,
                ..
            }) => return Err(SessionError::Expired),
            Err(e) => return Err(e.into()),
        };

        // The old refresh token is spent, and the new session exists only
        // here until the store has it. A process that cannot wait for the
        // store parks it from this record.
        let lock = Arc::new(lock);
        counted.answered(
            &rotated,
            &existing,
            parked_path(&state_dir, key.audience()),
            Arc::clone(&lock),
        );
        let filed = off_thread(&store, move |store| {
            // The lock goes with the write, so it is held until the write
            // is done.
            let _lock = lock;
            file_rotation(store, &key, &state_dir, rotated, &existing)
        })
        .await;
        counted.filed();
        filed
    }
}

/// What the rotations in this process are doing, for a process about to
/// leave.
#[derive(Default)]
pub(super) struct InFlight {
    /// Rotations under way.
    pub(super) rotations: usize,
    /// Of those, the ones the issuer has answered whose new session the
    /// store does not have yet, by rotation.
    pub(super) unsaved: BTreeMap<u64, Unsaved>,
    /// How many [`Leaving`]s there are. While there is one, no rotation
    /// starts.
    pub(super) leaving: usize,
}

/// A rotated session the store does not have yet, and what parking it
/// takes.
pub(super) struct Unsaved {
    pub(super) rotated: Credential,
    pub(super) replaces: Credential,
    pub(super) parked_at: PathBuf,
}

pub(super) static IN_FLIGHT: LazyLock<watch::Sender<InFlight>> =
    LazyLock::new(|| watch::Sender::new(InFlight::default()));

/// One rotation under way, counted in [`IN_FLIGHT`] for as long as it lives.
pub(super) struct Rotating {
    pub(super) id: u64,
    /// The refresh lock, shared with the save from the moment the issuer
    /// answers. If this is dropped unfiled, it parks the session before the
    /// lock can go, so no other erpc reads the store in between.
    pub(super) lock: Option<Arc<crate::lock::ExclusiveLock>>,
}

impl Rotating {
    /// Counts a rotation, unless the process has begun to leave.
    pub(super) fn begin() -> Option<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut begun = false;
        IN_FLIGHT.send_if_modified(|in_flight| {
            if in_flight.leaving > 0 {
                return false;
            }
            in_flight.rotations += 1;
            begun = true;
            true
        });
        begun.then_some(Self { id, lock: None })
    }

    /// The issuer has answered with `rotated`, which replaces `replaces`.
    /// Until the store has it, a process that has to leave parks it at
    /// `parked_at`.
    pub(super) fn answered(
        &mut self,
        rotated: &Credential,
        replaces: &Credential,
        parked_at: PathBuf,
        lock: Arc<crate::lock::ExclusiveLock>,
    ) {
        self.lock = Some(lock);
        let unsaved = Unsaved {
            rotated: rotated.clone(),
            replaces: replaces.clone(),
            parked_at,
        };
        IN_FLIGHT.send_modify(|in_flight| {
            in_flight.unsaved.insert(self.id, unsaved);
        });
    }

    /// The store has the new session, or it is parked, or parking it failed
    /// and the caller is told: either way there is nothing left to keep.
    pub(super) fn filed(&mut self) {
        IN_FLIGHT.send_modify(|in_flight| {
            in_flight.unsaved.remove(&self.id);
        });
        self.lock = None;
    }
}

impl Drop for Rotating {
    /// A rotation dropped before it was filed -- its task cancelled by a
    /// runtime shutting down, or unwound by a panic -- parks what the issuer
    /// handed back, so that settling does not mean losing it.
    fn drop(&mut self) {
        let mut left = None;
        IN_FLIGHT.send_modify(|in_flight| {
            left = in_flight.unsaved.remove(&self.id);
            in_flight.rotations = in_flight.rotations.saturating_sub(1);
        });
        if let Some(left) = left {
            let _ = crate::lock::park_credential(&left.parked_at, &left.rotated, &left.replaces);
        }
        // Only now, after the park, may the lock go.
        self.lock = None;
    }
}

/// A process on its way out. While one exists no rotation starts, and it
/// can wait for the rotations under way or park what they have not saved.
///
/// A rotation spends the old refresh token at the issuer before the store
/// has the new one. A process that ends in between leaves the store
/// holding a spent token; the next refresh presents it, and the issuer
/// revokes the family, signing the operator out everywhere.
/// [`current_session`] runs a rotation as a task of its own, so a caller
/// that stops waiting does not cut it off. A process that leaves without
/// this first does.
#[must_use = "rotations can start again as soon as it is dropped"]
pub struct Leaving {
    pub(super) _private: (),
}

impl Leaving {
    /// Stops new rotations from starting in this process.
    pub fn start() -> Self {
        IN_FLIGHT.send_modify(|in_flight| in_flight.leaving += 1);
        Self { _private: () }
    }

    /// Whether a rotation is still under way.
    #[must_use]
    pub fn rotating(&self) -> bool {
        IN_FLIGHT.borrow().rotations > 0
    }

    /// Resolves once no rotation is under way.
    pub async fn settled(&self) {
        wait_for(|in_flight| in_flight.rotations == 0).await;
    }

    /// Resolves once no rotation is still waiting for the issuer, which
    /// [`crate::client::REQUEST_TIMEOUT`] bounds.
    pub async fn answered(&self) {
        wait_for(|in_flight| in_flight.rotations == in_flight.unsaved.len()).await;
    }

    /// Parks every rotated session the store does not have yet, where the
    /// next [`current_session`] files it into the store, and says where.
    /// For a process that cannot wait for the store any longer.
    ///
    /// A rotation still waiting for the issuer has nothing to park yet;
    /// wait for [`Self::answered`] first. A save that lands after all leaves
    /// a parked copy of what the store holds, which the next
    /// `current_session` deletes.
    #[must_use]
    pub fn park(&self) -> Vec<Result<PathBuf, StoreError>> {
        let unsaved: Vec<(Credential, Credential, PathBuf)> = IN_FLIGHT
            .borrow()
            .unsaved
            .values()
            .map(|u| (u.rotated.clone(), u.replaces.clone(), u.parked_at.clone()))
            .collect();
        unsaved
            .into_iter()
            .map(|(rotated, replaces, at)| {
                crate::lock::park_credential(&at, &rotated, &replaces).map(|()| at)
            })
            .collect()
    }
}

impl Drop for Leaving {
    fn drop(&mut self) {
        IN_FLIGHT.send_modify(|in_flight| in_flight.leaving = in_flight.leaving.saturating_sub(1));
    }
}
