// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Keystore {
    /// The keystore in `dir`, made with [`ITERATIONS`] when it is made.
    #[must_use]
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            iterations: NonZeroU32::new(ITERATIONS).unwrap_or(NonZeroU32::MIN),
        }
    }

    /// As [`Self::at`], made with `iterations` instead: for tests, which
    /// make many keystores. erpc itself makes one only with [`Self::at`].
    /// Opening reads the count from `master.json` either way.
    #[must_use]
    pub fn with_iterations(dir: impl Into<PathBuf>, iterations: NonZeroU32) -> Self {
        Self {
            dir: dir.into(),
            iterations,
        }
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Where the wrapped master key is.
    #[must_use]
    pub fn master_path(&self) -> PathBuf {
        self.dir.join(MASTER_FILE)
    }

    /// Where the entry under `service` and `account` is, or would be.
    ///
    /// # Errors
    ///
    /// [`KeystoreError::BadName`] for a service or account that cannot
    /// name a file here.
    pub fn entry_path(&self, service: &str, account: &str) -> Result<PathBuf, KeystoreError> {
        if !is_part(service) || !is_part(account) {
            return Err(KeystoreError::BadName);
        }
        Ok(self
            .dir
            .join(ENTRIES_DIR)
            .join(service)
            .join(format!("{account}.json")))
    }

    /// The file of the entry under `service` and `account` when there is
    /// one, once the keystore is seen to hold the name in this spelling
    /// alone.
    ///
    /// The directories are read, not the file opened. Where a file system
    /// ignores case, `bot.WALLET.json` opens `bot.wallet.json`, and a write
    /// or a removal under the one name would take the other's entry.
    /// Reading the names finds a second spelling on any file system, so a
    /// keystore behaves the same wherever its directory is carried.
    pub(super) fn spelled(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<PathBuf>, KeystoreError> {
        let path = self.entry_path(service, account)?;
        let other = |dir: &Path, found: &str| KeystoreError::OtherSpelling {
            name: format!("{service}/{account}"),
            found: dir.join(found).display().to_string(),
        };
        let entries = self.dir.join(ENTRIES_DIR);
        if let Some(found) = spellings(&entries, service)?
            .iter()
            .find(|found| *found != service)
        {
            return Err(other(&entries, found));
        }
        let dir = entries.join(service);
        let file = format!("{account}.json");
        let found = spellings(&dir, &file)?;
        if let Some(found) = found.iter().find(|found| **found != file) {
            return Err(other(&dir, found));
        }
        Ok((!found.is_empty()).then_some(path))
    }

    pub(super) fn wrapped(&self) -> Result<Option<Wrapped>, KeystoreError> {
        let path = self.master_path();
        let Some(bytes) = read_file(&path, MAX_MASTER_FILE)? else {
            return Ok(None);
        };
        check_head(&path, &bytes, MASTER_FORMAT)?;
        let file: MasterFile = serde_json::from_slice(&bytes)
            .map_err(|_| unreadable(&path, "its fields are not a master key's"))?;
        if file.kdf != KDF_PASSPHRASE {
            return Err(unsupported(
                &path,
                format!("the derivation {}", shown(&file.kdf)),
            ));
        }
        if file.cipher != CIPHER {
            return Err(unsupported(
                &path,
                format!("the cipher {}", shown(&file.cipher)),
            ));
        }
        if file.iterations > MAX_ITERATIONS {
            return Err(unsupported(
                &path,
                format!("{} iterations", file.iterations),
            ));
        }
        let iterations = NonZeroU32::new(file.iterations)
            .ok_or_else(|| unreadable(&path, "its iteration count is zero"))?;
        if !is_key_id(&file.key_id) {
            return Err(unreadable(&path, "its key id is not 16 hex digits"));
        }
        let field = |why| unreadable(&path, why);
        Ok(Some(Wrapped {
            key_id: file.key_id,
            iterations,
            salt: unhex_array(&file.salt)
                .ok_or_else(|| field("its salt is not 32 bytes of hex"))?,
            nonce: unhex_array(&file.nonce)
                .ok_or_else(|| field("its nonce is not 12 bytes of hex"))?,
            sealed: unhex_array(&file.wrapped)
                .ok_or_else(|| field("its wrapped key is not 48 bytes of hex"))?,
        }))
    }

    /// The id of this keystore's master key, or none when there is no
    /// keystore here. Read from `master.json` without opening it.
    ///
    /// # Errors
    ///
    /// When `master.json` is there and is not what the format says.
    pub fn key_id(&self) -> Result<Option<String>, KeystoreError> {
        Ok(self.wrapped()?.map(|w| w.key_id))
    }

    /// Unwraps the master key with `passphrase`.
    ///
    /// # Errors
    ///
    /// [`KeystoreError::Missing`] when there is no keystore,
    /// [`KeystoreError::WrongPassphrase`] when the passphrase does not open
    /// it or `master.json` was changed, or why the file is not readable.
    pub fn open(&self, passphrase: &str) -> Result<Master, KeystoreError> {
        let wrapped = self.wrapped()?.ok_or(KeystoreError::Missing)?;
        let key = wrapping_key(passphrase, &wrapped.salt, wrapped.iterations)?;
        let mut buffer = Zeroizing::new(wrapped.sealed.to_vec());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(wrapped.nonce),
                Aad::from(wrapped.aad().as_bytes()),
                &mut buffer,
            )
            .map_err(|_| KeystoreError::WrongPassphrase)?;
        let mut bytes = Zeroizing::new([0_u8; KEY]);
        if plain.len() != KEY {
            return Err(unreadable(
                &self.master_path(),
                "its wrapped key is not a key",
            ));
        }
        bytes.copy_from_slice(plain);
        let master = Master(bytes);
        if master.id() != wrapped.key_id {
            return Err(unreadable(
                &self.master_path(),
                "its key id is not its key's",
            ));
        }
        Ok(master)
    }

    /// Whether there is an entry under `service` and `account`. Needs no
    /// passphrase: the names are not hidden.
    ///
    /// # Errors
    ///
    /// [`KeystoreError::BadName`], [`KeystoreError::OtherSpelling`] when
    /// the keystore holds the name spelled otherwise, or why the directory
    /// could not be read.
    pub fn has(&self, service: &str, account: &str) -> Result<bool, KeystoreError> {
        Ok(self.spelled(service, account)?.is_some())
    }

    /// The file of the entry under `service` and `account` and the kind it
    /// says it is, as far as it can be checked with no key; none when
    /// there is no such entry.
    pub(super) fn entry(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<(PathBuf, EntryFile, Kind)>, KeystoreError> {
        let Some(path) = self.spelled(service, account)? else {
            return Ok(None);
        };
        let Some(bytes) = read_file(&path, MAX_ENTRY_FILE)? else {
            return Ok(None);
        };
        check_head(&path, &bytes, ENTRY_FORMAT)?;
        let file: EntryFile = serde_json::from_slice(&bytes)
            .map_err(|_| unreadable(&path, "its fields are not an entry's"))?;
        if file.kdf != KDF_ENTRY {
            return Err(unsupported(
                &path,
                format!("the derivation {}", shown(&file.kdf)),
            ));
        }
        if file.cipher != CIPHER {
            return Err(unsupported(
                &path,
                format!("the cipher {}", shown(&file.cipher)),
            ));
        }
        if file.name != format!("{service}/{account}") {
            return Err(KeystoreError::Changed {
                name: format!("{service}/{account}"),
            });
        }
        let kept = Kind::parse(&file.kind)
            .ok_or_else(|| unsupported(&path, format!("the kind {}", shown(&file.kind))))?;
        Ok(Some((path, file, kept)))
    }

    /// The kind the entry under `service` and `account` says it was
    /// written as, or none when there is no such entry. Needs no
    /// passphrase, and proves nothing: the seal holds an entry to its kind
    /// when it is read ([`Self::read`]). For a caller that would rather
    /// find the wrong kind before it does anything slow.
    ///
    /// # Errors
    ///
    /// [`KeystoreError::OtherSpelling`] when the keystore holds the name
    /// spelled otherwise, or why its file is not readable.
    pub fn kind(&self, service: &str, account: &str) -> Result<Option<Kind>, KeystoreError> {
        Ok(self.entry(service, account)?.map(|(_, _, kept)| kept))
    }

    /// The value under `service` and `account`, read as a `kind`, or none
    /// when there is no such entry.
    ///
    /// # Errors
    ///
    /// [`KeystoreError::OtherKind`] for an entry written as the other
    /// kind, [`KeystoreError::OtherMaster`] for one another keystore
    /// sealed, [`KeystoreError::Changed`] for one that does not open,
    /// [`KeystoreError::OtherSpelling`] when the keystore holds the name
    /// spelled otherwise, or why its file is not readable.
    pub fn read(
        &self,
        master: &Master,
        service: &str,
        account: &str,
        kind: Kind,
    ) -> Result<Option<Zeroizing<String>>, KeystoreError> {
        let name = format!("{service}/{account}");
        let Some((path, file, kept)) = self.entry(service, account)? else {
            return Ok(None);
        };
        // Refused on what the file says, before anything is opened. A file
        // whose kind was rewritten to get past this is refused by the
        // seal, which was made with the kind it was written as.
        if kept != kind {
            return Err(KeystoreError::OtherKind { name, kept });
        }
        if file.key_id != master.id() {
            return Err(KeystoreError::OtherMaster { name });
        }
        let field = |why| unreadable(&path, why);
        let salt: [u8; SALT] =
            unhex_array(&file.salt).ok_or_else(|| field("its salt is not 32 bytes of hex"))?;
        let nonce: [u8; NONCE] =
            unhex_array(&file.nonce).ok_or_else(|| field("its nonce is not 12 bytes of hex"))?;
        let mut buffer = Zeroizing::new(
            unhex(&file.sealed).ok_or_else(|| field("its sealed value is not hex"))?,
        );
        let plain = master
            .entry_key(&salt)?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(entry_aad(&file.key_id, &name, kind, &salt).as_bytes()),
                &mut buffer,
            )
            .map_err(|_| KeystoreError::Changed { name })?;
        let text = core::str::from_utf8(plain).map_err(|_| field("its value is not text"))?;
        Ok(Some(Zeroizing::new(text.to_owned())))
    }
}
