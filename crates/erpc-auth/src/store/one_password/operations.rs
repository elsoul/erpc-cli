// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl<R: OpRunner> OnePassword<R> {
    /// Builds a store for one vault, on one host.
    ///
    /// `vault` is a 1Password vault identifier and `host` is this machine's
    /// name, which goes into the item title.
    pub fn new(runner: R, mode: Mode, vault: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            runner,
            mode,
            vault: vault.into(),
            host: host.into(),
        }
    }

    /// The item title a session is filed under.
    #[must_use]
    pub fn item_title(&self, key: &CredKey) -> String {
        format!(
            "ERPC CLI session {}@{} ({})",
            key.account(),
            self.host,
            key.audience()
        )
    }

    /// The JSON document `op` is given on stdin.
    ///
    /// Built here rather than formatted into arguments so that no token
    /// ever appears in a process listing.
    pub(super) fn template(title: &str, cred: &Credential) -> Result<String, StoreError> {
        let doc = serde_json::json!({
            "title": title,
            "category": "API_CREDENTIAL",
            "fields": [
                {
                    "id": field::ACCESS,
                    "label": field::ACCESS,
                    "type": "CONCEALED",
                    "value": cred.access_token.expose_secret(),
                },
                {
                    "id": field::REFRESH,
                    "label": field::REFRESH,
                    "type": "CONCEALED",
                    "value": cred.refresh_token.expose_secret(),
                },
                {
                    "id": field::EXPIRES_AT,
                    "label": field::EXPIRES_AT,
                    "type": "STRING",
                    "value": cred.expires_at.to_string(),
                },
                {
                    "id": field::STORE_VERSION,
                    "label": field::STORE_VERSION,
                    "type": "STRING",
                    "value": STORE_VERSION.to_string(),
                },
            ],
        });
        serde_json::to_string(&doc).map_err(|e| StoreError::Backend {
            kind: StoreKind::OnePasswordDesktop,
            operation: "build the item template",
            reason: e.to_string(),
        })
    }

    /// Whether an item with this title exists in the vault.
    ///
    /// Asked with `op item list`, whose success or failure means something,
    /// rather than by reading the words in a failed `op item edit`. Matching
    /// `op`'s prose was wrong in exactly the way that is hard to notice: the
    /// real message for a missing item is "could not find item to edit", the
    /// code looked for "isn't an item" and "not found", so the first sign-in
    /// on a machine reported a failure instead of creating the item. A
    /// message is not an interface; an exit status over a listing is.
    ///
    /// A failure here is returned, not swallowed. "The vault does not exist"
    /// and "the item does not exist" are different problems with different
    /// fixes, and the operator needs to be told which one they have.
    pub(super) fn item_exists(&self, title: &str) -> Result<bool, StoreError> {
        let out = self.runner.run(
            &["item", "list", "--vault", &self.vault, "--format", "json"],
            None,
        )?;
        if !out.success {
            return Err(self.backend("list the vault", &out.stderr));
        }
        let items: Vec<OpListEntry> = serde_json::from_str(&out.stdout)
            .map_err(|e| self.unparsable_output("the vault listing", &e))?;
        Ok(items.iter().any(|i| i.title == title))
    }

    /// Output from `op` that does not parse.
    ///
    /// A failure of the tool, not of the record: `op` changing its output
    /// format says nothing about the session in the vault, which may well
    /// be live. So it is a backend error, which stops a sign-in rather
    /// than letting it write over that session unrevoked, as a record
    /// that does not parse would. Reported by position, as everywhere.
    /// Output that parses but lacks the version field is treated the same
    /// way, in `load`; one that parses with every field present is a
    /// record, and judged as one.
    pub(super) fn unparsable_output(&self, what: &str, error: &serde_json::Error) -> StoreError {
        StoreError::Backend {
            kind: self.mode.kind(),
            operation: "read op's output",
            reason: super::super::unparsable_json(what, error).to_string(),
        }
    }

    /// Every one of `op`'s diagnostics becomes an error here, and only
    /// here, so this is where it is redacted by shape and cut to a line.
    /// Callers that know the token values replace them first.
    pub(super) fn backend(&self, operation: &'static str, reason: &str) -> StoreError {
        StoreError::Backend {
            kind: self.mode.kind(),
            operation,
            reason: first_line(reason),
        }
    }
}

/// One row of `op item list --format json`.
#[derive(Deserialize)]
pub(super) struct OpListEntry {
    #[serde(default)]
    pub(super) title: String,
}

/// The parts of `op item get --format json` this store reads.
#[derive(Deserialize)]
pub(super) struct OpItem {
    #[serde(default)]
    pub(super) fields: Vec<OpField>,
}

/// One field of an item.
#[derive(Deserialize)]
pub(super) struct OpField {
    #[serde(default)]
    pub(super) label: String,
    #[serde(default)]
    pub(super) id: String,
    #[serde(default)]
    pub(super) value: String,
}

impl OpItem {
    /// The value of the field with this label or id.
    pub(super) fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.label == name || f.id == name)
            .map(|f| f.value.as_str())
    }
}

impl<R: OpRunner> CredentialStore for OnePassword<R> {
    fn load(&self, key: &CredKey) -> Result<Option<Credential>, StoreError> {
        let title = self.item_title(key);
        let out = self.runner.run(
            &[
                "item",
                "get",
                &title,
                "--vault",
                &self.vault,
                "--format",
                "json",
            ],
            None,
        )?;
        if !out.success {
            // A miss and a failure look alike in `op`'s output, and
            // treating a failure as a miss would silently start a fresh
            // login and strand the session already in the vault. Ask
            // instead of guessing.
            if self.item_exists(&title)? {
                return Err(self.backend("read the item", &out.stderr));
            }
            return Ok(None);
        }

        let item: OpItem = serde_json::from_str(&out.stdout)
            .map_err(|e| self.unparsable_output("the 1Password item", &e))?;

        // No version field at all is `op` speaking a shape this build does
        // not read, not a record from another build: every item erpc has
        // written has one. Everything in the parsed types defaults, so a
        // renamed `fields` or `label` still parses -- into an item with no
        // fields -- and calling that an unreadable record would let a
        // sign-in write over a session that may be live, unrevoked.
        let Some(raw_version) = item.field(field::STORE_VERSION) else {
            return Err(self.backend(
                "read op's output",
                "the item has no store_version field, so op's output is not in a shape this \
                 build reads",
            ));
        };
        // And a version that is empty or not a number is the same thing: a
        // renamed `value` leaves the field found by its label with nothing
        // in it. Only a well-formed number other than this build's is a
        // record from another build.
        let Ok(version) = raw_version.parse::<u32>() else {
            return Err(self.backend(
                "read op's output",
                "the item's store_version is not a number, so op's output is not in a shape \
                 this build reads",
            ));
        };
        if version != STORE_VERSION {
            return Err(StoreError::UnknownVersion {
                found: version,
                expected: STORE_VERSION,
            });
        }
        let (Some(access), Some(refresh), Some(expires)) = (
            item.field(field::ACCESS),
            item.field(field::REFRESH),
            item.field(field::EXPIRES_AT),
        ) else {
            return Err(StoreError::Corrupt(
                "the item does not have the expected fields".to_owned(),
            ));
        };
        super::super::non_empty(access, refresh)?;
        let expires_at = expires
            .parse::<i64>()
            .map_err(|e| StoreError::Corrupt(format!("expires_at is not a timestamp: {e}")))?;

        Ok(Some(Credential {
            access_token: SecretString::from(access.to_owned()),
            refresh_token: SecretString::from(refresh.to_owned()),
            expires_at,
        }))
    }

    fn save(&self, key: &CredKey, cred: &Credential) -> Result<(), StoreError> {
        let title = self.item_title(key);
        let template = Self::template(&title, cred)?;

        // The template goes in on stdin, never in argv. `op` says so
        // itself -- "Command arguments can be visible to other processes
        // on your machine. For sensitive values, use a template instead" --
        // and a refresh token sitting in a process listing is outside the
        // vault boundary this store exists to keep it inside.
        //
        // Ask whether the item is there, then do the one right thing.
        // Editing an item that does not exist and creating one that does
        // are both failures, and the two commands report them in prose
        // that differs between `op` versions.
        if self.item_exists(&title)? {
            // Edit replaces the fields in one call, which is the atomic
            // replacement the trait promises. Create would leave a second
            // item with the same title.
            let edit = self.runner.run(
                &["item", "edit", &title, "--vault", &self.vault],
                Some(&template),
            )?;
            return if edit.success {
                Ok(())
            } else {
                Err(self.backend("update the item", &without_the_tokens(edit.stderr, cred)))
            };
        }

        let create = self.runner.run(
            &["item", "create", "-", "--vault", &self.vault],
            Some(&template),
        )?;
        if create.success {
            Ok(())
        } else {
            Err(self.backend("create the item", &without_the_tokens(create.stderr, cred)))
        }
    }

    fn delete(&self, key: &CredKey) -> Result<(), StoreError> {
        let title = self.item_title(key);
        if !self.item_exists(&title)? {
            return Ok(());
        }
        let out = self
            .runner
            .run(&["item", "delete", &title, "--vault", &self.vault], None)?;
        if out.success {
            Ok(())
        } else {
            Err(self.backend("remove the item", &out.stderr))
        }
    }

    fn kind(&self) -> StoreKind {
        self.mode.kind()
    }
}
