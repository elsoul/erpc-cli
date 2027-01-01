// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Host, InventoryError, Kind, OpItem, OpRunner, Role, SecretString, Store, TAG, Validator, Value,
    check_name, host_fields, json, op_error, read_host, read_validator, validator_fields, verify,
};

impl<R: OpRunner> Store<R> {
    /// Stores a new validator.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::Refused`] when the name is taken or not
    /// acceptable, and other errors when `op` fails.
    pub fn add_validator(&self, validator: &Validator) -> Result<Validator, InventoryError> {
        check_name(&validator.name)?;
        let _lock = self.lock()?;
        if self
            .load()?
            .validators
            .iter()
            .any(|v| v.name == validator.name)
        {
            return Err(InventoryError::Refused(format!(
                "a {} validator named {:?} already exists",
                self.scope.network, validator.name
            )));
        }
        let item = self.create(
            Kind::Validator,
            &validator.name,
            &validator_fields(validator),
            None,
        )?;
        read_validator(&item)
    }

    /// Stores a new host, with its `solv` password.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::Refused`] when the name or address is taken,
    /// its validator does not exist, or a primary already exists for it.
    pub fn add_host(
        &self,
        host: &Host,
        solv_password: &SecretString,
    ) -> Result<Host, InventoryError> {
        check_name(&host.name)?;
        let _lock = self.lock()?;
        let inventory = self.load()?;
        if !inventory
            .validators
            .iter()
            .any(|v| v.name == host.validator)
        {
            return Err(InventoryError::Refused(format!(
                "there is no validator named {:?}",
                host.validator
            )));
        }
        if let Some(other) = inventory
            .hosts
            .iter()
            .find(|h| h.name == host.name || h.address == host.address)
        {
            return Err(InventoryError::Refused(format!(
                "host {:?} at {} is already in the inventory",
                other.name, other.address
            )));
        }
        if host.role == Some(Role::Primary)
            && inventory
                .hosts_of(&host.validator)
                .iter()
                .any(|h| h.role == Some(Role::Primary))
        {
            return Err(InventoryError::Refused(format!(
                "validator {:?} already has a primary; add this host as a spare",
                host.validator
            )));
        }
        let item = self.create(
            Kind::Host,
            &host.name,
            &host_fields(host),
            Some(solv_password),
        )?;
        read_host(&item)
    }

    /// Writes the fields of a stored host, checking first that nobody else
    /// changed it since it was read, and reading it back after.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::Changed`] when the item changed meanwhile.
    pub fn update_host(&self, host: &Host) -> Result<Host, InventoryError> {
        let _lock = self.lock()?;
        // An edit replaces every field, so the password goes back in with
        // the rest, on stdin like everything else.
        let password = self.solv_password(host)?;
        let item = self.update(
            Kind::Host,
            (host.id.as_deref(), host.item_version),
            &host.name,
            &host_fields(host),
            Some(&password),
        )?;
        read_host(&item)
    }

    /// As [`Store::update_host`], for a validator.
    ///
    /// # Errors
    ///
    /// As [`Store::update_host`].
    pub fn update_validator(&self, validator: &Validator) -> Result<Validator, InventoryError> {
        let _lock = self.lock()?;
        let item = self.update(
            Kind::Validator,
            (validator.id.as_deref(), validator.item_version),
            &validator.name,
            &validator_fields(validator),
            None,
        )?;
        read_validator(&item)
    }

    /// Removes a stored item, a validator's or a host's, by its id.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] when `op` fails.
    pub fn remove(&self, id: &str) -> Result<(), InventoryError> {
        let _lock = self.lock()?;
        let out = self
            .runner
            .run(&["item", "delete", id, "--vault", &self.vault], None)
            .map_err(|e| InventoryError::Op {
                operation: "remove the item",
                reason: e.to_string(),
            })?;
        if out.success {
            Ok(())
        } else {
            Err(op_error("remove the item", &out.stderr))
        }
    }

    pub(super) fn lock(&self) -> Result<erpc_auth::lock::ExclusiveLock, InventoryError> {
        erpc_auth::lock::ExclusiveLock::acquire(&self.lock)
            .map_err(|e| InventoryError::Lock(e.to_string()))
    }

    /// The item document `op` is given on stdin.
    pub(super) fn template(
        &self,
        kind: Kind,
        name: &str,
        fields: &[(&str, String)],
        password: Option<&SecretString>,
    ) -> String {
        use secrecy::ExposeSecret as _;
        let mut list: Vec<Value> = fields
            .iter()
            .map(|(label, value)| json!({ "id": label, "label": label, "type": "STRING", "value": value }))
            .collect();
        if let Some(password) = password {
            list.push(json!({
                "id": "solv_password", "label": "solv_password", "type": "CONCEALED",
                "value": password.expose_secret(),
            }));
        }
        json!({
            "title": self.title(kind, name),
            "category": "SECURE_NOTE",
            "tags": [TAG, self.scope.tag(kind)],
            "fields": list,
        })
        .to_string()
    }

    pub(super) fn create(
        &self,
        kind: Kind,
        name: &str,
        fields: &[(&str, String)],
        password: Option<&SecretString>,
    ) -> Result<OpItem, InventoryError> {
        let template = self.template(kind, name, fields, password);
        let out = self
            .runner
            .run(
                &[
                    "item",
                    "create",
                    "-",
                    "--vault",
                    &self.vault,
                    "--format",
                    "json",
                ],
                Some(&template),
            )
            .map_err(|e| InventoryError::Op {
                operation: "create the item",
                reason: e.to_string(),
            })?;
        if !out.success {
            return Err(op_error("create the item", &out.stderr));
        }
        let created: OpItem = serde_json::from_str(&out.stdout)
            .map_err(|_| InventoryError::Unreadable("the new item"))?;
        // Read back and compare, as every write is.
        let back = self.get(&created.id)?;
        verify(&back, fields, &self.title(kind, name))?;
        Ok(back)
    }

    pub(super) fn get(&self, id: &str) -> Result<OpItem, InventoryError> {
        let out = self
            .runner
            .run(
                &[
                    "item",
                    "get",
                    id,
                    "--vault",
                    &self.vault,
                    "--format",
                    "json",
                ],
                None,
            )
            .map_err(|e| InventoryError::Op {
                operation: "read the item",
                reason: e.to_string(),
            })?;
        if !out.success {
            return Err(op_error("read the item", &out.stderr));
        }
        serde_json::from_str(&out.stdout).map_err(|_| InventoryError::Unreadable("the item"))
    }

    /// Replaces the fields of a stored item. `read` is the item's id and the
    /// version it had when the caller read it: a newer version means someone
    /// else wrote it since, and nothing is written over that.
    pub(super) fn update(
        &self,
        kind: Kind,
        read: (Option<&str>, u64),
        name: &str,
        fields: &[(&str, String)],
        password: Option<&SecretString>,
    ) -> Result<OpItem, InventoryError> {
        let title = self.title(kind, name);
        let (id, version) = read;
        let id =
            id.ok_or_else(|| InventoryError::Refused(format!("{title:?} is not stored yet")))?;
        if self.get(id)?.version != version {
            return Err(InventoryError::Changed(title));
        }
        // Everything, the address and the host key included, goes in on
        // stdin: an argument shows in a process listing.
        let template = self.template(kind, name, fields, password);
        let out = self
            .runner
            .run(
                &["item", "edit", id, "--vault", &self.vault],
                Some(&template),
            )
            .map_err(|e| InventoryError::Op {
                operation: "update the item",
                reason: e.to_string(),
            })?;
        if !out.success {
            return Err(op_error("update the item", &out.stderr));
        }
        let back = self.get(id)?;
        verify(&back, fields, &title)?;
        Ok(back)
    }
}
