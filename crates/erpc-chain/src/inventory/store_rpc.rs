// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    EthRpc, Host, Inventory, InventoryError, Kind, OpItem, OpRunner, PathBuf, Scope, SecretString,
    SolanaRpc, Store, Value, check_name, eth_rpc_fields, op_error, read_eth_rpc, read_host,
    read_solana_rpc, read_validator, solana_rpc_fields,
};

impl<R: OpRunner> Store<R> {
    /// The inventory of `scope` in `vault`, with its local lock at `lock`.
    pub fn new(runner: R, vault: impl Into<String>, scope: Scope, lock: PathBuf) -> Self {
        Self {
            runner,
            vault: vault.into(),
            scope,
            lock,
        }
    }

    pub(super) fn title(&self, kind: Kind, name: &str) -> String {
        match kind {
            Kind::Validator => format!("erpc {} {name} validator", self.scope.network),
            Kind::NativeHost => format!("erpc {} {name} native-host", self.scope.network),
            Kind::NativeMigration => format!("erpc {} {name} native-migration", self.scope.network),
            Kind::Host => format!("erpc {} {name} host", self.scope.network),
            Kind::Publisher => format!(
                "erpc {} {name} {}-publisher",
                self.scope.network, self.scope.chain
            ),
            Kind::Rpc => format!(
                "erpc {} {name} {}-rpc",
                self.scope.network, self.scope.chain
            ),
        }
    }

    /// Every item of `kind`: a listing by tag, piped into one `item get`.
    pub(super) fn items(&self, kind: Kind) -> Result<Vec<OpItem>, InventoryError> {
        let tag = self.scope.tag(kind);
        let list = self
            .runner
            .run(
                &[
                    "item",
                    "list",
                    "--vault",
                    &self.vault,
                    "--tags",
                    &tag,
                    "--format",
                    "json",
                ],
                None,
            )
            .map_err(|e| InventoryError::Op {
                operation: "list the inventory",
                reason: e.to_string(),
            })?;
        if !list.success {
            return Err(op_error("list the inventory", &list.stderr));
        }
        let listed: Vec<Value> = serde_json::from_str(&list.stdout)
            .map_err(|_| InventoryError::Unreadable("the listing"))?;
        if listed.is_empty() {
            return Ok(Vec::new());
        }
        // The listing names each item's vault; `op item get -` reads it.
        let got = self
            .runner
            .run(
                &["item", "get", "-", "--format", "json"],
                Some(&list.stdout),
            )
            .map_err(|e| InventoryError::Op {
                operation: "read the inventory",
                reason: e.to_string(),
            })?;
        if !got.success {
            return Err(op_error("read the inventory", &got.stderr));
        }
        let items: Result<Vec<OpItem>, _> = serde_json::Deserializer::from_str(&got.stdout)
            .into_iter::<OpItem>()
            .collect();
        let items = items.map_err(|_| InventoryError::Unreadable("the items"))?;
        // A listing by tag also matches a tag's prefix in some `op`
        // versions; keep exactly the items that carry this tag.
        Ok(items
            .into_iter()
            .filter(|i| i.tags.contains(&tag))
            .collect())
    }

    /// The whole inventory of the scope.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] when `op` fails or an item is not in this
    /// version's format.
    pub fn load(&self) -> Result<Inventory, InventoryError> {
        let validators = self
            .items(Kind::Validator)?
            .iter()
            .map(read_validator)
            .collect::<Result<_, _>>()?;
        let hosts = self
            .items(Kind::Host)?
            .iter()
            .map(read_host)
            .collect::<Result<_, _>>()?;
        Ok(Inventory { validators, hosts })
    }

    /// The Solana RPC nodes of the scope, in two `op` calls.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] when `op` fails or an item is not in this
    /// version's format.
    pub fn solana_rpcs(&self) -> Result<Vec<SolanaRpc>, InventoryError> {
        self.items(Kind::Rpc)?.iter().map(read_solana_rpc).collect()
    }

    /// Stores a new Solana RPC node, with its `solv` password.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::Refused`] when the name or the address is
    /// taken or the name is not acceptable, and other errors when `op` fails.
    pub fn add_solana_rpc(
        &self,
        node: &SolanaRpc,
        solv_password: &SecretString,
    ) -> Result<SolanaRpc, InventoryError> {
        check_name(&node.name)?;
        let _lock = self.lock()?;
        if let Some(other) = self
            .solana_rpcs()?
            .into_iter()
            .find(|n| n.name == node.name || n.address == node.address)
        {
            return Err(InventoryError::Refused(format!(
                "RPC node {:?} at {} is already in the inventory",
                other.name, other.address
            )));
        }
        let item = self.create(
            Kind::Rpc,
            &node.name,
            &solana_rpc_fields(node),
            Some(solv_password),
        )?;
        read_solana_rpc(&item)
    }

    /// Writes the fields of a stored Solana RPC node, as
    /// [`Store::update_host`] does, keeping its `solv` password.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::Changed`] when the item changed meanwhile.
    pub fn update_solana_rpc(&self, node: &SolanaRpc) -> Result<SolanaRpc, InventoryError> {
        let _lock = self.lock()?;
        let password = self.rpc_solv_password(node)?;
        let item = self.update(
            Kind::Rpc,
            (node.id.as_deref(), node.item_version),
            &node.name,
            &solana_rpc_fields(node),
            Some(&password),
        )?;
        read_solana_rpc(&item)
    }

    /// The Ethereum RPC nodes of the scope, in two `op` calls.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] when `op` fails or an item is not in this
    /// version's format.
    pub fn eth_rpcs(&self) -> Result<Vec<EthRpc>, InventoryError> {
        self.items(Kind::Rpc)?.iter().map(read_eth_rpc).collect()
    }

    /// Stores a new Ethereum RPC node.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::Refused`] when the name or the address is
    /// taken or the name is not acceptable, and other errors when `op` fails.
    pub fn add_eth_rpc(&self, node: &EthRpc) -> Result<EthRpc, InventoryError> {
        check_name(&node.name)?;
        let _lock = self.lock()?;
        if let Some(other) = self
            .eth_rpcs()?
            .into_iter()
            .find(|n| n.name == node.name || n.address == node.address)
        {
            return Err(InventoryError::Refused(format!(
                "RPC node {:?} at {} is already in the inventory",
                other.name, other.address
            )));
        }
        let item = self.create(Kind::Rpc, &node.name, &eth_rpc_fields(node), None)?;
        read_eth_rpc(&item)
    }

    /// Writes the fields of a stored Ethereum RPC node.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::Changed`] when the item changed meanwhile.
    pub fn update_eth_rpc(&self, node: &EthRpc) -> Result<EthRpc, InventoryError> {
        let _lock = self.lock()?;
        let item = self.update(
            Kind::Rpc,
            (node.id.as_deref(), node.item_version),
            &node.name,
            &eth_rpc_fields(node),
            None,
        )?;
        read_eth_rpc(&item)
    }

    /// The `solv` password of a Solana RPC node, read on its own when a run
    /// needs it.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] when `op` fails or the field is empty.
    pub fn rpc_solv_password(&self, node: &SolanaRpc) -> Result<SecretString, InventoryError> {
        self.read_solv_password(node.id.as_deref(), Kind::Rpc, &node.name)
    }

    /// The `solv` password of a host, read on its own when a run needs it.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] when `op` fails or the field is empty.
    pub fn solv_password(&self, host: &Host) -> Result<SecretString, InventoryError> {
        self.read_solv_password(host.id.as_deref(), Kind::Host, &host.name)
    }

    pub(super) fn read_solv_password(
        &self,
        id: Option<&str>,
        kind: Kind,
        name: &str,
    ) -> Result<SecretString, InventoryError> {
        let id = id.ok_or_else(|| InventoryError::Refused(format!("{name} is not stored yet")))?;
        let reference = format!("op://{}/{id}/solv_password", self.vault);
        let out = self
            .runner
            .run(&["read", "--no-newline", &reference], None)
            .map_err(|e| InventoryError::Op {
                operation: "read the solv password",
                reason: e.to_string(),
            })?;
        if !out.success {
            return Err(op_error("read the solv password", &out.stderr));
        }
        if out.stdout.is_empty() {
            return Err(InventoryError::Item {
                title: self.title(kind, name),
                reason: "it has no solv password".to_owned(),
            });
        }
        Ok(SecretString::from(out.stdout))
    }
}
