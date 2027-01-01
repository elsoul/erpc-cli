// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    BTreeMap, EthRpc, FORMAT, Host, InventoryError, Jito, OpItem, Role, SolanaRpc, Validator,
};

/// Every field reads back as written.
pub(super) fn verify(
    item: &OpItem,
    fields: &[(&str, String)],
    title: &str,
) -> Result<(), InventoryError> {
    let plain = item.plain();
    for (label, value) in fields {
        if plain.get(label).copied().unwrap_or_default() != value {
            return Err(InventoryError::Item {
                title: title.to_owned(),
                reason: format!("{label} did not read back as written"),
            });
        }
    }
    Ok(())
}

pub(super) fn field(plain: &BTreeMap<&str, &str>, name: &str) -> String {
    plain.get(name).copied().unwrap_or_default().to_owned()
}

pub(super) fn checked(item: &OpItem) -> Result<BTreeMap<&str, &str>, InventoryError> {
    let plain = item.plain();
    match plain.get("erpc_format").copied() {
        Some(FORMAT) => Ok(plain),
        found => Err(InventoryError::Item {
            title: item.title.clone(),
            reason: format!("format {:?}, not {FORMAT}", found.unwrap_or("missing")),
        }),
    }
}

pub(super) fn read_validator(item: &OpItem) -> Result<Validator, InventoryError> {
    let f = checked(item)?;
    Ok(Validator {
        id: Some(item.id.clone()),
        item_version: item.version,
        name: field(&f, "name"),
        identity_account: field(&f, "identity_account"),
        identity_ref: field(&f, "identity_ref"),
        vote_account: field(&f, "vote_account"),
        vote_ref: field(&f, "vote_ref"),
        authority_account: field(&f, "authority_account"),
        authority_ref: field(&f, "authority_ref"),
        client: field(&f, "client"),
        version: field(&f, "version"),
        commit: field(&f, "commit"),
        region: field(&f, "region"),
        active_host: field(&f, "active_host"),
    })
}

pub(super) fn read_host(item: &OpItem) -> Result<Host, InventoryError> {
    let f = checked(item)?;
    let port = field(&f, "ssh_port");
    Ok(Host {
        id: Some(item.id.clone()),
        item_version: item.version,
        name: field(&f, "name"),
        validator: field(&f, "validator"),
        role: Role::parse(&field(&f, "role")),
        address: field(&f, "address"),
        ssh_user: field(&f, "ssh_user"),
        ssh_port: port.parse().map_err(|_| InventoryError::Item {
            title: item.title.clone(),
            reason: format!("ssh_port {port:?} is not a port"),
        })?,
        host_key: field(&f, "host_key"),
        jito: Jito {
            region: field(&f, "jito_region"),
            block_engine_url: field(&f, "block_engine_url"),
            relayer_url: field(&f, "relayer_url"),
            shred_receiver_address: field(&f, "shred_receiver_address"),
            latency_ms: field(&f, "jito_latency_ms"),
            measured_at: field(&f, "jito_measured_at"),
            table_date: field(&f, "jito_table_date"),
        },
        last_run: field(&f, "last_run"),
        last_result: field(&f, "last_result"),
    })
}

pub(super) fn read_eth_rpc(item: &OpItem) -> Result<EthRpc, InventoryError> {
    let f = checked(item)?;
    let port = field(&f, "ssh_port");
    let list = |name: &str| -> Vec<String> {
        field(&f, name)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    };
    Ok(EthRpc {
        id: Some(item.id.clone()),
        item_version: item.version,
        name: field(&f, "name"),
        address: field(&f, "address"),
        ssh_user: field(&f, "ssh_user"),
        ssh_port: port.parse().map_err(|_| InventoryError::Item {
            title: item.title.clone(),
            reason: format!("ssh_port {port:?} is not a port"),
        })?,
        host_key: field(&f, "host_key"),
        rpc_type: field(&f, "rpc_type"),
        reth_version: field(&f, "reth_version"),
        reth_commit: field(&f, "reth_commit"),
        reth_sha256: field(&f, "reth_sha256"),
        lighthouse_version: field(&f, "lighthouse_version"),
        lighthouse_commit: field(&f, "lighthouse_commit"),
        lighthouse_sha256: field(&f, "lighthouse_sha256"),
        rpc_allow: list("rpc_allow"),
        management_allow: list("management_allow"),
        monitoring_allow: list("monitoring_allow"),
        last_run: field(&f, "last_run"),
        last_result: field(&f, "last_result"),
    })
}

pub(super) fn read_solana_rpc(item: &OpItem) -> Result<SolanaRpc, InventoryError> {
    let f = checked(item)?;
    let port = field(&f, "ssh_port");
    let list = |name: &str| -> Vec<String> {
        field(&f, name)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    };
    Ok(SolanaRpc {
        id: Some(item.id.clone()),
        item_version: item.version,
        name: field(&f, "name"),
        address: field(&f, "address"),
        ssh_user: field(&f, "ssh_user"),
        ssh_port: port.parse().map_err(|_| InventoryError::Item {
            title: item.title.clone(),
            reason: format!("ssh_port {port:?} is not a port"),
        })?,
        host_key: field(&f, "host_key"),
        client: field(&f, "client"),
        rpc_type: field(&f, "rpc_type"),
        version: field(&f, "version"),
        commit: field(&f, "commit"),
        geyser_version: field(&f, "geyser_version"),
        geyser_commit: field(&f, "geyser_commit"),
        of1_version: field(&f, "of1_version"),
        of1_sha256: field(&f, "of1_sha256"),
        region: field(&f, "region"),
        identity_account: field(&f, "identity_account"),
        rpc_allow: list("rpc_allow"),
        management_allow: list("management_allow"),
        monitoring_allow: list("monitoring_allow"),
        last_run: field(&f, "last_run"),
        last_result: field(&f, "last_result"),
    })
}
