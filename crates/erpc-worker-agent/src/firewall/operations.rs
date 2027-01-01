// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Value, dir, json, openings, run};

/// `firewall-show`: the table in force, and the openings.
pub(crate) fn show() -> Result<Value, String> {
    let table = run("nft", &["list", "table", "inet", "erpc_worker"]).ok();
    Ok(json!({
        "ok": true,
        "table": table,
        "openings": openings(&dir(), None)?,
        "pending": dir().join("pending.json").exists(),
    }))
}
