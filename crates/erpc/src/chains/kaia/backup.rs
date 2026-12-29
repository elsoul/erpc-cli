// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Concealed, read-back-verified same-owner Kaia custody backups.

use crate::node::custody_backup::{self, BackupScope};
use erpc_auth::store::one_password::OpRunner;
use erpc_secret::OpRef;
use secrecy::SecretString;

const SCOPE: BackupScope = BackupScope {
    label: "Kaia",
    slug: "kaia",
    networks: &["mainnet", "kairos"],
    max_bytes: 16384,
};

pub(crate) fn ensure(
    op: &impl OpRunner,
    vault: &str,
    network: &str,
    owner: &str,
    backup: &SecretString,
) -> Result<OpRef, String> {
    custody_backup::ensure(op, &SCOPE, vault, network, owner, backup)
}

#[cfg(test)]
mod tests {
    use super::ensure;
    use erpc_auth::store::{StoreError, one_password::OpOutput, one_password::OpRunner};
    use secrecy::{ExposeSecret, SecretString};
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        stored: RefCell<Option<String>>,
    }

    impl OpRunner for Fake {
        fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<OpOutput, StoreError> {
            let value = match &args[..2] {
                ["vault", "get"] => serde_json::json!({"id":"a".repeat(26)}),
                ["item", "list"] => {
                    assert!(args.contains(&"erpc.kaia.custody.kairos.owner"));
                    if self.stored.borrow().is_some() {
                        serde_json::json!([{"id":"b".repeat(26)}])
                    } else {
                        serde_json::json!([])
                    }
                }
                ["item", "create"] => {
                    let doc: serde_json::Value =
                        serde_json::from_str(stdin.expect("stdin")).expect("json");
                    *self.stored.borrow_mut() =
                        Some(doc["fields"][0]["value"].as_str().unwrap().to_owned());
                    serde_json::json!({"id":"b".repeat(26)})
                }
                ["item", "get"] => serde_json::json!({
                    "id":"custody",
                    "label":"custody",
                    "type":"CONCEALED",
                    "value":self.stored.borrow().clone().unwrap()
                }),
                _ => panic!("unexpected op call"),
            };
            Ok(OpOutput {
                success: true,
                stdout: value.to_string(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn kaia_scope_enforces_networks_and_16_kib_ceiling() {
        let op = Fake::default();
        let ok = SecretString::from("x".repeat(16_384));
        assert!(ensure(&op, "vault", "kairos", "owner", &ok).is_ok());
        assert!(ensure(&op, "vault", "chapel", "owner", &ok).is_err());
        let too_large = SecretString::from("x".repeat(16_385));
        let err = ensure(&op, "vault", "kairos", "owner", &too_large).unwrap_err();
        assert!(!err.contains(too_large.expose_secret()));
    }
}
