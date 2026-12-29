// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{ConsensusKey, Owner, find_original, read, store_reserved, validator, verify};
use erpc_auth::store::{
    StoreError,
    one_password::{OpOutput, OpRunner},
};
use serde_json::{Value, json};
use std::cell::RefCell;

// Public RFC 8032 test 1: never operational material or new key generation.
const SEED_B64: &str = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=";
const PUBLIC_B64: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

#[derive(Default)]
struct FakeOp {
    items: RefCell<Vec<Value>>,
}

impl OpRunner for FakeOp {
    fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<OpOutput, StoreError> {
        let mut items = self.items.borrow_mut();
        let value = match args[1] {
            "list" => {
                let rows: Vec<Value> = items
                    .iter()
                    .map(|item| {
                        json!({
                            "id": item["id"],
                            "title": item["title"],
                            "category": item["category"],
                            "version": item["version"],
                            "vault": item["vault"],
                            "tags": item["tags"],
                        })
                    })
                    .collect();
                json!(rows)
            }
            "create" => {
                let mut item: Value = serde_json::from_str(stdin.expect("stdin")).expect("json");
                let id = format!("{:0>26}", items.len() + 1);
                let vault_idx = args.iter().position(|v| *v == "--vault").expect("vault") + 1;
                item["id"] = json!(id);
                item["version"] = json!(1);
                item["vault"] = json!({ "id": args[vault_idx] });
                items.push(item);
                json!({})
            }
            "get" => {
                let id = args[2];
                let selector_idx = args.iter().position(|v| *v == "--fields").expect("fields") + 1;
                let label = args[selector_idx]
                    .strip_prefix("label=")
                    .expect("label selector");
                let item = items
                    .iter()
                    .find(|item| item["id"].as_str() == Some(id))
                    .expect("stored item");
                let field = item["fields"]
                    .as_array()
                    .expect("fields")
                    .iter()
                    .find(|f| f["label"].as_str() == Some(label))
                    .expect("selected field");
                if field["type"] == "CONCEALED" {
                    assert!(args.contains(&"--reveal"));
                } else {
                    assert!(!args.contains(&"--reveal"));
                }
                field.clone()
            }
            other => panic!("unexpected op operation: {other}"),
        };
        Ok(OpOutput {
            success: true,
            stdout: value.to_string(),
            stderr: String::new(),
        })
    }
}

#[test]
fn original_public_vector_has_the_native_wire_form_without_debug_disclosure() {
    let key = ConsensusKey::parse_seed(SEED_B64).unwrap();
    assert_eq!(key.public_key(), PUBLIC_B64);
    assert_eq!(
        key.node_json().as_str(),
        format!("{{\"type\":\"tendermint/PrivKeyEd25519\",\"value\":\"{SEED_B64}\"}}")
    );
    assert!(!format!("{key:?}").contains(SEED_B64));
    for bad in ["", "not base64!", "AAAA", PUBLIC_B64.trim_end_matches('=')] {
        assert!(ConsensusKey::parse_seed(bad).is_err());
    }
}

#[test]
fn rpc_and_validator_scopes_stay_disjoint_and_preserve_legacy_origin_rules() {
    let runner = FakeOp::default();
    let key = ConsensusKey::parse_seed(SEED_B64).unwrap();
    let vault = "a".repeat(26);
    let rpc_item = "r".repeat(26);
    let val_item = "v".repeat(26);

    let rpc_owner = Owner {
        vault: &vault,
        network: "testnet",
        name: "node-1",
        item: &rpc_item,
    };
    let val_owner = validator::Owner {
        vault: &vault,
        network: "testnet",
        name: "node-1",
        item: &val_item,
    };

    let rpc_stored = store_reserved(&runner, &rpc_owner, &key).expect("rpc key");
    let val_stored = validator::store_reserved(&runner, &val_owner, &key).expect("validator key");
    assert_ne!(rpc_stored.reference, val_stored.reference);

    // Cross-scope references are refused.
    assert!(verify(&runner, &rpc_owner, &val_stored).is_err());
    assert!(validator::verify(&runner, &val_owner, &rpc_stored).is_err());
    assert_eq!(
        read(&runner, &rpc_owner, &rpc_stored)
            .unwrap()
            .seed_base64()
            .as_str(),
        SEED_B64
    );
    assert_eq!(
        validator::read(&runner, &val_owner, &val_stored)
            .unwrap()
            .seed_base64()
            .as_str(),
        SEED_B64
    );

    // Remove origin tags to simulate legacy unbound items:
    // RPC explicit verify/read still accepts its pinned reference, while find_original refuses;
    // Validator scope refuses unbound items even on explicit verify/read.
    for item in runner.items.borrow_mut().iter_mut() {
        let tags = item["tags"].as_array_mut().unwrap();
        tags.retain(|t| !t.as_str().unwrap().contains("origin/"));
    }
    assert!(verify(&runner, &rpc_owner, &rpc_stored).is_ok());
    assert!(find_original(&runner, &rpc_owner, PUBLIC_B64).is_err());
    assert!(validator::verify(&runner, &val_owner, &val_stored).is_err());
    assert!(validator::find_original(&runner, &val_owner, PUBLIC_B64).is_err());
}
