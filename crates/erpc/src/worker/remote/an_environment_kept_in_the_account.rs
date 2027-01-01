// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What keeping an environment in the ERPC account does to this machine's
//! other environments' deletes: the note `erpc worker move` shows before
//! its yes says it (`worker_move.loses`).

use super::*;

#[test]
fn refuses_another_environments_delete_with_yes_and_asks_without_it() {
    let text = "name = \"bot\"\nchain = \"solana\"\n\
            [env.prod]\naccount = true\n\
            [env.dev]\naccount = true\n\
            [env.staging]\nhost = \"203.0.113.11\"\n\
            resource = { kind = \"vps\", id = \"200002\", region = \"amsterdam\", hourly = true }\n";
    let m = Manifest::parse(text).expect("a manifest");
    let dir = tempfile::tempdir().expect("a directory");
    let read: ItemReader<'_> = &|_, _, _| Ok(None);
    // An environment kept in erpc.toml, on an hourly ERPC server: its
    // delete with --yes is refused (run without it, it is asked).
    let listed = listed_besides(dir.path(), (&m, "staging"), &[], read);
    let stopped =
        shared_server_stop((true, true), &m.env["staging"], || Ok(listed), "").expect("stopped");
    assert_eq!(stopped.code, Code::Usage);
    // Without --yes, each end is asked anyway: nothing stops here.
    let listed = listed_besides(dir.path(), (&m, "staging"), &[], read);
    assert!(shared_server_stop((true, false), &m.env["staging"], || Ok(listed), "").is_none());
    // A moved environment's own delete, with another kept in the
    // account too: that one is named as one that may share its server.
    let listed = listed_besides(dir.path(), (&m, "prod"), &[], read);
    let sharing = sharing_host_in(&m, "prod", "203.0.113.10", || Ok(listed)).expect("compared");
    assert!(!sharing.named.is_empty());
    // The only one kept in the account: nothing is named.
    let one =
        Manifest::parse(&text.replace("[env.dev]\naccount = true\n", "")).expect("a manifest");
    let listed = listed_besides(dir.path(), (&one, "prod"), &[], read);
    let sharing = sharing_host_in(&one, "prod", "203.0.113.10", || Ok(listed)).expect("compared");
    assert!(sharing.named.is_empty());
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "covers unlocked no-mint, locked mint+commit, and unlock-refusal abandon paths"
)]
async fn start_steps_with_access_mints_only_when_locked_and_settles_lease() {
    use crate::worker::account::stand_in::Fake;
    use erpc_api::worker::AccessPolicy;

    let m = Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = 1000000\nrpc = true\n\
             [env.prod]\naccount = true\n",
    )
    .expect("manifest");
    let access = m.effective_access("prod").expect("access");
    let mut rec: EnvDetail = serde_json::from_value(json!({
            "name": "prod",
            "revision": 3,
            "factsFormat": 2,
            "facts": {
                "host": "203.0.113.10",
                "sshUser": "ubuntu",
                "hostKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
                "firewall": { "sshAllow": ["198.51.100.7/32"], "appAllow": [] },
                "starting": {}
            },
            "servers": [{
                "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60",
                "slot": "active",
                "cores": 2,
                "memoryGb": 4,
                "region": "amsterdam",
                "hourly": true,
                "appRunning": false,
                "state": "active"
            }],
            "lines": []
        }))
        .expect("env");
    rec.facts.access = Some(AccessPolicy {
        ai: true,
        ai_monthly_cap_tokens: Some(1_000_000),
        rpc: true,
    });
    let held = Kept {
        manifest: m.clone(),
        record: rec.clone(),
        app_id: "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13".to_owned(),
        uid: "42".to_owned(),
    };
    let app = App::at("apps/bot", "prod");
    let say = Say { quiet: true };

    // 1. Locked after reboot -> mints fresh access, unlocks, starts, commits.
    let fake = Fake::new(rec.clone());
    let mut unlocked_payload = String::new();
    let (ans, warn) = start_steps_with_access(
        (&fake, "bot", &held),
        &m,
        &access,
        &app,
        false,
        &say,
        || {
            Ok(json!({
                "agent": { "state": "locked", "key_held": false, "secrets_held": [] }
            }))
        },
        || read_local_secrets(&m),
        |payload| {
            unlocked_payload = String::from_utf8(payload.to_vec()).expect("utf8");
            CtlCallResult::Answered(json!({ "ok": true }))
        },
        || CtlCallResult::Answered(json!({ "ok": true, "status": { "state": "running" } })),
    )
    .await
    .expect("started from locked");
    assert_eq!(ans["ok"], true);
    assert!(warn.is_none());
    assert!(unlocked_payload.contains("ANTHROPIC_AUTH_TOKEN"));
    assert!(unlocked_payload.contains("ERPC_API_KEY"));
    assert_eq!(
        *fake.log.borrow(),
        [
            "record true",
            "issue_lease server(0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60)",
            "commit_access gen=1 lease=lease-default",
        ]
    );

    // 2. Already unlocked -> restarts WITHOUT calling `issue_access`.
    let fake_unlocked = Fake::new(rec);
    let (ans2, _) = start_steps_with_access(
        (&fake_unlocked, "bot", &held),
        &m,
        &access,
        &app,
        true,
        &say,
        || {
            Ok(json!({
                "agent": {
                    "state": "running",
                    "key_held": false,
                    "secrets_held": ["ANTHROPIC_AUTH_TOKEN", "ERPC_AI_TOKEN", "ERPC_API_KEY"]
                }
            }))
        },
        || panic!("local secrets not read when unlocked"),
        |_| panic!("unlock not sent when already unlocked"),
        || CtlCallResult::Answered(json!({ "ok": true, "status": { "state": "running" } })),
    )
    .await
    .expect("restarted without re-minting");
    assert_eq!(ans2["ok"], true);
    assert_eq!(*fake_unlocked.log.borrow(), ["record true"]);

    // 3. Unreachable `erpc-worker-agent` socket (`ok: false, agent: null`) is
    //    never treated as holding user secrets even when `m` has no `[wallet]` or `[secrets]`.
    let dead_status = json!({
        "ok": false,
        "agent": null,
        "error": "socket unreachable"
    });
    assert!(!agent_holds_user_secrets(&m, &dead_status));
    assert!(status_is_locked(&m, Some(&access), &dead_status));

    // 4. `issued_access_secrets` never unsets or overwrites operator-managed
    //    `[secrets]` entries even when `[access]` is disabled or partial.
    let m_static = Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n\
             [secrets]\nERPC_API_KEY = \"keystore:erpc-worker/bot.ERPC_API_KEY\"\n\
             SOLANA_RPC_ENDPOINT = \"keystore:erpc-worker/bot.SOLANA_RPC_ENDPOINT\"\n\
             [env.prod]\naccount = true\n",
    )
    .expect("static secrets manifest");
    let (set_none, unset_none) = issued_access_secrets(&m_static, None);
    assert!(set_none.is_empty());
    assert!(!unset_none.contains(&"ERPC_API_KEY"));
    assert!(!unset_none.contains(&"SOLANA_RPC_ENDPOINT"));
    assert!(unset_none.contains(&"ANTHROPIC_AUTH_TOKEN"));

    // 5. Undeployed local `erpc.toml` conflicting with stored `facts.access`
    //    (such as adding `[secrets] ANTHROPIC_API_KEY` after removing `[access]`)
    //    is refused fail-closed BEFORE touching SSH, local stores, or `user-api`.
    let m_conflicting_local = Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n\
             [secrets]\nANTHROPIC_API_KEY = \"keystore:erpc-worker/bot.ANTHROPIC_API_KEY\"\n\
             [env.prod]\naccount = true\n",
    )
    .expect("conflicting local manifest");
    let fake_conflict = Fake::new(held.record.clone());
    let conflict_err = start_steps_with_access(
        (&fake_conflict, "bot", &held),
        &m_conflicting_local,
        &access,
        &app,
        false,
        &say,
        || panic!("status must not be called when local manifest conflicts with stored access"),
        || panic!("local secrets must not be read on conflict"),
        |_| panic!("unlock must not be called on conflict"),
        || panic!("start must not be called on conflict"),
    )
    .await
    .expect_err("refused on conflict");
    assert_eq!(conflict_err.code, Code::Usage);
    assert!(conflict_err.message.contains("ANTHROPIC_API_KEY"));
    assert!(fake_conflict.log.borrow().is_empty());

    // 6. Undeployed local `[vars] SOLANA_RPC_ENDPOINT` override still streams
    //    minted `SOLANA_RPC_ENDPOINT` into `Unlock` so deployed release R1
    //    (which lacks that `[vars]` override on disk) keeps its endpoint!
    let rpc_override = ["https", "custom-rpc.example.net"].join("://");
    let m_local_vars_override = Manifest::parse(&format!(
        "name = \"bot\"\nchain = \"solana\"\n\
             [vars]\nSOLANA_RPC_ENDPOINT = \"{rpc_override}\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = 1000000\nrpc = true\n\
             [env.prod]\naccount = true\n"
    ))
    .expect("local vars override manifest");
    let fake_vars = Fake::new(held.record.clone());
    let mut vars_unlock_payload = String::new();
    start_steps_with_access(
        (&fake_vars, "bot", &held),
        &m_local_vars_override,
        &access,
        &app,
        false,
        &say,
        || {
            Ok(json!({
                "agent": { "state": "locked", "key_held": false, "secrets_held": [] }
            }))
        },
        || read_local_secrets(&m_local_vars_override),
        |payload| {
            vars_unlock_payload = String::from_utf8(payload.to_vec()).expect("utf8");
            CtlCallResult::Answered(json!({ "ok": true }))
        },
        || CtlCallResult::Answered(json!({ "ok": true, "status": { "state": "running" } })),
    )
    .await
    .expect("started with local vars override");
    assert!(vars_unlock_payload.contains("SOLANA_RPC_ENDPOINT"));

    // 7. `agent_holds_user_secrets` verifies `wallet.pubkey` in `held_pubkeys`,
    //    and `encode_patch_with_local` stages `keypair` even when `set` is empty.
    let kp_a = erpc_chain_solana::identity::Keypair::generate().expect("keypair A");
    let kp_b = erpc_chain_solana::identity::Keypair::generate().expect("keypair B");
    let pk_a = kp_a.pubkey();
    let pk_b = kp_b.pubkey();
    assert_eq!(
        erpc_worker::server::base58_pubkey(&kp_b.bytes()[32..]),
        pk_b
    );
    let m_wallet = Manifest::parse(&format!(
        "name = \"bot\"\nchain = \"solana\"\n\
             [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n\
             pubkey = \"{pk_b}\"\n\
             [env.prod]\naccount = true\n"
    ))
    .expect("wallet manifest");
    let stale_key_status = json!({
        "agent": {
            "state": "running",
            "key_held": true,
            "held_pubkeys": [pk_a],
            "secrets_held": []
        }
    });
    assert!(!agent_holds_user_secrets(&m_wallet, &stale_key_status));
    assert!(status_is_locked(&m_wallet, None, &stale_key_status));
    let matching_key_status = json!({
        "agent": {
            "state": "running",
            "key_held": true,
            "held_pubkeys": [pk_b],
            "secrets_held": []
        }
    });
    assert!(agent_holds_user_secrets(&m_wallet, &matching_key_status));
    assert!(!status_is_locked(&m_wallet, None, &matching_key_status));

    let local_key_only = LocalSecrets::with_entries(&[], Some(kp_b));
    let encoded = encode_patch_with_local(&local_key_only, &[])
        .expect("encode")
        .expect("some patch when keypair present");
    let decoded: erpc_worker::server::Request =
        serde_json::from_slice(&encoded).expect("valid patch-secrets request");
    assert!(matches!(
        decoded,
        erpc_worker::server::Request::PatchSecrets {
            ref set,
            ref unset,
            key: Some(ref k),
        } if set.is_empty() && unset.is_empty() && k.len() == 64
    ));
}
