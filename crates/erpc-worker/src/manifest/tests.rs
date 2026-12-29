// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;

use super::{
    Chain, Credential, FILE_NAME, LineKind, Manifest, ManifestError, SecretRef, Target,
    is_key_account, locate,
};

#[test]
fn one_setting_of_a_set_is_enough() {
    let text = "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [\"API_TOKEN\", [\"ERPC_API_KEY\", \"SOLANA_RPC_ENDPOINT\"]]\n";
    let m = Manifest::parse(text).expect("parsed");
    let missing: Vec<String> = m.missing().iter().map(ToString::to_string).collect();
    assert_eq!(
        missing,
        ["API_TOKEN", "ERPC_API_KEY or SOLANA_RPC_ENDPOINT"]
    );
    // The first of the set is the one to suggest.
    assert_eq!(m.missing()[1].first(), "ERPC_API_KEY");
    let with_rpc = format!("{text}[vars]\nSOLANA_RPC_ENDPOINT = \"set\"\n");
    let m = Manifest::parse(&with_rpc).expect("parsed");
    assert_eq!(m.missing().len(), 1, "{:?}", m.missing());
    assert!(
        m.warnings()
            .iter()
            .any(|w| w.starts_with("API_TOKEN is required")),
        "{:?}",
        m.warnings()
    );
    // A set of one is a mistake, and a bad name in a set is found.
    let one = "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [[\"ONLY\"]]\n";
    assert!(
        problems(one)
            .iter()
            .any(|p| p.contains("two or more names"))
    );
    let bad = "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [[\"A\", \"not a name\"]]\n";
    assert!(
        problems(bad)
            .iter()
            .any(|p| p.contains("run.requires: not a name"))
    );
}

#[test]
fn a_missing_line_setting_names_the_flag_that_provides_it() {
    let m = Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [\"GRPC_ENDPOINT\", \"SOLANA_SEND_RPC_ENDPOINT\"]\n",
        )
        .expect("parsed");
    let warnings = m.warnings();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("`--grpc` on deploy") && w.contains("`--ip <IPV4>`")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("`--unlimited` on deploy") && !w.contains("--ip")),
        "{warnings:?}"
    );
}

#[test]
fn services_give_the_app_their_urls_and_count_as_set() {
    let m = Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [\"REDIS_URL\", \"DATABASE_URL\"]\n[services]\nredis = true\npostgres = true\n",
        )
        .expect("parsed");
    assert!(
        m.missing_besides(&[]).is_empty(),
        "{:?}",
        m.missing_besides(&[])
    );
    assert_eq!(
        m.services.vars(),
        vec![
            ("REDIS_URL", super::REDIS_URL),
            ("DATABASE_URL", super::DATABASE_URL)
        ]
    );
    // Each service is named with the setting it gives, the same ones.
    assert_eq!(
        m.services.provided(),
        vec![("redis", "REDIS_URL"), ("postgres", "DATABASE_URL")]
    );
    assert!(super::Services::default().provided().is_empty());
    assert!(
        Manifest::parse("name = \"bot\"\nchain = \"solana\"\n[services]\nmysql = true\n").is_err()
    );
}

const VAULT: &str = "abcdefghijklmnopqrstuvwxyz";
const ITEM: &str = "0123456789abcdefghijklmnop";

fn full() -> String {
    format!(
        r#"
name     = "pump-sniper"
chain    = "solana"
template = "solana/pumpfun@1"

[build]
bin = "pump-sniper"

[run]
files  = ["config.jsonc"]
health = {{ http = "http://127.0.0.1:3000/healthz", timeout_secs = 20 }}

[vars]
RUST_LOG = "info"

[secrets]
X_TOKEN = "op://{VAULT}/{ITEM}/x-token"
ERPC_API_KEY = "keychain:erpc-worker/pump-sniper-api-key"
API_TOKEN = "keystore:erpc-worker/pump-sniper.API_TOKEN"

[wallet]
source = "op://{VAULT}/{ITEM}/keypair"
pubkey = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"

[env.default]
resource = {{ kind = "vps", id = "uv_123", region = "frankfurt", hourly = true }}
host     = "203.0.113.10"
ssh_user = "solv"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample"

[env.default.firewall]
ssh_allow = ["198.51.100.7"]
"#
    )
}

fn problems(text: &str) -> Vec<String> {
    match Manifest::parse(text) {
        Err(ManifestError::Invalid(problems)) => problems,
        other => panic!("expected problems, got {other:?}"),
    }
}

#[test]
fn an_environment_kept_in_the_account_writes_no_server_fact_here() {
    let with = |env: &str| format!("name = \"bot\"\nchain = \"solana\"\n[env.prod]\n{env}\n");
    let m = Manifest::parse(&with("account = true")).expect("valid");
    let env = &m.env["prod"];
    assert!(env.account);
    // Written back as it was read, and not at all when unset.
    let text = toml::to_string(env).expect("writes");
    assert!(text.contains("account = true"), "{text}");
    assert!(
        !toml::to_string(&super::Env::default())
            .expect("writes")
            .contains("account")
    );
    // A fact written here as well: refused, naming it.
    let both = problems(&with("account = true\nhost = \"203.0.113.10\""));
    assert!(
        both.iter()
            .any(|p| p.contains("kept in the ERPC account") && p.contains("host")),
        "{both:?}"
    );
    // Kept in 1Password as well: refused.
    let vault = concat!("abcdefghijklm", "nopqrstuvwxyz");
    let two = problems(&with(&format!(
        "account = true\ninventory = {{ vault = \"{vault}\" }}"
    )));
    assert!(
        two.iter()
            .any(|p| p.contains("cannot also be kept in 1Password")),
        "{two:?}"
    );
}

#[test]
fn a_prebuilt_binary_is_a_path_inside_the_app_and_takes_the_place_of_the_command() {
    let with = |build: &str| format!("name = \"mine\"\nchain = \"solana\"\n[build]\n{build}\n");
    let m = Manifest::parse(&with("prebuilt = \"dist/mine-linux\"")).expect("valid");
    assert_eq!(m.build.prebuilt.as_deref(), Some("dist/mine-linux"));
    assert_eq!(m.bin(), "mine", "named after the app on the server");
    for outside in ["../mine", "/usr/bin/mine", "dist/../../mine", "a b"] {
        let said = problems(&with(&format!("prebuilt = \"{outside}\"")));
        assert!(
            said.iter().any(|p| p.contains("build.prebuilt")),
            "{outside}: {said:?}"
        );
    }
    let both = problems(&with(
        "prebuilt = \"dist/mine\"\ncommand = [\"make\", \"release\"]",
    ));
    assert!(
        both.iter().any(|p| p.contains("one or the other")),
        "{both:?}"
    );
}

#[test]
fn a_full_manifest_parses_with_its_defaults() {
    let m = Manifest::parse(&full()).expect("valid");
    assert_eq!(m.chain, Chain::Solana);
    assert_eq!(m.bin(), "pump-sniper");
    assert_eq!(m.build.command, ["cargo", "build", "--release"]);
    assert_eq!(m.build.target, Target::X86_64Gnu);
    assert_eq!(m.deploy.keep_releases, 5);
    let env = m.env("default").expect("env");
    assert_eq!(env.ssh_port(), 22);
    assert_eq!(env.firewall.ssh_allow[0].to_string(), "198.51.100.7/32");
    assert_eq!(m.unit_id("default"), "pump-sniper-default");
    assert!(matches!(
        m.secrets.get("ERPC_API_KEY"),
        Some(SecretRef::Keychain { service, .. }) if service == "erpc-worker"
    ));
    assert!(matches!(
        m.secrets.get("API_TOKEN"),
        Some(SecretRef::Keystore { service, account })
            if service == "erpc-worker" && account == "pump-sniper.API_TOKEN"
    ));
    assert!(m.warnings().is_empty(), "{:?}", m.warnings());
}

#[test]
fn the_smallest_manifest_is_a_name_and_a_chain() {
    let m = Manifest::parse("name = \"bot\"\nchain = \"solana\"\n").expect("valid");
    assert_eq!(m.bin(), "bot");
    assert!(m.env("default").is_err());
}

#[test]
fn a_manifest_round_trips_through_toml() {
    let m = Manifest::parse(&full()).expect("valid");
    let text = toml::to_string(&m).expect("serialize");
    assert_eq!(Manifest::parse(&text).expect("reparse"), m);
}

#[test]
fn unknown_keys_and_chains_are_refused() {
    for text in [
        "name = \"bot\"\nchain = \"solana\"\n[firewal]\n",
        "name = \"bot\"\nchain = \"solana\"\n[env.default]\nfirewal = {}\n",
        "name = \"bot\"\nchain = \"tron\"\n",
    ] {
        assert!(
            matches!(Manifest::parse(text), Err(ManifestError::Syntax(_))),
            "{text}"
        );
    }
}

#[test]
fn a_secret_value_is_refused_where_a_reference_belongs() {
    let text = "name = \"bot\"\nchain = \"solana\"\n[secrets]\nX_TOKEN = \"abc123\"\n";
    let Err(ManifestError::Syntax(message)) = Manifest::parse(text) else {
        panic!("expected refusal");
    };
    assert!(message.contains("never the value itself"), "{message}");
    // A reference by vault name is refused too: it does not pin what is read.
    let text = "name = \"bot\"\nchain = \"solana\"\n[wallet]\nsource = \"op://Private/bot/key\"\n";
    assert!(Manifest::parse(text).is_err());
}

#[test]
fn a_keystore_reference_parses_and_prints_as_it_was_written() {
    for raw in [
        "keystore:erpc-worker/bot.wallet",
        "keystore:erpc-worker/bot.API_TOKEN",
        "keystore:a/b-c_d.E9",
    ] {
        let parsed = SecretRef::parse(raw).expect(raw);
        assert!(matches!(parsed, SecretRef::Keystore { .. }), "{raw}");
        assert!(parsed.is_local());
        assert_eq!(parsed.to_string(), raw);
        // As erpc.toml and `--json` carry it.
        let json = serde_json::to_string(&parsed).expect("serialize");
        assert_eq!(json, format!("\"{raw}\""));
        assert_eq!(
            serde_json::from_str::<SecretRef>(&json).expect("deserialize"),
            parsed
        );
    }
    let parsed = SecretRef::parse("keystore:erpc-worker/bot.wallet").expect("parses");
    assert_eq!(
        parsed,
        SecretRef::Keystore {
            service: "erpc-worker".to_owned(),
            account: "bot.wallet".to_owned(),
        }
    );
    // Not the keychain entry of the same name.
    assert_ne!(
        parsed,
        SecretRef::parse("keychain:erpc-worker/bot.wallet").expect("parses")
    );
    assert!(
        !SecretRef::parse(&format!("op://{VAULT}/{ITEM}/f"))
            .expect("parses")
            .is_local()
    );
}

#[test]
fn a_keystore_reference_that_could_leave_its_directory_is_refused() {
    for raw in [
        "keystore:",
        "keystore:erpc-worker",
        "keystore:/bot.wallet",
        "keystore:erpc-worker/",
        "keystore:../bot.wallet",
        "keystore:erpc-worker/..",
        "keystore:erpc-worker/.",
        "keystore:erpc-worker/.hidden",
        "keystore:.erpc/bot.wallet",
        "keystore:erpc-worker/a/b",
        "keystore:erpc-worker/a b",
        "keystore:erpc-worker/a\\b",
        "keystore:erpc-worker/bot.wallet\n",
        "Keystore:erpc-worker/bot.wallet",
    ] {
        assert!(SecretRef::parse(raw).is_err(), "{raw:?}");
    }
    let long = "a".repeat(129);
    assert!(SecretRef::parse(&format!("keystore:erpc-worker/{long}")).is_err());
    let text = "name = \"bot\"\nchain = \"solana\"\n[wallet]\nsource = \"keystore:../x\"\n";
    assert!(Manifest::parse(text).is_err());
}

#[test]
fn a_secret_that_names_the_trading_key_is_refused() {
    let head = "name = \"bot\"\nchain = \"solana\"\n";
    let wallet = |source: &str| format!("[wallet]\nsource = \"{source}\"\n");
    let op = format!("op://{VAULT}/{ITEM}/keypair");
    // The entry [wallet] names, in each store.
    for source in [
        "keystore:erpc-worker/bot.wallet",
        "keychain:erpc-worker/bot.wallet",
        "keychain:my-service/trading",
        op.as_str(),
    ] {
        let text = format!(
            "{head}[secrets]\nKEY_COPY = \"{source}\"\n{}",
            wallet(source)
        );
        let found = problems(&text);
        assert_eq!(found.len(), 1, "{found:#?}");
        assert!(
            found[0].starts_with(&format!(
                "secrets.KEY_COPY: {source} is wallet.source, the trading key: "
            )),
            "{found:#?}"
        );
        assert!(found[0].contains("through [wallet] alone"), "{found:#?}");
        assert!(found[0].ends_with("; remove the line"), "{found:#?}");
        // Without the line the file is as good as before.
        Manifest::parse(&format!("{head}{}", wallet(source))).expect("valid");
    }
    // An entry filed as a key, with no [wallet] here to name it: the
    // erpc.toml of a second directory. In any case, since a keychain
    // or a file system that ignores case takes them for one entry.
    for source in [
        "keystore:erpc-worker/bot.wallet",
        "keystore:erpc-worker/bot.WALLET",
        "keystore:erpc-worker/other.Wallet",
        "keychain:erpc-worker/bot.wallet",
        "keychain:erpc-worker/bot.WALLET",
        "keychain:any-service/x.wallet",
    ] {
        for rest in [String::new(), wallet(&op)] {
            let text = format!("{head}[secrets]\nWALLET = \"{source}\"\n{rest}");
            let found = problems(&text);
            assert_eq!(found.len(), 1, "{found:#?}");
            assert!(
                found[0].starts_with(&format!(
                    "secrets.WALLET: {source} is an entry filed as a trading key"
                )),
                "{found:#?}"
            );
            assert!(found[0].contains("named under [wallet]"), "{found:#?}");
        }
    }
    // What is not a key's entry is a setting as ever: a name that only
    // has `wallet` in it, and the same reference under two settings.
    let text = format!(
        "{head}[secrets]\n\
             WALLET = \"keystore:erpc-worker/bot.WALLET_LABEL\"\n\
             A_TOKEN = \"keychain:erpc-worker/bot.wallet-api\"\n\
             B_TOKEN = \"keychain:erpc-worker/bot.wallet-api\"\n\
             C_TOKEN = \"op://{VAULT}/{ITEM}/credential\"\n{}",
        wallet("keystore:erpc-worker/bot.wallet")
    );
    let m = Manifest::parse(&text).expect("valid");
    // The same question, asked of a reference that is not in the file.
    let reference = |raw: &str| SecretRef::parse(raw).expect(raw);
    assert!(
        m.key_as_setting(&reference("keystore:erpc-worker/bot.wallet"))
            .is_some_and(|why| why.contains("is wallet.source"))
    );
    assert!(
        m.key_as_setting(&reference("keychain:erpc-worker/bot.WALLET"))
            .is_some_and(|why| why.contains("filed as a trading key"))
    );
    assert_eq!(
        m.key_as_setting(&reference("keystore:erpc-worker/bot.API_TOKEN")),
        None
    );
    assert!(is_key_account("bot.wallet") && is_key_account("bot.WaLLeT"));
    assert!(!is_key_account("bot.wallet2") && !is_key_account("wallet"));
    assert!(!reference(&op).is_key_entry());
    // A machine's sealing key is never a setting either, in any case,
    // nor under another spelling a keychain files as the same entry.
    let in_op = format!("op://{VAULT}/{ITEM}/erpc-worker-seal");
    let in_op_cased = format!("op://{VAULT}/{ITEM}/ERPC-Worker-SEAL");
    for sealed in [
        "keystore:erpc-worker-seal/0123abcd.seal",
        "keychain:ERPC-Worker-Seal/0123abcd.seal",
        "keychain:seal.erpc-worker-seal/0123abcd",
        "keychain:SEAL.Erpc-Worker-Seal/0123abcd",
        in_op.as_str(),
        in_op_cased.as_str(),
    ] {
        let why = m.key_as_setting(&reference(sealed)).expect("refused");
        assert!(why.contains("sealing key"), "{sealed}: {why}");
    }
    assert!(!reference(&op).is_seal_entry());
    // The trading key's entry under the other spelling is a key too.
    assert!(reference("keychain:wallet.erpc-worker/bot").is_key_entry());
    assert!(reference("keychain:WALLET.erpc-worker/bot").is_key_entry());
    assert!(!reference("keychain:erpc-worker/bot.API_TOKEN").is_key_entry());
}

#[test]
fn a_wallet_filed_as_a_sealing_key_is_refused() {
    let text = "name = \"bot\"\nchain = \"solana\"\n[wallet]\nsource = \"keychain:seal.erpc-worker-seal/0123abcd\"\n";
    let e = Manifest::parse(text).expect_err("refused");
    assert!(e.to_string().contains("sealing key"), "{e}");
}

#[test]
fn every_problem_is_reported_at_once() {
    let text = r#"
name  = "Pump_Sniper"
chain = "solana"
template = "eth/pumpfun@1"
[run]
files  = ["../secret.json", "a", "a", "./b", "c//d", "e f"]
health = { http = "http://127.0.0.1:0/healthz" }
[vars]
PATH = "/tmp"
lower = "x"
[deploy]
keep_releases = 0
[env.Prod]
host = "root@203.0.113.10"
host_key = "AAAA"
[env.Prod.firewall]
ssh_allow = ["198.51.100.7", "198.51.100.7/32"]
"#;
    let found = problems(text);
    for needle in [
        "name `Pump_Sniper`",
        "template:",
        "`../secret.json`",
        "`a` is listed twice",
        "`./b`",
        "`c//d`",
        "`e f`",
        "run.health.http",
        "vars.PATH",
        "vars.lower",
        "keep_releases",
        "env.Prod:",
        "env.Prod.host",
        "env.Prod.host_key",
        "198.51.100.7/32 is listed twice",
    ] {
        assert!(
            found.iter().any(|p| p.contains(needle)),
            "missing {needle} in {found:#?}"
        );
    }
}

#[test]
fn an_app_port_is_opened_only_with_run_port_set() {
    let base = "name = \"bot\"\nchain = \"solana\"\n[env.default]\nhost = \"203.0.113.10\"\n\
                    [env.default.firewall]\nssh_allow = [\"198.51.100.7\"]\napp_allow = [\"198.51.100.0/24\"]\n";
    assert!(problems(base).iter().any(|p| p.contains("needs run.port")));
    let with_port = format!("{base}[run]\nport = 3000\n");
    let m = Manifest::parse(&with_port).expect("valid");
    // Listening on loopback, the opening reaches nobody: said.
    assert!(
        m.warnings().iter().any(|w| w.contains("API_BIND")),
        "{:?}",
        m.warnings()
    );
    let ssh = format!("{base}[run]\nport = 22\n");
    assert!(problems(&ssh).iter().any(|p| p.contains("run.port 22")));
}

#[test]
fn a_list_that_allows_every_address_is_a_problem_with_its_place() {
    for (list, everyone) in [
        ("ssh_allow", "0.0.0.0/0"),
        ("ssh_allow", "::/0"),
        ("app_allow", "0.0.0.0/0"),
        ("app_allow", "::/0"),
    ] {
        let text = format!(
            "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[env.prod]\n\
                 host = \"203.0.113.10\"\n[env.prod.firewall]\n{list} = [\"{everyone}\"]\n"
        );
        let found = problems(&text);
        let said = format!("env.prod.firewall.{list}: {everyone} allows every address");
        assert!(found.iter().any(|p| p.starts_with(&said)), "{found:#?}");
    }
}

/// An app on port 3000 with `[waf]` holding `waf`, deployed to one
/// server whose `app_allow` is `allow`.
fn behind_waf(waf: &str, allow: &str) -> String {
    format!(
        "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[waf]\n{waf}\n\
             [env.prod]\nhost = \"203.0.113.10\"\n\
             [env.prod.firewall]\nssh_allow = [\"198.51.100.7\"]\napp_allow = [{allow}]\n"
    )
}

#[test]
fn a_waf_needs_only_its_port_and_takes_the_defaults_for_the_rest() {
    use crate::server::NewConnections;
    use crate::waf::WafConfig;
    let m = Manifest::parse(&behind_waf("port = 8080", "")).expect("valid");
    let config = m.waf_config("prod").expect("a config");
    assert_eq!(
        config,
        WafConfig::default_for(
            "bot-prod",
            "0.0.0.0:8080".parse().expect("listen"),
            "127.0.0.1:3000".parse().expect("upstream"),
        )
    );
    assert_eq!(config.stats_path, "/run/erpc-waf-bot-prod/stats.json");
    // What the manifest makes is what the proxy takes.
    assert_eq!(config.validate(), Ok(()));
    let waf = m.waf.as_ref().expect("waf");
    assert_eq!(waf.new_connections(), Some(NewConnections::DEFAULT));
    // Behind a WAF the app is meant to listen on loopback: no warning.
    let open = Manifest::parse(&behind_waf("port = 8080", "\"198.51.100.0/24\"")).expect("ok");
    assert!(open.warnings().is_empty(), "{:?}", open.warnings());
    // Without the table there is no config.
    let plain = Manifest::parse("name = \"bot\"\nchain = \"solana\"\n").expect("valid");
    assert_eq!(plain.waf_config("prod"), None);
}

#[test]
fn the_wafs_config_follows_run_port_as_well_as_its_own_table() {
    // So a deploy after a change to `run.port` alone writes the WAF's
    // config, as one after a change to `[waf]` does: behind a note no
    // apply can remove, both fail (the hint of a port held there says so).
    let m = Manifest::parse(&behind_waf("port = 8080", "")).expect("valid");
    let moved = Manifest::parse(
        &behind_waf("port = 8080", "").replace("[run]\nport = 3000", "[run]\nport = 3001"),
    )
    .expect("valid");
    let (before, after) = (
        m.waf_config("prod").expect("a config"),
        moved.waf_config("prod").expect("a config"),
    );
    assert_eq!(before.upstream, "127.0.0.1:3000".parse().expect("upstream"));
    assert_eq!(after.upstream, "127.0.0.1:3001".parse().expect("upstream"));
    assert_ne!(before, after);
}

#[test]
fn every_waf_key_reaches_the_config_the_proxy_reads() {
    use crate::server::NewConnections;
    use crate::waf::{Ban, Rate};
    let waf = "port = 9000\nmethods = [\"GET\", \"HEAD\"]\nallow_paths = [\"/api/*\"]\n\
                   deny_paths = [\"/api/admin/*\"]\nmax_body_bytes = 4096\n\
                   max_header_bytes = 8192\nrate = { per_second = 5, burst = 9 }\n\
                   max_connections_per_address = 4\n\
                   ban = { after = 3, window_secs = 30, for_secs = 90 }\nblock_probes = false\n\
                   header_timeout_secs = 7\nbody_timeout_secs = 9\n\
                   upstream_timeout_secs = 11\nnew_connections = { per_second = 6, burst = 8 }";
    let m = Manifest::parse(&behind_waf(waf, "")).expect("valid");
    let config = m.waf_config("prod").expect("a config");
    assert_eq!(config.listen.to_string(), "0.0.0.0:9000");
    assert_eq!(config.upstream.to_string(), "127.0.0.1:3000");
    assert_eq!(config.methods, ["GET", "HEAD"]);
    assert_eq!(config.allow_paths, ["/api/*"]);
    assert_eq!(config.deny_paths, ["/api/admin/*"]);
    assert_eq!(
        (config.max_body_bytes, config.max_header_bytes),
        (4096, 8192)
    );
    assert_eq!(
        config.rate,
        Some(Rate {
            per_second: 5,
            burst: 9
        })
    );
    assert_eq!(config.max_connections_per_address, Some(4));
    assert_eq!(
        config.ban,
        Some(Ban {
            after: 3,
            window_secs: 30,
            for_secs: 90
        })
    );
    assert!(!config.block_probes);
    assert_eq!(
        (
            config.header_timeout_secs,
            config.body_timeout_secs,
            config.upstream_timeout_secs
        ),
        (7, 9, 11)
    );
    assert_eq!(config.validate(), Ok(()));
    assert_eq!(
        m.waf.as_ref().expect("waf").new_connections(),
        Some(NewConnections {
            per_second: 6,
            burst: 8
        })
    );
    // The file says the same again once written out.
    let text = toml::to_string(&m).expect("serialize");
    assert_eq!(Manifest::parse(&text).expect("reparse"), m);
}

#[test]
fn false_turns_a_protection_off_and_true_is_not_read() {
    let off = "port = 8080\nrate = false\nmax_connections_per_address = false\n\
                   ban = false\nnew_connections = false";
    let m = Manifest::parse(&behind_waf(off, "")).expect("valid");
    let config = m.waf_config("prod").expect("a config");
    assert_eq!(config.rate, None);
    assert_eq!(config.max_connections_per_address, None);
    assert_eq!(config.ban, None);
    assert_eq!(m.waf.as_ref().expect("waf").new_connections(), None);
    // Off stays off through the file, and is not mistaken for absent.
    let text = toml::to_string(&m).expect("serialize");
    assert!(text.contains("rate = false"), "{text}");
    assert_eq!(Manifest::parse(&text).expect("reparse"), m);
    for (waf, says) in [
        ("port = 8080\nrate = true", "leave the key out"),
        ("port = 8080\nban = true", "leave the key out"),
        ("port = 8080\nmax_connections_per_address = true", "leave"),
        ("port = 8080\nnew_connections = true", "leave the key out"),
        ("port = 8080\nrate = \"fast\"", "`false` to turn it off"),
        ("port = 8080\nrate = { per_sec = 5, burst = 9 }", "per_sec"),
        ("port = 8080\nban = { after = 3 }", "window_secs"),
        ("port = 8080\nmax_connections_per_address = -1", "u32"),
        ("port = 8080\ntls = true", "tls"),
        ("methods = [\"GET\"]", "port"),
    ] {
        let Err(ManifestError::Syntax(message)) = Manifest::parse(&behind_waf(waf, "")) else {
            panic!("{waf} was read");
        };
        assert!(message.contains(says), "{waf}: {message}");
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table of keys")]
fn each_thing_wrong_with_a_waf_names_its_key() {
    for (waf, says) in [
        ("port = 80", "waf.port 80 is below 1024"),
        ("port = 3000", "waf.port 3000 is run.port too"),
        ("port = 8080\nmethods = [\"get\"]", "waf.methods: `get`"),
        ("port = 8080\nmethods = []", "waf.methods lists 1 to 16"),
        (
            "port = 8080\nmethods = [\"CONNECT\"]",
            "waf.methods: CONNECT",
        ),
        (
            "port = 8080\nallow_paths = [\"api\"]",
            "waf.allow_paths: `api`",
        ),
        (
            "port = 8080\ndeny_paths = [\"/a/*/b\"]",
            "waf.deny_paths: `/a/*/b`",
        ),
        (
            "port = 8080\nmax_body_bytes = 67108865",
            "waf.max_body_bytes is 67108865; it is 0 to 67108864",
        ),
        (
            "port = 8080\nmax_header_bytes = 10",
            "waf.max_header_bytes is 10; it is 1024 to 65536",
        ),
        (
            "port = 8080\nrate = { per_second = 0, burst = 5 }",
            "waf.rate.per_second is 0",
        ),
        (
            "port = 8080\nrate = { per_second = 9, burst = 5 }",
            "waf.rate.burst is 5; it is 9 to 100000",
        ),
        (
            "port = 8080\nmax_connections_per_address = 0",
            "waf.max_connections_per_address is 0",
        ),
        (
            "port = 8080\nban = { after = 0, window_secs = 60, for_secs = 600 }",
            "waf.ban.after is 0",
        ),
        (
            "port = 8080\nban = { after = 5, window_secs = 0, for_secs = 600 }",
            "waf.ban.window_secs is 0",
        ),
        (
            "port = 8080\nban = { after = 5, window_secs = 60, for_secs = 2592001 }",
            "waf.ban.for_secs is 2592001",
        ),
        (
            "port = 8080\nheader_timeout_secs = 0",
            "waf.header_timeout_secs is 0",
        ),
        (
            "port = 8080\nbody_timeout_secs = 0",
            "waf.body_timeout_secs is 0; it is 1 to 600",
        ),
        (
            "port = 8080\nupstream_timeout_secs = 601",
            "waf.upstream_timeout_secs is 601",
        ),
        (
            "port = 8080\nnew_connections = { per_second = 0, burst = 5 }",
            "waf.new_connections.per_second is 0",
        ),
        (
            "port = 8080\nnew_connections = { per_second = 5, burst = 100001 }",
            "waf.new_connections.burst is 100001",
        ),
    ] {
        let found = problems(&behind_waf(waf, ""));
        assert_eq!(found.len(), 1, "{waf}: {found:#?}");
        assert!(found[0].starts_with(says), "{waf}: {found:#?}");
    }
    // All of them at once, as the rest of the file is reported.
    let found = problems(&behind_waf(
        "port = 80\nmethods = [\"get\"]\nmax_header_bytes = 10\nrate = { per_second = 0, burst = 0 }",
        "",
    ));
    assert_eq!(found.len(), 4, "{found:#?}");
    // The app's own port has to be there, and neither SSH's nor the
    // health check's is the WAF's.
    let no_port = "name = \"bot\"\nchain = \"solana\"\n[waf]\nport = 8080\n";
    assert!(
        problems(no_port)
            .iter()
            .any(|p| p.starts_with("waf needs run.port")),
        "{:?}",
        problems(no_port)
    );
    let ssh = "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[waf]\nport = 2222\n\
                   [env.prod]\nhost = \"203.0.113.10\"\nssh_port = 2222\n";
    assert!(
        problems(ssh)
            .iter()
            .any(|p| p == "waf.port 2222 is SSH's port")
    );
    let probed = "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n\
                      health = { http = \"http://127.0.0.1:8080/healthz\" }\n[waf]\nport = 8080\n";
    assert!(
        problems(probed)
            .iter()
            .any(|p| p.starts_with("waf.port 8080 is the port run.health.http asks")),
        "{:?}",
        problems(probed)
    );
}

#[test]
fn everyone_may_reach_a_wafs_port_and_nothing_else() {
    let everyone = "\"0.0.0.0/0\", \"::/0\"";
    let m = Manifest::parse(&behind_waf("port = 8080", everyone)).expect("valid");
    let allow = &m.env["prod"].firewall.app_allow;
    assert!(allow.iter().all(crate::net::Cidr::is_everyone) && allow.len() == 2);
    // Not the app's own port, with or without the WAF's table...
    let direct = behind_waf("port = 8080", everyone).replace("[waf]\nport = 8080\n", "");
    let found = problems(&direct);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found.iter().all(|p| {
            p.starts_with("env.prod.firewall.app_allow: ") && p.contains("behind a WAF")
        })
    );
    // ...and never SSH.
    let ssh = behind_waf("port = 8080", "").replace("\"198.51.100.7\"", "\"0.0.0.0/0\"");
    let found = problems(&ssh);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with("env.prod.firewall.ssh_allow: 0.0.0.0/0 allows every"));
}

#[test]
fn a_name_in_both_vars_and_secrets_is_refused() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[vars]\nX_TOKEN = \"a\"\n[secrets]\nX_TOKEN = \"op://{VAULT}/{ITEM}/f\"\n"
    );
    assert!(problems(&text).iter().any(|p| p.contains("both")));
}

#[test]
fn a_data_line_sets_its_endpoint_setting() {
    // Built, not written out: the endpoint gate reads literals.
    let endpoint = ["https", "edge.erpc.global"].join("://");
    let line = format!(
        "lines = [{{ kind = \"grpc\", id = \"7\", endpoint = \"{endpoint}\", hourly = true }}]\n"
    );
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [\"GRPC_ENDPOINT\"]\n\
             [env.default]\nhost = \"203.0.113.10\"\n{line}"
    );
    let m = Manifest::parse(&text).expect("valid");
    assert_eq!(
        m.missing()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["GRPC_ENDPOINT"]
    );
    assert!(m.missing_besides(&["GRPC_ENDPOINT"]).is_empty());
    // Every environment has the line, so nothing is said to be missing.
    assert!(
        !m.warnings().iter().any(|w| w.contains("GRPC_ENDPOINT")),
        "{:?}",
        m.warnings()
    );
    let env = &m.env["default"];
    let launch = crate::server::Launch::for_app(&m, env).expect("launch");
    assert_eq!(launch.vars["GRPC_ENDPOINT"], endpoint);
    let in_secrets = format!("{text}[secrets]\nGRPC_ENDPOINT = \"op://{VAULT}/{ITEM}/f\"\n");
    assert!(
        problems(&in_secrets)
            .iter()
            .any(|p| p.contains("also in [secrets]"))
    );
}

#[test]
fn a_start_on_record_round_trips_and_is_checked_like_the_rest() {
    use super::{Start, StartOf};
    let key = "0a".repeat(16);
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[env.default.starting]\n\
             server = {{ key = \"{key}\", family = \"vps\", product = \"prod_Vps1\", region = \"amsterdam\" }}\n\
             grpc = {{ key = \"{key}\", family = \"grpc\", product = \"prod_Grpc1\", ip = \"203.0.113.10\" }}\n"
    );
    let m = Manifest::parse(&text).expect("valid");
    let starting = &m.env["default"].starting;
    assert_eq!(
        starting.keys().copied().collect::<Vec<_>>(),
        [StartOf::Server, StartOf::Grpc]
    );
    let server = &starting[&StartOf::Server];
    assert_eq!(
        server,
        &Start {
            key: key.clone(),
            family: "vps".to_owned(),
            product: "prod_Vps1".to_owned(),
            region: Some("amsterdam".to_owned()),
            ip: None,
        }
    );
    let again = toml::to_string(&m).expect("serialize");
    assert_eq!(Manifest::parse(&again).expect("reparse"), m);
    // The same purchase is the same family, plan, region and address,
    // whatever the key.
    let other_key = Start {
        key: "f".repeat(32),
        ..server.clone()
    };
    assert!(server.same_purchase(&other_key));
    for other in [
        Start {
            product: "prod_Vps2".to_owned(),
            ..server.clone()
        },
        Start {
            region: Some("tokyo".to_owned()),
            ..server.clone()
        },
        Start {
            family: "baremetal".to_owned(),
            ..server.clone()
        },
        Start {
            ip: Some("203.0.113.10".to_owned()),
            ..server.clone()
        },
    ] {
        assert!(!server.same_purchase(&other), "{other:?}");
    }
    // What is being started is one of four things.
    let unknown = text.replace("grpc = {", "storage = {");
    assert!(matches!(
        Manifest::parse(&unknown),
        Err(ManifestError::Syntax(_))
    ));
    // Each field is checked.
    let upper = key.to_uppercase();
    for (from, to) in [
        (key.as_str(), "0a0a"),
        (key.as_str(), upper.as_str()),
        ("family = \"vps\"", "family = \"V P S\""),
        ("prod_Vps1", "prod Vps1"),
        ("amsterdam", "Amster dam"),
        ("203.0.113.10", "203.0.113.999"),
    ] {
        let found = problems(&text.replacen(from, to, 1));
        assert!(
            found.iter().any(|p| p.starts_with("env.default.starting.")),
            "{from} -> {to}: {found:?}"
        );
    }
    // An inventory environment keeps them in its item, with the rest.
    let both = format!(
        "name = \"bot\"\nchain = \"solana\"\n[env.default]\ninventory = {{ vault = \"{VAULT}\" }}\n\
             [env.default.starting]\nserver = {{ key = \"{key}\", family = \"vps\", product = \"prod_Vps1\" }}\n"
    );
    assert!(
        problems(&both)
            .iter()
            .any(|p| p.contains("starting must not also be written here")),
        "{:?}",
        problems(&both)
    );
}

#[test]
fn each_kind_of_line_has_its_own_endpoint_shape() {
    // Built, not written out: the endpoint gate reads literals.
    let url = |scheme: &str, rest: &str| [scheme, rest].join("://");
    assert!(LineKind::Grpc.endpoint_ok(&url("https", "edge.erpc.global")));
    assert!(!LineKind::Grpc.endpoint_ok(&url("http", "203.0.113.5:8899")));
    assert!(LineKind::Unlimited.endpoint_ok(&url("http", "203.0.113.5:8899")));
    assert!(LineKind::Unlimited.endpoint_ok(&url("http", "203.0.113.5:8899/")));
    assert!(!LineKind::Unlimited.endpoint_ok(&url("http", "203.0.113.5")));
    assert!(!LineKind::Unlimited.endpoint_ok(&url("http", "203.0.113.5:0")));
    assert!(!LineKind::Unlimited.endpoint_ok(&url("https", "edge.erpc.global")));
    assert_eq!(LineKind::Unlimited.setting(), "SOLANA_SEND_RPC_ENDPOINT");
    // A UDP Forwarding line's endpoint is the address the app binds.
    assert!(LineKind::Udp.endpoint_ok("0.0.0.0:10001"));
    assert!(LineKind::Udp.endpoint_ok("203.0.113.10:10001"));
    for bad in ["0.0.0.0:0", "0.0.0.0", "[::]:10001", "10001", ""] {
        assert!(!LineKind::Udp.endpoint_ok(bad), "{bad}");
    }
    assert!(!LineKind::Udp.endpoint_ok(&url("http", "203.0.113.5:8899")));
    assert!(!LineKind::Grpc.endpoint_ok("0.0.0.0:10001"));
    assert_eq!(LineKind::Udp.setting(), "SHREDS_UDP_BIND");
    assert_eq!(LineKind::Udp.label(), "UDP Forwarding");
    // `ALL` is the order lines are kept in.
    assert!(LineKind::ALL.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn a_udp_line_round_trips_with_its_sources_and_sets_the_bind() {
    let line = "lines = [{ kind = \"udp\", id = \"9\", endpoint = \"0.0.0.0:10001\", \
                    hourly = true, sources = [\"198.51.100.20\", \"198.51.100.21\"] }]\n";
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [\"SHREDS_UDP_BIND\"]\n\
             [env.default]\nhost = \"203.0.113.10\"\n{line}"
    );
    let m = Manifest::parse(&text).expect("valid");
    let env = &m.env["default"];
    assert_eq!(
        env.lines[0].sources,
        [
            Ipv4Addr::new(198, 51, 100, 20),
            Ipv4Addr::new(198, 51, 100, 21)
        ]
    );
    // The app binds the address, so the endpoint is given as it is.
    assert_eq!(
        env.line_vars().collect::<Vec<_>>(),
        [("SHREDS_UDP_BIND", "0.0.0.0:10001")]
    );
    assert!(
        !m.warnings().iter().any(|w| w.contains("SHREDS_UDP_BIND")),
        "{:?}",
        m.warnings()
    );
    let written = toml::to_string(&m).expect("serialize");
    assert!(written.contains("sources = ["), "{written}");
    assert_eq!(Manifest::parse(&written).expect("reparse"), m);
    // Only a UDP Forwarding line has sources, and each is listed once.
    let found = problems(&text.replace("kind = \"udp\"", "kind = \"grpc\""));
    for needle in [
        "only a UDP Forwarding line has sources",
        "0.0.0.0:<port> for udp",
    ] {
        assert!(
            found.iter().any(|p| p.contains(needle)),
            "missing {needle} in {found:#?}"
        );
    }
    let twice = problems(&text.replace("198.51.100.21", "198.51.100.20"));
    assert!(
        twice
            .iter()
            .any(|p| p.contains("198.51.100.20 is listed twice")),
        "{twice:#?}"
    );
    // Pending, it sets nothing: the endpoint and sources come later.
    let pending = text.replace(
            "endpoint = \"0.0.0.0:10001\", hourly = true, sources = [\"198.51.100.20\", \"198.51.100.21\"]",
            "endpoint = \"\", hourly = true",
        );
    let m = Manifest::parse(&pending).expect("valid");
    assert!(m.env["default"].lines[0].is_pending());
    assert_eq!(m.env["default"].line_vars().count(), 0);
}

#[test]
fn plain_settings_that_look_secret_are_warned_about() {
    let text = r#"
name  = "bot"
chain = "solana"
[vars]
API_TOKEN = "x"
SOLANA_RPC_ENDPOINT = "rpc-host/?api-key=abc"
[wallet]
source = "keychain:erpc-worker/bot"
[env.default]
host = "203.0.113.10"
"#;
    let m = Manifest::parse(text).expect("valid");
    let warnings = m.warnings();
    assert_eq!(warnings.len(), 3, "{warnings:#?}");
    // The value that carries a key is told apart, for `check` to say
    // in the language of the run; the name that looks secret is not
    // told twice.
    assert_eq!(
        m.credentials_in_vars(),
        [("SOLANA_RPC_ENDPOINT", Credential::Parameter)]
    );
}

/// A credential's shape, joined from parts so that no file holds one
/// whole: the gates that look for real ones read this file too.
fn joined(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn a_value_that_carries_a_credential_is_told_by_its_shape() {
    use super::{Credential as C, credential_in};
    let jwt = joined(&[
        "eyJ",
        "hbGciOiJIUzI1NiJ9",
        ".",
        "eyJ",
        "zdWIiOiIxIn0",
        ".",
        "c2ln",
    ]);
    let aws = joined(&["AKIA", "ABCDEFGHIJKLMNOP"]);
    let pem = joined(&["-----BEGIN", " OPENSSH ", "PRIVATE KEY", "-----"]);
    let hook = joined(&["https", "://", "hooks.slack.com", "/services/", "T0/B0/x"]);
    for (value, kind) in [
        // A user, a password or a token before the host of a URL.
        (
            joined(&["https", "://user:hunter2", "@", "rpc-host/"]),
            C::UrlUserinfo,
        ),
        (
            joined(&["postgres", "://admin:pw", "@", "db/app"]),
            C::UrlUserinfo,
        ),
        (
            joined(&["redis", "://tok3n", "@", "cache:6379"]),
            C::UrlUserinfo,
        ),
        (pem, C::PrivateKey),
        // What an Authorization header carries, in any case.
        (joined(&["Bearer ", "abcDEF123456"]), C::Authorization),
        (joined(&["basic ", "dXNlcjpwYXNz"]), C::Authorization),
        (format!("Bearer {jwt}"), C::Authorization),
        (jwt, C::Jwt),
        // Tokens by the shape their service gives them.
        (joined(&["sk_", "live_", "abc123"]), C::Token),
        (joined(&["sk_", "test_", "abc123"]), C::Token),
        (joined(&["rk_", "live_", "abc123"]), C::Token),
        (aws.clone(), C::Token),
        (aws.replace("AKIA", "ASIA"), C::Token),
        (joined(&["ghp", "_", "abc123"]), C::Token),
        (joined(&["gho", "_", "abc123"]), C::Token),
        (joined(&["ghu", "_", "abc123"]), C::Token),
        (joined(&["ghs", "_", "abc123"]), C::Token),
        (joined(&["github", "_pat_", "abc123"]), C::Token),
        (joined(&["xox", "b-", "123-abc"]), C::Token),
        (joined(&["xox", "p-", "123-abc"]), C::Token),
        (hook, C::Token),
        // A parameter named as a key, in a query and out of one.
        ("rpc-host/?api-key=abc".to_owned(), C::Parameter),
        ("rpc-host/?a=1&API_KEY=abc".to_owned(), C::Parameter),
        ("rpc-host/?apikey=abc".to_owned(), C::Parameter),
        ("rpc-host/?key=abc".to_owned(), C::Parameter),
        ("rpc-host/?token=abc".to_owned(), C::Parameter),
        ("rpc-host/?access_token=abc".to_owned(), C::Parameter),
        ("rpc-host/?x-token=abc".to_owned(), C::Parameter),
        ("rpc-host/?secret=abc".to_owned(), C::Parameter),
        ("rpc-host/?Password=abc".to_owned(), C::Parameter),
        ("rpc-host/?X-Amz-Signature=abc".to_owned(), C::Parameter),
        ("host=db user=app password=hunter2".to_owned(), C::Parameter),
        (joined(&["token=", "0123456789abcdef"]), C::Parameter),
        (
            "Server=db;User Id=app;Pwd=hunter2x9".to_owned(),
            C::Parameter,
        ),
        ("rpc-host/?accessToken=abc".to_owned(), C::Parameter),
        ("rpc-host/?x-api-key=abc".to_owned(), C::Parameter),
        (
            joined(&["aws_secret_access_key=", "0123456789abcdef"]),
            C::Parameter,
        ),
    ] {
        assert_eq!(credential_in(&value), Some(kind), "{value}");
    }
}

/// The shapes the first list did not have: a token alone before a
/// host that is a number, the keys of the chain itself, a key in a
/// URL's path, and more services' tokens. Each is made here, so that
/// no file holds one.
#[test]
fn a_wallets_key_a_key_in_a_path_and_more_tokens_are_told_too() {
    use super::{Credential as C, credential_in};
    let numbers = |n: usize| format!("[{}]", vec!["7"; n].join(", "));
    let words = |n: usize| vec!["abandon"; n].join(" ");
    let token = |n: usize| "a1B2".repeat(n);
    for (value, kind) in [
        (
            joined(&["redis", "://8675309", "@", "cache:6379"]),
            C::UrlUserinfo,
        ),
        // A secret key in base58: 64 bytes are 86 to 88 characters.
        ("Ab3".repeat(29), C::WalletKey),
        (format!("key {} here", "2".repeat(88)), C::WalletKey),
        ("z".repeat(86), C::WalletKey),
        // A keypair file's content, and a recovery phrase's shape.
        (numbers(64), C::WalletKey),
        (words(12), C::Phrase),
        (words(24), C::Phrase),
        // A key in a URL's path.
        (
            format!("{}rpc-host/v2/{}", joined(&["https", "://"]), token(8)),
            C::UrlPath,
        ),
        (
            format!("{}rpc-host/{}/", joined(&["wss", "://"]), "0a".repeat(20)),
            C::UrlPath,
        ),
        // Tokens of more services, and a bot's.
        (joined(&["sk", "-", &token(5)]), C::Token),
        (joined(&["sk", "-proj-", &token(5)]), C::Token),
        (joined(&["glpat", "-", &token(5)]), C::Token),
        (joined(&["AI", "za", &token(8)]), C::Token),
        (joined(&["123456789", ":", &token(9)]), C::Token),
        (
            format!("{}discord.com/api/webhooks/1/x", joined(&["https", "://"])),
            C::Token,
        ),
    ] {
        assert_eq!(credential_in(&value), Some(kind), "{value}");
    }
}

/// What the third review found passing that an earlier commit held,
/// and what the guide said was told and was not: a key as the user
/// before an empty password, a long run of letters before a host, a
/// name that ends as a credential's does, and a key in the path of a
/// URL that stands in a list.
#[test]
fn a_name_that_ends_as_a_credentials_does_and_a_key_in_a_list_of_urls_are_told() {
    use super::{Credential as C, credential_in};
    let hex = "0a1b".repeat(10);
    let scheme = joined(&["https", "://"]);
    for value in [
        format!("{scheme}{hex}:@api-host/v1"),
        format!(
            "{scheme}{}@git-host/acme/bot.git",
            "MadeUpOfLettersOnly".repeat(2)
        ),
    ] {
        assert_eq!(credential_in(&value), Some(C::UrlUserinfo), "{value}");
    }
    for name in [
        "dbPassword",
        "sslpassword",
        "trustStorePassword",
        "proxyPassword",
        "appSecret",
        "consumerSecret",
        "jwtSecret",
        "webhookSecret",
        "hmacSignature",
        "botToken",
        "userToken",
        "jwtToken",
        "oauthToken",
        "oauth2Token",
        "service_key",
        "rpc_key",
        "wallet_key",
        "ssh_key",
        "hmac_key",
        "server_key",
        "write_key",
        "account_key",
        "subscription-key",
        "serviceKey",
        "secretkey",
        "myapikey",
    ] {
        let query = format!("stream-host/ws?mode=fast&{name}=abc");
        assert_eq!(credential_in(&query), Some(C::Parameter), "{query}");
        let pair = format!("Server=db;User Id=bot;{name}=hunter2x9");
        assert_eq!(credential_in(&pair), Some(C::Parameter), "{pair}");
    }
    for value in [
        format!("{scheme}rpc-host/v2/{hex},{scheme}api-host"),
        format!("[\"{scheme}rpc-host/v2/{hex}\"]"),
        format!("{scheme}rpc-host/v2/{hex};{scheme}api-host"),
        format!("({scheme}rpc-host/v2/{hex})"),
        format!("{scheme}rpc-host/keys/{hex}.json"),
    ] {
        assert_eq!(credential_in(&value), Some(C::UrlPath), "{value}");
    }
}

/// What the fourth review found copied: a password that holds a `/`, a
/// `?` or a `#` as it is, a name whose word before `key` is an
/// acronym, a name with a capital inside its ending, a key after a `/`
/// that is in no URL, and a key in a path that has a comma before it.
#[test]
fn a_password_with_a_slash_an_acronym_before_key_and_a_capital_in_an_ending_are_told() {
    use super::{Credential as C, credential_in};
    let scheme = joined(&["postgres", "://"]);
    for (case_idx, sample) in ["Zk3v#9Qm2Xw7", "Zk3v/9Qm2Xw7", "Zk3v?9Qm2Xw7", "a/b?c#d"]
        .into_iter()
        .enumerate()
    {
        let value = format!("{scheme}app:{sample}@db-host:5432/app");
        assert_eq!(
            credential_in(&value),
            Some(C::UrlUserinfo),
            "case {case_idx}"
        );
    }
    for name in [
        "RPCKey",
        "AWSKey",
        "SASKey",
        "APIKey",
        "IDToken",
        "passWord",
        "PassWord",
        "passWd",
        "userPassWord",
        "dbpasswd",
        "clientSecret",
    ] {
        let query = format!("stream-host/ws?mode=fast&{name}=abc");
        assert_eq!(credential_in(&query), Some(C::Parameter), "{query}");
        let pair = format!("Server=db;User Id=bot;{name}=hunter2x9");
        assert_eq!(credential_in(&pair), Some(C::Parameter), "{pair}");
    }
    let key = "Ab3".repeat(29);
    for value in [format!("keys/{key}"), format!("./{key}"), format!("/{key}")] {
        assert_eq!(credential_in(&value), Some(C::WalletKey), "{value}");
    }
    let value = format!(
        "{}host/a,b/{}",
        joined(&["https", "://"]),
        "0a1b".repeat(10)
    );
    assert_eq!(credential_in(&value), Some(C::UrlPath), "{value}");
}

/// Each number the reading goes by, with a value on each side of it.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of edges")]
fn each_edge_of_the_reading_is_held_on_both_sides() {
    use super::{Credential as C, credential_in};
    let scheme = joined(&["https", "://"]);
    // `n` base58 characters with a letter and a digit among them.
    let base58 = |n: usize| "Ab3".repeat(n / 3 + 1)[..n].to_owned();
    let told = |value: String| credential_in(&value);

    // A user's name before a host: under 16 letters.
    assert_eq!(told(format!("{scheme}{}@host/x", "a".repeat(15))), None);
    assert_eq!(
        told(format!("{scheme}{}@host/x", "a".repeat(16))),
        Some(C::UrlUserinfo)
    );
    // An `@` after a host and its port is no password's end; after
    // something that is no port, it is.
    assert_eq!(told(format!("{scheme}host:8080/a@b")), None);
    assert_eq!(told(format!("{scheme}host:65535/a@b")), None);
    assert_eq!(
        told(format!("{scheme}host:8080x/a@b")),
        Some(C::UrlUserinfo)
    );
    assert_eq!(told(format!("{scheme}[::1]:8080/a@b")), None);

    // A part of a path: 32 characters and more.
    let part = |n: usize| "a1".repeat(n / 2 + 1)[..n].to_owned();
    assert_eq!(told(format!("{scheme}host/v2/{}", part(31))), None);
    assert_eq!(
        told(format!("{scheme}host/v2/{}", part(32))),
        Some(C::UrlPath)
    );
    // It needs a letter and a digit.
    assert_eq!(told(format!("{scheme}host/v2/{}", "a".repeat(40))), None);
    assert_eq!(told(format!("{scheme}host/v2/{}", "1".repeat(40))), None);
    // An address is 43 or 44 base58 characters, a signature 86 to 88:
    // left alone in a path, and only at those lengths.
    for (n, kind) in [
        (42, Some(C::UrlPath)),
        (43, None),
        (44, None),
        (45, Some(C::UrlPath)),
        (85, Some(C::UrlPath)),
        (86, None),
        (87, None),
        (88, None),
        (89, Some(C::UrlPath)),
    ] {
        assert_eq!(told(format!("{scheme}host/x/{}", base58(n))), kind, "{n}");
    }
    // Not in base58 (a `0`), the same lengths are a key's.
    for n in [43, 44, 86, 88] {
        let part = format!("0{}", base58(n - 1));
        assert_eq!(
            told(format!("{scheme}host/x/{part}")),
            Some(C::UrlPath),
            "{n}"
        );
    }
    // Hexadecimal after `0x` is left alone; anything else after it is
    // not.
    for digits in [40, 64] {
        assert_eq!(
            told(format!("{scheme}host/x/0x{}", "0a".repeat(digits / 2))),
            None
        );
        assert_eq!(
            told(format!("{scheme}host/x/0x{}g", "0a".repeat(digits / 2))),
            Some(C::UrlPath)
        );
    }
    // What ends a part: each of these after a key leaves the key.
    for end in [",", ";", "\"", "'", ")", "]", "}", ">", "|", ".json", "/"] {
        assert_eq!(
            told(format!("{scheme}host/v2/{}{end}rest", part(40))),
            Some(C::UrlPath),
            "{end}"
        );
    }
    // And what does not: the part is then longer, and no key's shape.
    assert_eq!(told(format!("{scheme}host/v2/{}~rest", part(40))), None);

    // A wallet's key alone: 86 to 88 base58 characters.
    for (n, kind) in [
        (85, None),
        (86, Some(C::WalletKey)),
        (87, Some(C::WalletKey)),
        (88, Some(C::WalletKey)),
        (89, None),
    ] {
        assert_eq!(told(base58(n)), kind, "{n}");
    }
    // A keypair's numbers: 64 of them, each up to 255.
    let numbers = |n: usize, each: &str| format!("[{}]", vec![each; n].join(","));
    assert_eq!(told(numbers(63, "255")), None);
    assert_eq!(told(numbers(64, "255")), Some(C::WalletKey));
    assert_eq!(told(numbers(64, "256")), None);
    assert_eq!(told(numbers(65, "255")), None);

    // A phrase: 12, 15, 18, 21 or 24 words of 3 to 8 letters.
    for count in 11..=25 {
        let phrase = vec!["abandon"; count].join(" ");
        let kind = matches!(count, 12 | 15 | 18 | 21 | 24).then_some(C::Phrase);
        assert_eq!(told(phrase), kind, "{count}");
    }
    for (word, kind) in [
        ("ab", None),
        ("abc", Some(C::Phrase)),
        ("abcdefgh", Some(C::Phrase)),
        ("abcdefghi", None),
        ("Abandon", None),
        ("aband0n", None),
    ] {
        assert_eq!(told([word; 12].join(" ")), kind, "{word}");
    }
}

/// What the fifth review found: a space that is two or three bytes
/// wide, before a URL whose path ends in a key's shape, was stepped
/// over as if it were one byte, and the reading panicked.
#[test]
fn a_wide_space_before_a_signature_in_a_path_is_read_like_any_space() {
    use super::{Credential as C, credential_in};
    let scheme = joined(&["https", "://"]);
    let signature = "Ab3".repeat(29);
    for space in [" ", "\u{a0}", "\u{2028}", "\u{3000}", "\t"] {
        // In an explorer's address: a transaction, left alone.
        let noted = format!("最後の取引{space}{scheme}explorer/tx/{signature}");
        assert_eq!(credential_in(&noted), None, "{noted}");
        // After the space, in no URL: a key.
        let bare = format!("{scheme}explorer/tx{space}keys/{signature}");
        assert_eq!(credential_in(&bare), Some(C::WalletKey), "{bare}");
    }
    // Only the entry the run stands in counts: a URL earlier in a
    // list does not make a later path an explorer's.
    for end in [",", ";", " ", "\""] {
        let listed = format!("{scheme}explorer/x{end}keys/{signature}");
        assert_eq!(credential_in(&listed), Some(C::WalletKey), "{listed}");
    }
    // And only right after a `/`: elsewhere in a URL it is a key.
    let given = format!("{scheme}explorer/tx?sig={signature}");
    assert_eq!(credential_in(&given), Some(C::WalletKey), "{given}");
}

/// The reading meets whatever text an example file holds. This runs it
/// over text made from the pieces it parts at, with characters of
/// every width among them, and asks only that it answers.
#[test]
fn the_reading_answers_for_any_text() {
    use super::{credential_in, param_scan::names_credential};
    // Among them İ and ẞ, whose lowercase is not as long as they are:
    // an index taken in lowered text would not fit the text itself.
    let pieces: [&str; 48] = [
        "\u{130}", "\u{1e9e}", "{", "}", "://", "/", "?", "#", "@", ":", "=", "&", ",", ";", " ",
        "\u{a0}", "\u{2028}", "\u{3000}", "é", "日本", "🔑", "eyJ", ".", "-", "_", "[", "]", "0x",
        "Bearer ", "Basic ", "sk-", "AKIA", "glpat-", "AIza", "password", "token", "Key", "host",
        "8080", "12345678", "\n", "\t", "\"", "'", "a1B2", "7", ")", "|",
    ];
    let runs = ["Ab3".repeat(14), "Ab3".repeat(29), "0a".repeat(20)];
    // A small generator of its own: the same text on every run.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % 1_000_003).expect("small") % below
    };
    for _ in 0..40_000 {
        let mut text = String::new();
        for _ in 0..=next(24) {
            match next(pieces.len() + runs.len()) {
                piece if piece < pieces.len() => text.push_str(pieces[piece]),
                run => text.push_str(&runs[run - pieces.len()]),
            }
        }
        // Answered, whatever the answer.
        let _ = credential_in(&text);
        let _ = names_credential(&text);
    }
}

/// The fifth review's other cases: a password that is a plain word, a
/// list of addresses with ports, and names the last change stopped
/// holding (a separator or a number after the ending, capitals where
/// no word starts).
#[test]
fn a_plain_password_a_list_of_hosts_and_names_with_odd_capitals_are_read_right() {
    use super::{Credential as C, credential_in};
    // A password's value is one whatever it looks like.
    for pair in [
        "password=swordfish",
        "Password=20240131",
        "Pwd=correcthorse",
        "dbPassWord=a",
    ] {
        let value = format!("Server=db;User Id=bot;{pair}");
        assert_eq!(credential_in(&value), Some(C::Parameter), "{value}");
    }
    // A key's or a token's, outside a query, is one when it is more
    // than a plain word or number: 16 characters, or mixed.
    for (given, kind) in [
        ("letmein".to_owned(), None),
        ("a".repeat(15), None),
        ("a".repeat(16), Some(C::Parameter)),
        ("1".repeat(15), None),
        ("1".repeat(16), Some(C::Parameter)),
        ("letme1n".to_owned(), Some(C::Parameter)),
    ] {
        for name in ["accessToken", "api_key", "client_secret"] {
            let value = format!("Server=db;{name}={given}");
            assert_eq!(credential_in(&value), kind, "{value}");
        }
    }
    // A list of addresses, each with its port, has no password in it.
    for value in [
        joined(&["amqp", "://mq1:5672,", "amqp", "://guest", "@", "mq2:5672"]),
        joined(&["http", "://n1:8899,", "http", "://n2/", "@", "scope/pkg"]),
        joined(&["http", "://n1:8899;", "http", "://n2/", "@", "scope"]),
    ] {
        assert_eq!(credential_in(&value), None, "{value}");
    }
    // A port is at most five digits; a password may hold a comma.
    let scheme = joined(&["postgres", "://"]);
    for (authority, kind) in [
        ("host:65535/a@b", None),
        ("host:123456/a@b", Some(C::UrlUserinfo)),
        ("app:a,b/c@db/app", Some(C::UrlUserinfo)),
        ("-app@db", Some(C::UrlUserinfo)),
        ("_app@db", Some(C::UrlUserinfo)),
        (".app@db", Some(C::UrlUserinfo)),
    ] {
        let value = format!("{scheme}{authority}");
        assert_eq!(credential_in(&value), kind, "{value}");
    }
    // Names: what follows the last word is not part of it, and
    // capitals that start no word do not hide one.
    for name in [
        "client_secret_",
        "pwd-",
        "password.",
        "password2",
        "api_key_1",
        "apiKey2",
        "TOken",
        "TOKen",
        "TOKEn",
        "KEy",
        "x_TOKen",
        "api_KEy",
        "SECRETkey",
        "ACCESSkey",
        "PASSkey",
        "s3Key",
    ] {
        let query = format!("stream-host/ws?mode=fast&{name}=abc");
        assert_eq!(credential_in(&query), Some(C::Parameter), "{query}");
    }
    // The words that are no credential stay so, read any of the ways.
    for name in ["myInputToken", "sort_key2", "inputtoken", "my_input_token"] {
        let query = format!("stream-host/ws?mode=fast&{name}=abc");
        assert_eq!(credential_in(&query), None, "{query}");
    }
}

/// What the sixth review found copied: a password given in quotes or
/// with spaces about its `=`, as database clients write it, and names
/// with capitals that start no word after an owner.
#[test]
fn a_quoted_password_and_capitals_after_an_owner_are_told() {
    use super::{Credential as C, credential_in};
    for value in [
        "host=db user=app password='Tr0ub4dor9xZ' sslmode=require",
        "username=\"app\" password=\"Tr0ub4dor9xZ\";",
        "Server=db;Password=\"Tr0ub4dor9;xZ\";",
        "Server=db;Password = Tr0ub4dor9xZ;",
        "Server=db;Password\t=\t'swordfish'",
        "Server=db;Pwd={Tr0ub4dor9xZ};",
        "Server=db;accessToken=\"Tr0ub4dor9xZ\"",
        // A plain word under each password's name, and after a number.
        "Server=db;passwd=swordfish",
        "Server=db;password2=swordfish",
        "Server=db;db_pwd_1=20240131",
    ] {
        assert_eq!(credential_in(value), Some(C::Parameter), "{value}");
    }
    // A key's or a token's plain word stays one in quotes.
    for value in ["Server=db;key=\"value\"", "Server=db;token = 'true'"] {
        assert_eq!(credential_in(value), None, "{value}");
    }
    // Braces are not passed over for any name: with them, what is
    // given is more than a plain word.
    for value in [
        "Server=db;accessToken={#Tr0ub4dor9xZ}",
        "Server=db;Pwd={}",
        "Server=db;key={value}",
    ] {
        assert_eq!(credential_in(value), Some(C::Parameter), "{value}");
    }
    // In quotes, a key's or a token's value is what stands between
    // them, whatever it holds.
    for (value, kind) in [
        (
            "Server=db;accessToken=\"#Tr0ub4dor9 xZ\"",
            Some(C::Parameter),
        ),
        ("Server=db;accessToken='two words'", Some(C::Parameter)),
        ("Server=db;accessToken='oneword'", None),
        ("Server=db;accessToken=''", None),
    ] {
        assert_eq!(credential_in(value), kind, "{value}");
    }
    // Capitals that start no word, after an owner written in one with
    // it; an acronym before a word that is no credential's is held
    // too, by the way of parting that does not know acronyms.
    for name in [
        "myTOKen",
        "userKEy",
        "mySECRETkey",
        "usertoken",
        "DBSortKey",
        "APIPublicKey",
        "AWSInputToken",
    ] {
        let query = format!("stream-host/ws?mode=fast&{name}=abc");
        assert_eq!(credential_in(&query), Some(C::Parameter), "{query}");
    }
    // A password that starts with what ends an entry of a list, and
    // holds a `/`: no port stands before it, so it is one. With a port
    // there, it is the next entry of a list.
    let db = joined(&["postgres", "://"]);
    for first in [",", ";", "\"", "'", ")", "]", "}", ">", "|"] {
        let value = format!("{db}app:{first}ecr3t/pw@db-host/app");
        assert_eq!(credential_in(&value), Some(C::UrlUserinfo), "{value}");
        let listed = format!("{db}db-host:5432{first}ecr3t/pw@db-host/app");
        assert_eq!(credential_in(&listed), None, "{listed}");
    }
    // Nothing after the colon is still a port left out.
    let value = format!("{db}db-host:/app@x");
    assert_eq!(credential_in(&value), None, "{value}");
    // A placeholder for a port is a port: no password before the `@`
    // of a path. Other text after a `$` is no placeholder: what the
    // seventh review found, a password that starts with one.
    let scheme = joined(&["http", "://"]);
    for (port, kind) in [
        ("${PORT}", None),
        ("${PORT:-8080}", None),
        ("$PORT", None),
        ("$API_PORT_2", None),
        ("8080", None),
        ("$ecr3t", Some(C::UrlUserinfo)),
        ("$", Some(C::UrlUserinfo)),
        ("${}", Some(C::UrlUserinfo)),
        ("${PORT}x", Some(C::UrlUserinfo)),
        ("$Port", Some(C::UrlUserinfo)),
    ] {
        let value = format!("{scheme}localhost:{port}/x@y");
        assert_eq!(credential_in(&value), kind, "{value}");
    }
    // A placeholder before what ends an entry of a list is that
    // entry's port, as digits there are.
    for end in [",", ";", "\"", "'", ")", "]", "}", ">", "|"] {
        let value = format!("{scheme}localhost:${{PORT}}{end}{scheme}other:${{PORT}}/x@y");
        assert_eq!(credential_in(&value), None, "{value}");
        let value = format!("{scheme}localhost:$PORT{end}{scheme}other:$PORT/x@y");
        assert_eq!(credential_in(&value), None, "{value}");
    }
}

/// A password's parameter, by what follows its `=`: the guide's
/// sentence on it says what this table and the next test's say, cell
/// for cell. It is one whatever it starts with, written bare, in
/// either quote or in braces. The eighth review found a bare one that
/// starts with `;` or `&`, and a quoted one that starts with its own
/// quote, read as nothing given.
#[test]
fn a_password_is_one_by_any_first_character_bare_quoted_or_in_braces() {
    use super::{Credential as C, credential_in};
    // Every printable ASCII character and some wider ones, first.
    let wide = ['é', '日', '\u{3000}', '\u{a0}', '🔑', '\u{2028}'];
    // Where a password stands: after spaces, after `;`, alone, as a
    // command's option, on a line of an option file; last in the text
    // and with a parameter after it.
    let frames = [
        ("host=db user=app ", ""),
        ("host=db user=app ", " sslmode=require"),
        ("Server=db;User Id=app;", ";"),
        ("Server=db;User Id=app;", ";Database=app;"),
        ("", ""),
        ("--user=app --", ""),
        ("[client]\nuser=app\n", "\n"),
    ];
    for first in (' '..='~').chain(wide) {
        for (head, tail) in frames {
            for name in ["password", "Pwd", "PASSWD"] {
                for equals in ["=", " = "] {
                    for (open, close) in [("", ""), ("'", "'"), ("\"", "\""), ("{", "}")] {
                        let value =
                            format!("{head}{name}{equals}{open}{first}Tr0ub4dor9xZ{close}{tail}");
                        assert_eq!(credential_in(&value), Some(C::Parameter), "{value}");
                    }
                }
            }
        }
    }
    // The same in a URL's query, but for an `&` first: there it is
    // the next parameter, written bare or after quotes that close.
    for first in (' '..='~').filter(|first| *first != '&') {
        for (open, close) in [("", ""), ("'", "'"), ("\"", "\"")] {
            for head in ["db-host/app?password=", "db-host/app?user=app&pwd="] {
                let value = format!("{head}{open}{first}Tr0ub4dor9xZ{close}&ssl=true");
                assert_eq!(credential_in(&value), Some(C::Parameter), "{value}");
            }
        }
    }
    // A quote written twice inside its own quotes, as one format
    // writes a quote there, and a backslash before it, as another.
    for value in [
        "Server=db;User Id=app;Password=\"\"\"Tr0ub4'dor9xZ\";",
        "Server=db;User Id=app;Password='''Tr0ub4\"dor9xZ';",
        "host=db user=app password='\\'Tr0ub4dor9xZ'",
        "host=db user=app password=\"\\\"Tr0ub4dor9xZ\"",
    ] {
        assert_eq!(credential_in(value), Some(C::Parameter), "{value}");
    }
}

/// A password's parameter is none only where its value ends with an
/// empty form or, in a URL's query, an `&` follows at once: the other
/// half of the guide's sentence.
#[test]
fn a_password_is_none_only_where_its_value_ends_with_an_empty_form() {
    use super::{Credential as C, credential_in};
    // Nothing given: the value ends at the `=`, after spaces, after
    // one `;`, or after quotes that close as they open.
    for nothing in [
        "",
        " ",
        "\t",
        "\u{3000}",
        ";",
        "; ",
        " ;",
        "\u{3000};\n",
        "''",
        "\"\"",
        "'';",
        "\"\" ; ",
        " ''",
        // Any white space, before the quotes, between them and the
        // `;`, and after it.
        "\t''",
        "\u{3000}\"\"",
        "''\t;",
        "\"\"\u{3000};\u{a0}",
        ";\u{3000}",
    ] {
        for head in ["Server=db;Password", "host=db user=app password", "pwd"] {
            for equals in ["=", " = "] {
                let value = format!("{head}{equals}{nothing}");
                assert_eq!(credential_in(&value), None, "{value:?}");
            }
        }
    }
    // The empty forms, each way they can be put together: spaces,
    // quotes that close at once, one closing `;`, in that order, each
    // there or not, and then the end. One more character after any of
    // them is something given.
    for quotes in ["", "''", "\"\""] {
        for semicolon in ["", ";"] {
            for (a, b, c) in [("", "", ""), (" ", "", ""), ("", " ", ""), ("", "", "\t")] {
                let form = format!("{a}{quotes}{b}{semicolon}{c}");
                let value = format!("host=db user=app password={form}");
                assert_eq!(credential_in(&value), None, "{value:?}");
                for more in ["&", ",", "#", "x", "'", "\"", "=", "{", "}", "é"] {
                    let value = format!("host=db user=app password={form}{more}");
                    assert_eq!(credential_in(&value), Some(C::Parameter), "{value:?}");
                }
                if !semicolon.is_empty() {
                    let value = format!("host=db user=app password={form};");
                    assert_eq!(credential_in(&value), Some(C::Parameter), "{value:?}");
                }
                // In a query an `&` stands where the `;` would.
                if semicolon.is_empty() {
                    let value = format!("db-host/app?user=app&password={form}&Tr0ub4dor9xZ");
                    assert_eq!(credential_in(&value), None, "{value:?}");
                }
            }
        }
    }
    // The same forms with anything after them are held: a `;` and an
    // `&` part parameters in some formats only, and what follows may
    // as well be the password's own text. An empty password before
    // another parameter is held with them.
    for held in [
        "Server=db;Password=;Database=app",
        "Server=db;Password=; Database=app",
        "Server=db;Password=;;",
        "Server=db;Password=\"\";Database=app",
        "Server=db;Password='' Database=app",
        "host=db user=app password= dbname=app",
        "host=db user=app password='' dbname=app",
        "host=db user=app password=&",
        "host=db user=app password=''&",
        "host=db user=app password='',",
        "host=db user=app password=''#",
        "host=db user=app password=''x",
        "host=db user=app password=' '",
        "host=db user=app password='\"",
        "Server=db;Pwd={}",
        // The quotes come before the `;`, not after it.
        "host=db user=app password=;''",
        "Server=db;Password=;\"\"",
        // Quotes close at once one time: a second pair is something.
        "host=db user=app password=''''",
        "host=db user=app password=''\"\"",
        "Server=db;Password=\"\"\"\";",
        // In a query a `;` at once is no empty form unless the value
        // ends after it: an `&` after it does not make it one.
        "db-host/app?user=app&password=;&ssl=true",
        "db-host/app?user=app&password='';&ssl=true",
    ] {
        assert_eq!(credential_in(held), Some(C::Parameter), "{held}");
    }
    // In a URL's query, a name after `?` or `&`: an `&` at once is the
    // next parameter, bare or after quotes that close.
    for nothing in [
        "db-host/app?password=&ssl=true",
        "db-host/app?user=app&password=&ssl=true",
        "db-host/app?user=app&password=&",
        "db-host/app?user=app&password= &ssl=true",
        "db-host/app?user=app&password=''&ssl=true",
        "db-host/app?user=app&password=\"\"&ssl=true",
        "db-host/app?user=app&password=",
        "db-host/app?user=app&password=;",
        "user=app&password=&ssl=true",
    ] {
        assert_eq!(credential_in(nothing), None, "{nothing}");
    }
    // The first parameter of a text that has no `?` is not in a query.
    let value = "password=&user=app";
    assert_eq!(credential_in(value), Some(C::Parameter), "{value}");
}

/// What a key's, a token's or a secret's parameter is given, where it
/// starts and where it ends: the reading of [`super::given`], each
/// edge on both sides.
#[test]
fn what_a_keys_parameter_is_given_starts_after_spaces_and_ends_at_a_separator() {
    use super::{Credential as C, credential_in};
    // Spaces and a tab after the `=` are not what is given. (The text
    // is put together here so that no scanner takes it for a key.)
    let given = "a1B2".repeat(4);
    for value in [
        format!("Server=db;accessToken = {given}"),
        format!("Server=db;accessToken=\t{given}"),
        format!("Server=db;api_key =  '{given}'"),
    ] {
        assert_eq!(credential_in(&value), Some(C::Parameter), "{value}");
    }
    for value in ["Server=db;accessToken = ", "Server=db;accessToken=\t;"] {
        assert_eq!(credential_in(value), None, "{value}");
    }
    // A bare value ends at each of these, so a plain word before one
    // stays a plain word.
    for end in ["&", ";", ",", "#", "\"", "'", " ", "\t", "\n", "\u{3000}"] {
        let value = format!("Server=db;token=true{end}next-part-of-the-text");
        assert_eq!(credential_in(&value), None, "{value:?}");
        let value = format!("Server=db;key=12345{end}6789012345678901");
        assert_eq!(credential_in(&value), None, "{value:?}");
    }
    // Any other character does not end it.
    for inside in ["-", ".", "/", ":", "+", "=", "@", "é"] {
        let value = format!("Server=db;token=true{inside}next");
        assert_eq!(credential_in(&value), Some(C::Parameter), "{value}");
    }
    // In quotes it ends at the same quote only: the other one is part
    // of it.
    for (value, kind) in [
        ("Server=db;api_key=\"abc'def\"", Some(C::Parameter)),
        ("Server=db;api_key='abc\"def'", Some(C::Parameter)),
        ("Server=db;api_key=\"abc\"'def'", None),
        ("Server=db;api_key='abc'\"def\"", None),
    ] {
        assert_eq!(credential_in(value), kind, "{value}");
    }
}

/// The lengths the services' own shapes go by, each on both sides.
#[test]
fn each_services_shape_is_held_at_its_length_and_not_under_it() {
    use super::{Credential as C, credential_in};
    let mixed = |n: usize| "a1B2".repeat(n / 4 + 1)[..n].to_owned();
    let told = |value: String| credential_in(&value);
    // After `Bearer`: 8 characters and more.
    assert_eq!(told(format!("Bearer {}", mixed(7))), None);
    assert_eq!(told(format!("Bearer {}", mixed(8))), Some(C::Authorization));
    // A JSON Web Token's head is more than `eyJ` itself.
    assert_eq!(told(joined(&["eyJ", ".", "eyJx", ".", "c2ln"])), None);
    assert_eq!(
        told(joined(&["eyJh", ".", "eyJx", ".", "c2ln"])),
        Some(C::Jwt)
    );
    // `sk-` and `glpat-` before 20 token characters, `AIza` before 30.
    for (prefix, least) in [(joined(&["sk", "-"]), 20), (joined(&["glpat", "-"]), 20)] {
        assert_eq!(
            told(format!("{prefix}{}", mixed(least - 1))),
            None,
            "{prefix}"
        );
        assert_eq!(
            told(format!("{prefix}{}", mixed(least))),
            Some(C::Token),
            "{prefix}"
        );
    }
    let google = joined(&["AI", "za"]);
    assert_eq!(told(format!("{google}{}", mixed(29))), None);
    assert_eq!(told(format!("{google}{}", mixed(30))), Some(C::Token));
    // An AWS access key id: 16 capitals or digits after its prefix.
    let aws = joined(&["AK", "IA"]);
    assert_eq!(
        told(format!("{aws}{}", "A1".repeat(8)[..15].to_owned())),
        None
    );
    assert_eq!(told(format!("{aws}{}", "A1".repeat(8))), Some(C::Token));
    // A Telegram bot's token: 8 to 12 digits, a colon, 30 characters.
    for (digits, kind) in [
        (7, None),
        (8, Some(C::Token)),
        (12, Some(C::Token)),
        (13, None),
    ] {
        let value = format!("{}:{}", "7".repeat(digits), mixed(30));
        assert_eq!(told(value), kind, "{digits}");
    }
    assert_eq!(told(format!("{}:{}", "7".repeat(9), mixed(29))), None);
}

/// A token to trade and a key to sort by are named as a credential is,
/// and are none; nor is what a URL names more often than a key.
#[test]
fn a_token_to_trade_a_key_to_sort_by_and_a_hash_in_a_path_are_left_alone() {
    use super::credential_in;
    let scheme = joined(&["https", "://"]);
    for value in [
        "stream-host/ws?vsToken=abc".to_owned(),
        "stream-host/ws?pageToken=abc".to_owned(),
        "stream-host/ws?quote_token=abc".to_owned(),
        "stream-host/ws?outputtoken=abc".to_owned(),
        "stream-host/ws?sort_key=abc".to_owned(),
        "stream-host/ws?partitionKey=abc".to_owned(),
        "stream-host/ws?hotkey=abc".to_owned(),
        // A transaction's signature, and another chain's address and
        // hash, as explorers' URLs name them.
        format!("{scheme}explorer/tx/{}", "Ab3".repeat(29)),
        format!("{scheme}explorer/token/0x{}", "0a".repeat(20)),
        format!("{scheme}explorer/tx/0x{}", "0a".repeat(32)),
    ] {
        assert_eq!(credential_in(&value), None, "{value}");
    }
}

/// `check` warns before every deploy, so only of what is seldom
/// anything but a credential. A long part of a path and a list of
/// words are held back by `import` and passed over by `check`.
#[test]
fn check_warns_only_of_the_kinds_that_are_seldom_anything_else() {
    use super::Credential as C;
    for kind in [
        C::UrlUserinfo,
        C::PrivateKey,
        C::Authorization,
        C::Jwt,
        C::Token,
        C::Parameter,
        C::WalletKey,
    ] {
        assert!(kind.sure(), "{kind:?}");
    }
    assert!(!C::Phrase.sure() && !C::UrlPath.sure());
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[vars]\n\
             RPC = \"{}rpc-host/v2/{}\"\nWATCH = \"{}\"\nSIGNER = \"{}\"\n",
        joined(&["https", "://"]),
        "0a1b".repeat(10),
        ["abandon"; 12].join(" "),
        "Ab3".repeat(29),
    );
    let m = Manifest::parse(&text).expect("valid");
    assert_eq!(m.credentials_in_vars(), [("SIGNER", C::WalletKey)]);
}

/// What was taken for a credential and is none: a user's name before a
/// host, a word after `Basic`, a name that only ends like a key's, an
/// address, and what falls short of a key's shape.
#[test]
fn names_words_and_addresses_are_not_taken_for_credentials() {
    use super::credential_in;
    let address = "So11111111111111111111111111111111111111112";
    let numbers = |n: usize| format!("[{}]", vec!["7"; n].join(", "));
    let words = |n: usize| vec!["abandon"; n].join(" ");
    for value in [
        joined(&["ssh", "://deploy-bot", "@", "host"]),
        joined(&["postgres", "://app_user", "@", "localhost/app"]),
        joined(&["postgres", "://app:", "@", "localhost/app"]),
        "Basic Calculator".to_owned(),
        "Bearer Authentication".to_owned(),
        "sort_key=created_at".to_owned(),
        "rpc-host/?sort_key=created_at".to_owned(),
        "cache.key=per_user_v2".to_owned(),
        "public_key=0123456789abcdef".to_owned(),
        format!("rpc-host/?inputToken={address}"),
        // An address, alone and in a URL's path; a path of words.
        address.to_owned(),
        format!("{}explorer/address/{address}", joined(&["https", "://"])),
        format!("{}host/{}", joined(&["https", "://"]), "a".repeat(40)),
        format!("{}host/{}", joined(&["https", "://"]), "a1".repeat(15)),
        // Short of a key: 85 and 89 characters, 63 and 65 numbers, a
        // number past 255, 11 words, a word of two letters.
        "Ab3".repeat(28) + "A",
        "2".repeat(89),
        numbers(63),
        numbers(65),
        numbers(63).replace(']', ", 256]"),
        "[1, 2, 3]".to_owned(),
        words(11),
        words(11) + " an",
        "the quick brown fox jumps over the lazy dog and runs Away".to_owned(),
        // A hash, or another chain's address: not told from a key.
        format!("0x{}", "0f".repeat(32)),
        // Words that start like a token, and a host with its port.
        "sk-learn".to_owned(),
        "AIzaShort".to_owned(),
        "host:8080".to_owned(),
        joined(&["1234567", ":", &"a1B2".repeat(9)]),
    ] {
        assert_eq!(credential_in(&value), None, "{value}");
    }
}

#[test]
fn a_value_that_only_looks_like_a_credential_is_left_alone() {
    use super::credential_in;
    let pem_header = joined(&["-----BEGIN", " CERTIFICATE", "-----"]);
    for (case_idx, value) in [
        // A URL without a user, with an @ past its host, and an address.
        joined(&["https", "://rpc-host/v1?commitment=processed"]),
        joined(&["https", "://rpc-host/@handle?to=ops@team"]),
        joined(&["redis", "://127.0.0.1:6379/"]),
        "ops@team".to_owned(),
        // A user's name before the host, with no password.
        joined(&["ssh", "://git", "@", "forge/team/app.git"]),
        joined(&["sftp", "://deploy", "@", "files"]),
        joined(&["https", "://", "@", "rpc-host/"]),
        // key=value settings whose value is a word or a number.
        "key=value".to_owned(),
        "token=true".to_owned(),
        "secret=no,key=1".to_owned(),
        "sort_key=name".to_owned(),
        "rpc-host/?api-key=".to_owned(),
        // Not a key's name, though it ends like one.
        joined(&["monkey=", "0123456789abcdef"]),
        // The words alone, and before a word.
        "Bearer".to_owned(),
        "Basic".to_owned(),
        "Bearer token".to_owned(),
        "Basic settings".to_owned(),
        "Basic realm=example".to_owned(),
        // A prefix alone, in the middle of a word, or cut short.
        joined(&["sk_", "live_"]),
        joined(&["desk_", "test_", "mode"]),
        joined(&["AKIA", "ABC"]),
        joined(&["xox", "b"]),
        "eyJ".to_owned(),
        "eyJhbGci.only-two".to_owned(),
        pem_header,
        "info".to_owned(),
        "8080".to_owned(),
        String::new(),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(credential_in(&value), None, "case {case_idx}");
    }
}

#[test]
fn an_environment_can_keep_its_server_in_1password() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n\
             [wallet]\nsource = \"op://{VAULT}/{ITEM}/keypair\"\n\
             pubkey = \"7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\"\n\
             [env.prod]\ninventory = {{ vault = \"{VAULT}\" }}\n"
    );
    let m = Manifest::parse(&text).expect("valid");
    let env = m.env("prod").expect("env");
    assert_eq!(env.inventory.as_ref().expect("inventory").vault, VAULT);
    assert!(env.host.is_none());
    assert!(m.warnings().is_empty(), "{:?}", m.warnings());
    let text = toml::to_string(&m).expect("serialize");
    assert_eq!(Manifest::parse(&text).expect("reparse"), m);
}

#[test]
fn server_facts_are_written_in_one_place_only() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n\
             [env.prod]\ninventory = {{ vault = \"{VAULT}\" }}\nhost = \"203.0.113.10\"\nssh_port = 2222\n\
             [env.prod.firewall]\nssh_allow = [\"198.51.100.7\"]\n"
    );
    let found = problems(&text);
    assert!(
        found
            .iter()
            .any(|p| p.contains("host, ssh_port, firewall must not also be written here")),
        "{found:#?}"
    );
    let text =
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\ninventory = { vault = \"Private\" }\n";
    assert!(problems(text).iter().any(|p| p.contains("inventory.vault")));
}

#[test]
fn a_keychain_key_is_warned_about_when_servers_are_in_1password() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n\
             [secrets]\nX_TOKEN = \"keychain:erpc-worker/bot-x-token\"\n\
             [wallet]\nsource = \"keychain:erpc-worker/bot\"\n\
             pubkey = \"7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\"\n\
             [env.prod]\ninventory = {{ vault = \"{VAULT}\" }}\n"
    );
    let warnings = Manifest::parse(&text).expect("valid").warnings();
    assert_eq!(warnings.len(), 2, "{warnings:#?}");
    assert!(warnings.iter().all(|w| w.contains("only this machine has")));
}

#[test]
fn a_keystore_key_is_warned_about_when_servers_are_in_1password() {
    let app = |env: &str| {
        format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [secrets]\nX_TOKEN = \"keystore:erpc-worker/bot.X_TOKEN\"\n\
                 API_TOKEN = \"op://{VAULT}/{ITEM}/credential\"\n\
                 [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n\
                 pubkey = \"7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\"\n{env}"
        )
    };
    let inventory = format!("[env.prod]\ninventory = {{ vault = \"{VAULT}\" }}\n");
    let warnings = Manifest::parse(&app(&inventory)).expect("valid").warnings();
    assert_eq!(warnings.len(), 2, "{warnings:#?}");
    assert!(warnings[0].starts_with("secrets.X_TOKEN is keystore:erpc-worker/bot.X_TOKEN"));
    assert!(warnings[1].starts_with("wallet.source is keystore:erpc-worker/bot.wallet"));
    assert!(warnings.iter().all(|w| w.contains("only this machine has")));
    // With no environment in 1Password there is no other machine to
    // warn about.
    let warnings = Manifest::parse(&app("")).expect("valid").warnings();
    assert!(warnings.is_empty(), "{warnings:#?}");
}

#[test]
fn the_nearest_manifest_above_a_directory_is_found() {
    let root = std::env::temp_dir().join(format!("erpc-worker-locate-{}", std::process::id()));
    let deep = root.join("src").join("bin");
    std::fs::create_dir_all(&deep).expect("dirs");
    std::fs::write(root.join(FILE_NAME), "name = \"bot\"\nchain = \"solana\"\n").expect("write");
    assert_eq!(locate(&deep), Some(root.join(FILE_NAME)));
    let loaded = Manifest::load(&root.join(FILE_NAME)).expect("load");
    assert_eq!(loaded.name, "bot");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn access_merges_top_level_and_per_environment_overrides() {
    use super::{MAX_ACCESS_CAP_TOKENS, ResolvedAccess};
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = {MAX_ACCESS_CAP_TOKENS}\nrpc = false\n\
             [env.prod]\naccount = true\n\
             [env.prod.access]\nrpc = true\n\
             [env.staging]\naccount = true\n\
             [env.staging.access]\nai = false\nrpc = true\n\
             [env.off]\naccount = true\n\
             [env.off.access]\nai = false\nrpc = false\n"
    );
    let m = Manifest::parse(&text).expect("valid access manifest");
    assert_eq!(
        m.effective_access("prod"),
        Some(ResolvedAccess {
            ai: true,
            ai_monthly_cap_tokens: Some(MAX_ACCESS_CAP_TOKENS),
            rpc: true,
        })
    );
    assert_eq!(
        m.effective_access("staging"),
        Some(ResolvedAccess {
            ai: false,
            ai_monthly_cap_tokens: None,
            rpc: true,
        })
    );
    assert_eq!(m.effective_access("off"), None);
}

#[test]
fn access_validates_monthly_caps_and_duplicate_setting_conflicts() {
    use super::MAX_ACCESS_CAP_TOKENS;
    // Missing ai_monthly_cap_tokens when ai = true.
    let no_cap = "name = \"bot\"\nchain = \"solana\"\n[access]\nai = true\n";
    assert!(
        problems(no_cap)
            .iter()
            .any(|p| p.contains("access.ai_monthly_cap_tokens is required"))
    );
    // ai_monthly_cap_tokens without ai = true.
    let cap_without_ai =
        "name = \"bot\"\nchain = \"solana\"\n[access]\nai = false\nai_monthly_cap_tokens = 100\n";
    assert!(
        problems(cap_without_ai)
            .iter()
            .any(|p| p.contains("requires access.ai = true"))
    );
    // Per-env ai = false with ai_monthly_cap_tokens set.
    let env_cap_without_ai = "name = \"bot\"\nchain = \"solana\"\n\
            [access]\nai = true\nai_monthly_cap_tokens = 1000\n\
            [env.dev]\naccount = true\n\
            [env.dev.access]\nai = false\nai_monthly_cap_tokens = 500\n";
    assert!(
        problems(env_cap_without_ai)
            .iter()
            .any(|p| p.contains("env.dev.access.ai_monthly_cap_tokens requires ai = true"))
    );
    // Out of range caps (0 and MAX + 1).
    for bad_cap in [0_u64, MAX_ACCESS_CAP_TOKENS + 1] {
        let text = format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [access]\nai = true\nai_monthly_cap_tokens = {bad_cap}\n"
        );
        assert!(
            problems(&text)
                .iter()
                .any(|p| p.contains("must be 1 to 9007199254740991")),
            "{bad_cap}"
        );
    }
    // Top-level ai = true without ai_monthly_cap_tokens is still rejected
    // even when every currently listed [env.<name>.access] overrides ai or cap.
    let top_no_cap_with_env_overrides = "name = \"bot\"\nchain = \"solana\"\n\
            [access]\nai = true\n\
            [env.dev]\naccount = true\n\
            [env.dev.access]\nai = false\n\
            [env.prod]\naccount = true\n\
            [env.prod.access]\nai_monthly_cap_tokens = 250000\n";
    assert!(
        problems(top_no_cap_with_env_overrides)
            .iter()
            .any(|p| p.contains("access.ai_monthly_cap_tokens is required when access.ai = true"))
    );
    // Structurally constructed Manifest without cap never produces ai = true with cap = None.
    let mut hand_built = Manifest::parse("name = \"bot\"\nchain = \"solana\"\n").expect("ok");
    hand_built.access = Some(super::Access {
        ai: true,
        ai_monthly_cap_tokens: None,
        rpc: false,
    });
    assert_eq!(hand_built.resolve_access_for(None), None);
    hand_built.access = Some(super::Access {
        ai: true,
        ai_monthly_cap_tokens: None,
        rpc: true,
    });
    assert_eq!(
        hand_built.resolve_access_for(None),
        Some(super::ResolvedAccess {
            ai: false,
            ai_monthly_cap_tokens: None,
            rpc: true,
        })
    );
}

#[test]
fn credentials_in_vars_detects_erpcat_and_erpcwif_tokens() {
    for prefix in ["erpcat_", "erpcwif_"] {
        let token = format!("{prefix}{}", "a1".repeat(22));
        let text =
            format!("name = \"bot\"\nchain = \"solana\"\n[vars]\nUPSTREAM_HEADER = \"{token}\"\n");
        let m = Manifest::parse(&text).expect("parses");
        let found = m.credentials_in_vars();
        assert_eq!(
            found,
            vec![("UPSTREAM_HEADER", super::Credential::Token)],
            "{prefix}"
        );
    }
}

#[test]
fn access_rejects_duplicate_vars_and_secrets_and_warns_without_account() {
    // Duplicate setting conflicts in [vars] and [secrets].
    for key in ["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "ERPC_AI_TOKEN"] {
        let in_vars = format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [vars]\n{key} = \"value\"\n\
                 [access]\nai = true\nai_monthly_cap_tokens = 1000\n"
        );
        assert!(
            problems(&in_vars)
                .iter()
                .any(|p| p.contains(&format!("vars.{key} conflicts with [access] ai = true"))),
            "{key}"
        );
        let in_secrets = format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [secrets]\n{key} = \"keystore:erpc-worker/bot.{key}\"\n\
                 [access]\nai = true\nai_monthly_cap_tokens = 1000\n"
        );
        assert!(
            problems(&in_secrets)
                .iter()
                .any(|p| p.contains(&format!("secrets.{key} conflicts with [access] ai = true"))),
            "{key}"
        );
    }
    let rpc_in_secrets = "name = \"bot\"\nchain = \"solana\"\n\
            [secrets]\nERPC_API_KEY = \"keystore:erpc-worker/bot.ERPC_API_KEY\"\n\
            [access]\nrpc = true\n";
    assert!(
        problems(rpc_in_secrets)
            .iter()
            .any(|p| p.contains("secrets.ERPC_API_KEY conflicts with [access] rpc = true"))
    );
    let base_in_secrets = "name = \"bot\"\nchain = \"solana\"\n\
            [secrets]\nANTHROPIC_BASE_URL = \"keystore:erpc-worker/bot.ANTHROPIC_BASE_URL\"\n\
            [access]\nai = true\nai_monthly_cap_tokens = 1000\n";
    assert!(
        problems(base_in_secrets)
            .iter()
            .any(|p| p.contains("secrets.ANTHROPIC_BASE_URL conflicts with [access] ai = true"))
    );
    let endpoint_in_secrets = "name = \"bot\"\nchain = \"solana\"\n\
            [secrets]\nSOLANA_RPC_ENDPOINT = \"keystore:erpc-worker/bot.SOLANA_RPC_ENDPOINT\"\n\
            [access]\nrpc = true\n";
    assert!(
        problems(endpoint_in_secrets)
            .iter()
            .any(|p| p.contains("secrets.SOLANA_RPC_ENDPOINT conflicts with [access] rpc = true"))
    );
    // Overrides of ANTHROPIC_BASE_URL and SOLANA_RPC_ENDPOINT in [vars] are allowed.
    let endpoint = ["https", "rpc.example.net"].join("://");
    let base_url = ["https", "ai-proxy.example.net"].join("://");
    let allowed = format!(
        "name = \"bot\"\nchain = \"solana\"\n\
             [run]\nrequires = [\"ANTHROPIC_AUTH_TOKEN\", \"ERPC_API_KEY\"]\n\
             [vars]\nANTHROPIC_BASE_URL = \"{base_url}\"\nSOLANA_RPC_ENDPOINT = \"{endpoint}\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = 500000\nrpc = true\n\
             [env.prod]\naccount = true\n"
    );
    let parsed = Manifest::parse(&allowed).expect("endpoint overrides allowed");
    assert!(parsed.warnings().is_empty(), "{:?}", parsed.warnings());

    // Non-account environment with effective `[access]` parses (so `move --to account`
    // can load it) and emits a `warnings()` diagnostic for `erpc worker check`.
    let non_account_with_access = Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n\
             [access]\nrpc = true\n\
             [env.staging]\nhost = \"203.0.113.10\"\n\
             [env.staging.firewall]\nssh_allow = [\"198.51.100.1/32\"]\n",
    )
    .expect("parses for worker move");
    assert!(
        non_account_with_access
            .warnings()
            .iter()
            .any(|w| w.contains("env.staging: [access] requires account = true")),
        "{:?}",
        non_account_with_access.warnings()
    );
}
