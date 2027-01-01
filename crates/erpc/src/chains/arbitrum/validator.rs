// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Original Arbitrum One assertion-validator CLI orchestration.

use crate::{
    account::commands::Outcome,
    chains::arbitrum::bundle,
    chains::arbitrum::custody,
    node::common::{self, Say},
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{Store, arbitrum_validator::Validator};

use erpc_chain_nitro::validator::{self, Phase};

use erpc_secret::OpRef;

use erpc_ssh::{RemoteCommand, Session, Target};

use secrecy::{ExposeSecret, SecretString};

use serde_json::{Value, json};

fn one<'a>(args: &'a ArgMatches, name: &str) -> Option<&'a str> {
    args.try_get_one::<String>(name)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn flag(args: &ArgMatches, name: &str) -> bool {
    args.try_get_one::<bool>(name)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn intent() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "cannot allocate original creation intent")?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn open(args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        "mainnet",
        one(args, "vault"),
        "erpc v --chain arbitrum init --network mainnet --vault <vault>",
    )?;
    Ok((
        common::store(&common::op_runner()?, &vault, "arbitrum", "mainnet")?,
        vault,
    ))
}

fn target(
    address: &str,
    user: &str,
    port: u16,
    key: &str,
    args: &ArgMatches,
) -> Result<Target, String> {
    crate::node::host::target(
        crate::node::host::Endpoint {
            address,
            port,
            user,
            host_key: key,
        },
        &crate::node::host::Login::from_args(args),
    )
}

fn owned_target(node: &Validator, args: &ArgMatches) -> Result<Target, String> {
    target(
        &node.address,
        &node.ssh_user,
        node.ssh_port,
        &node.host_key,
        args,
    )
}

fn request(node: &Validator, action: &str) -> Result<Value, String> {
    Ok(json!({"action":action,"contract":node.contract().map_err(|e|e.to_string())?}))
}

fn control(session: &Session, request: &Value) -> Result<Value, String> {
    let output = session
        .run(
            &RemoteCommand::NitroValidatorControl,
            Some(request.to_string().as_bytes()),
        )
        .map_err(
            |_| "original validator operation failed; inspect owned status and retry safely",
        )?;
    if output.stdout.len() > 262_144 {
        return Err("validator result exceeds limit".into());
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "invalid validator controller response".into())
}

fn private_body(mut public: Value, secret: &SecretString) -> Result<SecretString, String> {
    if public
        .as_object_mut()
        .ok_or("invalid private request envelope")?
        .remove("secret")
        .is_some()
    {
        return Err("unexpected preexisting secret field".into());
    }
    let quoted = SecretString::from(
        serde_json::to_string(secret.expose_secret())
            .map_err(|_| "cannot encode private validator input")?,
    );
    let prefix = public.to_string();
    let body = SecretString::from(format!(
        "{},\"secret\":{}}}",
        prefix
            .strip_suffix('}')
            .ok_or("invalid private request object")?,
        quoted.expose_secret()
    ));
    Ok(body)
}

fn play(
    session: &Session,
    target: &Target,
    inventory: &str,
    path: &str,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String), String> {
    let built = bundle::build(inventory)?;
    let run = erpc_ops::run::start(session, &built, path).map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Retry using the original Arbitrum validator inventory; never replace its wallet",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "validator run {} failed; original custody/data retained",
            run.as_str()
        ));
    }
    Ok((run, built.sha256))
}

fn carried_proof(
    session: &Session,
    target: &Target,
    name: &str,
    request: &Value,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String, Value), String> {
    let inventory = bundle::control_inventory(name, request)?;
    let (run, digest) = play(session, target, &inventory, bundle::CONTROL_PLAY, say)?;
    let output = session
        .run(&RemoteCommand::NitroValidatorResult(run.clone()), None)
        .map_err(|_| "completed validator public result could not be authenticated")?;
    let result = validator::public_result(
        &output.stdout,
        run.as_str(),
        &digest,
        &bundle::helpers()?,
        request,
    )?;
    Ok((run, digest, result))
}

fn carried(
    session: &Session,
    target: &Target,
    name: &str,
    request: &Value,
    say: &Say,
) -> Result<Value, String> {
    carried_proof(session, target, name, request, say).map(|(_, _, result)| result)
}

struct WalletStagePermit {
    run: erpc_ssh::RunId,
    bundle: String,
    helpers: String,
    request: String,
}

enum WalletStageDecision<T> {
    ObserverRequired,
    Ready,
    Import(T),
}

fn stage_wallet_with<T>(
    mut authorize: impl FnMut() -> Result<WalletStageDecision<T>, String>,
    observe: impl FnOnce() -> Result<(), String>,
    read: impl FnOnce() -> Result<custody::Original, String>,
    deliver: impl FnOnce(T, &SecretString) -> Result<(), String>,
) -> Result<(), String> {
    let mut decision = authorize()?;
    if matches!(decision, WalletStageDecision::ObserverRequired) {
        observe()?;
        decision = authorize()?;
    }
    if matches!(decision, WalletStageDecision::ObserverRequired) {
        return Err("original healthy observer is not yet established; inspect status and retry active deployment".into());
    }
    // No concealed backup is read until original host qualification succeeds.
    let original = read()?;
    if let WalletStageDecision::Import(permit) = decision {
        deliver(permit, &original.secret)?;
    }
    Ok(())
}

fn wallet_stage_request(node: &Validator, intent: &str, restore: bool) -> Result<Value, String> {
    let mut value = request(node, "wallet-stage-authorize")?;
    value["intent"] = json!(intent);
    value["restore"] = json!(restore);
    Ok(value)
}

mod operations;
mod setup;

use operations::deploy;
#[cfg(test)]
pub(crate) use operations::report_status;
pub(crate) use operations::run;
#[cfg(test)]
use operations::{deployment_order, desired_phase};
#[cfg(test)]
use setup::custody_stage;
#[cfg(all(test, unix))]
use setup::provider_stage_request;
use setup::{host_check, initialize, management, stage_upstreams, stage_wallet};

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    pub(crate) fn fixture() -> Validator {
        let mut node:Validator=serde_json::from_value(json!({"name":"fixture","address":"192.0.2.1","ssh_user":"ubuntu","ssh_port":2222,"host_key":"fixture-key","host_binding":validator::host_binding("192.0.2.1","ubuntu",2222,"fixture-key").unwrap(),"data_uuid":"00000000-0000-0000-0000-000000000001","wallet":format!("0x{}","1".repeat(40)),"creation":"2".repeat(32),"signer_ref":"","upstreams_ref":format!("op://{}/{}/credential","v".repeat(26),"u".repeat(26)),"desired":"observing","management_allow":[],"last_run":"","last_result":"custody-pending"})).unwrap();
        node.id = Some("i".repeat(26));
        node.item_version = 1;
        node
    }
    #[cfg(unix)]
    #[test]
    fn actual_wallet_authorization_request_reaches_carried_play_dispatch_and_private_custody() {
        let node = fixture();
        let query = super::wallet_stage_request(&node, &"e".repeat(32), false).unwrap();
        actual_public_stage(&node, &query);
    }

    #[cfg(unix)]
    #[test]
    fn actual_provider_authorization_request_reaches_carried_play_and_private_recovery() {
        let node = fixture();
        let query = super::provider_stage_request(&node, &"e".repeat(32)).unwrap();
        actual_public_stage(&node, &query);
    }

    #[cfg(unix)]
    fn actual_public_stage(node: &Validator, query: &Value) {
        use std::io::Write as _;
        let inventory = super::bundle::control_inventory(&node.name, query).unwrap();
        let built = super::bundle::build(&inventory).unwrap();
        let python = std::env::var("ERPC_TEST_ANSIBLE_PYTHON").unwrap_or_else(|_| "python3".into());
        let mut command = std::process::Command::new(python);
        command.args(["-I", "-B"]).arg(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/arbitrum_wallet_stage_play.py"),
        );
        if std::env::var_os("ERPC_TEST_ANSIBLE_PYTHON").is_some() {
            command.env("ERPC_REQUIRE_PINNED_ANSIBLE", "1");
        }
        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&built.bytes).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let raw: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        let validated = super::validator::public_result(
            &result.stdout,
            raw["run"].as_str().unwrap(),
            &built.sha256,
            &super::bundle::helpers().unwrap(),
            query,
        )
        .unwrap();
        assert_eq!(validated["contract"], query["contract"]);
        assert_eq!(validated["requires_import"], true);
    }

    #[test]
    fn parsed_deploy_orders_public_qualification_then_original_backup_and_cipher_before_preparation()
     {
        use erpc_core::chain::{Chain, Role};
        use std::cell::RefCell;
        for (extra, current, active, restore) in [
            (vec![], Phase::Observing, false, false),
            (vec!["--activate-signer"], Phase::Observing, true, false),
            (vec!["--restore-custody"], Phase::Active, true, true),
        ] {
            let mut arguments = vec!["validator", "deploy", "--network", "mainnet"];
            arguments.extend(extra);
            let parsed = crate::node::tree::command(Role::Validator, Chain::Arbitrum)
                .try_get_matches_from(arguments)
                .unwrap();
            let args = parsed.subcommand_matches("deploy").unwrap();
            let desired = super::desired_phase(current, args).unwrap();
            assert_eq!(super::flag(args, "restore-custody"), restore);
            let events = RefCell::new(Vec::new());
            let result = super::deployment_order(
                desired,
                || {
                    super::stage_wallet_with(
                        || {
                            events.borrow_mut().push("public original authority");
                            Ok(super::WalletStageDecision::Import(()))
                        },
                        || panic!("healthy original observer must not be bootstrapped"),
                        || {
                            events.borrow_mut().push("original backup read");
                            Ok(super::custody::Original {
                                reference: "public-reference".into(),
                                secret: secrecy::SecretString::from("inert public fixture"),
                            })
                        },
                        |(), _| {
                            events.borrow_mut().push("root-encrypted private import");
                            Ok(())
                        },
                    )
                },
                || {
                    events.borrow_mut().push("prepare observer-drain-history");
                    Ok(())
                },
                || {
                    events.borrow_mut().push("provider import");
                    Ok(())
                },
                || {
                    events.borrow_mut().push("guarded deploy");
                    Ok("public-run".into())
                },
            )
            .unwrap();
            assert_eq!(result, "public-run");
            let expected = if active {
                vec![
                    "provider import",
                    "public original authority",
                    "original backup read",
                    "root-encrypted private import",
                    "prepare observer-drain-history",
                    "guarded deploy",
                ]
            } else {
                vec![
                    "provider import",
                    "prepare observer-drain-history",
                    "guarded deploy",
                ]
            };
            assert_eq!(*events.borrow(), expected);
        }
    }

    #[test]
    fn refused_parent_recovery_never_reaches_wallet_or_prepare() {
        for desired in [Phase::Observing, Phase::Active] {
            assert!(
                super::deployment_order(
                    desired,
                    || panic!("no wallet read after parent refusal"),
                    || panic!("no preparation after parent refusal"),
                    || Err("inert original parent recovery refused".into()),
                    || panic!("no native activation after parent refusal"),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn failed_or_already_ready_custody_does_not_deliver_a_new_private_copy() {
        assert!(
            super::stage_wallet_with::<()>(
                || Err("inert original NSS refusal".into()),
                || panic!("refused host must not bootstrap an observer"),
                || panic!("refused host must not read the concealed backup"),
                |(), _| panic!("no private delivery")
            )
            .is_err()
        );
        assert!(
            super::deployment_order(
                Phase::Active,
                || Err("inert stage refusal".into()),
                || panic!("failed staging must not prepare"),
                || Ok(()),
                || panic!("no activation")
            )
            .is_err()
        );
        super::stage_wallet_with(
            || Ok(super::WalletStageDecision::<()>::Ready),
            || panic!("healthy original must not bootstrap"),
            || {
                Ok(super::custody::Original {
                    reference: "public-reference".into(),
                    secret: secrecy::SecretString::from("inert original backup"),
                })
            },
            |(), _| panic!("healthy original ciphertext is not rewritten"),
        )
        .unwrap();
    }

    #[test]
    fn interrupted_first_activation_bootstraps_only_an_observer_then_reauthorizes_before_backup() {
        use std::cell::{Cell, RefCell};
        let count = Cell::new(0);
        let events = RefCell::new(Vec::new());
        super::stage_wallet_with(
            || {
                events.borrow_mut().push("qualify");
                count.set(count.get() + 1);
                Ok(if count.get() == 1 {
                    super::WalletStageDecision::ObserverRequired
                } else {
                    super::WalletStageDecision::Import(())
                })
            },
            || {
                events.borrow_mut().push("original observer deploy");
                Ok(())
            },
            || {
                events.borrow_mut().push("backup read");
                Ok(super::custody::Original {
                    reference: "public-original-reference".into(),
                    secret: secrecy::SecretString::from("inert original backup"),
                })
            },
            |(), _| {
                events.borrow_mut().push("root cipher import");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            *events.borrow(),
            vec![
                "qualify",
                "original observer deploy",
                "qualify",
                "backup read",
                "root cipher import"
            ]
        );
        assert!(
            super::stage_wallet_with::<()>(
                || Ok(super::WalletStageDecision::ObserverRequired),
                || Ok(()),
                || panic!("unhealthy observer must not read a wallet"),
                |(), _| panic!("no key delivery")
            )
            .is_err()
        );
    }

    #[test]
    fn actual_custody_stage_reserves_before_create_and_retries_never_generate() {
        let steps = RefCell::new(Vec::new());
        let first = custody_stage(
            None,
            || {
                steps.borrow_mut().push("reserve");
                Ok((fixture(), SecretString::from("inert-new-key")))
            },
            |node, fresh| {
                steps.borrow_mut().push("readback");
                assert!(node.id.is_some());
                assert_eq!(fresh.unwrap().expose_secret(), "inert-new-key");
                Ok(custody::Original {
                    reference: "original-reference".into(),
                    secret: SecretString::from("inert-new-key"),
                })
            },
            |node| {
                steps.borrow_mut().push("save-reference");
                Ok(node.clone())
            },
        )
        .unwrap();
        assert_eq!(*steps.borrow(), ["reserve", "readback", "save-reference"]);
        let resumed = custody_stage(
            Some(first),
            || panic!("retry cannot regenerate"),
            |_, fresh| {
                assert!(fresh.is_none());
                Ok(custody::Original {
                    reference: "original-reference".into(),
                    secret: SecretString::from("inert-new-key"),
                })
            },
            |node| Ok(node.clone()),
        )
        .unwrap();
        assert_eq!(resumed.signer_ref, "original-reference");
        assert!(
            custody_stage(
                Some(resumed),
                || panic!("retry cannot regenerate"),
                |_, _| Ok(custody::Original {
                    reference: "replacement".into(),
                    secret: SecretString::from("inert-new-key")
                }),
                |_| panic!("replacement cannot persist")
            )
            .is_err()
        );
    }
    #[test]
    fn ambiguous_reservation_or_missing_original_prevents_host_continuation() {
        let result = custody_stage(
            None,
            || Err("ambiguous public reservation".into()),
            |_, _| panic!("no concealed creation before durable reservation"),
            |_| panic!("no update"),
        );
        assert!(result.is_err());
        let result = custody_stage(
            Some(fixture()),
            || panic!("no retry key generation"),
            |_, fresh| {
                assert!(fresh.is_none());
                Err("original missing after ambiguous create".into())
            },
            |_| panic!("no host-authorizing update"),
        );
        assert!(result.is_err());
    }
    #[test]
    fn private_input_is_only_in_concealed_stdin_and_preserves_nested_contract() {
        let node = fixture();
        let mut public = request(&node, "import-wallet").unwrap();
        public["intent"] = json!("a".repeat(32));
        public["restore"] = json!(true);
        let secret = SecretString::from("inert quoted \" source");
        let encoded = private_body(public.clone(), &secret).unwrap();
        let decoded: Value = serde_json::from_str(encoded.expose_secret()).unwrap();
        assert_eq!(decoded["contract"], public["contract"]);
        assert_eq!(decoded["secret"], secret.expose_secret());
        assert!(!public.to_string().contains("inert quoted"));
        assert!(
            !RemoteCommand::NitroValidatorControl
                .line()
                .contains("inert quoted")
        );
        public["secret"] = json!("already present");
        assert!(private_body(public, &secret).is_err());
    }

    #[test]
    fn supporting_host_requires_observed_port_and_qualified_platform() {
        let mut facts = crate::node::host::Facts {
            os: "ubuntu 24.04".into(),
            machine: "x86_64".into(),
            sudo: true,
            mem_kb: 128 * 1024 * 1024,
            cpus: 16,
            ssh_port: 22,
            ..Default::default()
        };
        assert!(host_check(&facts).is_ok());
        facts.ssh_port = 0;
        assert!(host_check(&facts).is_err());
        facts.ssh_port = 22;
        facts.os = "ubuntu 26.04".into();
        assert!(host_check(&facts).is_err());
    }
}
