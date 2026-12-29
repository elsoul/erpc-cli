// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Top-level command dispatch and `erpc version`.

use std::process::ExitCode;

use super::args::{Cli, Command, MemoryAction, RpcAction, SkillsAction, WalletAction};
use super::i18n;
use super::output::{exit, finish, json_mode, print_json, print_line};
use super::parse::{any_source_for_account, parse};
use crate::{account, ai, federation, gpu, node, rpc, runner, storage, worker};

pub(crate) async fn run() -> ExitCode {
    let lang = i18n::choose();
    let parsed = match parse(std::env::args_os(), lang, false) {
        // `erpc worker deploy --udp-any-source` without `--udp` is taken
        // for an environment kept in the ERPC account, on the UDP
        // Forwarding line its record holds; anywhere else it is refused
        // as clap refuses it, in clap's own words.
        Err(e) if e.kind() == clap::error::ErrorKind::MissingRequiredArgument => {
            parse(std::env::args_os(), lang, true)
                .ok()
                .filter(any_source_for_account)
                .ok_or(e)
        }
        parsed => parsed,
    };
    let cli = match parsed {
        Ok(cli) => cli,
        // clap's own words for a bad command line are good ones; with
        // --json they go in the same object as every other failure.
        Err(e) if json_mode() && e.use_stderr() => {
            let message = e
                .render()
                .to_string()
                .lines()
                .next()
                .unwrap_or_default()
                .trim_start_matches("error: ")
                .to_owned();
            return finish(account::commands::Outcome::Usage(message));
        }
        Err(e)
            if i18n::wraps_itself(lang)
                && matches!(
                    e.kind(),
                    clap::error::ErrorKind::DisplayHelp
                        | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                ) =>
        {
            i18n::print_help(&e)
        }
        Err(e) => e.exit(),
    };
    Box::pin(dispatch(cli)).await
}

async fn dispatch(cli: Cli) -> ExitCode {
    let Some(command) = cli.command else {
        let outcome = ai::run(cli.json, None, ai::Start::Fresh, None).await;
        return finish(outcome);
    };
    // `erpc skills` is how the notice is acted on; it says nothing itself.
    let skills_command = matches!(command, Command::Skills { .. });
    if matches!(command, Command::Version) {
        version(cli.json);
        return ExitCode::from(exit::OK);
    }
    let outcome = run_command(cli.json, command).await;
    let code = finish(outcome);
    // After the command's own output, so it does not read as part of it.
    if !cli.json && !skills_command {
        ai::skills::notice_once();
    }
    code
}

async fn run_command(json: bool, command: Command) -> account::commands::Outcome {
    match command {
        Command::Login {
            store,
            vault,
            no_browser,
        } => account::commands::login(json, store.map(Into::into), vault, no_browser).await,
        Command::Logout { store } => account::commands::logout(json, store.map(Into::into)).await,
        Command::Whoami { store } => account::commands::whoami(json, store.map(Into::into)).await,
        Command::Doctor { store } => account::commands::doctor(json, store.map(Into::into)),
        Command::Signup { no_browser } => account::commands::signup(json, no_browser),
        Command::Ai {
            message,
            continue_last,
            model,
            #[cfg(feature = "security-check-pilot")]
            security,
        } => {
            #[cfg(feature = "security-check-pilot")]
            if let Some(outcome) = security.run(json).await {
                return outcome;
            }
            let start = if continue_last {
                ai::Start::Latest
            } else {
                ai::Start::Fresh
            };
            ai::run(json, message, start, model).await
        }
        Command::Resume { id } => ai::run(json, None, ai::Start::Resume(id), None).await,
        Command::Validator { args } => {
            node::tree::run(erpc_core::chain::Role::Validator, &args, json).await
        }
        Command::Rpc {
            action: Some(RpcAction::Call(call)),
            ..
        } => rpc::call::run(&call, json).await,
        Command::Rpc {
            action: Some(RpcAction::ListNetworks),
            ..
        } => rpc::call::output(
            &serde_json::json!(["solana-mainnet", "ethereum-mainnet"]),
            json,
        ),
        Command::Rpc { action: None, args } => {
            node::tree::run(erpc_core::chain::Role::Rpc, &args, json).await
        }
        Command::Webhook { action } => rpc::webhook::run(action, json).await,
        Command::Completions { shell } => completions(shell),
        Command::Node { args } => node::tree::run(erpc_core::chain::Role::Node, &args, json).await,
        Command::Worker { action } => worker::run(json, *action, worker::Asking::here()).await,
        Command::Config { action } => account::commands::config(json, action.into()),
        Command::Storage { action } => storage::run(json, action).await,
        Command::Backup { action } => storage::backup::run(json, action).await,
        Command::Gpu { action } => gpu::run(json, action).await,
        Command::Runner { action } => runner::run(json, action).await,
        Command::Federation { action } => federation::run(json, action).await,
        Command::Memory { action } => run_memory(json, &action),
        Command::Wallet { action } => run_wallet(json, &action),
        Command::Skills { action } => run_skills(json, &action),
        Command::Version => account::commands::Outcome::Done(String::new()),
    }
}

fn completions(shell: clap_complete::Shell) -> account::commands::Outcome {
    let mut buffer = Vec::new();
    clap_complete::generate(
        shell,
        &mut <Cli as clap::CommandFactory>::command(),
        "erpc",
        &mut buffer,
    );
    account::commands::Outcome::Done(String::from_utf8_lossy(&buffer).into_owned())
}

fn run_memory(json: bool, action: &MemoryAction) -> account::commands::Outcome {
    match action {
        MemoryAction::List => ai::memory::list(json),
        MemoryAction::Forget { id } => ai::memory::forget(json, *id),
        MemoryAction::Clear => ai::memory::clear(json),
    }
}

fn run_wallet(json: bool, action: &WalletAction) -> account::commands::Outcome {
    match action {
        WalletAction::Create { vault, no_ai } => {
            account::credit_wallet::create_command(json, vault.as_deref(), !no_ai)
        }
        WalletAction::Show => account::credit_wallet::show_command(json),
    }
}

fn run_skills(json: bool, action: &SkillsAction) -> account::commands::Outcome {
    match action {
        SkillsAction::List => ai::skills::list(json),
        SkillsAction::Install { agent } => ai::skills::install(json, agent),
    }
}

/// `erpc version`: prints one concise human-readable line (`erpc <version>
/// ([<commit>] <target>)`), while `--json` includes full build metadata and the
/// SHA-256 digests of the embedded worker agents.
fn version(json: bool) {
    use core::fmt::Write as _;
    use sha2::Digest as _;
    let info = erpc_core::version::VersionInfo::current();
    if json {
        let agents: Vec<(&str, String)> = ["x86_64", "aarch64"]
            .into_iter()
            .filter_map(|m| {
                let bytes = worker::deploy::embedded_agent(m)?;
                let hex = sha2::Sha256::digest(bytes).iter().fold(
                    String::with_capacity(64),
                    |mut out, b| {
                        let _ = write!(out, "{b:02x}");
                        out
                    },
                );
                Some((m, hex))
            })
            .collect();
        let mut body = serde_json::to_value(&info).unwrap_or_default();
        body["worker_agents"] = agents
            .iter()
            .map(|(m, hex)| (format!("{m}-linux"), serde_json::json!(hex)))
            .collect::<serde_json::Map<_, _>>()
            .into();
        print_json(&body);
    } else {
        print_line(&info.to_string());
    }
}
