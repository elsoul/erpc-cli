// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    FREE_DISKS_SCRIPT, PING_PREFIX, PingTargets, RESULT_MARKER, RemoteCommand, RemotePath, RunId,
    RunPrepare, RunStart,
};

impl RemoteCommand {
    /// The line the node's shell runs.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Polygon(command) => command.line(),
            Self::KaiaControl(command) => command.shell(),
            Self::KaiaLogs { lines, follow } => crate::kaia::logs(*lines, *follow),
            Self::KaiaFirewallConfirm { control, token } => crate::kaia::confirm(control, token),
            Self::Uname => "uname -srm".to_owned(),
            Self::OsRelease => "cat /etc/os-release".to_owned(),
            Self::WriteFile(path) => write_file(path),
            Self::Sha256(path) => format!("sha256sum -- '{}'", path.as_str()),
            Self::PrepareRun(prepared) => prepare_run(prepared),
            Self::StartRun(start) => start_run(start),
            Self::Ping(targets) => ping(targets),
            Self::FollowRun(run) => follow_run(run),
            Self::Remove(path) => format!("rm -f -- '{}'", path.as_str()),
            Self::FreeDisks => FREE_DISKS_SCRIPT.to_owned(),
            Self::ReadKeyFile(path) => format!("cat -- '{}'", path.as_str()),
            Self::RestartSolv => "sudo -n systemctl restart solv".to_owned(),
            Self::NodeFacts => crate::arc::NODE_FACTS.to_owned(),
            Self::ArcControl(control) => control.command(),
            Self::ArcLogs {
                layer,
                lines,
                follow,
            } => crate::arc::logs(*layer, *lines, *follow),
            Self::ArcValidatorLogs {
                layer,
                lines,
                follow,
            } => crate::arc::validator_logs(*layer, *lines, *follow),
            Self::VpsAuthorizeKey => crate::vps::AUTHORIZE_KEY.to_owned(),
            Self::VpsHarden => crate::vps::HARDEN.to_owned(),
            Self::VpsAllowSsh(list) => crate::vps::allow(list),
            Self::VpsConfirmAllow => crate::vps::CONFIRM_ALLOW.to_owned(),
            Self::VpsOpenSsh => crate::vps::OPEN.to_owned(),
            // The collector itself goes on standard input
            // (NODE_SECURITY_POSTURE_SCRIPT): as one argument it would
            // outgrow a Windows command line and come near Linux's limit.
            #[cfg(feature = "node-check-pilot")]
            Self::NodeSecurityPosture => "/usr/bin/python3 -I -".to_owned(),
            Self::VpsController => "printf 'controller=%s\\n' \"${SSH_CLIENT%% *}\"".to_owned(),
            Self::NearControl { .. }
            | Self::NearLogs { .. }
            | Self::NearFirewallConfirm { .. }
            | Self::BscControl(_)
            | Self::BscLogs { .. }
            | Self::BscFirewallConfirm { .. }
            | Self::NitroControl
            | Self::NitroValidatorControl
            | Self::NitroValidatorResult(_)
            | Self::NitroValidatorStage { .. }
            | Self::RobinhoodValidatorControl { .. }
            | Self::RobinhoodValidatorResult(_)
            | Self::RobinhoodValidatorStage { .. }
            | Self::RobinhoodAdmissionResult(_)
            | Self::NitroLogs { .. }
            | Self::NitroFirewallConfirm { .. }
            | Self::EthValidatorControl
            | Self::EthValidatorLogs { .. }
            | Self::AvaxStatus
            | Self::AvaxCheckContract { .. }
            | Self::AvaxService { .. }
            | Self::AvaxLogs { .. }
            | Self::AvaxIdentity { .. }
            | Self::AvaxFirewallConfirm { .. }
            | Self::Sui(_)
            | Self::Tron(_)
            | Self::SolanaNative(_)
            | Self::Monad(_)
            | Self::Hyperliquid(_)
            | Self::HyperliquidAqa(_)
            | Self::BitcoinControl { .. }
            | Self::BitcoinLogs { .. }
            | Self::Rollup(_)
            | Self::Worker(_)
            | Self::EthFacts
            | Self::EthStatus
            | Self::EthAuthority
            | Self::EthLogs { .. }
            | Self::SolanaRpcStatus
            | Self::SolanaRpcService { .. }
            | Self::SolanaRpcLogs { .. }
            | Self::SolanaRpcFirewallConfirm { .. }
            | Self::ValidatorStatus { .. } => self.backend_line(),
        }
    }

    pub(super) fn backend_line(&self) -> String {
        match self {
            Self::NearControl { action, contract } => crate::near::control(*action, contract),
            Self::NearLogs { lines, follow } => crate::near::logs(*lines, *follow),
            Self::NearFirewallConfirm { token } => crate::near::confirm(token),

            Self::BscControl(control) => control.shell(),
            Self::BscLogs { lines, follow } => crate::bsc::logs(*lines, *follow),
            Self::BscFirewallConfirm { control, token } => crate::bsc::confirm(control, token),
            Self::NitroControl => crate::python::nitro_control(),
            Self::NitroValidatorControl => crate::python::nitro_validator_control(),
            Self::NitroValidatorResult(run) => crate::nitro::public_result(run),
            Self::NitroValidatorStage {
                run,
                bundle,
                helpers,
                request,
            } => crate::nitro::private_stage(run, bundle, helpers, request),
            Self::RobinhoodValidatorControl { testnet } => {
                crate::python::robinhood_validator_control(*testnet)
            }
            Self::RobinhoodValidatorResult(run) => crate::nitro::robinhood_validator_result(run),
            Self::RobinhoodValidatorStage {
                testnet,
                run,
                bundle,
                helpers,
                request,
            } => crate::nitro::robinhood_private_stage(*testnet, run, bundle, helpers, request),
            Self::RobinhoodAdmissionResult(run) => crate::nitro::robinhood_admission_result(run),
            Self::NitroLogs {
                robinhood,
                lines,
                follow,
            } => crate::nitro::logs(*robinhood, *lines, *follow),
            Self::NitroFirewallConfirm { robinhood, token } => {
                crate::nitro::confirm(*robinhood, token)
            }
            Self::EthValidatorControl => crate::eth_validator::control(),
            Self::EthValidatorLogs { lines, follow } => crate::eth_validator::logs(*lines, *follow),
            Self::AvaxStatus => crate::avax::status(),
            Self::AvaxCheckContract {
                contract,
                allow_missing,
            } => contract.check(*allow_missing),
            Self::AvaxService { action, contract } => crate::avax::service(*action, *contract),
            Self::AvaxLogs { lines, follow } => crate::avax::logs(*lines, *follow),
            Self::AvaxIdentity { action, contract } => crate::avax::identity(*action, *contract),
            Self::AvaxFirewallConfirm { contract, token } => crate::avax::confirm(*contract, token),
            Self::Sui(command) => command.shell(),
            Self::Tron(command) => command.shell(),
            Self::SolanaNative(command) => command.shell(),

            Self::Monad(command) => command.shell(),

            Self::Hyperliquid(command) => command.shell(),
            Self::HyperliquidAqa(command) => command.shell(),
            Self::BitcoinControl { program } => crate::bitcoin::control(program),
            Self::BitcoinLogs { lines, follow } => crate::bitcoin::logs(*lines, *follow),
            Self::Rollup(command) => command.shell(),
            Self::Worker(command) => command.shell(),
            Self::EthFacts => crate::eth::NODE_FACTS.to_owned(),
            Self::EthStatus => crate::eth::status(),
            Self::EthAuthority => crate::eth_authority::control(),
            Self::EthLogs {
                layer,
                lines,
                follow,
            } => crate::eth::logs(*layer, *lines, *follow),
            Self::SolanaRpcStatus => crate::solana_rpc::status(),
            Self::SolanaRpcService { action, service } => {
                crate::solana_rpc::service(*action, *service)
            }
            Self::SolanaRpcLogs {
                source,
                lines,
                follow,
            } => crate::solana_rpc::logs(*source, *lines, *follow),
            Self::SolanaRpcFirewallConfirm { token } => crate::solana_rpc::confirm_firewall(token),
            Self::ValidatorStatus {
                rpc_port,
                firedancer,
            } => validator_status(*rpc_port, *firedancer),
            _ => unreachable!("handled in RemoteCommand::line"),
        }
    }
}

/// The Security Check's collector, which [`RemoteCommand::NodeSecurityPosture`]
/// runs from standard input: the package-cache count, the BIP-39 English
/// word list, the plain-text key search, then the posture reads that print
/// the report.
//
// bip39-english.txt is the BIP-39 English word list, unchanged, under this
// notice:
//
// Copyright (c) 2013 Marek Palatinus, Pavol Rusnak, Aaron Voisine, Sean Bowe
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the
// "Software"), to deal in the Software without restriction, including
// without limitation the rights to use, copy, modify, merge, publish,
// distribute, sublicense, and/or sell copies of the Software, and to
// permit persons to whom the Software is furnished to do so, subject to
// the following conditions:
//
// The above copyright notice and this permission notice shall be included
// in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
// IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
// CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
// TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
// SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#[cfg(feature = "node-check-pilot")]
pub const NODE_SECURITY_POSTURE_SCRIPT: &str = concat!(
    include_str!("../node-security-updates.py"),
    "\n",
    "BIP39_ENGLISH = \"\"\"\\\n",
    include_str!("../bip39-english.txt"),
    "\"\"\"\n",
    include_str!("../node-security-keys.py"),
    "\n",
    include_str!("../node-security-posture.py"),
);

/// The most [`NODE_SECURITY_POSTURE_SCRIPT`] may be. It is above the 64 KiB
/// that private input is held to: the script is public and fixed when erpc
/// is built, and the word list alone is 13 KiB of it. A test keeps the
/// script under this bound.
#[cfg(feature = "node-check-pilot")]
pub(crate) const NODE_SECURITY_POSTURE_SCRIPT_LIMIT: usize = 96 * 1024;

/// Write a validated path using the same private-directory policy as before.
pub(super) fn write_file(path: &RemotePath) -> String {
    let program = include_str!("../upload.py").replace('\'', "'\\''");
    format!(
        "sudo -n /usr/bin/python3 -I -c '{program}' '{}' \"$(id -u)\" \"$(id -g)\"",
        path.as_str(),
    )
}

fn prepare_run(prepared: &RunPrepare) -> String {
    format!(
        "sudo -n /usr/bin/python3 -I - seal '{}' '{}' \
         \"$(id -u)\" \"$(id -g)\" '{}' '{}'",
        prepared.start.run.dir(),
        prepared.start.sha256,
        prepared.runner,
        prepared.helper,
    )
}

fn start_run(start: &RunStart) -> String {
    let dir = start.run.dir();
    let id = start.run.as_str();
    format!(
        "sudo -n systemd-run --quiet --collect --unit='erpc-{id}' \
         --uid=\"$(id -u)\" --gid=\"$(id -g)\" \
         --setenv=HOME=\"$HOME\" --setenv=USER=\"$(id -un)\" \
         --property=WorkingDirectory='{dir}' \
         --property=StandardOutput='append:{dir}/log' --property=StandardError='append:{dir}/log' \
         /bin/bash '{dir}/node-run.sh' '{dir}' '{sha}' '{play}'",
        sha = start.sha256,
        play = start.play,
    )
}

fn ping(targets: &PingTargets) -> String {
    let hosts: Vec<String> = targets.0.iter().map(|h| format!("'{h}'")).collect();
    format!(
        "for h in {}; do printf '{PING_PREFIX} %s ' \"$h\"; \
         ping -n -c 3 -W 2 -q -- \"$h\" 2>/dev/null | tail -n 1; echo; done; true",
        hosts.join(" ")
    )
}

fn follow_run(run: &RunId) -> String {
    let dir = run.dir();
    let id = run.as_str();
    format!(
        "d='{dir}'; u='erpc-{id}'; i=0; \
         until [ -e \"$d/log\" ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done; \
         ( while [ ! -e \"$d/result.json\" ] && systemctl is-active --quiet \"$u\"; do sleep 1; done ) & w=$!; \
         tail -n +1 -F --pid=\"$w\" \"$d/log\" 2>/dev/null; \
         echo '{RESULT_MARKER}'; cat \"$d/result.json\" 2>/dev/null; true"
    )
}

/// [`RemoteCommand::ValidatorStatus`]'s line.
pub(super) fn validator_status(rpc_port: u16, firedancer: bool) -> String {
    let rpc = |method: &str| local_rpc(rpc_port, method);
    if firedancer {
        format!(
            "printf 'service=%s\\n' \"$(systemctl is-active firedancer 2>/dev/null)\"; \
             printf 'identity_link=%s\\n' \"$(readlink -f \"$HOME/identity.json\" 2>/dev/null)\"; \
             printf 'identity=%s\\n' \"$(/usr/bin/python3 -I /usr/local/bin/erpc-keypair.py pubkey \"$HOME/identity.json\" 2>/dev/null)\"; \
             printf 'health=%s\\n' \"$({})\"; \
             printf 'slot=%s\\n' \"$({})\"; true",
            rpc("getHealth"),
            rpc("getSlot")
        )
    } else {
        format!(
            "export PATH=\"$HOME/.local/share/solana/install/active_release/bin:$PATH\"; \
             printf 'service=%s\\n' \"$(systemctl is-active solv 2>/dev/null)\"; \
             printf 'identity_link=%s\\n' \"$(readlink -f \"$HOME/identity.json\" 2>/dev/null)\"; \
             printf 'identity=%s\\n' \"$(solana-keygen pubkey \"$HOME/identity.json\" 2>/dev/null)\"; \
             printf 'health=%s\\n' \"$({})\"; \
             printf 'slot=%s\\n' \"$({})\"; \
             pid=$(systemctl show -p MainPID --value solv 2>/dev/null); \
             printf 'running_vote=%s\\n' \"$(tr '\\0' '\\n' < /proc/$pid/cmdline 2>/dev/null | grep -A1 -x -e --vote-account -e --no-voting | tr '\\n' ' ')\"; true",
            rpc("getHealth"),
            rpc("getSlot")
        )
    }
}

/// A JSON-RPC call to the validator's port on 127.0.0.1, printing its answer.
pub(super) fn local_rpc(port: u16, method: &str) -> String {
    format!(
        "curl -s -m 5 -H 'Content-Type: application/json' \
         -d '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{method}\"}}' \
         http://127.0.0.1:{port} 2>/dev/null"
    )
}
