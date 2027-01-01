// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{KeyFilePath, PingTargets, RemotePath, RunId, RunPrepare, RunStart};

/// A command erpc runs on a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteCommand {
    /// Hash-bound isolated Kaia endpoint-node controller.
    KaiaControl(crate::kaia::Control),
    /// Fixed Kaia journal selection.
    KaiaLogs {
        /// Maximum requested journal lines.
        lines: u32,
        /// Whether to continue streaming new records.
        follow: bool,
    },
    /// Confirm the owned Kaia firewall run and exact bundle.
    KaiaFirewallConfirm {
        /// Isolated owner-qualified entrypoint.
        control: crate::kaia::Control,
        /// Exact immutable firewall run and bundle receipt.
        token: crate::firewall::FirewallToken,
    },
    /// The kernel and machine: `uname -srm`.
    Uname,
    /// Owned Polygon native lifecycle or read-only journal operation.
    Polygon(crate::polygon::Command),
    /// The distribution: `/etc/os-release`.
    OsRelease,
    /// Writes standard input to a login-private regular file. An isolated root
    /// initializer creates traversable, root-owned namespace ancestors and a
    /// private login-owned leaf without adopting unsafe existing paths. Under
    /// `/opt/erpc/uploads` it takes two shapes only, streamed without a bound:
    /// the agent or restic as one file in `agent/` or `restic/`, and a
    /// worker's release in `<worker>/<release>/…`, nested as shipped, with
    /// every directory from the release down the login's; any other shape
    /// there is refused before anything is read or created. A path outside
    /// `/opt/erpc/uploads` takes a run's rules (`/opt/erpc/runs/<run>/<file>`):
    /// a bounded file in its one directory.
    WriteFile(RemotePath),
    /// The SHA-256 of a file, to check what was written arrived whole.
    Sha256(RemotePath),
    /// Removes one file erpc wrote.
    Remove(RemotePath),
    /// Starts a run's `node-run.sh` as a transient systemd unit, as the login
    /// user, so it carries on if the connection drops.
    StartRun(RunStart),
    /// Seals the SHA-bound upload before systemd opens its log. The isolated
    /// preparation program is supplied on standard input.
    PrepareRun(RunPrepare),
    /// Prints a run's log as it grows until the run ends, then
    /// [`super::RESULT_MARKER`] and its `result.json`. Attaches to a run that is
    /// already going, or reprints one that ended.
    FollowRun(RunId),
    /// Pings each host three times from the node and prints, for each, a
    /// line of [`super::PING_PREFIX`], the host and `ping`'s last summary line.
    Ping(PingTargets),
    /// The validator's state, as `key=value` lines: `service` (its unit's
    /// systemd state), `identity_link` (where `identity.json` leads),
    /// `identity` (its public key), and `health` and `slot` from the local
    /// RPC port. Run as `solv`.
    ValidatorStatus {
        /// The validator's RPC port, bound to 127.0.0.1.
        rpc_port: u16,
        /// The full Firedancer: the `firedancer` unit, the identity read with
        /// erpc's keypair helper (the host has no Solana CLI), and no command
        /// line to read the voting flag from.
        firedancer: bool,
    },
    /// [`super::FREE_DISKS_SCRIPT`]: which disks hold nothing and may become the
    /// validator's.
    FreeDisks,
    /// Prints a keypair file, to read it once into 1Password. Its output is
    /// a secret: the caller wipes it.
    ReadKeyFile(KeyFilePath),
    /// Restarts the `solv` service, so the validator starts from the startup
    /// script as it is now.
    RestartSolv,
    /// The host's facts as `key=value` lines: machine, memory, processors,
    /// free space, systemd's version, whether there is a TPM, and the address
    /// erpc's connection comes from.
    NodeFacts,
    /// Original Arc host operations through an externally authenticated helper.
    ArcControl(crate::arc::Control),
    /// An Arc node's journal.
    ArcLogs {
        /// Which layer.
        layer: crate::arc::Layer,
        /// How many lines from the end.
        lines: u32,
        /// Keep printing new lines.
        follow: bool,
    },
    /// Dedicated Arc validator preparation runtime journals, separate from RPC.
    ArcValidatorLogs {
        /// Original native component to inspect.
        layer: crate::arc::Layer,
        /// Bounded journal tail requested by the caller.
        lines: u32,
        /// Stream new journal lines.
        follow: bool,
    },
    /// An Ethereum node's facts as `key=value` lines: the OS, machine,
    /// memory, processors, the x86-64-v3 features, free space, and the
    /// address erpc's connection comes from.
    EthFacts,
    /// NEAR owner-checked lifecycle operation.
    NearControl {
        /// Closed operation.
        action: crate::near::Action,
        /// Bounded public ownership contract.
        contract: crate::near::Contract,
    },
    /// NEAR service journal.
    NearLogs {
        /// Number of lines.
        lines: u32,
        /// Continue following.
        follow: bool,
    },
    /// Confirm the exact NEAR firewall operation over fresh SSH.
    NearFirewallConfirm {
        /// Caller-owned operation token.
        token: crate::firewall::FirewallToken,
    },
    /// Nitro follower control request, with concealed credentials only on stdin.
    NitroControl,
    /// Dedicated BSC controller with the public request on stdin.
    BscControl(crate::bsc::Control),
    /// Read the fixed BSC journal.
    BscLogs {
        /// Maximum recent lines.
        lines: u32,
        /// Continue following output.
        follow: bool,
    },
    /// Confirm the exact BSC firewall preparation through fresh SSH.
    BscFirewallConfirm {
        /// Isolated owner-qualified entrypoint.
        control: crate::bsc::Control,
        /// Caller-owned run and bundle identity.
        token: crate::firewall::FirewallToken,
    },
    /// Original Arbitrum assertion-validator controller; private input is stdin only.
    NitroValidatorControl,
    /// Read a successful sealed run public result without trusting task logs.
    NitroValidatorResult(RunId),
    /// Private original-wallet pre-stage through one completed authenticated run.
    /// Only public source/result hashes are arguments; the secret stays on stdin.
    NitroValidatorStage {
        /// Successful original public authorization run.
        run: RunId,
        /// Exact compiled bundle digest.
        bundle: String,
        /// Complete carried helper profile digest.
        helpers: String,
        /// Public authorization request digest.
        request: String,
    },
    /// Original Robinhood Defensive host controller in its fixed network namespace.
    RobinhoodValidatorControl {
        /// Testnet selects only the independently qualified testnet namespace.
        testnet: bool,
    },
    /// Read a completed Defensive run; request digest binds its exact network.
    RobinhoodValidatorResult(RunId),
    /// Original Robinhood private custody/provider input through a sealed run.
    RobinhoodValidatorStage {
        /// Fixed network profile; never inferred from a private request.
        testnet: bool,
        /// Completed public authorization run.
        run: RunId,
        /// Complete bundle digest.
        bundle: String,
        /// Complete helper digest.
        helpers: String,
        /// Original public request digest.
        request: String,
    },
    /// Read the exact completed Robinhood admission observation, without native changes.
    RobinhoodAdmissionResult(RunId),
    /// Logs from dedicated Nitro follower services.
    NitroLogs {
        /// Closed choice of Robinhood or Arbitrum family.
        robinhood: bool,
        /// Number of lines.
        lines: u32,
        /// Continue following the journal.
        follow: bool,
    },
    /// Confirm an exact Nitro firewall operation through fresh SSH.
    NitroFirewallConfirm {
        /// Closed choice of Robinhood or Arbitrum family.
        robinhood: bool,
        /// Exact caller-owned operation and bundle.
        token: crate::firewall::FirewallToken,
    },
    /// Fixed validator controller; all request content goes on stdin.
    EthValidatorControl,
    /// Journal of the validator and its owned supporting clients.
    EthValidatorLogs {
        /// Number of recent lines.
        lines: u32,
        /// Follow new messages.
        follow: bool,
    },
    /// Avalanche public health and validation observations.
    AvaxStatus,
    /// Read-only remote contract preflight.
    AvaxCheckContract {
        /// Expected ownership.
        contract: crate::avax::Contract,
        /// Allow an empty host only during init.
        allow_missing: bool,
    },
    /// Avalanche ordered service operation.
    AvaxService {
        /// Required remote ownership.
        contract: crate::avax::Contract,
        /// Service action.
        action: crate::arc::Action,
    },
    /// Avalanche journal.
    AvaxLogs {
        /// Recent journal line count.
        lines: u32,
        /// Stream new records.
        follow: bool,
    },
    /// Avalanche identity custody over stdin/stdout.
    AvaxIdentity {
        /// Required remote ownership.
        contract: crate::avax::Contract,
        /// Custody operation.
        action: crate::avax::IdentityAction,
    },
    /// Avalanche firewall confirmation.
    AvaxFirewallConfirm {
        /// Exact operation and bundle submitted by the caller.
        token: crate::avax::FirewallToken,
        /// Required remote ownership.
        contract: crate::avax::Contract,
    },
    /// TRON operation with immutable public ownership.
    Tron(crate::tron::Command),
    /// Dedicated native Solana ownership and stdin lifecycle operations.
    SolanaNative(crate::solana_native::Command),

    /// Monad native controller and bounded journals.
    Monad(crate::monad::Command),

    /// Authenticated Hyperliquid non-validator controller.
    Hyperliquid(crate::hyperliquid::Command),
    /// Authenticated separate AQA publisher controller.
    HyperliquidAqa(crate::hyperliquid_aqa::Command),
    /// Sui node probe or lifecycle operation.
    Sui(crate::sui::Command),
    /// Owned Bitcoin controller, with all request fields on stdin.
    BitcoinControl {
        /// Fixed controller source carried by the compiled chain backend. This
        /// is public program text, never request data or a secret. The SSH
        /// operation rejects any bytes outside its pinned source digest.
        program: &'static str,
    },
    /// Bitcoin's journal after ownership verification.
    BitcoinLogs {
        /// Lines to read.
        lines: u32,
        /// Follow new lines.
        follow: bool,
    },
    /// Closed follower commands; contracts and credentials travel on stdin.
    Rollup(crate::rollup::Command),
    /// An erpc worker: its agent, its `ctl` verbs, its journal.
    Worker(crate::worker::Command),
    /// An Ethereum node's state as `key=value` lines, from its own ports.
    EthStatus,
    /// Original Ethereum RPC authority; closed public request supplied on stdin.
    EthAuthority,
    /// An Ethereum node's journal.
    EthLogs {
        /// Which layer.
        layer: crate::arc::Layer,
        /// How many lines from the end.
        lines: u32,
        /// Keep printing new lines.
        follow: bool,
    },
    /// A Solana RPC node's state as `key=value` lines, its identity read the
    /// way its validator unit makes it.
    SolanaRpcStatus,
    /// Starts, stops or restarts a Solana RPC node's validator or Old
    /// Faithful.
    SolanaRpcService {
        /// What to do.
        action: crate::arc::Action,
        /// To which service.
        service: crate::solana_rpc::Service,
    },
    /// A Solana RPC node's validator log, or a unit's journal.
    SolanaRpcLogs {
        /// Which log.
        source: crate::solana_rpc::LogSource,
        /// How many lines from the end.
        lines: u32,
        /// Keep printing new lines.
        follow: bool,
    },
    /// Confirms a Solana RPC node's new firewall table from a fresh
    /// connection.
    SolanaRpcFirewallConfirm {
        /// Exact operation and submitted bundle.
        token: crate::firewall::FirewallToken,
    },
    /// Puts the public key on standard input in the login user's
    /// `authorized_keys`.
    VpsAuthorizeKey,
    /// Turns password logins off; standard input's first line is the login
    /// password, for `sudo` if it asks.
    VpsHarden,
    /// Allows SSH only from a list of addresses, under a rollback timer.
    VpsAllowSsh(crate::vps::AllowList),
    /// Keeps the allow list just applied, from a fresh connection.
    VpsConfirmAllow,
    /// Takes the allow list away.
    VpsOpenSsh,
    /// Fixed read-only listener and nftables table observations.
    #[cfg(feature = "node-check-pilot")]
    NodeSecurityPosture,
    /// The address the connection comes from, as `controller=<address>`.
    VpsController,
}
