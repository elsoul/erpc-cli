// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use clap::Args;
use erpc_worker::manifest::LineKind;

use super::{App, deploy};

/// Arguments for `erpc worker deploy`.
#[derive(Args, Debug)]
#[allow(clippy::struct_excessive_bools, reason = "independent CLI flags")]
pub(crate) struct DeployArgs {
    #[command(flatten)]
    pub(crate) app: App,
    /// A server of your own, by address, when erpc.toml has no server for the environment: Ubuntu or Debian with systemd and nftables, reached as root or a user with passwordless sudo; the worker's firewall then drops every inbound connection to it but SSH, the app's port when `firewall.app_allow` lists someone and, with --udp, the UDP Forwarding line's port.
    #[arg(long, value_name = "ADDRESS")]
    pub(crate) host: Option<String>,
    /// The account to log in to on --host.
    #[arg(long, value_name = "USER", requires = "host")]
    pub(crate) user: Option<String>,
    /// The SSH port on --host.
    #[arg(long, value_name = "PORT", requires = "host")]
    pub(crate) port: Option<u16>,
    /// The SSH host key fingerprint --host should offer, instead of being asked.
    #[arg(long, value_name = "SHA256:…")]
    pub(crate) fingerprint: Option<String>,
    // `--vps` and `--new-vps` are the names these two had before, and
    // still work.
    /// An ERPC Worker of the account, by its id (a bare-metal server goes in with --host).
    #[arg(
        long = "server",
        id = "server",
        alias = "vps",
        value_name = "ID",
        conflicts_with = "host"
    )]
    pub(crate) vps: Option<i64>,
    /// Start a new hourly ERPC Worker for it (its price is shown first).
    /// For an environment erpc.toml has nothing for yet, it is started in
    /// the ERPC account, which keeps the environment from then on, and it
    /// needs a terminal. An app with a wallet goes there too, and so do
    /// --plan and a data line, started there; --inline or --vault keep
    /// the environment out of the account, and so do --udp and
    /// --forget-line, for now.
    #[arg(long = "new-server", alias = "new-vps", conflicts_with_all = ["host", "server"])]
    pub(crate) new_vps: bool,
    /// The region of a new ERPC Worker (default: nearest by this machine's time zone).
    #[arg(long, value_name = "REGION")]
    pub(crate) region: Option<String>,
    /// The hourly plan of a new ERPC Worker, by product id (default: the
    /// cheapest). Started in the ERPC account by the vCPUs its name says
    /// alone, at the account's price for that size; when that is not free
    /// now, another size or region is offered, each asked, never under
    /// --yes.
    #[arg(long, value_name = "PRODUCT_ID")]
    pub(crate) plan: Option<String>,
    /// Start an hourly gRPC line that lets in the server, and set
    /// `GRPC_ENDPOINT` to it (its price is shown first).
    #[arg(long)]
    pub(crate) grpc: bool,
    /// The hourly plan of the gRPC line, by product id (default: the cheapest).
    #[arg(long, value_name = "PRODUCT_ID", requires = "grpc")]
    pub(crate) grpc_plan: Option<String>,
    /// Start an hourly Shreds line that lets in the server, and set
    /// `SHREDS_ENDPOINT` to it (its price is shown first).
    #[arg(long)]
    pub(crate) shreds: bool,
    /// The hourly plan of the Shreds line, by product id (default: the cheapest).
    #[arg(long, value_name = "PRODUCT_ID", requires = "shreds")]
    pub(crate) shreds_plan: Option<String>,
    /// Start an hourly Unlimited RPC in the server's region, let the
    /// server in, and send transactions through it
    /// (`SOLANA_SEND_RPC_ENDPOINT`; its price is shown first).
    #[arg(long)]
    pub(crate) unlimited: bool,
    /// The hourly plan of the Unlimited RPC, by product id (default: the cheapest).
    #[arg(long, value_name = "PRODUCT_ID", requires = "unlimited")]
    pub(crate) unlimited_plan: Option<String>,
    /// Start an hourly UDP Forwarding line for the server: raw shreds sent
    /// over UDP to a port of its own, which the app gets as
    /// `SHREDS_UDP_BIND` (its price is shown first).
    #[arg(long)]
    pub(crate) udp: bool,
    /// The hourly plan of the UDP Forwarding line, by product id (default: the cheapest, Standard; Premium is the other).
    #[arg(long, value_name = "PRODUCT_ID", requires = "udp")]
    pub(crate) udp_plan: Option<String>,
    /// The UDP port the shreds are sent to on the server, 1024 or above (default: the port of the line on record, else 10001).
    #[arg(long, value_name = "PORT", requires = "udp", value_parser = clap::value_parser!(u16).range(1024..))]
    pub(crate) udp_port: Option<u16>,
    /// The ERPC region the shreds are sent from (default: the server's).
    #[arg(long, value_name = "REGION", requires = "udp")]
    pub(crate) udp_region: Option<String>,
    /// Open the UDP port to any IPv4 address when ERPC names no address the line sends from, for this deploy: with --udp, or alone for an environment kept in the ERPC account, whose record holds the UDP Forwarding line. Without this the port then stays closed: a port open to any address takes in whatever anyone sends it, and the firewall is all that tells the line's shreds from a stranger's.
    // Without --udp it is taken for an environment kept in the ERPC
    // account alone: a command line refused for it is read again
    // without the requirement ([`any_source_alone`]).
    #[arg(long, requires = "udp")]
    pub(crate) udp_any_source: bool,
    /// For a new environment: keep its server facts in this 1Password
    /// vault, not in the ERPC account (default, for a new environment not
    /// started in the ERPC account: the one `erpc login` keeps the
    /// session in, when that is 1Password).
    #[arg(long, value_name = "VAULT_ID", conflicts_with = "inline")]
    pub(crate) vault: Option<String>,
    /// For a new environment: keep its server facts in erpc.toml, not in
    /// the ERPC account.
    #[arg(long)]
    pub(crate) inline: bool,
    /// Take a data line off the record first, by its id: one ended
    /// outside erpc (in the dashboard) that deploy waits for. Repeatable.
    #[arg(long, value_name = "LINE_ID")]
    pub(crate) forget_line: Vec<String>,
    /// Do everything that needs neither the key nor a secret (the
    /// server, its firewall, the lines, the release on the server) and
    /// start nothing; the next deploy hands them over and starts it.
    #[arg(long)]
    pub(crate) prepare: bool,
    /// Go ahead without asking: a new ERPC Worker's or line's price is said, not
    /// asked (it is paid from ERPC Credit; a line the deploy offers to end
    /// is still asked about, and so are a server on record, never reached,
    /// that is not on the account signed in to, a new ERPC Worker for an
    /// environment kept in the ERPC account that the command line does
    /// not ask for with --new-server, and its lines, every line of an
    /// environment kept there whose record names a server and no deploy,
    /// and the first login to a server kept in the ERPC account, at a
    /// terminal).
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
}

impl DeployArgs {
    pub(super) fn into_where(self) -> (App, deploy::Where, bool) {
        let Self {
            app,
            host,
            user,
            port,
            fingerprint,
            vps,
            new_vps,
            region,
            plan,
            grpc,
            grpc_plan,
            shreds,
            shreds_plan,
            unlimited,
            unlimited_plan,
            udp,
            udp_plan,
            udp_port,
            udp_region,
            udp_any_source,
            vault,
            inline,
            forget_line,
            prepare,
            yes,
        } = self;
        let at = deploy::Where {
            host,
            user,
            port,
            fingerprint,
            vps,
            new_vps,
            region,
            plan,
            lines: [
                (LineKind::Grpc, grpc, grpc_plan),
                (LineKind::Shreds, shreds, shreds_plan),
                (LineKind::Udp, udp, udp_plan),
                (LineKind::Unlimited, unlimited, unlimited_plan),
            ]
            .into_iter()
            .filter(|(_, asked, _)| *asked)
            .map(|(kind, _, plan)| (kind, plan))
            .collect(),
            udp_port,
            udp_region,
            udp_any_source,
            vault,
            inline,
            forget_lines: forget_line,
            starts: deploy::Starts::from_yes(yes),
            upto: deploy::Upto::from_prepare(prepare),
            kept: None,
        };
        (app, at, yes)
    }
}
