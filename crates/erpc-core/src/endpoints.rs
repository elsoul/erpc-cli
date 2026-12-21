// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The single source of truth for every host `erpc` is allowed to contact.
//!
//! Two controls share this list:
//!
//! 1. Before a commit, `scripts/check-endpoints.sh` extracts these literals and
//!    refuses any other URL in a tracked text file, so a new destination cannot
//!    enter the repository without a reviewer seeing this file change.
//! 2. [`ensure_service_url`] accepts the application hosts returned by
//!    [`all_hosts`], excluding documentation and scoped node destinations.
//!    Every ERPC request URL `erpc` builds is a constant, and tests check each one. At runtime
//!    it is called before a page is opened in a browser. Which hosts may
//!    receive the access token, and which the refresh token, is much
//!    narrower, and lives in `erpc-auth`'s allowlist.
//!
//! What this does and does not buy. Because ERPC's own endpoints are
//! compile-time constants and are never read from configuration or environment
//! variables, a tampered config file cannot redirect ERPC traffic. It does
//! **not** stop a malicious dependency, which can open its own socket without
//! consulting this module; there is no egress sandbox here.
//!
//! **Not covered:** node endpoints the operator names themselves, such as
//! `erpc check rpc --url` (validated by [`ensure_user_supplied_url`] for shape
//! and scheme only), and in CI the GitHub Actions runner's
//! `ACTIONS_ID_TOKEN_REQUEST_URL` during direct OIDC exchange in
//! `erpc worker deploy` (required to be `https` with no userinfo, redirects
//! disabled, receiving only `ACTIONS_ID_TOKEN_REQUEST_TOKEN` to mint an
//! assertion for `https://user-api.erpc.global/v1/oauth/token`).

use std::fmt;

/// ERPC service hosts. These receive credentials, so the list is deliberately short.
pub const SERVICE_HOSTS: &[&str] = &[
    "auth-api.erpc.global",
    "user-api.erpc.global",
    "mcp-user-api.erpc.global",
    "x402.erpc.global",
    "edge.erpc.global",
    "eth.erpc.global",
];

/// Hosts opened in the operator's browser. No credential is ever sent by `erpc`.
pub const BROWSER_HOSTS: &[&str] = &[
    "dashboard.erpc.global",
    "erpc.global",
    "github.com",
    "x.com",
];

/// Release distribution and update checks. No credential is sent.
pub const DISTRIBUTION_HOSTS: &[&str] = &[
    // Public follower bootstrap metadata, bounded and pinned before node downloads.
    "chain.base.org",
    "datadirs.optimism.io",
    "mainnet-v2-snapshots.base.org",
    "sepolia-v2-snapshots.base.org",
    "install.erpc.global",
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "bitcoincore.org",
];

/// Build and CI tooling. Contacted by cargo, npm and workflows, never by the binary.
pub const TOOLING_HOSTS: &[&str] = &[
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "sh.rustup.rs",
    "registry.npmjs.org",
    // Jito's region table, read by the scheduled job that checks the
    // region data erpc carries against it.
    "docs.jito.wtf",
    // Claude, called by the scheduled maintenance workflow (maintenance/)
    // with a federated token; also the audience of its GitHub OIDC token.
    "api.anthropic.com",
];

/// Hosts the scheduled maintenance workflows (`maintenance/`, `.github/`)
/// contact from CI, and erpc never does. [`all_hosts`] leaves them out, so
/// [`ensure_service_url`] and [`is_allowed_host`] refuse them, and the
/// endpoint gate accepts them only in `maintenance/` files that are not
/// prose. Workflows pass such URLs as secrets, never as literals.
pub const CI_HOSTS: &[&str] = &[
    // The Discord incoming webhook the maintenance workflow posts its
    // report notice to.
    "discord.com",
    // ERPC AI, called by the maintenance workflows' report and review jobs
    // with a federated token when an ERPC rule is set; also the audience of
    // their GitHub OIDC token.
    "ai.erpc.global",
];

/// Hosts the federation GitHub Action (`.github/actions/federation/`)
/// contacts from other people's CI jobs, and erpc never does. [`all_hosts`]
/// leaves them out, so [`ensure_service_url`] and [`is_allowed_host`] refuse
/// them, and the endpoint gate accepts them only in that directory's files
/// that are not prose. The Action runs in jobs that hold `id-token: write`,
/// so this list is its own: a host in [`CI_HOSTS`] only is refused in the
/// Action's files, as a host here only is refused in `maintenance/`.
pub const ACTION_HOSTS: &[&str] = &[
    // ERPC AI: the Action exchanges the job's GitHub OIDC token there and
    // leaves the credential for the steps after it; also the audience of
    // that token.
    "ai.erpc.global",
];

/// Solana public observations. The legacy native transaction helper uses only
/// testnet; the registration observer reads both clusters without signing.
/// No ERPC credential is sent.
pub const CLUSTER_HOSTS: &[&str] = &["api.testnet.solana.com", "api.mainnet-beta.solana.com"];

/// Services that answer with the address a request came from, and nothing
/// else. `erpc ai` may run `curl` on one of them on the operator's machine
/// without asking, to learn the operator's public address. erpc itself never
/// contacts them, so [`all_hosts`] leaves them out.
pub const ADDRESS_ECHO_HOSTS: &[&str] = &[
    "api.ipify.org",
    "api64.ipify.org",
    "checkip.amazonaws.com",
    "icanhazip.com",
    "ifconfig.co",
    "ifconfig.me",
];

/// Sentry ingest hosts the installer worker (`installer/`) may send its own
/// error reports to, as `(prefix, suffix)` pairs like [`HOST_PATTERNS`]:
/// `o<org id>` followed by Sentry's ingest domain, unregioned or regional.
/// The worker refuses a DSN naming any other host. erpc itself never contacts
/// them, so [`is_allowed_host`] does not read this list, and the endpoint
/// gate accepts them only in `installer/` files that are not prose.
pub const WORKER_REPORT_HOST_PATTERNS: &[(&str, &str)] = &[
    ("o", ".ingest.sentry.io"),
    ("o", ".ingest.de.sentry.io"),
    ("o", ".ingest.us.sentry.io"),
];

/// Host prefixes allowed with any suffix label, for the snapshot mirror pool.
/// An entry `("solana-snapshot-", ".erpc.global")` matches
/// `solana-snapshot-ams.erpc.global` but not `evil-solana-snapshot-x.other`.
pub const HOST_PATTERNS: &[(&str, &str)] = &[("solana-snapshot-", ".erpc.global")];

/// Hosts that may be *linked from documentation* and from nowhere else,
/// except that a host also in [`CI_HOSTS`] or [`ACTION_HOSTS`] may be named
/// by the code that list is for.
///
/// `erpc` never contacts these; they exist so that the egress gate can apply
/// one rule to the whole repository ("every URL names a declared host")
/// instead of trying to tell a prose link from an instruction, which is a
/// judgement a text matcher makes badly. Adding a reference means adding it
/// here, which is cheap and visible.
///
/// Not usable by [`ensure_service_url`]: these are not ERPC destinations.
/// Keep this list to hosts something actually links today. A grant held "in
/// case" is a standing permission nobody is reviewing.
pub const DOCUMENTATION_HOSTS: &[&str] = &[
    // Also in CI_HOSTS and ACTION_HOSTS (CI code calls it); listed here for
    // the links in the Action's README, in SECURITY.md and in
    // docs/public-hosts.md.
    "ai.erpc.global",
    "nginx.org",
    "www.rfc-editor.org",
    "www.1password.dev",
    "docs.sigstore.dev",
    "docs.kernel.org",
    "docs.docker.com",
    "www.rabbitmq.com",
    "storage.googleapis.com",
    "docs.rs",
    "www.iana.org",
    "www.apache.org",
    "www.contributor-covenant.org",
    "keepachangelog.com",
    "semver.org",
    "elsoul.nl",
    "labo.elsoul.nl",
    // The chains' own documentation, linked from the assistant's skills.
    "docs.arc.io",
    "docs.anza.xyz",
    "docs.firedancer.io",
    "reth.rs",
    "lighthouse-book.sigmaprime.io",
    "build.avax.network",
    "docs.sui.io",
    // Official sources in the chain deployment research.
    "solana.com",
    "ethereum.org",
    "blog.ethereum.org",
    "docs.arbitrum.io",
    "docs.base.org",
    "docs.optimism.io",
    "docs.robinhood.com",
    "docs.soneium.org",
    "snapshot-explorer.arbitrum.io",
    "docs.bnbchain.org",
    "www.bnbchain.org",
    "testnet-staking.bnbchain.org",
    "docs.kaia.io",
    "docs.monad.xyz",
    // Also allowed in Monad node templates below; never controller HTTP destinations.
    "pkg.category.xyz",
    "bucket.monadinfra.com",
    "docs.polygon.technology",
    "forum.polygon.technology",
    "hyperliquid.gitbook.io",
    "bitcoin.org",
    "developer.bitcoin.org",
    "developers.tron.network",
    "docs.near.org",
    "downloads.avax.network",
    "near.org",
    "snapshots.node.kaia.io",
    "tronprotocol.github.io",
    "nileex.io",
    "packages.ubuntu.com",
    "www.freedesktop.org",
    // GitHub Actions' OIDC issuer, named in the maintenance agent's setup
    // (maintenance/README.md) as the federation issuer; never contacted.
    "token.actions.githubusercontent.com",
];

/// Destinations used by carried chain templates, network catalogs and the
/// Solana region table. `scripts/check-endpoints.sh` defines their exact source
/// paths and chain-specific transport restrictions.
///
/// Node declarations do not grant ERPC service access or session credentials;
/// [`all_hosts`] excludes this list. A host used by a controller must be
/// separately declared for its controller purpose.
pub const NODE_HOSTS: &[&str] = &[
    // Official native Solana gossip rendezvous; no controller credentials.
    "entrypoint.mainnet-beta.solana.com",
    "entrypoint2.mainnet-beta.solana.com",
    "entrypoint3.mainnet-beta.solana.com",
    "entrypoint4.mainnet-beta.solana.com",
    "entrypoint5.mainnet-beta.solana.com",
    "entrypoint.testnet.solana.com",
    "entrypoint2.testnet.solana.com",
    "entrypoint3.testnet.solana.com",
    // Exact dated compiler components for isolated Agave source builds.
    "static.rust-lang.org",
    // Monad signed APT package and Foundation bootstrap/configuration artifacts.
    "pkg.category.xyz",
    "bucket.monadinfra.com",
    // Polygon migrated genesis and keyless package-verification material.
    "storage.googleapis.com",
    "tuf-repo-cdn.sigstore.dev",
    "rekor.sigstore.dev",
    // Literal certificate issuer identity; verification does not authenticate to it.
    "token.actions.githubusercontent.com",
    // Exact official Kaia live-pruned snapshot object host.
    "kaia-chaindata-r2-logging.kaia-foundation.workers.dev",
    // Hyperliquid's public, network-specific supervisor artifacts and observations.
    "binaries.hyperliquid.xyz",
    "binaries.hyperliquid-testnet.xyz",
    "api.hyperliquid.xyz",
    "api.hyperliquid-testnet.xyz",
    "rpc.hyperliquid.xyz",
    "rpc.hyperliquid-testnet.xyz",
    // Fixed public reference-rate feeds used by the qualified AQA native publisher.
    "fred.stlouisfed.org",
    "markets.newyorkfed.org",
    "data.financialresearch.gov",
    // Read-only TRON membership, permission, genesis and synchronization checks.
    "api.trongrid.io",
    "nile.trongrid.io",
    // Qualified OP-family clients: immutable images and public transaction sequencers.
    "us-docker.pkg.dev",
    "mainnet-sequencer.optimism.io",
    "sepolia-sequencer.optimism.io",
    "mainnet-sequencer.base.org",
    "sepolia-sequencer.base.org",
    "rpc.soneium.org",
    "rpc.minato.soneium.org",
    // Public BSC snapshot bucket linked by the official pinned catalog.
    "pub-c0627345c16f47ab858c9469133073a8.r2.dev",
    // Sui bootstrap tools and public state-sync peers, selected by network.
    "fullnode.mainnet.sui.io",
    "fullnode.testnet.sui.io",
    "formal-snapshot.mainnet.sui.io",
    "formal-snapshot.testnet.sui.io",
    "checkpoints.mainnet.sui.io",
    "checkpoints.testnet.sui.io",
    "mel-00.mainnet.sui.io",
    "ewr-00.mainnet.sui.io",
    "yto-tnt-ssfn-01.testnet.sui.io",
    "yto-tnt-ssfn-00.testnet.sui.io",
    "rpc.mainnet.near.org",
    "rpc.testnet.near.org",
    // NEAR public configuration and Testnet genesis archives.
    "s3-us-west-1.amazonaws.com",
    // Nitro's fixed official metadata, image registry and follower endpoints.
    "raw.githubusercontent.com",
    "cdn.robinhood.com",
    "snapshot.arbitrum.foundation",
    "docker.io",
    "registry-1.docker.io",
    "auth.docker.io",
    "feed.mainnet.chain.robinhood.com",
    "feed.testnet.chain.robinhood.com",
    "delayed-feed.mainnet.chain.robinhood.com",
    "sequencer.mainnet.chain.robinhood.com",
    "sequencer.testnet.chain.robinhood.com",
    // The cluster's public metrics, which the validator service reports to.
    "metrics.solana.com",
    // Jito defaults written into the startup scripts when no region is set.
    "ny.testnet.block-engine.jito.wtf",
    "ny.testnet.bam.jito.wtf",
    "frankfurt.mainnet.block-engine.jito.wtf",
    // The rest of the Jito region table: block engines, relayers and BAM
    // endpoints, one of which is written into a host's startup script.
    "mainnet.block-engine.jito.wtf",
    "amsterdam.mainnet.block-engine.jito.wtf",
    "dublin.mainnet.block-engine.jito.wtf",
    "london.mainnet.block-engine.jito.wtf",
    "ny.mainnet.block-engine.jito.wtf",
    "slc.mainnet.block-engine.jito.wtf",
    "singapore.mainnet.block-engine.jito.wtf",
    "tokyo.mainnet.block-engine.jito.wtf",
    "testnet.block-engine.jito.wtf",
    "dallas.testnet.block-engine.jito.wtf",
    "dallas.testnet.relayer.jito.wtf",
    "ny.testnet.relayer.jito.wtf",
    "dallas.testnet.bam.jito.wtf",
    // Old Faithful: the archive a Solana Index RPC node's faithful-cli
    // reads epochs from. Its public RPC is also a CLI observation destination
    // and is declared in CLUSTER_HOSTS above.
    "files.old-faithful.net",
    // A public snapshot mirror (Cloudflare R2, run by Avorio Network) a
    // Solana RPC node may fetch its first snapshot from, beside the ERPC
    // mirrors.
    "snapshots.avorio.network",
    // Ethereum: where Reth's snapshot is listed and downloaded from, and
    // the checkpoint server Lighthouse starts from (Sigma Prime's).
    "snapshots.reth.rs",
    "snapshots-r2.reth.rs",
    "mainnet.checkpoint.sigp.io",
    "hoodi.checkpoint.sigp.io",
    // Arc: the public relays the consensus layer follows, the first of
    // which the execution layer also forwards transactions to.
    "rpc.testnet.arc.io",
    "rpc.drpc.testnet.arc.io",
    "rpc.blockdaemon.testnet.arc.io",
    "rpc.mainnet.arc.io",
    "rpc.drpc.mainnet.arc.io",
    "rpc.blockdaemon.mainnet.arc.io",
    "rpc.quicknode.mainnet.arc.io",
];

/// Loopback hosts, where plaintext `http`/`ws` is allowed: the OAuth redirect
/// listener, `erpc mcp serve --http`, and closed native loopback profiles.
/// Polygon validator financial dependencies still require TLS in their native
/// configuration; distinct fixed IP SANs separate each server authority.
///
/// An IPv6 literal must be bracketed in a URL, so `[::1]` is the form that
/// reaches this list; a bare `::1` is rejected as malformed before the list is
/// consulted.
pub const LOOPBACK_HOSTS: &[&str] = &[
    "127.0.0.1",
    "127.0.0.10",
    "127.0.0.11",
    "127.0.0.12",
    "127.0.0.13",
    "127.0.0.14",
    "localhost",
    "[::1]",
];

/// Dedicated Ethereum validator TLS audiences. These are accepted only in its
/// carried validator helpers and dedicated regressions, over HTTPS; they are
/// not general ERPC endpoints.
pub const ETH_VALIDATOR_LOCAL_HOSTS: &[&str] = &["127.0.0.2", "127.0.0.3"];

/// Why a URL was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointError {
    /// The string did not parse as an absolute URL.
    Malformed,
    /// The scheme is not permitted for this host.
    Scheme(String),
    /// The URL carries a username or password.
    Userinfo,
    /// The host is not in the allowlist in this module.
    HostNotAllowed(String),
    /// A non-loopback URL named an explicit port.
    Port(u16),
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => write!(f, "not an absolute URL"),
            Self::Scheme(s) => write!(f, "scheme `{s}` is not allowed; use https or wss"),
            Self::Userinfo => write!(f, "URL must not carry a username or password"),
            Self::HostNotAllowed(h) => write!(
                f,
                "host `{h}` is not in the endpoint allowlist (crates/erpc-core/src/endpoints.rs)"
            ),
            Self::Port(p) => write!(f, "explicit port `{p}` is not allowed for a service host"),
        }
    }
}

impl std::error::Error for EndpointError {}

/// Hosts `erpc` may contact, for the pre-commit gate and diagnostics.
///
/// Excludes documentation links and the separately scoped node/validator lists.
#[must_use]
pub fn all_hosts() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = SERVICE_HOSTS
        .iter()
        .chain(BROWSER_HOSTS)
        .chain(DISTRIBUTION_HOSTS)
        .chain(TOOLING_HOSTS)
        .chain(CLUSTER_HOSTS)
        .chain(LOOPBACK_HOSTS)
        .copied()
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// True when `host` is loopback.
#[must_use]
pub fn is_loopback(host: &str) -> bool {
    LOOPBACK_HOSTS.contains(&host)
}

/// True when `host` is allowed, either exactly or through a pattern.
#[must_use]
pub fn is_allowed_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if all_hosts().contains(&host) {
        return true;
    }
    HOST_PATTERNS.iter().any(|(prefix, suffix)| {
        host.len() > prefix.len() + suffix.len()
            && host.starts_with(prefix)
            && host.ends_with(suffix)
            // the wildcard label must not itself contain a dot
            && !host[prefix.len()..host.len() - suffix.len()].contains('.')
    })
}

/// ERPC's shared RPC; an API key goes after it as `?api-key=…`.
pub const SHARED_RPC_URL: &str = "https://edge.erpc.global";

/// Ethereum mainnet shared RPC with the operator's ERPC API key.
pub const ETH_RPC_URL: &str = "https://eth.erpc.global";

/// Fixed x402 RPC resources. Account credentials must never accompany payment.
pub const X402_SOLANA_URL: &str = "https://x402.erpc.global/v1/solana-mainnet";
/// Ethereum mainnet RPC paid per request.
pub const X402_ETH_URL: &str = "https://x402.erpc.global/v1/eth-mainnet";

/// Eligible server rentals for the signed-in operator.
pub const SECURITY_CHECK_SERVERS_URL: &str =
    "https://user-api.erpc.global/v3/ai/security-check/servers";

/// Live authorization and assignment for a selected rental.
pub const SECURITY_CHECK_SELECT_URL: &str =
    "https://user-api.erpc.global/v3/ai/security-check/servers/select";

/// Metered Security Check price and limits.
pub const SECURITY_CHECK_QUOTE_URL: &str =
    "https://user-api.erpc.global/v3/ai/security-check/posture-report/quote";

/// Metered Security Check report submission.
pub const SECURITY_CHECK_REPORT_URL: &str =
    "https://user-api.erpc.global/v3/ai/security-check/posture-report";

/// Refuse any URL that `erpc` must not contact on its own initiative.
///
/// Accepts `https`/`wss` to an allowlisted host with no explicit port and no
/// userinfo, or `http`/`ws`/`https`/`wss` to loopback with any port.
///
/// "Allowlisted" here means returned by [`all_hosts`] or matched by an
/// application host pattern. Documentation and scoped node destinations are
/// excluded. Token recipients and browser targets have further caller checks.
///
/// # Errors
///
/// Returns the specific [`EndpointError`] so the caller can report why.
pub fn ensure_service_url(raw: &str) -> Result<(), EndpointError> {
    let parsed = Parsed::parse(raw)?;
    if parsed.userinfo {
        return Err(EndpointError::Userinfo);
    }
    if !is_allowed_host(&parsed.host) {
        return Err(EndpointError::HostNotAllowed(parsed.host));
    }
    if is_loopback(parsed.host.trim_end_matches('.')) {
        return match parsed.scheme.as_str() {
            "http" | "https" | "ws" | "wss" => Ok(()),
            other => Err(EndpointError::Scheme(other.to_owned())),
        };
    }
    match parsed.scheme.as_str() {
        "https" | "wss" => {}
        other => return Err(EndpointError::Scheme(other.to_owned())),
    }
    if let Some(p) = parsed.port {
        return Err(EndpointError::Port(p));
    }
    Ok(())
}

/// Validate a URL the operator supplied themselves, such as a node RPC endpoint.
///
/// The host is their choice, so only the shape is checked: an absolute URL,
/// a transport-secure scheme unless it is loopback, and no userinfo.
///
/// # Errors
///
/// Returns the specific [`EndpointError`] so the caller can report why.
pub fn ensure_user_supplied_url(raw: &str) -> Result<(), EndpointError> {
    let parsed = Parsed::parse(raw)?;
    if parsed.userinfo {
        return Err(EndpointError::Userinfo);
    }
    match parsed.scheme.as_str() {
        "https" | "wss" => Ok(()),
        "http" | "ws" if is_loopback(&parsed.host) => Ok(()),
        other => Err(EndpointError::Scheme(other.to_owned())),
    }
}

/// The few URL parts these checks need, parsed without a dependency.
///
/// Deliberately strict: anything that does not look like
/// `scheme://host[:port][/...]` is [`EndpointError::Malformed`] rather than
/// being guessed at.
struct Parsed {
    scheme: String,
    host: String,
    port: Option<u16>,
    userinfo: bool,
}

impl Parsed {
    fn parse(raw: &str) -> Result<Self, EndpointError> {
        if raw.trim() != raw || raw.is_empty() {
            return Err(EndpointError::Malformed);
        }
        let (scheme, rest) = raw.split_once("://").ok_or(EndpointError::Malformed)?;
        if scheme.is_empty()
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
        {
            return Err(EndpointError::Malformed);
        }
        // Authority ends at the first '/', '?' or '#'.
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return Err(EndpointError::Malformed);
        }
        // Userinfo is everything before the last '@'.
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((_, hp)) => (true, hp),
            None => (false, authority),
        };
        if hostport.is_empty() {
            return Err(EndpointError::Malformed);
        }
        // IPv6 literals are bracketed; a port follows the closing bracket.
        let (host, port_str) = if let Some(close) = hostport.find(']') {
            if !hostport.starts_with('[') {
                return Err(EndpointError::Malformed);
            }
            let h = &hostport[..=close];
            let r = &hostport[close + 1..];
            match r.strip_prefix(':') {
                Some(p) => (h, Some(p)),
                None if r.is_empty() => (h, None),
                None => return Err(EndpointError::Malformed),
            }
        } else {
            match hostport.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (hostport, None),
            }
        };
        if host.is_empty() || host.contains(['/', '\\', '@', ' ']) {
            return Err(EndpointError::Malformed);
        }
        let port = match port_str {
            Some(p) => Some(p.parse::<u16>().map_err(|_| EndpointError::Malformed)?),
            None => None,
        };
        Ok(Self {
            scheme: scheme.to_ascii_lowercase(),
            host: host.to_ascii_lowercase(),
            port,
            userinfo,
        })
    }
}

/// Official read-only network observer used to qualify current NEAR bootstrap peers.
#[must_use]
pub fn near_bootstrap(network: &str) -> Option<&'static str> {
    match network {
        "mainnet" => Some("https://rpc.mainnet.near.org"),
        "testnet" => Some("https://rpc.testnet.near.org"),
        _ => None,
    }
}

/// Exact public NEAR configuration and network genesis sources.
/// Returns no URL for unknown networks or malformed source revisions.
#[must_use]
pub fn near_artifacts(network: &str, commit: &str) -> Option<(String, String)> {
    if !matches!(network, "mainnet" | "testnet")
        || commit.len() != 40
        || !commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let config = format!(
        "https://s3-us-west-1.amazonaws.com/build.nearprotocol.com/nearcore-deploy/{network}/rpc/config.json"
    );
    let genesis = if network == "mainnet" {
        format!(
            "https://raw.githubusercontent.com/near/nearcore/{commit}/utils/mainnet-res/res/mainnet_genesis.json"
        )
    } else {
        "https://s3-us-west-1.amazonaws.com/build.nearprotocol.com/nearcore-deploy/testnet/genesis.json.xz".into()
    };
    Some((config, genesis))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_shared_rpc_is_a_service_url() {
        for url in [
            super::SHARED_RPC_URL,
            super::ETH_RPC_URL,
            super::X402_SOLANA_URL,
            super::X402_ETH_URL,
        ] {
            assert!(super::ensure_service_url(url).is_ok());
        }
    }

    #[test]
    fn security_check_endpoints_are_service_urls() {
        for url in [
            super::SECURITY_CHECK_SERVERS_URL,
            super::SECURITY_CHECK_SELECT_URL,
            super::SECURITY_CHECK_QUOTE_URL,
            super::SECURITY_CHECK_REPORT_URL,
        ] {
            assert!(super::ensure_service_url(url).is_ok(), "{url}");
        }
    }

    use super::{
        EndpointError, all_hosts, ensure_service_url, ensure_user_supplied_url, is_allowed_host,
    };

    #[test]
    fn service_urls_are_accepted() {
        for u in [
            "https://auth-api.erpc.global/oauth/token",
            "https://user-api.erpc.global/v3/user/get",
            "https://x402.erpc.global/v1/credits/topup",
            "wss://edge.erpc.global/",
            "https://solana-snapshot-ams.erpc.global/snapshot.tar.zst",
            "https://github.com/elsoul/erpc-cli/releases/latest",
            "https://x.com/i/oauth2/authorize",
            "http://127.0.0.1:53123/callback",
            "ws://localhost:20026/v1/session/ws",
        ] {
            assert_eq!(ensure_service_url(u), Ok(()), "should be allowed: {u}");
        }
    }

    #[test]
    fn validator_loopback_authorities_are_explicit_without_an_ip_range_exception() {
        for host in [
            "127.0.0.10",
            "127.0.0.11",
            "127.0.0.12",
            "127.0.0.13",
            "127.0.0.14",
        ] {
            assert!(super::is_loopback(host));
            assert_eq!(ensure_service_url(&format!("https://{host}:9545/")), Ok(()));
        }
        for host in [
            "127.0.0.9",
            "127.0.0.15",
            "127.1.0.10",
            "127.0.0.10.example.com",
        ] {
            assert!(!super::is_loopback(host));
            assert!(ensure_service_url(&format!("https://{host}:9545/")).is_err());
        }
    }

    #[test]
    fn unlisted_hosts_are_refused() {
        for u in [
            "https://evil.example.com/v3/user/get",
            "https://user-api.erpc.global.evil.com/",
            "https://admin-internal.erpc.global/",
            // the wildcard label must not span a dot
            "https://solana-snapshot-a.b.erpc.global/",
        ] {
            assert!(
                matches!(ensure_service_url(u), Err(EndpointError::HostNotAllowed(_))),
                "should be refused: {u}"
            );
        }
    }

    #[test]
    fn insecure_and_odd_urls_are_refused() {
        assert!(matches!(
            ensure_service_url("http://user-api.erpc.global/"),
            Err(EndpointError::Scheme(_))
        ));
        assert!(matches!(
            ensure_service_url("https://user:pw@user-api.erpc.global/"),
            Err(EndpointError::Userinfo)
        ));
        assert!(matches!(
            ensure_service_url("https://user-api.erpc.global:8443/"),
            Err(EndpointError::Port(8443))
        ));
        for u in [
            "",
            " https://github.com",
            "github.com",
            "file:///etc/passwd",
        ] {
            assert!(ensure_service_url(u).is_err(), "should be refused: {u}");
        }
    }

    #[test]
    fn trailing_dot_cannot_escape_the_allowlist() {
        assert!(is_allowed_host("user-api.erpc.global."));
        assert!(!is_allowed_host("user-api.erpc.global.evil.com"));
    }

    #[test]
    fn user_supplied_urls_allow_any_secure_host() {
        assert_eq!(
            ensure_user_supplied_url("https://my-own-node.example.net:8899/"),
            Ok(())
        );
        assert_eq!(ensure_user_supplied_url("http://127.0.0.1:8899/"), Ok(()));
        assert!(matches!(
            ensure_user_supplied_url("http://my-own-node.example.net/"),
            Err(EndpointError::Scheme(_))
        ));
    }

    #[test]
    fn allowlist_is_sorted_deduped_and_non_empty() {
        let hosts = all_hosts();
        assert!(hosts.len() > 10);
        let mut sorted = hosts.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(hosts, sorted);
    }

    /// `docs/public-hosts.md` explains this list to readers. The gates read the
    /// code, so the page can drift silently unless something checks it.
    #[test]
    fn every_host_is_documented() {
        let doc = include_str!("../../../docs/public-hosts.md");
        // Documentation hosts are a standing grant to link from prose, so the
        // page that explains the lists must show them too; `all_hosts()`
        // deliberately excludes them, which once left them invisible.
        // Match the table cell, not any substring: `github.com` is contained
        // in `api.github.com`, so a plain `contains` lets rows be deleted.
        let mut missing: Vec<&str> = all_hosts()
            .into_iter()
            .chain(super::DOCUMENTATION_HOSTS.iter().copied())
            .chain(super::NODE_HOSTS.iter().copied())
            .chain(super::ETH_VALIDATOR_LOCAL_HOSTS.iter().copied())
            .chain(super::ADDRESS_ECHO_HOSTS.iter().copied())
            .chain(super::CI_HOSTS.iter().copied())
            .chain(super::ACTION_HOSTS.iter().copied())
            .filter(|h| !doc.contains(&format!("`{h}`")))
            .collect();
        for (prefix, suffix) in super::HOST_PATTERNS
            .iter()
            .chain(super::WORKER_REPORT_HOST_PATTERNS)
        {
            if !doc.contains(&format!("{prefix}*{suffix}")) {
                missing.push(prefix);
            }
        }
        assert!(
            missing.is_empty(),
            "not described in docs/public-hosts.md: {missing:?}"
        );
    }

    /// Node hosts are reached by the node, never by erpc.
    #[test]
    fn node_hosts_are_not_erpc_destinations() {
        for h in super::NODE_HOSTS
            .iter()
            .chain(super::ETH_VALIDATOR_LOCAL_HOSTS)
        {
            assert!(
                !all_hosts().contains(h),
                "{h} is both a node host and an erpc destination"
            );
            assert!(
                super::ensure_service_url(&format!("https://{h}/")).is_err(),
                "{h} passes as an erpc destination"
            );
        }
    }

    /// An echo service is reached by a `curl` the operator's assistant runs,
    /// never by erpc.
    #[test]
    fn echo_hosts_are_not_erpc_destinations() {
        for h in super::ADDRESS_ECHO_HOSTS {
            assert!(
                super::ensure_service_url(&format!("https://{h}/")).is_err(),
                "{h} passes as an erpc destination"
            );
        }
    }

    /// The maintenance workflows' hosts are reached from CI, never by erpc.
    #[test]
    fn ci_hosts_are_not_erpc_destinations() {
        for h in super::CI_HOSTS {
            assert!(
                !all_hosts().contains(h),
                "{h} is both a CI host and an erpc destination"
            );
            assert!(!is_allowed_host(h), "{h} is allowed for erpc");
            assert!(
                super::ensure_service_url(&format!("https://{h}/api/webhooks/1/x")).is_err(),
                "{h} passes as an erpc destination"
            );
        }
    }

    /// The federation Action's hosts are reached from other people's CI jobs,
    /// never by erpc.
    #[test]
    fn action_hosts_are_not_erpc_destinations() {
        for h in super::ACTION_HOSTS {
            assert!(
                !all_hosts().contains(h),
                "{h} is both an Action host and an erpc destination"
            );
            assert!(!is_allowed_host(h), "{h} is allowed for erpc");
            assert!(
                super::ensure_service_url(&format!("https://{h}/v1/oauth/token")).is_err(),
                "{h} passes as an erpc destination"
            );
        }
    }

    /// The installer worker's Sentry hosts are its destinations, not erpc's.
    #[test]
    fn worker_report_hosts_are_not_erpc_destinations() {
        for (prefix, suffix) in super::WORKER_REPORT_HOST_PATTERNS {
            let h = format!("{prefix}0{suffix}");
            assert!(!is_allowed_host(&h), "{h} is allowed for erpc");
            assert!(
                super::ensure_service_url(&format!("https://{h}/")).is_err(),
                "{h} passes as an erpc destination"
            );
        }
    }

    /// Documentation hosts are link targets only. Letting one through
    /// [`ensure_service_url`] would make the page's "never contacted"
    /// statement false.
    #[test]
    fn documentation_hosts_are_not_service_destinations() {
        for h in super::DOCUMENTATION_HOSTS {
            assert!(
                !all_hosts().contains(h),
                "{h} is both a documentation host and a service host"
            );
            assert!(
                matches!(
                    ensure_service_url(&format!("https://{h}/")),
                    Err(EndpointError::HostNotAllowed(_))
                ),
                "ensure_service_url must refuse the documentation host {h}"
            );
        }
    }

    /// The page must point at the script for the exception list rather than
    /// restate it, because a restated list drifts from the script silently.
    #[test]
    fn the_page_defers_to_the_script_for_its_exception_list() {
        let doc = include_str!("../../../docs/public-hosts.md");
        assert!(
            doc.contains("--print-exceptions"),
            "docs/public-hosts.md must point readers at \
             `scripts/check-endpoints.sh --print-exceptions`"
        );
        assert!(
            !doc.contains("is the one exception") && !doc.contains("are the exception"),
            "docs/public-hosts.md must not claim a single exception; the gate has several"
        );
    }
    #[test]
    fn near_artifact_destinations_are_network_specific_and_revision_bounded() {
        let revision = "a".repeat(40);
        let main = super::near_artifacts("mainnet", &revision).expect("mainnet");
        let test = super::near_artifacts("testnet", &revision).expect("testnet");
        assert!(main.1.contains(&revision));
        assert!(test.1.ends_with("testnet/genesis.json.xz"));
        assert_ne!(main.0, test.0);
        assert!(super::near_artifacts("../mainnet", &revision).is_none());
        assert!(super::near_artifacts("mainnet", "../unreviewed").is_none());
    }
}
