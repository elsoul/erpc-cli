// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::fmt;

use super::{
    BROWSER_HOSTS, CLUSTER_HOSTS, DISTRIBUTION_HOSTS, HOST_PATTERNS, LOOPBACK_HOSTS, SERVICE_HOSTS,
    TOOLING_HOSTS,
};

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
