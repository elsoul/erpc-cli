// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    HostKey, Identity, Path, PathBuf, Target, agent_sockets, auth_sock, first_holding, key_places,
    load_pins, pins_path, public_key,
};

/// How the Security Check logs in to a server, but for its address and
/// the key that logs in: the host key it checks, and the login and port.
#[cfg(feature = "security-check-pilot")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostLogin {
    pub(crate) host_key: HostKey,
    pub(crate) user: String,
    pub(crate) port: u16,
}

#[cfg(feature = "security-check-pilot")]
impl HostLogin {
    /// The target at `host`, logging in with `identity`.
    pub(crate) fn target(self, host: String, identity: Identity) -> Target {
        Target {
            host,
            port: self.port,
            user: self.user,
            host_key: self.host_key,
            identity,
        }
    }
}

/// The login erpc pinned for VPS `id` at `ip`, the address the account
/// lists for it, once it made it key-only, read from this machine's pins.
///
/// The pin at `ip` is taken when it is VPS `id`'s, or when it is a server
/// kept in the ERPC account (`erpc worker deploy --new-server` pins VPS id
/// 0 and the account's own id of the server, which the rental listing the
/// check reads does not carry): then the address is what ties it to the
/// rental. Never another VPS's pin, one erpc did not finish, or one with
/// neither id (from before VPS ids were kept). A pin left at an address
/// handed on to another machine holds the old machine's host key, so the
/// login stops at the host-key check: it never gets in elsewhere.
#[cfg(feature = "security-check-pilot")]
pub(crate) fn security_pin(ip: &str, id: u64) -> Option<HostLogin> {
    security_pin_at(&pins_path().ok()?, ip, id)
}

/// [`security_pin`], from the pins at `path`.
#[cfg(feature = "security-check-pilot")]
pub(crate) fn security_pin_at(path: &Path, ip: &str, id: u64) -> Option<HostLogin> {
    let pin = load_pins(path).ok()?.remove(ip).filter(|pin| {
        pin.key_only
            && (u64::try_from(pin.vps_id).ok() == Some(id)
                || (pin.vps_id == 0 && pin.account_server.is_some()))
    })?;
    Some(HostLogin {
        host_key: HostKey::parse(&pin.host_key).ok()?,
        user: pin.user,
        port: pin.port,
    })
}

/// The key the Security Check logs in with: [`login_key`]'s `.pub` (the
/// `ssh_key` setting, else `~/.ssh/id_ed25519.pub`), with its private half
/// from the first agent that holds it, asked as [`login_key`] asks them
/// (1Password's, then `SSH_AUTH_SOCK`'s, [`agent_sockets`]), else from the
/// file beside it.
#[cfg(feature = "security-check-pilot")]
pub(crate) fn security_identity() -> Option<Identity> {
    let (config, home) = key_places();
    security_identity_from(config.as_deref(), home.as_deref(), auth_sock())
}

/// [`security_identity`], from the config at `config`, the home `home` (and
/// 1Password's agents under it) and the agent at `auth_sock`. The `.pub`
/// must be an absolute path to one public key line, and an agent's socket
/// an absolute path.
#[cfg(feature = "security-check-pilot")]
pub(crate) fn security_identity_from(
    config: Option<&Path>,
    home: Option<&Path>,
    auth_sock: Option<PathBuf>,
) -> Option<Identity> {
    security_identity_with(config, home, auth_sock, erpc_ssh::agent_holds)
}

/// [`security_identity_from`], asking each agent with `holds`.
#[cfg(feature = "security-check-pilot")]
pub(super) fn security_identity_with(
    config: Option<&Path>,
    home: Option<&Path>,
    auth_sock: Option<PathBuf>,
    holds: impl Fn(&Path, &str) -> bool,
) -> Option<Identity> {
    let public = public_key(config, home)?;
    if !public.is_absolute() || public.extension()?.to_str()? != "pub" {
        return None;
    }
    let line = crate::node::common::public_key_line(&public).ok()?;
    let sockets = agent_sockets(home, auth_sock)
        .into_iter()
        .filter(|s| s.is_absolute())
        .collect();
    if let Some(socket) = first_holding(sockets, &line, holds) {
        return Some(Identity::Agent {
            socket,
            public_key: public,
        });
    }
    Some(Identity::File(public.with_extension("")))
}
