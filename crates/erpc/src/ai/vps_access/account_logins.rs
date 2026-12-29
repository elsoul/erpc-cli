// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// The pin VPS `vps_id`'s host key at `ip` is held to: its own, or one
/// with no VPS id (written before VPS ids were kept, or for a server kept
/// in the ERPC account), which may be its: the address alone cannot tell.
/// Another VPS's pin is not: an ended VPS's address goes to the next one.
pub(super) fn vps_pin<'a>(
    pins: &'a BTreeMap<String, Pin>,
    ip: &str,
    vps_id: i64,
) -> Option<&'a Pin> {
    pins.get(ip)
        .filter(|pin| pin.vps_id == vps_id || pin.vps_id == 0)
}

/// The pin `secure` writes for `prepared`, as `account_server` when it is a
/// server kept in the ERPC account, keeping what `old`, the same machine's
/// pin, knew of it the other way.
pub(super) fn pin_for(prepared: &Prepared, account_server: Option<&str>, old: Option<&Pin>) -> Pin {
    merged(
        Pin {
            host_key: prepared.host_key.clone(),
            user: prepared.user.clone(),
            port: PORT,
            vps_id: prepared.vps_id,
            account_server: account_server.map(ToOwned::to_owned),
            key_only: false,
        },
        old,
    )
}

/// The pin of the server the ERPC account names `server`, at `ip`: never
/// one written only for a VPS, nor one written before VPS ids were kept.
#[cfg(test)]
pub(super) fn account_pin<'a>(
    pins: &'a BTreeMap<String, Pin>,
    ip: &str,
    server: &str,
) -> Option<&'a Pin> {
    pins.get(ip)
        .filter(|pin| pin.account_server.as_deref() == Some(server))
}

/// Whether `old`, pinned at an address, is the machine that offers
/// `host_key` there now: a host key is the machine's own, and an address
/// handed to another machine comes with another. One machine may be
/// reached two ways, as an ERPC VPS (`erpc ai`) and as a server kept in the
/// ERPC account (`erpc worker deploy`), and its one pin serves both.
pub(super) fn same_machine(old: &Pin, host_key: &str) -> bool {
    old.host_key == host_key
}

/// `pin`, with what `old`, the same machine's pin, knew of it the other
/// way: its VPS id, or the account's id of it. Neither way's pin drops the
/// other's.
pub(super) fn merged(mut pin: Pin, old: Option<&Pin>) -> Pin {
    if let Some(old) = old.filter(|old| same_machine(old, &pin.host_key)) {
        if pin.vps_id == 0 {
            pin.vps_id = old.vps_id;
        }
        if pin.account_server.is_none() {
            pin.account_server.clone_from(&old.account_server);
        }
    }
    pin
}

/// Whether the first login of the machine offering `host_key` at `ip` can
/// be taken up from the key, as `user` when it is known: an earlier
/// attempt on that machine pinned it, whichever way it was reached.
pub(super) fn resumable(
    pins: &BTreeMap<String, Pin>,
    ip: &str,
    host_key: &str,
    user: Option<&str>,
) -> bool {
    pins.get(ip)
        .is_some_and(|old| same_machine(old, host_key) && user.is_none_or(|u| old.user == u))
}

/// The host key and login name pinned for the machine offering `host_key`
/// at `ip`, when erpc made it key-only, whichever way it was reached.
pub(super) fn key_only_at(
    pins: &BTreeMap<String, Pin>,
    ip: &str,
    host_key: &str,
) -> Option<(String, String)> {
    pins.get(ip)
        .filter(|pin| pin.key_only && same_machine(pin, host_key))
        .map(|pin| (pin.host_key.clone(), pin.user.clone()))
}

/// Why the first login of the server the account names `server` stops
/// before anything is sent: a pin at `ip` holds another host key than
/// `offered`, whichever way it was written. Only a pin of another server
/// the account names is no reason: the account's record says that server
/// is not this one, so the address was handed on. Whether it was is never
/// read from the key offered.
pub(super) fn pinned_otherwise(
    pins: &BTreeMap<String, Pin>,
    ip: &str,
    server: &str,
    offered: &HostKey,
    path: &Path,
) -> Option<String> {
    let old = pins.get(ip).filter(|old| {
        !same_machine(old, &offered.to_openssh())
            && old.account_server.as_deref().is_none_or(|s| s == server)
    })?;
    let was =
        HostKey::parse(&old.host_key).map_or_else(|_| old.host_key.clone(), |k| k.fingerprint());
    Some(format!(
        "{ip} now offers host key {} where erpc pinned {was} at its earlier login. Someone may \
         be in between; nothing was sent. If the server at that address was rebuilt or handed \
         on, remove its entry from {} and run the deploy again",
        offered.fingerprint(),
        path.display()
    ))
}

/// The SSH side of the first login to a server kept in the ERPC account,
/// for `erpc worker deploy` ([`crate::worker::first_login`]): the same
/// login as a VPS's. Its pin is known by the machine's host key, and carries
/// the account's id of the server beside any VPS id.
pub(crate) struct AccountLogins;

/// [`AccountLogins::prepare`], blocking. SSH that does not answer yet is
/// [`NotReady::Yet`]; no key of the person's, a pin that cannot be read or
/// a host key other than the one pinned is [`NotReady::Stop`].
pub(super) fn account_prepare(server: &str, ip: &str) -> Result<Prepared, NotReady> {
    let (public, _) = login_key().map_err(NotReady::Stop)?;
    let line = crate::node::common::public_key_line(&public).map_err(NotReady::Stop)?;
    let kind = line
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    // No host key yet is SSH not answering yet; anything else (no
    // ssh-keyscan here, an address it does not take) is not waited for.
    let offered = erpc_ssh::keyscan(ip, PORT).map_err(|e| match e {
        erpc_ssh::SshError::NoHostKey(_) => NotReady::Yet(e.to_string()),
        other => NotReady::Stop(other.to_string()),
    })?;
    let path = pins_path().map_err(NotReady::Stop)?;
    account_prepared(
        &path,
        (server, ip),
        &offered,
        format!("{} ({kind})", public.display()),
    )
}

/// What [`account_prepare`] gives once it has the host key `offered` and
/// erpc's key (`login_key`, as the question names it): the pins at `path`
/// read, and the first login refused while one holds another host key
/// ([`account_decide`]). The login name is not known yet: it is left empty.
pub(super) fn account_prepared(
    path: &Path,
    (server, ip): (&str, &str),
    offered: &HostKey,
    login_key: String,
) -> Result<Prepared, NotReady> {
    let pins = load_pins(path).map_err(NotReady::Stop)?;
    Ok(Prepared {
        resumable: account_decide(&pins, ip, server, offered, path)?,
        vps_id: 0,
        fingerprint: offered.fingerprint(),
        host_key: offered.to_openssh(),
        login_key,
        ip: ip.to_owned(),
        user: String::new(),
    })
}

/// Whether the first login of the server the account names `server`, at
/// `ip` offering `offered`, may go on, and whether it can be taken up from
/// the key; never while a pin at `ip` holds another host key
/// ([`pinned_otherwise`]).
pub(super) fn account_decide(
    pins: &BTreeMap<String, Pin>,
    ip: &str,
    server: &str,
    offered: &HostKey,
    path: &Path,
) -> Result<bool, NotReady> {
    if let Some(why) = pinned_otherwise(pins, ip, server, offered, path) {
        return Err(NotReady::Stop(why));
    }
    Ok(resumable(pins, ip, &offered.to_openssh(), None))
}

/// The host key and login name pinned in the pins at `path` for the
/// machine offering `host_key` at `ip`, when erpc made it key-only.
pub(super) fn done_at(path: &Path, ip: &str, host_key: &str) -> Option<(String, String)> {
    key_only_at(&load_pins(path).ok()?, ip, host_key)
}

impl Logins for AccountLogins {
    fn prepare<'a>(
        &'a self,
        server: &'a str,
        ip: &'a str,
    ) -> LoginFut<'a, Result<Prepared, NotReady>> {
        let (server, ip) = (server.to_owned(), ip.to_owned());
        Box::pin(async move {
            tokio::task::spawn_blocking(move || account_prepare(&server, &ip))
                .await
                .unwrap_or_else(|e| Err(NotReady::Stop(e.to_string())))
        })
    }

    fn done(&self, ip: &str, host_key: &str) -> Option<(String, String)> {
        done_at(&pins_path().ok()?, ip, host_key)
    }

    fn secure<'a>(
        &'a self,
        prepared: &'a Prepared,
        server: &'a str,
        password: Result<&'a SecretString, &'a str>,
    ) -> LoginFut<'a, Result<Secured, String>> {
        let (prepared, server) = (prepared.clone(), server.to_owned());
        let password = password
            .map(|p| Zeroizing::new(p.expose_secret().to_owned()))
            .map_err(ToOwned::to_owned);
        Box::pin(blocking(move || {
            secure(
                &prepared,
                Some(&server),
                password
                    .as_ref()
                    .map(|p| p.as_str())
                    .map_err(String::as_str),
            )
        }))
    }
}
