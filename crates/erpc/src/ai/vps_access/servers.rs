// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A key session to a VPS erpc pinned.
pub(super) fn session(ip: &str, identity: &Identity) -> Result<Session, String> {
    let pin = load_pins(&pins_path()?)?
        .remove(ip)
        .ok_or_else(|| format!("erpc has not logged in to {ip}; secure it first"))?;
    Session::open(&target(ip, &pin, identity)?).map_err(|e| e.to_string())
}

/// A key session that has logged in, and the address the server saw it
/// come from. Opening a session only checks its settings; running a
/// command is what proves the key gets in.
pub(super) fn key_login(
    ip: &str,
    pin: &Pin,
    identity: &Identity,
) -> Result<(Session, Option<String>), String> {
    let session = Session::open(&target(ip, pin, identity)?).map_err(|e| e.to_string())?;
    let out = session
        .run(&RemoteCommand::VpsController, None)
        .map_err(|e| e.to_string())?;
    let controller = value(&out.stdout, "controller").filter(|c| !c.is_empty());
    Ok((session, controller))
}

pub(super) const KEY_GONE: &str = "erpc's key no longer gets in, and password logins are already off; \
     check the key erpc uses (`erpc config get ssh_key`) and your SSH agent";

/// The first login, step by step; blocking. Taken up from the key when
/// an earlier attempt on the same VPS got that far.
/// `password` is ERPC's login password, or why there is none: taken up
/// from the key, the work needs it only for a `sudo` that asks.
/// Why the key just added does not get in, and what to do.
pub(super) fn key_does_not_get_in(e: &impl std::fmt::Display, public: &Path) -> String {
    format!(
        "your key was added but does not get in ({e}); password logins are still on. \
         Check that your SSH agent or the key file beside {} can be used: a key in \
         1Password signs only while 1Password is unlocked and the request it shows is \
         allowed. Running the same command again carries on from here",
        public.display()
    )
}

pub(super) fn secure(
    prepared: &Prepared,
    account_server: Option<&str>,
    password: Result<&str, &str>,
) -> Result<Secured, String> {
    let path = pins_path()?;
    let (public, identity) = login_key()?;
    let host_key = HostKey::parse(&prepared.host_key).map_err(|e| e.to_string())?;
    // Made only when a password is to be sent: work taken up over the key
    // needs none.
    let by_password = || {
        PasswordLogin::open(
            &prepared.ip,
            PORT,
            &prepared.user,
            &host_key,
            &crate::account::session::state_dir()?,
        )
        .map_err(|e| e.to_string())
    };
    let old = load_pins(&path)?.get(&prepared.ip).cloned();
    let mut pin = pin_for(prepared, account_server, old.as_ref());
    let resumed = old
        .as_ref()
        .is_some_and(|old| same_machine(old, &pin.host_key) && old.user == pin.user);
    // Password logins are off only when the earlier attempt finished.
    let was_key_only = resumed && old.as_ref().is_some_and(|old| old.key_only);
    // Taken up from the key only while the key still gets in: the key
    // erpc logs in with may have changed since.
    let earlier = if resumed {
        key_login(&prepared.ip, &pin, &identity).ok()
    } else {
        None
    };
    let (by_key, controller) = if let Some(found) = earlier {
        found
    } else {
        let key_line = crate::node::common::public_key_line(&public)?;
        // Taken up, the key was the way in: that it fails is the news, not
        // a password that is no longer needed.
        let password = password.map_err(|why| {
            if was_key_only {
                KEY_GONE.to_owned()
            } else {
                why.to_owned()
            }
        })?;
        by_password()?
            .run(
                &RemoteCommand::VpsAuthorizeKey,
                password,
                Some(format!("{key_line}\n").as_bytes()),
            )
            .map_err(|e| match (first_login::refused(&e), resumed) {
                (true, false) => {
                    "the server refused ERPC's password; nothing was changed".to_owned()
                }
                (true, true) => KEY_GONE.to_owned(),
                (false, _) => format!("the first login failed: {e}"),
            })?;
        // The key must get in before passwords are turned off.
        key_login(&prepared.ip, &pin, &identity).map_err(|e| key_does_not_get_in(&e, &public))?
    };
    // The key gets in: it is the way back in from here, so it is pinned
    // before anything else changes.
    save_pin(&path, &prepared.ip, pin.clone())?;
    let sudo_password = password.unwrap_or_default();
    let mut stdin = Zeroizing::new(Vec::with_capacity(sudo_password.len() + 1));
    stdin.extend_from_slice(sudo_password.as_bytes());
    stdin.push(b'\n');
    let hardened = by_key
        .run(&RemoteCommand::VpsHarden, Some(&stdin))
        .map_err(|e| {
            format!(
                "your key gets in, but turning password logins off failed: {e}. What sshd \
                 refused is taken back on the server; if the connection broke part way, asking \
                 again takes it up from here"
            )
        })?;
    for key in ["password_authentication", "kbd_interactive_authentication"] {
        let now = value(&hardened.stdout, key).unwrap_or_default();
        if now != "no" {
            return Err(format!(
                "sshd still reports {key} {now:?} after the change; it is not key-only"
            ));
        }
    }
    // With no password left to try (ERPC removed it), what sshd reports
    // above is the check.
    if let Ok(password) = password {
        match by_password()?.run(&RemoteCommand::Uname, password, None) {
            Err(e) if first_login::refused(&e) => {}
            Ok(_) => return Err("a password login still got in after the change".to_owned()),
            Err(e) => {
                return Err(format!(
                    "could not check that passwords are refused: {e}; asking again checks once \
                     more"
                ));
            }
        }
    }
    pin.key_only = true;
    save_pin(&path, &prepared.ip, pin)?;
    Ok(Secured {
        controller,
        sudo_needed_password: value(&hardened.stdout, "sudo_was").as_deref() == Some("password"),
    })
}

/// Applies the allow list, then keeps it from a fresh connection; blocking.
pub(super) fn allow(ip: &str, addresses: Vec<IpAddr>) -> Result<(), String> {
    let list = AllowList::new(addresses, PORT)?;
    let identity = login_identity()?;
    session(ip, &identity)?
        .run(&RemoteCommand::VpsAllowSsh(list), None)
        .map_err(|e| {
            // The table may have been loaded before the connection went:
            // the rollback it armed undoes it either way.
            format!(
                "applying the allow list did not finish ({e}). It may be in force for now; if so, \
                 the server puts the previous one back by itself within {} s. Wait that long \
                 before asking again",
                erpc_ssh::vps::ROLLBACK_SECONDS
            )
        })?;
    // A new connection getting through is the proof it lets the user in;
    // without it the server puts the old table back by itself.
    let kept = session(ip, &identity)?
        .run(&RemoteCommand::VpsConfirmAllow, None)
        .map_err(|e| {
            format!(
                "erpc could not get back in through the new allow list ({e}); the server puts \
                 the previous one back within {} s",
                erpc_ssh::vps::ROLLBACK_SECONDS
            )
        })?;
    match value(&kept.stdout, "firewall").as_deref() {
        Some("confirmed") => Ok(()),
        Some("rolled_back") => Err(format!(
            "erpc got back in only after the {} s safety window, so the server had already put \
             the previous allow list back; nothing changed. Ask again to retry",
            erpc_ssh::vps::ROLLBACK_SECONDS
        )),
        other => Err(format!("the allow list was not kept ({other:?})")),
    }
}

/// Runs `work` off the async thread, so the console keeps drawing.
pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| format!("the SSH work stopped: {e}"))?
}

/// The SSH side of `erpc ai`'s server tools.
pub(crate) struct SshServers;

pub(super) type Fut<'a, T> =
    core::pin::Pin<Box<dyn core::future::Future<Output = Result<T, String>> + 'a>>;

impl Servers for SshServers {
    fn secured(&self, vps_id: i64, ip: &str) -> bool {
        pins_path().is_ok_and(|path| {
            load_pins(&path)
                .ok()
                .and_then(|pins| pins.get(ip).cloned())
                .is_some_and(|pin| pin.key_only && pin.vps_id == vps_id)
        })
    }

    fn prepare<'a>(&'a self, vps_id: i64, ip: &'a str, user: &'a str) -> Fut<'a, Prepared> {
        let (ip, user) = (ip.to_owned(), user.to_owned());
        Box::pin(blocking(move || {
            let (public, _) = login_key()?;
            let line = crate::node::common::public_key_line(&public)?;
            let kind = line
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_owned();
            let offered = erpc_ssh::keyscan(&ip, PORT).map_err(|e| e.to_string())?;
            // An earlier attempt on this VPS pinned its host key: a different
            // one now is a reason to stop, never to send the password to it.
            // A pin from before VPS ids were kept (0) could be this VPS's,
            // so it is held to its key too.
            let pins = load_pins(&pins_path()?)?;
            let earlier = vps_pin(&pins, &ip, vps_id);
            if let Some(old) = earlier
                && old.host_key != offered.to_openssh()
            {
                let was = HostKey::parse(&old.host_key)
                    .map_or_else(|_| old.host_key.clone(), |k| k.fingerprint());
                return Err(format!(
                    "{ip} now offers host key {} where erpc pinned {was} at its earlier login. \
                     Someone may be in between; nothing was sent. If the VPS was rebuilt, remove \
                     its entry from {} and ask again",
                    offered.fingerprint(),
                    pins_path()?.display()
                ));
            }
            let resumable = resumable(&pins, &ip, &offered.to_openssh(), Some(&user));
            Ok(Prepared {
                resumable,
                vps_id,
                fingerprint: offered.fingerprint(),
                host_key: offered.to_openssh(),
                login_key: format!("{} ({kind})", public.display()),
                ip,
                user,
            })
        }))
    }

    fn secure<'a>(
        &'a self,
        prepared: &'a Prepared,
        password: Result<&'a SecretString, &'a str>,
    ) -> Fut<'a, Secured> {
        let prepared = prepared.clone();
        let password = password
            .map(|p| Zeroizing::new(p.expose_secret().to_owned()))
            .map_err(ToOwned::to_owned);
        Box::pin(blocking(move || {
            secure(
                &prepared,
                None,
                password
                    .as_ref()
                    .map(|p| p.as_str())
                    .map_err(String::as_str),
            )
        }))
    }

    fn controller<'a>(&'a self, ip: &'a str) -> Fut<'a, String> {
        let ip = ip.to_owned();
        Box::pin(blocking(move || {
            let identity = login_identity()?;
            let out = session(&ip, &identity)?
                .run(&RemoteCommand::VpsController, None)
                .map_err(|e| e.to_string())?;
            value(&out.stdout, "controller")
                .filter(|c| !c.is_empty())
                .ok_or_else(|| "the server did not say where erpc connects from".to_owned())
        }))
    }

    fn allow_ssh<'a>(&'a self, ip: &'a str, addresses: Vec<IpAddr>) -> Fut<'a, ()> {
        let ip = ip.to_owned();
        Box::pin(blocking(move || allow(&ip, addresses)))
    }

    fn rollback_seconds(&self) -> u32 {
        erpc_ssh::vps::ROLLBACK_SECONDS
    }

    fn open_ssh<'a>(&'a self, ip: &'a str) -> Fut<'a, ()> {
        let ip = ip.to_owned();
        Box::pin(blocking(move || {
            let identity = login_identity()?;
            session(&ip, &identity)?
                .run(&RemoteCommand::VpsOpenSsh, None)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }))
    }
}
