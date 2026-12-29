// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use erpc_ssh::HostKey;

use erpc_ai::servers::Prepared;

use super::{
    Ended, NotReady, Pin, account_decide, account_pin, forget_ended_at, key_only_at, load_pins,
    merged, pin_for, pinned_otherwise, resumable, save_pin, value, vps_pin,
};

#[test]
fn a_pin_is_kept_beside_the_others_and_read_back() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    let pin = |user: &str| Pin {
        host_key: "ssh-ed25519 AAAA".to_owned(),
        user: user.to_owned(),
        port: 22,
        vps_id: 570_059,
        account_server: None,
        key_only: true,
    };
    save_pin(&path, "203.0.113.1", pin("ubuntu")).expect("saved");
    save_pin(&path, "203.0.113.2", pin("solv")).expect("saved");
    let pins = load_pins(&path).expect("read");
    assert_eq!(pins.len(), 2);
    assert_eq!(pins["203.0.113.2"].user, "solv");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn an_unreadable_pin_file_is_never_written_over() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    std::fs::write(&path, "{ not json").expect("written");
    let pin = Pin {
        host_key: "ssh-ed25519 AAAA".to_owned(),
        user: "ubuntu".to_owned(),
        port: 22,
        vps_id: 1,
        account_server: None,
        key_only: true,
    };
    assert!(save_pin(&path, "203.0.113.1", pin).is_err());
    assert_eq!(std::fs::read_to_string(&path).expect("read"), "{ not json");
}

#[test]
fn a_servers_pin_is_found_only_by_what_it_is() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    let server = "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60";
    let pin = |vps_id: i64, account_server: Option<&str>| Pin {
        host_key: "ssh-ed25519 AAAA".to_owned(),
        user: "ubuntu".to_owned(),
        port: 22,
        vps_id,
        account_server: account_server.map(ToOwned::to_owned),
        key_only: true,
    };
    save_pin(&path, "203.0.113.1", pin(0, Some(server))).expect("saved");
    save_pin(&path, "203.0.113.2", pin(570_059, None)).expect("saved");
    save_pin(&path, "203.0.113.3", pin(0, None)).expect("saved");
    // A VPS's pin is written as before, with no account id.
    let text = std::fs::read_to_string(&path).expect("read");
    assert_eq!(text.matches("accountServer").count(), 1, "{text}");
    let pins = load_pins(&path).expect("read");
    // The account's server: found by its id only.
    assert!(account_pin(&pins, "203.0.113.1", server).is_some());
    assert!(account_pin(&pins, "203.0.113.1", "1a2b3c4d-0000-4000-8000-000000000000").is_none());
    assert!(account_pin(&pins, "203.0.113.2", server).is_none());
    assert!(account_pin(&pins, "203.0.113.3", server).is_none());
    // The VPS path holds its key to its own pin and to one with no VPS
    // id (from before VPS ids, or the account's), never to another
    // VPS's.
    assert!(vps_pin(&pins, "203.0.113.1", 570_059).is_some());
    assert!(vps_pin(&pins, "203.0.113.2", 570_059).is_some());
    assert!(vps_pin(&pins, "203.0.113.2", 1).is_none());
    assert!(vps_pin(&pins, "203.0.113.3", 570_059).is_some());
}

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const OTHER_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINUFbvp9NNSqiS0AfqlG4aRt4PZ125MdCaIRGfMurzG/";
const SERVER: &str = "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60";
const IP: &str = "203.0.113.1";

fn pin(host_key: &str, vps_id: i64, account_server: Option<&str>, key_only: bool) -> Pin {
    Pin {
        host_key: host_key.to_owned(),
        user: "ubuntu".to_owned(),
        port: 22,
        vps_id,
        account_server: account_server.map(ToOwned::to_owned),
        key_only,
    }
}

fn at(p: Pin) -> BTreeMap<String, Pin> {
    BTreeMap::from([(IP.to_owned(), p)])
}

#[test]
fn one_machine_reached_both_ways_keeps_one_pin_that_serves_both() {
    // Reached as a VPS first, stopped once the key got in: the account's
    // first login of the same machine takes it up from the key.
    let vps = pin(KEY, 570_059, None, false);
    assert!(resumable(&at(vps.clone()), IP, KEY, None));
    assert!(resumable(&at(vps.clone()), IP, KEY, Some("ubuntu")));
    assert!(!resumable(&at(vps.clone()), IP, KEY, Some("root")));
    assert!(!resumable(&at(vps.clone()), IP, OTHER_KEY, None));
    // Its pin then keeps the VPS id, so the VPS path still finds it.
    let both = merged(pin(KEY, 0, Some(SERVER), true), Some(&vps));
    assert_eq!(
        (both.vps_id, both.account_server.as_deref()),
        (570_059, Some(SERVER))
    );
    assert!(vps_pin(&at(both.clone()), IP, 570_059).is_some());
    assert!(account_pin(&at(both), IP, SERVER).is_some());
    // Reached through the account first: the VPS path's pin keeps the
    // account's id, and the VPS path takes it up from the key.
    let account = pin(KEY, 0, Some(SERVER), true);
    assert!(resumable(&at(account.clone()), IP, KEY, Some("ubuntu")));
    assert_eq!(
        key_only_at(&at(account.clone()), IP, KEY),
        Some((KEY.to_owned(), "ubuntu".to_owned()))
    );
    let both = merged(pin(KEY, 570_059, None, true), Some(&account));
    assert_eq!(
        (both.vps_id, both.account_server.as_deref()),
        (570_059, Some(SERVER))
    );
    // Another machine at the address (another host key): nothing merged
    // or taken up.
    let other = merged(pin(OTHER_KEY, 0, Some(SERVER), false), Some(&vps));
    assert_eq!(
        (other.vps_id, other.account_server.as_deref()),
        (0, Some(SERVER))
    );
    assert_eq!(key_only_at(&at(account), IP, OTHER_KEY), None);
    // Done only once password logins were turned off.
    assert_eq!(
        key_only_at(&at(pin(KEY, 0, Some(SERVER), false)), IP, KEY),
        None
    );
    assert_eq!(
        key_only_at(&at(pin(KEY, 1, None, true)), IP, KEY),
        Some((KEY.to_owned(), "ubuntu".to_owned()))
    );
}

#[test]
fn another_host_key_than_any_pin_at_the_address_holds_stops_the_first_login() {
    let path = std::path::Path::new("vps_hosts.json");
    let offered = HostKey::parse(OTHER_KEY).expect("a key");
    let same = HostKey::parse(KEY).expect("a key");
    let other_server = "1a2b3c4d-0000-4000-8000-000000000000";
    // Held to its key: this server's pin, a VPS's pin, a pin from
    // before VPS ids. Stopped, naming both keys, before anything.
    for held in [
        pin(KEY, 0, Some(SERVER), false),
        pin(KEY, 570_059, None, true),
        pin(KEY, 0, None, false),
        pin(KEY, 570_059, Some(SERVER), true),
    ] {
        let why = pinned_otherwise(&at(held.clone()), IP, SERVER, &offered, path).expect("stopped");
        assert!(
            why.contains(&offered.fingerprint()) && why.contains(&same.fingerprint()),
            "{why}"
        );
        assert!(matches!(
            account_decide(&at(held), IP, SERVER, &offered, path),
            Err(NotReady::Stop(_))
        ));
    }
    // Only another server the account names: the account says the
    // address was handed on.
    assert_eq!(
        pinned_otherwise(
            &at(pin(KEY, 0, Some(other_server), true)),
            IP,
            SERVER,
            &offered,
            path
        ),
        None
    );
    assert_eq!(
        account_decide(
            &at(pin(KEY, 0, Some(other_server), true)),
            IP,
            SERVER,
            &offered,
            path
        ),
        Ok(false)
    );
    // The same key: goes on, taken up from the key whichever way it was
    // pinned.
    for same_machine in [
        pin(KEY, 0, Some(SERVER), false),
        pin(KEY, 570_059, None, false),
    ] {
        assert_eq!(
            account_decide(&at(same_machine), IP, SERVER, &same, path),
            Ok(true)
        );
    }
    assert_eq!(
        account_decide(&BTreeMap::new(), IP, SERVER, &same, path),
        Ok(false)
    );
}

#[test]
fn the_account_side_reads_the_pins_file_and_stops_on_another_key_there() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    let offered = HostKey::parse(OTHER_KEY).expect("a key");
    let prepared = |path: &std::path::Path| {
        super::account_prepared(
            path,
            (SERVER, IP),
            &offered,
            "key.pub (ssh-ed25519)".to_owned(),
        )
    };
    // No pins yet: goes on, nothing to take up, the offered key.
    let first = prepared(&path).expect("goes on");
    assert!(!first.resumable);
    assert_eq!(
        (
            first.host_key.as_str(),
            first.ip.as_str(),
            first.user.as_str(),
            first.vps_id
        ),
        (offered.to_openssh().as_str(), IP, "", 0)
    );
    assert_eq!(first.fingerprint, offered.fingerprint());
    assert_eq!(first.login_key, "key.pub (ssh-ed25519)");
    // A VPS's pin of another key at the address: stopped.
    save_pin(&path, IP, pin(KEY, 570_059, None, true)).expect("saved");
    assert!(matches!(prepared(&path), Err(NotReady::Stop(_))));
    // The same machine's pin: taken up from the key.
    save_pin(&path, IP, pin(OTHER_KEY, 570_059, None, false)).expect("saved");
    assert!(prepared(&path).expect("goes on").resumable);
    // A pins file that cannot be read: stopped, never written over.
    std::fs::write(&path, "{ not json").expect("written");
    assert!(matches!(prepared(&path), Err(NotReady::Stop(_))));
}

#[test]
fn the_pin_a_login_writes_carries_both_ids_and_done_reads_the_file() {
    let prepared = |vps_id: i64| Prepared {
        resumable: false,
        vps_id,
        ip: IP.to_owned(),
        user: "ubuntu".to_owned(),
        host_key: KEY.to_owned(),
        fingerprint: String::new(),
        login_key: String::new(),
    };
    // The account's login over a VPS's pin of the same machine.
    let vps = pin(KEY, 570_059, None, true);
    let written = pin_for(&prepared(0), Some(SERVER), Some(&vps));
    assert_eq!(
        (
            written.vps_id,
            written.account_server.as_deref(),
            written.key_only
        ),
        (570_059, Some(SERVER), false)
    );
    // The VPS's login over the account's pin.
    let account = pin(KEY, 0, Some(SERVER), true);
    let written = pin_for(&prepared(570_059), None, Some(&account));
    assert_eq!(
        (written.vps_id, written.account_server.as_deref()),
        (570_059, Some(SERVER))
    );
    // Done is read from the file at the path given.
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    assert_eq!(super::done_at(&path, IP, KEY), None);
    save_pin(&path, IP, pin(KEY, 0, Some(SERVER), true)).expect("saved");
    assert_eq!(
        super::done_at(&path, IP, KEY),
        Some((KEY.to_owned(), "ubuntu".to_owned()))
    );
    assert_eq!(super::done_at(&path, IP, OTHER_KEY), None);
}

/// The key erpc logs in with is the `.pub` the `ssh_key` setting
/// names; with no setting, `~/.ssh/id_ed25519.pub`. A setting whose
/// file is gone is never passed over for the default.
#[test]
fn the_key_is_the_ssh_key_setting_else_the_default_under_home() {
    let dir = tempfile::tempdir().expect("dir");
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).expect("ssh dir");
    let default = home.join(".ssh/id_ed25519.pub");
    // No config file: no setting.
    let config = dir.path().join("config.toml");
    assert_eq!(super::public_key(Some(&config), Some(&home)), None);
    std::fs::write(&default, format!("{KEY}\n")).expect("default key");
    assert_eq!(
        super::public_key(Some(&config), Some(&home)),
        Some(default.clone())
    );
    assert_eq!(super::public_key(None, Some(&home)), Some(default));
    let other = dir.path().join("other.pub");
    std::fs::write(&other, format!("{OTHER_KEY}\n")).expect("other key");
    crate::account::config::set(&config, "ssh_key", other.to_str().expect("a path")).expect("set");
    assert_eq!(
        super::public_key(Some(&config), Some(&home)),
        Some(other.clone())
    );
    std::fs::remove_file(&other).expect("removed");
    assert_eq!(super::public_key(Some(&config), Some(&home)), None);
    assert_eq!(super::public_key(None, None), None);
}

/// The Security Check logs in with that key too: the default when
/// `ssh_key` is unset, its private half beside it with no agent. It
/// still takes only one public key line in a `.pub` file.
#[cfg(feature = "security-check-pilot")]
#[test]
fn the_security_check_logs_in_with_the_default_key_when_ssh_key_is_unset() {
    use erpc_ssh::Identity;

    use super::security_identity_from as identity;

    let dir = tempfile::tempdir().expect("dir");
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).expect("ssh dir");
    let config = dir.path().join("config.toml");
    assert_eq!(identity(Some(&config), Some(&home), None), None);
    std::fs::write(home.join(".ssh/id_ed25519.pub"), format!("{KEY} fixture\n"))
        .expect("default key");
    assert_eq!(
        identity(Some(&config), Some(&home), None),
        Some(Identity::File(home.join(".ssh/id_ed25519")))
    );
    // Set: that key, and not the default.
    let other = dir.path().join("other.pub");
    std::fs::write(&other, format!("{OTHER_KEY}\n")).expect("other key");
    crate::account::config::set(&config, "ssh_key", other.to_str().expect("a path")).expect("set");
    assert_eq!(
        identity(Some(&config), Some(&home), None),
        Some(Identity::File(dir.path().join("other")))
    );
    // Set to a file that is not one public key line, or not a .pub.
    std::fs::write(&other, format!("{KEY}\n{OTHER_KEY}\n")).expect("two keys");
    assert_eq!(identity(Some(&config), Some(&home), None), None);
    let bare = dir.path().join("bare");
    std::fs::write(&bare, format!("{KEY}\n")).expect("no extension");
    crate::account::config::set(&config, "ssh_key", bare.to_str().expect("a path")).expect("set");
    assert_eq!(identity(Some(&config), Some(&home), None), None);
}

/// The agents the key may be held in are asked in one order wherever
/// erpc logs in: 1Password's macOS socket, its Linux one, then
/// `SSH_AUTH_SOCK`'s; only those whose socket is there.
#[test]
fn the_agents_are_1passwords_then_ssh_auth_socks_and_only_those_there() {
    use super::agent_sockets;

    let dir = tempfile::tempdir().expect("dir");
    let home = dir.path().join("home");
    let mac = home.join("Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock");
    let linux = home.join(".1password/agent.sock");
    let env = dir.path().join("env-agent.sock");
    assert!(agent_sockets(Some(&home), Some(env.clone())).is_empty());
    assert!(agent_sockets(None, None).is_empty());
    for socket in [&mac, &linux, &env] {
        std::fs::create_dir_all(socket.parent().expect("parent")).expect("dir");
        std::fs::write(socket, b"").expect("socket stand-in");
    }
    assert_eq!(
        agent_sockets(Some(&home), Some(env.clone())),
        vec![mac.clone(), linux.clone(), env.clone()]
    );
    assert_eq!(agent_sockets(None, Some(env.clone())), vec![env.clone()]);
    assert_eq!(agent_sockets(Some(&home), None), vec![mac, linux]);
}

/// The Security Check takes the private half of its key from the first
/// agent that holds it, 1Password's included, as `erpc worker` does;
/// else from the file beside the `.pub`. An agent that does not hold
/// the key, or whose socket is not an absolute path, is passed over.
#[cfg(feature = "security-check-pilot")]
#[test]
fn the_security_check_takes_the_key_from_1passwords_agent_as_deploy_does() {
    use erpc_ssh::Identity;

    use super::security_identity_with as identity;

    let dir = tempfile::tempdir().expect("dir");
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).expect("ssh dir");
    let public = home.join(".ssh/id_ed25519.pub");
    std::fs::write(&public, format!("{KEY} fixture\n")).expect("default key");
    let config = dir.path().join("config.toml");
    let one_password = home.join(".1password/agent.sock");
    std::fs::create_dir_all(one_password.parent().expect("parent")).expect("dir");
    std::fs::write(&one_password, b"").expect("socket stand-in");
    let env = dir.path().join("env-agent.sock");
    std::fs::write(&env, b"").expect("socket stand-in");
    let agent = |socket: &std::path::Path| {
        Some(Identity::Agent {
            socket: socket.to_owned(),
            public_key: public.clone(),
        })
    };
    let file = Some(Identity::File(home.join(".ssh/id_ed25519")));
    let holder = |held_by: Vec<std::path::PathBuf>| {
        move |socket: &std::path::Path, line: &str| {
            assert!(line.starts_with(KEY), "{line}");
            held_by.iter().any(|s| s == socket)
        }
    };
    let at = |auth_sock: Option<std::path::PathBuf>, held_by| {
        identity(Some(&config), Some(&home), auth_sock, holder(held_by))
    };
    // The key only in 1Password: its agent, with no SSH_AUTH_SOCK.
    assert_eq!(at(None, vec![one_password.clone()]), agent(&one_password));
    // In both: 1Password's is asked first.
    assert_eq!(
        at(Some(env.clone()), vec![one_password.clone(), env.clone()]),
        agent(&one_password)
    );
    // Only in SSH_AUTH_SOCK's: that one.
    assert_eq!(at(Some(env.clone()), vec![env.clone()]), agent(&env));
    // In no agent: the file beside the .pub.
    assert_eq!(at(Some(env.clone()), vec![]), file);
    // A relative SSH_AUTH_SOCK is never asked, even one that is there
    // (tests run in the package's directory, beside its Cargo.toml).
    let relative = std::path::PathBuf::from("Cargo.toml");
    assert!(relative.exists());
    assert_eq!(at(Some(relative.clone()), vec![relative]), file);
}

/// The Security Check takes the key-only pin at the rental's address
/// when it is that VPS's, or a server kept in the ERPC account's (VPS id
/// 0 and the account's id, as `erpc worker deploy --new-server` writes
/// it), or one machine's pin reached both ways: never an unfinished one,
/// another VPS's (with or without an account id), one with neither id,
/// one at another address, or one whose host key does not parse.
#[cfg(feature = "security-check-pilot")]
#[test]
fn the_security_check_takes_this_vps_or_the_account_servers_key_only_pin() {
    use super::security_pin_at;

    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    for (ip, held) in [
        ("203.0.113.1", pin(KEY, 9, None, true)),
        ("203.0.113.2", pin(KEY, 9, None, false)),
        ("203.0.113.3", pin(OTHER_KEY, 0, Some(SERVER), true)),
        ("203.0.113.4", pin("ssh-ed25519 AAAA", 9, None, true)),
        ("203.0.113.5", pin(KEY, 0, Some(SERVER), false)),
        ("203.0.113.6", pin(KEY, 0, None, true)),
        ("203.0.113.7", pin(KEY, 11, Some(SERVER), true)),
        ("203.0.113.8", pin(OTHER_KEY, 9, Some(SERVER), true)),
        (
            "203.0.113.10",
            pin("ssh-ed25519 AAAA", 0, Some(SERVER), true),
        ),
    ] {
        save_pin(&path, ip, held).expect("saved");
    }
    for (ip, id, key) in [
        ("203.0.113.1", 9, KEY),
        // The account's server, as the account lists it at this address
        // under whatever VPS id it has.
        ("203.0.113.3", 9, OTHER_KEY),
        ("203.0.113.3", 10, OTHER_KEY),
        // One machine reached both ways: its VPS id and the account's.
        ("203.0.113.8", 9, OTHER_KEY),
    ] {
        let login = security_pin_at(&path, ip, id).expect("pinned");
        assert_eq!(
            (login.host_key.to_openssh(), login.user.as_str(), login.port),
            (key.to_owned(), "ubuntu", 22),
            "{ip} {id}"
        );
    }
    for (ip, id) in [
        ("203.0.113.1", 10),
        ("203.0.113.2", 9),
        ("203.0.113.4", 9),
        ("203.0.113.5", 9),
        ("203.0.113.6", 9),
        ("203.0.113.7", 9),
        ("203.0.113.8", 10),
        ("203.0.113.9", 9),
        ("203.0.113.10", 9),
    ] {
        assert!(security_pin_at(&path, ip, id).is_none(), "{ip} {id}");
    }
}

/// The account's servers `servers`, ended.
fn account(servers: &[String]) -> Ended<'_> {
    Ended {
        account_servers: servers,
        ..Ended::default()
    }
}

/// Pins of four machines: the account's server `SERVER`, VPS 570059,
/// another VPS, and the account's other server, each at an address of
/// its own.
fn four_pins(path: &std::path::Path) {
    save_pin(path, IP, pin(KEY, 0, Some(SERVER), true)).expect("saved");
    save_pin(path, "203.0.113.2", pin(OTHER_KEY, 570_059, None, true)).expect("saved");
    save_pin(path, "203.0.113.3", pin(KEY, 570_060, None, true)).expect("saved");
    save_pin(
        path,
        "203.0.113.4",
        pin(
            OTHER_KEY,
            0,
            Some("1a2b3c4d-0000-4000-8000-000000000000"),
            true,
        ),
    )
    .expect("saved");
}

#[test]
fn a_server_a_delete_ended_takes_its_own_pin_with_it_and_no_other() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    // No pin file: nothing to forget, and none is made.
    assert_eq!(
        forget_ended_at(&path, &account(&[SERVER.to_owned()])),
        Ok(Vec::new())
    );
    assert!(!path.exists());
    four_pins(&path);
    // The account's server, by the account's id of it: only its pin.
    let gone = forget_ended_at(&path, &account(&[SERVER.to_owned()])).expect("forgot");
    assert_eq!(gone, [IP]);
    let pins = load_pins(&path).expect("read");
    assert_eq!(pins.len(), 3);
    assert!(!pins.contains_key(IP));
    // Ended again: nothing more goes.
    assert_eq!(
        forget_ended_at(&path, &account(&[SERVER.to_owned()])),
        Ok(Vec::new())
    );
    // A VPS, by its id: only its pin, not another VPS's with the same
    // host key elsewhere.
    let gone = forget_ended_at(
        &path,
        &Ended {
            vps_id: Some(570_059),
            at: None,
            ..Ended::default()
        },
    )
    .expect("forgot");
    assert_eq!(gone, ["203.0.113.2"]);
    assert_eq!(load_pins(&path).expect("read").len(), 2);
}

#[test]
fn an_ended_servers_pin_is_known_by_its_host_key_at_its_address_never_by_the_address_alone() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    four_pins(&path);
    // Another machine at the address (another host key): kept.
    let gone = forget_ended_at(
        &path,
        &Ended {
            vps_id: None,
            at: Some(("203.0.113.3", OTHER_KEY)),
            ..Ended::default()
        },
    )
    .expect("read");
    assert!(gone.is_empty());
    // The same key at another address: kept.
    let gone = forget_ended_at(
        &path,
        &Ended {
            vps_id: None,
            at: Some(("203.0.113.9", KEY)),
            ..Ended::default()
        },
    )
    .expect("read");
    assert!(gone.is_empty());
    // Its own host key at its address, a comment aside: it goes, even
    // with an id the pin does not carry (a bare-metal server has none
    // here).
    let gone = forget_ended_at(
        &path,
        &Ended {
            vps_id: None,
            at: Some(("203.0.113.3", &format!("{KEY} root@bot"))),
            ..Ended::default()
        },
    )
    .expect("forgot");
    assert_eq!(gone, ["203.0.113.3"]);
    // A pin with no VPS id is no VPS's by its id: an id of 0 matches
    // none, and the account's pins stay.
    let gone = forget_ended_at(
        &path,
        &Ended {
            vps_id: Some(0),
            at: None,
            ..Ended::default()
        },
    )
    .expect("read");
    assert!(gone.is_empty());
    assert_eq!(load_pins(&path).expect("read").len(), 3);
}

#[test]
fn a_vps_moved_into_the_account_and_ended_there_lets_the_next_server_at_its_address_log_in() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    // Pinned as an ERPC VPS: its VPS id, no account id.
    save_pin(&path, IP, pin(KEY, 570_059, None, true)).expect("saved");
    let next = HostKey::parse(OTHER_KEY).expect("a key");
    let next_server = "1a2b3c4d-0000-4000-8000-000000000000";
    // Left there, it stops the first login of the next server handed
    // the address.
    let pins = load_pins(&path).expect("read");
    assert!(matches!(
        account_decide(&pins, IP, next_server, &next, &path),
        Err(NotReady::Stop(_))
    ));
    // Ended as the account's server, known by its host key at its
    // address too: its pin goes, and the next server's login goes on.
    let servers = [SERVER.to_owned()];
    let gone = forget_ended_at(
        &path,
        &Ended {
            account_servers: &servers,
            at: Some((IP, KEY)),
            ..Ended::default()
        },
    )
    .expect("forgot");
    assert_eq!(gone, [IP]);
    let pins = load_pins(&path).expect("read");
    assert!(matches!(
        account_decide(&pins, IP, next_server, &next, &path),
        Ok(false)
    ));
}

#[test]
fn an_unreadable_pin_file_is_not_written_over_by_a_delete() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("vps_hosts.json");
    std::fs::write(&path, "{ not json").expect("written");
    assert!(forget_ended_at(&path, &account(&[SERVER.to_owned()])).is_err());
    assert_eq!(std::fs::read_to_string(&path).expect("read"), "{ not json");
}

#[test]
fn a_pin_from_before_vps_ids_counts_as_unfinished() {
    let old: Pin =
        serde_json::from_str(r#"{"hostKey":"ssh-ed25519 AAAA","user":"ubuntu","port":22}"#)
            .expect("read");
    assert!(!old.key_only);
    assert_eq!(old.vps_id, 0);
}

#[test]
fn values_are_read_from_their_lines() {
    let out = b"key=installed\ncontroller=203.0.113.9\n";
    assert_eq!(value(out, "controller").as_deref(), Some("203.0.113.9"));
    assert_eq!(value(out, "key").as_deref(), Some("installed"));
    assert_eq!(value(out, "sudo"), None);
}

#[test]
fn erpc_worker_ssh_key_separates_identity_from_public_key_lookup() {
    use super::{Identity, login_identity_with_env, login_key_with_env};

    let dir = tempfile::tempdir().expect("dir");
    assert!(login_identity_with_env(Some(std::path::Path::new(""))).is_err());
    assert!(login_key_with_env(Some(std::path::Path::new(""))).is_err());
    assert!(login_identity_with_env(Some(std::path::Path::new("   "))).is_err());
    assert!(login_key_with_env(Some(std::path::Path::new("   "))).is_err());
    let missing = dir.path().join("missing_key");
    assert!(login_identity_with_env(Some(&missing)).is_err());
    assert!(login_key_with_env(Some(&missing)).is_err());

    // Bare private key without `<path>.pub`: `login_identity` succeeds, while
    // `login_key` refuses rather than returning the private key path as `.pub`.
    let priv_only = dir.path().join("ci_id_ed25519");
    std::fs::write(&priv_only, "PRIVATE-KEY-PLACEHOLDER\n").expect("write priv");
    match login_identity_with_env(Some(&priv_only)).expect("identity") {
        Identity::File(p) => assert_eq!(p, priv_only),
        Identity::Agent { .. } => panic!("expected file identity"),
    }
    let no_pub_err = login_key_with_env(Some(&priv_only)).expect_err("requires .pub");
    assert!(
        no_pub_err.contains("has no public key file"),
        "{no_pub_err}"
    );

    // Private key with a valid OpenSSH `.pub` beside it: both succeed, and
    // `login_key` returns the `.pub` path in the first slot.
    let pub_beside = dir.path().join("ci_id_ed25519.pub");
    std::fs::write(&pub_beside, format!("{KEY} ci@test\n")).expect("write pub");
    let (pub_out, id_out) = login_key_with_env(Some(&priv_only)).expect("login_key with .pub");
    assert_eq!(pub_out, pub_beside);
    match id_out {
        Identity::File(p) => assert_eq!(p, priv_only),
        Identity::Agent { .. } => panic!("expected file identity"),
    }

    // Passing `.pub` directly also resolves the private file beside it.
    let (pub_direct, id_direct) =
        login_key_with_env(Some(&pub_beside)).expect("login_key from .pub");
    assert_eq!(pub_direct, pub_beside);
    match id_direct {
        Identity::File(p) => assert_eq!(p, priv_only),
        Identity::Agent { .. } => {}
    }
}
