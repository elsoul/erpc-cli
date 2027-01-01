// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Checks `table` with `nft -c`, then loads it.
pub(super) fn load(tools: &dyn Tools, table: &str, path: &Path) -> Result<(), String> {
    write(path, table)?;
    let path = path.to_string_lossy();
    tools.run("nft", &["-c", "-f", &path])?;
    tools.run("nft", &["-f", &path]).map(|_| ())
}

/// Why `opening` is not one a server takes, whatever is in force there,
/// when it is not: its ports, how many addresses each names, its limit's
/// numbers. It opens a TCP port (one other than SSH's, for 1 to 64
/// addresses), a UDP port (one other than SSH's, for 1 to 64 IPv4
/// addresses, or for any IPv4 address when it says so and names none), or
/// both. A TCP port 0 with no address and no limit opens no TCP port, for
/// a worker that opens its UDP port alone. An opening that opens nothing
/// is refused: to close a worker's ports, erpc sends no opening.
pub(super) fn refuse_shape(opening: &Opening, ssh_port: u16) -> Result<(), String> {
    let o = opening;
    let tcp_ok = if o.allow.is_empty() {
        o.port == 0 && o.limit.is_none()
    } else {
        o.port != 0 && o.port != ssh_port && o.allow.len() <= 64
    };
    if !tcp_ok {
        return Err(
            "an opening is a port other than SSH's, for 1 to 64 addresses, or port 0 for none"
                .to_owned(),
        );
    }
    if let Some(problem) = o
        .limit
        .and_then(|limit| limit.problems().into_iter().next())
    {
        return Err(format!("the opening's limit on new connections: {problem}"));
    }
    if let Some(udp) = &o.udp
        && (udp.port == 0 || udp.port == ssh_port || udp.allow.len() > 64 || !udp.names_senders())
    {
        return Err(
            "an opening's UDP port is a port other than SSH's, for 1 to 64 IPv4 addresses, or \
             for any address when it says so and names none"
                .to_owned(),
        );
    }
    if o.allow.is_empty() && o.udp.is_none() {
        return Err(
            "an opening opens a TCP port, a UDP port or both; to close them, send none".to_owned(),
        );
    }
    Ok(())
}

/// The refusal for an opening that names "everyone" on a port that is not
/// the one the worker's WAF listens on (`waf_port`: none when the worker
/// has no WAF, or one whose config does not read): only a WAF's port may
/// be open to everyone. None for any other opening: an app's own port is
/// open to the addresses it names, as it always was.
pub(super) fn refuse_everyone(opening: &Opening, waf_port: Option<u16>) -> Option<String> {
    let everyone = opening.allow.iter().find(|c| c.is_everyone())?;
    (waf_port != Some(opening.port)).then(|| {
        format!(
            "{everyone} is every address, and port {} is not the one this worker's WAF listens \
             on; only a WAF's port is opened to everyone",
            opening.port
        )
    })
}

/// Whether `opening` lets in nobody that `in_force`, the worker's opening
/// in force, does not: the same port, with the same limit on new
/// connections, to addresses that are each, as written, among the ones in
/// force. Applying it makes nothing wider than it is. Its UDP port is not
/// looked at: what this excuses is the refusal of everyone to a TCP port,
/// and a UDP port is checked on its own ([`refuse_shape`]).
pub(super) fn within(opening: &Opening, in_force: Option<&Opening>) -> bool {
    in_force.is_some_and(|now| {
        opening.port == now.port
            && opening.limit == now.limit
            && opening.allow.iter().all(|a| now.allow.contains(a))
    })
}

/// What `firewall-apply` takes, whatever is in force on the server: an SSH
/// port, and no opening (to close the worker's ports) or one of the shape
/// [`refuse_shape`] takes.
pub(super) fn check(request: &FirewallRequest) -> Result<(), String> {
    if request.ssh_port == 0 {
        return Err("0 is not the SSH port".to_owned());
    }
    request
        .opening
        .as_ref()
        .map_or(Ok(()), |o| refuse_shape(o, request.ssh_port))
}

/// `firewall-apply`: this worker's opening (stdin) applied to the table,
/// under the rollback timer.
pub(crate) fn apply(id: &str) -> Result<Value, String> {
    let mut input = String::new();
    std::io::stdin()
        .lock()
        .take(64 * 1024)
        .read_to_string(&mut input)
        .map_err(|e| format!("could not read standard input: {e}"))?;
    apply_to(&Host::server(), id, &input)
}

/// [`apply`] on `host`, with the request `input`. The opening is checked
/// ([`refuse_shape`], [`refuse_everyone`]) before the lock is taken, a
/// file written or a tool run: whatever erpc sent, this is where
/// "everyone" is refused to a port that is not the one the worker's WAF
/// listens on.
///
/// With one exception, looked at once the lock is held: an opening that
/// lets in nobody the worker's opening in force does not ([`within`]) is
/// applied whatever the WAF's config reads as. It makes nothing wider,
/// and it is what erpc asks of a server whose WAF's config does not read
/// (an agent installed since does not take the file, say) while its port
/// is open to everyone: the opening in force, again, on the way to the
/// `waf-apply` that writes a config that reads. Refused, a deploy could
/// not get that far until the port had been closed.
pub(super) fn apply_to(host: &Host<'_>, id: &str, input: &str) -> Result<Value, String> {
    let request: FirewallRequest =
        serde_json::from_str(input.trim()).map_err(|e| format!("not a firewall request: {e}"))?;
    check(&request)?;
    let (d, tools) = (&host.dir, host.tools);
    // The refusal of everyone on a port that is not known to be the
    // WAF's, kept for under the lock where the worker has an opening in
    // force that this one may be within. Without one it is refused here.
    let mut everyone = None;
    if let Some(o) = &request.opening
        && let Some(refused) = refuse_everyone(o, wafctl::listen_port(&host.waf, id))
    {
        if !d.join("workers").join(format!("{id}.json")).exists() {
            return Err(refused);
        }
        everyone = Some(refused);
    }
    let _lock = lock(d)?;
    std::fs::create_dir_all(d.join("workers"))
        .map_err(|e| format!("could not make {}: {e}", d.display()))?;
    // Another worker's change, not yet confirmed, has its own timer:
    // stopping it would keep a table nobody proved lets erpc in.
    refuse_while_waiting(d, || tools.armed())?;
    if let (Some(refused), Some(o)) = (everyone, &request.opening)
        && !within(o, openings(d, None)?.get(id))
    {
        return Err(refused);
    }
    let all = openings(d, Some((id, request.opening.as_ref())))?;
    let table = firewall_table(request.ssh_port, &all);
    let _ = tools.run("systemctl", &["stop", &format!("{ROLLBACK_UNIT}.timer")]);
    // What is in force now is what the timer goes back to.
    let previous = std::fs::read_to_string(d.join("applied.nft"))
        .unwrap_or_else(|_| "table inet erpc_worker\ndelete table inet erpc_worker\n".to_owned());
    write(&d.join("previous.nft"), &previous)?;
    let pending = serde_json::to_string(&json!({
        "id": id,
        "ssh_port": request.ssh_port,
        "opening": request.opening,
    }))
    .map_err(|e| e.to_string())?;
    write(&d.join("pending.json"), &pending)?;
    let _ = std::fs::remove_file(d.join(ROLLED_BACK));
    let _ = std::fs::remove_file(d.join(CONFIRMING));
    // The timer puts the previous table back only if it takes the pending
    // change first, by a rename `confirm` races for: one of them wins.
    let rollback = rollback_command(d);
    tools.run(
        "systemd-run",
        &[
            "--quiet",
            "--collect",
            &format!("--unit={ROLLBACK_UNIT}"),
            &format!("--on-active={FIREWALL_ROLLBACK_SECONDS}"),
            "/bin/sh",
            "-c",
            &rollback,
        ],
    )?;
    if let Err(e) = load(tools, &table, &d.join("pending.nft")) {
        let _ = tools.run("systemctl", &["stop", &format!("{ROLLBACK_UNIT}.timer")]);
        return Err(e);
    }
    Ok(json!({ "ok": true, "firewall": "applied", "rollback_seconds": FIREWALL_ROLLBACK_SECONDS }))
}

/// `firewall-confirm`: keeps what `firewall-apply` loaded, when its timer
/// has not run out.
pub(crate) fn confirm() -> Result<Value, String> {
    let d = dir();
    let _lock = lock(&d)?;
    // No timer means the change is not in force: the rollback ran, or the
    // server restarted and loaded the table kept before it. Checked before
    // the change is taken, so a timer that fires in between takes it
    // first, and confirm reports that.
    if !armed()? {
        set_aside(&d);
        return Ok(rolled_back());
    }
    let Some(pending) = claim(&d) else {
        return Ok(rolled_back());
    };
    // The change is this command's now: the timer, if it fires, finds
    // nothing to take and leaves the table alone.
    let _ = run("systemctl", &["stop", &format!("{ROLLBACK_UNIT}.timer")]);
    let pending: Value = serde_json::from_str(&pending).map_err(|e| e.to_string())?;
    let id = pending["id"].as_str().unwrap_or_default();
    if !erpc_worker::server::is_unit_id(id) {
        return Err("the pending change names no worker".to_owned());
    }
    let opening_path = d.join("workers").join(format!("{id}.json"));
    match pending.get("opening").filter(|o| !o.is_null()) {
        Some(opening) => write(&opening_path, &opening.to_string())?,
        None => {
            let _ = std::fs::remove_file(&opening_path);
        }
    }
    std::fs::rename(d.join("pending.nft"), d.join("applied.nft"))
        .map_err(|e| format!("could not keep the table: {e}"))?;
    let _ = std::fs::remove_file(d.join(CONFIRMING));
    boot_unit()?;
    Ok(json!({ "ok": true, "firewall": "confirmed" }))
}

/// Loads the kept table at boot, after nftables' own rules.
pub(super) fn boot_unit() -> Result<(), String> {
    let unit = format!(
        "# Written by erpc worker. Loads the worker firewall at boot.\n\
         [Unit]\n\
         Description=erpc worker firewall\n\
         DefaultDependencies=no\n\
         After=nftables.service\n\
         Wants=network-pre.target\n\
         Before=network-pre.target shutdown.target\n\
         Conflicts=shutdown.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         ExecStart=/usr/sbin/nft -f {FIREWALL_DIR}/applied.nft\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    let path = PathBuf::from("/etc/systemd/system").join(BOOT_UNIT);
    if std::fs::read_to_string(&path).ok().as_deref() != Some(unit.as_str()) {
        write(&path, &unit)?;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        run("systemctl", &["daemon-reload"])?;
    }
    run("systemctl", &["enable", "--quiet", BOOT_UNIT]).map(|_| ())
}

/// The firewall held for closing a worker's port: taken by `remove` before
/// it takes the worker down and kept until the port is closed, so no other
/// change can come in between, and a refusal leaves the worker as it was.
pub(crate) struct Held {
    // Held, not read: the lock lasts as long as this does.
    pub(super) _lock: std::fs::File,
}

/// Takes the firewall for [`close`], refused while another worker's change
/// waits to be confirmed: that change has this worker's opening in both
/// its tables, so either its confirm or its rollback would open the port
/// again.
pub(crate) fn hold() -> Result<Held, String> {
    let d = dir();
    let file = lock(&d)?;
    refuse_while_waiting(&d, armed)?;
    Ok(Held { _lock: file })
}

/// Closes `id`'s port at once (it cannot lock anyone out), with the
/// firewall held. Nothing to do when the server has no worker firewall.
pub(crate) fn close(id: &str, _held: &Held) -> Result<Value, String> {
    let d = dir();
    let opening_path = d.join("workers").join(format!("{id}.json"));
    if !d.join("applied.nft").exists() {
        let _ = std::fs::remove_file(&opening_path);
        return Ok(json!("none"));
    }
    let ssh_port = std::fs::read_to_string(d.join("applied.nft"))
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("tcp dport ")
                    .and_then(|r| r.strip_suffix(" accept"))
                    .and_then(|p| p.parse::<u16>().ok())
            })
        })
        .unwrap_or(22);
    let all = openings(&d, Some((id, None)))?;
    load(&Real, &firewall_table(ssh_port, &all), &d.join("next.nft"))?;
    std::fs::rename(d.join("next.nft"), d.join("applied.nft"))
        .map_err(|e| format!("could not keep the table: {e}"))?;
    let _ = std::fs::remove_file(&opening_path);
    Ok(json!("closed"))
}
