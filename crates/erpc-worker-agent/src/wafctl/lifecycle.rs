// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// `waf-apply`: worker `id`'s WAF made what `input` says, and listening.
///
/// `input` is a [`WafConfig`] as JSON. It is refused, before anything is
/// written, when it is not one the proxy takes ([`WafConfig::parse`], which
/// lets it forward to loopback only), or when the stats file it names is
/// not this worker's: a config for another worker, or one that would have
/// the proxy write somewhere else, is not installed under this id.
///
/// The config (root's, readable by all: the proxy runs as a user of its
/// own, and it holds no secret) and the unit are written when they differ
/// from what is there. The unit is enabled, and the proxy started when it
/// does not run; restarted when either file changed, when it does not
/// run the agent installed, or that cannot be told ([`Binary`]), and when
/// it was started before the config or the unit last changed, or that
/// cannot be told ([`Started`]); and left running otherwise
/// ([`Host::next`]). Then it is waited for ([`up`]).
///
/// Before the proxy is started or restarted, systemd is told to read the
/// unit files again (`daemon-reload`), whether or not this apply wrote
/// the unit: the unit on disk may be one an apply before this one wrote
/// and did not get to tell systemd of. A proxy left running is not
/// started from any unit, and no `daemon-reload` is asked for.
///
/// From before the first file is written until systemd has been asked to
/// start or restart the proxy, a note beside the config says that an
/// apply is under way ([`Host::begin`], [`Host::settled`]). An apply
/// that ends in between leaves it, and the proxy then counts as started
/// before its files last changed ([`Started::BeforeConfig`]) until an
/// apply restarts it: also when systemd started it again by itself
/// meanwhile, which dates its start after both files.
///
/// The answer is `ok`; `changed`, whether either file was written;
/// `proxy`, `started`, `restarted` or `running`; and, for a proxy that was
/// restarted, `restarted_because`: `changed`, `other_binary` (it ran an
/// agent from before the one installed), `unknown_binary` (which it ran
/// could not be told), `older_than_config` (it was started before its
/// config or its unit last changed, though this apply changed neither:
/// an apply before this one wrote the file and did not get to restart
/// the proxy) or `unknown_start` (when it was started could not be told).
/// And `note_error`: null, or the note's path and why it could not be
/// removed ([`Host::settled`]). The apply is `ok` all the same: the proxy
/// was started from the files as they are, and listens. But the note
/// stays, so every apply restarts the proxy (`older_than_config`) until
/// root removes what is there.
/// When the proxy does not come up the answer says why, in systemd's word
/// for the unit and the last lines of its journal, and what was there
/// before is put back ([`put_back`]).
///
/// An apply that is to change a file and cannot leave its note first,
/// because something no apply can remove is where the note goes
/// ([`Host::stuck`]), writes nothing and fails, with `note_error` beside
/// `error`: what is there is root's to remove, and another apply meets it
/// again. Any other failure has `note_error` null.
pub(crate) fn apply(host: &Host<'_>, id: &str, input: &str) -> Result<Value, String> {
    let config = WafConfig::parse(input.trim())?;
    let stats = server::waf_stats_path(id);
    if config.stats_path != stats {
        return Err(format!(
            "the WAF config names {} for its stats, and this worker's are {stats}",
            config.stats_path
        ));
    }
    let unit = server::waf_unit_name(id);
    let before = Before {
        config: std::fs::read_to_string(host.config_path(id)).ok(),
        unit: std::fs::read_to_string(host.unit_path(id)).ok(),
    };
    // Whether it failed at writing the files, the note first.
    let mut unwritten = false;
    let applied = (|| -> Result<Applied, String> {
        std::fs::create_dir_all(&host.configs)
            .and_then(|()| {
                std::fs::set_permissions(&host.configs, std::fs::Permissions::from_mode(0o755))
            })
            .map_err(|e| format!("could not make {}: {e}", host.configs.display()))?;
        let text = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())? + "\n";
        // needrestart is told nothing about this unit: it holds no key,
        // only bans and counts a restart forgets, so a package run on the
        // server may restart it (the rule that keeps needrestart off is
        // for the worker's own unit, `server::needrestart_conf`).
        let (config_changed, unit_changed) = host
            .write(id, &text, &server::waf_unit(id))
            .inspect_err(|_| unwritten = true)?;
        let changed = config_changed || unit_changed;
        let next = host.next(&unit, id, changed);
        // systemd reads the unit files again before it starts anything
        // from them, whichever apply wrote the unit: this one, or one
        // that ended before it got here, whose unit is the one on disk
        // and not the one systemd has.
        if next != Next::Leave {
            host.systemd.run(&["daemon-reload"])?;
        }
        host.systemd.run(&["enable", "--quiet", &unit])?;
        let (proxy, because, note) = match next {
            Next::Leave => ("running", None, None),
            Next::Start => {
                host.past_the_files(id);
                host.systemd.run(&["start", &unit])?;
                ("started", None, host.settled(id))
            }
            Next::Restart(because) => {
                host.past_the_files(id);
                host.systemd.run(&["restart", &unit])?;
                ("restarted", Some(because), host.settled(id))
            }
        };
        up(host, &unit, config.listen)?;
        Ok((changed, proxy, because, note))
    })();
    Ok(match applied {
        Ok((changed, proxy, because, note)) => json!({
            "ok": true,
            "changed": changed,
            "proxy": proxy,
            "restarted_because": because,
            "note_error": note,
            "unit": unit,
            "listen": config.listen,
            "upstream": config.upstream,
        }),
        Err(why) => {
            // Told before anything is put back: a note that keeps the
            // files from being changed keeps them so for every apply.
            let note = if unwritten { host.stuck(id) } else { None };
            let left = put_back(host, id, &before);
            json!({
                "ok": false,
                "error": format!("{why}; {left}"),
                "note_error": note,
                "unit": unit,
            })
        }
    })
}

/// Where to knock to see whether a proxy that listens on `listen` does:
/// loopback when it listens on every address.
pub(super) fn door(listen: SocketAddr) -> SocketAddr {
    match listen {
        SocketAddr::V4(a) if a.ip().is_unspecified() => (Ipv4Addr::LOCALHOST, a.port()).into(),
        SocketAddr::V6(a) if a.ip().is_unspecified() => (Ipv6Addr::LOCALHOST, a.port()).into(),
        other => other,
    }
}

/// Waits until the proxy is up: systemd calls its unit `active`, it has a
/// main process, and something accepts a connection on its port. All
/// three are seen twice, [`Host::pause`] apart, with the same main
/// process: a proxy that cannot listen (its port is another program's)
/// ends at once and systemd starts it again every two seconds, so for an
/// instant it is `active` while that other program accepts on the port;
/// it is never the same process twice.
///
/// # Errors
///
/// After [`Host::patience`]: what systemd calls the unit, and the last
/// lines of its journal, which is where the proxy says why it ended.
pub(super) fn up(host: &Host<'_>, unit: &str, listen: SocketAddr) -> Result<(), String> {
    let door = door(listen);
    let since = Instant::now();
    let mut seen = None;
    loop {
        let state = host.state(unit);
        let pid = host.systemd.pid(unit);
        let accepts = TcpStream::connect_timeout(&door, Duration::from_millis(500)).is_ok();
        if state == "active" && pid != 0 && accepts {
            if seen == Some(pid) {
                return Ok(());
            }
            seen = Some(pid);
        } else {
            seen = None;
        }
        if since.elapsed() >= host.patience {
            // The journal is the proxy's to write: what is passed on of it
            // is printable ASCII, and no more than a few lines' worth.
            let journal: Vec<String> = host
                .systemd
                .journal(unit)
                .iter()
                .map(|line| printable(line, SAID))
                .collect();
            let said = if journal.is_empty() {
                format!("its journal says nothing (journalctl -u {unit})")
            } else {
                format!("its journal ends: {}", journal.join(" | "))
            };
            let port = if accepts {
                "something accepts on the port, and it is not a proxy that stays up"
            } else {
                "nothing accepts on the port"
            };
            return Err(format!(
                "the WAF did not come up on {listen} within {} s: {unit} is {state}, {port}; \
                 {said}",
                host.patience.as_secs()
            ));
        }
        std::thread::sleep(host.pause);
    }
}

/// Puts back what a worker's WAF was before an apply that failed, as far
/// as it can, and says what is there now. A WAF that was there has its
/// config and unit written back and is restarted with them, systemd
/// having been told to read the unit files again first, whichever of the
/// two was written back. Where there was none, what the apply wrote is
/// removed, so that systemd does not go on starting a proxy that cannot
/// run.
///
/// Writing the files back is a change to them like the apply's own, with
/// the same note left first ([`Host::write`]). It is taken away once
/// systemd has read the unit files and restarted the proxy, both: where
/// either failed the proxy may run the files of the apply that failed,
/// and the note stays for the next apply.
pub(super) fn put_back(host: &Host<'_>, id: &str, before: &Before) -> String {
    let unit = server::waf_unit_name(id);
    let (Some(config), Some(unit_text)) = (&before.config, &before.unit) else {
        return match remove(host, id) {
            Ok(_) => "there was no WAF on this server before, and none is left".to_owned(),
            Err(e) => format!("what this left on the server could not be removed: {e}"),
        };
    };
    match host.write(id, config, unit_text) {
        Ok((false, false)) => "its config and unit are as they were".to_owned(),
        Ok(_) => {
            let read = host.systemd.run(&["daemon-reload"]);
            host.past_the_files(id);
            let restarted = host.systemd.run(&["restart", &unit]);
            if read.is_ok() && restarted.is_ok() {
                // The apply has failed and says so. A note that cannot be
                // removed is said by `status` and by the next apply.
                let _ = host.settled(id);
            }
            format!(
                "the config and the unit from before are back, and {unit} is {}",
                host.state(&unit)
            )
        }
        Err(e) => format!("what was there before could not be put back: {e}"),
    }
}

/// `waf-remove`: worker `id`'s WAF stopped and gone, its unit and its
/// config, and the note of an apply that did not finish; its runtime
/// directory, with the stats, goes when it stops. Not an error when
/// there is none.
pub(crate) fn remove(host: &Host<'_>, id: &str) -> Result<Value, String> {
    let unit = server::waf_unit_name(id);
    let (config_path, unit_path) = (host.config_path(id), host.unit_path(id));
    let mut removed = false;
    if unit_path.exists() {
        let _ = host.systemd.run(&["disable", "--now", "--quiet", &unit]);
        std::fs::remove_file(&unit_path)
            .map_err(|e| format!("could not remove {}: {e}", unit_path.display()))?;
        host.systemd.run(&["daemon-reload"])?;
        removed = true;
    }
    if config_path.exists() {
        std::fs::remove_file(&config_path)
            .map_err(|e| format!("could not remove {}: {e}", config_path.display()))?;
        removed = true;
    }
    // Nothing is left for the note to be about. One that cannot be
    // removed is met, and said, by the next apply.
    let _ = host.settled(id);
    Ok(json!({ "ok": true, "removed": removed }))
}

/// The port worker `id`'s WAF listens on, by its config; none when it has
/// no WAF, or a config that does not read.
pub(crate) fn listen_port(host: &Host<'_>, id: &str) -> Option<u16> {
    let text = std::fs::read_to_string(host.config_path(id)).ok()?;
    Some(WafConfig::parse(&text).ok()?.listen.port())
}
