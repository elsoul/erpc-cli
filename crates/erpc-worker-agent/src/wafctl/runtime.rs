// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// What the proxy's stats file at `path` says: none when there is no
/// file (the proxy has not written one yet, or does not run), else the
/// stats, or why they are not shown.
///
/// This is read as root, and the file is in the proxy's runtime directory,
/// which the proxy can write to: the one program on the server that faces
/// the network. So, as `ctl` reads a worker's `wanted` file, it is opened
/// without following a link and without waiting (a FIFO would hold `ctl`
/// here, and `erpc worker status` with it), only a regular file is read,
/// and no more of it than [`MAX_STATS_BYTES`]. What is read is taken only
/// as stats ([`WafStats::parse`]): a time, and numbers under the names the
/// proxy counts by. Why it does not read is said without a word of what
/// was in it.
pub(super) fn counted(path: &std::path::Path) -> Option<Result<WafStats, String>> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(file) => std::fs::File::from(file),
        Err(rustix::io::Errno::NOENT) => return None,
        Err(_) => return Some(Err("the WAF stats file could not be opened".to_owned())),
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Some(Err("the WAF stats file is not a regular file".to_owned()));
    }
    let mut text = Vec::new();
    match file.take(MAX_STATS_BYTES + 1).read_to_end(&mut text) {
        Ok(read) if read as u64 <= MAX_STATS_BYTES => {}
        Ok(_) => {
            return Some(Err(format!(
                "the WAF stats file is larger than {MAX_STATS_BYTES} bytes, which no proxy writes"
            )));
        }
        Err(_) => return Some(Err("the WAF stats file could not be read".to_owned())),
    }
    let Ok(text) = String::from_utf8(text) else {
        return Some(Err("the WAF stats are not valid: not UTF-8".to_owned()));
    };
    // serde's own words for what is wrong can quote what it found, so
    // they are not passed on.
    let Ok(stats) = serde_json::from_str::<WafStats>(&text) else {
        return Some(Err("the WAF stats are not valid".to_owned()));
    };
    Some(stats.validate().map(|()| stats))
}

/// How worker `id`'s WAF is, for `status` and `firewall-show`: null when
/// it has none; else whether its unit is active, what its config has it
/// listen on and forward to, and what it has counted since it started,
/// when its stats file is there ([`counted`]).
///
/// `config` is the file `waf-apply` wrote, as the agent installed reads
/// and checks it here ([`WafConfig::parse`]). It is null when the file
/// does not read. Whether it is what the proxy runs is said by the two
/// that follow.
///
/// `started` says whether the proxy was started after its files last
/// changed, that file and its unit ([`Started`]): `after_config`,
/// `before_config` or `unknown`. Only with `after_config` was the proxy
/// started with the files as they are: `waf-apply` restarts the proxy
/// whenever it writes one of them, but an apply that ended between the
/// two, or anything else that changed a file, leaves a proxy that runs
/// the file from before. An apply that ended there is `before_config` by
/// the note it left, until an apply restarts the proxy, whenever the
/// proxy was started since.
///
/// `note_error` is null, or names something at the note's path that no
/// apply can remove, and why ([`Host::stuck`]): `started` is
/// `before_config` while it is there, and stays so after every apply,
/// until root removes it.
///
/// `binary` says whether the proxy that runs is the agent installed
/// ([`Binary`]): `installed`, `other` or `unknown`. Only with `installed`
/// is `config` read as the proxy reads it: an earlier agent's proxy may
/// have read the same file otherwise (a key it did not know and this one
/// gives a default), and may lack what this one's proxy does.
///
/// erpc takes the rules in force for the ones `erpc.toml` makes only when
/// `config` is the config it makes, `started` is `after_config` and
/// `binary` is `installed`, and does not open the WAF's port wider
/// otherwise.
///
/// Every string in it is one erpc may show: systemd's word for the state,
/// addresses, a time, and why the config or the stats do not read and
/// why the note stays, as printable ASCII of a bounded length.
pub(crate) fn status(host: &Host<'_>, id: &str) -> Value {
    let config = std::fs::read_to_string(host.config_path(id)).ok();
    if config.is_none() && !host.unit_path(id).exists() {
        return Value::Null;
    }
    let unit = server::waf_unit_name(id);
    let state = host.state(&unit);
    let binary = host.binary(&unit);
    let started = host.started(&unit, id);
    let config = config
        .ok_or_else(|| "it has a unit and no config".to_owned())
        .and_then(|text| WafConfig::parse(&text));
    let counted = counted(&host.stats_path(id));
    let read = config.as_ref().ok();
    let said = |why: &String| printable(why, SAID);
    json!({
        "unit": unit,
        "state": state,
        "active": state == "active",
        "listen": read.map(|c| c.listen),
        "port": read.map(|c| c.listen.port()),
        "upstream": read.map(|c| c.upstream),
        "config": read,
        "started": started.as_str(),
        "note_error": host.stuck(id),
        "binary": binary.as_str(),
        "config_error": config.as_ref().err().map(said),
        "stats": counted.as_ref().and_then(|s| s.as_ref().ok()),
        "stats_error": counted.as_ref().and_then(|s| s.as_ref().err()).map(said),
    })
}
