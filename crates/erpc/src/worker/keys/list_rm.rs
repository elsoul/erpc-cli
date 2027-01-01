// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Dir, Outcome, Report, edit, failed, json, load, rewrite, secrets};

/// `erpc worker secret list`: every secret by name and reference, and the
/// required settings not set.
pub(crate) fn list(json: bool, dir: &Dir) -> Outcome {
    let (_, m) = match load(dir) {
        Ok(found) => found,
        Err(e) => return e.into(),
    };
    let access_vars = m.access_everywhere_vars();
    let missing_reqs = m.missing_besides(&access_vars);
    if json {
        crate::print_json(&json!({ "secrets": m.secrets, "missing": missing_reqs }));
        return Outcome::Done(String::new());
    }
    // A set of settings reads "A or B".
    let missing: Vec<String> = missing_reqs.iter().map(ToString::to_string).collect();
    let scope = dir.scope();
    let mut lines: Vec<String> = m
        .secrets
        .iter()
        .map(|(name, r)| format!("{name}  {r}"))
        .collect();
    if lines.is_empty() {
        lines.push(t!("worker_keys.list.none", dir_scope = scope));
    }
    for name in &missing {
        lines.push(t!("worker_keys.list.missing_plain", name));
    }
    let mut report = Report::new();
    if m.secrets.is_empty() {
        report = report.info(t!("worker_keys.list.none", dir_scope = scope));
    } else {
        report = report
            .marked("🔐", t!("worker_keys.list.title", app = m.name))
            .fields(
                m.secrets
                    .iter()
                    .map(|(name, r)| (name.clone(), r.to_string())),
            );
    }
    for name in missing {
        report = report.warning(t!("worker_keys.list.missing", name));
    }
    Outcome::Done(report.or_plain(lines.join("\n")))
}

/// `erpc worker secret rm`: removes a secret's reference. A value kept in
/// 1Password or the keychain stays there, which erpc does not delete from;
/// one kept in the keystore is deleted with it, unless another setting of
/// the app names the same entry.
pub(crate) fn remove(json: bool, dir: &Dir, name: &str) -> Outcome {
    use crate::worker::secrets::Fate;
    let (path, m) = match load(dir) {
        Ok(found) => found,
        Err(e) => return e.into(),
    };
    let Some(reference) = m.secrets.get(name).cloned() else {
        return failed(t!("worker_keys.rm.not_there", name)).into();
    };
    // erpc.toml first: a value deleted and still named would be worse than
    // one named no longer and still kept.
    if let Err(e) = rewrite(&path, |text| {
        edit::remove_secret(text, name).map(|(t, _)| t)
    }) {
        return e.into();
    }
    let fate = secrets::forget(&m, name, &reference);
    if json {
        let still_kept = !matches!(fate, Fate::Deleted | Fate::Absent);
        crate::print_json(&json!({
            "name": name,
            "removed": true,
            "still_kept_at": still_kept.then_some(&reference),
            "deleted": fate == Fate::Deleted,
        }));
        return Outcome::Done(String::new());
    }
    let done = Report::new().done(t!("worker_keys.rm.done", name));
    let source = &reference;
    Outcome::Done(match fate {
        Fate::Kept => done
            .info(t!("worker_keys.rm.still_kept", source))
            .or_plain(t!("worker_keys.rm.plain", name, source)),
        Fate::Deleted => done.info(t!("worker_keys.rm.deleted", source)).text(),
        Fate::Absent => done.info(t!("worker_keys.rm.absent", source)).text(),
        Fate::Shared(other) => done.info(t!("worker_keys.rm.shared", source, other)).text(),
        Fate::Key => done.info(t!("worker_keys.rm.is_key", source)).text(),
        Fate::Seal => done.info(t!("worker_keys.rm.is_seal", source)).text(),
        Fate::NotDeleted(error) => done
            .warning(t!("worker_keys.rm.not_deleted", source, error))
            .text(),
    })
}
