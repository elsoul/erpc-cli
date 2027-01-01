// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker backup`: a worker's state backed up daily from its server
//! to ERPC Global Storage, with restic.
//!
//! Set up from this machine, so the server never holds the erpc session,
//! the account's admin key or its master password:
//! - This machine makes the worker's own `append_only` access key and its
//!   own restic key, named for the worker and its server ([`Whose`]), with
//!   the account's admin key and master password
//!   ([`crate::storage::backup::account`]).
//! - The server gets the pinned Linux restic, checked against its digest,
//!   and the credentials on standard input to the agent's `backup-setup`,
//!   which keeps them root-only and runs restic from a systemd timer over
//!   the worker's state ([`erpc_worker::server::backup_service`]).
//!
//! The account has one repository, and every restic key opens it. A
//! server taken over cannot delete snapshots, but it can read every
//! machine's, keeps the repository's key, and can add snapshots under
//! another machine's name; `on` says so before it asks. Revoking its
//! access key is what cuts it off: `off` does so first, whether or not the
//! server answers, and `erpc worker delete` once it goes ahead. Snapshots are restored from this machine with `erpc backup
//! restore --from-host <its name>`.

use core::fmt::Write as _;

use erpc_api::storage::{self as api, Permission};
use erpc_auth::AuthClient;
use std::path::PathBuf;

use erpc_ssh::worker::{Command as Worker, Digest, TimeOfDay, UnitId, Verb};
use erpc_ssh::{HostKey, RemoteCommand, Session, Target};
use erpc_worker::manifest::{Backup, Env};
use erpc_worker::server;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::account::commands::Outcome;
use crate::cli::error::CliError;
use crate::node::common::go_ahead;
use crate::storage::backup::{self, Account};
use crate::storage::restic::{self, Credentials};
use crate::worker::remote::{ctl, ctl_ok, done, failed, open, reach, target};
use crate::worker::{App, load_env};

/// The longest access-key label user-api keeps.
const LABEL_MAX: usize = 64;

/// What to do about keys `off` or `delete` could not revoke.
fn by_hand() -> String {
    t!("worker_backup.by_hand")
}

/// The way out, for environment `env`, when user-api will not take a key
/// off that is gone.
pub(crate) fn stuck(env: &str) -> String {
    t!("worker_backup.stuck", env)
}

/// Two hints said as one: `first`, then `then`.
fn both(first: &str, then: &str) -> String {
    t!("worker_backup.both", first, then)
}

/// Whose backup: a worker, on one server. Worker ids are `<app>-<env>`, so
/// two apps, or one app moved to a new server, can share one; the tag,
/// from the server's pinned host key and the id, keeps their keys and
/// snapshots apart.
pub(crate) struct Whose {
    id: UnitId,
    tag: String,
}

impl Whose {
    pub(crate) fn new(id: UnitId, host_key: &HostKey) -> Self {
        let digest = Sha256::digest(format!("{}\n{}", host_key.to_openssh(), id.as_str()));
        let tag = digest[..4].iter().fold(String::new(), |mut tag, b| {
            let _ = write!(tag, "{b:02x}");
            tag
        });
        Self { id, tag }
    }

    /// The name its snapshots and restic key carry.
    fn host(&self) -> String {
        server::backup_host(self.id.as_str(), &self.tag)
    }

    /// The label of its access key.
    fn label(&self) -> String {
        label(&self.tag, self.id.as_str())
    }

    /// Whether `label` is the access key of a worker of this id on another
    /// server.
    fn elsewhere(&self, other: &str) -> bool {
        other
            .strip_prefix("erpc worker ")
            .and_then(|rest| rest.split_once(' '))
            .is_some_and(|(tag, _)| {
                tag != self.tag
                    && tag.len() == 8
                    && tag.bytes().all(|b| b.is_ascii_hexdigit())
                    && label(tag, self.id.as_str()) == other
            })
    }
}

/// `erpc worker <tag> <id>`, the id cut short to fit; the tag alone tells
/// keys apart.
fn label(tag: &str, id: &str) -> String {
    let mut label = format!("erpc worker {tag} {id}");
    // Ids and tags are ASCII, so this cuts between characters.
    label.truncate(LABEL_MAX);
    label
}

fn from(f: backup::Failure) -> CliError {
    f.0
}

/// The server's machine, from `uname`.
fn machine(session: &Session) -> Result<String, CliError> {
    let out = session
        .run(&RemoteCommand::Uname, None)
        .map_err(|e| failed(t!("worker_backup.machine.ask_failed", error = e)))?;
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .last()
        .map(ToOwned::to_owned)
        .ok_or_else(|| failed(t!("worker_backup.machine.unknown")))
}

/// The access keys to revoke, by number, from `keys` (number, label): the
/// one on record, listed or not, and any other labelled for `whose`, but
/// `keep`. Also how many belong to a worker of this id on another server,
/// which are left.
fn access_to_revoke(
    keys: &[(u64, Option<&str>)],
    whose: &Whose,
    recorded: Option<u64>,
    keep: Option<u64>,
) -> (Vec<u64>, usize) {
    let label = whose.label();
    let mut chosen = Vec::new();
    let mut elsewhere = 0;
    for (id, other) in keys {
        if Some(*id) == keep {
            continue;
        }
        if Some(*id) == recorded || *other == Some(label.as_str()) {
            chosen.push(*id);
        } else if other.is_some_and(|o| whose.elsewhere(o)) {
            elsewhere += 1;
        }
    }
    // A list that left it out does not keep it.
    if let Some(id) = recorded
        && Some(id) != keep
        && !chosen.contains(&id)
    {
        chosen.push(id);
    }
    (chosen, elsewhere)
}

/// Whether user-api said it has no such key: one revoked before.
fn not_found(e: &api::StorageError) -> bool {
    matches!(
        e,
        api::StorageError::Api(
            erpc_api::ApiError::Status(404) | erpc_api::ApiError::Refused { status: 404, .. }
        )
    )
}

/// What user-api answered to revoking a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// It revoked it.
    Revoked,
    /// It has no such key.
    NoSuchKey,
}

/// What became of the access keys revoking was asked for: from user-api's
/// answer for each (`asked`) and the list of keys read after (`after`, when
/// it could be read). A key the list still shows is left; one it does not
/// show is gone. Without the list, a key is gone only when user-api said
/// it revoked it: a "no such key" alone, which a wrong route answers too,
/// is not taken as gone. Says how many were revoked, and what is left.
fn settle(asked: &[(u64, Result<Asked, String>)], after: Option<&[u64]>) -> (usize, Vec<String>) {
    let mut revoked = 0;
    let mut left = Vec::new();
    for (id, answer) in asked {
        match (answer, after) {
            // Said with whether the list still shows it: a key it no longer
            // shows, refused again and again, is what [`stuck`] is for.
            (Err(e), Some(list)) if !list.contains(id) => {
                left.push(t!("worker_backup.left.no_longer_listed", reason = e));
            }
            (Err(e), _) => left.push(e.clone()),
            (Ok(_), Some(list)) if list.contains(id) => {
                left.push(t!("worker_backup.left.still_listed", id));
            }
            (Ok(Asked::Revoked), _) => revoked += 1,
            (Ok(Asked::NoSuchKey), Some(_)) => {}
            (Ok(Asked::NoSuchKey), None) => left.push(t!("worker_backup.left.unchecked", id)),
        }
    }
    (revoked, left)
}

/// Revokes the access keys `ids`, then reads the list to see them gone
/// ([`settle`]).
async fn revoke_all(
    client: &AuthClient,
    token: &SecretString,
    ids: &[u64],
) -> (usize, Vec<String>) {
    if ids.is_empty() {
        return (0, Vec::new());
    }
    let mut asked = Vec::new();
    for &id in ids {
        let answer = match api::revoke_access_key(client, token, id).await {
            Ok(()) => Ok(Asked::Revoked),
            Err(e) if not_found(&e) => Ok(Asked::NoSuchKey),
            Err(e) => Err(t!("worker_backup.left.access_key", id, error = e)),
        };
        asked.push((id, answer));
    }
    // A list with a key of number 0 lost its numbers; it is not read.
    let after: Option<Vec<u64>> = api::access_keys(client, token)
        .await
        .ok()
        .map(|keys| keys.iter().map(|k| k.id).collect::<Vec<u64>>())
        .filter(|ids| !ids.contains(&0));
    settle(&asked, after.as_deref())
}

/// The restic keys to remove, from `restic key list --json`: the one on
/// record and any other named `host`, but `keep`.
fn restic_to_remove(
    listing: &[Value],
    host: &str,
    recorded: Option<&str>,
    keep: &str,
) -> Vec<String> {
    listing
        .iter()
        .filter(|k| {
            let id = k["id"].as_str();
            id != Some(keep) && (id == recorded || k["hostName"].as_str() == Some(host))
        })
        .filter_map(|k| k["id"].as_str())
        .map(ToOwned::to_owned)
        .collect()
}

/// `restic key list --json`.
fn restic_listing(program: &std::path::Path, admin: &Credentials) -> Result<Vec<Value>, String> {
    let mut command = restic::command(program, admin);
    command.args(["key", "list", "--json"]);
    let ran = restic::quiet(command)?;
    if !ran.status.success() {
        return Err(t!(
            "worker_backup.restic.list_failed",
            reason = ran.reason()
        ));
    }
    serde_json::from_str(&ran.stdout)
        .map_err(|e| t!("worker_backup.restic.list_unreadable", error = e))
}

/// The account's admin key and master password, when this machine keeps
/// them.
fn kept_admin() -> Result<Option<Credentials>, String> {
    let key = backup::kept_admin_key().map_err(|f| f.0.message)?;
    let (password, _) = backup::PASSWORD.read()?;
    Ok(key
        .zip(password)
        .map(|((key_id, key_secret), password)| Credentials {
            key_id,
            key_secret,
            password: SecretString::from(password.to_string()),
        }))
}

/// What became of a worker's backup keys.
#[derive(Default)]
struct Revoked {
    /// Access keys revoked.
    access: usize,
    /// Restic keys removed.
    restic: usize,
    /// Access keys of a worker of the same id on another server, left.
    elsewhere: usize,
    /// Access keys, or the server's credentials, that could not be
    /// revoked or removed, and why: these still let the server in.
    left: Vec<String>,
    /// Restic keys that could not be removed, and why. The server knows
    /// the repository's key anyway; without its access key it cannot
    /// reach the repository, so these do not hold anything up.
    restic_left: Vec<String>,
}

mod off_status;
mod on_cmd;
mod revocation;

#[cfg(test)]
use off_status::describe;
pub(crate) use off_status::{now, off, status};
pub(crate) use on_cmd::on;
pub(crate) use revocation::forget;
#[cfg(test)]
use revocation::{credentials, delete_revokes};

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> HostKey {
        // ssh-ed25519 wire form: string "ssh-ed25519", string <32 bytes>.
        let mut blob = vec![0, 0, 0, 11];
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&[0, 0, 0, 32]);
        blob.extend_from_slice(&[n; 32]);
        let text = format!("ssh-ed25519 {}", base64(&blob));
        HostKey::parse(&text).expect("key")
    }

    fn base64(bytes: &[u8]) -> String {
        const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ABC[(n >> (18 - 6 * i)) as usize & 63]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn a_label_fits_for_the_longest_worker_id() {
        let id = UnitId::new(&format!("a{}", "b".repeat(48))).expect("id");
        let whose = Whose::new(id, &key(1));
        assert_eq!(whose.label().len(), LABEL_MAX);
        assert!(
            whose
                .label()
                .starts_with(&format!("erpc worker {} a", whose.tag))
        );
    }

    #[test]
    fn workers_of_one_id_on_two_servers_are_told_apart() {
        let id = UnitId::new("bot-default").expect("id");
        let here = Whose::new(id.clone(), &key(1));
        let there = Whose::new(id, &key(2));
        assert_ne!(here.tag, there.tag);
        assert_ne!(here.host(), there.host());
        assert!(server::is_backup_host("bot-default", &here.host()));
        assert!(here.elsewhere(&there.label()));
        assert!(!here.elsewhere(&here.label()));
        let other_app = Whose::new(UnitId::new("bot-prod").expect("id"), &key(2));
        assert!(!here.elsewhere(&other_app.label()));
        assert!(!here.elsewhere("erpc backup my-mac"));
        // The same worker on the same server, always the same.
        let again = Whose::new(UnitId::new("bot-default").expect("id"), &key(1));
        assert_eq!(again.label(), here.label());
    }

    #[test]
    fn off_revokes_the_key_on_record_and_its_own_by_label_only() {
        let id = UnitId::new("bot-default").expect("id");
        let here = Whose::new(id.clone(), &key(1));
        let there = Whose::new(id, &key(2));
        let (mine, theirs, mac) = (here.label(), there.label(), "erpc backup my-mac".to_owned());
        let keys = [
            (1, Some(mine.as_str())),
            (2, Some(theirs.as_str())),
            (3, Some(mac.as_str())),
            (4, None),
            (5, Some(mine.as_str())),
        ];
        assert_eq!(access_to_revoke(&keys, &here, None, None), (vec![1, 5], 1));
        // The one on record, whatever its label; and the new one kept.
        assert_eq!(
            access_to_revoke(&keys, &here, Some(4), Some(5)),
            (vec![1, 4], 1)
        );
        // On record and not listed: asked anyway; the new one is not.
        assert_eq!(access_to_revoke(&[], &here, Some(4), None), (vec![4], 0));
        assert_eq!(access_to_revoke(&[], &here, Some(4), Some(4)), (vec![], 0));

        let listing = vec![
            json!({ "id": "aa", "hostName": here.host() }),
            json!({ "id": "bb", "hostName": there.host() }),
            json!({ "id": "cc", "hostName": "my-mac" }),
            json!({ "id": "dd", "hostName": here.host() }),
        ];
        assert_eq!(restic_to_remove(&listing, &here.host(), None, "dd"), ["aa"]);
        assert_eq!(
            restic_to_remove(&listing, &here.host(), Some("cc"), ""),
            ["aa", "cc", "dd"]
        );
    }

    #[test]
    fn delete_revokes_the_key_on_record_even_unlisted_and_its_own_by_label() {
        let here = Whose::new(UnitId::new("bot-default").expect("id"), &key(1));
        let there = Whose::new(UnitId::new("bot-default").expect("id"), &key(2));
        let (mine, theirs) = (here.label(), there.label());
        let keys = [(1, Some(mine.as_str())), (2, Some(theirs.as_str()))];
        assert_eq!(delete_revokes(&keys, Some(&here), None), [1]);
        // On record and not listed: asked anyway.
        assert_eq!(delete_revokes(&keys, Some(&here), Some(7)), [1, 7]);
        assert_eq!(delete_revokes(&keys, Some(&here), Some(1)), [1]);
        // No host key: the record only.
        assert_eq!(delete_revokes(&keys, None, Some(7)), [7]);
        assert!(delete_revokes(&keys, None, None).is_empty());
    }

    #[test]
    fn a_key_is_gone_only_when_the_list_after_does_not_show_it() {
        let asked = [
            (1, Ok(Asked::Revoked)),
            (2, Ok(Asked::NoSuchKey)),
            (3, Err("access key 3: refused".to_owned())),
            (4, Ok(Asked::Revoked)),
            (5, Ok(Asked::NoSuchKey)),
        ];
        // The list after shows 4 and 5: whatever user-api said, they are
        // left, a "no such key" for a listed key too.
        let (revoked, left) = settle(&asked, Some(&[4, 5, 9]));
        assert_eq!(revoked, 1);
        assert_eq!(left.len(), 3);
        assert_eq!(left[0], "access key 3: refused (no longer listed)");
        assert!(left[1].contains("access key 4: still listed"));
        assert!(left[2].contains("access key 5: still listed"));
        // No list after: a "no such key" is not believed.
        let (revoked, left) = settle(&asked, None);
        assert_eq!(revoked, 2);
        assert!(left.iter().any(|l| l.starts_with("access key 2:")));
        assert!(settle(&[], None).1.is_empty());
    }

    #[test]
    fn only_a_key_user_api_does_not_have_counts_as_revoked_before() {
        use erpc_api::ApiError;
        let gone = api::StorageError::Api(ApiError::Status(404));
        let refused = api::StorageError::Api(ApiError::Refused {
            status: 404,
            message: "no such key".to_owned(),
        });
        assert!(not_found(&gone) && not_found(&refused));
        for other in [
            api::StorageError::Api(ApiError::Status(500)),
            api::StorageError::Api(ApiError::Unauthorized),
            api::StorageError::Api(ApiError::Refused {
                status: 403,
                message: "forbidden".to_owned(),
            }),
        ] {
            assert!(!not_found(&other), "{other}");
        }
    }

    #[test]
    fn the_server_and_this_machine_install_restic_at_one_path() {
        assert_eq!(erpc_ssh::worker::RESTIC, server::RESTIC_PATH);
    }

    #[test]
    fn the_credentials_are_what_the_server_takes() {
        let id = UnitId::new("bot-default").expect("id");
        let whose = Whose::new(id, &key(1));
        let env = credentials("erpcsk_TESTONLY", "abc-DEF_123", "0123abcd", &whose.host());
        assert!(server::backup_env_ok("bot-default", &env));
        assert_eq!(env.len(), env.capacity());
    }

    #[test]
    fn the_status_reads_as_a_person_would_say_it() {
        assert_eq!(describe(&json!({ "ok": true, "on": false })), "off");
        let ok = json!({ "on": true, "next": "Fri 2026-10-30 03:12:00 UTC",
                         "last": { "result": "success", "exit": 0, "at": "Thu 2026-10-29 03:20:01 UTC" } });
        assert_eq!(
            describe(&ok),
            "on, next run Fri 2026-10-30 03:12:00 UTC\n  last run succeeded, at Thu 2026-10-29 03:20:01 UTC"
        );
        // What systemd says of a unit that has not run since boot.
        let never = json!({ "on": true, "next": "x", "last": { "result": "success", "exit": 0, "at": "" } });
        assert!(describe(&never).contains("last run none since the server started"));
        let failed = json!({ "on": true, "next": "x", "last": { "result": "exit-code", "exit": 1, "at": "t" } });
        assert!(describe(&failed).contains("failed (exit-code, exit 1)"));
        // A start that failed before restic ran.
        let unstarted = json!({ "on": true, "next": "x", "last": { "result": "resources", "exit": 0, "at": "" } });
        assert!(describe(&unstarted).contains("failed (resources"));
    }

    #[test]
    fn the_status_is_said_in_the_chosen_language() {
        use erpc_core::i18n::Lang;
        let ok = json!({ "on": true, "next": "Fri 2026-10-30 03:12:00 UTC",
                         "last": { "result": "success", "exit": 0, "at": "Thu 2026-10-29 03:20:01 UTC" } });
        let english = describe(&ok);
        for lang in [Lang::Ja, Lang::Ru] {
            let said = crate::cli::i18n::speaking(lang, || describe(&ok));
            assert_ne!(said, english);
            assert!(!said.contains('{'), "{said}");
            assert!(said.contains("Fri 2026-10-30 03:12:00 UTC"), "{said}");
            assert!(said.contains("\n  "), "the last run stays a detail: {said}");
        }
    }
}
