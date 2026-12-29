// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Conversations kept on disk, so `erpc resume` can pick one up.
//!
//! One JSON file per conversation under `~/.erpc/conversations/`, written
//! after every answer, so leaving the console -- or losing the terminal --
//! loses nothing that was answered. The files hold the conversation as the
//! model was sent it, which is what continuing it needs. They are the
//! operator's own words and the answers to them, so they are written for
//! the owner alone.

use std::path::{Path, PathBuf};

use erpc_ai::session::{Access, Session};
use erpc_ai::starts::OpenStarts;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The format of a saved conversation.
const VERSION: u32 = 1;
/// How long a title is kept, in characters.
const TITLE_CHARS: usize = 60;

/// A conversation as saved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Saved {
    /// The format this was written in.
    pub version: u32,
    /// What `erpc resume` takes.
    pub id: String,
    /// The first question, shortened, to tell conversations apart.
    pub title: String,
    /// When it started and when it was last answered, in Unix seconds.
    pub created: i64,
    pub updated: i64,
    /// Whether it had reached the main model.
    pub settled: bool,
    /// The messages, as the model is sent them.
    pub messages: Vec<Value>,
    /// The messages summarised away to keep the conversation short, oldest
    /// first: kept so nothing said is lost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub archived: Vec<Value>,
    /// The hourly starts whose outcome was not known, with their purchase
    /// keys: the conversation says that such a start is sent again as the
    /// same purchase, and with these it is.
    #[serde(default, skip_serializing_if = "OpenStarts::is_empty")]
    pub starts: OpenStarts,
}

impl Saved {
    /// Picks the conversation up in `session`, with its open starts.
    ///
    /// # Errors
    ///
    /// As [`Session::restore`].
    pub(crate) fn resume<A: Access>(&self, session: &mut Session<A>) -> Result<(), String> {
        session.restore(self.messages.clone(), self.settled, self.starts.clone())?;
        session.set_archived(self.archived.clone());
        Ok(())
    }
}

/// What a list shows of a saved conversation: read without building its
/// messages, which can be long.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Summary {
    version: u32,
    /// What `erpc resume` takes.
    pub id: String,
    /// The first question, shortened.
    pub title: String,
    /// When it was last answered, in Unix seconds.
    pub updated: i64,
}

/// Where one conversation is saved.
#[derive(Debug, Clone)]
pub(crate) struct Record {
    dir: PathBuf,
    id: String,
    created: i64,
    saved: bool,
    /// The first question as a title, fixed once known: after compaction
    /// the first message is the summary.
    title: Option<String>,
}

impl Record {
    /// A new conversation, not written until its first answer.
    ///
    /// # Errors
    ///
    /// Returns a message when there is no home directory to keep it in.
    pub(crate) fn new() -> Result<Self, String> {
        Ok(Self::new_in(dir()?))
    }

    fn new_in(dir: PathBuf) -> Self {
        let id = loop {
            let id = fresh_id();
            if !dir.join(format!("{id}.json")).exists() {
                break id;
            }
        };
        Self {
            dir,
            id,
            created: crate::account::commands::now(),
            saved: false,
            title: None,
        }
    }

    /// The record of a conversation that was saved before.
    ///
    /// # Errors
    ///
    /// Returns a message when there is no home directory.
    pub(crate) fn continuing(saved: &Saved) -> Result<Self, String> {
        Ok(Self {
            dir: dir()?,
            id: saved.id.clone(),
            created: saved.created,
            saved: true,
            title: Some(saved.title.clone()),
        })
    }

    /// The id `erpc resume` takes.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// Whether anything has been written, so there is something to resume.
    pub(crate) const fn saved(&self) -> bool {
        self.saved
    }

    /// Writes what `session` holds, once anything was said in it.
    ///
    /// # Errors
    ///
    /// Returns a message when the file cannot be written.
    pub(crate) fn keep<A: Access>(&mut self, session: &Session<A>) -> Result<(), String> {
        let (history, settled, starts) = session.snapshot();
        if history.is_empty() {
            return Ok(());
        }
        self.save(history, session.archived(), settled, starts)
    }

    /// Writes the conversation, replacing what was written before.
    fn save(
        &mut self,
        messages: &[Value],
        archived: &[Value],
        settled: bool,
        starts: &OpenStarts,
    ) -> Result<(), String> {
        let title = self
            .title
            .get_or_insert_with(|| {
                title(if archived.is_empty() {
                    messages
                } else {
                    archived
                })
            })
            .clone();
        let saved = Saved {
            version: VERSION,
            id: self.id.clone(),
            title,
            created: self.created,
            updated: crate::account::commands::now(),
            settled,
            messages: messages.to_vec(),
            archived: archived.to_vec(),
            starts: starts.clone(),
        };
        let text =
            serde_json::to_vec(&saved).map_err(|e| t!("conversations.not_saved", error = e))?;
        write_private(
            &self.dir,
            &self.dir.join(format!("{}.json", self.id)),
            &text,
        )?;
        self.saved = true;
        Ok(())
    }
}

/// Keeps what a question asked on its own (`erpc ai -m`) left in `session`:
/// in `record` when it continues a conversation. Otherwise it is not saved,
/// unless it leaves a start whose outcome is not known: the answer says that
/// the same start can be asked for again in this conversation, and only the
/// conversation has its key. Then one is begun with `new`, and its id is
/// returned for the person to continue it by.
///
/// # Errors
///
/// Returns a message when the conversation cannot be written.
pub(crate) fn keep_asked<A: Access>(
    session: &Session<A>,
    record: Option<Record>,
    new: impl FnOnce() -> Result<Record, String>,
) -> Result<Option<String>, String> {
    if let Some(mut record) = record {
        record.keep(session)?;
        return Ok(None);
    }
    if session.snapshot().2.is_empty() {
        return Ok(None);
    }
    let mut record = new()?;
    record.keep(session)?;
    Ok(record.saved().then(|| record.id().to_owned()))
}

/// Where conversations are kept: `conversations` beside `config.toml`.
///
/// # Errors
///
/// Returns a message when there is no home directory.
pub(crate) fn dir() -> Result<PathBuf, String> {
    crate::account::session::beside_config("conversations")
}

/// Reads one saved conversation.
///
/// # Errors
///
/// Returns a message when the id is not one this writes, or there is no
/// such conversation, or it cannot be read.
pub(crate) fn load(id: &str) -> Result<Saved, String> {
    load_in(&dir()?, id)
}

fn load_in(dir: &Path, id: &str) -> Result<Saved, String> {
    // Only the ids this writes, so an id can never name a path elsewhere.
    if id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(t!("conversations.bad_id", id = format!("{id:?}")));
    }
    let path = dir.join(format!("{}.json", id.to_ascii_lowercase()));
    let text = std::fs::read(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => t!("conversations.no_such", id),
        _ => t!("conversations.unreadable", path = path.display(), error = e),
    })?;
    let saved: Saved = serde_json::from_slice(&text).map_err(|e| {
        t!(
            "conversations.not_a_conversation",
            path = path.display(),
            error = e
        )
    })?;
    if saved.version != VERSION {
        return Err(t!("conversations.other_version", id));
    }
    Ok(saved)
}

/// Every saved conversation, the most recently answered first. Files that
/// cannot be read are left out. Only what a list shows is read; [`load`]
/// reads the one chosen.
///
/// # Errors
///
/// Returns a message when the directory exists but cannot be read.
pub(crate) fn list() -> Result<Vec<Summary>, String> {
    list_in(&dir()?)
}

fn list_in(dir: &Path) -> Result<Vec<Summary>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(t!(
                "conversations.unreadable",
                path = dir.display(),
                error = e
            ));
        }
    };
    let mut all: Vec<Summary> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let id = name.to_str()?.strip_suffix(".json")?;
            if id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            // The messages are skipped over, not built.
            let bytes = std::fs::read(entry.path()).ok()?;
            let summary: Summary = serde_json::from_slice(&bytes).ok()?;
            (summary.version == VERSION && summary.id.eq_ignore_ascii_case(id)).then_some(summary)
        })
        .collect();
    all.sort_by_key(|saved| std::cmp::Reverse(saved.updated));
    Ok(all)
}

/// The first thing asked, on one line and shortened.
fn title(messages: &[Value]) -> String {
    let first = messages
        .iter()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let line: String = first.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > TITLE_CHARS {
        let short: String = line.chars().take(TITLE_CHARS - 1).collect();
        format!("{short}…")
    } else {
        line
    }
}

/// Eight hex digits, different each time: the clock, the process and the
/// standard library's per-process random keys, hashed together.
fn fresh_id() -> String {
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    hasher.write_u128(nanos);
    hasher.write_u32(std::process::id());
    format!("{:08x}", hasher.finish() & 0xFFFF_FFFF)
}

/// Writes `bytes` to `path` for the owner alone: the directory is made
/// private, and the file is written beside its target and renamed over it,
/// so a reader never sees half of it.
fn write_private(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| t!("conversations.not_created", path = dir.display(), error = e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    erpc_core::private_file::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use erpc_ai::session::{Access, Session};
    use secrecy::SecretString;

    use super::{OpenStarts, Record, keep_asked, list_in, load_in, title};

    fn turn(question: &str) -> Vec<serde_json::Value> {
        vec![
            json!({"role": "user", "content": question}),
            json!({"role": "assistant", "content": [{"type": "text", "text": "answer"}]}),
        ]
    }

    /// Never signs in: these tests do not reach the network.
    struct NoAccess;

    impl Access for NoAccess {
        fn access_token(&self) -> impl Future<Output = Result<SecretString, String>> {
            std::future::ready(Err("not signed in".to_owned()))
        }
    }

    fn session() -> Session<NoAccess> {
        let client = erpc_auth::AuthClient::new().expect("client");
        Session::new(NoAccess, client, Vec::new())
    }

    fn open() -> OpenStarts {
        serde_json::from_value(json!([
            { "asked": { "family": "vps", "fields": {} }, "key": "0123" }
        ]))
        .expect("an open start")
    }

    #[test]
    fn a_conversation_picked_up_and_kept_again_has_its_open_starts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let new = || Record::new_in(dir.path().to_path_buf());
        let mut first = new();
        first
            .save(&turn("start a VPS"), &[], true, &open())
            .expect("saved");
        let mut session = session();
        load_in(dir.path(), first.id())
            .expect("read back")
            .resume(&mut session)
            .expect("picked up");
        let mut second = new();
        second.keep(&session).expect("kept");
        let back = load_in(dir.path(), second.id()).expect("read back");
        assert_eq!(back.starts, open());
    }

    #[test]
    fn a_question_asked_on_its_own_is_saved_only_with_an_open_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let new = || Ok(Record::new_in(dir.path().to_path_buf()));
        let mut plain = session();
        plain
            .restore(turn("balance?"), false, OpenStarts::new())
            .expect("restored");
        assert_eq!(keep_asked(&plain, None, new), Ok(None));
        assert!(list_in(dir.path()).expect("listed").is_empty());
        let mut asked = session();
        asked
            .restore(turn("start a VPS"), true, open())
            .expect("restored");
        let id = keep_asked(&asked, None, new).expect("kept").expect("an id");
        let back = load_in(dir.path(), &id).expect("read back");
        assert_eq!(back.starts, open());
        // One that continues a conversation is kept there, as before.
        let record = Record::new_in(dir.path().to_path_buf());
        let own = record.id().to_owned();
        assert_eq!(keep_asked(&asked, Some(record), new), Ok(None));
        assert_eq!(load_in(dir.path(), &own).expect("kept").starts, open());
    }

    #[test]
    fn a_saved_conversation_reads_back_and_is_listed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut record = Record::new_in(dir.path().to_path_buf());
        assert!(!record.saved());
        record
            .save(&turn("testnet に立てたい"), &[], true, &open())
            .expect("saved");
        assert!(record.saved());
        let back = load_in(dir.path(), record.id()).expect("read back");
        assert_eq!(back.title, "testnet に立てたい");
        assert!(back.settled);
        assert_eq!(back.messages.len(), 2);
        assert_eq!(back.starts, open());
        let listed = list_in(dir.path()).expect("listed");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, record.id());
    }

    #[test]
    fn a_compacted_conversation_keeps_its_title_and_what_was_summarised() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut record = Record::new_in(dir.path().to_path_buf());
        record
            .save(&turn("first question"), &[], false, &OpenStarts::new())
            .expect("saved");
        let summary = turn("[erpc: a summary …]");
        record
            .save(&summary, &turn("first question"), false, &OpenStarts::new())
            .expect("saved");
        let back = load_in(dir.path(), record.id()).expect("read back");
        assert_eq!(back.title, "first question");
        assert_eq!(back.archived.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_a_conversation() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut record = Record::new_in(dir.path().join("conversations"));
        record
            .save(&turn("hi"), &[], false, &OpenStarts::new())
            .expect("saved");
        let file = dir
            .path()
            .join("conversations")
            .join(format!("{}.json", record.id()));
        let mode = std::fs::metadata(file).expect("file").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn an_id_cannot_name_a_path_elsewhere() {
        let dir = tempfile::tempdir().expect("tempdir");
        for id in ["../../etc", "abc", "zzzzzzzz", "12345678/"] {
            let err = load_in(dir.path(), id).expect_err("refused");
            assert!(!err.is_empty(), "{id}");
        }
    }

    #[test]
    fn a_long_question_becomes_a_short_title() {
        let long = "word ".repeat(40);
        let t = title(&turn(&long));
        assert!(t.chars().count() <= 60, "{t}");
        assert!(t.ends_with('…'));
        assert_eq!(title(&[]), "");
    }
}
