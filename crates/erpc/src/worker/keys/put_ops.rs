// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Reads a secret from standard input when it is piped in, else asks for
/// it without echo.
pub(crate) fn read_secret(name: &str) -> Result<Zeroizing<String>, CliError> {
    let stdin = std::io::stdin();
    let mut value = Zeroizing::new(String::new());
    if stdin.is_terminal() {
        let typed = dialoguer::Password::new()
            .with_prompt(t!("worker_keys.secret.prompt", name))
            .interact_on(&dialoguer::console::Term::stderr())
            .map_err(|e| failed(t!("worker_keys.secret.ask_failed", error = e)))?;
        value = Zeroizing::new(typed);
    } else {
        stdin
            .lock()
            .take(MAX_SECRET + 1)
            .read_to_string(&mut value)
            .map_err(|e| failed(t!("worker_keys.secret.stdin_failed", error = e)))?;
        if value.len() as u64 > MAX_SECRET {
            return Err(failed(t!("worker_keys.secret.too_long")));
        }
        // What `echo` and a heredoc add.
        if value.ends_with('\n') {
            value.pop();
            if value.ends_with('\r') {
                value.pop();
            }
        }
    }
    if value.is_empty() {
        return Err(CliError::new(
            Code::Usage,
            t!("worker_keys.secret.empty", name),
        ));
    }
    Ok(value)
}

/// Where the value `erpc worker secret put` keeps comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Value {
    /// Typed without echo, or piped in on standard input.
    Typed,
    /// `--generate`: made here, for a token of the app's own that nobody
    /// has to know (the bot's `API_TOKEN`).
    Generated,
    /// `--from-account`: the signed-in account's RPC API key, read from
    /// the account once the rest of the command is known to hold.
    Account,
}

/// Where the value `secret put` kept came from, for what it says after:
/// [`Value`], and of a value read from the account, which of its keys it
/// is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Came {
    Typed,
    Generated,
    Account(AccountKey),
}

impl Came {
    /// As `--json` names it, under `from`.
    pub(super) const fn word(self) -> &'static str {
        match self {
            Self::Typed => "typed",
            Self::Generated => "generated",
            Self::Account(_) => "account",
        }
    }

    /// As `--json` names which of the account's keys it is, under
    /// `account_key`: `primary` or `other`, and null for a value that is
    /// not the account's.
    pub(super) const fn account_key(self) -> Option<&'static str> {
        match self {
            Self::Account(which) => Some(which.word()),
            Self::Typed | Self::Generated => None,
        }
    }
}

/// What `secret put` takes from outside itself, each asked for only once
/// the command has got that far: the store a new secret goes in on this
/// machine, a value from the person, and the signed-in account's key. The
/// real one is [`Outside`]; a test brings its own, which answers from a
/// script and keeps what it was asked.
pub(super) trait Sources {
    /// The store a new secret goes in, from `--store` and `--vault`.
    fn store(&self, flag: Option<StoreFlag>, vault: Option<&str>) -> Result<Store, String>;

    /// The value of `name`, typed without echo or piped in on standard
    /// input.
    fn typed(&self, name: &str) -> Result<Zeroizing<String>, CliError>;

    /// The signed-in account's API keys for the shared RPC, tried from
    /// this machine.
    async fn account(&self) -> Result<Tried, CliError>;
}

/// This machine, the person at it and the signed-in account.
pub(super) struct Outside;

impl Sources for Outside {
    fn store(&self, flag: Option<StoreFlag>, vault: Option<&str>) -> Result<Store, String> {
        secrets::choose(flag, vault)
    }

    fn typed(&self, name: &str) -> Result<Zeroizing<String>, CliError> {
        read_secret(name)
    }

    async fn account(&self) -> Result<Tried, CliError> {
        crate::worker::vps::account_keys_tried().await
    }
}

/// How many random bytes a generated secret is made of: 64 hexadecimal
/// characters.
pub(super) const GENERATED_BYTES: usize = 32;

/// A new random secret, as hexadecimal.
pub(super) fn generate() -> Result<Zeroizing<String>, CliError> {
    use core::fmt::Write as _;
    let mut bytes = Zeroizing::new([0_u8; GENERATED_BYTES]);
    aws_lc_rs::rand::fill(bytes.as_mut()).map_err(|_| failed(t!("worker_keys.put.no_random")))?;
    let mut text = Zeroizing::new(String::with_capacity(GENERATED_BYTES * 2));
    for byte in bytes.iter() {
        let _ = write!(text, "{byte:02x}");
    }
    Ok(text)
}

/// What `secret put` kept, for what it says after. The value is not in
/// it: it is never shown, so a value nobody typed is said to be what it
/// is.
pub(super) struct PutSecret {
    pub(super) name: String,
    pub(super) reference: SecretRef,
    /// What the name was set to before this, with `--replace`.
    pub(super) old: Option<SecretRef>,
    pub(super) came: Came,
    pub(super) store: Store,
    /// What to heed about where it is kept.
    pub(super) cautions: Report,
}

impl PutSecret {
    /// What `--json` prints.
    pub(super) fn body(&self) -> serde_json::Value {
        json!({
            "name": self.name,
            "source": self.reference,
            "replaced": self.old,
            "from": self.came.word(),
            "account_key": self.came.account_key(),
        })
    }

    /// What a person is told.
    pub(super) fn text(self) -> String {
        let mut report = Report::new().done(t!(
            "worker_keys.put.done",
            name = self.name,
            source = self.reference,
            store = self.store.describe()
        ));
        report = match self.came {
            Came::Generated => report.info(t!("worker_keys.put.generated")),
            Came::Account(AccountKey::Primary) => report.info(t!("worker_keys.put.from_account")),
            Came::Account(AccountKey::Other) => {
                report.info(t!("worker_keys.put.from_account_other"))
            }
            Came::Typed => report,
        };
        // A keychain or keystore entry under the same account was overwritten
        // in place.
        if let Some(old) = self.old.filter(|o| *o != self.reference) {
            report = report.info(t!("worker_keys.put.old_kept", old));
        }
        report.extend(self.cautions).text()
    }

    /// What the command says: the JSON under `--json`, the text otherwise.
    pub(super) fn said(self, json: bool) -> Said {
        if json {
            Said::Json(self.body())
        } else {
            Said::Text(self.text())
        }
    }
}

/// `erpc worker secret put`: keeps a value and names it in `[secrets]`.
pub(crate) async fn put(
    json: bool,
    dir: &Dir,
    name: &str,
    store: Option<StoreFlag>,
    vault: Option<&str>,
    replace: bool,
    value: Value,
) -> Outcome {
    match put_from(&Outside, dir, name, (store, vault), replace, value).await {
        Ok(kept) => kept.said(json).done(),
        Err(e) => e.into(),
    }
}

/// The command that keeps `name` by hand, typed or piped in, for the app
/// at `dir`: what a hint names when `--from-account` kept nothing. It
/// carries `--replace` when the command had it: without, following the
/// hint would be refused for a name that is set already.
pub(super) fn by_hand(name: &str, replace: bool, dir: &Dir) -> String {
    let (replace, dir_scope) = (if replace { " --replace" } else { "" }, dir.scope());
    format!("erpc worker secret put {name}{replace}{dir_scope}")
}

/// [`put`], taking from `from` what it does not have itself.
///
/// Everything that can refuse the command comes before its value: the
/// name, the app's `erpc.toml`, a name set already without `--replace`,
/// the store, and the keystore's passphrase. Only then is the value
/// typed, made, or read from the account, so a command that is going to
/// be refused costs nobody a value, and asks nothing of user-api or the
/// RPC.
///
/// Of the account's keys, only one the shared RPC accepted is kept. The
/// value is seen by nobody, so a key that then fails on the server would
/// be found out only there: nothing is kept when every key was refused,
/// and nothing when none was accepted and the RPC could not be asked
/// about one, which the same command run again settles.
pub(super) async fn put_from(
    from: &impl Sources,
    dir: &Dir,
    name: &str,
    (store, vault): (Option<StoreFlag>, Option<&str>),
    replace: bool,
    value: Value,
) -> Result<PutSecret, CliError> {
    manifest::check_setting_name(name)
        .map_err(|e| CliError::new(Code::Usage, format!("{name}: {e}")))?;
    let (path, m) = load(dir)?;
    if m.vars.contains_key(name) {
        return Err(failed(t!("worker_keys.put.in_vars", name)));
    }
    if let Some(problem) = m.access_secret_conflict(name) {
        return Err(CliError::new(Code::Usage, problem));
    }
    let old = m.secrets.get(name).cloned();
    if let Some(source) = old.as_ref().filter(|_| !replace) {
        return Err(failed(t!("worker_keys.put.already", name, source))
            .hint(t!("worker_keys.put.replace_hint"))
            .mark("🔑"));
    }
    let store = from.store(store, vault).map_err(failed)?;
    // A name the store cannot keep is said before anything is typed.
    secrets::may_keep(&store, &m.name, name).map_err(|e| CliError::new(Code::Usage, e))?;
    // A keystore is opened, or made, before the value is typed: a
    // passphrase that does not open it must not cost the value.
    secrets::ready(&store).map_err(failed)?;
    let (secret, came) = match value {
        Value::Typed => (from.typed(name)?, Came::Typed),
        Value::Generated => (generate()?, Came::Generated),
        Value::Account => match from.account().await? {
            Tried::Usable {
                key,
                accepted: true,
                which,
            } => (key, Came::Account(which)),
            // Not kept: the RPC accepted no key, and of this one it said
            // nothing. Run again, the command asks again.
            Tried::Usable {
                accepted: false, ..
            } => {
                let command = by_hand(name, replace, dir);
                return Err(failed(t!("worker_keys.put.account_unasked"))
                    .hint(t!("worker_keys.put.account_unasked_hint", command)));
            }
            // Not kept either. The key may still be a good one for the
            // server (one limited to its address), so the hint is how to
            // keep that one by hand.
            Tried::Refused { tried, .. } => {
                let command = by_hand(name, replace, dir);
                return Err(crate::worker::vps::keys_refused(tried)
                    .hint(t!("worker_keys.put.account_refused_hint", command)));
            }
        },
    };
    let reference = secrets::put(&store, &m.name, name, &secret).map_err(failed)?;
    drop(secret);
    rewrite(&path, |text| edit::set_secret(text, name, &reference))
        .map_err(|e| e.hint(t!("worker_keys.put.by_hand", source = reference, name)))?;
    Ok(PutSecret {
        name: name.to_owned(),
        cautions: portability(&m, &store),
        reference,
        old,
        came,
        store,
    })
}
