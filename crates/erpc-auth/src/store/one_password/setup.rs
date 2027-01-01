// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl OpCli {
    /// Builds a runner for an `op` at an absolute path.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unavailable`] when the path is not absolute.
    pub fn at(
        path: impl Into<PathBuf>,
        extra_env: BTreeMap<String, OsString>,
    ) -> Result<Self, StoreError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(StoreError::Unavailable {
                kind: StoreKind::OnePasswordDesktop,
                reason: format!(
                    "`op` must be given as an absolute path, got {}",
                    path.display()
                ),
            });
        }
        Ok(Self {
            path,
            env: extra_env,
        })
    }

    /// Looks for `op` at the known absolute locations.
    #[must_use]
    pub fn discover() -> Option<PathBuf> {
        KNOWN_OP_PATHS
            .iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .map(Path::to_path_buf)
    }

    /// Builds a runner for the given mode, reading the small set of
    /// variables `op` is allowed to see from `var`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unavailable`] when `op` cannot be found at any
    /// of the known absolute locations, or when `mode` is
    /// [`Mode::ServiceAccount`] and no token is in the environment.
    pub fn from_env(
        mode: Mode,
        var: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, StoreError> {
        let path = Self::discover().ok_or_else(|| StoreError::Unavailable {
            kind: mode.kind(),
            reason: "the 1Password CLI (op) was not found at any known absolute path".to_owned(),
        })?;
        let names = std::env::vars_os().filter_map(|(name, _)| name.into_string().ok());
        Self::at(path, Self::mode_env(mode, var, names)?)
    }

    /// The environment `op` runs with in `mode`: the base variables, and
    /// the mode's own. `names` are the variable names in this process's
    /// environment, which is how a sign-in session is found: its name
    /// carries the account's id.
    pub(super) fn mode_env(
        mode: Mode,
        var: impl Fn(&str) -> Option<OsString>,
        names: impl Iterator<Item = String>,
    ) -> Result<BTreeMap<String, OsString>, StoreError> {
        let mut env = Self::base_env(&var);
        match mode {
            Mode::Desktop => {
                let sessions: Vec<(String, OsString)> = names
                    .filter(|name| is_signin_session(name))
                    .filter_map(|name| var(&name).filter(|v| !v.is_empty()).map(|v| (name, v)))
                    .collect();
                if sessions.is_empty() {
                    // Desktop integration is what makes the app prompt for
                    // biometrics instead of failing in the background.
                    env.insert(
                        "OP_BIOMETRIC_UNLOCK_ENABLED".to_owned(),
                        OsString::from("true"),
                    );
                } else {
                    // A session from `op signin`: the operator unlocked the
                    // account in this shell, with no app to ask. With
                    // integration on, `op` would go to the app first and
                    // fail where there is none.
                    env.extend(sessions);
                }
            }
            Mode::ServiceAccount => {
                let token = var("OP_SERVICE_ACCOUNT_TOKEN")
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| StoreError::Unavailable {
                        kind: mode.kind(),
                        reason: "OP_SERVICE_ACCOUNT_TOKEN is not set".to_owned(),
                    })?;
                // Passed through to the child, never written anywhere.
                env.insert("OP_SERVICE_ACCOUNT_TOKEN".to_owned(), token);
            }
        }
        Ok(env)
    }

    /// The variables `op` is allowed to see, beyond the mode's own.
    ///
    /// Everything else is removed. A smaller environment means fewer ways
    /// for a surprise variable to change which account `op` talks to.
    pub(super) fn base_env(var: impl Fn(&str) -> Option<OsString>) -> BTreeMap<String, OsString> {
        let mut env = BTreeMap::new();
        // XDG_CONFIG_HOME, where set, is where `op` keeps the accounts
        // `op account add` added.
        for name in [
            "HOME",
            "PATH",
            "USER",
            "LANG",
            "TMPDIR",
            "XDG_CONFIG_HOME",
            "OP_ACCOUNT",
        ] {
            if let Some(value) = var(name) {
                env.insert(name.to_owned(), value);
            }
        }
        env.insert("OP_CACHE".to_owned(), OsString::from("false"));
        env
    }
}

impl OpRunner for OpCli {
    fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<OpOutput, StoreError> {
        use std::io::Write as _;
        use std::process::Stdio;

        let mut command = Command::new(&self.path);
        command.args(args).env_clear().envs(&self.env);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });

        let mut child = command.spawn().map_err(|e| StoreError::Unavailable {
            kind: StoreKind::OnePasswordDesktop,
            reason: format!("could not run {}: {e}", self.path.display()),
        })?;
        if let Some(input) = stdin {
            let mut handle = child.stdin.take().ok_or_else(|| StoreError::Backend {
                kind: StoreKind::OnePasswordDesktop,
                operation: "open a pipe to op",
                reason: "the child had no stdin".to_owned(),
            })?;
            handle
                .write_all(input.as_bytes())
                .map_err(|e| StoreError::Backend {
                    kind: StoreKind::OnePasswordDesktop,
                    operation: "write to op",
                    reason: e.to_string(),
                })?;
        }
        let output = child.wait_with_output().map_err(|e| StoreError::Backend {
            kind: StoreKind::OnePasswordDesktop,
            operation: "wait for op",
            reason: e.to_string(),
        })?;
        Ok(OpOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Keeps the first line of `op`'s diagnostics, redacted and shortened.
///
/// `op` is fed a template containing both tokens on stdin. If it ever
/// echoes part of that back in a parse error, the message travels into a
/// `StoreError` and from there to the operator's terminal and logs. Any
/// run that looks like a JWT is replaced before that can happen.
pub(super) fn first_line(text: &str) -> String {
    let redacted = redact_tokens(text);
    let line = redacted.lines().next().unwrap_or_default().trim();
    if line.len() > 200 {
        let mut cut = 200;
        while !line.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}…", &line[..cut])
    } else {
        line.to_owned()
    }
}

/// Replaces anything shaped like a JWT with a marker.
///
/// Deliberately crude and deliberately wide: three dot-separated runs of
/// base64url with a long first run. A false positive costs a less helpful
/// error message; a false negative puts a session token in a log.
///
/// What counts as that shape is [`crate::credential::check_token_shape`]'s
/// answer, not a second opinion. Two pieces of code holding different
/// views of one shape, with the difference in the leaking direction, is
/// how a token got through before: this required three non-empty parts
/// while the shape check accepts an empty signature, so a token erpc was
/// willing to store was one its own redaction did not recognise.
///
/// It is not the whole of that answer, and is not claimed to be: the
/// first run has to be at least eight characters or ordinary prose with
/// two dots in it would be eaten, while the shape check has no such
/// floor. Real tokens clear it -- a JWT header is twenty characters
/// before it is anything -- but a short-headed one the shape check
/// accepts would pass through here. That gap is why the save path matches
/// the two values it holds exactly, in [`without_the_tokens`], rather
/// than relying on this.
pub(super) fn redact_tokens(text: &str) -> String {
    let is_b64 = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '=';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let token_len = rest
            .split(|c: char| !(is_b64(c) || c == '.'))
            .next()
            .map_or(0, str::len);
        let candidate = &rest[..token_len];
        // A token in the last position of a sentence drags the full stop
        // into the run. Counting that as a fourth, empty part made the
        // run stop looking like a JWT and printed the whole of it --
        // which is the commonest position of all for a token to be in.
        let core = candidate.trim_end_matches('.');
        let parts: Vec<&str> = core.split('.').collect();
        // Three parts, or two and a separator: the signature is the only
        // part `check_token_shape` lets be empty, so it is the only one
        // allowed to be missing here.
        let unsecured = parts.len() == 2 && core.len() < candidate.len();
        let looks_like_a_jwt = (parts.len() == 3 || unsecured)
            && parts[0].len() >= 8
            && parts.iter().all(|p| !p.is_empty() && p.chars().all(is_b64));
        if looks_like_a_jwt {
            out.push_str("<redacted>");
            // The empty signature's separator belongs to the token; any
            // further dots are the sentence's and stay in the message.
            rest = &rest[core.len() + usize::from(unsecured)..];
        } else {
            let step = rest.chars().next().map_or(1, char::len_utf8);
            out.push_str(&rest[..step]);
            rest = &rest[step..];
        }
    }
    out
}

/// Replaces the exact token values with a marker.
///
/// [`redact_tokens`] guesses at a shape because it runs where the values
/// are not known. Here they are: the only reason `op` can echo a token
/// back at all is that this process just handed it one on stdin, so the
/// values can be matched exactly and the shape left as the insurance it
/// is. A token `op` mangles, wraps or quotes in a way the heuristic does
/// not recognise is still caught, as long as the value itself survives in
/// the message.
pub(super) fn without_the_tokens(reason: String, cred: &Credential) -> String {
    let mut out = reason;
    for value in [
        cred.access_token.expose_secret(),
        cred.refresh_token.expose_secret(),
    ] {
        if !value.is_empty() {
            out = out.replace(value, "<redacted>");
        }
    }
    out
}

/// How a 1Password store authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// As the operator: through the desktop application, with biometrics,
    /// or through a session from `op signin` where there is no app.
    Desktop,
    /// With a service account token from the environment.
    ServiceAccount,
}

impl Mode {
    /// The store kind this mode reports.
    #[must_use]
    pub const fn kind(self) -> StoreKind {
        match self {
            Self::Desktop => StoreKind::OnePasswordDesktop,
            Self::ServiceAccount => StoreKind::OnePasswordServiceAccount,
        }
    }
}

/// A session store backed by a 1Password vault.
pub struct OnePassword<R: OpRunner> {
    pub(super) runner: R,
    pub(super) mode: Mode,
    pub(super) vault: String,
    pub(super) host: String,
}

/// The desktop-backed store.
pub type Desktop<R> = OnePassword<R>;

/// The service-account-backed store.
pub type ServiceAccount<R> = OnePassword<R>;
