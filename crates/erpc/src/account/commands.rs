// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What `erpc login`, `erpc logout` and `erpc whoami` do.
//!
//! The order in `login` is the part worth reading. A session is only
//! stored once the account behind it has been confirmed, and anything that
//! fails after the grant revokes the tokens it obtained rather than
//! leaving a live session nobody is holding.

use core::time::Duration;

use erpc_auth::credential::CredKey;
use erpc_auth::device_flow::DeviceAuthorization;
use erpc_auth::session::{
    LoginPrompt, ParkedReport, Revocation, SignInReport, approved_to_credential,
};
use erpc_auth::store::StoreKind;
use erpc_auth::store::select::Selection;
use erpc_auth::{AuthClient, session as auth_session};

use crate::account::session::{self, StoreReport};
use crate::cli::browser;
use crate::cli::error::{CliError, Code};
use crate::store_for;

/// How a command ended, in the terms the exit codes are written in; each
/// failure is a [`crate::cli::error::Code`] (see `docs/errors.md`).
#[derive(Debug)]
pub(crate) enum Outcome {
    /// It worked, and this is what to tell the operator.
    Done(String),
    /// It failed, and this is why: [`Code::Failed`].
    Failed(String),
    /// There is no usable session: [`Code::NotSignedIn`].
    NoSession(String),
    /// A person is needed and there is nobody at a terminal:
    /// [`Code::NeedsTerminal`].
    NeedsTerminal(String),
    /// The command line was not usable as given: [`Code::Usage`].
    Usage(String),
    /// A check ran and found problems; this is its report, printed as
    /// output, not as an error: [`Code::ProblemsFound`]. Empty when the
    /// report was printed already (`--json`).
    Problems(String),
    /// A failure with its own code and hint.
    Error(CliError),
}

impl Outcome {
    /// The failure this is, or none for [`Self::Done`] and
    /// [`Self::Problems`], whose text is output.
    #[must_use]
    pub(crate) fn error(self) -> Option<CliError> {
        match self {
            Self::Done(_) | Self::Problems(_) => None,
            Self::Failed(message) => Some(CliError::new(Code::Failed, message)),
            Self::NoSession(message) => Some(CliError::new(Code::NotSignedIn, message)),
            Self::NeedsTerminal(message) => Some(CliError::new(Code::NeedsTerminal, message)),
            Self::Usage(message) => Some(CliError::new(Code::Usage, message)),
            Self::Error(error) => Some(error),
        }
    }
}

impl From<CliError> for Outcome {
    fn from(error: CliError) -> Self {
        Self::Error(error)
    }
}

/// What a command that worked has to say: one JSON record under `--json`,
/// text otherwise. Which of the two it is, is chosen apart from printing
/// it, so that a test can hold the choice.
#[derive(Debug, PartialEq)]
pub(crate) enum Said {
    /// `--json`: the record, which [`Said::done`] prints.
    Json(serde_json::Value),
    /// The text, printed where every outcome is.
    Text(String),
}

impl Said {
    /// The outcome. A JSON record is printed here, on standard output,
    /// and leaves nothing more to print; text is handed on.
    #[must_use]
    pub(crate) fn done(self) -> Outcome {
        match self {
            Self::Json(body) => {
                crate::print_json(&body);
                Outcome::Done(String::new())
            }
            Self::Text(text) => Outcome::Done(text),
        }
    }
}

/// Prints the approval page and waits between polls.
struct Prompt {
    json: bool,
    no_browser: bool,
}

impl LoginPrompt for Prompt {
    fn present(&self, authorization: &DeviceAuthorization) {
        let url = authorization.open_url();
        let opened = match browser::decide(self.no_browser, |n| std::env::var_os(n)) {
            Ok(()) => match browser::open(url) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("could not open a browser: {e}");
                    false
                }
            },
            Err(reason) => {
                if !self.json {
                    println!("Not opening a browser: {reason}.");
                }
                false
            }
        };
        if self.json {
            crate::print_json(&serde_json::json!({
                "status": "awaiting-approval",
                "verification_uri": authorization.verification_uri,
                "user_code": authorization.user_code,
                "browser_opened": opened,
            }));
        } else {
            if opened {
                println!("A browser is opening the approval page.");
            }
            println!("  Open:  {}", authorization.verification_uri);
            println!("  Code:  {}", authorization.user_code);
            println!("Waiting for you to approve it...");
        }
    }

    async fn wait(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

/// Where `erpc login` keeps the session, and whether that was a choice to
/// record.
struct Destination {
    selection: Selection,
    vault: Option<String>,
    /// The operator picked or named this, so it goes in the configuration.
    record: bool,
}

/// Decides where a sign-in is kept.
///
/// `--store` (and `--vault`) decide without asking. Otherwise, at a
/// terminal, the operator picks; the keychain is the default, and
/// 1Password is offered when its app answers. Without a terminal, or with a
/// service account token, nothing is asked: the recorded store or the
/// default is used, because a script must never wait on a question.
fn destination(
    requested: Option<StoreKind>,
    vault: Option<String>,
    config: &crate::account::config::Config,
    interactive: bool,
) -> Result<Destination, String> {
    let env = session::detect_environment();
    let (selection, record) = if requested.is_some() {
        (session::plan_store(requested, None), true)
    } else if !interactive || env.service_account_token {
        (session::plan_store(None, config.credential_store), false)
    } else {
        (pick_store(&env, config)?, true)
    };

    let is_1password = matches!(
        selection.kind,
        StoreKind::OnePasswordDesktop | StoreKind::OnePasswordServiceAccount
    );
    let vault = if !is_1password {
        None
    } else if vault.is_some() {
        vault
    } else if std::env::var_os("ERPC_CREDENTIAL_VAULT").is_some_and(|v| !v.is_empty()) {
        // `store_for` reads it; recording it would pin a one-off override.
        None
    } else if interactive && selection.kind == StoreKind::OnePasswordDesktop {
        Some(pick_vault(config.credential_vault.as_deref())?)
    } else {
        config.credential_vault.clone()
    };
    Ok(Destination {
        selection,
        vault,
        record,
    })
}

/// Asks which store to use.
fn pick_store(
    env: &erpc_auth::store::select::Environment,
    config: &crate::account::config::Config,
) -> Result<Selection, String> {
    let mut kinds = Vec::new();
    let mut labels = Vec::new();
    if env.keychain_available {
        kinds.push(StoreKind::OsKeychain);
        labels.push(t!(
            "login.on_this_machine",
            store = erpc_auth::store::keychain::describe(crate::cli::i18n::lang())
        ));
    }
    if session::desktop_app_answers() {
        kinds.push(StoreKind::OnePasswordDesktop);
        labels.push(if session::signin_session() {
            t!("login.op_signin")
        } else {
            t!("login.op_desktop")
        });
    }
    if !env.keychain_available {
        kinds.push(StoreKind::File);
        labels.push(t!("login.file"));
    }
    let reason = erpc_auth::store::select::Reason::Configured;
    if kinds.len() == 1 {
        return Ok(Selection {
            kind: kinds[0],
            reason,
        });
    }
    let default = config
        .credential_store
        .and_then(|kind| kinds.iter().position(|k| *k == kind))
        .unwrap_or(0);
    let index = crate::cli::prompt::pick(&t!("login.where"), &labels, Some(default))?;
    Ok(Selection {
        kind: kinds[index],
        reason,
    })
}

/// Asks which 1Password vault to use.
fn pick_vault(recorded: Option<&str>) -> Result<String, String> {
    let vaults = session::list_vaults()?;
    if vaults.is_empty() {
        return Err(t!("login.no_vault"));
    }
    let labels: Vec<String> = vaults
        .iter()
        .map(|v| format!("{} ({})", v.name, v.id))
        .collect();
    let default = recorded
        .and_then(|id| vaults.iter().position(|v| v.id == id))
        .or_else(|| session::personal_vault(&vaults));
    let index = crate::cli::prompt::pick(&t!("login.which_vault"), &labels, default)?;
    Ok(vaults[index].id.clone())
}

/// Everything `login` settles before the operator is sent to a browser:
/// where erpc's files are, what was recorded, and where this session goes.
fn prepare_login(
    json: bool,
    requested: Option<StoreKind>,
    vault: Option<String>,
) -> Result<
    (
        std::path::PathBuf,
        std::path::PathBuf,
        crate::account::config::Config,
        Destination,
    ),
    String,
> {
    let state_dir = session::state_dir()?;
    let config_path = session::config_path()?;
    let config = crate::account::config::load(&config_path)?;
    let interactive = !json && session::has_terminal();
    let chosen = destination(requested, vault, &config, interactive)?;
    Ok((state_dir, config_path, config, chosen))
}

mod misc_ops;
mod session_ops;

#[cfg(test)]
use misc_ops::parked_warning;
pub(crate) use misc_ops::{ConfigRequest, config, doctor, now, signup};
use misc_ops::{sign_in_warnings, sign_out_message};
pub(crate) use session_ops::{login, logout, whoami};

#[cfg(test)]
mod tests;
