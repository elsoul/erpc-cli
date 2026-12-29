// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::storage::StorageError;
use erpc_auth::credential::CredKey;
use erpc_auth::{AuthClient, session as auth_session};
use secrecy::SecretString;

use crate::account::commands::Outcome;
use crate::account::session;
use crate::cli::error::{CliError, Code};

/// The current access token from the store `erpc login` chose.
pub(crate) async fn access_token(client: &AuthClient) -> Result<SecretString, Outcome> {
    let path = session::config_path().map_err(Outcome::Failed)?;
    let config = crate::account::config::load(&path).map_err(Outcome::Failed)?;
    let selection = session::plan_store(None, config.credential_store);
    let store = crate::store_for(selection.kind, config.credential_vault.as_deref())
        .map_err(|e| Outcome::from(crate::cli::error::classify(&e)))?;
    let key = CredKey::new(session::LOGIN_AUDIENCE, session::local_account());
    let state_dir = session::state_dir().map_err(Outcome::Failed)?;
    match auth_session::current_session(
        client,
        &store,
        &key,
        &state_dir,
        crate::account::commands::now(),
    )
    .await
    {
        Ok(credential) => Ok(credential.access_token),
        Err(erpc_auth::SessionError::NoSession) => {
            Err(CliError::new(Code::NotSignedIn, "not signed in").into())
        }
        Err(erpc_auth::SessionError::Expired) => Err(CliError::new(
            Code::NotSignedIn,
            "the session has expired or was signed out elsewhere",
        )
        .into()),
        Err(e) => Err(crate::cli::error::classify(&e).into()),
    }
}

/// A storage refusal as the operator should read it, with what to do next.
pub(crate) fn refused(e: StorageError) -> CliError {
    match e {
        StorageError::Api(erpc_api::ApiError::Unauthorized) => {
            CliError::new(Code::NotSignedIn, "the session was refused")
        }
        StorageError::Api(erpc_api::ApiError::Http(e)) => crate::cli::error::classify(&e),
        StorageError::NoPlan(_) => CliError::new(Code::Failed, "this account has no storage plan")
            .hint("buy one with `erpc storage buy 5`"),
        StorageError::BudgetExhausted { .. } => CliError::new(Code::Failed, e.to_string())
            .hint("`erpc storage usage` shows the budgets; a larger plan has larger ones"),
        StorageError::PaymentAuthRequired(_) => CliError::new(
            Code::Failed,
            "the one-time €5 card authentication is not done on this account",
        )
        .hint("do it once at https://dashboard.erpc.global, then run this again"),
        StorageError::InsufficientCredit(message) => CliError::new(Code::Failed, clean(&message))
            .hint("add ERPC Credit, for example with `erpc ai`, then run this again"),
        StorageError::PlanExists(_) => {
            CliError::new(Code::Failed, "this account already has a storage plan")
                .hint("`erpc storage plan` shows it")
        }
        other => CliError::new(Code::Failed, clean(&other.to_string())),
    }
}

impl From<StorageError> for Outcome {
    fn from(e: StorageError) -> Self {
        refused(e).into()
    }
}

/// Text from the server made safe for a terminal: control characters and
/// the characters that reorder text become `?`.
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            let reorders = matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            );
            if c.is_control() || reorders { '?' } else { c }
        })
        .collect()
}

/// A size for people: B, KB, MB, GB, TB, in steps of 1024, as user-api
/// sizes its plans.
pub(super) fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if n < 1024 {
        return format!("{n} B");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

pub(super) fn percent(used: u64, limit: u64) -> String {
    if limit == 0 {
        return "no capacity".to_owned();
    }
    #[allow(clippy::cast_precision_loss)]
    let share = used as f64 * 100.0 / limit as f64;
    format!("{share:.1}%")
}

pub(super) fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub(super) fn euros(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}
