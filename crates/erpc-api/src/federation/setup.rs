// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    BRANCH_PREFIX, Event, FederationError, MAX_ENVIRONMENT, MAX_PATH, MAX_REFS, MAX_WORKFLOWS, Map,
    Runner, Scope, Serialize, Value, check_cap, check_label, check_list, check_ttl, has_repeat,
    invalid, is_branch_name, is_github_id, is_repository_display, is_workflow_path, utf16,
};

/// A rule to create: the body of `POST /v3/federation-rules`.
///
/// The credential lifetime and the runner are always sent, so that what
/// was shown before the rule was made is what was asked for, not a default
/// the account chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRule {
    /// What scope a credential issued under this rule carries.
    pub scope: Scope,
    /// A name to tell the rule by.
    pub label: Option<String>,
    /// The repository's GitHub id, in decimal.
    pub repository_id: String,
    /// The id of the repository's owner on GitHub, in decimal.
    pub repository_owner_id: String,
    /// `owner/repo`, for display; the ids are what a run is matched by.
    pub repository_display: String,
    /// The branches a run may be on, each `refs/heads/<branch>`.
    pub refs: Vec<String>,
    /// The workflow files a run may come from.
    pub workflow_paths: Vec<String>,
    /// The events a run may come from.
    pub events: Vec<Event>,
    /// The GitHub environment a run must be in, when it must be in one.
    pub environment: Option<String>,
    /// Where a run may run.
    pub runner_environment: Runner,
    /// How long a credential lasts, in seconds.
    pub credential_ttl_seconds: u32,
    /// The weighted tokens one run may use (`Some` for [`Scope::AiMessages`],
    /// `None` for [`Scope::WorkerDeploy`]).
    pub per_run_cap_tokens: Option<u64>,
    /// The weighted tokens the rule may use in a UTC calendar month (`Some`
    /// for [`Scope::AiMessages`], `None` for [`Scope::WorkerDeploy`]).
    pub monthly_cap_tokens: Option<u64>,
    /// The target worker app name (`Some` for [`Scope::WorkerDeploy`]).
    pub worker_app_name: Option<String>,
    /// The target worker environment name (`Some` for [`Scope::WorkerDeploy`]).
    pub worker_env_name: Option<String>,
}

impl Serialize for NewRule {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Wire<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            scopes: Option<&'a [&'static str]>,
            #[serde(skip_serializing_if = "Option::is_none")]
            label: Option<&'a str>,
            repository_id: &'a str,
            repository_owner_id: &'a str,
            repository_display: &'a str,
            refs: &'a [String],
            workflow_paths: &'a [String],
            events: &'a [Event],
            #[serde(skip_serializing_if = "Option::is_none")]
            environment: Option<&'a str>,
            runner_environment: Runner,
            credential_ttl_seconds: u32,
            #[serde(skip_serializing_if = "Option::is_none")]
            per_run_cap_tokens: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            monthly_cap_tokens: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            worker_app_name: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            worker_env_name: Option<&'a str>,
        }
        const WORKER_SCOPES: [&str; 1] = ["worker.deploy"];
        let wire = match self.scope {
            Scope::AiMessages => Wire {
                scopes: None,
                label: self.label.as_deref(),
                repository_id: &self.repository_id,
                repository_owner_id: &self.repository_owner_id,
                repository_display: &self.repository_display,
                refs: &self.refs,
                workflow_paths: &self.workflow_paths,
                events: &self.events,
                environment: self.environment.as_deref(),
                runner_environment: self.runner_environment,
                credential_ttl_seconds: self.credential_ttl_seconds,
                per_run_cap_tokens: self.per_run_cap_tokens,
                monthly_cap_tokens: self.monthly_cap_tokens,
                worker_app_name: None,
                worker_env_name: None,
            },
            Scope::WorkerDeploy => Wire {
                scopes: Some(&WORKER_SCOPES),
                label: self.label.as_deref(),
                repository_id: &self.repository_id,
                repository_owner_id: &self.repository_owner_id,
                repository_display: &self.repository_display,
                refs: &self.refs,
                workflow_paths: &self.workflow_paths,
                events: &self.events,
                environment: self.environment.as_deref(),
                runner_environment: self.runner_environment,
                credential_ttl_seconds: self.credential_ttl_seconds,
                per_run_cap_tokens: None,
                monthly_cap_tokens: None,
                worker_app_name: self.worker_app_name.as_deref(),
                worker_env_name: self.worker_env_name.as_deref(),
            },
        };
        wire.serialize(serializer)
    }
}

impl NewRule {
    /// Checks everything but the two GitHub ids, which may not be known
    /// yet: a caller checks the rest before it looks them up.
    ///
    /// # Errors
    ///
    /// [`FederationError::Invalid`] naming the first value the account would
    /// refuse.
    pub fn check_without_ids(&self) -> Result<(), FederationError> {
        if let Some(label) = &self.label {
            check_label(label)?;
        }
        if !is_repository_display(&self.repository_display) {
            return Err(invalid(format!(
                "{:?} is not a repository name: owner/repo, letters, digits, `_`, `.` and `-`",
                self.repository_display
            )));
        }
        check_list("branch", &self.refs, MAX_REFS, |r| {
            r.strip_prefix(BRANCH_PREFIX).is_some_and(is_branch_name) && utf16(r) <= MAX_PATH
        })?;
        check_list("workflow", &self.workflow_paths, MAX_WORKFLOWS, |w| {
            is_workflow_path(w)
        })?;
        if self.events.is_empty() {
            return Err(invalid("give at least one event".to_owned()));
        }
        if has_repeat(&self.events) {
            return Err(invalid("an event is given twice".to_owned()));
        }
        if let Some(environment) = &self.environment
            && !(1..=MAX_ENVIRONMENT).contains(&utf16(environment))
        {
            return Err(invalid(format!(
                "an environment name is 1 to {MAX_ENVIRONMENT} characters"
            )));
        }
        check_ttl(self.credential_ttl_seconds)?;
        match self.scope {
            Scope::AiMessages => {
                if self.worker_app_name.is_some() || self.worker_env_name.is_some() {
                    return Err(invalid(
                        "worker app and environment apply only to scope worker.deploy".to_owned(),
                    ));
                }
                let per_run = self.per_run_cap_tokens.ok_or_else(|| {
                    invalid("a per-run cap is required for scope ai.messages".to_owned())
                })?;
                let monthly = self.monthly_cap_tokens.ok_or_else(|| {
                    invalid("a monthly cap is required for scope ai.messages".to_owned())
                })?;
                check_cap("per-run cap", per_run)?;
                check_cap("monthly cap", monthly)?;
            }
            Scope::WorkerDeploy => {
                if self.per_run_cap_tokens.is_some() || self.monthly_cap_tokens.is_some() {
                    return Err(invalid(
                        "token caps apply only to scope ai.messages, not worker.deploy".to_owned(),
                    ));
                }
                let app = self.worker_app_name.as_deref().ok_or_else(|| {
                    invalid("a worker app name is required for scope worker.deploy".to_owned())
                })?;
                if !crate::worker::is_app_name(app) {
                    return Err(invalid(format!(
                        "{app:?} is not a worker app name: 1 to 32 lowercase letters, digits and single hyphens, starting with a letter"
                    )));
                }
                let env = self.worker_env_name.as_deref().ok_or_else(|| {
                    invalid(
                        "a worker environment name is required for scope worker.deploy".to_owned(),
                    )
                })?;
                if !crate::worker::is_env_name(env) {
                    return Err(invalid(format!(
                        "{env:?} is not a worker environment name: 1 to 16 lowercase letters, digits and single hyphens, starting with a letter"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Checks the rule, the two GitHub ids included.
    ///
    /// # Errors
    ///
    /// As [`Self::check_without_ids`], and for an id that is not a GitHub
    /// id in decimal.
    pub fn check(&self) -> Result<(), FederationError> {
        self.check_without_ids()?;
        for (what, id) in [
            ("repository id", &self.repository_id),
            ("repository owner id", &self.repository_owner_id),
        ] {
            if !is_github_id(id) {
                return Err(invalid(format!(
                    "the {what} {id:?} is not a GitHub id: decimal digits, not starting with 0"
                )));
            }
        }
        Ok(())
    }
}

/// A change to a rule: the body of `PATCH /v3/federation-rules/{id}`. Only
/// these four can change; the columns a run is matched by cannot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleChange {
    /// `Some(Some(label))` sets the label, `Some(None)` clears it (sent as
    /// `null`), `None` leaves it.
    pub label: Option<Option<String>>,
    /// A new per-run cap.
    pub per_run_cap_tokens: Option<u64>,
    /// A new monthly cap.
    pub monthly_cap_tokens: Option<u64>,
    /// A new credential lifetime, in seconds.
    pub credential_ttl_seconds: Option<u32>,
}

impl RuleChange {
    /// Whether it changes nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.label.is_none()
            && self.per_run_cap_tokens.is_none()
            && self.monthly_cap_tokens.is_none()
            && self.credential_ttl_seconds.is_none()
    }

    /// Checks the change: at least one value, each in range.
    ///
    /// # Errors
    ///
    /// [`FederationError::Invalid`] naming what the account would refuse.
    pub fn check(&self) -> Result<(), FederationError> {
        if self.is_empty() {
            return Err(invalid(
                "give at least one of a label, a per-run cap, a monthly cap or a credential \
                 lifetime"
                    .to_owned(),
            ));
        }
        if let Some(Some(label)) = &self.label {
            check_label(label)?;
        }
        if let Some(cap) = self.per_run_cap_tokens {
            check_cap("per-run cap", cap)?;
        }
        if let Some(cap) = self.monthly_cap_tokens {
            check_cap("monthly cap", cap)?;
        }
        if let Some(ttl) = self.credential_ttl_seconds {
            check_ttl(ttl)?;
        }
        Ok(())
    }

    /// The body: only the keys given, a cleared label as `null`.
    #[must_use]
    pub fn body(&self) -> Value {
        let mut body = Map::new();
        if let Some(label) = &self.label {
            body.insert(
                "label".to_owned(),
                label
                    .as_ref()
                    .map_or(Value::Null, |l| Value::from(l.as_str())),
            );
        }
        if let Some(cap) = self.per_run_cap_tokens {
            body.insert("perRunCapTokens".to_owned(), Value::from(cap));
        }
        if let Some(cap) = self.monthly_cap_tokens {
            body.insert("monthlyCapTokens".to_owned(), Value::from(cap));
        }
        if let Some(ttl) = self.credential_ttl_seconds {
            body.insert("credentialTtlSeconds".to_owned(), Value::from(ttl));
        }
        Value::Object(body)
    }
}
