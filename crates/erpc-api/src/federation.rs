// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Federation rules: `/v3/federation-rules`, the account owner's rules that
//! let one GitHub Actions workflow of one repository exchange its identity
//! token for a short-lived ERPC credential, and the record of each exchange.
//!
//! These routes take the sign-in `erpc login` holds (or a browser session);
//! an account access token is refused with
//! [`FederationError::AccessTokenNotAllowed`]. Every answer is sent with
//! `Cache-Control: private, no-store`.
//!
//! What is sent is checked here first, against the same rules the account
//! holds it to, so that a mistake is named before a request is made; the
//! account stays the authority. A request body never carries `userId`,
//! `scopes` or `provider`: the account takes the user from the session and
//! chooses the other two, and refuses a body that names them.
//!
//! Replies are read leniently: the fields this version knows are kept as
//! the account sent them, as text where they are text, a value it does not
//! know (a status, an event, a reason) is kept as it is rather than
//! refused, and a field it does not know is ignored. A rule is read only
//! with an id of the rule id's shape. The text is the account's as sent: a
//! caller cleans it before printing.

use erpc_auth::AuthClient;

use erpc_auth::credential::Audience;

use secrecy::SecretString;

use serde::de::DeserializeOwned;

use serde::{Deserialize, Serialize};

use serde_json::{Map, Value};

use crate::ApiError;

/// The rules: `POST` makes one, `GET` lists them; one rule is under it by
/// its id.
pub const RULES_URL: &str = "https://user-api.erpc.global/v3/federation-rules";

/// The largest cap the account takes: the largest integer a JSON number
/// holds exactly, 2^53 − 1.
pub const MAX_CAP_TOKENS: u64 = (1 << 53) - 1;

/// The shortest credential lifetime a rule takes, in seconds.
pub const MIN_TTL_SECONDS: u32 = 300;

/// The longest credential lifetime a rule takes, in seconds.
pub const MAX_TTL_SECONDS: u32 = 3600;

/// The credential lifetime a rule gets when none is given, in seconds.
pub const DEFAULT_TTL_SECONDS: u32 = 900;

/// The most branches, and the most workflow files, one rule names.
pub const MAX_REFS: usize = 10;

/// The most workflow files one rule names.
pub const MAX_WORKFLOWS: usize = 10;

/// The longest label, in UTF-16 code units as the account counts them.
pub const MAX_LABEL: usize = 100;

/// The longest environment name, in UTF-16 code units.
pub const MAX_ENVIRONMENT: usize = 255;

/// The longest branch ref or workflow path, in UTF-16 code units.
pub const MAX_PATH: usize = 255;

/// The longest `owner/repo`.
pub const MAX_REPOSITORY_DISPLAY: usize = 200;

/// The most active rules one account holds.
pub const MAX_ACTIVE_RULES: usize = 20;

/// The most exchanges one page of [`exchanges`] holds.
pub const MAX_EXCHANGES_LIMIT: u32 = 100;

/// The longest page cursor the account gives.
pub const MAX_CURSOR: usize = 256;

/// The prefix of a branch ref.
pub const BRANCH_PREFIX: &str = "refs/heads/";

/// The directory a workflow file is in.
pub const WORKFLOW_DIR: &str = ".github/workflows/";

/// Why a call about federation rules did not do what it was asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FederationError {
    /// The request failed, the session was refused, or the reply could not
    /// be read.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// What was to be sent is not something the account takes, caught
    /// before it was sent.
    #[error("{0}")]
    Invalid(String),
    /// The session is an account access token, which these routes refuse.
    #[error("federation rules take the sign-in of `erpc login`, not an account access token")]
    AccessTokenNotAllowed,
    /// The account has no rule by that id (another account's rule and an id
    /// of the wrong shape are answered the same).
    #[error("this account has no such federation rule")]
    RuleNotFound,
    /// The session has no ERPC account behind it.
    #[error("this sign-in has no ERPC account")]
    UserNotFound,
    /// The account already holds [`MAX_ACTIVE_RULES`] active rules.
    #[error(
        "the account already holds {MAX_ACTIVE_RULES} active federation rules, the most it can"
    )]
    RuleLimitReached,
    /// The account is closed.
    #[error("the ERPC account is closed")]
    AccountClosed,
    /// The rule is revoked, and a revoked rule does not change.
    #[error("the federation rule is revoked, and a revoked rule cannot be changed")]
    RuleRevoked,
    /// The account refused the request as invalid, and said why.
    #[error("user-api refused the request: {0}")]
    BadRequest(String),
    /// The account could not answer for now.
    #[error("the service is temporarily unavailable; try again later")]
    Unavailable,
    /// Another refusal, with its status, its code when it had one, and its
    /// message, each cut to one printable line.
    #[error("{}", refused_line(*status, code.as_deref(), message.as_deref()))]
    Refused {
        /// The HTTP status.
        status: u16,
        /// The code, when the reply had one.
        code: Option<String>,
        /// The message, when the reply had one.
        message: Option<String>,
    },
}

fn refused_line(status: u16, code: Option<&str>, message: Option<&str>) -> String {
    match (code, message) {
        (Some(code), Some(message)) => {
            format!("user-api refused the request ({status}, {code}): {message}")
        }
        (Some(code), None) => format!("user-api refused the request ({status}, {code})"),
        (None, Some(message)) => format!("user-api refused the request ({status}): {message}"),
        (None, None) => format!("user-api refused the request ({status})"),
    }
}

/// A workflow event a rule may allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// A scheduled run.
    Schedule,
    /// A run started by hand.
    WorkflowDispatch,
    /// A run started by a push.
    Push,
}

impl Event {
    /// The name the account and GitHub use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Schedule => "schedule",
            Self::WorkflowDispatch => "workflow_dispatch",
            Self::Push => "push",
        }
    }
}

/// What a credential issued under a federation rule may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum Scope {
    /// ERPC AI (`ai.messages`).
    #[default]
    #[serde(rename = "ai.messages")]
    AiMessages,
    /// Deploying one worker app environment (`worker.deploy`).
    #[serde(rename = "worker.deploy")]
    WorkerDeploy,
}

impl Scope {
    /// The scope name the account and OAuth exchange use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AiMessages => "ai.messages",
            Self::WorkerDeploy => "worker.deploy",
        }
    }
}

/// Where a workflow run may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Runner {
    /// On a runner GitHub hosts.
    #[default]
    GithubHosted,
    /// On an ERPC-managed runner.
    ErpcRunner,
    /// On any runner, self-hosted included.
    Any,
}

impl Runner {
    /// The name the account uses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GithubHosted => "github_hosted",
            Self::ErpcRunner => "erpc_runner",
            Self::Any => "any",
        }
    }
}

mod lifecycle;
mod operations;
mod setup;

pub use lifecycle::{
    create, exchanges, exchanges_url, get, list, revoke, revoke_reply, rule_reply, update,
};
#[cfg(test)]
use lifecycle::{page_reply, reply};
pub use operations::{
    Exchange, ExchangePage, Rule, branch_ref, is_cursor, is_github_id, is_repository_display,
    is_rule_id, is_workflow_path, revoke_url, rule_url,
};
use operations::{
    check_cap, check_label, check_list, check_ttl, has_repeat, invalid, is_branch_name, utf16,
};
pub use setup::{NewRule, RuleChange};

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        ApiError, Event, ExchangePage, FederationError, MAX_CAP_TOKENS, NewRule, RULES_URL, Rule,
        RuleChange, Runner, Scope, branch_ref, exchanges_url, is_cursor, is_github_id,
        is_repository_display, is_rule_id, is_workflow_path, page_reply, reply, revoke_reply,
        revoke_url, rule_reply, rule_url,
    };

    const ID: &str = "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn new_rule() -> NewRule {
        NewRule {
            scope: Scope::AiMessages,
            label: None,
            repository_id: "123456".to_owned(),
            repository_owner_id: "7890".to_owned(),
            repository_display: "octo-org/octo-repo".to_owned(),
            refs: vec![branch_ref("main").expect("a branch")],
            workflow_paths: vec![".github/workflows/agent.yml".to_owned()],
            events: vec![Event::Schedule, Event::WorkflowDispatch],
            environment: None,
            runner_environment: Runner::default(),
            credential_ttl_seconds: super::DEFAULT_TTL_SECONDS,
            per_run_cap_tokens: Some(2_000_000),
            monthly_cap_tokens: Some(20_000_000),
            worker_app_name: None,
            worker_env_name: None,
        }
    }

    fn rule_json() -> Value {
        json!({
            "id": ID,
            "userId": 42,
            "organizationId": "42",
            "label": null,
            "provider": "github_actions",
            "scopes": ["ai.messages"],
            "repositoryId": "123456",
            "repositoryOwnerId": "7890",
            "repositoryDisplay": "octo-org/octo-repo",
            "refs": ["refs/heads/main"],
            "workflowPaths": [".github/workflows/agent.yml"],
            "events": ["schedule", "workflow_dispatch"],
            "environment": null,
            "runnerEnvironment": "github_hosted",
            "credentialTtlSeconds": 900,
            "perRunCapTokens": 2_000_000,
            "monthlyCapTokens": MAX_CAP_TOKENS,
            "status": "active",
            "createdAt": "2026-12-06T10:00:00.000Z",
            "updatedAt": "2026-12-06T10:00:00.000Z",
            "revokedAt": null,
            "lastExchangeAt": null
        })
    }

    fn ok(data: &Value) -> String {
        json!({"success": true, "message": "ok", "data": data}).to_string()
    }

    #[test]
    fn every_url_is_a_declared_host_the_session_may_go_to() {
        let urls = [
            RULES_URL.to_owned(),
            rule_url(ID).expect("an id"),
            revoke_url(ID).expect("an id"),
            exchanges_url(ID, Some(20), Some("MjAyNi0xMi0wNg")).expect("a page"),
        ];
        for url in &urls {
            assert!(
                erpc_core::endpoints::ensure_service_url(url).is_ok(),
                "{url} is not declared in erpc-core::endpoints"
            );
            assert!(
                erpc_auth::allowlist::ensure_token_destination(
                    erpc_auth::credential::Audience::AuthApi,
                    url
                )
                .is_ok(),
                "{url}"
            );
        }
    }

    #[test]
    fn the_create_body_has_exactly_the_keys_the_account_takes() {
        let body = serde_json::to_value(new_rule()).expect("serializes");
        assert_eq!(
            body,
            json!({
                "repositoryId": "123456",
                "repositoryOwnerId": "7890",
                "repositoryDisplay": "octo-org/octo-repo",
                "refs": ["refs/heads/main"],
                "workflowPaths": [".github/workflows/agent.yml"],
                "events": ["schedule", "workflow_dispatch"],
                "runnerEnvironment": "github_hosted",
                "credentialTtlSeconds": 900,
                "perRunCapTokens": 2_000_000,
                "monthlyCapTokens": 20_000_000
            })
        );
        for refused in ["userId", "scopes", "provider"] {
            assert!(body.get(refused).is_none(), "{refused} is never sent");
        }
        // The ids are strings of digits, the caps integers, never floats.
        assert!(body["repositoryId"].is_string());
        assert!(body["perRunCapTokens"].is_u64());
        assert!(body["monthlyCapTokens"].is_u64());
    }

    #[test]
    fn the_optional_keys_are_sent_only_when_given() {
        let mut rule = new_rule();
        rule.label = Some("maintenance".to_owned());
        rule.environment = Some("production".to_owned());
        rule.runner_environment = Runner::Any;
        rule.events = vec![Event::Push];
        rule.monthly_cap_tokens = Some(MAX_CAP_TOKENS);
        let body = serde_json::to_value(&rule).expect("serializes");
        assert_eq!(body["label"], "maintenance");
        assert_eq!(body["environment"], "production");
        assert_eq!(body["runnerEnvironment"], "any");
        assert_eq!(body["events"], json!(["push"]));
        assert_eq!(body["monthlyCapTokens"], json!(9_007_199_254_740_991_u64));
        assert!(
            serde_json::to_string(&rule)
                .expect("serializes")
                .contains("9007199254740991"),
            "the largest cap is written exactly"
        );
        rule.check().expect("a rule the account takes");
    }

    #[test]
    fn a_branch_becomes_a_branch_ref_and_nothing_else_does() {
        assert_eq!(branch_ref("main").as_deref(), Ok("refs/heads/main"));
        assert_eq!(
            branch_ref("refs/heads/release/1.x").as_deref(),
            Ok("refs/heads/release/1.x")
        );
        assert_eq!(
            branch_ref("feature/a").as_deref(),
            Ok("refs/heads/feature/a")
        );
        for refused in [
            "refs/tags/v1.0.0",
            "refs/pull/1/merge",
            "refs/remotes/origin/main",
            "refs/heads/",
            "",
            "release-*",
            "has space",
            "tab\there",
        ] {
            assert!(branch_ref(refused).is_err(), "{refused:?}");
        }
        assert!(branch_ref(&"a".repeat(244)).is_ok());
        assert!(branch_ref(&"a".repeat(245)).is_err(), "255 with the prefix");
    }

    #[test]
    fn a_workflow_is_a_yaml_file_directly_in_the_workflows_directory() {
        for good in [
            ".github/workflows/a.yml",
            ".github/workflows/maintenance-agent-dependency-prs.yaml",
        ] {
            assert!(is_workflow_path(good), "{good}");
        }
        for bad in [
            "maintenance.yml",
            ".github/workflows/.yml",
            ".github/workflows/sub/a.yml",
            ".github/workflows/a.json",
            "./.github/workflows/a.yml",
            ".github/actions/a.yml",
        ] {
            assert!(!is_workflow_path(bad), "{bad}");
        }
    }

    #[test]
    fn ids_and_names_are_checked_by_shape() {
        assert!(is_rule_id(ID));
        assert!(is_rule_id("erpcfr_abcdefghijklmnopqrstuvwxyz"));
        for bad in [
            "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaa",
            "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "erpcfr_AAAAAAAAAAAAAAAAAAAAAAAAAA",
            "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaa1",
            "erpcfx_aaaaaaaaaaaaaaaaaaaaaaaaaa",
            "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaa/",
            "",
        ] {
            assert!(!is_rule_id(bad), "{bad}");
            assert!(rule_url(bad).is_err(), "{bad}");
        }
        assert!(is_github_id("1"));
        assert!(is_github_id("98765432109876543210"));
        for bad in ["0", "012", "-1", "1.0", "", "123456789012345678901", "12a"] {
            assert!(!is_github_id(bad), "{bad}");
        }
        assert!(is_repository_display("elsoul/erpc-cli"));
        assert!(is_repository_display("a_b.c/d-e.f"));
        for bad in ["elsoul", "a/b/c", "/b", "a/", "a b/c", "a/b?x"] {
            assert!(!is_repository_display(bad), "{bad}");
        }
        assert!(is_cursor("MjAyNi0xMi0wNlQx_-"));
        for bad in ["", "a=b", "a/b", "a b", &"a".repeat(257)] {
            assert!(!is_cursor(bad), "{bad}");
        }
    }

    #[test]
    fn a_rule_the_account_would_refuse_is_refused_here_first() {
        let refused = |change: fn(&mut NewRule)| {
            let mut rule = new_rule();
            change(&mut rule);
            matches!(rule.check(), Err(FederationError::Invalid(_)))
        };
        assert!(refused(|r| r.label = Some(String::new())));
        assert!(refused(|r| r.label = Some("x".repeat(101))));
        // Counted as the account counts: UTF-16 units, so 51 of a
        // character outside the BMP is 102.
        assert!(refused(|r| r.label = Some("😀".repeat(51))));
        assert!(!refused(|r| r.label = Some("😀".repeat(50))));
        assert!(refused(|r| r.refs.clear()));
        assert!(refused(|r| r.refs = vec!["refs/heads/main".to_owned(); 2]));
        assert!(refused(|r| {
            r.refs = (0..11).map(|i| format!("refs/heads/b{i}")).collect();
        }));
        assert!(refused(|r| r.refs = vec!["refs/tags/v1".to_owned()]));
        assert!(refused(|r| r.workflow_paths.clear()));
        assert!(refused(|r| {
            r.workflow_paths = vec![".github/workflows/a.yml".to_owned(); 2];
        }));
        assert!(refused(|r| {
            r.workflow_paths = (0..11)
                .map(|i| format!(".github/workflows/w{i}.yml"))
                .collect();
        }));
        assert!(refused(|r| r.events.clear()));
        assert!(refused(|r| r.events = vec![Event::Push, Event::Push]));
        assert!(refused(|r| r.environment = Some(String::new())));
        assert!(refused(|r| r.credential_ttl_seconds = 299));
        assert!(refused(|r| r.credential_ttl_seconds = 3601));
        assert!(!refused(|r| r.credential_ttl_seconds = 300));
        assert!(!refused(|r| r.credential_ttl_seconds = 3600));
        assert!(refused(|r| r.per_run_cap_tokens = Some(0)));
        assert!(refused(|r| r.monthly_cap_tokens = Some(MAX_CAP_TOKENS + 1)));
        assert!(refused(|r| r.repository_id = "0123".to_owned()));
        assert!(refused(|r| r.repository_owner_id = String::new()));
        assert!(refused(|r| r.repository_display = "no-slash".to_owned()));
        // Without the ids, the rest is still checked.
        let mut rule = new_rule();
        rule.repository_id = String::new();
        rule.check_without_ids().expect("the ids are not checked");
        rule.events.clear();
        assert!(rule.check_without_ids().is_err());
    }

    #[test]
    fn a_change_sends_only_what_it_changes() {
        let change = RuleChange {
            label: Some(None),
            ..RuleChange::default()
        };
        assert_eq!(change.body(), json!({"label": null}));
        change.check().expect("clearing the label is a change");
        let change = RuleChange {
            label: Some(Some("renamed".to_owned())),
            per_run_cap_tokens: Some(5),
            monthly_cap_tokens: Some(MAX_CAP_TOKENS),
            credential_ttl_seconds: Some(600),
        };
        assert_eq!(
            change.body(),
            json!({
                "label": "renamed",
                "perRunCapTokens": 5,
                "monthlyCapTokens": 9_007_199_254_740_991_u64,
                "credentialTtlSeconds": 600
            })
        );
        assert!(change.body().get("userId").is_none());
    }

    #[test]
    fn a_change_of_nothing_or_out_of_range_is_refused_before_sending() {
        let empty = RuleChange::default();
        assert!(empty.is_empty());
        assert!(matches!(empty.check(), Err(FederationError::Invalid(_))));
        for change in [
            RuleChange {
                label: Some(Some(String::new())),
                ..RuleChange::default()
            },
            RuleChange {
                per_run_cap_tokens: Some(0),
                ..RuleChange::default()
            },
            RuleChange {
                monthly_cap_tokens: Some(MAX_CAP_TOKENS + 1),
                ..RuleChange::default()
            },
            RuleChange {
                credential_ttl_seconds: Some(60),
                ..RuleChange::default()
            },
        ] {
            assert!(
                matches!(change.check(), Err(FederationError::Invalid(_))),
                "{change:?}"
            );
        }
    }

    #[test]
    fn a_rule_is_read_with_its_nullable_fields() {
        let rule: Rule = rule_reply(200, &ok(&rule_json())).expect("a rule");
        assert_eq!(rule.id, ID);
        assert_eq!(rule.organization_id, "42");
        assert_eq!(rule.user_id, 42);
        assert_eq!(rule.label, None);
        assert_eq!(rule.environment, None);
        assert_eq!(rule.revoked_at, None);
        assert_eq!(rule.last_exchange_at, None);
        assert_eq!(rule.monthly_cap_tokens, Some(MAX_CAP_TOKENS));
        assert_eq!(rule.events, ["schedule", "workflow_dispatch"]);
        let mut full = rule_json();
        full["label"] = json!("agent");
        full["environment"] = json!("production");
        full["status"] = json!("revoked");
        full["revokedAt"] = json!("2026-12-07T00:00:00.000Z");
        full["lastExchangeAt"] = json!("2026-12-06T12:00:00.000Z");
        let rule: Rule = rule_reply(200, &ok(&full)).expect("a rule");
        assert_eq!(rule.label.as_deref(), Some("agent"));
        assert_eq!(rule.environment.as_deref(), Some("production"));
        assert_eq!(rule.status, "revoked");
        assert!(rule.revoked_at.is_some() && rule.last_exchange_at.is_some());
        // Written back with the account's field names and values, for --json.
        assert_eq!(serde_json::to_value(&rule).expect("serializes"), full);
    }

    #[test]
    fn a_revoke_is_answered_by_a_revoked_rule_only() {
        let mut revoked = rule_json();
        revoked["status"] = json!("revoked");
        revoked["revokedAt"] = json!("2026-12-07T00:00:00.000Z");
        assert_eq!(
            revoke_reply(200, &ok(&revoked)).expect("revoked").status,
            "revoked"
        );
        assert!(matches!(
            revoke_reply(200, &ok(&rule_json())),
            Err(FederationError::Api(ApiError::Malformed(_)))
        ));
    }

    #[test]
    fn a_list_with_an_empty_repository_id_and_an_unknown_event_is_read() {
        let mut odd = rule_json();
        odd["repositoryId"] = json!("");
        odd["status"] = json!("revoked");
        odd["events"] = json!(["a_new_event"]);
        let rules: Vec<Rule> = reply(200, &ok(&json!([rule_json(), odd]))).expect("rules");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].repository_id, "");
        assert_eq!(rules[1].events, ["a_new_event"]);
        let none: Vec<Rule> = reply(200, &ok(&json!([]))).expect("no rules");
        assert!(none.is_empty());
    }

    #[test]
    fn a_page_of_exchanges_is_read_with_its_nullable_fields() {
        let page = json!({
            "items": [
                {
                    "id": "erpcfx_aaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "ruleId": ID,
                    "userId": 42,
                    "outcome": "issued",
                    "reason": null,
                    "scopes": ["ai.messages"],
                    "repositoryId": "123456",
                    "repositoryOwnerId": "7890",
                    "repository": "octo-org/octo-repo",
                    "runId": "1001",
                    "runAttempt": 2,
                    "sha": "0123456789abcdef0123456789abcdef01234567",
                    "ref": "refs/heads/main",
                    "workflowRef": "octo-org/octo-repo/.github/workflows/agent.yml@refs/heads/main",
                    "eventName": "schedule",
                    "jti": "j1",
                    "expiresAt": "2026-12-06T10:15:00.000Z",
                    "clientIp": "203.0.113.7",
                    "createdAt": "2026-12-06T10:00:00.000Z"
                },
                {
                    "id": "erpcfx_bbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "ruleId": ID,
                    "userId": 42,
                    "outcome": "refused",
                    "reason": "ref_mismatch",
                    "scopes": null,
                    "repositoryId": null,
                    "repositoryOwnerId": null,
                    "repository": null,
                    "runId": null,
                    "runAttempt": null,
                    "sha": null,
                    "ref": null,
                    "workflowRef": null,
                    "eventName": null,
                    "jti": null,
                    "expiresAt": null,
                    "clientIp": null,
                    "createdAt": "2026-12-06T09:00:00.000Z"
                }
            ],
            "nextCursor": "MjAyNi0xMi0wNg"
        });
        let read: ExchangePage = page_reply(200, &ok(&page)).expect("a page");
        assert_eq!(read.items.len(), 2);
        assert_eq!(read.items[0].git_ref.as_deref(), Some("refs/heads/main"));
        assert_eq!(read.items[0].run_attempt, Some(2));
        assert_eq!(read.items[1].reason.as_deref(), Some("ref_mismatch"));
        assert_eq!(read.items[1].scopes, None);
        assert_eq!(read.items[1].run_attempt, None);
        assert_eq!(read.next_cursor.as_deref(), Some("MjAyNi0xMi0wNg"));
        assert_eq!(serde_json::to_value(&read).expect("serializes"), page);
        let last: ExchangePage =
            reply(200, &ok(&json!({"items": [], "nextCursor": null}))).expect("the last page");
        assert_eq!(last.next_cursor, None);
        for odd in ["x; rm -rf ~", "a b", "", "a\u{1b}[2J", "a=b"] {
            assert!(
                matches!(
                    page_reply(200, &ok(&json!({"items": [], "nextCursor": odd}))),
                    Err(FederationError::Api(ApiError::Malformed(_)))
                ),
                "{odd:?}"
            );
        }
        assert!(page_reply(200, &ok(&json!({"items": [], "nextCursor": "MjAy_-"}))).is_ok());
    }

    #[test]
    fn an_exchanges_url_carries_only_a_checked_limit_and_cursor() {
        assert_eq!(
            exchanges_url(ID, None, None).expect("a url"),
            format!("{RULES_URL}/{ID}/exchanges")
        );
        assert_eq!(
            exchanges_url(ID, Some(100), Some("abc_-1")).expect("a url"),
            format!("{RULES_URL}/{ID}/exchanges?limit=100&cursor=abc_-1")
        );
        assert_eq!(
            exchanges_url(ID, None, Some("abc")).expect("a url"),
            format!("{RULES_URL}/{ID}/exchanges?cursor=abc")
        );
        assert!(exchanges_url(ID, Some(0), None).is_err());
        assert!(exchanges_url(ID, Some(101), None).is_err());
        assert!(exchanges_url(ID, None, Some("a&limit=1")).is_err());
        assert!(exchanges_url("erpcfr_x", None, None).is_err());
    }

    fn refusal(status: u16, body: &Value) -> FederationError {
        reply::<Rule>(status, &body.to_string()).expect_err("a refusal")
    }

    #[test]
    fn each_refusal_is_told_apart() {
        let coded = |status, code: &str| {
            refusal(
                status,
                &json!({"success": false, "code": code, "message": "m"}),
            )
        };
        assert!(matches!(
            coded(403, "access_token_not_allowed"),
            FederationError::AccessTokenNotAllowed
        ));
        assert!(matches!(
            coded(404, "rule_not_found"),
            FederationError::RuleNotFound
        ));
        assert!(matches!(
            coded(404, "user_not_found"),
            FederationError::UserNotFound
        ));
        assert!(matches!(
            coded(409, "rule_limit_reached"),
            FederationError::RuleLimitReached
        ));
        assert!(matches!(
            coded(409, "ACCOUNT_CLOSED"),
            FederationError::AccountClosed
        ));
        assert!(matches!(
            coded(409, "rule_revoked"),
            FederationError::RuleRevoked
        ));
        // A closed account is not an ended session, whatever the status.
        assert!(matches!(
            coded(401, "ACCOUNT_CLOSED"),
            FederationError::AccountClosed
        ));
        assert!(matches!(
            refusal(
                401,
                &json!({"success": false, "message": "Session required"})
            ),
            FederationError::Api(ApiError::Unauthorized)
        ));
        match refusal(
            400,
            &json!({"success": false, "message": "refs must not repeat a ref"}),
        ) {
            FederationError::BadRequest(message) => {
                assert_eq!(message, "refs must not repeat a ref");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            refusal(
                503,
                &json!({"success": false, "message": "Service temporarily unavailable"})
            ),
            FederationError::Unavailable
        ));
        assert!(matches!(
            refusal(502, &Value::Null),
            FederationError::Refused {
                status: 502,
                code: None,
                message: None
            }
        ));
    }

    #[test]
    fn a_refusal_prints_one_clean_line() {
        let e = refusal(
            418,
            &json!({"success": false, "code": "x\u{1b}[2J", "message": "a\u{202e}b\nsecond"}),
        );
        let line = e.to_string();
        assert!(
            !line.contains('\u{1b}') && !line.contains('\u{202e}'),
            "{line}"
        );
        assert!(!line.contains("second"), "{line}");
        assert!(line.contains("418"), "{line}");
    }

    #[test]
    fn a_success_that_is_not_one_is_not_read_as_a_rule() {
        assert!(matches!(
            reply::<Rule>(200, "<!DOCTYPE html>"),
            Err(FederationError::Api(ApiError::Malformed(_)))
        ));
        assert!(matches!(
            reply::<Rule>(200, r#"{"success":false,"data":{}}"#),
            Err(FederationError::Api(ApiError::Malformed(_)))
        ));
        assert!(matches!(
            reply::<Rule>(200, r#"{"success":true,"data":{"perRunCapTokens":1.5}}"#),
            Err(FederationError::Api(ApiError::Malformed(_)))
        ));
        // An empty success is not a rule with every field empty.
        assert!(matches!(
            rule_reply(200, r#"{"success":true,"message":"ok","data":{}}"#),
            Err(FederationError::Api(ApiError::Malformed(_)))
        ));
        let mut wrong_id = rule_json();
        wrong_id["id"] = json!("rule-1");
        assert!(matches!(
            rule_reply(200, &ok(&wrong_id)),
            Err(FederationError::Api(ApiError::Malformed(_)))
        ));
    }

    #[test]
    fn worker_deploy_rules_and_erpc_runner_serialize_and_read_nullable_caps() {
        let mut deploy_rule = new_rule();
        deploy_rule.scope = Scope::WorkerDeploy;
        deploy_rule.runner_environment = Runner::ErpcRunner;
        deploy_rule.per_run_cap_tokens = None;
        deploy_rule.monthly_cap_tokens = None;
        deploy_rule.worker_app_name = Some("pump-bot".to_owned());
        deploy_rule.worker_env_name = Some("prod".to_owned());
        deploy_rule.check().expect("valid worker.deploy rule");

        let body = serde_json::to_value(&deploy_rule).expect("serializes");
        assert_eq!(
            body,
            json!({
                "scopes": ["worker.deploy"],
                "repositoryId": "123456",
                "repositoryOwnerId": "7890",
                "repositoryDisplay": "octo-org/octo-repo",
                "refs": ["refs/heads/main"],
                "workflowPaths": [".github/workflows/agent.yml"],
                "events": ["schedule", "workflow_dispatch"],
                "runnerEnvironment": "erpc_runner",
                "credentialTtlSeconds": 900,
                "workerAppName": "pump-bot",
                "workerEnvName": "prod"
            })
        );
        assert!(body.get("perRunCapTokens").is_none());
        assert!(body.get("monthlyCapTokens").is_none());

        // Invalid app/env slugs or token caps on worker.deploy are refused.
        let mut bad_app = deploy_rule.clone();
        bad_app.worker_app_name = Some("Bad_App".to_owned());
        assert!(matches!(bad_app.check(), Err(FederationError::Invalid(_))));
        let mut bad_env = deploy_rule.clone();
        bad_env.worker_env_name = Some("a".repeat(17));
        assert!(matches!(bad_env.check(), Err(FederationError::Invalid(_))));
        let mut with_caps = deploy_rule.clone();
        with_caps.monthly_cap_tokens = Some(100);
        assert!(matches!(
            with_caps.check(),
            Err(FederationError::Invalid(_))
        ));

        // Reading back a worker.deploy rule with null caps and workerAppName/workerEnvName.
        let mut raw = rule_json();
        raw["scopes"] = json!(["worker.deploy"]);
        raw["runnerEnvironment"] = json!("erpc_runner");
        raw["perRunCapTokens"] = Value::Null;
        raw["monthlyCapTokens"] = Value::Null;
        raw["workerAppName"] = json!("pump-bot");
        raw["workerEnvName"] = json!("prod");
        let parsed = rule_reply(200, &ok(&raw)).expect("reads worker.deploy rule");
        assert_eq!(parsed.scopes, ["worker.deploy"]);
        assert_eq!(parsed.runner_environment, "erpc_runner");
        assert_eq!(parsed.per_run_cap_tokens, None);
        assert_eq!(parsed.monthly_cap_tokens, None);
        assert_eq!(parsed.worker_app_name.as_deref(), Some("pump-bot"));
        assert_eq!(parsed.worker_env_name.as_deref(), Some("prod"));
        assert_eq!(serde_json::to_value(&parsed).expect("re-encodes"), raw);
    }
}
