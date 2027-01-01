// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Code, DEFAULT_TTL_SECONDS, Duration, Event, ExchangePage, FederationError,
    LookupError, MAX_CAP_TOKENS, NewRule, Path, PathBuf, Remote, Repository, Rule, Runner, Scope,
    SetupPlan, api, clean, usage, workflow_name_refusal,
};

impl SetupPlan {
    /// Checks what was given as `create` checks it, over a rule that holds
    /// it and a stand-in for what is asked later.
    pub(super) fn check(&self) -> Result<(), CliError> {
        // A name that is printed into a command to copy is plain text.
        if let Some(workflow) = self.workflow.as_deref() {
            workflow_name_refusal(workflow)?;
        }
        for branch in &self.refs {
            if clean(branch) != *branch {
                return Err(usage(format!(
                    "{:?} is not a branch name: it has a control character in it",
                    clean(branch)
                )));
            }
        }
        let or = |given: &[String], stand_in: String| {
            if given.is_empty() {
                vec![stand_in]
            } else {
                given.to_vec()
            }
        };
        NewRule {
            scope: Scope::AiMessages,
            label: self.label.clone(),
            repository_id: "1".to_owned(),
            repository_owner_id: "1".to_owned(),
            repository_display: self.repo.as_ref().map_or_else(
                || "octo-org/octo-repo".to_owned(),
                |(owner, repo)| format!("{owner}/{repo}"),
            ),
            refs: or(&self.refs, format!("{}main", api::BRANCH_PREFIX)),
            workflow_paths: or(
                self.workflow.as_slice(),
                format!("{}a.yml", api::WORKFLOW_DIR),
            ),
            events: if self.events.is_empty() {
                vec![Event::Schedule]
            } else {
                self.events.clone()
            },
            environment: None,
            runner_environment: Runner::GithubHosted,
            credential_ttl_seconds: DEFAULT_TTL_SECONDS,
            per_run_cap_tokens: Some(self.per_run_cap.unwrap_or(1)),
            monthly_cap_tokens: Some(self.monthly_cap.unwrap_or(1)),
            worker_app_name: None,
            worker_env_name: None,
        }
        .check_without_ids()
        .map_err(|e| usage(clean(&e.to_string())))
    }
}

/// A cap as typed: whole tokens, from 1 to the most a rule takes.
pub(crate) fn parse_cap(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    digits
        .then(|| text.parse::<u64>().ok())
        .flatten()
        .filter(|cap| (1..=MAX_CAP_TOKENS).contains(cap))
        .ok_or_else(|| {
            format!("a cap is a whole number of tokens from 1 to {MAX_CAP_TOKENS}, in digits")
        })
}

/// A question that got no answer: the input ended, the person pressed
/// Ctrl-C or Esc, or the terminal could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stopped;

/// What `setup` asks a person. Each answer is checked by the caller, which
/// asks again; the prompter only asks.
pub(crate) trait Prompter {
    /// A line of text. With a default, an empty answer is the default.
    fn input(&mut self, question: &str, default: Option<&str>) -> Result<String, Stopped>;
    /// One of `options`, the cursor on `default`.
    fn select(
        &mut self,
        question: &str,
        options: &[String],
        default: usize,
    ) -> Result<usize, Stopped>;
    /// Any of `options`, those with `on` set to start with.
    fn multi_select(
        &mut self,
        question: &str,
        options: &[String],
        on: &[bool],
    ) -> Result<Vec<usize>, Stopped>;
    /// Yes or no. No is what Enter says.
    fn confirm(&mut self, question: &str) -> Result<bool, Stopped>;
}

/// What `setup` reads and does outside itself.
pub(crate) trait World {
    /// The top of the working tree the command is run in.
    fn top_level(&self) -> Option<PathBuf>;
    /// The remotes of the repository at `top`.
    fn remotes(&self, top: &Path) -> Vec<Remote>;
    /// The branch `remote` has as its `HEAD`.
    fn remote_head(&self, top: &Path, remote: &str) -> Option<String>;
    /// The workflow files of the repository at `top`.
    fn workflows(&self, top: &Path) -> Vec<String>;
    /// GitHub's ids of a repository, asked without a credential.
    async fn look_up(&self, owner: &str, repo: &str) -> Result<Repository, LookupError>;
    /// Asks the account to make the rule.
    async fn create(&self, rule: &NewRule) -> Result<Rule, FederationError>;
    /// The newest exchange of the rule `id`.
    async fn exchanges(&self, id: &str) -> Result<ExchangePage, FederationError>;
    /// Reads the session again, for a session the account refused.
    async fn renew_session(&self) -> Result<(), CliError>;
    /// Waits `how_long`.
    async fn sleep(&self, how_long: Duration);
    /// How long the command has run.
    fn elapsed(&self) -> Duration;
    /// What the command prints as its result.
    fn out(&self, text: &str);
    /// What the command says as it goes.
    fn note(&self, text: &str);
}

/// The Action's input that takes the rule's id, as a workflow writes it.
pub(super) const RULE_ID_INPUT: &str = "rule-id: ${{ vars.ERPC_FEDERATION_RULE_ID }}";

/// The Action's input that takes the account's id, as a workflow writes it.
pub(super) const ACCOUNT_ID_INPUT: &str = "account-id: ${{ vars.ERPC_ACCOUNT_ID }}";

/// The largest account id the Action takes.
pub(super) const MAX_ACCOUNT_ID: u64 = 2_147_483_647;

/// Whether `id` is an account id as the account gives it and the Action
/// takes it: decimal digits, no leading zero, and at most `MAX_ACCOUNT_ID`.
pub(super) fn is_account_id(id: &str) -> bool {
    (1..=10).contains(&id.len())
        && !id.starts_with('0')
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.parse::<u64>().is_ok_and(|n| n <= MAX_ACCOUNT_ID)
}

/// `text` as one word of a shell command: itself when it is plain, else in
/// single quotes.
pub(super) fn shell_word(text: &str) -> String {
    let plain = !text.is_empty()
        && !text.starts_with('-')
        && text.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '_' | '-' | '/' | '@' | ':' | '+' | '=' | ',')
        });
    if plain {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// The lines that tell what to do with a rule that was made: the two
/// commands that store its ids, the command that reads the commit the
/// Action's tag points to, and the workflow lines that use the Action at
/// that commit. `sent` is the rule as it was asked for, `made` what the
/// account made.
///
/// What the account answered goes into commands to copy, so it is checked
/// first, and nothing is printed from an answer that is not what it should
/// be.
pub(crate) fn recipe(sent: &NewRule, made: &Rule, version: &str) -> Result<String, CliError> {
    let (id, account, repo) = (&made.id, &made.organization_id, &sent.repository_display);
    if !api::is_rule_id(id) || !api::is_repository_display(repo) {
        return Err(CliError::new(
            Code::Failed,
            "a federation rule was made, but the account answered a rule id of an unexpected form",
        )
        .hint("`erpc federation list` shows the account's rules"));
    }
    if !is_account_id(account) {
        return Err(CliError::new(
            Code::Failed,
            format!(
                "federation rule {id} was created, but the account answered an account id of an \
                 unexpected form, so no command is printed"
            ),
        )
        .hint(format!("`erpc federation show {id}` shows the rule")));
    }
    let workflow = sent
        .workflow_paths
        .first()
        .map_or_else(|| "the workflow file".to_owned(), |w| clean(w));
    let lines = [
        format!("Created federation rule {id} for {repo}."),
        format!("  rule id     {id}"),
        format!("  account id  {account}"),
        String::new(),
        "Neither is a secret: a run sends the two with its GitHub identity token, and the rule \
         decides what that token may do."
            .to_owned(),
        String::new(),
        "1. Store them as variables of the repository:".to_owned(),
        String::new(),
        format!("  gh variable set ERPC_FEDERATION_RULE_ID --repo {repo} --body {id}"),
        format!("  gh variable set ERPC_ACCOUNT_ID --repo {repo} --body {account}"),
        String::new(),
        "2. Read the commit the Action's tag points to:".to_owned(),
        String::new(),
        format!("  gh api repos/elsoul/erpc-cli/commits/v{version} --jq .sha"),
        String::new(),
        "A tag can be moved, and the job that runs the Action has `id-token: write`, so the step \
         names that commit and not the tag."
            .to_owned(),
        String::new(),
        format!("3. Add these lines to {workflow}, in the job that calls ERPC AI:"),
        String::new(),
        "  permissions:".to_owned(),
        "    contents: read".to_owned(),
        "    id-token: write".to_owned(),
        "  steps:".to_owned(),
        format!(
            "    - uses: elsoul/erpc-cli/.github/actions/federation@<the sha from step 2> # v{version}"
        ),
        "      with:".to_owned(),
        format!("        {RULE_ID_INPUT}"),
        format!("        {ACCOUNT_ID_INPUT}"),
        String::new(),
        "The steps after that one get ANTHROPIC_BASE_URL and ANTHROPIC_AUTH_TOKEN, which the \
         Anthropic SDKs read, and ERPC_AI_TOKEN for the job's own calls to ERPC AI. Do not use an \
         Anthropic API key in that job, however it is passed (in the environment, under another \
         variable name, or in code): every later step's default base URL is ERPC AI, so the key \
         would go there. The Action stops only when ANTHROPIC_API_KEY is set in its own \
         environment."
            .to_owned(),
        "This command edits no file. Commit and push the workflow file to the branch before a \
         run: a run uses the file as it is there."
            .to_owned(),
        format!("After a run, `erpc federation events {id}` shows how it went."),
    ];
    Ok(lines.join("\n"))
}

/// The version of this binary, which is the version of the Action that goes
/// with it.
pub(super) fn version() -> &'static str {
    erpc_core::version::VersionInfo::current().version
}

/// Said before the rule is asked about.
pub(super) const INTRO: &str = "Setting up a federation rule. Nothing is made until you say yes at the end, \
                     and no file is edited.";

/// Said under the summary: what `setup` does not ask.
pub(super) const DEFAULTS: &str = "The environment, runner and credential lifetime are the defaults shown, \
                        and --label sets a label. To change the others, use `erpc federation \
                        create`.";

/// Said before the caps are asked.
pub(super) const CAPS: &str = "Each cap is a spending ceiling, in weighted tokens: the most one run may use, \
                    and the most the rule may use in a UTC calendar month. Enter takes the value \
                    shown.";

/// The events a person chooses from.
pub(super) const EVENT_CHOICES: [Event; 3] =
    [Event::Schedule, Event::WorkflowDispatch, Event::Push];

/// What a question that got no answer ends the command with.
pub(super) fn unanswered(_: Stopped) -> CliError {
    CliError::new(
        Code::Declined,
        "no federation rule was created: a question was left unanswered",
    )
}

/// Where the repository was found, and where its workflow files are.
pub(super) struct Chosen {
    pub(super) owner: String,
    pub(super) repo: String,
    /// The remote the repository came from, when it came from one.
    pub(super) remote: Option<String>,
    /// The top of the working tree the command was run in, when it was run
    /// in one.
    pub(super) top: Option<PathBuf>,
}

impl Chosen {
    pub(super) fn name(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }
}
