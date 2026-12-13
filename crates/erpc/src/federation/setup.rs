// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc federation setup`: `create`, asked step by step at a terminal.
//!
//! It finds the repository from the remote of the one it is run in, lists
//! the workflow files there, asks the branch, the events and the two caps
//! (each with a suggested value, each a spending ceiling), shows the whole
//! rule with the summary `create` shows, and asks, with No as the default.
//! Only a yes makes the rule, through the call `create` makes. Then it
//! prints what to do with the rule: the two commands that store its id and
//! the account's as repository variables, and the lines that call the
//! GitHub Action in the workflow. It writes no file. With `--wait` it then
//! waits for the rule's first exchange.
//!
//! Everything the command reads or does outside itself goes through two
//! traits, so that the tests give the answers and the facts: [`Prompter`]
//! for the terminal and [`World`] for git, GitHub, the account, the clock
//! and the output.
//!
//! As with `create`, every value that can be checked is checked, and a
//! command that needs a person and has none is refused, before the session
//! is read; and what comes back from the account is printed through
//! [`clean`], and checked before it is put in a command to copy.

use core::time::Duration;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::Instant;

use clap::Args;
use erpc_api::federation::{
    self as api, DEFAULT_TTL_SECONDS, Event, Exchange, ExchangePage, FederationError,
    MAX_CAP_TOKENS, NewRule, Rule, Runner, Scope,
};
use erpc_auth::AuthClient;
use secrecy::SecretString;

use super::git::{Picked, Remote, RemoteError, github_repo, pick_remote};
use super::github::{self, LookupError, Repository};
use super::{
    EventArg, cap_parser, create_failed, deliberate, lookup_failed, or_dash, refused, summary,
    usage,
};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::storage::clean;

/// The weighted tokens suggested for one run.
pub(crate) const SUGGESTED_PER_RUN_CAP: u64 = 2_000_000;

/// The weighted tokens suggested for a UTC calendar month.
pub(crate) const SUGGESTED_MONTHLY_CAP: u64 = 20_000_000;

/// How long `--wait` waits for the first exchange.
pub(crate) const WAIT_LIMIT: Duration = Duration::from_mins(20);

/// How long `--wait` leaves between two looks at the rule's exchanges.
pub(crate) const POLL_EVERY: Duration = Duration::from_secs(10);

/// How often `--wait` says it is still waiting.
pub(crate) const REPORT_EVERY: Duration = Duration::from_mins(1);

/// What `erpc federation setup` takes. Every value that is given is not
/// asked.
#[derive(Args)]
pub(crate) struct SetupArgs {
    /// The repository, as owner/repo. Without it: the GitHub repository
    /// the remote of the repository you are in names.
    #[arg(long, value_name = "OWNER/REPO")]
    repo: Option<String>,
    /// The workflow file that will call ERPC AI:
    /// .github/workflows/<file>.yml or .yaml. Without it: a list of the
    /// files there, to choose from.
    #[arg(long, value_name = "PATH")]
    workflow: Option<String>,
    /// A branch a run may be on: a name, or refs/heads/<name>. Repeat for
    /// more, up to 10. Without it: asked, one branch. Tags are not taken.
    #[arg(long, value_name = "BRANCH")]
    branch: Vec<String>,
    /// An event a run may come from. Repeat for more. Without it: asked.
    #[arg(long, value_enum)]
    event: Vec<EventArg>,
    /// The weighted tokens one run may use, a spending ceiling. Without
    /// it: asked, with a suggested value.
    #[arg(long, value_name = "TOKENS", value_parser = cap_parser())]
    per_run_cap: Option<u64>,
    /// The weighted tokens the rule may use in a UTC calendar month, a
    /// spending ceiling. Without it: asked, with a suggested value.
    #[arg(long, value_name = "TOKENS", value_parser = cap_parser())]
    monthly_cap: Option<u64>,
    /// A name to tell the rule by, up to 100 characters.
    #[arg(long)]
    label: Option<String>,
    /// The repository's GitHub id, for a repository GitHub does not show
    /// without signing in. Give it with --repository-owner-id.
    #[arg(long, value_name = "DIGITS", requires = "repository_owner_id")]
    repository_id: Option<String>,
    /// The id of the repository's owner on GitHub. Give it with
    /// --repository-id.
    #[arg(long, value_name = "DIGITS", requires = "repository_id")]
    repository_owner_id: Option<String>,
    /// After the lines are printed, wait up to 20 minutes for the rule's
    /// first exchange, and say how it went.
    #[arg(long)]
    wait: bool,
}

/// What `setup` will do, settled before the session is read.
#[derive(Debug, PartialEq)]
pub(crate) struct SetupPlan {
    /// The repository, when it was named.
    repo: Option<(String, String)>,
    /// Its GitHub ids, when they were given.
    ids: Option<(String, String)>,
    /// The workflow file, when it was named.
    workflow: Option<String>,
    /// The branch refs, when they were named.
    refs: Vec<String>,
    /// The events, when they were named.
    events: Vec<Event>,
    /// The per-run cap, when it was given.
    per_run_cap: Option<u64>,
    /// The monthly cap, when it was given.
    monthly_cap: Option<u64>,
    /// The rule's label.
    label: Option<String>,
    /// Whether to wait for the first exchange.
    wait: bool,
}

/// Checks a command line and settles what `setup` does: every refusal it
/// can make without the session is made here, `--json` first, then the
/// values, then the lack of a terminal. Nothing is run and nothing is read.
pub(crate) fn prepare(
    args: SetupArgs,
    json: bool,
    has_terminal: bool,
) -> Result<SetupPlan, CliError> {
    if json {
        return Err(usage(
            "erpc federation setup asks its questions at a terminal and cannot answer in JSON",
        )
        .hint(
            "`erpc federation create` takes every value on the command line and answers in JSON",
        ));
    }
    let repo = args
        .repo
        .as_deref()
        .map(|name| {
            github::split_repo(name)
                .map(|(owner, repo)| (owner.to_owned(), repo.to_owned()))
                .map_err(usage)
        })
        .transpose()?;
    let refs = args
        .branch
        .iter()
        .map(|b| api::branch_ref(b))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| usage(clean(&e)))?;
    let plan = SetupPlan {
        repo,
        ids: given_ids(args.repository_id, args.repository_owner_id)?,
        workflow: args.workflow,
        refs,
        events: args.event.into_iter().map(Event::from).collect(),
        per_run_cap: args.per_run_cap,
        monthly_cap: args.monthly_cap,
        label: args.label,
        wait: args.wait,
    };
    plan.check()?;
    if !has_terminal {
        let refused = "no federation rule was created";
        return Err(
            CliError::new(Code::NeedsTerminal, t!("tui.picker.no_terminal", refused)).hint(
                "run it at a terminal; `erpc federation create` takes every value on the command \
                 line",
            ),
        );
    }
    Ok(plan)
}

/// The two GitHub ids when both were given, checked.
fn given_ids(
    id: Option<String>,
    owner_id: Option<String>,
) -> Result<Option<(String, String)>, CliError> {
    match (id, owner_id) {
        (Some(id), Some(owner_id)) => {
            for (flag, value) in [
                ("--repository-id", &id),
                ("--repository-owner-id", &owner_id),
            ] {
                if !api::is_github_id(value) {
                    return Err(usage(format!(
                        "{flag} {:?} is not a GitHub id: decimal digits, not starting with 0",
                        clean(value)
                    )));
                }
            }
            Ok(Some((id, owner_id)))
        }
        (None, None) => Ok(None),
        _ => Err(usage(
            "give --repository-id and --repository-owner-id together, or neither",
        )),
    }
}

/// Refuses a workflow file name that cannot be printed into a command to
/// copy: one with a control character, or one `gh` would read as a flag.
fn workflow_name_refusal(workflow: &str) -> Result<(), CliError> {
    if clean(workflow) != workflow {
        return Err(usage(format!(
            "{:?} is not a workflow file name: it has a control character in it",
            clean(workflow)
        )));
    }
    if workflow
        .strip_prefix(api::WORKFLOW_DIR)
        .is_some_and(|file| file.starts_with('-'))
    {
        return Err(usage(format!(
            "{workflow:?} is not a workflow file name that can be copied into a command: the file \
             name starts with `-`"
        )));
    }
    Ok(())
}

impl SetupPlan {
    /// Checks what was given as `create` checks it, over a rule that holds
    /// it and a stand-in for what is asked later.
    fn check(&self) -> Result<(), CliError> {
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
const RULE_ID_INPUT: &str = "rule-id: ${{ vars.ERPC_FEDERATION_RULE_ID }}";

/// The Action's input that takes the account's id, as a workflow writes it.
const ACCOUNT_ID_INPUT: &str = "account-id: ${{ vars.ERPC_ACCOUNT_ID }}";

/// The largest account id the Action takes.
const MAX_ACCOUNT_ID: u64 = 2_147_483_647;

/// Whether `id` is an account id as the account gives it and the Action
/// takes it: decimal digits, no leading zero, and at most `MAX_ACCOUNT_ID`.
fn is_account_id(id: &str) -> bool {
    (1..=10).contains(&id.len())
        && !id.starts_with('0')
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.parse::<u64>().is_ok_and(|n| n <= MAX_ACCOUNT_ID)
}

/// `text` as one word of a shell command: itself when it is plain, else in
/// single quotes.
fn shell_word(text: &str) -> String {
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
fn version() -> &'static str {
    erpc_core::version::VersionInfo::current().version
}

/// Said before the rule is asked about.
const INTRO: &str = "Setting up a federation rule. Nothing is made until you say yes at the end, \
                     and no file is edited.";

/// Said under the summary: what `setup` does not ask.
const DEFAULTS: &str = "The environment, runner and credential lifetime are the defaults shown, \
                        and --label sets a label. To change the others, use `erpc federation \
                        create`.";

/// Said before the caps are asked.
const CAPS: &str = "Each cap is a spending ceiling, in weighted tokens: the most one run may use, \
                    and the most the rule may use in a UTC calendar month. Enter takes the value \
                    shown.";

/// The events a person chooses from.
const EVENT_CHOICES: [Event; 3] = [Event::Schedule, Event::WorkflowDispatch, Event::Push];

/// What a question that got no answer ends the command with.
fn unanswered(_: Stopped) -> CliError {
    CliError::new(
        Code::Declined,
        "no federation rule was created: a question was left unanswered",
    )
}

/// Where the repository was found, and where its workflow files are.
struct Chosen {
    owner: String,
    repo: String,
    /// The remote the repository came from, when it came from one.
    remote: Option<String>,
    /// The top of the working tree the command was run in, when it was run
    /// in one.
    top: Option<PathBuf>,
}

impl Chosen {
    fn name(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }
}

fn remote_refused(e: RemoteError) -> CliError {
    let hint = "give the repository with --repo OWNER/REPO";
    match e {
        RemoteError::NoRemote => CliError::new(
            Code::Failed,
            "this repository has no remote, so it is not known which GitHub repository the rule \
             is for",
        ),
        RemoteError::NoGithubRemote => CliError::new(
            Code::Failed,
            "none of this repository's remotes is on github.com: only github.com repositories \
             can use a rule",
        ),
        // The remote's name, never its URL, which can carry a token.
        RemoteError::NotGithub(name) => CliError::new(
            Code::Failed,
            format!(
                "the remote {} is not a github.com repository: only github.com repositories can \
                 use a rule",
                clean(&name)
            ),
        ),
    }
    .hint(hint)
}

/// Settles which repository the rule is for.
fn repository<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    plan: &SetupPlan,
) -> Result<Chosen, CliError> {
    let top = world.top_level();
    if let Some((owner, repo)) = &plan.repo {
        return Ok(Chosen {
            owner: owner.clone(),
            repo: repo.clone(),
            remote: None,
            top,
        });
    }
    let Some(found_in) = top.as_deref() else {
        return Err(CliError::new(
            Code::Failed,
            "this directory is not in a git repository (or git is not installed), so the \
             repository cannot be read from its remote",
        )
        .hint("run it in the repository, or give the repository with --repo OWNER/REPO"));
    };
    let on = match pick_remote(&world.remotes(found_in)).map_err(remote_refused)? {
        Picked::One(on) => on,
        Picked::Several(list) => {
            let options: Vec<String> = list
                .iter()
                .map(|on| format!("{}: {}/{}", clean(&on.remote), on.owner, on.repo))
                .collect();
            let i = prompter
                .select("Which remote's repository is the rule for?", &options, 0)
                .map_err(unanswered)?;
            list.into_iter().nth(i).ok_or_else(|| unanswered(Stopped))?
        }
    };
    let chosen = Chosen {
        owner: on.owner,
        repo: on.repo,
        remote: Some(on.remote),
        top,
    };
    world.note(&format!("Repository: {}", chosen.name()));
    Ok(chosen)
}

/// What is known of the repository's ids.
struct Ids {
    id: String,
    owner_id: String,
    /// The repository as the rule names it.
    display: String,
    /// The name asked for, when the ids were read from GitHub.
    typed: Option<String>,
    /// The repository's default branch, when GitHub said.
    default_branch: Option<String>,
}

/// Asks for one GitHub id until it is one.
fn ask_id<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    question: &str,
) -> Result<String, CliError> {
    loop {
        let typed = prompter.input(question, None).map_err(unanswered)?;
        let typed = typed.trim();
        if api::is_github_id(typed) {
            return Ok(typed.to_owned());
        }
        world.note("that is not a GitHub id: decimal digits, not starting with 0");
    }
}

/// The repository's ids: the ones given, else GitHub's, else, for a
/// repository GitHub does not show, the ones the person pastes.
async fn ids<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    plan: &SetupPlan,
    chosen: &Chosen,
) -> Result<Ids, CliError> {
    let name = chosen.name();
    if let Some((id, owner_id)) = &plan.ids {
        return Ok(Ids {
            id: id.clone(),
            owner_id: owner_id.clone(),
            display: name,
            typed: None,
            default_branch: None,
        });
    }
    match world.look_up(&chosen.owner, &chosen.repo).await {
        Ok(found) => Ok(Ids {
            id: found.id,
            owner_id: found.owner_id,
            display: found.full_name,
            typed: Some(name),
            default_branch: found.default_branch,
        }),
        Err(LookupError::NotFound(_)) => {
            world.note(&format!(
                "GitHub does not show {name} without signing in: it is private, or it does not \
                 exist. erpc asks GitHub without a credential, so give the ids by hand. This \
                 prints them, and the default branch:\n  gh api repos/{name} --jq '.id, \
                 .owner.id, .default_branch'"
            ));
            let id = ask_id(world, prompter, "The repository's GitHub id (digits)")?;
            let owner_id = ask_id(
                world,
                prompter,
                "The id of the repository's owner on GitHub (digits)",
            )?;
            Ok(Ids {
                id,
                owner_id,
                display: name,
                typed: None,
                default_branch: None,
            })
        }
        Err(e) => Err(lookup_failed(&e, &chosen.owner, &chosen.repo)),
    }
}

/// The workflow file: the one given, else one of the files there.
fn workflow<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    plan: &SetupPlan,
    chosen: &Chosen,
) -> Result<String, CliError> {
    if let Some(path) = &plan.workflow {
        return Ok(path.clone());
    }
    let Some(top) = chosen.top.as_deref() else {
        return Err(CliError::new(
            Code::Failed,
            "this directory is not in a git repository, so its workflow files cannot be listed",
        )
        .hint("run it in the repository's checkout, or name the file with --workflow"));
    };
    // The files here are the repository's only when a remote here names it.
    if chosen.remote.is_none() && remote_named(world, chosen).is_none() {
        return Err(CliError::new(
            Code::Failed,
            format!(
                "no remote of this checkout is {}, so its workflow files are not the ones to list",
                chosen.name()
            ),
        )
        .hint("name the file with --workflow .github/workflows/<file>.yml"));
    }
    let files = world.workflows(top);
    if files.is_empty() {
        return Err(CliError::new(
            Code::Failed,
            "this repository has no workflow file under .github/workflows (.yml or .yaml): add \
             the workflow file first, then run this again",
        )
        .hint("or name the file with --workflow .github/workflows/<file>.yml"));
    }
    let i = prompter
        .select("Which workflow file will call ERPC AI?", &files, 0)
        .map_err(unanswered)?;
    let file = files
        .into_iter()
        .nth(i)
        .ok_or_else(|| unanswered(Stopped))?;
    workflow_name_refusal(&file)?;
    Ok(file)
}

/// The default branch from the remote the repository came from, or from
/// the remote that names it.
fn remote_default<W: World>(world: &W, chosen: &Chosen) -> Option<String> {
    let top = chosen.top.as_deref()?;
    let remote = chosen
        .remote
        .clone()
        .or_else(|| remote_named(world, chosen))?;
    world.remote_head(top, &remote)
}

/// The remote of the checkout that names the repository chosen.
fn remote_named<W: World>(world: &W, chosen: &Chosen) -> Option<String> {
    let top = chosen.top.as_deref()?;
    world.remotes(top).into_iter().find_map(|remote| {
        use secrecy::ExposeSecret as _;
        let (owner, repo) = github_repo(remote.url.expose_secret())?;
        (owner.eq_ignore_ascii_case(&chosen.owner) && repo.eq_ignore_ascii_case(&chosen.repo))
            .then_some(remote.name)
    })
}

/// The branches: the ones given, else one, asked with the default branch
/// as the suggestion.
fn branches<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    plan: &SetupPlan,
    chosen: &Chosen,
    default_branch: Option<String>,
) -> Result<Vec<String>, CliError> {
    if !plan.refs.is_empty() {
        return Ok(plan.refs.clone());
    }
    let default = default_branch.or_else(|| remote_default(world, chosen));
    loop {
        let typed = prompter
            .input("Branch a run may be on", default.as_deref())
            .map_err(unanswered)?;
        match api::branch_ref(typed.trim()) {
            Ok(branch) if clean(&branch) != branch => world.note(&format!(
                "{:?} is not a branch name: it has a control character in it",
                clean(&branch)
            )),
            Ok(branch) => return Ok(vec![branch]),
            Err(e) => world.note(&clean(&e)),
        }
    }
}

/// The events: the ones given, else at least one of the three, with
/// `schedule` and `workflow_dispatch` to start with.
fn events<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    plan: &SetupPlan,
) -> Result<Vec<Event>, CliError> {
    if !plan.events.is_empty() {
        return Ok(plan.events.clone());
    }
    let options: Vec<String> = EVENT_CHOICES
        .iter()
        .map(|e| e.as_str().to_owned())
        .collect();
    loop {
        let picked = prompter
            .multi_select(
                "Events a run may come from (space selects, Enter confirms)",
                &options,
                &[true, true, false],
            )
            .map_err(unanswered)?;
        let events: Vec<Event> = EVENT_CHOICES
            .iter()
            .enumerate()
            .filter(|(i, _)| picked.contains(i))
            .map(|(_, e)| *e)
            .collect();
        if !events.is_empty() {
            return Ok(events);
        }
        world.note("a rule needs at least one event: pick one");
    }
}

/// One cap: the one given, else asked, with `suggested` to take.
fn cap<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    given: Option<u64>,
    question: &str,
    suggested: u64,
) -> Result<u64, CliError> {
    if let Some(cap) = given {
        return Ok(cap);
    }
    let suggested = suggested.to_string();
    loop {
        let typed = prompter
            .input(question, Some(&suggested))
            .map_err(unanswered)?;
        match parse_cap(&typed) {
            Ok(cap) => return Ok(cap),
            Err(e) => world.note(&e),
        }
    }
}

/// Runs `setup` over `world` and `prompter`.
pub(crate) async fn setup<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    plan: SetupPlan,
) -> Result<Outcome, CliError> {
    world.note(INTRO);
    let chosen = repository(world, prompter, &plan)?;
    let ids = ids(world, prompter, &plan, &chosen).await?;
    let workflow = workflow(world, prompter, &plan, &chosen)?;
    let refs = branches(world, prompter, &plan, &chosen, ids.default_branch)?;
    let events = events(world, prompter, &plan)?;
    if plan.per_run_cap.is_none() || plan.monthly_cap.is_none() {
        world.note(CAPS);
    }
    let per_run = cap(
        world,
        prompter,
        plan.per_run_cap,
        "Per-run cap in weighted tokens (a spending ceiling)",
        SUGGESTED_PER_RUN_CAP,
    )?;
    let monthly = cap(
        world,
        prompter,
        plan.monthly_cap,
        "Monthly cap in weighted tokens (a spending ceiling)",
        SUGGESTED_MONTHLY_CAP,
    )?;
    let rule = NewRule {
        scope: Scope::AiMessages,
        label: plan.label,
        repository_id: ids.id,
        repository_owner_id: ids.owner_id,
        repository_display: ids.display,
        refs,
        workflow_paths: vec![workflow],
        events,
        environment: None,
        runner_environment: Runner::GithubHosted,
        credential_ttl_seconds: DEFAULT_TTL_SECONDS,
        per_run_cap_tokens: Some(per_run),
        monthly_cap_tokens: Some(monthly),
        worker_app_name: None,
        worker_env_name: None,
    };
    rule.check().map_err(|e| refused(e, None))?;
    world.note(&format!(
        "{}\n{DEFAULTS}",
        summary(&rule, ids.typed.as_deref())
    ));
    if !prompter.confirm("Create this rule?").map_err(unanswered)? {
        let refused = "no federation rule was created";
        return Err(CliError::new(
            Code::Declined,
            t!("tui.picker.said_no_to", refused),
        ));
    }
    // A session the account refuses made nothing, so reading it again and
    // asking once more cannot make two rules.
    let made = match world.create(&rule).await {
        Err(FederationError::Api(erpc_api::ApiError::Unauthorized)) => {
            world.renew_session().await.map_err(|mut e| {
                e.message = format!("{}; no federation rule was created", e.message);
                e
            })?;
            world.create(&rule).await
        }
        other => other,
    }
    .map_err(create_failed)?;
    let text = recipe(&rule, &made, version())?;
    if !plan.wait {
        return Ok(Outcome::Done(text));
    }
    world.out(&text);
    wait(world, &rule, &made).await
}

/// Says a failure of the wait with what it left: the rule is there.
fn after_create(mut e: CliError, id: &str) -> CliError {
    let join = if e.message.contains('\n') { "\n" } else { "; " };
    e.message = format!(
        "{}{join}federation rule {id} was created and stays as it is",
        e.message
    );
    e
}

/// What an exchange's run had, as a line.
fn what_the_run_had(x: &Exchange) -> String {
    format!(
        "ref {}, event {}, workflow {}",
        or_dash(x.git_ref.as_deref()),
        or_dash(x.event_name.as_deref()),
        or_dash(x.workflow_ref.as_deref())
    )
}

/// What the rule allows, as a line.
fn what_the_rule_allows(sent: &NewRule) -> String {
    format!(
        "branches {}, events {}, workflows {}",
        clean(&sent.refs.join(", ")),
        sent.events
            .iter()
            .map(|e| e.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        clean(&sent.workflow_paths.join(", "))
    )
}

/// How the wait ended, from the exchange it saw first.
fn ended(x: &Exchange, sent: &NewRule, id: &str) -> Result<Outcome, CliError> {
    if x.outcome == "issued" {
        let run = match (&x.run_id, x.run_attempt) {
            (Some(run), Some(attempt)) => format!("{}#{attempt}", clean(run)),
            (Some(run), None) => clean(run),
            (None, _) => "-".to_owned(),
        };
        return Ok(Outcome::Done(format!(
            "It worked: a run was given a credential under {id}.\n  run    {run}\n  ref    {}\n  \
             event  {}",
            or_dash(x.git_ref.as_deref()),
            or_dash(x.event_name.as_deref())
        )));
    }
    let message = format!(
        "the first exchange under {id} was {}: {}\n  the run had      {}\n  the rule allows  {}",
        clean(&x.outcome),
        or_dash(x.reason.as_deref()),
        what_the_run_had(x),
        what_the_rule_allows(sent)
    );
    Err(
        after_create(CliError::new(Code::Failed, message), id).hint(format!(
            "`erpc federation events {id}` lists every exchange under the rule"
        )),
    )
}

/// The end of a wait that saw nothing.
fn timed_out(id: &str, trouble: Option<&str>) -> CliError {
    let minutes = WAIT_LIMIT.as_secs() / 60;
    let mut message = format!(
        "no exchange under {id} in {minutes} minutes; the rule was created and stays as it is.\n\
         A refusal before the rule is found is not recorded, and shows only in the run's log: a \
         wrong audience, a bad signature, an expired token, a rule id and account id that do not \
         belong together, or a job without `id-token: write`. Read the log of the run."
    );
    if let Some(trouble) = trouble {
        message = format!("{message}\nThe last look at the account failed: {trouble}");
    }
    CliError::new(Code::Failed, message).hint(format!(
        "`erpc federation events {id}` shows what the rule has recorded; run it again after a run"
    ))
}

/// What to say about starting a run: the command when a run may be started
/// by hand, else the events a run comes from.
fn start_a_run(sent: &NewRule) -> String {
    let by_hand = sent.events.contains(&Event::WorkflowDispatch);
    let file = sent
        .workflow_paths
        .first()
        .and_then(|w| w.strip_prefix(api::WORKFLOW_DIR));
    let branch = sent
        .refs
        .first()
        .and_then(|r| r.strip_prefix(api::BRANCH_PREFIX));
    match (by_hand, file, branch) {
        (true, Some(file), Some(branch)) => format!(
            "Start a run now: gh workflow run {} --repo {} --ref {}",
            shell_word(file),
            sent.repository_display,
            shell_word(branch)
        ),
        _ => format!(
            "Start a run the way the workflow starts one: {}.",
            sent.events
                .iter()
                .map(|e| e.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Whether the account said to ask later (429): a pause, not a refusal.
fn too_many_requests(e: &FederationError) -> bool {
    matches!(
        e,
        FederationError::Refused { status: 429, .. }
            | FederationError::Api(erpc_api::ApiError::Status(429))
    )
}

/// Waits for the first exchange under the rule `made`, and says how it
/// went: [`WAIT_LIMIT`] at most, looking every [`POLL_EVERY`]. The newest
/// exchange seen decides. A trouble that may pass is asked again; the
/// account refusing the request ends the wait, except that a refused
/// session is read again once first.
pub(crate) async fn wait<W: World>(
    world: &W,
    sent: &NewRule,
    made: &Rule,
) -> Result<Outcome, CliError> {
    let id = made.id.as_str();
    world.note(&format!(
        "Waiting up to {} minutes for the first exchange under {id}.\n{}\nCtrl-C stops the wait \
         and leaves the rule as it is.",
        WAIT_LIMIT.as_secs() / 60,
        start_a_run(sent)
    ));
    let began = world.elapsed();
    let mut next_report = REPORT_EVERY;
    let mut renewed = false;
    loop {
        let trouble = match world.exchanges(id).await {
            Ok(page) => {
                renewed = false;
                if let Some(newest) = page.items.first() {
                    return ended(newest, sent, id);
                }
                None
            }
            Err(FederationError::Api(erpc_api::ApiError::Unauthorized)) if !renewed => {
                renewed = true;
                world
                    .renew_session()
                    .await
                    .map_err(|e| after_create(e, id))?;
                continue;
            }
            Err(e) if deliberate(&e) && !too_many_requests(&e) => {
                return Err(after_create(refused(e, Some(id)), id));
            }
            Err(e) => Some(clean(&e.to_string())),
        };
        let waited = world.elapsed().saturating_sub(began);
        if waited >= WAIT_LIMIT {
            return Err(timed_out(id, trouble.as_deref()));
        }
        if waited >= next_report {
            world.note(&format!(
                "Still waiting for the first exchange ({} minutes so far).",
                waited.as_secs() / 60
            ));
            next_report += REPORT_EVERY;
        }
        world
            .sleep(POLL_EVERY.min(WAIT_LIMIT.saturating_sub(waited)))
            .await;
    }
}

/// Runs `erpc federation setup` at a terminal, with the session `token`.
pub(crate) async fn run(client: &AuthClient, token: SecretString, plan: SetupPlan) -> Outcome {
    let world = Live {
        client,
        token: RefCell::new(token),
        started: Instant::now(),
    };
    setup(&world, &mut Terminal, plan)
        .await
        .unwrap_or_else(Outcome::from)
}

/// The command as it runs: git, GitHub and the account for real.
struct Live<'a> {
    client: &'a AuthClient,
    /// The session's access token; read again when the account refuses it.
    token: RefCell<SecretString>,
    started: Instant,
}

impl World for Live<'_> {
    fn top_level(&self) -> Option<PathBuf> {
        super::git::top_level()
    }

    fn remotes(&self, top: &Path) -> Vec<Remote> {
        super::git::remotes(top)
    }

    fn remote_head(&self, top: &Path, remote: &str) -> Option<String> {
        super::git::remote_head(top, remote)
    }

    fn workflows(&self, top: &Path) -> Vec<String> {
        super::git::workflows_in(top)
    }

    async fn look_up(&self, owner: &str, repo: &str) -> Result<Repository, LookupError> {
        super::github::lookup(owner, repo).await
    }

    async fn create(&self, rule: &NewRule) -> Result<Rule, FederationError> {
        let token = self.token.borrow().clone();
        api::create(self.client, &token, rule).await
    }

    async fn exchanges(&self, id: &str) -> Result<ExchangePage, FederationError> {
        let token = self.token.borrow().clone();
        api::exchanges(self.client, &token, id, Some(1), None).await
    }

    async fn renew_session(&self) -> Result<(), CliError> {
        match crate::storage::access_token(self.client).await {
            Ok(token) => {
                *self.token.borrow_mut() = token;
                Ok(())
            }
            Err(outcome) => Err(outcome
                .error()
                .unwrap_or_else(|| CliError::new(Code::NotSignedIn, "the session was refused"))),
        }
    }

    async fn sleep(&self, how_long: Duration) {
        tokio::time::sleep(how_long).await;
    }

    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    fn out(&self, text: &str) {
        crate::print_line(text);
    }

    fn note(&self, text: &str) {
        crate::cli::interrupt::say(text);
    }
}

/// The questions on the terminal, drawn on standard error as the rest of
/// `erpc` draws its prompts.
struct Terminal;

fn term() -> dialoguer::console::Term {
    dialoguer::console::Term::stderr()
}

impl Prompter for Terminal {
    fn input(&mut self, question: &str, default: Option<&str>) -> Result<String, Stopped> {
        let mut ask = dialoguer::Input::<String>::new().with_prompt(question);
        if let Some(default) = default {
            ask = ask.default(default.to_owned());
        }
        ask.interact_text_on(&term()).map_err(|_| Stopped)
    }

    fn select(
        &mut self,
        question: &str,
        options: &[String],
        default: usize,
    ) -> Result<usize, Stopped> {
        dialoguer::Select::new()
            .with_prompt(question)
            .items(options)
            .default(default)
            .interact_on_opt(&term())
            .ok()
            .flatten()
            .ok_or(Stopped)
    }

    fn multi_select(
        &mut self,
        question: &str,
        options: &[String],
        on: &[bool],
    ) -> Result<Vec<usize>, Stopped> {
        dialoguer::MultiSelect::new()
            .with_prompt(question)
            .items(options)
            .defaults(on)
            .interact_on_opt(&term())
            .ok()
            .flatten()
            .ok_or(Stopped)
    }

    fn confirm(&mut self, question: &str) -> Result<bool, Stopped> {
        // Enter says No, and a yes or no is taken only with Enter: this
        // asks about spending, where a stray key must not decide.
        dialoguer::Confirm::new()
            .with_prompt(question)
            .default(false)
            .wait_for_newline(true)
            .interact_on_opt(&term())
            .ok()
            .flatten()
            .ok_or(Stopped)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    use clap::Parser as _;
    use erpc_api::federation::{
        Event, ExchangePage, FederationError, MAX_CAP_TOKENS, NewRule, Rule, Runner,
    };
    use secrecy::SecretString;
    use serde_json::{Value, json};

    use super::{
        POLL_EVERY, Prompter, REPORT_EVERY, SUGGESTED_MONTHLY_CAP, SUGGESTED_PER_RUN_CAP,
        SetupArgs, SetupPlan, Stopped, WAIT_LIMIT, World, is_account_id, parse_cap, prepare,
        recipe, setup, wait,
    };
    use crate::account::commands::Outcome;
    use crate::cli::error::{CliError, Code};
    use crate::federation::git::Remote;
    use crate::federation::github::{LookupError, Repository};

    const ID: &str = "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa";
    const WORKFLOW: &str = ".github/workflows/agent.yml";

    /// The URL of the test repository's remote, with a stand-in for a
    /// credential in it that must never be shown.
    const ORIGIN: &str = "https://sekrit-user:sekrit-pass@github.com/octo-org/octo-repo.git";

    fn args(flags: &[&str]) -> SetupArgs {
        let mut line = vec!["erpc", "federation", "setup"];
        line.extend_from_slice(flags);
        match crate::Cli::try_parse_from(line).expect("parses").command {
            Some(crate::Command::Federation {
                action: crate::federation::Action::Setup(args),
            }) => *args,
            _ => panic!("not a setup"),
        }
    }

    fn plan(flags: &[&str]) -> SetupPlan {
        prepare(args(flags), false, true).expect("a plan")
    }

    fn refused(flags: &[&str], json: bool, has_terminal: bool) -> CliError {
        prepare(args(flags), json, has_terminal).expect_err("refused")
    }

    /// What the test prints and asks, in the order it happened.
    type Log = Rc<RefCell<Vec<String>>>;

    /// One answer a person gives.
    #[derive(Clone)]
    enum Say {
        Text(&'static str),
        Pick(usize),
        Many(&'static [usize]),
        Yes,
        No,
        Eof,
    }

    /// What was asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Asked {
        Input(String, Option<String>),
        Select(String, Vec<String>),
        Many(String, Vec<String>, Vec<bool>),
        Confirm(String),
    }

    /// A person who gives the answers in order, and ends the input after
    /// the last one.
    struct Script {
        says: VecDeque<Say>,
        asked: Vec<Asked>,
        log: Log,
    }

    impl Script {
        fn new(says: &[Say], log: &Log) -> Self {
            Self {
                says: says.iter().cloned().collect(),
                asked: Vec::new(),
                log: Rc::clone(log),
            }
        }

        fn next(&mut self, question: &str) -> Option<Say> {
            self.log.borrow_mut().push(format!("ASK {question}"));
            match self.says.pop_front() {
                None | Some(Say::Eof) => None,
                some => some,
            }
        }
    }

    impl Prompter for Script {
        fn input(&mut self, question: &str, default: Option<&str>) -> Result<String, Stopped> {
            self.asked.push(Asked::Input(
                question.to_owned(),
                default.map(ToOwned::to_owned),
            ));
            match self.next(question) {
                None => Err(Stopped),
                Some(Say::Text("")) => default.map(ToOwned::to_owned).ok_or(Stopped),
                Some(Say::Text(text)) => Ok(text.to_owned()),
                Some(_) => panic!("a text was expected for {question}"),
            }
        }

        fn select(
            &mut self,
            question: &str,
            options: &[String],
            _default: usize,
        ) -> Result<usize, Stopped> {
            self.asked
                .push(Asked::Select(question.to_owned(), options.to_vec()));
            match self.next(question) {
                None => Err(Stopped),
                Some(Say::Pick(i)) => Ok(i),
                Some(_) => panic!("a pick was expected for {question}"),
            }
        }

        fn multi_select(
            &mut self,
            question: &str,
            options: &[String],
            on: &[bool],
        ) -> Result<Vec<usize>, Stopped> {
            self.asked.push(Asked::Many(
                question.to_owned(),
                options.to_vec(),
                on.to_vec(),
            ));
            match self.next(question) {
                None => Err(Stopped),
                Some(Say::Many(picked)) => Ok(picked.to_vec()),
                Some(_) => panic!("a multiple pick was expected for {question}"),
            }
        }

        fn confirm(&mut self, question: &str) -> Result<bool, Stopped> {
            self.asked.push(Asked::Confirm(question.to_owned()));
            match self.next(question) {
                None => Err(Stopped),
                Some(Say::Yes) => Ok(true),
                Some(Say::No) => Ok(false),
                Some(_) => panic!("a yes or no was expected for {question}"),
            }
        }
    }

    fn repository(default_branch: Option<&str>) -> Repository {
        Repository {
            id: "123456".to_owned(),
            owner_id: "7890".to_owned(),
            full_name: "octo-org/octo-repo".to_owned(),
            default_branch: default_branch.map(ToOwned::to_owned),
        }
    }

    fn made_rule() -> Rule {
        serde_json::from_value(json!({
            "id": ID, "userId": 42, "organizationId": "42", "label": null,
            "provider": "github_actions", "scopes": ["ai.messages"],
            "repositoryId": "123456", "repositoryOwnerId": "7890",
            "repositoryDisplay": "octo-org/octo-repo", "refs": ["refs/heads/main"],
            "workflowPaths": [WORKFLOW], "events": ["schedule", "workflow_dispatch"],
            "environment": null, "runnerEnvironment": "github_hosted",
            "credentialTtlSeconds": 900, "perRunCapTokens": 2_000_000,
            "monthlyCapTokens": 20_000_000, "status": "active",
            "createdAt": "2026-12-06T10:00:00.000Z", "updatedAt": "2026-12-06T10:00:00.000Z",
            "revokedAt": null, "lastExchangeAt": null
        }))
        .expect("a rule")
    }

    /// The rule a person was shown and said yes to.
    fn sent() -> NewRule {
        NewRule {
            scope: erpc_api::federation::Scope::AiMessages,
            label: None,
            repository_id: "123456".to_owned(),
            repository_owner_id: "7890".to_owned(),
            repository_display: "octo-org/octo-repo".to_owned(),
            refs: vec!["refs/heads/main".to_owned()],
            workflow_paths: vec![WORKFLOW.to_owned()],
            events: vec![Event::Schedule, Event::WorkflowDispatch],
            environment: None,
            runner_environment: Runner::GithubHosted,
            credential_ttl_seconds: 900,
            per_run_cap_tokens: Some(SUGGESTED_PER_RUN_CAP),
            monthly_cap_tokens: Some(SUGGESTED_MONTHLY_CAP),
            worker_app_name: None,
            worker_env_name: None,
        }
    }

    fn exchange(outcome: &str, reason: Option<&str>, git_ref: &str, event: &str) -> Value {
        json!({
            "id": "erpcfx_aaaaaaaaaaaaaaaaaaaaaaaaaa", "ruleId": ID, "userId": 42,
            "outcome": outcome, "reason": reason, "runId": "9001", "runAttempt": 1,
            "ref": git_ref, "eventName": event,
            "workflowRef": format!("octo-org/octo-repo/{WORKFLOW}@{git_ref}"),
            "createdAt": "2026-12-06T10:05:00.000Z"
        })
    }

    fn page(items: &[Value]) -> ExchangePage {
        serde_json::from_value(json!({ "items": items })).expect("a page")
    }

    /// Git, GitHub, the account and the clock, as the test says they are.
    struct Fake {
        top: Option<PathBuf>,
        remotes: Vec<(&'static str, &'static str)>,
        heads: Vec<(&'static str, &'static str)>,
        workflows: Vec<&'static str>,
        lookup: Result<Repository, LookupError>,
        /// What `create` answers, one per call; the rule made when none is left.
        creates: RefCell<VecDeque<Result<Rule, FederationError>>>,
        polls: RefCell<VecDeque<Result<ExchangePage, FederationError>>>,
        renew_fails: bool,
        looked: RefCell<Vec<String>>,
        created: RefCell<Vec<NewRule>>,
        polled: Cell<usize>,
        renewed: Cell<usize>,
        clock: Cell<core::time::Duration>,
        out: RefCell<Vec<String>>,
        log: Log,
    }

    fn fake() -> Fake {
        Fake {
            top: Some(PathBuf::from("/work/octo-repo")),
            remotes: vec![("origin", ORIGIN)],
            heads: Vec::new(),
            workflows: vec![WORKFLOW, ".github/workflows/ci.yml"],
            lookup: Ok(repository(Some("main"))),
            creates: RefCell::new(VecDeque::new()),
            polls: RefCell::new(VecDeque::new()),
            renew_fails: false,
            looked: RefCell::new(Vec::new()),
            created: RefCell::new(Vec::new()),
            polled: Cell::new(0),
            renewed: Cell::new(0),
            clock: Cell::new(core::time::Duration::ZERO),
            out: RefCell::new(Vec::new()),
            log: Log::default(),
        }
    }

    impl Fake {
        fn polls(self, polls: Vec<Result<ExchangePage, FederationError>>) -> Self {
            *self.polls.borrow_mut() = polls.into();
            self
        }

        /// Everything the command said, printed or noted, and what it
        /// returned, as one text.
        fn said(&self) -> String {
            let log = self.log.borrow().join("\n");
            let out = self.out.borrow().join("\n");
            format!("{log}\n{out}")
        }
    }

    #[allow(clippy::unused_async_trait_impl)] // the fake answers at once
    impl World for Fake {
        fn top_level(&self) -> Option<PathBuf> {
            self.top.clone()
        }

        fn remotes(&self, _top: &Path) -> Vec<Remote> {
            self.remotes
                .iter()
                .map(|(name, url)| Remote {
                    name: (*name).to_owned(),
                    url: SecretString::from((*url).to_owned()),
                })
                .collect()
        }

        fn remote_head(&self, _top: &Path, remote: &str) -> Option<String> {
            self.heads
                .iter()
                .find(|(name, _)| *name == remote)
                .map(|(_, head)| (*head).to_owned())
        }

        fn workflows(&self, _top: &Path) -> Vec<String> {
            self.workflows.iter().map(|w| (*w).to_owned()).collect()
        }

        async fn look_up(&self, owner: &str, repo: &str) -> Result<Repository, LookupError> {
            self.looked.borrow_mut().push(format!("{owner}/{repo}"));
            self.lookup.clone()
        }

        async fn create(&self, rule: &NewRule) -> Result<Rule, FederationError> {
            self.created.borrow_mut().push(rule.clone());
            self.creates
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Ok(made_rule()))
        }

        async fn exchanges(&self, _id: &str) -> Result<ExchangePage, FederationError> {
            self.polled.set(self.polled.get() + 1);
            self.polls
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Ok(ExchangePage::default()))
        }

        async fn renew_session(&self) -> Result<(), CliError> {
            self.renewed.set(self.renewed.get() + 1);
            if self.renew_fails {
                Err(CliError::new(Code::NotSignedIn, "the session has expired"))
            } else {
                Ok(())
            }
        }

        async fn sleep(&self, how_long: core::time::Duration) {
            self.clock.set(self.clock.get() + how_long);
        }

        fn elapsed(&self) -> core::time::Duration {
            self.clock.get()
        }

        fn out(&self, text: &str) {
            self.out.borrow_mut().push(text.to_owned());
        }

        fn note(&self, text: &str) {
            self.log.borrow_mut().push(text.to_owned());
        }
    }

    /// The answers of a person who takes every suggestion and says yes:
    /// the first workflow, the branch shown, the events preselected, both
    /// caps as suggested.
    const TAKES_THE_SUGGESTIONS: &[Say] = &[
        Say::Pick(0),
        Say::Text(""),
        Say::Many(&[0, 1]),
        Say::Text(""),
        Say::Text(""),
        Say::Yes,
    ];

    /// Runs `setup` with `flags` over `fake`, answered by `says`.
    async fn run(
        fake: &Fake,
        flags: &[&str],
        says: &[Say],
    ) -> (Result<Outcome, CliError>, Vec<Asked>) {
        let mut script = Script::new(says, &fake.log);
        let result = setup(fake, &mut script, plan(flags)).await;
        (result, script.asked)
    }

    fn done(result: Result<Outcome, CliError>) -> String {
        match result {
            Ok(Outcome::Done(text)) => text,
            other => panic!("not a success: {other:?}"),
        }
    }

    // The command line.

    #[test]
    fn a_setup_with_nobody_to_answer_is_refused_before_anything_is_read() {
        let flags = [
            "--repo",
            "octo-org/octo-repo",
            "--workflow",
            WORKFLOW,
            "--branch",
            "main",
            "--event",
            "push",
            "--per-run-cap",
            "1",
            "--monthly-cap",
            "2",
        ];
        for given in [&[][..], &flags[..]] {
            let e = refused(given, false, false);
            assert_eq!(e.code, Code::NeedsTerminal, "{given:?}");
            assert!(e.message.contains("no federation rule was created"), "{e}");
            let hint = e.shown_hint().expect("a hint");
            assert!(hint.contains("erpc federation create"), "{hint}");
            assert!(!hint.contains("--yes"), "{hint}");
        }
    }

    #[test]
    fn json_is_a_usage_error_pointing_to_create_whatever_else_is_wrong() {
        for has_terminal in [true, false] {
            let e = refused(&[], true, has_terminal);
            assert_eq!(e.code, Code::Usage, "{has_terminal}");
            let hint = e.shown_hint().expect("a hint");
            assert!(hint.contains("erpc federation create"), "{hint}");
        }
    }

    #[test]
    fn a_bad_value_is_a_usage_error_before_anything_is_read() {
        for flags in [
            &["--workflow", ".github/workflows/nested/a.yml"][..],
            &["--workflow", "a.yml"],
            &["--workflow", ".github/workflows/a.txt"],
            &["--workflow", ".github/workflows/a\u{1b}[2J.yml"],
            &["--workflow", ".github/workflows/-x.yml"],
            &["--branch", "ma\u{202e}in"],
            &["--branch", "refs/heads/ma\u{85}in"],
            &["--repo", "octo-org/.."],
            &["--repo", "octo-org"],
            &["--branch", "refs/tags/v1"],
            &["--branch", "a b"],
            &["--event", "push", "--event", "push"],
            &["--label", ""],
            &["--repository-id", "0123", "--repository-owner-id", "1"],
        ] {
            assert_eq!(
                prepare(args(flags), false, true).err().map(|e| e.code),
                Some(Code::Usage),
                "{flags:?}"
            );
        }
        // What the command line itself refuses.
        for flags in [
            &["--repository-id", "1"][..],
            &["--repository-owner-id", "1"],
            &["--per-run-cap", "0"],
            &["--monthly-cap", "9007199254740992"],
            &["--event", "pull_request"],
            &["--yes"],
        ] {
            let mut line = vec!["erpc", "federation", "setup"];
            line.extend_from_slice(flags);
            assert!(crate::Cli::try_parse_from(line).is_err(), "{flags:?}");
        }
    }

    #[test]
    fn the_plan_holds_what_the_command_line_gave() {
        let plan = plan(&[
            "--repo",
            "octo-org/octo-repo",
            "--repository-id",
            "123456",
            "--repository-owner-id",
            "7890",
            "--workflow",
            WORKFLOW,
            "--branch",
            "main",
            "--branch",
            "refs/heads/release",
            "--event",
            "push",
            "--per-run-cap",
            "300",
            "--monthly-cap",
            "4000",
            "--label",
            "agent",
            "--wait",
        ]);
        assert_eq!(
            plan,
            SetupPlan {
                repo: Some(("octo-org".to_owned(), "octo-repo".to_owned())),
                ids: Some(("123456".to_owned(), "7890".to_owned())),
                workflow: Some(WORKFLOW.to_owned()),
                refs: vec![
                    "refs/heads/main".to_owned(),
                    "refs/heads/release".to_owned()
                ],
                events: vec![Event::Push],
                per_run_cap: Some(300),
                monthly_cap: Some(4000),
                label: Some("agent".to_owned()),
                wait: true,
            }
        );
        let bare = super::prepare(args(&[]), false, true).expect("a plan");
        assert_eq!(bare.repo, None);
        assert!(bare.refs.is_empty() && bare.events.is_empty() && !bare.wait);
    }

    #[test]
    fn a_cap_is_whole_tokens_from_one_to_the_most_a_rule_takes() {
        for (typed, cap) in [
            ("2000000", Some(2_000_000)),
            (" 5 ", Some(5)),
            ("1", Some(1)),
            ("9007199254740991", Some(MAX_CAP_TOKENS)),
            ("0", None),
            ("9007199254740992", None),
            ("18446744073709551616", None),
            ("", None),
            ("1.5", None),
            ("1e6", None),
            ("-1", None),
            ("+5", None),
            ("2,000,000", None),
            ("lots", None),
        ] {
            assert_eq!(parse_cap(typed).ok(), cap, "{typed:?}");
        }
    }

    // The questions.

    #[tokio::test]
    async fn a_guided_setup_asks_what_is_not_given_and_makes_the_rule_it_showed() {
        let fake = fake();
        let (result, asked) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let text = done(result);
        assert!(text.contains(ID), "{text}");
        let default_of = |i: usize| match &asked[i] {
            Asked::Input(_, default) => default.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(asked.len(), 6, "{asked:?}");
        assert!(
            matches!(&asked[0], Asked::Select(_, options)
                if options == &[WORKFLOW.to_owned(), ".github/workflows/ci.yml".to_owned()]),
            "{:?}",
            asked[0]
        );
        assert_eq!(default_of(1).as_deref(), Some("main"), "the default branch");
        assert!(
            matches!(&asked[2], Asked::Many(_, options, on)
                if options == &["schedule", "workflow_dispatch", "push"] && on == &[true, true, false]),
            "{:?}",
            asked[2]
        );
        assert_eq!(default_of(3).as_deref(), Some("2000000"));
        assert_eq!(default_of(4).as_deref(), Some("20000000"));
        assert!(matches!(&asked[5], Asked::Confirm(_)));
        // The rule made is the rule shown: one create, with what was asked.
        let created = fake.created.borrow();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0], sent());
        // It was shown in full before the last question.
        let said = fake.log.borrow();
        let summary = said
            .iter()
            .position(|l| l.contains("Create a federation rule"))
            .expect("the summary was shown");
        let ask = said
            .iter()
            .position(|l| l.starts_with("ASK") && l.contains("Create"))
            .expect("the question was asked");
        assert!(summary < ask, "{said:?}");
        assert!(
            said[summary].contains("2,000,000 tokens")
                && said[summary].contains("octo-org/octo-repo"),
            "{}",
            said[summary]
        );
        assert!(said.iter().any(|l| l.contains("erpc federation create")));
        // The remote's credential is in nothing it said.
        assert!(!fake.said().contains("sekrit"), "{}", fake.said());
        assert!(!text.contains("sekrit"));
    }

    #[tokio::test]
    async fn a_no_or_an_end_of_input_anywhere_makes_nothing() {
        // No at the last question.
        let fake = fake();
        let mut says = TAKES_THE_SUGGESTIONS.to_vec();
        says[5] = Say::No;
        let (result, _) = run(&fake, &[], &says).await;
        let e = result.expect_err("said no");
        assert_eq!(e.code, Code::Declined);
        assert!(e.message.contains("no federation rule was created"), "{e}");
        assert!(fake.created.borrow().is_empty());
        // The input ends at each question in turn, the two caps included.
        for answered in 0..TAKES_THE_SUGGESTIONS.len() {
            let fake = self::fake();
            let (result, asked) = run(&fake, &[], &TAKES_THE_SUGGESTIONS[..answered]).await;
            let e = result.expect_err("the input ended");
            assert_eq!(e.code, Code::Declined, "after {answered} answers");
            assert_eq!(
                asked.len(),
                answered + 1,
                "it stopped at the question that got none"
            );
            assert!(fake.created.borrow().is_empty(), "after {answered} answers");
        }
        // An explicit end of input is the same as no more answers.
        let fake = self::fake();
        let mut says = TAKES_THE_SUGGESTIONS.to_vec();
        says[4] = Say::Eof;
        let (result, _) = run(&fake, &[], &says).await;
        assert_eq!(result.expect_err("eof").code, Code::Declined);
        assert!(fake.created.borrow().is_empty());
    }

    #[tokio::test]
    async fn the_rule_sent_has_the_caps_the_person_answered() {
        struct Case {
            name: &'static str,
            flags: &'static [&'static str],
            says: &'static [Say],
            caps: (u64, u64),
            cap_questions: usize,
        }
        let cases = [
            Case {
                name: "both suggestions accepted",
                flags: &[],
                says: &[Say::Text(""), Say::Text("")],
                caps: (SUGGESTED_PER_RUN_CAP, SUGGESTED_MONTHLY_CAP),
                cap_questions: 2,
            },
            Case {
                name: "both typed",
                flags: &[],
                says: &[Say::Text("500000"), Say::Text("7000000")],
                caps: (500_000, 7_000_000),
                cap_questions: 2,
            },
            Case {
                name: "a bad answer is asked again",
                flags: &[],
                says: &[
                    Say::Text("0"),
                    Say::Text("1e6"),
                    Say::Text("2500"),
                    Say::Text("lots"),
                    Say::Text("9007199254740992"),
                    Say::Text(""),
                ],
                caps: (2500, SUGGESTED_MONTHLY_CAP),
                cap_questions: 6,
            },
            Case {
                name: "a flag is not asked",
                flags: &["--per-run-cap", "300"],
                says: &[Say::Text("9000")],
                caps: (300, 9000),
                cap_questions: 1,
            },
            Case {
                name: "both flags",
                flags: &["--per-run-cap", "300", "--monthly-cap", "4000"],
                says: &[],
                caps: (300, 4000),
                cap_questions: 0,
            },
        ];
        for case in cases {
            let fake = fake();
            let mut says = vec![Say::Pick(0), Say::Text(""), Say::Many(&[0, 1])];
            says.extend_from_slice(case.says);
            says.push(Say::Yes);
            let (result, asked) = run(&fake, case.flags, &says).await;
            result.unwrap_or_else(|e| panic!("{}: {e}", case.name));
            let created = fake.created.borrow();
            assert_eq!(created.len(), 1, "{}", case.name);
            assert_eq!(
                (created[0].per_run_cap_tokens, created[0].monthly_cap_tokens),
                (Some(case.caps.0), Some(case.caps.1)),
                "{}",
                case.name
            );
            let asked_caps = asked
                .iter()
                .filter(|a| matches!(a, Asked::Input(q, _) if q.contains("cap")))
                .count();
            assert_eq!(asked_caps, case.cap_questions, "{}", case.name);
        }
    }

    #[tokio::test]
    async fn each_cap_is_said_to_be_a_spending_ceiling_with_its_suggestion() {
        let fake = fake();
        let (result, asked) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        result.expect("made");
        for (i, suggested) in [(3, "2000000"), (4, "20000000")] {
            let Asked::Input(question, default) = &asked[i] else {
                panic!("{:?}", asked[i]);
            };
            assert!(question.to_lowercase().contains("ceiling"), "{question}");
            assert_eq!(default.as_deref(), Some(suggested));
        }
    }

    #[tokio::test]
    async fn a_command_line_that_gives_everything_asks_only_the_last_question() {
        let mut fake = fake();
        fake.top = None;
        fake.remotes.clear();
        let flags = [
            "--repo",
            "octo-org/octo-repo",
            "--repository-id",
            "123456",
            "--repository-owner-id",
            "7890",
            "--workflow",
            WORKFLOW,
            "--branch",
            "main",
            "--branch",
            "release",
            "--event",
            "push",
            "--per-run-cap",
            "100",
            "--monthly-cap",
            "1000",
            "--label",
            "agent",
        ];
        let (result, asked) = run(&fake, &flags, &[Say::Yes]).await;
        result.expect("made");
        assert!(matches!(asked.as_slice(), [Asked::Confirm(_)]), "{asked:?}");
        assert!(fake.looked.borrow().is_empty(), "the ids were given");
        let created = fake.created.borrow();
        assert_eq!(created[0].refs, ["refs/heads/main", "refs/heads/release"]);
        assert_eq!(created[0].events, [Event::Push]);
        assert_eq!(created[0].label.as_deref(), Some("agent"));
        assert_eq!(created[0].repository_id, "123456");
        let said = fake.said();
        assert!(said.contains("as given"), "{said}");
    }

    #[tokio::test]
    async fn a_repo_that_is_named_is_the_one_looked_up() {
        let fake = fake();
        let mut says = TAKES_THE_SUGGESTIONS[1..].to_vec();
        says[0] = Say::Text("main");
        let flags = ["--repo", "other-org/other-repo", "--workflow", WORKFLOW];
        let (result, _) = run(&fake, &flags, &says).await;
        result.expect("made");
        assert_eq!(*fake.looked.borrow(), ["other-org/other-repo"]);
    }

    #[tokio::test]
    async fn a_private_repository_has_its_ids_pasted_and_checked() {
        let mut fake = fake();
        fake.lookup = Err(LookupError::NotFound("octo-org/octo-repo".to_owned()));
        let says = [
            Say::Text("not-a-number"),
            Say::Text("0123"),
            Say::Text("123456"),
            Say::Text("7890"),
            Say::Pick(0),
            Say::Text("main"),
            Say::Many(&[0, 1]),
            Say::Text(""),
            Say::Text(""),
            Say::Yes,
        ];
        let (result, asked) = run(&fake, &[], &says).await;
        result.expect("made");
        let created = fake.created.borrow();
        assert_eq!(created[0].repository_id, "123456");
        assert_eq!(created[0].repository_owner_id, "7890");
        let said = fake.said();
        assert!(
            said.contains("gh api repos/octo-org/octo-repo --jq '.id, .owner.id, .default_branch'"),
            "{said}"
        );
        assert!(said.contains("is not a GitHub id"), "{said}");
        assert!(said.contains("as given"), "{said}");
        // Two bad answers were asked again, the id and then the owner's.
        let ids = asked
            .iter()
            .filter(|a| matches!(a, Asked::Input(q, None) if q.to_lowercase().contains(" id")))
            .count();
        assert_eq!(ids, 4, "{asked:?}");
    }

    #[tokio::test]
    async fn another_failed_lookup_stops_before_any_question() {
        let mut fake = fake();
        fake.lookup = Err(LookupError::Refused {
            name: "octo-org/octo-repo".to_owned(),
            status: 403,
        });
        let (result, asked) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let e = result.expect_err("refused");
        assert_eq!(e.code, Code::Failed);
        assert!(
            e.shown_hint()
                .is_some_and(|h| h.contains("--repository-id")),
            "{e}"
        );
        assert!(asked.is_empty() && fake.created.borrow().is_empty());
    }

    #[tokio::test]
    async fn the_default_branch_comes_from_the_lookup_then_the_remote_then_nothing() {
        for (name, lookup, heads, expected) in [
            (
                "the lookup",
                Some("trunk"),
                vec![("origin", "dev")],
                Some("trunk"),
            ),
            ("the remote", None, vec![("origin", "dev")], Some("dev")),
            ("nothing", None, vec![], None),
        ] {
            let mut fake = fake();
            fake.lookup = Ok(repository(lookup));
            fake.heads = heads;
            let mut says = TAKES_THE_SUGGESTIONS.to_vec();
            says[1] = Say::Text("main");
            let (result, asked) = run(&fake, &[], &says).await;
            result.expect("made");
            let Asked::Input(_, default) = &asked[1] else {
                panic!("{:?}", asked[1]);
            };
            assert_eq!(default.as_deref(), expected, "{name}");
        }
    }

    #[tokio::test]
    async fn a_remote_that_is_not_github_or_names_none_stops_without_showing_it() {
        let mut fake = fake();
        let elsewhere = ["https", "://sekrit-user:sekrit-pass@gitlab.com/o/r.git"].concat();
        fake.remotes = vec![("origin", Box::leak(elsewhere.into_boxed_str()))];
        let (result, asked) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let e = result.expect_err("not github");
        let shown = format!("{e:?} {}", e.shown_hint().unwrap_or_default());
        assert!(
            shown.contains("origin") && shown.contains("github.com"),
            "{shown}"
        );
        for secret in ["sekrit", "gitlab"] {
            assert!(!shown.contains(secret), "{shown}");
            assert!(!fake.said().contains(secret));
        }
        assert!(asked.is_empty());
        // Not in a repository at all.
        let mut fake = self::fake();
        fake.top = None;
        let (result, _) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let e = result.expect_err("no repository");
        assert!(e.shown_hint().is_some_and(|h| h.contains("--repo")), "{e}");
    }

    #[tokio::test]
    async fn without_origin_two_github_remotes_are_chosen_between() {
        let mut fake = fake();
        fake.remotes = vec![
            ("fork", "git@github.com:me/octo-repo.git"),
            ("upstream", "git@github.com:octo-org/octo-repo.git"),
        ];
        let mut says = vec![Say::Pick(1)];
        says.extend_from_slice(TAKES_THE_SUGGESTIONS);
        let (result, asked) = run(&fake, &[], &says).await;
        result.expect("made");
        let Asked::Select(_, options) = &asked[0] else {
            panic!("{:?}", asked[0]);
        };
        assert!(options[0].contains("fork") && options[0].contains("me/octo-repo"));
        assert!(options[1].contains("upstream") && options[1].contains("octo-org/octo-repo"));
        assert_eq!(*fake.looked.borrow(), ["octo-org/octo-repo"]);
    }

    #[tokio::test]
    async fn no_workflow_file_stops_and_says_to_add_one_first() {
        let mut fake = fake();
        fake.workflows.clear();
        let (result, asked) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let e = result.expect_err("no workflow");
        assert_eq!(e.code, Code::Failed);
        assert!(e.message.contains(".github/workflows"), "{e}");
        assert!(e.message.contains("add"), "{e}");
        assert!(asked.is_empty() && fake.created.borrow().is_empty());
        // With the file named, none is needed.
        let (result, _) = run(
            &fake,
            &["--workflow", WORKFLOW],
            &TAKES_THE_SUGGESTIONS[1..],
        )
        .await;
        result.expect("made");
    }

    #[tokio::test]
    async fn at_least_one_event_is_asked_for_again() {
        let fake = fake();
        let says = [
            Say::Pick(0),
            Say::Text(""),
            Say::Many(&[]),
            Say::Many(&[2]),
            Say::Text(""),
            Say::Text(""),
            Say::Yes,
        ];
        let (result, _) = run(&fake, &[], &says).await;
        result.expect("made");
        assert_eq!(fake.created.borrow()[0].events, [Event::Push]);
    }

    #[tokio::test]
    async fn an_account_refusal_is_told_as_create_tells_it() {
        let mut fake = fake();
        fake.creates = RefCell::new(VecDeque::from([Err(FederationError::RuleLimitReached)]));
        let (result, _) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let e = result.expect_err("refused");
        assert!(e.message.ends_with("no federation rule was created"), "{e}");
        assert!(fake.out.borrow().is_empty());
    }

    #[tokio::test]
    async fn a_session_the_account_refuses_at_create_is_read_again_once_and_makes_one_rule() {
        let unauthorized = || Err(FederationError::Api(erpc_api::ApiError::Unauthorized));
        // Read again, and the second try makes the rule: one rule, not two.
        let fake = fake();
        *fake.creates.borrow_mut() = VecDeque::from([unauthorized(), Ok(made_rule())]);
        let (result, _) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        done(result);
        assert_eq!(fake.renewed.get(), 1);
        assert_eq!(fake.created.borrow().len(), 2);
        // Refused again: it ends as it does now, and renews once.
        let fake = self::fake();
        *fake.creates.borrow_mut() =
            VecDeque::from([unauthorized(), unauthorized(), Ok(made_rule())]);
        let (result, _) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let e = result.expect_err("refused twice");
        assert_eq!(e.code, Code::NotSignedIn);
        assert!(e.message.ends_with("no federation rule was created"), "{e}");
        assert_eq!(fake.renewed.get(), 1);
        assert_eq!(fake.created.borrow().len(), 2);
        // The session cannot be read: nothing is made.
        let mut fake = self::fake();
        fake.renew_fails = true;
        *fake.creates.borrow_mut() = VecDeque::from([unauthorized(), Ok(made_rule())]);
        let (result, _) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let e = result.expect_err("no session");
        assert_eq!(e.code, Code::NotSignedIn);
        assert_eq!(fake.created.borrow().len(), 1);
        // A refusal that is not the session's is not tried again.
        let fake = self::fake();
        *fake.creates.borrow_mut() = VecDeque::from([Err(FederationError::RuleLimitReached)]);
        let (result, _) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        result.expect_err("refused");
        assert_eq!((fake.renewed.get(), fake.created.borrow().len()), (0, 1));
    }

    #[tokio::test]
    async fn a_repo_that_no_remote_names_does_not_list_this_checkouts_workflows() {
        let fake = fake();
        let (result, asked) = run(
            &fake,
            &["--repo", "other-org/other-repo"],
            TAKES_THE_SUGGESTIONS,
        )
        .await;
        let e = result.expect_err("no workflow to choose from");
        assert!(
            e.shown_hint().is_some_and(|h| h.contains("--workflow")),
            "{e}"
        );
        assert!(!fake.said().contains("agent.yml"), "{}", fake.said());
        assert!(
            asked.is_empty() && fake.created.borrow().is_empty(),
            "{asked:?}"
        );
        // A remote that names it is the checkout of that repository.
        let (result, asked) = run(
            &fake,
            &["--repo", "Octo-Org/octo-repo"],
            TAKES_THE_SUGGESTIONS,
        )
        .await;
        result.expect("made");
        assert!(matches!(&asked[0], Asked::Select(..)), "{asked:?}");
    }

    #[tokio::test]
    async fn a_branch_with_a_control_character_is_asked_again() {
        let fake = fake();
        let mut says = TAKES_THE_SUGGESTIONS.to_vec();
        says[1] = Say::Text("ma\u{202e}in");
        says.insert(2, Say::Text("main"));
        let (result, asked) = run(&fake, &[], &says).await;
        result.expect("made");
        assert_eq!(fake.created.borrow()[0].refs, ["refs/heads/main"]);
        assert_eq!(
            asked
                .iter()
                .filter(|a| matches!(a, Asked::Input(q, _) if q.starts_with("Branch")))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn a_workflow_file_that_starts_with_a_dash_is_not_taken_from_the_list() {
        let mut fake = fake();
        fake.workflows = vec![".github/workflows/-x.yml"];
        let (result, _) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let e = result.expect_err("a flag, not a file");
        assert_eq!(e.code, Code::Usage);
        assert!(fake.created.borrow().is_empty());
    }

    // What it prints.

    /// The step to add is the pinned one: the commit is read first, and no line
    /// names the Action at the movable tag unless a `#` comes before it.
    fn assert_the_pinned_step_is_the_only_one(text: &str, version: &str) {
        let movable = format!("federation@v{version}");
        for line in text.lines() {
            if let Some(at) = line.find(&movable) {
                assert!(line[..at].contains('#'), "{line}\n{text}");
            }
        }
        let read = text
            .find(&format!(
                "gh api repos/elsoul/erpc-cli/commits/v{version} --jq .sha"
            ))
            .unwrap_or_else(|| panic!("the command that reads the commit\n{text}"));
        let step = text
            .find(&format!(
                "uses: elsoul/erpc-cli/.github/actions/federation@<the sha from step 2> # v{version}"
            ))
            .unwrap_or_else(|| panic!("the pinned step\n{text}"));
        assert!(
            read < step,
            "the commit is read before the step names it\n{text}"
        );
    }

    #[test]
    fn the_recipe_names_the_variables_the_permissions_and_the_action() {
        let text = recipe(&sent(), &made_rule(), "1.2.3").expect("a recipe");
        for line in [
            "gh variable set ERPC_FEDERATION_RULE_ID --repo octo-org/octo-repo --body erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa",
            "gh variable set ERPC_ACCOUNT_ID --repo octo-org/octo-repo --body 42",
            "gh api repos/elsoul/erpc-cli/commits/v1.2.3 --jq .sha",
            "uses: elsoul/erpc-cli/.github/actions/federation@<the sha from step 2> # v1.2.3",
            "rule-id: ${{ vars.ERPC_FEDERATION_RULE_ID }}",
            "account-id: ${{ vars.ERPC_ACCOUNT_ID }}",
            "contents: read",
            "id-token: write",
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_AUTH_TOKEN",
            "ERPC_AI_TOKEN",
            "Neither is a secret",
            WORKFLOW,
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        assert_the_pinned_step_is_the_only_one(&text, "1.2.3");
        // No URL: the Action holds them.
        assert!(!text.contains("http"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
    }

    /// The Action writes `ANTHROPIC_BASE_URL` for every later step, so a key a
    /// later client holds goes to ERPC AI whatever it is called or however it
    /// reaches the client. The Action stops on one variable only.
    #[test]
    fn the_recipe_says_no_anthropic_api_key_belongs_in_that_job_however_it_is_passed() {
        let text = recipe(&sent(), &made_rule(), "1.2.3").expect("a recipe");
        for part in [
            "Do not use an Anthropic API key in that job, however it is passed",
            "in the environment, under another variable name, or in code",
            "every later step's default base URL is ERPC AI",
            "stops only when ANTHROPIC_API_KEY is set in its own environment",
        ] {
            assert!(text.contains(part), "{part}\n{text}");
        }
        assert!(
            !text.contains("Do not set ANTHROPIC_API_KEY"),
            "the name alone is the narrow wording\n{text}"
        );
    }

    #[test]
    fn the_recipe_pins_the_action_to_the_commit_of_this_binarys_tag() {
        let version = erpc_core::version::VersionInfo::current().version;
        let text = recipe(&sent(), &made_rule(), version).expect("a recipe");
        for line in [
            format!("gh api repos/elsoul/erpc-cli/commits/v{version} --jq .sha"),
            format!(
                "elsoul/erpc-cli/.github/actions/federation@<the sha from step 2> # v{version}"
            ),
        ] {
            assert!(text.contains(&line), "{line}\n{text}");
        }
        assert_the_pinned_step_is_the_only_one(&text, version);
    }

    #[test]
    fn an_account_id_is_what_the_account_and_the_action_take() {
        for id in ["1", "42", "2147483647", "1000000000", "9999999"] {
            assert!(is_account_id(id), "{id}");
        }
        // Past the largest, a leading zero, zero, eleven digits, and not digits.
        for id in [
            "2147483648",
            "9999999999",
            "0",
            "01",
            "00042",
            "12345678901",
            "",
            "+42",
            "-42",
            "4 2",
            "٤٢",
        ] {
            assert!(!is_account_id(id), "{id}");
        }
    }

    #[tokio::test]
    async fn the_recipe_printed_is_the_one_for_this_version() {
        let fake = fake();
        let (result, _) = run(&fake, &[], TAKES_THE_SUGGESTIONS).await;
        let text = done(result);
        let version = erpc_core::version::VersionInfo::current().version;
        assert_the_pinned_step_is_the_only_one(&text, version);
        assert!(
            fake.out.borrow().is_empty(),
            "the result is the command's output"
        );
    }

    #[test]
    fn what_the_account_answers_is_not_put_in_a_command_unless_it_is_what_it_should_be() {
        // An answer is named by its place in this list, never by its text.
        for (n, answer) in [
            "42; rm -rf ~",
            "$(id)",
            "",
            "4 2",
            "0x2a",
            "٤٢",
            "2147483648",
            "0",
            "01",
            "12345678901",
        ]
        .into_iter()
        .enumerate()
        {
            let mut made = made_rule();
            made.organization_id = answer.to_owned();
            // Not `expect_err`: a recipe that was made would be printed, answer and all.
            let Err(e) = recipe(&sent(), &made, "1.2.3") else {
                panic!("answer {n} is put in a command");
            };
            assert_eq!(e.code, Code::Failed, "answer {n}");
            assert!(
                e.message.contains(ID) && e.message.contains("was created"),
                "the error for answer {n} names the rule and says it was created"
            );
            assert!(
                !e.message.contains(answer) || answer.is_empty(),
                "the error for answer {n} repeats the answer"
            );
        }
        let mut made = made_rule();
        made.id = "erpcfr_x; echo".to_owned();
        let e = recipe(&sent(), &made, "1.2.3").expect_err("a rule id of another shape");
        assert!(!e.message.contains("echo"), "{e}");
    }

    // Waiting.

    fn issued() -> ExchangePage {
        page(&[exchange(
            "issued",
            None,
            "refs/heads/main",
            "workflow_dispatch",
        )])
    }

    #[tokio::test]
    async fn an_issued_first_exchange_is_reported_as_working() {
        let fake = fake().polls(vec![
            Ok(ExchangePage::default()),
            Ok(ExchangePage::default()),
            Ok(issued()),
        ]);
        let text = done(wait(&fake, &sent(), &made_rule()).await);
        for what in ["worked", "9001", "refs/heads/main", "workflow_dispatch"] {
            assert!(text.contains(what), "{what}\n{text}");
        }
        assert_eq!(fake.polled.get(), 3);
        assert_eq!(fake.clock.get(), POLL_EVERY * 2);
    }

    #[tokio::test]
    async fn a_refused_first_exchange_gives_its_reason_what_the_run_had_and_what_the_rule_allows() {
        let refused = Ok(page(&[exchange(
            "refused",
            Some("ref_mismatch"),
            "refs/heads/dev",
            "push",
        )]));
        let fake = fake().polls(vec![refused]);
        let e = wait(&fake, &sent(), &made_rule())
            .await
            .expect_err("refused");
        assert_eq!(e.code, Code::Failed);
        for what in [
            ID,
            "ref_mismatch",
            // What the run had.
            "refs/heads/dev",
            "push",
            &format!("octo-org/octo-repo/{WORKFLOW}@refs/heads/dev"),
            // What the rule allows.
            "refs/heads/main",
            "schedule",
            "workflow_dispatch",
            WORKFLOW,
        ] {
            assert!(e.message.contains(what), "{what}\n{}", e.message);
        }
        let hint = e.shown_hint().expect("a hint");
        assert!(
            hint.contains(&format!("erpc federation events {ID}")),
            "{hint}"
        );
    }

    #[tokio::test]
    async fn the_newest_exchange_on_the_page_decides() {
        let newest_issued = Ok(page(&[
            exchange("issued", None, "refs/heads/main", "schedule"),
            exchange("refused", Some("ref_mismatch"), "refs/heads/dev", "push"),
        ]));
        let fake = fake().polls(vec![newest_issued]);
        done(wait(&fake, &sent(), &made_rule()).await);
        let newest_refused = Ok(page(&[
            exchange("refused", Some("ref_mismatch"), "refs/heads/dev", "push"),
            exchange("issued", None, "refs/heads/main", "schedule"),
        ]));
        let fake = self::fake().polls(vec![newest_refused]);
        assert!(wait(&fake, &sent(), &made_rule()).await.is_err());
    }

    #[tokio::test]
    async fn nothing_by_the_bound_ends_the_wait_and_says_where_a_refusal_shows() {
        let fake = fake();
        let e = wait(&fake, &sent(), &made_rule())
            .await
            .expect_err("timed out");
        assert_eq!(e.code, Code::Failed);
        // The bound, and not a poll past it.
        assert_eq!(fake.clock.get(), WAIT_LIMIT);
        let polls =
            usize::try_from(WAIT_LIMIT.as_secs() / POLL_EVERY.as_secs()).expect("small") + 1;
        assert_eq!(fake.polled.get(), polls);
        for what in [
            ID,
            "20 minutes",
            "id-token: write",
            "log",
            "is not recorded",
        ] {
            assert!(e.message.contains(what), "{what}\n{}", e.message);
        }
        let hint = e.shown_hint().expect("a hint");
        assert!(
            hint.contains(&format!("erpc federation events {ID}")),
            "{hint}"
        );
        // It said it was still waiting, once for each minute but the last.
        let reports = fake
            .log
            .borrow()
            .iter()
            .filter(|l| l.contains("Still waiting"))
            .count();
        assert_eq!(
            reports as u64,
            WAIT_LIMIT.as_secs() / REPORT_EVERY.as_secs() - 1
        );
    }

    #[tokio::test]
    async fn a_session_the_account_refuses_is_read_again_once() {
        let unauthorized = || Err(FederationError::Api(erpc_api::ApiError::Unauthorized));
        // Read again, and then it works.
        let fake = fake().polls(vec![unauthorized(), Ok(issued())]);
        done(wait(&fake, &sent(), &made_rule()).await);
        assert_eq!(fake.renewed.get(), 1);
        assert_eq!(
            fake.clock.get(),
            core::time::Duration::ZERO,
            "asked again at once"
        );
        // Refused again: the wait ends, and says the rule is there.
        let fake = self::fake().polls(vec![unauthorized(), unauthorized(), Ok(issued())]);
        let e = wait(&fake, &sent(), &made_rule())
            .await
            .expect_err("refused twice");
        assert_eq!(e.code, Code::NotSignedIn);
        assert!(
            e.message.contains(ID) && e.message.contains("was created"),
            "{e}"
        );
        assert_eq!(fake.renewed.get(), 1);
        assert_eq!(fake.polled.get(), 2);
        // The session cannot be read: that ends it too.
        let mut fake = self::fake().polls(vec![unauthorized()]);
        fake.renew_fails = true;
        let e = wait(&fake, &sent(), &made_rule())
            .await
            .expect_err("no session");
        assert_eq!(e.code, Code::NotSignedIn);
        assert!(e.message.contains(ID), "{e}");
    }

    #[tokio::test]
    async fn a_trouble_that_may_pass_is_asked_again_and_a_refusal_ends_the_wait() {
        let hiccups = vec![
            Err(FederationError::Unavailable),
            Err(FederationError::Refused {
                status: 502,
                code: None,
                message: None,
            }),
            Err(FederationError::Api(erpc_api::ApiError::Http(
                erpc_auth::HttpError::Transport {
                    host: "user-api.erpc.global",
                    reason: "connection reset".to_owned(),
                },
            ))),
            Ok(issued()),
        ];
        let fake = fake().polls(hiccups);
        done(wait(&fake, &sent(), &made_rule()).await);
        assert_eq!(fake.polled.get(), 4);
        // The account saying no is not a hiccup.
        let fake = self::fake().polls(vec![Err(FederationError::RuleNotFound), Ok(issued())]);
        let e = wait(&fake, &sent(), &made_rule())
            .await
            .expect_err("no rule");
        assert_eq!(fake.polled.get(), 1);
        assert!(
            e.message.contains(ID) && e.message.contains("was created"),
            "{e}"
        );
        // Too many requests passes: it is asked again, and the wait goes on.
        for refusal in [
            FederationError::Refused {
                status: 429,
                code: Some("rate_limited".to_owned()),
                message: None,
            },
            FederationError::Api(erpc_api::ApiError::Status(429)),
        ] {
            let fake = self::fake().polls(vec![Err(refusal), Ok(issued())]);
            done(wait(&fake, &sent(), &made_rule()).await);
            assert_eq!(fake.polled.get(), 2);
        }
        // Trouble to the end: the last trouble is said with the timeout.
        let fake = self::fake().polls(
            (0..200)
                .map(|_| Err(FederationError::Unavailable))
                .collect(),
        );
        let e = wait(&fake, &sent(), &made_rule())
            .await
            .expect_err("timed out");
        assert!(e.message.contains("temporarily unavailable"), "{e}");
    }

    #[tokio::test]
    async fn waiting_says_how_to_start_a_run_and_that_ctrl_c_leaves_the_rule() {
        let fake = fake().polls(vec![Ok(issued())]);
        done(wait(&fake, &sent(), &made_rule()).await);
        let said = fake.said();
        assert!(
            said.contains("gh workflow run agent.yml --repo octo-org/octo-repo --ref main"),
            "{said}"
        );
        assert!(said.contains("Ctrl-C"), "{said}");
        // A rule that does not allow a run by hand does not say to start one.
        let mut rule = sent();
        rule.events = vec![Event::Push];
        let fake = self::fake().polls(vec![Ok(issued())]);
        done(wait(&fake, &rule, &made_rule()).await);
        assert!(!fake.said().contains("gh workflow run"), "{}", fake.said());
        // A name that is not plain is quoted for the shell.
        let mut rule = sent();
        rule.workflow_paths = vec![".github/workflows/a b;c.yml".to_owned()];
        rule.refs = vec!["refs/heads/x;y".to_owned()];
        let fake = self::fake().polls(vec![Ok(issued())]);
        done(wait(&fake, &rule, &made_rule()).await);
        assert!(
            fake.said()
                .contains("gh workflow run 'a b;c.yml' --repo octo-org/octo-repo --ref 'x;y'"),
            "{}",
            fake.said()
        );
    }

    #[tokio::test]
    async fn with_wait_the_recipe_is_printed_first_and_the_result_is_how_the_wait_ended() {
        let fake = fake().polls(vec![Ok(issued())]);
        let (result, _) = run(&fake, &["--wait"], TAKES_THE_SUGGESTIONS).await;
        let text = done(result);
        assert!(
            text.contains("worked") && !text.contains("gh variable set"),
            "{text}"
        );
        {
            let out = fake.out.borrow();
            assert_eq!(out.len(), 1);
            assert!(
                out[0].contains("gh variable set") && out[0].contains(ID),
                "{}",
                out[0]
            );
        }
        // Refused: the recipe was printed, and the command fails.
        let refused = Ok(page(&[exchange(
            "refused",
            Some("event_mismatch"),
            "refs/heads/main",
            "push",
        )]));
        let fake = self::fake().polls(vec![refused]);
        let (result, _) = run(&fake, &["--wait"], TAKES_THE_SUGGESTIONS).await;
        assert!(result.is_err());
        assert_eq!(fake.out.borrow().len(), 1);
    }

    /// The variable the confirmation's child acts on.
    #[cfg(target_os = "linux")]
    const CONFIRM_CHILD: &str = "ERPC_TEST_CONFIRM_CHILD";

    /// What the confirmation's child prints before its answer.
    #[cfg(target_os = "linux")]
    const CONFIRM_SAYS: &str = "ERPC_TEST_CONFIRM_SAYS=";

    /// The child's side: asks the confirmation `setup` asks at a terminal,
    /// on the terminal it was started with, and prints the answer. Without
    /// the variable it does nothing, which is how it runs among the other
    /// tests.
    #[test]
    #[cfg(target_os = "linux")]
    fn confirm_child() {
        if std::env::var_os(CONFIRM_CHILD).is_none() {
            return;
        }
        let said = match super::Terminal.confirm("Create this rule?") {
            Ok(true) => "yes",
            Ok(false) => "no",
            Err(Stopped) => "stopped",
        };
        println!("{CONFIRM_SAYS}{said}");
    }

    /// What the confirmation answers when `typed` is typed at it: this test
    /// binary run again, as `confirm_child`, with a pseudoterminal of the
    /// test's own on its standard input and error, where the terminal
    /// library reads its keys and draws.
    #[cfg(target_os = "linux")]
    fn answer_to(typed: &[u8]) -> String {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let (mut keyboard, terminal) = crate::cli::echo::tests::terminal();
        let handle = || Stdio::from(terminal.try_clone().expect("a handle on the terminal"));
        let mut child = Command::new(std::env::current_exe().expect("this test binary"))
            .args([
                "--exact",
                "federation::setup::tests::confirm_child",
                "--nocapture",
            ])
            .env(CONFIRM_CHILD, "1")
            .stdin(handle())
            .stderr(handle())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the child");
        let (send, lines) = std::sync::mpsc::channel();
        let stdout = child.stdout.take().expect("stdout");
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        keyboard.write_all(typed).expect("typed");
        // Bounded, so a prompt that never takes the keys fails the test.
        let until = Instant::now() + Duration::from_secs(20);
        let mut said = None;
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            let Ok(line) = lines.recv_timeout(left) else {
                break;
            };
            // libtest's own `test <name> ... ` is on the line, ahead of it.
            if let Some((_, answer)) = line.split_once(CONFIRM_SAYS) {
                said = Some(answer.to_owned());
                break;
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        said.expect("the confirmation answered within twenty seconds")
    }

    /// The question that spends money is asked at a terminal. Enter alone
    /// says No, so a person who presses it creates nothing (`setup` turns
    /// that No into `Declined`: `a_no_or_an_end_of_input_anywhere_makes_nothing`),
    /// and a `y` is not an answer until Enter comes after it.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_confirmation_at_a_terminal_says_no_to_enter_and_waits_for_it() {
        assert_eq!(answer_to(b"\r"), "no");
        // The control: the child does read what is typed.
        assert_eq!(answer_to(b"y\r"), "yes");
        // Not taken at the `y`: the `n` after it and Enter decide.
        assert_eq!(answer_to(b"yn\r"), "no");
    }
}
