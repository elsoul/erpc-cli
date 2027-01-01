// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Chosen, CliError, Code, EVENT_CHOICES, Event, LookupError, Picked, Prompter, RemoteError,
    SetupPlan, Stopped, World, api, clean, github_repo, lookup_failed, parse_cap, pick_remote,
    unanswered, workflow_name_refusal,
};

pub(super) fn remote_refused(e: RemoteError) -> CliError {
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
pub(super) fn repository<W: World, P: Prompter>(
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
pub(super) struct Ids {
    pub(super) id: String,
    pub(super) owner_id: String,
    /// The repository as the rule names it.
    pub(super) display: String,
    /// The name asked for, when the ids were read from GitHub.
    pub(super) typed: Option<String>,
    /// The repository's default branch, when GitHub said.
    pub(super) default_branch: Option<String>,
}

/// Asks for one GitHub id until it is one.
pub(super) fn ask_id<W: World, P: Prompter>(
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
pub(super) async fn ids<W: World, P: Prompter>(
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
pub(super) fn workflow<W: World, P: Prompter>(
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
pub(super) fn remote_default<W: World>(world: &W, chosen: &Chosen) -> Option<String> {
    let top = chosen.top.as_deref()?;
    let remote = chosen
        .remote
        .clone()
        .or_else(|| remote_named(world, chosen))?;
    world.remote_head(top, &remote)
}

/// The remote of the checkout that names the repository chosen.
pub(super) fn remote_named<W: World>(world: &W, chosen: &Chosen) -> Option<String> {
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
pub(super) fn branches<W: World, P: Prompter>(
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
pub(super) fn events<W: World, P: Prompter>(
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
pub(super) fn cap<W: World, P: Prompter>(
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
