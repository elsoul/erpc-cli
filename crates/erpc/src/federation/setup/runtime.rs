// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Code, Duration, ExchangePage, FederationError, Live, LookupError, NewRule, Path,
    PathBuf, Prompter, Remote, Repository, Rule, Stopped, World, api,
};

impl World for Live<'_> {
    fn top_level(&self) -> Option<PathBuf> {
        super::super::git::top_level()
    }

    fn remotes(&self, top: &Path) -> Vec<Remote> {
        super::super::git::remotes(top)
    }

    fn remote_head(&self, top: &Path, remote: &str) -> Option<String> {
        super::super::git::remote_head(top, remote)
    }

    fn workflows(&self, top: &Path) -> Vec<String> {
        super::super::git::workflows_in(top)
    }

    async fn look_up(&self, owner: &str, repo: &str) -> Result<Repository, LookupError> {
        super::super::github::lookup(owner, repo).await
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
pub(super) struct Terminal;

pub(super) fn term() -> dialoguer::console::Term {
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
