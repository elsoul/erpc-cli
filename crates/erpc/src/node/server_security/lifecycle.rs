// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Account, AuthorizedServer, EligibleServer, Kind, Outcome, Posture, Said, Server, Zeroizing,
    able_to_log_in, billing, inspection_scope, login_here, observe_remote, posture_view,
    select_server, verify_selection,
};

pub(super) async fn menu(
    json: bool,
    details: bool,
    selection: Option<(Kind, u64)>,
    explicit_key: Option<(String, String)>,
) -> Outcome {
    if !crate::account::session::has_terminal() {
        return Outcome::NeedsTerminal(t!("node_check.terminal_required"));
    }
    let account = match Account::open() {
        Ok(account) => account,
        Err(outcome) => return outcome,
    };
    let servers = match account.eligible().await {
        Ok(servers) => servers,
        Err(outcome) => return outcome,
    };
    if servers.is_empty() && selection.is_none() {
        return Outcome::Done(t!("node_check.no_servers"));
    }
    let server = match select_server(servers, selection) {
        Ok(Some(server)) => server,
        Ok(None) => return Outcome::Done(String::new()),
        Err(outcome) => return outcome,
    };
    let explicit = explicit_key
        .as_ref()
        .map(|(key, user)| (key.as_str(), user.as_str()));
    let late_key = explicit_key.clone();
    let completed = run_selected(
        &server,
        |server| able_to_log_in(server, login_here(server.rental, server.address, explicit)),
        ask_confirmation,
        || async {
            tokio::time::timeout(std::time::Duration::from_secs(45), account.read_quote())
                .await
                .map_err(|_| billing::QuoteFailure::Timeout.outcome())?
        },
        async |rental| account.select_rental(rental).await,
        async |verified| collect_selected(verified, late_key).await,
        async |submission| submission.submit(&account).await,
    )
    .await;
    match completed {
        Ok(Some(completed)) => completed
            .render(&server, json, details, posture_view::Look::here())
            .done(),
        Ok(None) => Outcome::Done(String::new()),
        Err(outcome) => outcome,
    }
}

pub(super) fn ask_confirmation(prompt: String) -> Result<bool, Outcome> {
    match cliclack::confirm(prompt).initial_value(false).interact() {
        Ok(answer) => Ok(answer),
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Ok(false),
        Err(_) => Err(Outcome::Failed(t!("node_check.menu_failed"))),
    }
}

pub(super) struct Completed {
    pub(super) id: String,
    pub(super) result: Posture,
    pub(super) model: Result<billing::Receipt, billing::ReportFailure>,
}

impl Completed {
    /// `--json`'s record, or the report a person reads, drawn as `look`
    /// says, with the full evidence after it under `details`.
    pub(super) fn render(
        &self,
        server: &EligibleServer,
        json: bool,
        details: bool,
        look: posture_view::Look,
    ) -> Said {
        let Self { id, result, model } = self;
        if json {
            let mut output = serde_json::json!({
                "server": server.summary(), "source": "pinned_ssh", "posture": result, "requestId": id,
            });
            let local = result.local_findings();
            if !local.is_empty() {
                output["localFindings"] = local
                    .into_iter()
                    .map(|id| serde_json::json!({ "id": id, "source": "pinned_ssh" }))
                    .collect();
            }
            match model {
                Ok(receipt) => output["modelReport"] = serde_json::json!(receipt),
                Err(state) => {
                    output["reportSource"] = serde_json::json!("local_rules");
                    output["settlement"] = serde_json::json!(state.settlement);
                    output["settlementDetail"] = serde_json::json!(state);
                }
            }
            return Said::Json(output);
        }
        let evidence = details.then(|| self.evidence(server));
        Said::Text(posture_view::render(
            server,
            result,
            model,
            id,
            look,
            evidence.as_deref(),
        ))
    }

    /// Every result the check collected, as the report showed them before
    /// it was grouped: what `--details` prints after the report.
    pub(super) fn evidence(&self, server: &EligibleServer) -> String {
        let message = match &self.model {
            Ok(receipt) => receipt.summary(),
            Err(state) => state.message(&self.id),
        };
        format!("{}\n{}\n{message}", server.label(), self.result.report())
    }
}

pub(super) async fn run_selected(
    server: &EligibleServer,
    reach: impl FnOnce(&EligibleServer) -> Result<(), Outcome>,
    mut confirm: impl FnMut(String) -> Result<bool, Outcome>,
    quote: impl AsyncFnOnce() -> Result<Zeroizing<String>, Outcome>,
    select: impl AsyncFnOnce(Server) -> Result<(u16, Zeroizing<String>), Outcome>,
    observe: impl AsyncFnOnce(AuthorizedServer) -> Result<Posture, Outcome>,
    submit: impl AsyncFnOnce(
        billing::ReportSubmission,
    ) -> Result<billing::Receipt, billing::ReportFailure>,
) -> Result<Option<Completed>, Outcome> {
    // A run that cannot log in stops before anything is asked or quoted.
    reach(server)?;
    if !confirm(inspection_scope(server))? {
        return Ok(None);
    }
    let Some(approved) =
        billing::ApprovedReport::from_quote(&quote().await?, server.rental, confirm)?
    else {
        return Ok(None);
    };
    // Resolve the assignment again after consent and before opening SSH.
    let (status, body) = select(server.rental).await?;
    let verified = verify_selection(status, &body, server)?;
    let result = observe(verified).await?;
    let submission = approved.submission(&result);
    let id = submission.idempotency_key.clone();
    let model = submit(submission).await;
    Ok(Some(Completed { id, result, model }))
}

pub(super) async fn collect_selected(
    verified: AuthorizedServer,
    explicit_key: Option<(String, String)>,
) -> Result<Posture, Outcome> {
    tokio::task::spawn_blocking(move || {
        let key = explicit_key
            .as_ref()
            .map(|(key, user)| (key.as_str(), user.as_str()));
        observe_remote(&verified, key)
    })
    .await
    .map_err(|_| Outcome::Failed(t!("node_check.remote_failed")))?
}
