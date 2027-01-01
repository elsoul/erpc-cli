// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Preflight {
    pub(super) status: String,
    pub(super) checks: PreflightChecks,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreflightChecks {
    pub(super) session: String,
    pub(super) rental: String,
    pub(super) provisioning: String,
    pub(super) listeners: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SelectionReply {
    pub(super) server: ListedServer,
    pub(super) report: Preflight,
}

pub(super) struct AuthorizedServer {
    pub(super) rental: Server,
    pub(super) address: Ipv4Addr,
}

pub(super) fn verify_selection(
    status: u16,
    body: &str,
    selected: &EligibleServer,
) -> Result<AuthorizedServer, Outcome> {
    let refused = || Outcome::Failed(t!("node_check.preflight_failed"));
    match status {
        200 if body.len() <= SELECTION_LIMITS.ok_bytes => {}
        401 => return Err(sign_in()),
        _ => return Err(refused()),
    }
    let SelectionReply { server, report } = serde_json::from_str(body).map_err(|_| refused())?;
    let server = server.project().ok_or_else(refused)?;
    (server.rental == selected.rental
        && server.address == selected.address
        && report.status == "preflight-only"
        && report.checks.session == "verified"
        && report.checks.rental == "active"
        && report.checks.provisioning == "ready"
        && report.checks.listeners == "not-observed")
        .then_some(AuthorizedServer {
            rental: selected.rental,
            address: server.address,
        })
        .ok_or_else(refused)
}

pub(super) fn list_body(status: u16, body: String) -> Result<Zeroizing<String>, Outcome> {
    let body = Zeroizing::new(body);
    match status {
        200 => Ok(body),
        401 => Err(sign_in()),
        _ => Err(inventory_failed()),
    }
}

pub(super) struct Account {
    pub(super) client: AuthClient,
    pub(super) access: crate::ai::StoreAccess,
}

impl Account {
    pub(super) fn open() -> Result<Self, Outcome> {
        let client = AuthClient::new().map_err(|_| inventory_failed())?;
        let access = crate::ai::StoreAccess::open(client.clone()).map_err(|_| sign_in())?;
        Ok(Self { client, access })
    }

    pub(super) async fn read_list(
        &self,
        url: &str,
        limits: JsonResponseLimits,
    ) -> Result<Zeroizing<String>, Outcome> {
        let token = self.access.access_token().await.map_err(|_| sign_in())?;
        let (status, body) = self
            .client
            .get_with_token_bounded(Audience::AuthApi, url, &token, limits)
            .await
            .map_err(|error| match error {
                HttpError::ResponseLimit { status: 401, .. } => sign_in(),
                _ => inventory_failed(),
            })?;
        list_body(status, body)
    }

    /// The price quote, or why there is none: the HTTP status and the
    /// service's allowlisted error code, a timeout or a failed request.
    pub(super) async fn read_quote(&self) -> Result<Zeroizing<String>, Outcome> {
        let token = self.access.access_token().await.map_err(|_| sign_in())?;
        quote_reply(
            self.client
                .get_with_token_bounded(
                    Audience::AuthApi,
                    SECURITY_CHECK_QUOTE_URL,
                    &token,
                    QUOTE_LIMITS,
                )
                .await,
        )
    }

    pub(super) async fn eligible(&self) -> Result<Vec<EligibleServer>, Outcome> {
        let body = self
            .read_list(SECURITY_CHECK_SERVERS_URL, INVENTORY_LIMITS)
            .await?;
        parse_eligible(&body).ok_or_else(inventory_failed)
    }

    pub(super) async fn select_rental(
        &self,
        server: Server,
    ) -> Result<(u16, Zeroizing<String>), Outcome> {
        let refused = || Outcome::Failed(t!("node_check.preflight_failed"));
        let token = self.access.access_token().await.map_err(|_| sign_in())?;
        let request = selection_body(server);
        let (status, body) = self
            .client
            .post_with_token_bounded(
                Audience::AuthApi,
                SECURITY_CHECK_SELECT_URL,
                &token,
                request.to_string().into_bytes(),
                None,
                SELECTION_LIMITS,
            )
            .await
            .map_err(|error| match error {
                HttpError::ResponseLimit { status: 401, .. } => sign_in(),
                _ => refused(),
            })?;
        Ok((status, Zeroizing::new(body)))
    }
}

/// The quote's body, or what the operator is told instead.
pub(super) fn quote_reply(
    reply: Result<(u16, String), HttpError>,
) -> Result<Zeroizing<String>, Outcome> {
    use billing::QuoteFailure as Failure;
    let (status, body) = reply.map_err(|error| match error {
        HttpError::ResponseLimit { status: 401, .. } => sign_in(),
        HttpError::ResponseLimit { status, .. } => Failure::Oversized(status).outcome(),
        HttpError::Timeout { .. } => Failure::Timeout.outcome(),
        HttpError::Malformed { .. } => Failure::Unreadable.outcome(),
        _ => Failure::Transport.outcome(),
    })?;
    let body = Zeroizing::new(body);
    match status {
        200 => Ok(body),
        401 => Err(sign_in()),
        _ => Err(Failure::refused(status, &body).outcome()),
    }
}

pub(super) fn sign_in() -> Outcome {
    Outcome::NoSession(t!("node_check.sign_in"))
}

pub(super) async fn list(json: bool) -> Outcome {
    let account = match Account::open() {
        Ok(account) => account,
        Err(outcome) => return outcome,
    };
    let servers = match account.eligible().await {
        Ok(servers) => servers,
        Err(outcome) => return outcome,
    };
    if json {
        let summaries = servers
            .iter()
            .map(EligibleServer::summary)
            .collect::<Vec<_>>();
        return Said::Json(serde_json::json!({ "servers": summaries })).done();
    }
    if servers.is_empty() {
        return Outcome::Done(t!("node_check.no_servers"));
    }
    let labels = servers
        .iter()
        .map(EligibleServer::label)
        .collect::<Vec<_>>();
    Outcome::Done(labels.join("\n"))
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Nftables {
    TablesPresent,
    NoTablesObserved,
    NotObserved,
}

impl Nftables {
    pub(super) fn report(&self) -> String {
        match self {
            Self::TablesPresent => t!("node_check.nftables_present"),
            Self::NoTablesObserved => t!("node_check.nftables_empty"),
            Self::NotObserved => t!("node_check.nftables_unknown"),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Posture {
    pub(super) listeners: erpc_api::node_check::Finding,
    pub(super) nftables: Nftables,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ports: Option<Ports>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ssh: Option<Ssh>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) firewall: Option<Firewall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fail2ban: Option<Jail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) metadata: Option<Metadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) updates: Option<Updates>,
    /// The plain-text key search: local to this screen, never in the
    /// billing facts, and without its places in `--json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) keys: Option<posture_keys::Keys>,
}
