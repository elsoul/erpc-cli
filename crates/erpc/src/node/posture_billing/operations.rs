// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl ReportSubmission {
    #[cfg(test)]
    pub(in crate::node::server_security) fn headers(&self) -> Vec<(&str, &str)> {
        self.terms.headers(&self.idempotency_key)
    }

    #[cfg(test)]
    pub(in crate::node::server_security) fn fixture_receipt(
        &self,
        body: &str,
    ) -> Result<Receipt, ReportFailure> {
        self.terms.receipt(200, body)
    }

    pub(in crate::node::server_security) async fn submit(
        self,
        account: &Account,
    ) -> Result<Receipt, ReportFailure> {
        let token = account.access.access_token().await.map_err(|_| {
            ReportFailure::local(SettlementState::NoCharge, FailureCode::AccessUnavailable)
        })?;
        // The body and idempotency header share the ID for this approval.
        eprintln!("{}", request_notice(&self.idempotency_key));
        let headers = self.terms.headers(&self.idempotency_key);
        let (status, body) = account
            .client
            .post_with_token_bounded_and_headers(
                Audience::AuthApi,
                SECURITY_CHECK_REPORT_URL,
                &token,
                self.body,
                &headers,
                REPORT_LIMITS,
            )
            .await
            .map_err(|error| match error {
                erpc_auth::HttpError::Timeout { .. } => ReportFailure::timeout(),
                erpc_auth::HttpError::ResponseLimit { status: 200, .. } => {
                    ReportFailure::invalid_receipt()
                }
                erpc_auth::HttpError::ResponseLimit { status, .. } => {
                    ReportFailure::from_response(status, "")
                }
                _ => ReportFailure::local(
                    SettlementState::Unconfirmed,
                    FailureCode::RequestTransport,
                ),
            })?;
        let body = Zeroizing::new(body);
        self.terms.receipt(status, &body)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::node::server_security) struct Billing {
    pub(in crate::node::server_security) meter_version: String,
    pub(in crate::node::server_security) charged_credits: u32,
    pub(in crate::node::server_security) base_credits: u32,
    pub(in crate::node::server_security) input_tokens: u32,
    pub(in crate::node::server_security) output_tokens: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct Receipt {
    pub(in crate::node::server_security) status: String,
    /// The model the report was charged for: read from the reply and
    /// checked against the quote's names and rates, never printed, on
    /// screen or in `--json`.
    #[serde(skip_serializing)]
    pub(in crate::node::server_security) model: String,
    pub(in crate::node::server_security) findings: Vec<FindingId>,
    pub(in crate::node::server_security) billing: Billing,
}

impl Receipt {
    pub(super) fn valid(&self, terms: &Terms) -> bool {
        let price = if self.model == terms.model {
            Price::PRIMARY
        } else if terms.consent == Consent::ExternalV1
            && terms.fallback.as_deref() == Some(self.model.as_str())
        {
            Price::FALLBACK
        } else {
            return false;
        };
        let b = &self.billing;
        self.status == "completed"
            && b.meter_version == METER
            && b.base_credits == BASE
            && (1..=MAX_IN).contains(&b.input_tokens)
            && (1..=MAX_OUT).contains(&b.output_tokens)
            && b.charged_credits == price.credits(b.input_tokens, b.output_tokens)
            && self.findings.len() <= 32
            && self
                .findings
                .iter()
                .enumerate()
                .all(|(i, id)| !self.findings[..i].contains(id))
    }

    /// The findings the report ranked, most important first.
    pub(in crate::node::server_security) fn findings(&self) -> &[FindingId] {
        &self.findings
    }

    /// The ERPC AI tokens the report was charged.
    pub(in crate::node::server_security) const fn charged(&self) -> u32 {
        self.billing.charged_credits
    }

    pub(in crate::node::server_security) fn summary(&self) -> String {
        let priorities = self
            .findings
            .iter()
            .enumerate()
            .map(|(index, id)| format!("{}. {}", index + 1, id.label()))
            .collect::<Vec<_>>()
            .join("\n");
        t!(
            "node_check.billing_settled",
            charged = self.billing.charged_credits,
            base = BASE,
            input = self.billing.input_tokens,
            output = self.billing.output_tokens,
            findings = priorities
        )
    }
}

/// Display IDs selected by the Worker from the fixed catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum FindingId {
    ReviewListenerBindings,
    ReviewSshAuthentication,
    ReviewInputFilter,
    ReviewSshJail,
    ReviewFilePermissions,
    ReviewAvailableUpdates,
    VerifyUnobservedPosture,
    ReviewEnvFileUse,
    ReviewRedisBinding,
    IdentifyUnclassifiedListener,
}

impl FindingId {
    pub(in crate::node::server_security) fn label(self) -> String {
        match self {
            Self::ReviewListenerBindings => t!("node_check.review_listener_bindings"),
            Self::ReviewSshAuthentication => t!("node_check.review_ssh_authentication"),
            Self::ReviewInputFilter => t!("node_check.review_input_filter"),
            Self::ReviewSshJail => t!("node_check.review_ssh_jail"),
            Self::ReviewFilePermissions => t!("node_check.review_file_permissions"),
            Self::ReviewAvailableUpdates => t!("node_check.review_available_updates"),
            Self::VerifyUnobservedPosture => t!("node_check.verify_unobserved_posture"),
            Self::ReviewEnvFileUse => t!("node_check.review_env_file_use"),
            Self::ReviewRedisBinding => t!("node_check.review_redis_binding"),
            Self::IdentifyUnclassifiedListener => t!("node_check.identify_unclassified_listener"),
        }
    }
}
