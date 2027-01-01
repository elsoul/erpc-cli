// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CONSENT_HEADER, CONSENT_VERSION, Consent, Deserialize, FALLBACK_HEADER, METER, Outcome,
    Posture, Price, REPORT_LIMITS, Receipt, Serialize, Server, SystemTime, Terms, UNIX_EPOCH,
    Value, json, parse_quote, quote_prompt,
};

pub(in crate::node::server_security) fn uuid_v7(
    now: SystemTime,
    mut bytes: [u8; 16],
) -> Option<String> {
    let millis = now.duration_since(UNIX_EPOCH).ok()?.as_millis();
    if millis >= 1 << 48 {
        return None;
    }

    // RFC 9562 §5.7, with all 74 payload bits taken from OS entropy.
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[10..]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = format!("{:032x}", u128::from_be_bytes(bytes));
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

pub(in crate::node::server_security) fn report_request(
    id: &str,
    rental: Server,
    posture: &Posture,
) -> Value {
    json!({
        "requestId": id,
        "server": rental.canonical_id(),
        "meterVersion": METER,
        "maximumCredits": Price::PRIMARY.maximum(),
        "posture": posture.billing_facts(),
    })
}

pub(in crate::node::server_security) struct ApprovedReport {
    pub(in crate::node::server_security) request_id: String,
    pub(in crate::node::server_security) rental: Server,
    pub(super) terms: Terms,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum SettlementState {
    NoCharge,
    Unconfirmed,
}

impl SettlementState {
    pub(in crate::node::server_security) fn message(self, request: &str) -> String {
        match self {
            Self::NoCharge => t!("node_check.rules_only_free"),
            Self::Unconfirmed => t!("node_check.billing_unconfirmed", request = request),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum FailureCode {
    AccessUnavailable,
    RequestTimeout,
    RequestTransport,
    Interrupted,
    InvalidReceipt,
    UnknownResponse,
    InvalidPostureReport,
    PostureReportDenied,
    PostureReportConsentRequired,
    PostureReportNotFunded,
    NotFound,
    SecurityCheckTargetUnavailable,
    PostureRequestExpired,
    PostureAlreadyAttempted,
    PostureReportReconciliationRequired,
    PostureReportNoActionableCandidates,
    PostureReportUnavailable,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::node::server_security) struct ReportFailure {
    pub(in crate::node::server_security) settlement: SettlementState,
    pub(in crate::node::server_security) code: FailureCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::node::server_security) http_status: Option<u16>,
}

/// The service's error code for `status`, if the body is exactly one
/// allowlisted code for that status; otherwise `UnknownResponse`. Nothing
/// else from the body is kept.
pub(in crate::node::server_security) fn service_code(status: u16, body: &str) -> FailureCode {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ErrorBody {
        error: FailureCode,
    }
    use FailureCode as Code;
    if body.len() > REPORT_LIMITS.other_bytes {
        return Code::UnknownResponse;
    }
    serde_json::from_str::<ErrorBody>(body).map_or(Code::UnknownResponse, |reply| {
        match (status, reply.error) {
            (400, code @ Code::InvalidPostureReport)
            | (
                403,
                code @ (Code::PostureReportDenied
                | Code::PostureReportConsentRequired
                | Code::PostureReportNotFunded),
            )
            | (404, code @ (Code::NotFound | Code::SecurityCheckTargetUnavailable))
            | (
                409,
                code @ (Code::PostureRequestExpired
                | Code::PostureAlreadyAttempted
                | Code::PostureReportReconciliationRequired
                | Code::PostureReportNoActionableCandidates),
            )
            | (503, code @ Code::PostureReportUnavailable) => code,
            _ => Code::UnknownResponse,
        }
    })
}

pub(in crate::node::server_security) fn code_name(code: FailureCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown_response".to_owned())
}

/// Why no verified quote is available, under the usual message: a
/// local reason in brackets, or the HTTP status with the service's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node::server_security) enum QuoteFailure {
    Timeout,
    Transport,
    Unreadable,
    Oversized(u16),
    Refused(u16, FailureCode),
    Unverified,
    RequestId,
}

impl QuoteFailure {
    pub(in crate::node::server_security) fn refused(status: u16, body: &str) -> Self {
        Self::Refused(status, service_code(status, body))
    }

    pub(in crate::node::server_security) fn outcome(self) -> Outcome {
        let reason = match self {
            Self::Timeout => "[request_timeout]".to_owned(),
            Self::Transport => "[request_transport]".to_owned(),
            Self::Unreadable => "[unreadable_reply]".to_owned(),
            Self::Oversized(status) => format!("HTTP {status} (response_limit)"),
            Self::Refused(status, code) => format!("HTTP {status} ({})", code_name(code)),
            Self::Unverified => "[quote_not_verified]".to_owned(),
            Self::RequestId => "[request_id]".to_owned(),
        };
        Outcome::Failed(format!("{}\n{reason}", t!("node_check.quote_unavailable")))
    }
}

impl ReportFailure {
    pub(in crate::node::server_security) const fn local(
        settlement: SettlementState,
        code: FailureCode,
    ) -> Self {
        Self {
            settlement,
            code,
            http_status: None,
        }
    }

    pub(in crate::node::server_security) const fn timeout() -> Self {
        Self::local(SettlementState::Unconfirmed, FailureCode::RequestTimeout)
    }

    pub(in crate::node::server_security) fn invalid_receipt() -> Self {
        Self {
            settlement: SettlementState::Unconfirmed,
            code: FailureCode::InvalidReceipt,
            http_status: Some(200),
        }
    }

    pub(in crate::node::server_security) fn from_response(status: u16, body: &str) -> Self {
        use FailureCode as Code;
        let code = service_code(status, body);
        let settlement = match code {
            Code::PostureReportNoActionableCandidates | Code::PostureReportNotFunded => {
                SettlementState::NoCharge
            }
            _ => SettlementState::Unconfirmed,
        };
        Self {
            settlement,
            code,
            http_status: Some(status),
        }
    }

    pub(in crate::node::server_security) fn message(self, request: &str) -> String {
        let summary = self.settlement.message(request);
        let code = code_name(self.code);
        if let Some(status) = self.http_status {
            format!("{summary}\nHTTP {status} ({code})")
        } else {
            format!("{summary}\n[{code}]")
        }
    }
}

impl ApprovedReport {
    /// Missing route, entitlement, unavailable ledger or a price revision all stop before spending.
    pub(in crate::node::server_security) fn from_quote(
        body: &str,
        rental: Server,
        confirm: impl FnOnce(String) -> Result<bool, Outcome>,
    ) -> Result<Option<Self>, Outcome> {
        let terms = parse_quote(body).ok_or_else(|| QuoteFailure::Unverified.outcome())?;
        if !confirm(quote_prompt(&terms, rental))? {
            return Ok(None);
        }
        let no_id = || QuoteFailure::RequestId.outcome();
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| no_id())?;
        let request_id = uuid_v7(SystemTime::now(), bytes).ok_or_else(no_id)?;
        Ok(Some(Self {
            request_id,
            rental,
            terms,
        }))
    }

    pub(in crate::node::server_security) fn submission(
        self,
        posture: &Posture,
    ) -> ReportSubmission {
        let body = report_request(&self.request_id, self.rental, posture)
            .to_string()
            .into_bytes();
        ReportSubmission {
            idempotency_key: self.request_id,
            body,
            terms: self.terms,
        }
    }
}

pub(in crate::node::server_security) struct ReportSubmission {
    pub(in crate::node::server_security) idempotency_key: String,
    pub(in crate::node::server_security) body: Vec<u8>,
    pub(super) terms: Terms,
}

impl Terms {
    pub(in crate::node::server_security) fn headers<'a>(
        &'a self,
        idempotency_key: &'a str,
    ) -> Vec<(&'a str, &'a str)> {
        let mut headers = vec![("idempotency-key", idempotency_key)];
        if self.consent == Consent::ExternalV1 {
            headers.push((CONSENT_HEADER, CONSENT_VERSION));
            if let Some(model) = &self.fallback {
                headers.push((FALLBACK_HEADER, model));
            }
        }
        headers
    }

    pub(in crate::node::server_security) fn receipt(
        &self,
        status: u16,
        body: &str,
    ) -> Result<Receipt, ReportFailure> {
        if status != 200 {
            return Err(ReportFailure::from_response(status, body));
        }
        let receipt: Receipt =
            serde_json::from_str(body).map_err(|_| ReportFailure::invalid_receipt())?;
        if !receipt.valid(self) {
            return Err(ReportFailure::invalid_receipt());
        }
        Ok(receipt)
    }
}
