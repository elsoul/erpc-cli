// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;
use std::collections::VecDeque;

use super::*;

struct FakeBackend {
    overview: RefCell<VecDeque<Result<Value, ApiError>>>,
    runs: RefCell<VecDeque<Result<Value, ApiError>>>,
    by_id: RefCell<VecDeque<Result<Option<Value>, ApiError>>>,
    device_starts: RefCell<VecDeque<Result<Reply, ApiError>>>,
    device_polls: RefCell<VecDeque<Result<Reply, ApiError>>>,
    links: RefCell<VecDeque<Result<Reply, ApiError>>>,
    unlinks: RefCell<VecDeque<Result<Reply, ApiError>>>,
    presented: RefCell<Vec<(String, String)>>,
    linked_calls: RefCell<Vec<(u64, String)>>,
    unlinked_calls: RefCell<Vec<u64>>,
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self {
            overview: RefCell::new(VecDeque::new()),
            runs: RefCell::new(VecDeque::new()),
            by_id: RefCell::new(VecDeque::new()),
            device_starts: RefCell::new(VecDeque::new()),
            device_polls: RefCell::new(VecDeque::new()),
            links: RefCell::new(VecDeque::new()),
            unlinks: RefCell::new(VecDeque::new()),
            presented: RefCell::new(Vec::new()),
            linked_calls: RefCell::new(Vec::new()),
            unlinked_calls: RefCell::new(Vec::new()),
        }
    }
}

#[allow(clippy::unused_async_trait_impl)]
impl RunnerBackend for FakeBackend {
    async fn overview(&self) -> Result<Value, ApiError> {
        self.overview
            .borrow_mut()
            .pop_front()
            .expect("queued overview")
    }

    async fn runs(&self, _limit: Option<u32>, _cursor: Option<u32>) -> Result<Value, ApiError> {
        self.runs.borrow_mut().pop_front().expect("queued runs")
    }

    async fn run_by_id(&self, _id: u32) -> Result<Option<Value>, ApiError> {
        self.by_id
            .borrow_mut()
            .pop_front()
            .expect("queued run_by_id")
    }

    async fn start_device(&self) -> Result<Reply, ApiError> {
        self.device_starts
            .borrow_mut()
            .pop_front()
            .expect("queued start_device")
    }

    async fn poll_device(&self, _device_session_token: &str) -> Result<Reply, ApiError> {
        self.device_polls
            .borrow_mut()
            .pop_front()
            .expect("queued poll_device")
    }

    async fn link(
        &self,
        installation_id: u64,
        verification_ticket: &str,
    ) -> Result<Reply, ApiError> {
        self.linked_calls
            .borrow_mut()
            .push((installation_id, verification_ticket.to_owned()));
        self.links.borrow_mut().pop_front().expect("queued link")
    }

    async fn unlink(&self, installation_id: u64) -> Result<Reply, ApiError> {
        self.unlinked_calls.borrow_mut().push(installation_id);
        self.unlinks
            .borrow_mut()
            .pop_front()
            .expect("queued unlink")
    }

    fn present_device(
        &self,
        _json: bool,
        _no_browser: bool,
        verification_uri: &str,
        user_code: &str,
    ) {
        self.presented
            .borrow_mut()
            .push((verification_uri.to_owned(), user_code.to_owned()));
    }

    async fn sleep(&self, _duration: Duration) {}
}

fn sample_overview() -> Value {
    json!({
        "success": true,
        "message": "ok",
        "data": {
            "userId": 42,
            "trustTier": "established",
            "limits": {
                "concurrentRunners": 8,
                "maxRunMinutes": 360,
                "minutesPer24h": 4320
            },
            "balanceCents": 2500,
            "availableBalanceCents": 2496,
            "usage": {
                "activeRunners": 1,
                "minutesInWindow": 18,
                "unbilledCents": 4
            },
            "installations": [
                {
                    "installationId": 123_996_215,
                    "createdAt": "2026-12-17T14:00:00Z",
                    "updatedAt": "2026-12-17T14:00:00Z"
                }
            ],
            "catalog": [
                {
                    "size": 2,
                    "priceId": "erpc-2cpu",
                    "vcpu": 2,
                    "ramMib": 4096,
                    "diskGib": 30,
                    "rateCentsPerMinute": 1
                },
                {
                    "size": 4,
                    "priceId": "erpc-4cpu",
                    "vcpu": 4,
                    "ramMib": 8192,
                    "diskGib": 40,
                    "rateCentsPerMinute": 2
                },
                {
                    "size": 8,
                    "priceId": "erpc-8cpu",
                    "vcpu": 8,
                    "ramMib": 16384,
                    "diskGib": 60,
                    "rateCentsPerMinute": 4
                }
            ],
            "githubAppInstallUrl": "https://github.com/apps/erpc-runner"
        }
    })
}

fn sample_run(id: u32, status: &str, billed: Option<u64>) -> Value {
    json!({
        "id": id,
        "installationId": 123_996_215,
        "repositoryId": 999_001,
        "repositoryFullName": "octo-org/octo-repo",
        "size": 2,
        "priceId": "erpc-2cpu",
        "status": status,
        "waitReason": null,
        "failureReason": if status == "failed" { json!("vm_boot_failed") } else { Value::Null },
        "attempt": 1,
        "triggerJobId": 777_001,
        "executedJobId": 777_001,
        "inProgressReceivedAt": "2026-12-21T10:00:05Z",
        "completedReceivedAt": if status == "done" { json!("2026-12-21T10:00:42Z") } else { Value::Null },
        "jobMinutes": if status == "done" { json!(1) } else { Value::Null },
        "estimatedChargeCents": 1,
        "billedCents": billed,
        "createdAt": "2026-12-21T10:00:00Z",
        "updatedAt": "2026-12-21T10:00:42Z"
    })
}

#[test]
fn prepare_rejects_bad_ids_and_missing_terminal_before_touching_session() {
    assert_eq!(
        prepare(Action::Show { id: 0 }, false).unwrap_err().code,
        Code::Usage
    );
    assert_eq!(
        prepare(Action::Show { id: -3 }, false).unwrap_err().code,
        Code::Usage
    );
    assert_eq!(
        prepare(
            Action::Runs(RunsArgs {
                limit: 20,
                cursor: Some(0),
                status: None,
            }),
            false
        )
        .unwrap_err()
        .code,
        Code::Usage
    );
    assert_eq!(
        prepare(
            Action::Unlink {
                installation_id: 0,
                yes: true
            },
            false
        )
        .unwrap_err()
        .code,
        Code::Usage
    );
    assert_eq!(
        prepare(
            Action::Unlink {
                installation_id: 123,
                yes: false
            },
            false
        )
        .unwrap_err()
        .code,
        Code::NeedsTerminal
    );
    assert_eq!(
        prepare(
            Action::Link(LinkArgs {
                installation: Some(-1),
                no_browser: true,
                yes: true,
            }),
            false
        )
        .unwrap_err()
        .code,
        Code::Usage
    );
    assert_eq!(
        prepare(
            Action::Link(LinkArgs {
                installation: None,
                no_browser: true,
                yes: false,
            }),
            false
        )
        .unwrap_err()
        .code,
        Code::NeedsTerminal
    );
}

#[tokio::test]
async fn overview_and_catalog_format_credit_limits_and_rates() {
    let backend = FakeBackend::default();
    backend
        .overview
        .borrow_mut()
        .push_back(Ok(sample_overview()));
    backend
        .overview
        .borrow_mut()
        .push_back(Ok(sample_overview()));

    let Outcome::Done(overview_text) = execute(
        &backend,
        false,
        Plan::Overview,
        |_, _| Ok(()),
        |_, _, _| Ok(0),
    )
    .await
    .expect("overview succeeds") else {
        panic!("expected Outcome::Done");
    };
    assert!(overview_text.contains("€24.96"), "{overview_text}");
    assert!(overview_text.contains("#123996215"), "{overview_text}");

    let Outcome::Done(catalog_text) = execute(
        &backend,
        false,
        Plan::Catalog,
        |_, _| Ok(()),
        |_, _, _| Ok(0),
    )
    .await
    .expect("catalog succeeds") else {
        panic!("expected Outcome::Done");
    };
    assert!(catalog_text.contains("erpc-2cpu"), "{catalog_text}");
    assert!(catalog_text.contains("4 GiB"), "{catalog_text}");
    assert!(catalog_text.contains("€0.01/min"), "{catalog_text}");
    assert!(
        catalog_text.contains("runs-on: [self-hosted, erpc-8cpu]"),
        "{catalog_text}"
    );
}

#[tokio::test]
async fn link_completes_device_flow_and_links_verified_installation() {
    let backend = FakeBackend::default();
    backend
        .overview
        .borrow_mut()
        .push_back(Ok(sample_overview()));
    backend.device_starts.borrow_mut().push_back(Ok(Reply {
        status: 200,
        body: json!({
            "success": true,
            "data": {
                "deviceSessionToken": "sealed_device_token_1234567890",
                "userCode": "ABCD-1234",
                "verificationUri": "https://github.com/login/device",
                "expiresInSeconds": 600,
                "intervalSeconds": 5
            }
        }),
    }));
    backend.device_polls.borrow_mut().push_back(Ok(Reply {
        status: 200,
        body: json!({
            "success": true,
            "data": {
                "status": "pending",
                "intervalSeconds": 5
            }
        }),
    }));
    backend.device_polls.borrow_mut().push_back(Ok(Reply {
        status: 200,
        body: json!({
            "success": true,
            "data": {
                "status": "authorized",
                "verificationTicket": "sealed_verify_ticket_1234567890",
                "installations": [
                    {
                        "installationId": 123_996_215,
                        "accountLogin": "existing-user",
                        "accountType": "User",
                        "repositorySelection": "selected",
                        "suspended": false
                    },
                    {
                        "installationId": 987_654_321,
                        "accountLogin": "octo-org",
                        "accountType": "Organization",
                        "repositorySelection": "all",
                        "suspended": false
                    }
                ]
            }
        }),
    }));
    backend.links.borrow_mut().push_back(Ok(Reply {
        status: 200,
        body: json!({
            "success": true,
            "data": {
                "outcome": "linked",
                "installationId": 987_654_321,
                "userId": 42
            }
        }),
    }));

    let Outcome::Done(text) = execute(
        &backend,
        false,
        Plan::Link(LinkPlan {
            installation_id: None,
            no_browser: true,
            yes: true,
            has_terminal: false,
        }),
        |_, _| Ok(()),
        |_, _, _| Ok(0),
    )
    .await
    .expect("link succeeds") else {
        panic!("expected Outcome::Done");
    };

    assert_eq!(
        *backend.presented.borrow(),
        vec![(
            "https://github.com/login/device".to_owned(),
            "ABCD-1234".to_owned()
        )]
    );
    // Picks the single unlinked active installation automatically under --yes!
    assert_eq!(
        *backend.linked_calls.borrow(),
        vec![(987_654_321, "sealed_verify_ticket_1234567890".to_owned())]
    );
    assert!(text.contains("987654321"), "{text}");
    assert!(text.contains("octo-org"), "{text}");
}

#[tokio::test]
async fn link_refuses_non_github_loopback_metacharacter_or_bidi_device_payloads() {
    let untrusted_host = format!("{}evil.example/device", "https://");
    let loopback_url = format!("{}127.0.0.1:9222/json", "http://");
    for (bad_uri, bad_code) in [
        (untrusted_host.as_str(), "ABCD-1234"),
        (loopback_url.as_str(), "ABCD-1234"),
        ("https://dashboard.erpc.global/en", "ABCD-1234"),
        ("https://github.com/login/device?a=1&b=2", "ABCD-1234"),
        ("https://github.com/login/device", "ABCD\u{202e}1234"),
        ("https://github.com/login/device", "ABCD 1234"),
    ] {
        let backend = FakeBackend::default();
        backend
            .overview
            .borrow_mut()
            .push_back(Ok(sample_overview()));
        backend.device_starts.borrow_mut().push_back(Ok(Reply {
            status: 200,
            body: json!({
                "success": true,
                "data": {
                    "deviceSessionToken": "sealed_device_token_1234567890",
                    "userCode": bad_code,
                    "verificationUri": bad_uri,
                    "expiresInSeconds": 600,
                    "intervalSeconds": 5
                }
            }),
        }));

        let err = execute(
            &backend,
            false,
            Plan::Link(LinkPlan {
                installation_id: None,
                no_browser: true,
                yes: true,
                has_terminal: false,
            }),
            |_, _| Ok(()),
            |_, _, _| Ok(0),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, Code::Failed, "{bad_uri} / {bad_code}");
        assert!(backend.presented.borrow().is_empty());
    }
}

#[tokio::test]
async fn wait_polls_through_running_to_done_and_reports_settled_charge() {
    let backend = FakeBackend::default();
    backend
        .by_id
        .borrow_mut()
        .push_back(Ok(Some(sample_run(77, "provisioning", None))));
    backend
        .by_id
        .borrow_mut()
        .push_back(Ok(Some(sample_run(77, "running", None))));
    backend
        .by_id
        .borrow_mut()
        .push_back(Ok(Some(sample_run(77, "done", Some(1)))));

    let Outcome::Done(done_text) = execute(
        &backend,
        false,
        Plan::Wait {
            id: 77,
            timeout_secs: 120,
        },
        |_, _| Ok(()),
        |_, _, _| Ok(0),
    )
    .await
    .expect("wait completes") else {
        panic!("expected Outcome::Done");
    };
    assert!(done_text.contains("77"), "{done_text}");
    assert!(done_text.contains("€0.01"), "{done_text}");
}

#[tokio::test]
async fn wait_fails_with_run_details_when_execution_fails() {
    let backend = FakeBackend::default();
    backend
        .by_id
        .borrow_mut()
        .push_back(Ok(Some(sample_run(88, "failed", Some(0)))));

    let err = execute(
        &backend,
        false,
        Plan::Wait {
            id: 88,
            timeout_secs: 60,
        },
        |_, _| Ok(()),
        |_, _, _| Ok(0),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, Code::Failed);
    assert!(err.message.contains("vm_boot_failed"), "{}", err.message);
}
