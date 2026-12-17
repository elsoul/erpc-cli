// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Waiting for what was just started to be ready to use: a VPS can be
//! logged in to a few minutes after its start, a GPU once its machine is up
//! and takes logins. erpc reads its state until it is ready, and says so;
//! one that stops on the way has gone wrong, and that is said too, as is
//! one that is not ready when the wait is over. The password is never
//! passed on.

use std::time::Duration;

use erpc_api::account;
use erpc_auth::AuthClient;
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::tools::read;

/// How often its state is read.
const EVERY: Duration = Duration::from_secs(15);
/// How many reads in a row may fail before the wait gives up: one that
/// fails now and then is user-api busy, not the machine going wrong.
const FAILED_READS: u32 = 3;
/// How many reads in a row must find it stopped before that is the
/// answer: a VPS booting can pass through a state such as `off` on its way.
const WRONG_READS: u32 = 3;
/// How long what was just started may be missing from the list: user-api
/// can take a moment to list it. Whatever calls a VPS on record gone waits
/// longer than this.
pub const UNLISTED: Duration = Duration::from_secs(60);

/// What erpc can wait for.
struct Watch {
    /// The hourly family it is started as.
    family: &'static str,
    /// What it is called.
    what: &'static str,
    /// The field its id is given in.
    id: &'static str,
    /// The kind its state is listed under.
    kind: &'static str,
    /// The longest wait.
    wait: Duration,
    /// Its state in a reply of that list.
    state: fn(&Value, i64) -> State,
    /// The status it is ready in.
    ready: &'static str,
    /// What the model does once it is ready.
    next: &'static str,
    /// What the model is told when it stopped on the way.
    stopped: &'static str,
    /// What the model is told when it is not ready after the wait.
    late: &'static str,
}

const WATCHED: &[Watch] = &[
    // A VPS takes a few minutes.
    Watch {
        family: "vps",
        what: "VPS",
        id: "userVpsId",
        kind: "vps",
        wait: Duration::from_secs(300),
        state: vps_state,
        ready: "on",
        next: "It is running. Tell the user, then log in for them with secure_vps (it asks the \
               person first), which puts their key in place and turns password logins off. \
               Never give a password.",
        stopped: "It stopped on the way to running: something went wrong. Tell the user, and \
                  that ERPC support can look into it; do not start another one on your own.",
        late: "Not running after five minutes, which it should be by now: something went \
               wrong. Tell the user, and that ERPC support can look into it; do not start \
               another one on your own.",
    },
    // A GPU's machine is made and its drivers come up before it takes
    // logins. It is charged from when it is ready, so the wait costs nothing.
    Watch {
        family: "gpu",
        what: "GPU",
        id: "userGpuInstanceId",
        kind: "gpu",
        wait: Duration::from_secs(600),
        state: gpu_state,
        ready: "active",
        next: "It is ready and charged from now. Tell the user how to log in: `ssh \
               <username>@<ip>` with a key registered on their account. It has CUDA, PyTorch \
               and uv; PyTorch is in the ready-made Python environment at /opt/erpc-ml/.venv. \
               In a one-line `ssh <username>@<ip> 'command'`, call \
               /opt/erpc-ml/.venv/bin/python. Say when it ends by itself (expiresAt in \
               my_services), that its disk is deleted then so results must be copied off \
               first, and that extend_gpu adds time and end_hourly_product ends it sooner.",
        stopped: "It ended before erpc saw it ready; a GPU is charged only from when it is \
                  ready. Tell the user its status: preempted is a Spot GPU taken back, which \
                  another region or on_demand avoids. Do not start another one on your own.",
        late: "Not ready after ten minutes. It is not charged until it is ready. Tell the \
               user, and ask whether to keep waiting (call wait_until_ready again) or to end \
               it with end_hourly_product; do not start another one on your own.",
    },
];

/// Where what was started is on the way to being used.
#[derive(Debug, PartialEq, Eq)]
enum State {
    /// Running: it can be logged in to.
    Ready {
        ip: Option<String>,
        username: Option<String>,
    },
    /// Still being set up, with user-api's word for it.
    Waiting(String),
    /// Stopped, suspended or in maintenance: it will not get ready by
    /// waiting.
    Wrong(String),
    /// Not among the account's VPSs.
    Missing,
}

/// Where the account's services of `kind` and their state are read.
fn status_url(kind: &str) -> Result<&'static str, String> {
    account::SERVICE_STATUS_URLS
        .iter()
        .find(|(listed, _)| *listed == kind)
        .map(|(_, url)| *url)
        .ok_or_else(|| format!("no {kind} status address"))
}

/// Where the account's VPSs and their state are read.
///
/// # Errors
///
/// Never in this build: the address is a constant.
pub fn vps_status_url() -> Result<&'static str, String> {
    status_url("vps")
}

/// VPS `id`'s row in a `/v3/vps/status` reply.
pub fn vps_row(reply: &Value, id: i64) -> Option<&Value> {
    reply
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|row| row.get("userVpsId").and_then(Value::as_i64) == Some(id))
}

/// The state of VPS `id` in a `/v3/vps/status` reply.
fn vps_state(reply: &Value, id: i64) -> State {
    let Some(row) = vps_row(reply, id) else {
        return State::Missing;
    };
    let text = |field: &str| {
        row.get(field)
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };
    let status = text("status").unwrap_or_default();
    match status.as_str() {
        "on" => State::Ready {
            ip: text("ip"),
            username: text("username"),
        },
        "pending" | "provisioning" | "vacant" | "" => State::Waiting(status),
        _ => State::Wrong(status),
    }
}

/// The state of GPU `id` in a `/v3/gpu/status` reply. It is ready once it
/// is active and user-api says where it is logged in to.
fn gpu_state(reply: &Value, id: i64) -> State {
    let Some(row) = erpc_api::gpu::instance(reply, id) else {
        return State::Missing;
    };
    let text = |field: &str| {
        row.get(field)
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };
    let status = text("status").unwrap_or_default();
    match status.as_str() {
        "active" if text("sshHost").is_some() => State::Ready {
            ip: text("publicIp"),
            username: text("sshUser"),
        },
        "active" | "provisioning" | "" => State::Waiting(status),
        _ => State::Wrong(status),
    }
}

/// What the model is told of a GPU that failed with no room for it: it is
/// the person who chooses what is next.
const NO_ROOM: &str = "It did not start: there is no room for that GPU in that region right now. \
    Nothing was charged. Tell the user, and ask which they want: try again later, another \
    region, or On-Demand if it was Spot (On-Demand costs more). Do not start another one on \
    your own.";

/// What the model is told of a GPU that failed for a reason erpc does not
/// name: it can be tried again.
const NOT_STARTED: &str = "It did not start. Nothing was charged, and the user can try again. \
    If it keeps happening, ERPC support can look into it. Do not start another one on your own.";

/// What the model is told of a GPU that failed after an hour of it was
/// charged.
const FAILED_AFTER_READY: &str = "It was ready and then failed. An hour that had begun is charged. \
    Tell the user, and that ERPC support can look into it. Do not start another one on your own.";

/// What the model is told of what stopped on the way. A GPU that failed is
/// told by why, when user-api says why: without a reason it is told as a
/// failure that can be tried again, unless an hour of it was charged. The
/// hours charged are in `spentEurCents`; a GPU whose first hour could not be
/// charged has `activatedAt` and a zero there. Without that field, a GPU that
/// had been ready is told as charged.
fn stopped_result(watch: &Watch, reply: &Value, id: i64, status: &str, waited: u64) -> Value {
    let row = (watch.family == "gpu")
        .then(|| erpc_api::gpu::instance(reply, id))
        .flatten();
    let said = |field: &str| row.and_then(|r| r.get(field)).and_then(Value::as_str);
    let reason = said("terminalReason").filter(|reason| *reason == "capacity_unavailable");
    let spent = row
        .and_then(|r| r.get("spentEurCents"))
        .and_then(Value::as_i64);
    let charged = spent.map_or_else(|| said("activatedAt").is_some(), |cents| cents > 0);
    let note = match (watch.family, status, reason) {
        ("gpu", "failed", Some(_)) => NO_ROOM,
        ("gpu", "failed", None) if charged => FAILED_AFTER_READY,
        ("gpu", "failed", None) => NOT_STARTED,
        _ => watch.stopped,
    };
    let mut out = json!({
        "ready": false,
        "status": status,
        "waitedSeconds": waited,
        "note": note,
    });
    if let Some(reason) = reason {
        out["reason"] = json!(reason);
    }
    out
}

/// `wait_until_ready`: reads the state of a VPS or a GPU until it is ready,
/// it goes wrong, or its wait is over (five minutes for a VPS, ten for a
/// GPU).
///
/// # Errors
///
/// A family erpc cannot watch, a missing id, or user-api not answering.
pub async fn wait_until_ready(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let family = input.get("family").and_then(Value::as_str);
    let Some(watch) = WATCHED.iter().find(|w| Some(w.family) == family) else {
        return Err(
            "erpc can only wait for a VPS or a GPU so far; for anything else, \
             check my_services in a few minutes"
                .to_owned(),
        );
    };
    let what = watch.what;
    let id = input
        .get(watch.id)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("{} is needed: the start's result gives it", watch.id))?;
    let url = status_url(watch.kind)?;
    let started = tokio::time::Instant::now();
    let mut failed = 0;
    let mut wrong = 0;
    loop {
        let waited = started.elapsed().as_secs();
        let reply = match read(client, token, url).await {
            Ok(reply) => {
                failed = 0;
                reply
            }
            Err(e) => {
                failed += 1;
                if failed >= FAILED_READS || started.elapsed() + EVERY > watch.wait {
                    return Err(format!(
                        "could not read the {what}'s state ({e}); it may still be starting: \
                         check my_services in a few minutes"
                    ));
                }
                tokio::time::sleep(EVERY).await;
                continue;
            }
        };
        let state = (watch.state)(&reply, id);
        if !matches!(state, State::Wrong(_)) {
            wrong = 0;
        }
        let last = match state {
            State::Ready { ip, username } => {
                return Ok(json!({
                    "ready": true,
                    "status": watch.ready,
                    "ip": ip,
                    "username": username,
                    "waitedSeconds": waited,
                    "next": watch.next,
                }));
            }
            State::Wrong(status) if wrong + 1 < WRONG_READS => {
                wrong += 1;
                status
            }
            State::Wrong(status) => {
                return Ok(stopped_result(watch, &reply, id, &status, waited));
            }
            State::Missing if started.elapsed() + EVERY > UNLISTED => {
                return Err(format!("the account has no {what} {id}; check my_services"));
            }
            State::Missing => "not listed yet".to_owned(),
            State::Waiting(status) => status,
        };
        if started.elapsed() + EVERY > watch.wait {
            return Ok(json!({
                "ready": false,
                "status": last,
                "waitedSeconds": started.elapsed().as_secs(),
                "note": watch.late,
            }));
        }
        tokio::time::sleep(EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{State, WATCHED, gpu_state, stopped_result, vps_state};

    fn reply(status: &str) -> serde_json::Value {
        json!({ "data": [
            { "userVpsId": 1, "status": "on", "ip": "203.0.113.1" },
            { "userVpsId": 570_059, "status": status, "ip": "203.0.113.10", "username": "ubuntu", "password": "secret" },
        ] })
    }

    #[test]
    fn the_vps_asked_about_is_read_and_its_password_is_not() {
        assert_eq!(
            vps_state(&reply("on"), 570_059),
            State::Ready {
                ip: Some("203.0.113.10".to_owned()),
                username: Some("ubuntu".to_owned()),
            }
        );
        assert_eq!(
            vps_state(&reply("provisioning"), 570_059),
            State::Waiting("provisioning".to_owned())
        );
        assert_eq!(
            vps_state(&reply("suspended"), 570_059),
            State::Wrong("suspended".to_owned())
        );
        assert_eq!(vps_state(&reply("on"), 7), State::Missing);
    }

    fn gpus(status: &str, ssh_host: Option<&str>) -> serde_json::Value {
        json!({ "data": [
            { "userGpuInstanceId": 100, "status": "terminated" },
            { "userGpuInstanceId": 101, "status": status, "publicIp": "203.0.113.20",
              "sshUser": "erpc", "sshHost": ssh_host },
        ] })
    }

    #[test]
    fn a_gpu_is_ready_only_once_it_is_active_and_takes_logins() {
        assert_eq!(
            gpu_state(&gpus("active", Some("erpc@203.0.113.20")), 101),
            State::Ready {
                ip: Some("203.0.113.20".to_owned()),
                username: Some("erpc".to_owned()),
            }
        );
        // Being set up, or active with nowhere to log in to yet: wait.
        assert_eq!(
            gpu_state(&gpus("provisioning", None), 101),
            State::Waiting("provisioning".to_owned())
        );
        assert_eq!(
            gpu_state(&gpus("active", None), 101),
            State::Waiting("active".to_owned())
        );
        // Taken back, failed or ended: waiting will not make it ready.
        for gone in ["preempted", "failed", "terminated", "stopping"] {
            assert_eq!(
                gpu_state(&gpus(gone, None), 101),
                State::Wrong(gone.to_owned()),
                "{gone}"
            );
        }
        assert_eq!(gpu_state(&gpus("active", None), 7), State::Missing);
    }

    fn stopped(family: &str, row: &serde_json::Value) -> serde_json::Value {
        let watch = WATCHED
            .iter()
            .find(|w| w.family == family)
            .expect("watched");
        let status = row["status"].as_str().unwrap_or_default().to_owned();
        let reply = json!({ "data": [row] });
        stopped_result(watch, &reply, 101, &status, 45)
    }

    #[test]
    fn a_gpu_that_did_not_start_says_why_and_who_chooses_next() {
        let note = |out: &serde_json::Value| out["note"].as_str().unwrap_or_default().to_owned();
        // No room for that GPU in that region: no charge, and the person
        // chooses between later, another region and On-Demand.
        let full = stopped(
            "gpu",
            &json!({ "userGpuInstanceId": 101, "status": "failed", "terminalReason": "capacity_unavailable" }),
        );
        assert_eq!(full["ready"], json!(false));
        assert_eq!(full["status"], json!("failed"));
        assert_eq!(full["reason"], json!("capacity_unavailable"));
        let said = note(&full);
        assert!(said.contains("Nothing was charged"), "{said}");
        assert!(
            said.contains("another region") && said.contains("On-Demand"),
            "{said}"
        );
        assert!(!said.contains("support"), "{said}");
        // A failure with no reason, or one this version does not know: no
        // charge, try again, and support if it keeps happening.
        for row in [
            json!({ "userGpuInstanceId": 101, "status": "failed" }),
            json!({ "userGpuInstanceId": 101, "status": "failed", "terminalReason": null }),
            json!({ "userGpuInstanceId": 101, "status": "failed", "terminalReason": "something_new" }),
            // Its first hour could not be charged.
            json!({ "userGpuInstanceId": 101, "status": "failed", "terminalReason": null,
                    "activatedAt": "2026-12-11T12:00:00.000Z", "spentEurCents": 0 }),
        ] {
            let out = stopped("gpu", &row);
            assert!(out.get("reason").is_none(), "{out}");
            let said = note(&out);
            assert!(said.contains("Nothing was charged"), "{said}");
            assert!(
                said.contains("try again") && said.contains("support"),
                "{said}"
            );
            assert!(!said.contains("another region"), "{said}");
        }
        // One that was ready before it failed has been charged, by the hours
        // spent or, without them, by having been ready.
        for row in [
            json!({ "userGpuInstanceId": 101, "status": "failed", "terminalReason": null,
                    "activatedAt": "2026-12-11T12:00:00.000Z", "spentEurCents": 78 }),
            json!({ "userGpuInstanceId": 101, "status": "failed", "terminalReason": null,
                    "activatedAt": "2026-12-11T12:00:00.000Z" }),
        ] {
            let said = note(&stopped("gpu", &row));
            assert!(!said.contains("Nothing was charged"), "{said}");
            assert!(
                said.contains("is charged") && said.contains("support"),
                "{said}"
            );
        }
        // A Spot GPU taken back keeps its own words; a VPS is not changed.
        let taken = stopped(
            "gpu",
            &json!({ "userGpuInstanceId": 101, "status": "preempted" }),
        );
        assert!(note(&taken).contains("preempted"), "{taken}");
        assert!(taken.get("reason").is_none(), "{taken}");
        let vps = stopped("vps", &json!({ "userVpsId": 101, "status": "suspended" }));
        assert!(
            note(&vps).contains("ERPC support can look into it"),
            "{vps}"
        );
    }

    #[tokio::test]
    async fn only_a_vps_or_a_gpu_is_waited_for_and_by_its_own_id() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let other = json!({ "family": "grpc", "userGrpcId": 1 });
        let refused = super::wait_until_ready(&client, &token, &other).await;
        assert!(refused.unwrap_err().contains("a VPS or a GPU"));
        // A GPU is named by its own id, not a VPS's.
        let wrong_id = json!({ "family": "gpu", "userVpsId": 1 });
        assert_eq!(
            super::wait_until_ready(&client, &token, &wrong_id).await,
            Err("userGpuInstanceId is needed: the start's result gives it".to_owned())
        );
    }
}
