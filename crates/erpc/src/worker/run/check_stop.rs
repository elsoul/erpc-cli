// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::spawn_watch::stopped_by_ctrl_c;
use super::{
    Duration, Hold, Instant, Lang, Manifest, Outcome, Running, SETTLE, json, probe, said_in,
};

/// Starts, waits for health or the timeout (or Ctrl-C, when lines are
/// `taken`), stops, and reports.
pub(super) async fn check_and_stop(
    json: bool,
    m: &Manifest,
    app: Running,
    interrupt: Option<&mut Hold>,
) -> Outcome {
    // The reason is English in `--json` output, which scripts read.
    let lang = if json {
        Lang::En
    } else {
        crate::cli::i18n::lang()
    };
    let started = Instant::now();
    let health = m.run.health.as_ref();
    let timeout = Duration::from_secs(u64::from(health.map_or(30, |h| h.timeout_secs)));
    let url = health.and_then(|h| h.http.as_deref());
    let mut ctrl_c = std::pin::pin!(stopped_by_ctrl_c(interrupt));
    let verdict = loop {
        // Asked before the app is looked at, as in `watch`.
        let up = match url {
            Some(url) => probe(url),
            None => started.elapsed() >= SETTLE,
        };
        if let Ok(Some(status)) = app.ended().await {
            break Err(said_in!(lang, t!("worker_run.check.ended", status)));
        }
        if up {
            break Ok(());
        }
        if started.elapsed() >= timeout {
            break Err(said_in!(
                lang,
                t!("worker_run.check.timeout", secs = timeout.as_secs())
            ));
        }
        tokio::select! {
            () = &mut ctrl_c => break Err(said_in!(lang, t!("worker_run.check.interrupted"))),
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    };
    app.done().await;
    let after = started.elapsed();
    if json {
        crate::print_json(&json!({
            "name": m.name,
            "healthy": verdict.is_ok(),
            "after_ms": u64::try_from(after.as_millis()).unwrap_or(u64::MAX),
            "reason": verdict.as_ref().err(),
        }));
    }
    match verdict {
        Ok(()) if json => Outcome::Done(String::new()),
        Ok(()) => {
            let secs = format!("{:.1}", after.as_secs_f64());
            let text = t!("worker_run.check.healthy", name = m.name, secs);
            Outcome::Done(
                crate::cli::ui::Report::new()
                    .done(text.clone())
                    .or_plain(text),
            )
        }
        Err(why) if json => {
            let _ = why;
            Outcome::Problems(String::new())
        }
        Err(why) => {
            let text = t!("worker_run.check.failed", name = m.name, why);
            Outcome::Problems(
                crate::cli::ui::Report::new()
                    .marked("🩺", text.clone())
                    .or_plain(text),
            )
        }
    }
}
