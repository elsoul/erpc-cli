// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The app `erpc worker run` started, stopped with erpc.
//!
//! A signal may be sent to erpc alone (`kill <pid>`, a supervisor), and the
//! app would then run on after it, its port taken. So erpc passes on what it
//! was asked with, waits for the app to end, and kills it when it does not.
//! The thread that answers signals ([`crate::cli::interrupt`]) does that
//! too, so the app is where that thread finds it: erpc runs one at a time.
//!
//! A `SIGKILL` runs nothing of erpc's: the app outlives that one.

use std::process::{Child, ChildStdin, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::cli::interrupt::Asked;

/// How long the app is given to stop on its own, before it is killed.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// How long erpc waits for the app before it says that it does.
const QUIET: Duration = Duration::from_secs(1);

/// The app, and whether erpc is ending: no app is started from then on.
struct State {
    ending: bool,
    app: Option<Running>,
}

static STATE: Mutex<State> = Mutex::new(State {
    ending: false,
    app: None,
});

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An app erpc started.
#[derive(Clone)]
pub(crate) struct Running(Arc<App>);

struct App {
    child: Mutex<Child>,
    /// Whether it was asked to stop.
    asked: AtomicBool,
}

impl Running {
    /// Starts the app. Held against [`ending`] while it does, so that none
    /// is started unseen by it, or after it.
    pub(crate) fn start(command: &mut Command) -> std::io::Result<Self> {
        let mut state = state();
        if state.ending {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let app = Self(Arc::new(App {
            child: Mutex::new(command.spawn()?),
            asked: AtomicBool::new(false),
        }));
        state.app = Some(app.clone());
        Ok(app)
    }

    fn child(&self) -> MutexGuard<'_, Child> {
        self.0.child.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn id(&self) -> u32 {
        self.child().id()
    }

    /// The app's standard input, once.
    pub(crate) fn stdin(&self) -> Option<ChildStdin> {
        self.child().stdin.take()
    }

    /// How the app ended, if it has. Never when erpc is ending: how the app
    /// ended is then erpc's own doing, and the thread that answers signals
    /// ends erpc, by the signal.
    pub(crate) async fn ended(&self) -> std::io::Result<Option<ExitStatus>> {
        let ended = self.child().try_wait()?;
        if ended.is_some() && state().ending {
            core::future::pending::<()>().await;
        }
        Ok(ended)
    }

    /// Kills the app, unless it has ended.
    pub(crate) fn kill(&self) {
        let mut child = self.child();
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Asks the app to stop with the signal erpc was asked with, then waits
    /// for it, and kills it when it does not end in time.
    pub(crate) async fn stop(&self, asked: Asked) {
        let passed = self.pass_on(asked);
        self.finish(passed).await;
    }

    /// Passes on to the app the signal erpc was asked with. `false` when it
    /// is not sent: a Ctrl-C typed at the terminal reaches the app as it
    /// reaches erpc, and an app that is asked twice may drop what it does to
    /// end well. Where there are no signals none is sent. An app that was
    /// asked before is killed: whoever asks erpc again will not wait.
    pub(crate) fn pass_on(&self, asked: Asked) -> bool {
        if self.0.asked.swap(true, Ordering::SeqCst) {
            self.kill();
            return true;
        }
        #[cfg(unix)]
        {
            if asked == Asked::Interrupt && at_the_terminal() {
                return false;
            }
            self.send(asked);
            true
        }
        #[cfg(not(unix))]
        {
            let _ = asked;
            false
        }
    }

    /// Waits for an app that was asked to stop, and kills it when it does
    /// not end in time. One the signal was not `passed` on to is asked
    /// first, with SIGTERM: a Ctrl-C sent to erpc alone, while it is in the
    /// terminal's foreground, looks the same as one typed there.
    pub(crate) async fn finish(&self, passed: bool) {
        if self.gone_in(QUIET).await {
            return;
        }
        crate::cli::interrupt::say(&t!("worker_run.stopping", secs = STOP_GRACE.as_secs()));
        if self.gone_in(STOP_GRACE.saturating_sub(QUIET)).await {
            return;
        }
        #[cfg(unix)]
        if !passed {
            self.send(Asked::Terminate);
            if self.gone_in(STOP_GRACE).await {
                return;
            }
        }
        #[cfg(not(unix))]
        let _ = passed;
        self.kill();
    }

    async fn gone_in(&self, limit: Duration) -> bool {
        let started = tokio::time::Instant::now();
        loop {
            if !matches!(self.child().try_wait(), Ok(None)) {
                return true;
            }
            if started.elapsed() >= limit {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Sends the signal `asked` is. The child is waited for only under the
    /// same lock, so its id is never one the system gave to another process.
    #[cfg(unix)]
    fn send(&self, asked: Asked) {
        use rustix::process::{Pid, Signal, kill_process};
        let mut child = self.child();
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        let signal = match asked {
            Asked::Interrupt => Signal::INT,
            Asked::Terminate => Signal::TERM,
            Asked::HangUp => Signal::HUP,
        };
        if let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
            let _ = kill_process(pid, signal);
        }
    }
}

/// Whether erpc is in the foreground of its terminal, where a Ctrl-C goes to
/// the app it started too, in the same process group.
#[cfg(unix)]
fn at_the_terminal() -> bool {
    std::fs::File::open("/dev/tty").is_ok_and(|tty| {
        rustix::termios::tcgetpgrp(&tty).is_ok_and(|group| group == rustix::process::getpgrp())
    })
}

/// For the thread that answers signals, once erpc is to end: the app to
/// stop, if one runs. None is started after this.
pub(crate) fn ending() -> Option<Running> {
    let mut state = state();
    state.ending = true;
    state.app.clone()
}

/// Kills the app, for a panic that ends erpc. It never waits: an app that is
/// held elsewhere is left alone.
pub(crate) fn kill_now() {
    if let Ok(state) = STATE.try_lock()
        && let Some(app) = &state.app
        && let Ok(mut child) = app.0.child.try_lock()
    {
        let _ = child.kill();
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    /// A shell running `script` in `dir`, once it says it is ready.
    fn app(dir: &std::path::Path, script: &str) -> Running {
        let script = format!("{script}\necho > ready\nwhile :; do sleep 0.05; done");
        let app = Running::start(Command::new("sh").args(["-c", &script]).current_dir(dir))
            .expect("a shell");
        while !dir.join("ready").exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        app
    }

    fn status(app: &Running) -> ExitStatus {
        app.child().try_wait().expect("a status").expect("ended")
    }

    // On a paused clock the time an app is given passes at once.
    #[tokio::test(start_paused = true)]
    async fn an_app_that_does_not_stop_in_time_is_killed() {
        let dir = tempfile::tempdir().expect("a directory");
        let app = app(dir.path(), "trap '' TERM");
        app.stop(Asked::Terminate).await;
        assert_eq!(status(&app).signal(), Some(9));
    }

    /// A Ctrl-C at the terminal reaches the app without erpc; one that did
    /// not is still asked before it is killed.
    #[tokio::test(start_paused = true)]
    async fn an_app_the_signal_was_not_passed_on_to_is_asked_before_it_is_killed() {
        let dir = tempfile::tempdir().expect("a directory");
        let app = app(dir.path(), "");
        app.finish(false).await;
        assert_eq!(status(&app).signal(), Some(15));
    }
}
