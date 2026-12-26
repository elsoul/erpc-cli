// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The app `erpc worker run` started, stopped with erpc.
//!
//! A signal may be sent to erpc alone (`kill <pid>`, a supervisor), and the
//! app would then run on after it, its port taken. So erpc passes on what it
//! was asked with, waits for the app to end, and kills it when it does not.
//! The thread that answers signals ([`crate::cli::interrupt`]) does that
//! too, so the app is where that thread finds it: erpc runs one at a time.
//! Once that thread is ending erpc, the app and how it ends are its own: the
//! run neither judges the app nor kills it, and waits ([`unless_ending`]).
//!
//! A `SIGKILL` runs nothing of erpc's: the app outlives that one.

use std::cell::Cell;
use std::process::{Child, ChildStdin, Command, ExitStatus};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use tokio::time::Instant;

use crate::cli::interrupt::Asked;

/// How long the app is given to stop on its own, before it is killed; and,
/// when the signal was not passed on to it, before it is sent one
/// ([`Running::finish`]).
const STOP_GRACE: Duration = Duration::from_secs(10);

/// How long erpc waits for the app before it says that it does, and that
/// asking again kills it. Until it has said so nothing counts as asking
/// again.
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

/// Resolves at once, unless erpc is ending: then never. The thread that
/// answers signals ends erpc by the signal, and nothing the run would still
/// say or do of an app that thread is stopping holds.
pub(crate) async fn unless_ending() {
    // The lock is not held across the wait.
    let ending = state().ending;
    if ending {
        core::future::pending::<()>().await;
    }
}

/// An app erpc started.
#[derive(Clone)]
pub(crate) struct Running(Arc<App>);

struct App {
    child: Mutex<Child>,
    /// Set once it was asked to stop.
    stopping: Mutex<Option<Stopping>>,
}

/// How an app was asked to stop.
#[derive(Clone, Copy)]
struct Stopping {
    since: Instant,
    /// Whether erpc sent it the signal ([`Running::pass_on`]).
    passed: bool,
    /// Whether erpc has said that it waits, and that asking again kills the
    /// app.
    told: bool,
}

impl Stopping {
    /// How long after it was asked the app is killed, at the most.
    fn limit(self) -> Duration {
        if self.passed || cfg!(not(unix)) {
            STOP_GRACE
        } else {
            // Sent a SIGTERM first, and given as long again.
            STOP_GRACE * 2
        }
    }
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
            stopping: Mutex::new(None),
        }));
        state.app = Some(app.clone());
        Ok(app)
    }

    fn child(&self) -> MutexGuard<'_, Child> {
        self.0.child.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stopping(&self) -> MutexGuard<'_, Option<Stopping>> {
        self.0
            .stopping
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn id(&self) -> u32 {
        self.child().id()
    }

    /// The app's standard input, once.
    pub(crate) fn stdin(&self) -> Option<ChildStdin> {
        self.child().stdin.take()
    }

    /// How the app ended, if it has. Never resolves when erpc is ending
    /// ([`unless_ending`]).
    pub(crate) async fn ended(&self) -> std::io::Result<Option<ExitStatus>> {
        let ended = self.child().try_wait();
        unless_ending().await;
        ended
    }

    /// Kills the app, unless it has ended.
    pub(crate) fn kill(&self) {
        let mut child = self.child();
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Kills the app once the run has made up its mind about it. Held
    /// against [`ending`]: a signal that came first has the app, and this
    /// never resolves; one that comes later finds none to stop.
    pub(crate) async fn done(&self) {
        {
            let mut state = state();
            if !state.ending {
                state.app = None;
                self.kill();
            }
        }
        unless_ending().await;
    }

    /// Asks the app to stop for a Ctrl-C the run took itself, since it has
    /// more to do once the app has stopped, and waits for it as
    /// [`Self::finish`] does. A further Ctrl-C kills the app and not erpc:
    /// the caller keeps it from ending erpc ([`crate::cli::interrupt::Claim`]).
    pub(crate) async fn stop(&self) {
        self.ask(Asked::Interrupt);
        let stops = self.finish(async || {
            crate::cli::interrupt::ctrl_c().await;
            Asked::Interrupt
        });
        // Looked at before each step of `stops`, which wakes this often
        // enough: from then on the app is the other thread's to wait for.
        let ending = core::future::poll_fn(|_| {
            if state().ending {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        tokio::select! {
            biased;
            () = ending => {}
            () = stops => {}
        }
        unless_ending().await;
    }

    /// Asks the app to stop, as erpc was `asked`. One that was asked before
    /// is not asked twice, since it may then drop what it does to end well:
    /// it is killed when this counts as asking again, else left to its time.
    pub(crate) fn ask(&self, asked: Asked) {
        let mut stopping = self.stopping();
        match *stopping {
            Some(before) => {
                if before.told && asks_again(asked) {
                    self.kill();
                }
            }
            None => {
                *stopping = Some(Stopping {
                    since: Instant::now(),
                    passed: self.pass_on(asked),
                    told: false,
                });
            }
        }
    }

    /// Passes on to the app the signal erpc was asked with. `false` when it
    /// is not sent: a Ctrl-C typed at the terminal reaches the app as it
    /// reaches erpc. Where there are no signals none is sent.
    fn pass_on(&self, asked: Asked) -> bool {
        #[cfg(unix)]
        if asked != Asked::Interrupt || !at_the_terminal() {
            self.send(asked);
            return true;
        }
        #[cfg(not(unix))]
        let _ = (self, asked);
        false
    }

    /// Waits for an app that was asked to stop ([`Self::ask`]), and kills it
    /// when it does not end in time, or when `again`, which resolves each
    /// time erpc is asked to stop, does after erpc has said that asking
    /// again kills it.
    ///
    /// One the signal was not passed on to is asked before it is killed, with
    /// SIGTERM: a Ctrl-C sent to erpc alone, while it is in the terminal's
    /// foreground, looks the same as one typed there.
    pub(crate) async fn finish(&self, mut again: impl AsyncFnMut() -> Asked) {
        let Some(stopping) = *self.stopping() else {
            return;
        };
        let told = Cell::new(stopping.told);
        let ends = async {
            if !told.get() {
                if self.gone_by(stopping.since + QUIET).await {
                    return;
                }
                if stopping.since.elapsed() < stopping.limit() {
                    told.set(true);
                    if let Some(stopping) = &mut *self.stopping() {
                        stopping.told = true;
                    }
                    let secs = stopping.limit().as_secs();
                    crate::cli::interrupt::say(&t!("worker_run.stopping", secs));
                }
            }
            if self.gone_by(stopping.since + STOP_GRACE).await {
                return;
            }
            #[cfg(unix)]
            if !stopping.passed {
                self.send(Asked::Terminate);
                if self.gone_by(Instant::now() + STOP_GRACE).await {
                    return;
                }
            }
            self.kill();
        };
        let asked_again = async {
            // Whatever comes before erpc has said so is taken here, and
            // dropped.
            while !(asks_again(again().await) && told.get()) {}
        };
        tokio::select! {
            // What has come is taken before anything is said.
            biased;
            () = asked_again => self.kill(),
            () = ends => {}
        }
    }

    /// Whether the app has ended, by `limit` at the latest.
    async fn gone_by(&self, limit: Instant) -> bool {
        loop {
            if !matches!(self.child().try_wait(), Ok(None)) {
                return true;
            }
            if Instant::now() >= limit {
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

/// Whether a further request to stop, of an app that was asked already, is
/// one to kill it. A terminal that closes is not: its shell and the system
/// each send a SIGHUP, however far apart, and nobody is there to read what
/// erpc says of asking again.
fn asks_again(asked: Asked) -> bool {
    asked != Asked::HangUp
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

    /// Waits for the app as when erpc is asked to stop once.
    async fn finish(app: &Running) {
        app.finish(async || core::future::pending().await).await;
    }

    // On a paused clock the time an app is given passes at once.
    #[tokio::test(start_paused = true)]
    async fn an_app_that_does_not_stop_in_time_is_killed() {
        let dir = tempfile::tempdir().expect("a directory");
        let app = app(dir.path(), "trap '' TERM");
        let started = Instant::now();
        app.ask(Asked::Terminate);
        finish(&app).await;
        assert_eq!(status(&app).signal(), Some(9));
        assert_eq!(started.elapsed().as_secs(), 10);
    }

    /// A Ctrl-C at the terminal reaches the app without erpc; one that did
    /// not is still asked before it is killed, which takes as long again as
    /// erpc says.
    #[tokio::test(start_paused = true)]
    async fn an_app_the_signal_was_not_passed_on_to_is_asked_before_it_is_killed() {
        for (script, signal, secs) in [("", 15, 10..=20), ("trap '' TERM", 9, 20..=20)] {
            let dir = tempfile::tempdir().expect("a directory");
            let app = app(dir.path(), script);
            let not_passed = Stopping {
                since: Instant::now(),
                passed: false,
                told: false,
            };
            *app.stopping() = Some(not_passed);
            finish(&app).await;
            assert_eq!(status(&app).signal(), Some(signal));
            assert!(secs.contains(&not_passed.since.elapsed().as_secs()));
            assert_eq!(not_passed.limit().as_secs(), 20, "as erpc says");
        }
    }
}
