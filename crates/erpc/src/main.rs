// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc` command line entry point.
//!
//! Runtime startup, signer cleanup and graceful session-rotation shutdown live
//! here; command-line syntax, output and dispatch live under [`cli`], and host
//! store selection lives in [`account::store`].

#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

#[macro_use]
mod cli;
mod account;
mod ai;
mod chains;
mod federation;
mod gpu;
mod node;
mod rpc;
mod runner;
mod storage;
mod worker;

pub(crate) use account::store::store_for;
pub(crate) use cli::args::{Cli, Command};
pub(crate) use cli::output::json_mode;
#[cfg(test)]
pub(crate) use cli::output::{emit_json_record, finish};
pub(crate) use cli::output::{print_json, print_line};
pub(crate) use cli::parse::command_reference;

use cli::output::{exit, lost_output};

/// Wipes Solana signer files an erpc stopped part way left behind (one
/// killed with SIGKILL, or by a power cut), and says so.
fn sweep_signers() {
    let Ok(state) = account::session::state_dir() else {
        return;
    };
    for dir in erpc_chain_solana::cli::sweep(&state) {
        cli::interrupt::say(&format!(
            "erpc: wiped signer key files an earlier erpc left behind ({})",
            dir.display()
        ));
    }
}

/// The stack erpc's work runs on. The command line and the commands'
/// futures need about a megabyte in a debug build, which is all Windows
/// gives a program's first thread: `erpc config path` overflowed it there.
/// The work runs on a thread of its own with room to spare instead.
const STACK: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    cli::interrupt::install();
    sweep_signers();
    let worker = std::thread::Builder::new()
        .name("erpc".to_owned())
        .stack_size(STACK)
        .spawn(|| run_to_end(cli::dispatch::run()));
    let code = match worker.map(std::thread::JoinHandle::join) {
        Ok(Ok(Ok(code))) => code,
        // A panic has printed itself already.
        Ok(Err(_)) => ExitCode::from(exit::FAILURE),
        Ok(Ok(Err(e))) | Err(e) => {
            cli::interrupt::say(&format!("error: could not start: {e}"));
            ExitCode::from(exit::FAILURE)
        }
    };
    // Output that did not arrive is a command that did not do what it was
    // asked, whatever it returned.
    if let Some(e) = lost_output() {
        cli::interrupt::say(&format!("error: could not write the output: {e}"));
        return ExitCode::from(exit::FAILURE);
    }
    code
}

/// Runs `work` on a single-threaded runtime and returns as soon as it is
/// done, without waiting for what is still on the runtime's blocking pool.
/// A read from 1Password that the operator gave up on -- Ctrl-C on the
/// splash while `op` waits for the app's approval -- can block there for as
/// long as nobody answers, and dropping the runtime would hold the shell's
/// prompt back until it did.
///
/// The one thing waited for is a session rotation under way: its old
/// refresh token is already spent, so leaving before the new one is saved
/// or parked would sign the account out. From then on no rotation starts.
/// Ctrl-C during that wait goes to [`cli::interrupt`], which parks the
/// session rather than wait for a store that does not answer.
fn run_to_end<F: std::future::Future>(work: F) -> std::io::Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let output = runtime.block_on(work);
    let leaving = erpc_auth::session::Leaving::start();
    if leaving.rotating() {
        cli::interrupt::say("erpc: saving the refreshed session before leaving");
        runtime.block_on(leaving.settled());
    }
    runtime.shutdown_background();
    Ok(output)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use erpc_auth::session::Refresher;
    use erpc_auth::{
        Audience, CredKey, Credential, CredentialStore, HttpError, StoreError, StoreKind,
        current_session,
    };
    use secrecy::{ExposeSecret as _, SecretString};

    use super::run_to_end;

    /// Taken by every test that runs [`run_to_end`]. It stops rotations
    /// from starting while it leaves, for the whole process, so one test
    /// leaving would refuse another's rotation.
    static LEAVING: Mutex<()> = Mutex::new(());

    #[test]
    fn leaving_does_not_wait_for_work_left_on_the_blocking_pool() {
        let _leaving = LEAVING.lock().expect("not poisoned");
        let started = Instant::now();
        let answer = run_to_end(async {
            // A store read nobody is waiting for any more.
            drop(tokio::task::spawn_blocking(|| {
                std::thread::sleep(Duration::from_secs(5));
            }));
            tokio::task::yield_now().await;
            42
        })
        .expect("a runtime");
        assert_eq!(answer, 42);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "waited {:?}",
            started.elapsed()
        );
    }

    fn session(tag: &str) -> Credential {
        Credential {
            access_token: SecretString::from(format!("acc.{tag}.s")),
            refresh_token: SecretString::from(format!("ref.{tag}.s")),
            expires_at: 1_000,
        }
    }

    /// Rotates any session into `session("NEW")`, a moment after it is
    /// asked.
    #[derive(Clone, Default)]
    struct SlowIssuer {
        asked: Arc<AtomicBool>,
    }

    impl Refresher for SlowIssuer {
        fn refresh(
            &self,
            _audience: Audience,
            _refresh_token: &SecretString,
            _now: i64,
        ) -> impl Future<Output = Result<Credential, HttpError>> + Send {
            self.asked.store(true, Ordering::SeqCst);
            async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok(session("NEW"))
            }
        }
    }

    struct MemoryStore {
        held: Mutex<Credential>,
    }

    impl MemoryStore {
        fn refresh_token(&self) -> String {
            let held = self.held.lock().expect("not poisoned");
            held.refresh_token.expose_secret().to_owned()
        }
    }

    impl CredentialStore for MemoryStore {
        fn load(&self, _key: &CredKey) -> Result<Option<Credential>, StoreError> {
            Ok(Some(self.held.lock().expect("not poisoned").clone()))
        }
        fn save(&self, _key: &CredKey, cred: &Credential) -> Result<(), StoreError> {
            *self.held.lock().expect("not poisoned") = cred.clone();
            Ok(())
        }
        fn delete(&self, _key: &CredKey) -> Result<(), StoreError> {
            Ok(())
        }
        fn kind(&self) -> StoreKind {
            StoreKind::OnePasswordDesktop
        }
    }

    #[test]
    fn leaving_waits_for_a_session_rotation_under_way() {
        // Ctrl-C on the splash while an expiring session is refreshed. The
        // issuer has spent the old refresh token, so leaving before the new
        // one is saved signs the account out.
        let _leaving = LEAVING.lock().expect("not poisoned");
        let dir = tempfile::tempdir().expect("a temporary directory");
        let store = Arc::new(MemoryStore {
            held: Mutex::new(session("OLD")),
        });
        let issuer = SlowIssuer::default();
        let key = CredKey::new(crate::account::session::LOGIN_AUDIENCE, "alice");
        run_to_end(async {
            let mut asking =
                std::pin::pin!(current_session(&issuer, &store, &key, dir.path(), 2_000));
            while !issuer.asked.load(Ordering::SeqCst) {
                tokio::select! {
                    _ = &mut asking => panic!("done before the caller stopped waiting"),
                    () = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
            }
            // The caller gives up here, with the refresh still out.
        })
        .expect("a runtime");
        assert_eq!(store.refresh_token(), "ref.NEW.s");
    }
}
