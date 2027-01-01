// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Supervisor {
    /// Answers what is asked, waiting a moment for it.
    pub(super) fn serve(&mut self, rx: &Receiver<Asked>) {
        let Ok((request, reply)) = rx.recv_timeout(Duration::from_millis(200)) else {
            return;
        };
        let answer = match self.handle(request) {
            Ok(()) => Reply {
                ok: true,
                error: None,
                status: Some(self.status()),
            },
            Err(why) => Reply {
                ok: false,
                error: Some(why),
                status: Some(self.status()),
            },
        };
        let _ = reply.send(answer);
    }

    pub(super) fn handle(&mut self, request: Request) -> Result<(), String> {
        match request {
            Request::Status {} => Ok(()),
            Request::Unlock { secrets, key } => {
                let parsed = match key {
                    Some(bytes) => Some(parse_held_key(&bytes)?),
                    None => None,
                };
                self.secrets = secrets;
                self.keys.clear();
                if let Some((pubkey, held)) = parsed {
                    self.keys.insert(pubkey, held);
                }
                self.reason = None;
                say(&format!(
                    "unlocked: key {}, {} secret(s)",
                    if self.keys.is_empty() {
                        "not given"
                    } else {
                        "held"
                    },
                    self.secrets.len()
                ));
                if self.wanted && self.running.is_none() {
                    self.next_start = None;
                }
                Ok(())
            }
            Request::PatchSecrets { set, unset, key } => {
                let parsed = match key {
                    Some(bytes) => Some(parse_held_key(&bytes)?),
                    None => None,
                };
                if let Some((pubkey, held)) = parsed {
                    self.keys.insert(pubkey, held);
                }
                for name in &unset {
                    self.secrets.remove(name);
                }
                for (name, value) in set {
                    self.secrets.insert(name, value);
                }
                self.reason = None;
                say(&format!(
                    "patched secrets: key {}, {} secret(s)",
                    if self.keys.is_empty() {
                        "not given"
                    } else {
                        "held"
                    },
                    self.secrets.len()
                ));
                if self.wanted && self.running.is_none() {
                    self.next_start = None;
                }
                Ok(())
            }
            Request::Lock {} => {
                // A lock is a stop that also forgets. Without `want(false)`
                // the next tick started an app that needs no key or secret
                // straight back up, and so did the agent after a restart,
                // since the wanted state is persisted.
                self.want(false);
                self.stop_app();
                self.secrets.clear();
                self.keys.clear();
                say("locked: the key and the secrets are forgotten");
                Ok(())
            }
            Request::Start {} => {
                self.want(true);
                if self.running.is_none() {
                    self.pause = FIRST_PAUSE;
                    self.next_start = None;
                    self.start_app();
                }
                self.reason.clone().map_or(Ok(()), Err)
            }
            Request::Stop {} => {
                self.want(false);
                self.stop_app();
                Ok(())
            }
            Request::Restart {} => {
                self.want(true);
                self.stop_app();
                self.pause = FIRST_PAUSE;
                self.next_start = None;
                self.start_app();
                self.reason.clone().map_or(Ok(()), Err)
            }
        }
    }

    pub(super) fn want(&mut self, wanted: bool) {
        self.wanted = wanted;
        let _ = std::fs::write(
            server::wanted_file(&self.state_dir),
            if wanted { "1\n" } else { "0\n" },
        );
    }

    /// Restarts an app that ended, and probes the one running.
    pub(super) fn tick(&mut self) {
        if let Some(running) = &mut self.running {
            match running.child.try_wait() {
                Ok(Some(status)) => {
                    let up = running.started.elapsed();
                    say(&format!("the app ended after {}s: {status}", up.as_secs()));
                    self.last_exit = Some(status.to_string());
                    self.running = None;
                    self.pause = if up >= STEADY {
                        FIRST_PAUSE
                    } else {
                        (self.pause * 2).min(LONGEST_PAUSE)
                    };
                    if self.wanted {
                        self.next_start = Some(Instant::now() + self.pause);
                    }
                }
                Ok(None) => probe(running),
                Err(e) => say(&format!("could not ask after the app: {e}")),
            }
        }
        if self.running.is_none()
            && self.wanted
            && self.next_start.is_none_or(|at| Instant::now() >= at)
        {
            self.next_start = None;
            if self.start_app() {
                self.restarts += u32::from(self.last_exit.is_some());
            } else {
                // Retried when something changes: an unlock, a start, a
                // new release.
                self.next_start = Some(Instant::now() + LONGEST_PAUSE);
            }
        }
    }

    /// The release `current` points at, and its launch file.
    pub(super) fn current(&self) -> Result<(String, PathBuf, Launch), String> {
        let link = self.dir.join("current");
        let release_dir = std::fs::canonicalize(&link)
            .map_err(|_| "there is no current release yet".to_owned())?;
        let release = release_dir
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| erpc_worker::release::is_id(n))
            .ok_or_else(|| format!("{} is not a release", release_dir.display()))?
            .to_owned();
        let text = std::fs::read_to_string(release_dir.join(server::LAUNCH_FILE))
            .map_err(|e| format!("could not read {}: {e}", server::LAUNCH_FILE))?;
        Ok((release, release_dir, Launch::parse(&text)?))
    }

    /// Why the app cannot start now, when it cannot.
    pub(super) fn missing(&self, launch: &Launch) -> Option<String> {
        if let Some(pubkey) = &launch.pubkey
            && !self.keys.contains_key(pubkey)
        {
            return Some("locked: the trading key has not been handed over".to_owned());
        }
        let absent: Vec<&str> = launch
            .secrets
            .iter()
            .filter(|n| !self.secrets.contains_key(*n))
            .map(String::as_str)
            .collect();
        (!absent.is_empty()).then(|| format!("locked: no value for {}", absent.join(", ")))
    }

    /// Starts the app from `current`. Says why not, in `reason`, when it
    /// cannot.
    pub(super) fn start_app(&mut self) -> bool {
        let (release, release_dir, launch) = match self.current() {
            Ok(found) => found,
            Err(why) => {
                self.reason = Some(why);
                return false;
            }
        };
        if let Some(why) = self.missing(&launch) {
            self.reason = Some(why);
            return false;
        }
        // Nothing of ours runs now, so an answer on the health port comes
        // from another program: the app could not listen there, and the
        // probe would take that program's answer for the app's and call a
        // start healthy that had already failed.
        if let Some(port) = launch.health.http.as_deref().and_then(server::listened_on) {
            let why = server::port_taken(port, None);
            // Said in the log as well as in the status: once, when the
            // reason appears or changes, since the start is tried again
            // every minute.
            if self.reason.as_deref() != Some(why.as_str()) {
                say(&format!("not starting {release}: {why}"));
            }
            self.reason = Some(why);
            return false;
        }
        let mut command = Command::new(release_dir.join(&launch.bin));
        command
            .args(&launch.args)
            .current_dir(&release_dir)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", &self.state_dir)
            .env("LANG", "C.UTF-8")
            .env("ERPC_WORKER_STATE_DIR", &self.state_dir)
            .envs(
                self.secrets
                    .iter()
                    .filter(|(k, _)| launch.secrets.iter().any(|s| s == *k))
                    .map(|(k, v)| (k, v.as_str())),
            )
            .envs(&launch.vars)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        if let Some(pubkey) = &launch.pubkey {
            command
                .env("ERPC_WORKER_KEY_FD", "0")
                .env("ERPC_WORKER_PUBKEY", pubkey)
                .stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(e) => {
                self.reason = Some(format!("could not start {}: {e}", launch.bin));
                return false;
            }
        };
        if let Some(pubkey) = &launch.pubkey {
            let handed = match (child.stdin.take(), self.keys.get(pubkey)) {
                (Some(mut pipe), Some(key)) => pipe.write_all(&key[..]).is_ok(),
                _ => false,
            };
            if !handed {
                let _ = child.kill();
                let _ = child.wait();
                self.reason = Some("could not hand the key to the app".to_owned());
                return false;
            }
        }
        say(&format!("started {release} (pid {})", child.id()));
        self.reason = None;
        self.running = Some(Running {
            child,
            release,
            started: Instant::now(),
            health_url: launch.health.http,
            healthy: false,
            last_probe: None,
        });
        true
    }

    /// Asks the app to stop, and kills it when it does not.
    pub(super) fn stop_app(&mut self) {
        let Some(mut running) = self.running.take() else {
            return;
        };
        let pid = rustix::process::Pid::from_raw(i32::try_from(running.child.id()).unwrap_or(0));
        if let Some(pid) = pid {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let asked = Instant::now();
        while asked.elapsed() < STOP_GRACE {
            if let Ok(Some(_)) = running.child.try_wait() {
                say(&format!("stopped {}", running.release));
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = running.child.kill();
        let _ = running.child.wait();
        say(&format!(
            "killed {}: it did not stop in {}s",
            running.release,
            STOP_GRACE.as_secs()
        ));
    }

    pub(super) fn status(&self) -> Status {
        let locked = self
            .current()
            .ok()
            .and_then(|(_, _, launch)| self.missing(&launch));
        let state = match (&self.running, &locked) {
            (Some(r), _) if r.healthy => "running",
            (Some(_), _) => "starting",
            (None, Some(_)) => "locked",
            (None, None) if self.wanted && self.next_start.is_some() => "waiting",
            (None, None) => "stopped",
        };
        Status {
            state: state.to_owned(),
            healthy: self.running.as_ref().is_some_and(|r| r.healthy),
            wanted: self.wanted,
            key_held: !self.keys.is_empty(),
            held_pubkeys: self.keys.keys().cloned().collect(),
            secrets_held: self.secrets.keys().cloned().collect(),
            release: self.running.as_ref().map(|r| r.release.clone()),
            pid: self.running.as_ref().map(|r| r.child.id()),
            up_secs: self.running.as_ref().map(|r| r.started.elapsed().as_secs()),
            restarts: self.restarts,
            last_exit: self.last_exit.clone(),
            reason: locked.or_else(|| self.reason.clone()),
        }
    }
}

/// Probes a running app: every second until it is healthy, then every five.
pub(super) fn probe(running: &mut Running) {
    let every = if running.healthy {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(1)
    };
    if running.last_probe.is_some_and(|at| at.elapsed() < every) {
        return;
    }
    running.last_probe = Some(Instant::now());
    let healthy = match &running.health_url {
        Some(url) => server::probe(url),
        None => running.started.elapsed() >= SETTLE,
    };
    if healthy != running.healthy {
        say(&format!(
            "{} is {}",
            running.release,
            if healthy { "healthy" } else { "not healthy" }
        ));
    }
    running.healthy = healthy;
}
