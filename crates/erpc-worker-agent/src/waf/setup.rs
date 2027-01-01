// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Serving {
    /// Writes the stats file, saying once when it cannot be.
    pub(super) fn write_stats(&self) {
        let shared = &self.shared;
        let banned = shared.limits().banned_now(shared.now());
        let stats = shared.counters.snapshot(&self.since, banned);
        let path = Path::new(&shared.config.stats_path);
        match stats::write(path, &stats) {
            Ok(()) => self.stats_failed.store(false, Ordering::Relaxed),
            Err(error) => {
                if !self.stats_failed.swap(true, Ordering::Relaxed) {
                    shared.say(format!(
                        "could not write the stats to {}: {error}",
                        path.display()
                    ));
                }
            }
        }
    }

    /// Takes a new connection, or closes it when its address is banned or
    /// there are too many.
    pub(super) fn admit(
        &self,
        slots: &Arc<Semaphore>,
        stopping: &watch::Receiver<bool>,
        stream: TcpStream,
        peer: IpAddr,
    ) {
        let shared = &self.shared;
        let Ok(slot) = Arc::clone(slots).try_acquire_owned() else {
            shared.counters.block(Reason::Connections);
            return;
        };
        let key = limits::key(peer);
        let taken = shared.limits().connect(key, shared.now());
        match taken {
            Ok(()) => {}
            Err(Refused::Banned) => return shared.counters.block(Reason::Banned),
            Err(Refused::TooMany) => return shared.counters.block(Reason::Connections),
        }
        let held = Held {
            shared: Arc::clone(shared),
            key,
            _slot: slot,
        };
        let stopping = stopping.clone();
        tokio::spawn(async move {
            proxy::serve(Arc::clone(&held.shared), stream, peer, stopping).await;
            drop(held);
        });
    }
}

impl Proxy {
    /// Listens on the config's address.
    pub(super) async fn bind(shared: Shared) -> std::io::Result<Self> {
        let listener = TcpListener::bind(shared.config.listen).await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Ok(Self {
            listener,
            serving: Serving {
                shared: Arc::new(shared),
                since: stats::rfc3339(now.as_secs()),
                stats_failed: AtomicBool::new(false),
                most: MAX_CONNECTIONS,
            },
        })
    }

    /// The address it listens on: the config's, with the port the system
    /// chose when the config's is 0 (in a test).
    pub(super) fn address(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// What is in force, in one line, for the log.
    pub(super) fn describe(&self) -> String {
        let config = &self.serving.shared.config;
        let paths = |list: &[String], none: &str| {
            if list.is_empty() {
                none.to_owned()
            } else {
                list.join(" ")
            }
        };
        let off = || "off".to_owned();
        format!(
            "listening on {}, forwarding to {}; methods {}; allow {}; deny {}; body up to {} \
             bytes within {} seconds (the time the app takes to accept it not counted), head up \
             to {}; rate {}; connections per address {}; ban {}; probes {}",
            self.address().unwrap_or(config.listen),
            config.upstream,
            config.methods.join(" "),
            paths(&config.allow_paths, "every path"),
            paths(&config.deny_paths, "none"),
            config.max_body_bytes,
            config.body_timeout_secs,
            config.max_header_bytes,
            config.rate.map_or_else(off, |r| format!(
                "{} a second, burst {}",
                r.per_second, r.burst
            )),
            config
                .max_connections_per_address
                .map_or_else(off, |c| c.to_string()),
            config.ban.map_or_else(off, |b| format!(
                "after {} blocked within {} seconds, for {} seconds",
                b.after, b.window_secs, b.for_secs
            )),
            if config.block_probes {
                "blocked"
            } else {
                "not blocked"
            },
        )
    }

    /// Serves until `stop` is done, then lets the requests in hand finish
    /// for up to [`GRACE`], writes the stats a last time and returns.
    pub(super) async fn run(self, stop: impl Future<Output = ()>) {
        let Self { listener, serving } = self;
        let slots = Arc::new(Semaphore::new(
            usize::try_from(serving.most).unwrap_or(usize::MAX),
        ));
        let (stop_all, stopping) = watch::channel(false);
        let mut every = tokio::time::interval(STATS_EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(stop);
        loop {
            tokio::select! {
                biased;
                () = &mut stop => break,
                _ = every.tick() => serving.write_stats(),
                accepted = listener.accept() => match accepted {
                    Ok((stream, from)) => serving.admit(&slots, &stopping, stream, from.ip()),
                    // The client had gone again before it was taken.
                    Err(error) if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                    // No descriptor left, most likely: asking again at once
                    // would only spin.
                    Err(_) => tokio::time::sleep(ACCEPT_PAUSE).await,
                },
            }
        }
        // Closed here: from now on a client is refused by the system.
        drop(listener);
        serving.shared.say(format!(
            "stopping: no new connections, and up to {} seconds for the requests in hand",
            GRACE.as_secs()
        ));
        let _ = stop_all.send(true);
        // Every connection holds one of the slots: all of them free is
        // none left open.
        let finished = tokio::time::timeout(GRACE, slots.acquire_many(serving.most))
            .await
            .is_ok();
        serving.write_stats();
        serving.shared.say(if finished {
            "stopped".to_owned()
        } else {
            format!(
                "stopped: connections still open after {} seconds were cut",
                GRACE.as_secs()
            )
        });
    }
}

/// Writes `line` to the log as one line of printable ASCII
/// ([`printable`]). What a request put in a line is escaped where the line
/// is made ([`proxy::escape`]); this is where every line passes, so the
/// rest of it (a path pattern of the config, the system's words for an
/// error) cannot carry a line break or an escape sequence either.
pub(super) fn write_line(out: &mut impl std::io::Write, line: &str) {
    let _ = writeln!(out, "{}", printable(line, usize::MAX));
}

/// Where the log goes when the proxy runs as a unit: standard output,
/// which is the journal, a line at a time, from a thread of its own. A
/// journal that cannot keep up must not hold the proxy up, and a client
/// that makes it write a line for every request must not either: lines
/// that find the queue full are dropped, and how many is said.
pub(super) fn stdout_log() -> (Log, std::thread::JoinHandle<()>) {
    let (queue, lines) = std::sync::mpsc::sync_channel::<String>(LOG_QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    let missed = Arc::clone(&dropped);
    let writer = std::thread::spawn(move || {
        let stdout = std::io::stdout();
        for line in lines {
            let mut out = stdout.lock();
            write_line(&mut out, &line);
            let missed = missed.swap(0, Ordering::Relaxed);
            if missed > 0 {
                let _ = writeln!(out, "{missed} log lines were dropped: too many at once");
            }
        }
    });
    let log: Log = Arc::new(move |line| {
        if queue.try_send(line).is_err() {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    });
    (log, writer)
}

/// Done when the process is told to stop: SIGTERM, as systemd sends, or
/// SIGINT.
pub(super) fn told_to_stop() -> std::io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// The config file's text, when it is no larger than a config can be.
pub(super) fn read_config(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("could not open it: {e}"))?;
    let mut text = String::new();
    file.take(MAX_CONFIG + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("could not read it: {e}"))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CONFIG {
        return Err("it is larger than a WAF config can be".to_owned());
    }
    Ok(text)
}

/// Runs the proxy of the config at `path` until SIGTERM or SIGINT. Exit 2
/// when the config is refused, 1 when it cannot listen, and 0 once it was
/// told to stop and has.
pub(crate) fn run(path: &Path) -> ExitCode {
    let config = match read_config(path).and_then(|text| WafConfig::parse(&text)) {
        Ok(config) => config,
        Err(why) => {
            // The config's own words may be in why it is refused.
            let said = format!("erpc-worker-agent: {}: {why}", path.display());
            write_line(&mut std::io::stderr(), &said);
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("erpc-worker-agent: could not start: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (log, writer) = stdout_log();
    let started = std::time::Instant::now();
    let clock: Clock =
        Arc::new(move || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    let listen = config.listen;
    let served = runtime.block_on(async {
        let stop = told_to_stop().map_err(|e| format!("could not take signals: {e}"))?;
        let proxy = Proxy::bind(Shared::new(config, clock, log))
            .await
            .map_err(|e| format!("could not listen on {listen}: {e}"))?;
        proxy.serving.shared.say(proxy.describe());
        proxy.run(stop).await;
        Ok::<(), String>(())
    });
    // Ends every connection still open, and with the last of them the
    // log's queue: the writer then writes what is left and ends.
    drop(runtime);
    let _ = writer.join();
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            write_line(&mut std::io::stderr(), &format!("erpc-worker-agent: {why}"));
            ExitCode::FAILURE
        }
    }
}
