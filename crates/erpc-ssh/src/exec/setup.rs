// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A checked connection setup for one node. Nothing connects until a command
/// runs; each command is its own `ssh` process.
#[derive(Debug)]
pub struct Session {
    pub(super) ssh: PathBuf,
    pub(super) run: RunDir,
}

impl Session {
    /// Writes the configuration for `target` and checks, with `ssh -G`, that
    /// OpenSSH would use it as written.
    ///
    /// # Errors
    ///
    /// Returns [`SshError`] when OpenSSH is missing, the target cannot be
    /// configured, or the effective configuration differs.
    pub fn open(target: &Target) -> Result<Self, SshError> {
        target.check()?;
        let ssh = find(&SSH_PATHS)?;
        let run = RunDir::new(target)?;
        let output = tool(&ssh)
            .arg("-F")
            .arg(run.config())
            .arg("-G")
            .arg(ALIAS)
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(SshError::Effective(format!(
                "ssh -G exited {}: {}",
                output.status,
                last_line(&output.stderr)
            )));
        }
        check_effective(
            &String::from_utf8_lossy(&output.stdout),
            target,
            &run.known_hosts(),
        )?;
        Ok(Self { ssh, run })
    }

    pub(super) fn command(&self, remote: &RemoteCommand) -> Command {
        let mut command = tool(&self.ssh);
        #[cfg(feature = "node-check-pilot")]
        if matches!(remote, RemoteCommand::NodeSecurityPosture) {
            command.args(["-o", "PreferredAuthentications=publickey"]);
        }
        command
            .arg("-F")
            .arg(self.run.config())
            .arg(ALIAS)
            .arg("--")
            .arg(remote.line());
        command
    }

    /// Runs `remote`, with `stdin` as its standard input, and returns what it
    /// printed.
    ///
    /// # Errors
    ///
    /// Returns [`SshError`] when `ssh` cannot run, the host key does not
    /// match, or the command exits with a failure.
    pub fn run(&self, remote: &RemoteCommand, stdin: Option<&[u8]>) -> Result<Output, SshError> {
        if private_command(remote) {
            return Err(SshError::Effective(
                "private output requires its dedicated capture API".into(),
            ));
        }
        let mut child = self
            .command(remote)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // A command that fails before it has read all of its input closes the
        // pipe under the write. How it exited and what it said is the error
        // then, not the broken pipe, so the write's own error is looked at last.
        let sent = match (stdin, child.stdin.take()) {
            (Some(bytes), Some(mut pipe)) => pipe.write_all(bytes),
            _ => Ok(()),
        };
        let output = child.wait_with_output()?;
        finish(output.status, &output.stderr)?;
        sent?;
        Ok(Output {
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    /// Receive secret output without formatting either stream as an error.
    /// The fixed host-pinned SSH configuration remains unchanged. Input/output
    /// are bounded to 64 KiB and a stalled operation is killed after 90 seconds.
    /// # Errors
    /// Returns a static error on any failure, stderr output, size or time limit.
    pub fn run_private(
        &self,
        remote: &RemoteCommand,
        stdin: &[u8],
        maximum: usize,
    ) -> Result<crate::PrivateOutput, &'static str> {
        if !private_command(remote) {
            return Err("unsupported private response operation");
        }
        crate::private_output::run(
            &mut self.command(remote),
            stdin,
            maximum,
            std::time::Duration::from_secs(90),
        )
    }

    /// Run only the fixed posture collector with closed, redacted diagnostics.
    /// The collector goes on standard input; its report may take up to
    /// [`POSTURE_OUTPUT_LIMIT`].
    ///
    /// # Errors
    /// Returns a sanitized failure category, without either raw stream.
    #[cfg(feature = "node-check-pilot")]
    pub fn run_posture(&self) -> Result<crate::PrivateOutput, crate::PrivateCaptureError> {
        crate::private_output::run_detailed(
            self.command(&RemoteCommand::NodeSecurityPosture)
                .env("LC_ALL", "C"),
            crate::command::NODE_SECURITY_POSTURE_SCRIPT.as_bytes(),
            crate::command::NODE_SECURITY_POSTURE_SCRIPT_LIMIT,
            POSTURE_OUTPUT_LIMIT,
            std::time::Duration::from_secs(90),
        )
    }

    /// Runs `remote` and hands each line it prints to `on_line` as it
    /// arrives.
    ///
    /// # Errors
    ///
    /// As [`Session::run`].
    pub fn stream(
        &self,
        remote: &RemoteCommand,
        on_line: &mut dyn FnMut(Stream, &str),
    ) -> Result<(), SshError> {
        if private_command(remote) {
            return Err(SshError::Effective(
                "private output cannot use a journal stream".into(),
            ));
        }
        let mut child = self
            .command(remote)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stderr = child.stderr.take();
        // stderr is read on its own thread so neither pipe can fill and stall
        // the other.
        let errors = std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(pipe) = stderr.as_mut() {
                let _ = pipe.read_to_end(&mut text);
            }
            text
        });
        if let Some(stdout) = child.stdout.take() {
            for line in BufReader::new(stdout).lines() {
                on_line(Stream::Stdout, &line?);
            }
        }
        let stderr = errors.join().unwrap_or_default();
        for line in String::from_utf8_lossy(&stderr).lines() {
            on_line(Stream::Stderr, line);
        }
        finish(child.wait()?, &stderr)
    }
}

pub(crate) fn finish(status: std::process::ExitStatus, stderr: &[u8]) -> Result<(), SshError> {
    if status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(stderr);
    if text.contains("Host key verification failed")
        || text.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
    {
        return Err(SshError::HostKeyMismatch);
    }
    Err(SshError::Failed {
        status: status.code().unwrap_or(-1),
        message: last_line(stderr),
    })
}

/// The last non-empty line of `bytes`, printable and short.
pub(crate) fn last_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("");
    line.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(300)
        .collect()
}

/// Asks the node at `host`:`port` for its `ssh-ed25519` host key, for the
/// operator to confirm by its fingerprint before it is pinned.
///
/// # Errors
///
/// Returns [`SshError`] when `ssh-keyscan` is missing or fails, or the node
/// offers no usable key.
pub fn keyscan(host: &str, port: u16) -> Result<HostKey, SshError> {
    // The same check a target's host gets, so it cannot become an option.
    crate::config::check_host(host)?;
    let output = tool(&find(&KEYSCAN_PATHS)?)
        .args(["-t", hostkey::ALGORITHM, "-T", "10", "-p"])
        .arg(port.to_string())
        .arg(host)
        .stdin(Stdio::null())
        .output()?;
    hostkey::from_keyscan(&String::from_utf8_lossy(&output.stdout)).map_err(SshError::NoHostKey)
}
