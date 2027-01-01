// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What erpc may run on a node: a fixed set of commands.
//!
//! The remote side of `ssh` hands its command to a shell, so a command built
//! by joining strings is one quoting mistake from running something else.
//! Each command here is a fixed shell line with typed arguments, and every
//! argument is checked to be one that needs no quoting at all before it is
//! put inside single quotes. Secrets never appear on the line: they go in on
//! standard input.

/// A path on the node that erpc may write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePath(String);

/// The directories erpc writes under on a node.
pub const WRITABLE_ROOTS: [&str; 1] = ["/opt/erpc/"];

/// Why a value cannot go on a remote command line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    /// The path is not an absolute path of plain names under a writable root.
    #[error("{0:?} is not a path erpc writes on a node")]
    Path(String),
    /// A run id, digest or play is not of its form.
    #[error("{0:?} is not a run erpc can start")]
    Run(String),
}

impl RemotePath {
    /// A path of plain names (letters, digits, `.`, `_`, `-`) under one of the
    /// [`WRITABLE_ROOTS`], with no `.` or `..` component.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Path`] for anything else.
    pub fn new(path: &str) -> Result<Self, CommandError> {
        let refuse = || CommandError::Path(path.to_owned());
        let rest = WRITABLE_ROOTS
            .iter()
            .find_map(|root| path.strip_prefix(root))
            .ok_or_else(refuse)?;
        let plain = |part: &str| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        if !rest.split('/').all(plain) {
            return Err(refuse());
        }
        Ok(Self(path.to_owned()))
    }

    /// The path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn parent(&self) -> &str {
        self.0.rsplit_once('/').map_or("/", |(dir, _)| dir)
    }
}

/// A run's id: `r-`, then 8 to 40 lowercase letters, digits and `-`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunId(String);

impl RunId {
    /// Checks the form.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Run`] for anything else.
    pub fn new(id: &str) -> Result<Self, CommandError> {
        let ok = id.strip_prefix("r-").is_some_and(|rest| {
            (8..=40).contains(&rest.len())
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
        if ok {
            Ok(Self(id.to_owned()))
        } else {
            Err(CommandError::Run(id.to_owned()))
        }
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The run's directory on the node.
    #[must_use]
    pub fn dir(&self) -> String {
        format!("/opt/erpc/runs/{}", self.0)
    }
}

/// What a run starts: the bundle's digest and the play to run in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunStart {
    /// The run.
    pub run: RunId,
    /// The SHA-256 of `bundle.tar.gz`, 64 lowercase hex digits.
    pub sha256: String,
    /// The entry play, a path inside the bundle.
    pub play: String,
}

impl RunStart {
    /// Checks the digest and the play path.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Run`] when either is not of its form.
    pub fn new(run: RunId, sha256: &str, play: &str) -> Result<Self, CommandError> {
        let digest_ok = sha256.len() == 64
            && sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let play_ok = !play.is_empty()
            && play.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            });
        if !digest_ok || !play_ok {
            return Err(CommandError::Run(format!("{sha256} {play}")));
        }
        Ok(Self {
            run,
            sha256: sha256.to_owned(),
            play: play.to_owned(),
        })
    }
}

/// Immutable hashes for all executable input uploaded for a new run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPrepare {
    start: RunStart,
    runner: String,
    helper: String,
}

impl RunPrepare {
    /// Validate the script digests before constructing a shell command.
    ///
    /// # Errors
    /// Returns [`CommandError::Run`] for an invalid digest.
    pub fn new(start: &RunStart, runner: &str, helper: &str) -> Result<Self, CommandError> {
        let start = RunStart::new(start.run.clone(), &start.sha256, &start.play)?;
        RunStart::new(start.run.clone(), runner, &start.play)?;
        RunStart::new(start.run.clone(), helper, &start.play)?;
        Ok(Self {
            start,
            runner: runner.to_owned(),
            helper: helper.to_owned(),
        })
    }
}

/// Hosts to ping from a node, each checked like a connection target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PingTargets(Vec<String>);

impl PingTargets {
    /// Up to 32 host names or addresses.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Run`] for an empty or too long list, or a host
    /// that could be read as an option or as more than one word.
    pub fn new(hosts: &[&str]) -> Result<Self, CommandError> {
        if hosts.is_empty() || hosts.len() > 32 {
            return Err(CommandError::Run(format!("{} hosts to ping", hosts.len())));
        }
        for host in hosts {
            crate::config::check_host(host).map_err(|e| CommandError::Run(e.to_string()))?;
        }
        Ok(Self(hosts.iter().map(|h| (*h).to_owned()).collect()))
    }
}

/// Lists the `NVMe` disks of 800 GB or more that hold nothing, one line each:
/// `free <disk> <bytes> clean` for a disk with no partition table,
/// `free <disk> <bytes> empty-partitions <p1,p2>` for one whose partitions
/// are all empty, and `skip <disk> <why>` for every other disk. A partition
/// is empty when it has no filesystem, RAID or LVM signature, nothing holds
/// it, it is not mounted, `/etc/fstab` does not name it, and no UEFI boot
/// entry points at it. The node runs this before a deploy, and the deploy
/// play runs it again before it wipes anything, so both read the same rule.
pub const FREE_DISKS_SCRIPT: &str = r#"export LC_ALL=C
for d in /sys/block/nvme*n*; do
  [ -e "$d" ] || continue
  n=${d##*/}
  case "$n" in *p[0-9]*) continue;; esac
  bytes=$(( $(cat "$d/size") * 512 ))
  if [ "$bytes" -lt 800000000000 ]; then echo "skip $n smaller than 800 GB"; continue; fi
  if [ -n "$(lsblk -nro MOUNTPOINTS "/dev/$n" | tr -d ' \n')" ]; then echo "skip $n mounted"; continue; fi
  if [ -n "$(ls -A "$d/holders" 2>/dev/null)" ]; then echo "skip $n held by $(ls "$d/holders" | tr '\n' ' ')"; continue; fi
  parts=$(lsblk -nro NAME,TYPE "/dev/$n" | awk '$2 == "part" { print $1 }')
  if [ -z "$parts" ]; then
    sig=$(sudo -n blkid -p -o value -s TYPE "/dev/$n" 2>/dev/null)
    if [ -n "$sig" ]; then echo "skip $n holds $sig"; else echo "free $n $bytes clean"; fi
    continue
  fi
  why=""
  boot=$(sudo -n efibootmgr -v 2>/dev/null | tr 'A-Z' 'a-z')
  for p in $parts; do
    sig=$(sudo -n blkid -p -o value -s TYPE "/dev/$p" 2>/dev/null)
    pu=$(lsblk -nro PARTUUID "/dev/$p" | tr 'A-Z' 'a-z')
    if [ -n "$sig" ]; then why="$p holds $sig"
    elif [ -n "$(ls -A "/sys/class/block/$p/holders" 2>/dev/null)" ]; then why="$p is held"
    elif grep -v '^[[:space:]]*#' /etc/fstab | grep -qw -- "/dev/$p"; then why="$p is in /etc/fstab"
    elif [ -n "$pu" ] && grep -v '^[[:space:]]*#' /etc/fstab | tr 'A-Z' 'a-z' | grep -q -- "$pu"; then why="$p is in /etc/fstab"
    elif [ -n "$pu" ] && printf '%s' "$boot" | grep -q -- "$pu"; then why="$p is a boot entry"
    fi
    [ -n "$why" ] && break
  done
  if [ -n "$why" ]; then echo "skip $n $why"; else echo "free $n $bytes empty-partitions $(echo $parts | tr ' ' ',')"; fi
done
true
"#;

/// A keypair file on a node or another machine, to read once into
/// 1Password: an absolute path of plain characters ending in `.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFilePath(String);

mod lifecycle;
mod operations;
mod setup;

#[cfg(feature = "node-check-pilot")]
pub use lifecycle::NODE_SECURITY_POSTURE_SCRIPT;
#[cfg(feature = "node-check-pilot")]
pub(crate) use lifecycle::NODE_SECURITY_POSTURE_SCRIPT_LIMIT;
pub use operations::RemoteCommand;
pub use setup::{PING_PREFIX, RESULT_MARKER};

#[cfg(test)]
mod tests {
    use super::{CommandError, RemoteCommand, RemotePath};

    #[test]
    fn only_a_plain_absolute_json_path_is_read_as_a_key() {
        use super::KeyFilePath;
        for ok in [
            "/home/solv/testnet-validator-keypair.json",
            "/home/op/.slv/keys/Abc123.json",
        ] {
            assert!(KeyFilePath::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "home/solv/key.json",
            "/home/solv/../root/key.json",
            "/home/solv//key.json",
            "/home/solv/key.txt",
            "/home/solv/k'ey.json",
            "/home/solv/$(id).json",
            "/home/solv/key json.json",
        ] {
            assert!(KeyFilePath::new(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_free_disks_script_is_valid_shell() {
        let checked = std::process::Command::new("bash")
            .args(["-n", "-c", super::FREE_DISKS_SCRIPT])
            .status()
            .expect("bash");
        assert!(checked.success());
    }

    #[cfg(unix)]
    #[test]
    fn the_status_line_is_valid_shell_and_asks_only_the_local_port() {
        for firedancer in [false, true] {
            let line = RemoteCommand::ValidatorStatus {
                rpc_port: 7211,
                firedancer,
            }
            .line();
            assert!(line.contains("http://127.0.0.1:7211"), "{line}");
            assert_eq!(line.contains("is-active firedancer"), firedancer, "{line}");
            let checked = std::process::Command::new("bash")
                .args(["-n", "-c", &line])
                .status()
                .expect("bash");
            assert!(checked.success(), "{line}");
        }
    }

    #[test]
    fn only_plain_paths_under_the_writable_root_are_accepted() {
        assert!(RemotePath::new("/opt/erpc/runs/r-1/bundle.tar.gz").is_ok());
        for bad in [
            "/etc/passwd",
            "/opt/erpc/../etc/passwd",
            "/opt/erpc/runs/./x",
            "/opt/erpc/runs//x",
            "/opt/erpc/",
            "/opt/erpc/a b",
            "/opt/erpc/a'b",
            "/opt/erpc/$(id)",
            "/opt/erpc/a;rm",
            "opt/erpc/x",
            "/opt/erpcx/y",
        ] {
            assert_eq!(
                RemotePath::new(bad),
                Err(CommandError::Path(bad.to_owned())),
                "{bad}"
            );
        }
    }

    #[test]
    fn writing_a_file_keeps_it_private_and_takes_its_content_from_stdin() {
        let path = RemotePath::new("/opt/erpc/runs/r-1/bundle.tar.gz").expect("path");
        let line = RemoteCommand::WriteFile(path).line();
        assert!(
            line.starts_with("sudo -n /usr/bin/python3 -I -c '"),
            "{line}"
        );
        assert!(line.contains("sys.stdin.buffer"), "{line}");
        assert!(line.contains("O_NOFOLLOW"), "{line}");
        assert!(line.contains("0o755"), "{line}");
        assert!(
            line.ends_with("'/opt/erpc/runs/r-1/bundle.tar.gz' \"$(id -u)\" \"$(id -g)\""),
            "{line}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_upload_line_is_valid_shell() {
        let path = RemotePath::new(
            "/opt/erpc/uploads/bot-default/20261029T121314Z-1a2b3c4d/config/settings.json",
        )
        .expect("path");
        let line = RemoteCommand::WriteFile(path).line();
        let checked = std::process::Command::new("bash")
            .args(["-n", "-c", &line])
            .status()
            .expect("bash");
        assert!(checked.success(), "{line}");
    }

    #[test]
    fn preparing_a_run_binds_archive_and_both_scripts_before_start() {
        let run = super::RunId::new("r-20261026t120000-abcdef").unwrap();
        let digest = "a".repeat(64);
        let start = super::RunStart::new(run, &digest, "play.yml").unwrap();
        let prepared = super::RunPrepare::new(&start, &"b".repeat(64), &"c".repeat(64)).unwrap();
        let command = RemoteCommand::PrepareRun(prepared).line();
        assert!(command.starts_with("sudo -n /usr/bin/python3 -I - seal "));
        for digest in [&digest, &"b".repeat(64), &"c".repeat(64)] {
            assert!(command.contains(digest));
        }
        for bad in ["", "a' ; command", &"d".repeat(63)] {
            assert!(super::RunPrepare::new(&start, bad, &digest).is_err());
            assert!(super::RunPrepare::new(&start, &digest, bad).is_err());
        }
        let mut invalid = start;
        invalid.sha256 = "a' ; command".into();
        assert!(super::RunPrepare::new(&invalid, &digest, &digest).is_err());
    }

    #[test]
    fn a_run_takes_only_ids_digests_and_plays_of_their_form() {
        use super::{RunId, RunStart};
        let run = RunId::new("r-20261023t120000-abc123").expect("id");
        let digest = "a".repeat(64);
        let start = RunStart::new(
            run.clone(),
            &digest,
            "ansible/erpc-testnet-validator/deploy.yml",
        )
        .expect("start");
        let line = RemoteCommand::StartRun(start).line();
        assert!(
            line.contains("--unit='erpc-r-20261023t120000-abc123'"),
            "{line}"
        );
        assert!(
            line.ends_with(&format!(
                "'{digest}' 'ansible/erpc-testnet-validator/deploy.yml'"
            )),
            "{line}"
        );
        for bad in [
            "r-short",
            "x-20261023t120000",
            "r-20261023T120000",
            "r-2026;rm -rf /",
        ] {
            assert!(RunId::new(bad).is_err(), "{bad}");
        }
        for (digest, play) in [
            ("A".repeat(64), "a.yml".to_owned()),
            ("a".repeat(63), "a.yml".to_owned()),
            ("a".repeat(64), "../a.yml".to_owned()),
            ("a".repeat(64), "a b.yml".to_owned()),
        ] {
            assert!(
                RunStart::new(run.clone(), &digest, &play).is_err(),
                "{digest} {play}"
            );
        }
        assert!(
            RemoteCommand::FollowRun(run)
                .line()
                .contains("@@erpc-result@@")
        );
    }

    #[test]
    fn only_hosts_go_into_a_ping() {
        use super::PingTargets;
        let line = RemoteCommand::Ping(
            PingTargets::new(&["ny.testnet.block-engine.jito.wtf", "203.0.113.5"]).expect("hosts"),
        )
        .line();
        assert!(
            line.contains("for h in 'ny.testnet.block-engine.jito.wtf' '203.0.113.5';"),
            "{line}"
        );
        for bad in ["-f", "a b", "a;id", "$(id)", ""] {
            assert!(PingTargets::new(&[bad]).is_err(), "{bad:?}");
        }
        assert!(PingTargets::new(&[]).is_err());
    }

    #[test]
    fn the_read_only_commands_are_fixed() {
        assert_eq!(RemoteCommand::Uname.line(), "uname -srm");
        assert_eq!(RemoteCommand::OsRelease.line(), "cat /etc/os-release");
    }

    /// The collector goes on standard input, under its bound, and only the
    /// interpreter is on the command line.
    #[cfg(feature = "node-check-pilot")]
    #[test]
    fn the_security_check_collector_is_delivered_on_standard_input() {
        use super::{NODE_SECURITY_POSTURE_SCRIPT as SCRIPT, NODE_SECURITY_POSTURE_SCRIPT_LIMIT};

        assert_eq!(
            RemoteCommand::NodeSecurityPosture.line(),
            "/usr/bin/python3 -I -"
        );
        assert!(
            SCRIPT.len() <= NODE_SECURITY_POSTURE_SCRIPT_LIMIT,
            "{} bytes",
            SCRIPT.len()
        );
        assert!(SCRIPT.is_ascii());
        // The word list goes as it is, between its own quotes.
        let list = include_str!("bip39-english.txt");
        assert_eq!(list.lines().count(), 2048);
        assert!(SCRIPT.contains(&format!("BIP39_ENGLISH = \"\"\"\\\n{list}\"\"\"\n")));
        // The parts come in the order that each needs the ones before.
        let at = |part: &str| SCRIPT.find(part).unwrap_or_else(|| panic!("{part}"));
        assert!(at("def security_update_summary") < at("BIP39_ENGLISH = "));
        assert!(at("BIP39_ENGLISH = ") < at("WORDS = frozenset(BIP39_ENGLISH"));
        assert!(at("def start_key_search") < at("if __name__ == \"__main__\":"));
    }

    /// The exact bytes sent are a Python program. They are compiled, never
    /// run: run here, the collector would search this machine.
    #[cfg(all(feature = "node-check-pilot", unix))]
    #[test]
    fn the_delivered_collector_compiles() {
        use std::io::Write as _;
        let Ok(mut python) = std::process::Command::new("python3")
            .args([
                "-I",
                "-c",
                "import sys; compile(sys.stdin.buffer.read(), '<collector>', 'exec')",
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
        else {
            return;
        };
        let mut input = python
            .stdin
            .take()
            .unwrap_or_else(|| panic!("no standard input"));
        input
            .write_all(super::NODE_SECURITY_POSTURE_SCRIPT.as_bytes())
            .unwrap_or_else(|e| panic!("{e}"));
        drop(input);
        let status = python.wait().unwrap_or_else(|e| panic!("{e}"));
        assert!(status.success());
    }
}
