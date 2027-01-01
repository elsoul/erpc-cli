// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Group {
    /// The group of a command just started, on the list of those running.
    pub(super) fn of(id: Option<u32>) -> Self {
        if let (Some(id), Ok(mut live)) = (id, LIVE.lock()) {
            live.push(id);
        }
        Self(id)
    }

    /// Takes the group off the list of those running.
    pub(super) fn forget(&mut self) -> Option<u32> {
        let id = self.0.take()?;
        if let Ok(mut live) = LIVE.lock() {
            live.retain(|kept| *kept != id);
        }
        Some(id)
    }

    pub(super) fn stop(&mut self) {
        if let Some(id) = self.forget() {
            kill_group(id);
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Output kept up to [`MAX_OUTPUT`]; the rest is read and dropped, so the
/// command never stalls on a full pipe.
#[derive(Default)]
pub(super) struct Capped {
    pub(super) bytes: Vec<u8>,
    pub(super) cut: bool,
}

impl Capped {
    pub(super) async fn fill(&mut self, from: Option<impl AsyncRead + Unpin>) {
        let Some(mut from) = from else { return };
        let mut buf = vec![0_u8; 8192];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            let room = MAX_OUTPUT - self.bytes.len();
            self.cut |= n > room;
            self.bytes.extend_from_slice(&buf[..n.min(room)]);
        }
    }
}

/// What `run_command` takes: its properties and the required ones. One
/// of `argv` and `shell`.
pub(crate) fn input_schema() -> (Value, Value) {
    (
        json!({
            "argv": {
                "type": "array",
                "items": { "type": "string" },
                "minItems": 1,
                "maxItems": MAX_ARGS,
                "description": "The program, then each argument as its own item, exactly as it should reach the program: [\"df\", \"-h\"], [\"systemctl\", \"status\", \"nginx\"]. No shell: quotes, pipes, globs and variables are not interpreted.",
            },
            "shell": {
                "type": "string",
                "description": "Instead of argv: a script for sh -c (cmd /C on Windows), when pipes, &&, redirection or globs are really needed. It asks the person first, unless they allowed that exact script or every command.",
            },
        }),
        json!([]),
    )
}

/// Commands the person allowed until the console ends: word for word, or
/// every one.
#[derive(Debug, Default)]
pub struct Allowed {
    pub(super) commands: core::cell::RefCell<Vec<Vec<String>>>,
    pub(super) everything: core::cell::Cell<bool>,
}

impl Allowed {
    /// None yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            commands: core::cell::RefCell::new(Vec::new()),
            everything: core::cell::Cell::new(false),
        }
    }

    /// Whether `asked` runs without asking.
    pub(super) fn covers(&self, asked: &Asked) -> bool {
        self.everything.get() || self.commands.borrow().contains(&asked.argv)
    }

    /// Forgets what was allowed: every command included.
    pub fn clear(&self) {
        self.commands.borrow_mut().clear();
        self.everything.set(false);
    }

    /// Every command allowed, as a second yes does.
    #[cfg(test)]
    pub(crate) fn allow_everything(&self) {
        self.everything.set(true);
    }

    /// Whether every command is allowed.
    #[cfg(test)]
    pub(crate) fn everything(&self) -> bool {
        self.everything.get()
    }

    pub(super) fn add(&self, command: Vec<String>) {
        let mut allowed = self.commands.borrow_mut();
        if !allowed.contains(&command) {
            allowed.push(command);
        }
    }
}

/// A command to run: what runs, and how the person sees it.
pub(super) struct Asked {
    pub(super) argv: Vec<String>,
    pub(super) shown: String,
    /// A script for the shell: asked about even when it only looks, unless
    /// the person allowed it word for word, or every command.
    pub(super) script: bool,
}

/// The command in the tool's input: `argv`, or a `shell` script.
pub(super) fn asked(input: &Value) -> Result<Asked, String> {
    match (input.get("argv"), input.get("shell")) {
        (Some(_), None) => {
            let argv = argv(input)?;
            Ok(Asked {
                shown: shown(&argv),
                argv,
                script: false,
            })
        }
        (None, Some(script)) => {
            let script = script
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or("shell must be the script, as text")?;
            if script.chars().count() > MAX_CHARS || script.contains('\0') {
                return Err(format!(
                    "a script is at most {MAX_CHARS} characters, with no NUL"
                ));
            }
            let argv: Vec<String> = if cfg!(windows) {
                vec!["cmd".to_owned(), "/C".to_owned(), script.to_owned()]
            } else {
                vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
            };
            Ok(Asked {
                argv,
                shown: shown_script(script),
                script: true,
            })
        }
        _ => Err("give argv or shell, one of them".to_owned()),
    }
}

/// The command in the tool's input, checked.
pub(super) fn argv(input: &Value) -> Result<Vec<String>, String> {
    let argv: Vec<String> = input
        .get("argv")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let given = input
        .get("argv")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if argv.is_empty() || argv.len() != given || argv[0].is_empty() {
        return Err("argv must be a list of strings, the program first".to_owned());
    }
    if argv.len() > MAX_ARGS || argv.iter().map(|a| a.chars().count()).sum::<usize>() > MAX_CHARS {
        return Err(format!(
            "a command is at most {MAX_ARGS} arguments and {MAX_CHARS} characters"
        ));
    }
    if argv.iter().any(|a| a.contains('\0')) {
        return Err("an argument cannot hold a NUL character".to_owned());
    }
    Ok(argv)
}

/// Runs the command in `input`: at once if it only looks or the person
/// allowed it already, else on the person's yes.
pub(crate) async fn run_command(
    input: &Value,
    confirm: Option<&dyn Confirm>,
    shell: Option<&dyn Shell>,
    allowed: Option<&Allowed>,
) -> Result<Value, String> {
    let asked = asked(input)?;
    let shell = shell.ok_or("this erpc cannot run commands")?;
    let looks = !asked.script && only_looks(&asked.argv);
    if !looks && !allowed.is_some_and(|a| a.covers(&asked)) {
        let confirm = confirm.ok_or(NO_ONE_TO_ASK)?;
        let what = if asked.script {
            t!("confirm.label.script")
        } else {
            t!("confirm.label.command")
        };
        let ask = Confirmation {
            title: t!("confirm.command.title"),
            lines: vec![
                (what, asked.shown.clone()),
                (t!("confirm.label.folder"), shell.folder()),
            ],
        };
        match confirm.allow(&ask).await {
            Allow::No => return Err("the user said no; the command was not run".to_owned()),
            Allow::Once => {}
            // Word for word: a script as written, a command with exactly
            // these arguments.
            Allow::Always => {
                if let Some(allowed) = allowed {
                    allowed.add(asked.argv.clone());
                }
            }
            // The widest answer is made sure of, and a no to that runs
            // nothing, as the person is then told. With nowhere to keep it,
            // it is a yes to this command.
            Allow::Everything => {
                if let Some(allowed) = allowed {
                    if !confirm.confirm(&every_command()).await {
                        return Err("the user said no; the command was not run".to_owned());
                    }
                    allowed.everything.set(true);
                }
            }
        }
    }
    let ran = shell
        .run(&asked.argv, limit_of(&asked, looks, shell))
        .await?;
    Ok(json!({
        "command": asked.shown,
        "exitCode": ran.status,
        "stdout": ran.stdout,
        "stderr": ran.stderr,
        "truncated": ran.truncated,
        "timedOut": ran.timed_out,
    }))
}

/// How long `asked` may run: a command that only looks, one the person
/// agreed to, or one the shell says builds or deploys. A look is asked
/// first: it runs without a yes, so it never gets the long limit. A script
/// is not asked about: what it runs inside is not a command line the shell
/// can read.
pub(super) fn limit_of(asked: &Asked, looks: bool, shell: &dyn Shell) -> Duration {
    if looks {
        LOOK_LIMIT
    } else if !asked.script && shell.runs_long(&asked.argv) {
        DEPLOY_LIMIT
    } else {
        AGREED_LIMIT
    }
}

/// The second question before every command is allowed.
pub(super) fn every_command() -> Confirmation {
    Confirmation {
        title: t!("confirm.every_command.title"),
        lines: vec![
            (t!("confirm.label.ends"), t!("confirm.every_command.ends")),
            (t!("confirm.label.note"), t!("confirm.every_command.note")),
        ],
    }
}

/// The command in a tool call's input as the console shows it, if it has
/// one.
#[must_use]
pub fn shown_input(input: &Value) -> Option<String> {
    asked(input).ok().map(|asked| asked.shown)
}
