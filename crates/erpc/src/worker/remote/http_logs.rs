// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::delete_prompts::unreached;
use super::status_cmd::{Runs, reach, reach_with};
use super::{
    App, CliError, Code, Env, Kept, Outcome, RemoteCommand, Stream, UnitId, Worker, Zeroizing,
    failed, open, secrets, shown, target,
};

/// A string as curl's configuration file quotes it: between double quotes,
/// with the quote, the backslash and line breaks escaped.
pub(super) fn curl_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// What the app answered, from curl's output: the body, then the HTTP
/// status on a last line of its own. A status that is not a success is a
/// failure that keeps the body, which is where an API says why.
pub(super) fn api_answer(out: &str) -> Result<String, (String, String)> {
    let (body, status) = out.rsplit_once('\n').unwrap_or(("", out));
    let body = body.trim_end().to_owned();
    match status.trim().parse::<u16>() {
        Ok(status) if (200..300).contains(&status) => Ok(body),
        Ok(status) => Err((format!("HTTP {status}"), body)),
        Err(_) => Err(("no HTTP status".to_owned(), out.trim_end().to_owned())),
    }
}

/// curl's configuration for one request to the app, read on its standard
/// input: the method, the URL, the bearer token when the app has one, and
/// the JSON body when there is one.
pub(super) fn api_request(
    method: &str,
    url: &str,
    token: Option<&str>,
    data: Option<&str>,
) -> Zeroizing<String> {
    use core::fmt::Write as _;
    let mut config = Zeroizing::new(format!("request = \"{method}\"\nurl = \"{url}\"\n"));
    if let Some(token) = token {
        let _ = writeln!(
            config,
            "header = \"Authorization: Bearer {}\"",
            curl_quoted(token)
        );
    }
    if let Some(data) = data {
        config.push_str("header = \"Content-Type: application/json\"\n");
        let _ = writeln!(config, "data = \"{}\"", curl_quoted(data));
    }
    config
}

/// A request the app did not answer with a 2xx: its answer, and, when it
/// refused a request that carried no token (an app whose `API_TOKEN`
/// erpc.toml does not name), where one goes.
pub(super) fn api_refused(why: &str, body: &str, sent_token: bool, dir_scope: &str) -> CliError {
    let refused = failed(t!("worker_remote.api.failed", why, body));
    if !sent_token && why == "HTTP 401" {
        refused.hint(t!("worker_remote.api.no_token", dir_scope))
    } else {
        refused
    }
}

/// `erpc worker trades`: the trades API of an app made from the pumpfun
/// template, its history or its profit per trade. An app with no such API
/// (one made from the `helloworld` template) answers 404, which is said as
/// that.
pub(crate) fn trades(app: &App, kept: Option<&Kept>, profit: bool) -> Outcome {
    let path = if profit {
        "/api/trades/profit"
    } else {
        "/api/trades/history"
    };
    let scope = app.scope();
    request(
        app,
        kept,
        ("GET", path, None),
        |why: &str, body: &str, sent_token, dir_scope: &str| {
            trades_refused(path, (why, body), sent_token, (dir_scope, &scope))
        },
    )
}

/// A trades request the app did not answer with a 2xx (`why`, and the
/// `body` it answered with): a 404 is an app with no trades API, said with
/// which apps have one; anything else is said as `erpc worker api` says it.
pub(super) fn trades_refused(
    path: &str,
    (why, body): (&str, &str),
    sent_token: bool,
    (dir_scope, scope): (&str, &str),
) -> CliError {
    if why != "HTTP 404" {
        return api_refused(why, body, sent_token, dir_scope);
    }
    let mut message = t!("worker_remote.api.no_trades", path);
    if !body.is_empty() {
        message.push('\n');
        message.push_str(body);
    }
    failed(message).hint(t!("worker_remote.api.no_trades_hint", scope))
}

/// `erpc worker api`: one request to the app's API on its server, over the
/// SSH session. The API token, when the app has one (`API_TOKEN` in
/// `[secrets]`), is read on this machine and reaches curl on its standard
/// input, as part of its configuration, so it is on no command line, in no
/// shell history and in no journal. An app without one is asked without.
/// For an environment kept in the ERPC account (`kept`), the server is
/// reached with what the account says of it, as `logs` reaches it.
pub(crate) fn api(
    app: &App,
    kept: Option<&Kept>,
    method: &str,
    path: &str,
    data: Option<&str>,
) -> Outcome {
    request(app, kept, (method, path, data), api_refused)
}

/// [`api`], with `refused` saying an answer that is not a 2xx.
pub(super) fn request(
    app: &App,
    kept: Option<&Kept>,
    asked: (&str, &str, Option<&str>),
    refused: impl Fn(&str, &str, bool, &str) -> CliError,
) -> Outcome {
    request_with(app, kept, asked, refused, |app, env| {
        open(&target(app, env)?)
    })
}

/// [`request`], with `connect` opening the session to the server
/// ([`reach_with`]).
pub(super) fn request_with<S: Runs>(
    app: &App,
    kept: Option<&Kept>,
    (method, path, data): (&str, &str, Option<&str>),
    refused: impl Fn(&str, &str, bool, &str) -> CliError,
    connect: impl FnOnce(&App, &Env) -> Result<S, CliError>,
) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let method = method.to_ascii_uppercase();
        if !["GET", "POST", "PUT", "DELETE"].contains(&method.as_str()) {
            return Err(CliError::new(
                Code::Usage,
                t!("worker_remote.api.bad_method", method),
            ));
        }
        // A path as a URL has it: no spaces, quotes or control characters,
        // which would also break curl's configuration lines.
        if !path.starts_with('/')
            || !path
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        {
            return Err(CliError::new(
                Code::Usage,
                t!("worker_remote.api.bad_path", path),
            ));
        }
        let (m, _, session) = reach_with(app, kept, connect)?;
        let port = m
            .run
            .port
            .ok_or_else(|| failed(t!("worker_remote.api.no_port")))?;
        let token = m
            .secrets
            .get("API_TOKEN")
            .map(|token| secrets::read(token).map_err(failed))
            .transpose()?;
        // The URL is put together on its own, the host and port first: the
        // endpoint gate reads a host only where a port or a path ends it.
        let mut url = format!("http://127.0.0.1:{port}");
        url.push_str(path);
        let config = api_request(&method, &url, token.as_deref().map(String::as_str), data);
        let out = session.run_given(
            &RemoteCommand::Worker(Worker::Api { port }),
            config.as_bytes(),
        )?;
        // No answer at all is curl's failure, and the session's error above.
        // An answer is judged by its status, not by whether anything was
        // written to standard error, where ssh speaks too.
        match api_answer(&String::from_utf8_lossy(&out)) {
            Ok(body) => Ok(Outcome::Done(body)),
            Err((why, body)) => Err(refused(&why, &body, token.is_some(), &app.dir.scope())),
        }
    };
    run()
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// A journal from a server, line by line: `stream` runs the command that
/// reads it and hands over each line as it arrives
/// ([`Session::stream`]), and `print` is given each as [`shown`] has it.
/// What an app or a proxy wrote to its journal is text here, never an
/// escape sequence the terminal acts on.
pub(super) fn journal<E: core::fmt::Display>(
    stream: impl FnOnce(&mut dyn FnMut(Stream, &str)) -> Result<(), E>,
    print: &mut dyn FnMut(&str),
) -> Result<(), CliError> {
    stream(&mut |_, line| print(&shown(line))).map_err(|e| failed(e.to_string()))
}

/// `erpc worker logs`: the journal of the worker's unit, the app's and the
/// agent's; with `waf`, that of its WAF's unit instead, where each request
/// it refused is a line ([`logs_from`]).
pub(crate) fn logs(
    app: &App,
    (lines, follow): (u32, bool),
    waf: bool,
    kept: Option<&Kept>,
) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let (_, id, session) = reach(app, kept)?;
        logs_from(
            id,
            (lines, follow),
            waf,
            |command, on_line| session.stream(command, on_line),
            &mut |line| crate::print_line(line),
        )?;
        Ok(Outcome::Done(String::new()))
    };
    run()
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// What `logs` does once the worker's server is reached: `stream` runs a
/// command there and hands over each line it prints
/// ([`Session::stream`]). The journal of worker `id`'s unit is read, or
/// with `waf` that of its WAF's unit, its last `lines` and then, with
/// `follow`, what is added to it; and each line is given to `print` by
/// [`journal`], which is what makes it text a terminal only shows.
pub(super) fn logs_from<E: core::fmt::Display>(
    id: UnitId,
    (lines, follow): (u32, bool),
    waf: bool,
    stream: impl FnOnce(&RemoteCommand, &mut dyn FnMut(Stream, &str)) -> Result<(), E>,
    print: &mut dyn FnMut(&str),
) -> Result<(), CliError> {
    let unit = if waf {
        Worker::WafLogs { id, lines, follow }
    } else {
        Worker::Logs { id, lines, follow }
    };
    let command = RemoteCommand::Worker(unit);
    journal(|on_line| stream(&command, on_line), print)
}
