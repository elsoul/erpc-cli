// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The repository lookup `erpc federation create` makes: GitHub's numeric
//! ids of a repository and its owner, which a federation rule matches a run
//! by, read from `GET https://api.github.com/repos/{owner}/{repo}`.
//!
//! No credential is sent: the request is anonymous, with no token from the
//! environment, `gh` or anywhere else, and no `Authorization` header. So a
//! private repository is not found (GitHub answers 404), and its ids are
//! given with `--repository-id` and `--repository-owner-id` instead.
//! GitHub allows 60 anonymous requests an hour from one address.
//!
//! A redirect (GitHub answers a renamed repository with one) is followed by
//! hand, at most [`MAX_HOPS`] times, and only to another
//! `https://api.github.com/` URL, each checked against erpc's declared hosts
//! before it is asked: [`follow`], which the tests drive with a fake
//! transport. The client itself is built to refuse plaintext and to follow
//! no redirect of its own ([`client`]); those two settings are not covered
//! by a test, since a request built from the client does not show them.

use core::time::Duration;

use serde::Deserialize;

/// The repositories, on GitHub's API.
pub(crate) const REPOS_URL: &str = "https://api.github.com/repos";

/// The host every request goes to.
const HOST: &str = "api.github.com";

/// How long a request may take.
const TIMEOUT: Duration = Duration::from_secs(20);

/// The most redirects followed.
pub(crate) const MAX_HOPS: usize = 3;

/// The largest answer read: a repository's record is a few kilobytes.
const MAX_BYTES: usize = 1024 * 1024;

/// A repository's ids and its name as GitHub has it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Repository {
    /// The repository's id, in decimal.
    pub(crate) id: String,
    /// Its owner's id, in decimal.
    pub(crate) owner_id: String,
    /// `owner/repo` as GitHub spells it now: after a rename, the new name.
    pub(crate) full_name: String,
    /// The repository's default branch, when GitHub gave a name a rule can
    /// match.
    pub(crate) default_branch: Option<String>,
}

/// Why the lookup gave no ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LookupError {
    /// GitHub has no public repository by that name: it does not exist, or
    /// it is private.
    NotFound(String),
    /// GitHub refused, for example over its anonymous rate limit.
    Refused {
        /// What was asked.
        name: String,
        /// The HTTP status.
        status: u16,
    },
    /// The request did not complete.
    Transport(String),
    /// A redirect to somewhere other than GitHub's API, or too many.
    Redirect(String),
    /// The answer was not what the API documents.
    Malformed(String),
}

impl core::fmt::Display for LookupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotFound(name) => write!(
                f,
                "GitHub has no public repository {name}: it does not exist, or it is private"
            ),
            Self::Refused { name, status } => {
                write!(f, "GitHub refused the lookup of {name} ({status})")
            }
            Self::Transport(reason) => write!(f, "could not reach GitHub: {reason}"),
            Self::Redirect(reason) => write!(f, "GitHub redirected the lookup {reason}"),
            Self::Malformed(reason) => write!(f, "GitHub's answer could not be read: {reason}"),
        }
    }
}

#[derive(Deserialize)]
struct Answer {
    id: u64,
    full_name: String,
    owner: Owner,
    /// Read as any JSON value: a default branch that is not a name is no
    /// default, and not a reason to refuse the ids.
    #[serde(default)]
    default_branch: serde_json::Value,
}

#[derive(Deserialize)]
struct Owner {
    id: u64,
}

/// `owner/repo` split in two, after checking it is one: letters, digits,
/// `_`, `.` and `-` on each side, neither side `.` or `..` (which a URL
/// would read as a step up the path).
///
/// # Errors
///
/// A message saying what a repository name is.
pub(crate) fn split_repo(name: &str) -> Result<(&str, &str), String> {
    let refused = || {
        format!(
            "{name:?} is not a repository: give it as owner/repo, as GitHub shows it (letters, \
             digits, `_`, `.` and `-`)"
        )
    };
    if !erpc_api::federation::is_repository_display(name) {
        return Err(refused());
    }
    let (owner, repo) = name.split_once('/').ok_or_else(refused)?;
    if [owner, repo].iter().any(|p| matches!(*p, "." | "..")) {
        return Err(refused());
    }
    Ok((owner, repo))
}

/// The URL of the repository `owner/repo`, which [`split_repo`] has
/// checked.
pub(crate) fn repo_url(owner: &str, repo: &str) -> String {
    format!("{REPOS_URL}/{owner}/{repo}")
}

/// Where a redirect from `from` to `location` goes, if it stays on GitHub's
/// API over https.
///
/// # Errors
///
/// [`LookupError::Redirect`] for anywhere else.
pub(crate) fn next_hop(from: &str, location: &str) -> Result<String, LookupError> {
    let base = reqwest::Url::parse(from).map_err(|e| LookupError::Redirect(e.to_string()))?;
    let next = base
        .join(location)
        .map_err(|_| LookupError::Redirect("to a location that is not a URL".to_owned()))?;
    let on_api = next.scheme() == "https"
        && next.host_str() == Some(HOST)
        && next.port().is_none()
        && next.username().is_empty()
        && next.password().is_none();
    if !on_api {
        return Err(LookupError::Redirect(format!(
            "away from {HOST} (to {})",
            next.host_str().unwrap_or("nowhere")
        )));
    }
    let next = next.to_string();
    erpc_core::endpoints::ensure_service_url(&next)
        .map_err(|e| LookupError::Redirect(e.to_string()))?;
    Ok(next)
}

/// Reads GitHub's answer for `name`.
///
/// # Errors
///
/// [`LookupError::NotFound`] for a 404, [`LookupError::Refused`] for another
/// refusal, [`LookupError::Malformed`] for an answer without the ids or
/// with a name that is not `owner/repo`.
pub(crate) fn parse(name: &str, status: u16, body: &str) -> Result<Repository, LookupError> {
    match status {
        200 => {}
        404 => return Err(LookupError::NotFound(name.to_owned())),
        status => {
            return Err(LookupError::Refused {
                name: name.to_owned(),
                status,
            });
        }
    }
    let answer: Answer =
        serde_json::from_str(body).map_err(|e| LookupError::Malformed(e.to_string()))?;
    if answer.id == 0 || answer.owner.id == 0 {
        return Err(LookupError::Malformed("an id of 0".to_owned()));
    }
    if !erpc_api::federation::is_repository_display(&answer.full_name) {
        return Err(LookupError::Malformed(
            "the repository's name is not owner/repo".to_owned(),
        ));
    }
    let default_branch = answer
        .default_branch
        .as_str()
        .filter(|name| erpc_api::federation::branch_ref(name).is_ok())
        .map(ToOwned::to_owned);
    Ok(Repository {
        id: answer.id.to_string(),
        owner_id: answer.owner.id.to_string(),
        full_name: answer.full_name,
        default_branch,
    })
}

/// The client the lookup sends with.
///
/// Not covered by a test: `https_only`, the redirect policy and the user
/// agent (the only header the client is configured with; no default
/// headers are set) are applied when a request is sent, not when it is
/// built, so a test that builds a request cannot see them, and one that sent it would
/// need a server that speaks TLS for `api.github.com`, which a test does
/// not have. The redirects the lookup does follow are [`follow`]'s, which
/// is tested; with `Policy::none()` the client hands every redirect to it
/// rather than following one itself.
fn client() -> Result<reqwest::Client, LookupError> {
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        // Plaintext is refused, whatever a redirect names.
        .https_only(true)
        // Every redirect goes to `follow`, which checks where it leads.
        .redirect(reqwest::redirect::Policy::none())
        // GitHub refuses requests without one.
        .user_agent(concat!("erpc/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| LookupError::Transport(e.to_string()))
}

/// The request for `url`: the headers GitHub's API documents, and no
/// credential of any kind.
pub(crate) fn request(client: &reqwest::Client, url: &str) -> reqwest::RequestBuilder {
    client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
}

/// One answer from GitHub: its status, its `Location` when it has one, and
/// its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answered {
    /// The HTTP status.
    pub(crate) status: u16,
    /// The `Location` header, when there was one that is text.
    pub(crate) location: Option<String>,
    /// The body, as text.
    pub(crate) body: String,
}

/// Looks up `owner/repo` on GitHub, anonymously.
///
/// # Errors
///
/// [`LookupError`] when GitHub cannot be asked, does not know the
/// repository publicly, or answers something unreadable.
pub(crate) async fn lookup(owner: &str, repo: &str) -> Result<Repository, LookupError> {
    let client = client()?;
    follow(owner, repo, |url| fetch(&client, url)).await
}

/// Asks `url` once, with [`request`], and reads the answer.
async fn fetch(client: &reqwest::Client, url: String) -> Result<Answered, LookupError> {
    let mut response = request(client, &url)
        .send()
        .await
        .map_err(|e| LookupError::Transport(e.to_string()))?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| LookupError::Transport(e.to_string()))?
    {
        if body.len() + chunk.len() > MAX_BYTES {
            return Err(LookupError::Malformed("the answer is too large".to_owned()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Answered {
        status,
        location,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// The lookup, over the transport `ask`: the repository's URL is asked,
/// and a redirect is followed only by [`next_hop`] (to another
/// `https://api.github.com/` URL), at most [`MAX_HOPS`] times. Each URL is
/// checked against erpc's declared hosts before it is asked.
pub(crate) async fn follow<F, Fut>(
    owner: &str,
    repo: &str,
    mut ask: F,
) -> Result<Repository, LookupError>
where
    F: FnMut(String) -> Fut,
    Fut: core::future::Future<Output = Result<Answered, LookupError>>,
{
    let name = format!("{owner}/{repo}");
    let mut url = repo_url(owner, repo);
    for _ in 0..=MAX_HOPS {
        erpc_core::endpoints::ensure_service_url(&url)
            .map_err(|e| LookupError::Transport(e.to_string()))?;
        let answer = ask(url.clone()).await?;
        if (300..400).contains(&answer.status) {
            let location = answer
                .location
                .ok_or_else(|| LookupError::Redirect("to nowhere".to_owned()))?;
            url = next_hop(&url, &location)?;
            continue;
        }
        return parse(&name, answer.status, &answer.body);
    }
    Err(LookupError::Redirect("too many times".to_owned()))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::{
        Answered, LookupError, MAX_HOPS, REPOS_URL, follow, next_hop, parse, repo_url, request,
        split_repo,
    };

    #[test]
    fn the_lookup_url_is_a_declared_host() {
        let (owner, repo) = split_repo("elsoul/erpc-cli").expect("a repository");
        let url = repo_url(owner, repo);
        assert_eq!(url, format!("{REPOS_URL}/elsoul/erpc-cli"));
        assert!(erpc_core::endpoints::ensure_service_url(&url).is_ok());
    }

    #[test]
    fn the_lookup_carries_no_credential() {
        // The client the lookup uses, and the request it sends. What the
        // client itself adds when it sends (its User-Agent) is not in a
        // built request, so it is not seen here.
        let client = super::client().expect("a client");
        let built = request(&client, &repo_url("elsoul", "erpc-cli"))
            .build()
            .expect("a request");
        assert!(
            built
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .is_none()
        );
        assert!(built.headers().get(reqwest::header::COOKIE).is_none());
        let names: Vec<&str> = built
            .headers()
            .keys()
            .map(reqwest::header::HeaderName::as_str)
            .collect();
        assert_eq!(names, ["accept", "x-github-api-version"], "{names:?}");
        assert!(built.url().username().is_empty() && built.url().password().is_none());
        assert!(built.url().query().is_none());
    }

    /// A fake GitHub: answers each URL asked from `answers`, in order, and
    /// keeps what was asked.
    async fn drive(
        answers: Vec<Answered>,
    ) -> (Result<super::Repository, LookupError>, Vec<String>) {
        let asked = RefCell::new(Vec::new());
        let answers = RefCell::new(answers.into_iter());
        let result = follow("old-owner", "old-name", |url: String| {
            asked.borrow_mut().push(url);
            let next = answers.borrow_mut().next();
            async move { next.ok_or_else(|| LookupError::Transport("no more answers".to_owned())) }
        })
        .await;
        (result, asked.into_inner())
    }

    fn redirect(location: Option<&str>) -> Answered {
        Answered {
            status: 301,
            location: location.map(ToOwned::to_owned),
            body: String::new(),
        }
    }

    fn found() -> Answered {
        Answered {
            status: 200,
            location: None,
            body: r#"{"id": 123456, "full_name": "new-owner/new-name", "owner": {"id": 7890}}"#
                .to_owned(),
        }
    }

    #[tokio::test]
    async fn a_redirect_within_the_api_is_followed_and_the_name_it_ends_at_is_used() {
        let (result, asked) = drive(vec![
            redirect(Some("https://api.github.com/repositories/123456")),
            found(),
        ])
        .await;
        let repository = result.expect("found");
        assert_eq!(repository.full_name, "new-owner/new-name");
        assert_eq!(repository.id, "123456");
        assert_eq!(
            asked,
            [
                repo_url("old-owner", "old-name"),
                "https://api.github.com/repositories/123456".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn a_relative_redirect_stays_on_the_api() {
        let (result, asked) = drive(vec![redirect(Some("/repositories/123456")), found()]).await;
        assert!(result.is_ok());
        assert_eq!(asked[1], "https://api.github.com/repositories/123456");
    }

    #[tokio::test]
    async fn a_redirect_to_another_host_is_refused_without_a_second_request() {
        let (result, asked) = drive(vec![
            redirect(Some("https://github.com/new-owner/new-name")),
            found(),
        ])
        .await;
        assert!(
            matches!(result, Err(LookupError::Redirect(_))),
            "{result:?}"
        );
        assert_eq!(asked.len(), 1, "{asked:?}");
    }

    #[tokio::test]
    async fn a_redirect_without_a_location_is_refused() {
        let (result, asked) = drive(vec![redirect(None), found()]).await;
        assert!(
            matches!(result, Err(LookupError::Redirect(_))),
            "{result:?}"
        );
        assert_eq!(asked.len(), 1);
    }

    #[tokio::test]
    async fn redirects_stop_after_the_most_hops() {
        let endless = (0..10)
            .map(|i| redirect(Some(&format!("https://api.github.com/repositories/{i}"))))
            .collect();
        let (result, asked) = drive(endless).await;
        assert!(
            matches!(result, Err(LookupError::Redirect(_))),
            "{result:?}"
        );
        assert_eq!(asked.len(), MAX_HOPS + 1, "{asked:?}");
    }

    #[tokio::test]
    async fn a_404_after_no_redirect_is_not_found() {
        let (result, asked) = drive(vec![Answered {
            status: 404,
            location: None,
            body: r#"{"message":"Not Found"}"#.to_owned(),
        }])
        .await;
        assert_eq!(
            result,
            Err(LookupError::NotFound("old-owner/old-name".to_owned()))
        );
        assert_eq!(asked.len(), 1);
    }

    #[test]
    fn only_a_repository_name_is_put_in_the_path() {
        assert_eq!(split_repo("a_b.c/d-e"), Ok(("a_b.c", "d-e")));
        for bad in [
            "elsoul",
            "elsoul/erpc-cli/extra",
            "../x",
            "x/..",
            "./x",
            "x/.",
            "a b/c",
            "a/b?x=1",
            "a/b#c",
            "a%2F/b",
            "",
        ] {
            assert!(split_repo(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_redirect_is_followed_only_on_githubs_api() {
        let from = repo_url("old-owner", "old-name");
        assert_eq!(
            next_hop(&from, "https://api.github.com/repositories/123456").as_deref(),
            Ok("https://api.github.com/repositories/123456")
        );
        assert_eq!(
            next_hop(&from, "/repositories/123456").as_deref(),
            Ok("https://api.github.com/repositories/123456")
        );
        for away in [
            "https://github.com/elsoul/erpc-cli",
            "https://api.github.com:8443/repositories/1",
            "https://user@api.github.com/repositories/1",
            "//github.com/x",
        ] {
            assert!(
                matches!(next_hop(&from, away), Err(LookupError::Redirect(_))),
                "{away}"
            );
        }
    }

    #[test]
    fn the_ids_and_the_current_name_are_read() {
        let body = r#"{"id": 123456, "name": "new-name", "full_name": "octo-org/new-name",
            "private": false, "owner": {"login": "octo-org", "id": 7890}}"#;
        assert_eq!(
            parse("octo-org/old-name", 200, body),
            Ok(super::Repository {
                id: "123456".to_owned(),
                owner_id: "7890".to_owned(),
                full_name: "octo-org/new-name".to_owned(),
                default_branch: None,
            })
        );
    }

    #[test]
    fn the_default_branch_is_read_when_it_is_a_name_a_rule_can_match() {
        let reply = |branch: &str| {
            format!(
                r#"{{"id": 1, "full_name": "a/b", "owner": {{"id": 2}}, "default_branch": {branch}}}"#
            )
        };
        for (given, expected) in [
            (r#""main""#, Some("main")),
            (r#""release/1.x""#, Some("release/1.x")),
            ("null", None),
            ("7", None),
            (r#"["main"]"#, None),
            (r#""""#, None),
            (r#""a b""#, None),
            (r#""refs/tags/v1""#, None),
        ] {
            // A default branch that is not a name is no default, and does
            // not make the ids unreadable.
            let found = parse("a/b", 200, &reply(given)).expect("the ids are read");
            assert_eq!(found.default_branch.as_deref(), expected, "{given}");
        }
        let absent = r#"{"id": 1, "full_name": "a/b", "owner": {"id": 2}}"#;
        assert_eq!(
            parse("a/b", 200, absent)
                .expect("the ids are read")
                .default_branch,
            None
        );
    }

    #[test]
    fn a_private_or_missing_repository_is_not_found() {
        assert_eq!(
            parse("octo-org/hidden", 404, r#"{"message":"Not Found"}"#),
            Err(LookupError::NotFound("octo-org/hidden".to_owned()))
        );
        assert!(matches!(
            parse("octo-org/x", 403, "{}"),
            Err(LookupError::Refused { status: 403, .. })
        ));
    }

    #[test]
    fn an_answer_without_usable_ids_is_refused() {
        for body in [
            "<!DOCTYPE html>",
            r#"{"id": 1, "full_name": "a/b"}"#,
            r#"{"id": "1", "full_name": "a/b", "owner": {"id": 2}}"#,
            r#"{"id": 0, "full_name": "a/b", "owner": {"id": 2}}"#,
            r#"{"id": 1, "full_name": "a/b", "owner": {"id": -2}}"#,
            r#"{"id": 1, "full_name": "a b", "owner": {"id": 2}}"#,
            r#"{"id": 1.5, "full_name": "a/b", "owner": {"id": 2}}"#,
        ] {
            assert!(
                matches!(parse("a/b", 200, body), Err(LookupError::Malformed(_))),
                "{body}"
            );
        }
    }

    /// The real lookup, against GitHub: `cargo test -p erpc
    /// federation::github -- --ignored`.
    #[tokio::test]
    #[ignore = "contacts api.github.com"]
    async fn the_lookup_reads_a_public_repository_and_misses_a_missing_one() {
        let found = super::lookup("elsoul", "erpc-cli").await.expect("found");
        assert!(erpc_api::federation::is_github_id(&found.id));
        assert!(erpc_api::federation::is_github_id(&found.owner_id));
        assert!(found.full_name.eq_ignore_ascii_case("elsoul/erpc-cli"));
        assert!(matches!(
            super::lookup("elsoul", "this-repository-does-not-exist-9f2c").await,
            Err(LookupError::NotFound(_))
        ));
    }
}
