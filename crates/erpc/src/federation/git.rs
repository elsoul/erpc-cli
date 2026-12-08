// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What `erpc federation setup` reads from the repository it is run in: the
//! top of its working tree, its remotes, a remote's default branch and the
//! workflow files under `.github/workflows`.
//!
//! `git` is run with fixed arguments and no shell, with no input, and with
//! its error output discarded: a remote's URL can carry a token, and git
//! quotes the URL in some of its errors. A URL is held as a
//! [`SecretString`] and leaves [`github_repo`] only as the `owner/repo` it
//! names; no message, error or `Debug` output holds it. Nothing here writes
//! to the repository.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use secrecy::{ExposeSecret as _, SecretString};

use crate::storage::clean;

/// The most remotes read.
const MAX_REMOTES: usize = 16;

/// The most directory entries looked at for workflow files.
const MAX_ENTRIES: usize = 1000;

/// One remote of the repository: its name and its URL, which may hold a
/// token.
pub(crate) struct Remote {
    /// The remote's name, as git lists it.
    pub(crate) name: String,
    /// Where it points.
    pub(crate) url: SecretString,
}

impl core::fmt::Debug for Remote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Remote")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The repository a GitHub URL names, as `(owner, repo)`: `https` with or
/// without userinfo, `ssh://`, and the `git@github.com:owner/repo` form.
/// `None` for any other host, scheme or shape, and for a name that is not
/// `owner/repo`.
pub(crate) fn github_repo(url: &str) -> Option<(String, String)> {
    let path = if url.contains("://") {
        let parsed = reqwest::Url::parse(url).ok()?;
        // `https` takes no port but its own; `ssh` takes one.
        let scheme_ok = match parsed.scheme() {
            "https" => parsed.port().is_none(),
            "ssh" => true,
            _ => false,
        };
        // The host is compared whole: `github.com.example` and
        // `github.com@example` are other hosts.
        if !scheme_ok
            || parsed.host_str() != Some("github.com")
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return None;
        }
        parsed.path().to_owned()
    } else {
        // `[user@]github.com:owner/repo`: whatever comes before the last
        // `@` is the user, and is never read.
        let (head, path) = url.split_once(':')?;
        let host = head.rsplit_once('@').map_or(head, |(_, host)| host);
        if !host.eq_ignore_ascii_case("github.com") {
            return None;
        }
        path.to_owned()
    };
    let path = path.strip_prefix('/').unwrap_or(&path);
    let path = path.strip_suffix('/').unwrap_or(path);
    let path = path.strip_suffix(".git").unwrap_or(path);
    let (owner, repo) = super::github::split_repo(path).ok()?;
    Some((owner.to_owned(), repo.to_owned()))
}

/// A remote that is on GitHub: its name and the repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OnGithub {
    /// The remote's name.
    pub(crate) remote: String,
    /// The repository's owner.
    pub(crate) owner: String,
    /// The repository's name.
    pub(crate) repo: String,
}

/// What the remotes say about the repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Picked {
    /// One repository.
    One(OnGithub),
    /// Several repositories, none of them from `origin`: one is to be
    /// chosen.
    Several(Vec<OnGithub>),
}

/// Why the remotes name no repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RemoteError {
    /// The repository has no remote.
    NoRemote,
    /// None of its remotes is on github.com.
    NoGithubRemote,
    /// `origin` is not on github.com. Holds the remote's name.
    NotGithub(String),
}

/// The repository the remotes name: `origin` when there is one (and it
/// must be on github.com), else the only GitHub repository the remotes
/// name, else the list to choose from. Two remotes that name the same
/// repository count once.
pub(crate) fn pick_remote(remotes: &[Remote]) -> Result<Picked, RemoteError> {
    if remotes.is_empty() {
        return Err(RemoteError::NoRemote);
    }
    let on_github = |remote: &Remote| {
        github_repo(remote.url.expose_secret()).map(|(owner, repo)| OnGithub {
            remote: remote.name.clone(),
            owner,
            repo,
        })
    };
    if let Some(origin) = remotes.iter().find(|r| r.name == "origin") {
        return on_github(origin)
            .map(Picked::One)
            .ok_or_else(|| RemoteError::NotGithub(origin.name.clone()));
    }
    let mut found: Vec<OnGithub> = Vec::new();
    for on in remotes.iter().filter_map(on_github) {
        let again = found.iter().any(|seen| {
            seen.owner.eq_ignore_ascii_case(&on.owner) && seen.repo.eq_ignore_ascii_case(&on.repo)
        });
        if !again {
            found.push(on);
        }
    }
    match found.len() {
        0 => Err(RemoteError::NoGithubRemote),
        1 => Ok(Picked::One(found.remove(0))),
        _ => Ok(Picked::Several(found)),
    }
}

/// The workflow files directly under `<top>/.github/workflows`, as
/// `.github/workflows/<file>`, sorted: only `.yml` and `.yaml` files, and
/// not the directories under it, which GitHub does not read.
pub(crate) fn workflows_in(top: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(top.join(".github").join("workflows")) else {
        return Vec::new();
    };
    let mut found: Vec<String> = entries
        .take(MAX_ENTRIES)
        .filter_map(Result::ok)
        // A file, or a link to one: not a directory that is named like one.
        .filter(|entry| std::fs::metadata(entry.path()).is_ok_and(|m| m.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .map(|name| format!("{}{name}", erpc_api::federation::WORKFLOW_DIR))
        // A name with a control character is not one to print or to copy.
        .filter(|path| erpc_api::federation::is_workflow_path(path) && clean(path) == *path)
        .collect();
    found.sort();
    found
}

/// Runs `git` with `args` (in `dir` when given) and returns what it printed
/// without its final line break. `None` when git is not there, fails or
/// prints text that is not UTF-8.
fn git(dir: Option<&Path>, args: &[&str]) -> Option<String> {
    let mut command = Command::new("git");
    if let Some(dir) = dir {
        command.arg("-C").arg(dir);
    }
    let output = command
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let text = String::from_utf8(output.stdout).ok()?;
    Some(text.trim_end_matches(['\n', '\r']).to_owned())
}

/// The top of the working tree the current directory is in.
pub(crate) fn top_level() -> Option<PathBuf> {
    top_level_from(None)
}

/// The top of the working tree `dir` is in, or the current directory's
/// when there is no `dir`.
fn top_level_from(dir: Option<&Path>) -> Option<PathBuf> {
    git(dir, &["rev-parse", "--show-toplevel"])
        .filter(|top| !top.is_empty())
        .map(PathBuf::from)
}

/// Whether `name` is one git can have given as a remote's name and is safe
/// to give back to git as an argument.
fn remote_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

/// The remotes of the repository at `top`, with the URLs git would use.
pub(crate) fn remotes(top: &Path) -> Vec<Remote> {
    let Some(names) = git(Some(top), &["remote"]) else {
        return Vec::new();
    };
    names
        .lines()
        .filter(|name| remote_name(name))
        .take(MAX_REMOTES)
        .filter_map(|name| {
            let url = git(Some(top), &["remote", "get-url", "--", name])?;
            Some(Remote {
                name: name.to_owned(),
                url: SecretString::from(url),
            })
        })
        .collect()
}

/// The branch `remote` has as its `HEAD`, as the last fetch or clone saw it.
pub(crate) fn remote_head(top: &Path, remote: &str) -> Option<String> {
    if !remote_name(remote) {
        return None;
    }
    let reference = format!("refs/remotes/{remote}/HEAD");
    let short = git(Some(top), &["symbolic-ref", "--short", &reference])?;
    let branch = short.strip_prefix(&format!("{remote}/"))?;
    erpc_api::federation::branch_ref(branch)
        .is_ok()
        .then(|| branch.to_owned())
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::{
        OnGithub, Picked, Remote, RemoteError, github_repo, pick_remote, remote_head, remote_name,
        remotes, top_level_from, workflows_in,
    };

    /// A stand-in for a token, in the userinfo of a URL: no credential's
    /// shape, so no scanner takes it for one.
    const USERINFO: &str = "sekrit-user:sekrit-pass";

    /// `https://` and `rest`, joined (see the refusal test).
    fn web(rest: &str) -> String {
        ["https", "://", rest].concat()
    }

    fn remote(name: &str, url: &str) -> Remote {
        Remote {
            name: name.to_owned(),
            url: SecretString::from(url.to_owned()),
        }
    }

    fn on(remote: &str, owner: &str, repo: &str) -> OnGithub {
        OnGithub {
            remote: remote.to_owned(),
            owner: owner.to_owned(),
            repo: repo.to_owned(),
        }
    }

    #[test]
    fn every_form_of_a_github_remote_gives_owner_and_repo() {
        let with_userinfo = format!("https://{USERINFO}@github.com/octo-org/octo-repo.git");
        for url in [
            "https://github.com/octo-org/octo-repo.git",
            "https://github.com/octo-org/octo-repo",
            "https://github.com/octo-org/octo-repo/",
            "https://GitHub.com/octo-org/octo-repo.git",
            with_userinfo.as_str(),
            "https://sekrit-token@github.com/octo-org/octo-repo",
            "git@github.com:octo-org/octo-repo.git",
            "git@github.com:octo-org/octo-repo",
            "org-1234@github.com:octo-org/octo-repo.git",
            "ssh://git@github.com/octo-org/octo-repo.git",
            "ssh://git@github.com:22/octo-org/octo-repo.git",
            "ssh://git@github.com:443/octo-org/octo-repo",
        ] {
            assert_eq!(
                github_repo(url),
                Some(("octo-org".to_owned(), "octo-repo".to_owned())),
                "{url}"
            );
        }
    }

    #[test]
    fn another_host_or_shape_is_not_a_github_repository() {
        // These are not destinations: they are what a remote may name, to
        // be refused. The scheme is joined on, as the other refusal
        // fixtures of this repository do, so that the endpoint gate reads
        // the file for the hosts erpc contacts.
        let refused_with_a_scheme = [
            web("gitlab.com/octo-org/octo-repo.git"),
            web("github.com.evil.example/octo-org/octo-repo.git"),
            web("notgithub.com/octo-org/octo-repo.git"),
            web("evil.example/github.com/octo-org/octo-repo"),
            web("github.com@evil.example/octo-org/octo-repo"),
            web(&format!("{USERINFO}@gitlab.com/octo-org/octo-repo.git")),
            ["http", "://github.com/octo-org/octo-repo.git"].concat(),
            web("github.com/octo-org"),
            web("github.com/octo-org/octo-repo/extra"),
            web("github.com/octo-org/.."),
            web("github.com/octo-org/octo-repo?x=1"),
            web("github.com/octo-org/octo-repo#frag"),
            web("github.com/octo-org/octo%2Frepo"),
            web("github.com:8443/octo-org/octo-repo"),
        ];
        let other_forms = [
            "ssh://git@notgithub.com/octo-org/octo-repo.git",
            "git@notgithub.com:octo-org/octo-repo.git",
            "git@gitlab.com:octo-org/octo-repo.git",
            "git@github.com.evil.example:octo-org/octo-repo.git",
            "github.com@evil.example:octo-org/octo-repo.git",
            "git://github.com/octo-org/octo-repo.git",
            "file:///home/someone/octo-repo",
            "/home/someone/octo-repo",
            "../octo-repo",
            "C:\\Users\\someone\\octo-repo",
            "",
        ];
        for url in refused_with_a_scheme
            .iter()
            .map(String::as_str)
            .chain(other_forms)
        {
            assert_eq!(github_repo(url), None, "{url}");
        }
    }

    #[test]
    fn a_remotes_url_is_in_no_message_error_or_debug_output() {
        let url = web(&format!("{USERINFO}@gitlab.com/octo-org/octo-repo.git"));
        let remotes = [remote("origin", &url)];
        let error = pick_remote(&remotes).expect_err("not on github.com");
        // A failure names the part of the URL and the output, never the text.
        for (output, shown) in [
            ("the error's Debug", format!("{error:?}")),
            ("the remote list's Debug", format!("{remotes:?}")),
            ("the remote's Debug", format!("{:?}", remotes[0])),
        ] {
            for (part, text) in [
                ("the user name", "sekrit-user"),
                ("the password", "sekrit-pass"),
                ("the host", "gitlab.com"),
            ] {
                assert!(!shown.contains(text), "{part} of the URL is in {output}");
            }
        }
        assert_eq!(error, RemoteError::NotGithub("origin".to_owned()));
        let ok = pick_remote(&[remote(
            "origin",
            &format!("https://{USERINFO}@github.com/octo-org/octo-repo.git"),
        )]);
        let shown = format!("{ok:?}");
        assert!(
            !shown.contains("sekrit"),
            "a part of the URL is in the Debug of a picked remote"
        );
        assert_eq!(ok, Ok(Picked::One(on("origin", "octo-org", "octo-repo"))));
    }

    #[test]
    fn origin_is_taken_first_and_other_remotes_only_without_one() {
        let github = |name: &str, repo: &str| remote(name, &format!("git@github.com:o/{repo}.git"));
        // origin wins over a remote listed before it.
        assert_eq!(
            pick_remote(&[github("fork", "a"), github("origin", "b")]),
            Ok(Picked::One(on("origin", "o", "b")))
        );
        // An origin that is not on github.com is refused, not skipped.
        assert_eq!(
            pick_remote(&[
                remote("origin", &web("gitlab.com/o/x.git")),
                github("fork", "a")
            ]),
            Err(RemoteError::NotGithub("origin".to_owned()))
        );
        // Without origin: one GitHub remote is the repository, however many
        // other remotes there are.
        assert_eq!(
            pick_remote(&[
                remote("mirror", &web("gitlab.com/o/x.git")),
                github("fork", "a")
            ]),
            Ok(Picked::One(on("fork", "o", "a")))
        );
        // Two remotes that name one repository count once, in any case.
        assert_eq!(
            pick_remote(&[
                github("fork", "a"),
                remote("backup", "https://github.com/O/A.git")
            ]),
            Ok(Picked::One(on("fork", "o", "a")))
        );
        // Two repositories, no origin: the person chooses.
        assert_eq!(
            pick_remote(&[github("fork", "a"), github("upstream", "b")]),
            Ok(Picked::Several(vec![
                on("fork", "o", "a"),
                on("upstream", "o", "b")
            ]))
        );
        assert_eq!(pick_remote(&[]), Err(RemoteError::NoRemote));
        assert_eq!(
            pick_remote(&[remote("mirror", &web("gitlab.com/o/x.git"))]),
            Err(RemoteError::NoGithubRemote)
        );
    }

    #[test]
    fn only_the_top_level_yml_and_yaml_files_are_workflows_and_they_are_sorted() {
        let top = tempfile::tempdir().expect("a directory of the test's own");
        let dir = top.path().join(".github").join("workflows");
        std::fs::create_dir_all(dir.join("nested")).expect("directories");
        std::fs::create_dir_all(dir.join("folder.yml")).expect("a directory named like a file");
        for file in [
            "b.yaml",
            "a.yml",
            "Z.yml",
            "notes.md",
            "a.yml.bak",
            ".yml",
            "nested/d.yml",
        ] {
            std::fs::write(dir.join(file), "on: push\n").expect("a file");
        }
        assert_eq!(
            workflows_in(top.path()),
            [
                ".github/workflows/Z.yml",
                ".github/workflows/a.yml",
                ".github/workflows/b.yaml"
            ]
        );
        // No such directory: no workflows, and no failure.
        let empty = tempfile::tempdir().expect("a directory of the test's own");
        assert!(workflows_in(empty.path()).is_empty());
    }

    #[test]
    fn only_a_plain_remote_name_is_given_back_to_git() {
        for name in ["origin", "fork", "my-fork", "up_stream", "team/fork", "a.b"] {
            assert!(remote_name(name), "{name}");
        }
        for name in [
            "",
            "-x",
            "--upload-pack=x",
            "a b",
            "a;b",
            "a\nb",
            "$(x)",
            "a'b",
        ] {
            assert!(!remote_name(name), "{name:?}");
        }
    }

    /// The four git calls, run for real in a repository of the test's own:
    /// `cargo test -p erpc federation::git:: -- --ignored`. The filter ends
    /// in `::`: without it, it also runs the ignored test of
    /// `federation::github`, which contacts api.github.com.
    #[test]
    #[ignore = "runs git"]
    fn the_git_calls_read_a_real_repository() {
        let top = tempfile::tempdir().expect("a directory of the test's own");
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(top.path())
                .args(args)
                .stdin(std::process::Stdio::null())
                .status()
                .expect("git runs");
            assert!(status.success(), "{args:?}");
        };
        git(&["init", "-q"]);
        let origin = format!("https://{USERINFO}@github.com/octo-org/octo-repo.git");
        git(&["remote", "add", "origin", &origin]);
        git(&["remote", "add", "fork", "git@github.com:me/octo-repo.git"]);
        git(&[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/trunk",
        ]);
        std::fs::create_dir(top.path().join("sub")).expect("a directory");
        // From a directory below the top, and not in a repository at all.
        let found = top_level_from(Some(&top.path().join("sub"))).expect("a repository");
        assert_eq!(
            found.canonicalize().expect("a path"),
            top.path().canonicalize().expect("a path")
        );
        let listed = remotes(&found);
        let names: Vec<&str> = listed.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["fork", "origin"]);
        assert_eq!(
            pick_remote(&listed),
            Ok(Picked::One(on("origin", "octo-org", "octo-repo")))
        );
        assert_eq!(remote_head(&found, "origin").as_deref(), Some("trunk"));
        assert_eq!(remote_head(&found, "fork"), None);
        assert_eq!(remote_head(&found, "-x"), None);
        let plain = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(top_level_from(Some(plain.path())), None);
    }
}
