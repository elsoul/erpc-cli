// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{EXAMPLES, Path, PathBuf, shown};

/// The package a `Cargo.toml` describes and the binary to build: the one
/// `asked` for, the only `[[bin]]`, or the package's own when it has a
/// `src/main.rs`. The names in it are the file's author's: what is said
/// of them is said as [`shown`].
pub(super) fn cargo_package(
    text: &str,
    has_main: bool,
    asked: Option<&str>,
) -> Result<(String, String), String> {
    let doc: toml::Table = text.parse().map_err(|e: toml::de::Error| {
        t!("worker_import.cargo.unreadable", error = shown(e.message()))
    })?;
    let Some(package) = doc
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
    else {
        return Err(if doc.get("workspace").is_some() {
            t!("worker_import.cargo.workspace")
        } else {
            t!("worker_import.cargo.no_package")
        });
    };
    let mut bins: Vec<String> = doc
        .get("bin")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|b| b.get("name").and_then(toml::Value::as_str))
        .map(ToOwned::to_owned)
        .collect();
    if has_main && !bins.iter().any(|b| b == package) {
        bins.push(package.to_owned());
    }
    let bin = match asked {
        Some(asked) if bins.iter().any(|b| b == asked) => asked.to_owned(),
        Some(asked) => {
            return Err(t!(
                "worker_import.cargo.no_such_bin",
                asked,
                bins = shown(&bins.join(", "))
            ));
        }
        None => match bins.as_slice() {
            [] => return Err(t!("worker_import.cargo.no_bin", package = shown(package))),
            [only] => only.clone(),
            _ => {
                return Err(t!(
                    "worker_import.cargo.several_bins",
                    bins = shown(&bins.join(", "))
                ));
            }
        },
    };
    Ok((package.to_owned(), bin))
}

/// The most that is read of a file in the app's directory: 1 MiB, far
/// more than a dotenv file, a Cargo.toml, a Dockerfile or a compose file
/// a person wrote.
pub(super) const MAX_TEXT: u64 = 1024 * 1024;

/// Why a file in the app's directory was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Unread {
    /// A link that leads outside the app's directory, or nowhere.
    Link,
    /// An example file that is a link, wherever it leads.
    LinkedExample,
    /// Not a regular file: a pipe, a device, a directory.
    NotAFile,
    /// Larger than [`MAX_TEXT`].
    TooLarge,
    /// Not UTF-8 text.
    NotText,
    /// The system would not open or read it, and why.
    Failed(String),
}

impl Unread {
    /// The line that says `file` was not read.
    pub(super) fn said(&self, file: &str) -> String {
        match self {
            Self::Link => t!("worker_import.unread.link", file),
            Self::LinkedExample => t!("worker_import.unread.linked_example", file),
            Self::NotAFile => t!("worker_import.unread.not_a_file", file),
            Self::TooLarge => t!("worker_import.unread.too_large", file),
            Self::NotText => t!("worker_import.unread.not_text", file),
            Self::Failed(error) => t!("worker_import.unread.failed", file, error),
        }
    }

    /// The reason as one word, for a script.
    pub(super) const fn code(&self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::LinkedExample => "linked_example",
            Self::NotAFile => "not_a_file",
            Self::TooLarge => "too_large",
            Self::NotText => "not_text",
            Self::Failed(_) => "unreadable",
        }
    }
}

/// What is known of a file that was opened, to tell whether it is one
/// file with another name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Opened {
    /// How many names it has (hard links); one where that is not told.
    pub(super) names: u64,
    /// Its device and inode, where a file has them (Unix).
    pub(super) id: Option<(u64, u64)>,
}

impl Opened {
    #[cfg(unix)]
    pub(super) fn of(file: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            names: file.nlink(),
            id: Some((file.dev(), file.ino())),
        }
    }

    #[cfg(not(unix))]
    pub(super) fn of(_file: &std::fs::Metadata) -> Self {
        Self { names: 1, id: None }
    }
}

/// What is done with a file that is a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Links {
    /// Followed to a file inside the app.
    Inside,
    /// Not followed: the file is read only when it is one itself.
    NotFollowed,
}

/// The text of the file `name` in the app at `root`, which is its real
/// path; `None` when there is no such file.
///
/// A link is followed only to a file inside the app ([`Links::Inside`]):
/// the values of a file elsewhere on the machine are not this app's to
/// copy. An example file is read with [`Links::NotFollowed`]: its values
/// are copied, and a link under its name could lead to a file whose values
/// are not for copying, the app's own `.env` among them. What the name
/// leads to is looked at before it is opened, since opening a pipe waits
/// for a writer and opening a device can do more than read it, and again
/// once open, so that it is the file looked at that is read. No more than
/// [`MAX_TEXT`] is read of it.
///
/// With the text comes what is known of the file that was opened
/// ([`Opened`]), taken from the open file, so that it is said of the file
/// that was read and not of what is under its name a moment later.
pub(super) fn read_text(
    root: &Path,
    name: &str,
    links: Links,
) -> Result<Option<(String, Opened)>, Unread> {
    use std::io::Read as _;
    let failed = |e: std::io::Error| Unread::Failed(e.to_string());
    let named = root.join(name);
    let path = match std::fs::symlink_metadata(&named) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(failed(e)),
        Ok(link) if link.file_type().is_symlink() => match links {
            Links::NotFollowed => return Err(Unread::LinkedExample),
            Links::Inside => std::fs::canonicalize(&named)
                .ok()
                .filter(|target| target.starts_with(root))
                .ok_or(Unread::Link)?,
        },
        Ok(_) => named,
    };
    if !std::fs::symlink_metadata(&path).map_err(failed)?.is_file() {
        return Err(Unread::NotAFile);
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(&path).map_err(failed)?;
    let opened = file.metadata().map_err(failed)?;
    if !opened.is_file() {
        return Err(Unread::NotAFile);
    }
    if opened.len() > MAX_TEXT {
        return Err(Unread::TooLarge);
    }
    let which = Opened::of(&opened);
    // One byte more than is allowed, to tell a file that grew since.
    let mut bytes = Vec::new();
    file.take(MAX_TEXT + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > MAX_TEXT {
        return Err(Unread::TooLarge);
    }
    String::from_utf8(bytes)
        .map(|text| Some((text, which)))
        .map_err(|_| Unread::NotText)
}

/// The files of the app's directory as `import` reads them, and the ones
/// it would not read.
pub(super) struct Files {
    /// The app's directory, as its real path: what a link's target is
    /// held against.
    pub(super) root: PathBuf,
    pub(super) unread: Vec<(String, Unread)>,
    /// The example files read for their names only.
    pub(super) names_only: Vec<String>,
}

impl Files {
    pub(super) fn of(root: &Path) -> Self {
        Self {
            root: std::fs::canonicalize(root).unwrap_or_else(|_| root.to_owned()),
            unread: Vec::new(),
            names_only: Vec::new(),
        }
    }

    /// The text of the file `name`, when it is there and was read; one
    /// that was not read is kept, to be said.
    pub(super) fn text(&mut self, name: &str) -> Option<String> {
        self.read(name, Links::Inside).map(|(text, _)| text)
    }

    /// The text of the example file `name`, and whether its values are
    /// for copying. It is read only when it is a file itself, never
    /// through a link. Its values are not for copying when it is one file
    /// with another name, since what is under the other name may not have
    /// been written to be shared:
    ///
    /// - the file that was opened has more than one name (a hard link, to
    ///   `.env` or to any other file), which is told on Unix;
    /// - it is a dotenv file of the app that is no example
    ///   ([`Self::is_private`]).
    ///
    /// It is then read as `.env` is, and kept, to be said.
    pub(super) fn example(&mut self, name: &str) -> Option<(String, bool)> {
        let (text, opened) = self.read(name, Links::NotFollowed)?;
        let shared = opened.names > 1 || self.is_private(name, opened);
        if shared {
            self.names_only.push(name.to_owned());
        }
        Some((text, !shared))
    }

    pub(super) fn read(&mut self, name: &str, links: Links) -> Option<(String, Opened)> {
        read_text(&self.root, name, links).unwrap_or_else(|why| {
            self.unread.push((name.to_owned(), why));
            None
        })
    }

    /// Whether the example `name`, `opened` as it was read, is also a
    /// dotenv file of the app that is no example (`.env`, or `.env.` and
    /// anything): what is written through that name is then in this file.
    ///
    /// Told two ways. By the file's device and inode, on Unix: the same
    /// file, whatever names lead to it, and also when the example's name
    /// was given to another file while this one was being read. And by
    /// real paths, on every system: the other name is a link that leads
    /// to the example.
    pub(super) fn is_private(&self, name: &str, opened: Opened) -> bool {
        let real = std::fs::canonicalize(self.root.join(name)).ok();
        let entries = std::fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten();
        entries.into_iter().any(|entry| {
            let other = entry.file_name();
            let other = other.to_string_lossy();
            if !(other == ".env" || other.starts_with(".env.")) || EXAMPLES.contains(&&*other) {
                return false;
            }
            let path = entry.path();
            let same_file = opened.id.is_some()
                && std::fs::metadata(&path).is_ok_and(|other| Opened::of(&other).id == opened.id);
            let links_here = entry.file_type().is_ok_and(|kind| kind.is_symlink())
                && real.is_some()
                && std::fs::canonicalize(&path).ok() == real;
            same_file || links_here
        })
    }
}
