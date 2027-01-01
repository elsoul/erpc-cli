// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// `master.json` as it is written.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MasterFile {
    pub(super) format: String,
    pub(super) version: u32,
    pub(super) key_id: String,
    pub(super) kdf: String,
    pub(super) iterations: u32,
    pub(super) salt: String,
    pub(super) cipher: String,
    pub(super) nonce: String,
    pub(super) wrapped: String,
}

/// An entry's file as it is written.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EntryFile {
    pub(super) format: String,
    pub(super) version: u32,
    pub(super) key_id: String,
    pub(super) name: String,
    pub(super) kind: String,
    pub(super) kdf: String,
    pub(super) salt: String,
    pub(super) cipher: String,
    pub(super) nonce: String,
    pub(super) sealed: String,
}

/// What every file of the format starts from, read before the rest so an
/// unknown version is said as that and not as a missing field.
#[derive(Deserialize)]
pub(super) struct Head {
    pub(super) format: String,
    pub(super) version: u32,
}

/// `master.json`, checked and decoded.
pub(super) struct Wrapped {
    pub(super) key_id: String,
    pub(super) iterations: NonZeroU32,
    pub(super) salt: [u8; SALT],
    pub(super) nonce: [u8; NONCE],
    pub(super) sealed: [u8; KEY + TAG],
}

impl Wrapped {
    pub(super) fn aad(&self) -> String {
        master_aad(&self.key_id, self.iterations.get(), &self.salt)
    }
}

/// The associated data the master key is sealed with.
pub(super) fn master_aad(key_id: &str, iterations: u32, salt: &[u8; SALT]) -> String {
    format!(
        "{MASTER_FORMAT}\n{VERSION}\n{key_id}\n{KDF_PASSPHRASE}\n{iterations}\n{}\n{CIPHER}\n",
        hex(salt)
    )
}

/// The associated data the entry `name` is sealed with as a `kind`.
pub(super) fn entry_aad(key_id: &str, name: &str, kind: Kind, salt: &[u8; SALT]) -> String {
    format!(
        "{ENTRY_FORMAT}\n{VERSION}\n{key_id}\n{name}\n{}\n{KDF_ENTRY}\n{}\n{CIPHER}\n",
        kind.as_str(),
        hex(salt)
    )
}

/// The key a passphrase wraps the master key under.
pub(super) fn wrapping_key(
    passphrase: &str,
    salt: &[u8; SALT],
    iterations: NonZeroU32,
) -> Result<LessSafeKey, KeystoreError> {
    let mut key = Zeroizing::new([0_u8; KEY]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        passphrase.as_bytes(),
        key.as_mut(),
    );
    UnboundKey::new(&CHACHA20_POLY1305, key.as_slice())
        .map(LessSafeKey::new)
        .map_err(|_| KeystoreError::Crypto)
}

pub(super) fn random(out: &mut [u8]) -> Result<(), KeystoreError> {
    aws_lc_rs::rand::fill(out).map_err(|_| KeystoreError::NoRandom)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// The bytes `text` spells in hex, or none when it is not hex.
pub(super) fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

pub(super) fn unhex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    unhex(text)?.try_into().ok()
}

/// Whether `id` is a key id as this format writes one.
pub(super) fn is_key_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `part` may be a service or an account: what a `keystore:`
/// reference takes, and never `.`, `..` or a hidden file.
pub(super) fn is_part(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 128
        && !part.starts_with('.')
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether two names are one file where a file system ignores case, or
/// drops a `.` from the end of a name as Windows does. The names here are
/// ASCII ([`is_part`]), so ASCII case is all the case there is.
pub(super) fn same_file(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// The names in `dir` that are `name` or another spelling of it
/// ([`same_file`]). A directory that is not there holds none.
pub(super) fn spellings(dir: &Path, name: &str) -> Result<Vec<String>, KeystoreError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io("list", dir, &e)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io("list", dir, &e))?;
        // A name that is not UTF-8 is no spelling of an ASCII one.
        if let Some(other) = entry.file_name().to_str()
            && same_file(other, name)
        {
            found.push(other.to_owned());
        }
    }
    Ok(found)
}

/// Text a keystore file supplied, as an error may show it: in quotes, cut
/// to [`SHOWN`] characters, every character that is not printable ASCII
/// written as an escape. A file brought from another machine cannot put a
/// control character or an escape sequence on the terminal through it.
pub(super) fn shown(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars().take(SHOWN) {
        out.extend(c.escape_default());
    }
    out.push('"');
    if text.chars().nth(SHOWN).is_some() {
        out.push_str("...");
    }
    out
}

pub(super) fn io(what: &str, path: &Path, error: &std::io::Error) -> KeystoreError {
    KeystoreError::Io(format!("could not {what} {}: {error}", path.display()))
}

/// Makes `dir`, and what is above it, for the owner alone; one that is
/// there already is made the owner's alone too.
pub(super) fn private_dir(dir: &Path) -> Result<(), KeystoreError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|e| io("make", dir, &e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| io("make private", dir, &e))?;
    }
    Ok(())
}

/// Asks the system to put `dir`'s own record of a rename on disk. Not
/// every file system can, and the file itself was synced before it was
/// renamed, so a refusal is not a failure.
pub(super) fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// The whole of `path`, none when there is no such file, an error when it
/// is larger than `max`.
pub(super) fn read_file(path: &Path, max: u64) -> Result<Option<Vec<u8>>, KeystoreError> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io("read", path, &e)),
    };
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io("read", path, &e))?;
    if bytes.len() as u64 > max {
        return Err(unreadable(path, "it is larger than a keystore file is"));
    }
    Ok(Some(bytes))
}

pub(super) fn unreadable(path: &Path, why: &'static str) -> KeystoreError {
    KeystoreError::Unreadable {
        path: path.display().to_string(),
        why,
    }
}

pub(super) fn unsupported(path: &Path, what: String) -> KeystoreError {
    KeystoreError::Unsupported {
        path: path.display().to_string(),
        what,
    }
}

/// Checks that `bytes` is a file of `format` in a version this build
/// reads, before the rest of it is looked at.
pub(super) fn check_head(path: &Path, bytes: &[u8], format: &str) -> Result<(), KeystoreError> {
    let head: Head = serde_json::from_slice(bytes)
        .map_err(|_| unreadable(path, "it is not a JSON document of this format"))?;
    if head.format != format {
        return Err(unreadable(path, "it is another kind of file"));
    }
    if head.version != VERSION {
        return Err(unsupported(path, format!("version {}", head.version)));
    }
    Ok(())
}

/// `master.json` for `master`, wrapped under `passphrase` with this salt
/// and nonce. Apart from the randomness, so that a test pins the format
/// with values of its own.
pub(super) fn wrap(
    master: &Master,
    passphrase: &str,
    iterations: NonZeroU32,
    salt: &[u8; SALT],
    nonce: [u8; NONCE],
) -> Result<MasterFile, KeystoreError> {
    let key_id = master.id();
    let key = wrapping_key(passphrase, salt, iterations)?;
    // Room for the tag, so sealing does not move the key to a new buffer.
    let mut wrapped = Zeroizing::new(Vec::with_capacity(KEY + TAG));
    wrapped.extend_from_slice(master.0.as_slice());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(master_aad(&key_id, iterations.get(), salt).as_bytes()),
        &mut *wrapped,
    )
    .map_err(|_| KeystoreError::Crypto)?;
    Ok(MasterFile {
        format: MASTER_FORMAT.to_owned(),
        version: VERSION,
        key_id,
        kdf: KDF_PASSPHRASE.to_owned(),
        iterations: iterations.get(),
        salt: hex(salt),
        cipher: CIPHER.to_owned(),
        nonce: hex(&nonce),
        wrapped: hex(&wrapped),
    })
}

/// The file of the entry `name`: `value`, a `kind`, sealed under `master`
/// with this salt and nonce. Apart from the randomness, as [`wrap`] is.
pub(super) fn seal(
    master: &Master,
    name: &str,
    kind: Kind,
    salt: &[u8; SALT],
    nonce: [u8; NONCE],
    value: &str,
) -> Result<EntryFile, KeystoreError> {
    let key_id = master.id();
    // Room for the tag, so sealing does not move the value to a new
    // buffer and leave the old one unwiped.
    let mut sealed = Zeroizing::new(Vec::with_capacity(value.len() + TAG));
    sealed.extend_from_slice(value.as_bytes());
    master
        .entry_key(salt)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(entry_aad(&key_id, name, kind, salt).as_bytes()),
            &mut *sealed,
        )
        .map_err(|_| KeystoreError::Crypto)?;
    Ok(EntryFile {
        format: ENTRY_FORMAT.to_owned(),
        version: VERSION,
        key_id,
        name: name.to_owned(),
        kind: kind.as_str().to_owned(),
        kdf: KDF_ENTRY.to_owned(),
        salt: hex(salt),
        cipher: CIPHER.to_owned(),
        nonce: hex(&nonce),
        sealed: hex(&sealed),
    })
}

/// A keystore file as it is written to the disk.
pub(super) fn file_text(file: &impl Serialize) -> Result<String, serde_json::Error> {
    let mut text = serde_json::to_string_pretty(file)?;
    text.push('\n');
    Ok(text)
}
