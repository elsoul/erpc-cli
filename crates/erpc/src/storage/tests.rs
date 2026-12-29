// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn temp() -> tempfile::NamedTempFile {
    tempfile::NamedTempFile::new().expect("temp")
}

#[test]
fn a_file_erpc_did_not_encrypt_is_refused_unless_plain() {
    // Refused as soon as the first bytes show it, and when the whole
    // file is shorter than the header.
    let refused = Sink::Undecided(Vec::new(), Err("no key"), false, temp());
    assert_eq!(
        refused.write(b"plain text").err().as_deref(),
        Some(NOT_SEALED)
    );
    let short = Sink::Undecided(Vec::new(), Err("no key"), false, temp())
        .write(b"abc")
        .expect("too short to tell");
    assert_eq!(short.finish().err().as_deref(), Some(NOT_SEALED));
    // Taken as it is with --plain.
    let taken = Sink::Undecided(Vec::new(), Err("no key"), true, temp())
        .write(b"plain text")
        .expect("plain");
    assert!(matches!(taken, Sink::Plain(_)));
    let (_, decrypted) = Sink::Undecided(Vec::new(), Err("no key"), true, temp())
        .write(b"ab")
        .expect("short")
        .finish()
        .expect("plain");
    assert!(!decrypted);
}

#[test]
fn an_encrypted_file_says_why_there_is_no_key() {
    let key = crate::storage::crypt::MasterKey::new([3; 32]);
    let mut sealed = Vec::new();
    std::io::Read::read_to_end(
        &mut crate::storage::crypt::Sealer::new(&b"secret"[..], &key).expect("sealer"),
        &mut sealed,
    )
    .expect("seals");
    let why = "the storage key could not be read: 1Password is locked";
    let sink = Sink::Undecided(Vec::new(), Err(why), false, temp());
    assert_eq!(sink.write(&sealed).err().as_deref(), Some(why));
    let opened = Sink::Undecided(Vec::new(), Ok(&key), false, temp())
        .write(&sealed)
        .expect("opens");
    let (_, decrypted) = opened.finish().expect("finishes");
    assert!(decrypted);
}

/// Bytes in the gigabyte user-api sizes plans in.
const GB: u64 = 1_073_741_824;

#[test]
fn plans_are_bought_in_five_gb_steps() {
    assert_eq!(units_for(5), Ok(1));
    assert_eq!(units_for(100), Ok(20));
    assert_eq!(units_for(5000), Ok(1000));
    assert!(units_for(0).is_err());
    assert!(units_for(7).is_err());
    assert!(units_for(5005).is_err());
}

#[test]
fn sizes_and_counts_read_well() {
    assert_eq!(bytes(0), "0 B");
    assert_eq!(bytes(1023), "1023 B");
    assert_eq!(bytes(5 * GB), "5.00 GB");
    assert_eq!(bytes(1536), "1.50 KB");
    assert_eq!(thousands(200_000), "200,000");
    assert_eq!(thousands(999), "999");
    assert_eq!(euros(840), "8.40");
    assert_eq!(euros(100), "1.00");
    assert_eq!(percent(1, 0), "no capacity");
}

#[test]
fn server_text_cannot_drive_the_terminal() {
    assert_eq!(clean("a\u{1b}[2Jb"), "a?[2Jb");
    assert_eq!(clean("x\u{202e}y"), "x?y");
    assert_eq!(clean("backups/2026-10-29.tar"), "backups/2026-10-29.tar");
}
