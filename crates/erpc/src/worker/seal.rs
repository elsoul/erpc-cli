// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Sealing an app's secret to the machines that may open it, and opening
//! one sealed to this machine: HPKE (RFC 9180), single shot, with
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, in its base mode
//! (sealed by the dashboard, with no sender) and its auth mode (sealed by
//! erpc on a machine, which authenticates as the sender with its own
//! sealing key). That is a Diffie-Hellman proof, not a signature: whoever
//! holds the recipient's key can make a seal that names any sender.
//!
//! The ERPC account keeps only what this makes: the encapsulated key
//! (`enc`) and the ciphertext (`ct`), as unpadded base64url. It cannot open
//! them. What a seal is for is bound into it as its associated data: the
//! account, the app's id there, the app, the setting's name and the
//! secret's version ([`Aad`]), so a seal moved to another of them does not
//! open.
//!
//! Built from aws-lc-rs's X25519, HMAC-SHA256 (HKDF's extract), HKDF's
//! expand and AES-256-GCM. A Diffie-Hellman result of all zeros (a
//! low-order public key) stops both sealing and opening.

#![expect(
    dead_code,
    reason = "the commands that seal and open come with the next change; this one is the cipher and its known answers"
)]

use aws_lc_rs::aead::{AES_256_GCM, Aad as GcmAad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::{hkdf, hmac};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// The `info` every seal carries.
pub(crate) const INFO: &[u8] = b"erpc-worker-secret:v1";

/// The suite's ids: KEM, KDF and AEAD.
const KEM_ID: u16 = 0x0020;
const KDF_ID: u16 = 0x0001;
const AEAD_ID: u16 = 0x0002;

/// The modes this uses: base, and auth.
const MODE_BASE: u8 = 0x00;
const MODE_AUTH: u8 = 0x02;

/// Sizes, in bytes: a key, a shared secret, an AEAD key, a nonce, a tag.
const N_PK: usize = 32;
const N_SECRET: usize = 32;
const N_K: usize = 32;
const N_N: usize = 12;
const N_TAG: usize = 16;

/// The largest value sealed, in bytes.
pub(crate) const PLAINTEXT_MAX: usize = 8192;

/// Why a seal could not be made or opened. None of them carries a key, a
/// value or ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SealError {
    /// A public key, an encapsulated key or a ciphertext not in its form.
    Form(&'static str),
    /// The Diffie-Hellman result was all zeros: a key that is not one.
    ZeroSecret,
    /// The cipher could not run.
    Cipher,
    /// It did not open: not sealed to this key, from this sender, for this
    /// account, app, name and version, or changed since.
    Open,
    /// The value is not one a secret may be: 1 to 8192 bytes of UTF-8,
    /// without a NUL.
    Value,
    /// An element of the associated data is not in its form.
    Aad(&'static str),
}

impl core::fmt::Display for SealError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Form(what) => write!(f, "{what} is not in the form a seal has"),
            Self::ZeroSecret => f.write_str("the key exchange gave nothing; the key is not one"),
            Self::Cipher => f.write_str("the cipher could not run"),
            Self::Open => f.write_str("it does not open with this key for this secret"),
            Self::Value => {
                f.write_str("a secret's value is 1 to 8192 bytes of UTF-8, without a NUL")
            }
            Self::Aad(what) => write!(f, "{what} is not in the form a seal names it in"),
        }
    }
}

impl core::error::Error for SealError {}

// ------------------------------------------------------------ the KDF

/// I2OSP(n, 2).
const fn two(n: u16) -> [u8; 2] {
    n.to_be_bytes()
}

/// The KEM's suite id: `"KEM" ‖ I2OSP(kem_id, 2)`.
fn kem_suite() -> Vec<u8> {
    [b"KEM".as_slice(), &two(KEM_ID)].concat()
}

/// The key schedule's suite id: "HPKE" ‖ kem ‖ kdf ‖ aead.
fn hpke_suite() -> Vec<u8> {
    [
        b"HPKE".as_slice(),
        &two(KEM_ID),
        &two(KDF_ID),
        &two(AEAD_ID),
    ]
    .concat()
}

/// HKDF-Extract(salt, ikm): HMAC-SHA256 keyed by the salt.
fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    Zeroizing::new(hmac::sign(&key, ikm).as_ref().to_vec())
}

/// A length, as HKDF's expand takes it.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand(prk, info, len).
fn expand(prk: &[u8], info: &[&[u8]], len: usize) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk);
    let mut out = Zeroizing::new(vec![0; len]);
    prk.expand(info, Len(len))
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| SealError::Cipher)?;
    Ok(out)
}

/// LabeledExtract(salt, label, ikm), under `suite`.
fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let labeled = Zeroizing::new([b"HPKE-v1".as_slice(), suite, label, ikm].concat());
    extract(salt, &labeled)
}

/// LabeledExpand(prk, label, info, len), under `suite`.
fn labeled_expand(
    suite: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let length = two(u16::try_from(len).map_err(|_| SealError::Cipher)?);
    expand(prk, &[&length, b"HPKE-v1", suite, label, info], len)
}

// ------------------------------------------------------------ the KEM

/// A sealing key's secret half: 32 bytes, wiped when dropped.
#[derive(Clone)]
pub(crate) struct SecretKey(Zeroizing<[u8; 32]>);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl SecretKey {
    /// The key with these 32 bytes.
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// A new key, from the system's random source.
    pub(crate) fn generate() -> Result<Self, SealError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(bytes.as_mut()).map_err(|_| SealError::Cipher)?;
        Ok(Self(bytes))
    }

    /// The key RFC 9180's `DeriveKeyPair` makes from `ikm`: what a test's
    /// fixed keys are, and nothing else.
    pub(crate) fn derive(ikm: &[u8]) -> Result<Self, SealError> {
        let suite = kem_suite();
        let prk = labeled_extract(&suite, b"", b"dkp_prk", ikm);
        let sk = labeled_expand(&suite, &prk, b"sk", b"", 32)?;
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes.copy_from_slice(&sk);
        Ok(Self(bytes))
    }

    /// The bytes, for the store that keeps them.
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key as a store keeps it: its 32 bytes as unpadded base64url.
    pub(crate) fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.0.as_ref()))
    }

    /// The key a store kept as [`SecretKey::to_text`] wrote it, refused
    /// when it is not 32 bytes in that canonical form.
    pub(crate) fn from_text(text: &str) -> Result<Self, SealError> {
        let text = text.trim();
        let form = || SealError::Form("a sealing key");
        // Decoded and written back with nothing left unwiped: the key's text
        // is the key.
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(text).map_err(|_| form())?);
        if bytes.len() != 32 || *Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())) != text {
            return Err(form());
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bytes);
        Ok(Self(key))
    }

    fn private(&self) -> Result<PrivateKey, SealError> {
        PrivateKey::from_private_key(&X25519, self.0.as_ref()).map_err(|_| SealError::Cipher)
    }

    /// Its public half: 32 bytes.
    pub(crate) fn public(&self) -> Result<[u8; 32], SealError> {
        let public = self
            .private()?
            .compute_public_key()
            .map_err(|_| SealError::Cipher)?;
        public.as_ref().try_into().map_err(|_| SealError::Cipher)
    }
}

/// DH(sk, pk), refused when it is all zeros. aws-lc refuses that itself
/// (its X25519 fails on an all-zero result, the one way it fails for a
/// 32-byte key), and the result is checked here as well.
fn dh(sk: &SecretKey, pk: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let out = agreement::agree(
        &sk.private()?,
        UnparsedPublicKey::new(&X25519, pk),
        SealError::ZeroSecret,
        |secret| Ok(Zeroizing::new(secret.to_vec())),
    )?;
    if out.iter().all(|b| *b == 0) {
        return Err(SealError::ZeroSecret);
    }
    Ok(out)
}

/// `ExtractAndExpand(dh, kem_context)`: the shared secret.
fn shared_secret(dh: &[u8], kem_context: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let suite = kem_suite();
    let prk = labeled_extract(&suite, b"", b"eae_prk", dh);
    labeled_expand(&suite, &prk, b"shared_secret", kem_context, N_SECRET)
}

/// A buffer for the Diffie-Hellman results, the first one in it, with room
/// for the second: one that grew would leave the first behind, unwiped.
fn joined(first: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut all = Zeroizing::new(Vec::with_capacity(2 * N_SECRET));
    all.extend_from_slice(first);
    all
}

/// `Encap` (or `AuthEncap`, with `sender`) to `pk_r` under the ephemeral key
/// `sk_e`: the shared secret and `enc`.
fn encap(
    sk_e: &SecretKey,
    pk_r: &[u8; 32],
    sender: Option<&SecretKey>,
) -> Result<(Zeroizing<Vec<u8>>, [u8; 32]), SealError> {
    let enc = sk_e.public()?;
    let mut dh_all = joined(&dh(sk_e, pk_r)?);
    let mut kem_context = [enc.as_slice(), pk_r].concat();
    if let Some(sk_s) = sender {
        dh_all.extend_from_slice(&dh(sk_s, pk_r)?);
        kem_context.extend_from_slice(&sk_s.public()?);
    }
    Ok((shared_secret(&dh_all, &kem_context)?, enc))
}

/// `Decap` (or `AuthDecap`, with `sender`) of `enc` by `sk_r`.
fn decap(
    enc: &[u8; 32],
    sk_r: &SecretKey,
    sender: Option<&[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let pk_r = sk_r.public()?;
    let mut dh_all = joined(&dh(sk_r, enc)?);
    let mut kem_context = [enc.as_slice(), &pk_r].concat();
    if let Some(pk_s) = sender {
        dh_all.extend_from_slice(&dh(sk_r, pk_s)?);
        kem_context.extend_from_slice(pk_s);
    }
    shared_secret(&dh_all, &kem_context)
}

// ---------------------------------------------------- the key schedule

/// `KeySchedule(mode, shared_secret, info)` with no PSK: the AEAD key and the
/// base nonce, which a single-shot seal uses as its nonce.
fn key_schedule(
    mode: u8,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, [u8; N_N]), SealError> {
    let suite = hpke_suite();
    let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
    let context = [&[mode][..], &psk_id_hash, &info_hash].concat();
    let secret = labeled_extract(&suite, shared_secret, b"secret", b"");
    let key = labeled_expand(&suite, &secret, b"key", &context, N_K)?;
    let nonce = labeled_expand(&suite, &secret, b"base_nonce", &context, N_N)?;
    let mut base_nonce = [0u8; N_N];
    base_nonce.copy_from_slice(&nonce);
    Ok((key, base_nonce))
}

mod open_ops;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use open_ops::{Aad, Sealed, check_value, open, seal_auth};
pub(crate) use open_ops::{fingerprint, public_key, public_key_text};
#[cfg(test)]
use open_ops::{open_with, seal_with};
