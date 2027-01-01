// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn gcm(key: &[u8]) -> Result<LessSafeKey, SealError> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| SealError::Cipher)
}

/// A value sealed: the encapsulated key and the ciphertext with its tag.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Sealed {
    /// The encapsulated key, 32 bytes.
    pub(crate) enc: [u8; 32],
    /// The ciphertext, the tag at its end.
    pub(crate) ct: Vec<u8>,
}

impl core::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sealed(<redacted>)")
    }
}

impl Sealed {
    /// The encapsulated key as the account takes it: unpadded base64url.
    pub(crate) fn enc_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.enc)
    }

    /// The ciphertext as the account takes it: unpadded base64url.
    pub(crate) fn ct_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.ct)
    }

    /// A seal as the account sends it, each part checked to be in its
    /// canonical form and of a size a value of 1 to 8192 bytes makes.
    pub(crate) fn from_text(enc: &str, ct: &str) -> Result<Self, SealError> {
        let enc = public_key(enc).map_err(|_| SealError::Form("enc"))?;
        // 17 to 8208 bytes are 23 to 10944 characters: anything longer is
        // not decoded at all.
        if !(23..=10_944).contains(&ct.len()) {
            return Err(SealError::Form("ct"));
        }
        let ct = canonical(ct).ok_or(SealError::Form("ct"))?;
        if !(N_TAG + 1..=N_TAG + PLAINTEXT_MAX).contains(&ct.len()) {
            return Err(SealError::Form("ct"));
        }
        Ok(Self { enc, ct })
    }
}

/// Seals `pt` to `pk_r` with `info` and `aad`, under the ephemeral key
/// `sk_e`: base mode without `sender`, auth mode with it.
pub(super) fn seal_with(
    sk_e: &SecretKey,
    pk_r: &[u8; 32],
    sender: Option<&SecretKey>,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Sealed, SealError> {
    let (shared, enc) = encap(sk_e, pk_r, sender)?;
    let mode = if sender.is_some() {
        MODE_AUTH
    } else {
        MODE_BASE
    };
    let (key, nonce) = key_schedule(mode, &shared, info)?;
    // Room for the tag from the start: a buffer that grew would leave the
    // value behind, unwiped. Wiped if sealing fails.
    let mut ct = Zeroizing::new(Vec::with_capacity(pt.len() + N_TAG));
    ct.extend_from_slice(pt);
    gcm(&key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            GcmAad::from(aad),
            &mut *ct,
        )
        .map_err(|_| SealError::Cipher)?;
    Ok(Sealed {
        enc,
        ct: core::mem::take(&mut *ct),
    })
}

/// Opens `sealed` with `sk_r`, `info` and `aad`: base mode without
/// `sender`, auth mode with the sender's public key.
pub(super) fn open_with(
    sealed: &Sealed,
    sk_r: &SecretKey,
    sender: Option<&[u8; 32]>,
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let shared = decap(&sealed.enc, sk_r, sender)?;
    let mode = if sender.is_some() {
        MODE_AUTH
    } else {
        MODE_BASE
    };
    let (key, nonce) = key_schedule(mode, &shared, info)?;
    let mut buffer = Zeroizing::new(sealed.ct.clone());
    let len = gcm(&key)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            GcmAad::from(aad),
            &mut buffer,
        )
        .map_err(|_| SealError::Open)?
        .len();
    buffer.truncate(len);
    Ok(buffer)
}

// -------------------------------------------------------- what callers use

/// A secret's value as one may be sealed: 1 to 8192 bytes of UTF-8,
/// without a NUL.
pub(crate) fn check_value(value: &[u8]) -> Result<(), SealError> {
    let ok = (1..=PLAINTEXT_MAX).contains(&value.len())
        && core::str::from_utf8(value).is_ok()
        && !value.contains(&0);
    if ok { Ok(()) } else { Err(SealError::Value) }
}

/// Seals `value` from this machine (`sender`, its sealing key) to `pk_r`,
/// for `aad`: the auth mode, under a fresh ephemeral key.
pub(crate) fn seal_auth(
    pk_r: &[u8; 32],
    sender: &SecretKey,
    aad: &Aad,
    value: &[u8],
) -> Result<Sealed, SealError> {
    check_value(value)?;
    seal_with(
        &SecretKey::generate()?,
        pk_r,
        Some(sender),
        INFO,
        aad.text().as_bytes(),
        value,
    )
}

/// Opens `sealed` with this machine's key `sk_r`, for `aad`: from the
/// machine whose public key is `sender` (auth), or from the dashboard
/// (base, with no sender). The value is checked as a secret's.
pub(crate) fn open(
    sealed: &Sealed,
    sk_r: &SecretKey,
    sender: Option<&[u8; 32]>,
    aad: &Aad,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let value = open_with(sealed, sk_r, sender, INFO, aad.text().as_bytes())?;
    check_value(&value)?;
    Ok(value)
}

/// Unpadded base64url that encodes back to itself.
pub(super) fn canonical(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

/// A public key as the account and the dashboard write it: 32 bytes as
/// unpadded base64url (43 characters), canonical, the last byte's top bit
/// clear.
pub(crate) fn public_key(text: &str) -> Result<[u8; 32], SealError> {
    let bytes = canonical(text).ok_or(SealError::Form("a public key"))?;
    let key: [u8; N_PK] = bytes
        .try_into()
        .map_err(|_| SealError::Form("a public key"))?;
    if key[31] & 0x80 != 0 {
        return Err(SealError::Form("a public key"));
    }
    Ok(key)
}

/// A public key as text.
pub(crate) fn public_key_text(key: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

/// A key's fingerprint: `SHA256:` and the SHA-256 of its 32 bytes in
/// unpadded standard base64, as an SSH host key's is written.
pub(crate) fn fingerprint(key: &[u8; 32]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(key)))
}

/// What a seal is for, bound into it: the account, the app's id there, the
/// app, the setting's name and the secret's version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Aad {
    pub(super) text: String,
}

impl Aad {
    /// The associated data for `name` at `version` of `app` (`worker_id`
    /// in the account) of the account `user_id`, each element checked to
    /// be in its form first.
    pub(crate) fn new(
        user_id: u64,
        worker_id: &str,
        app: &str,
        name: &str,
        version: u64,
    ) -> Result<Self, SealError> {
        if !(1..=2_147_483_647).contains(&user_id) {
            return Err(SealError::Aad("the account's id"));
        }
        if !is_uuid_v4(worker_id) {
            return Err(SealError::Aad("the app's id"));
        }
        if !erpc_worker::manifest::is_slug(app, 32) {
            return Err(SealError::Aad("the app"));
        }
        if erpc_worker::manifest::check_setting_name(name).is_err() {
            return Err(SealError::Aad("the setting's name"));
        }
        if !(1..=4_294_967_295).contains(&version) {
            return Err(SealError::Aad("the version"));
        }
        Ok(Self {
            text: format!("erpc-worker-secret:v1:{user_id}:{worker_id}:{app}:{name}:{version}"),
        })
    }

    /// The text that is bound in.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }
}

/// Whether `id` is a version-4 UUID in lowercase.
pub(super) fn is_uuid_v4(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            14 => c == b'4',
            19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}
