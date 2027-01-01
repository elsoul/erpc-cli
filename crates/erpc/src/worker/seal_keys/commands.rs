// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::list_ops::{Asking, list_with, may_trust};
use super::show_ops::show_with;
use super::trust_revoke::{revoke_with, trust_with, untrust_with};
use super::{
    CliError, Outcome, StoreFlag, Stores, failed, kept, recorded, records_path, secrets, trusted,
};

/// Signed in, with what this machine files the account's records under.
pub(super) async fn signed() -> Result<(kept::Signed, String), CliError> {
    let signed = kept::Signed::open().await?;
    let uid = kept::Account::uid(&signed).await?;
    Ok((signed, kept::uid_tag(&uid)))
}

/// `erpc worker seal show`.
pub(crate) async fn show(json: bool, flag: Option<StoreFlag>, vault: Option<String>) -> Outcome {
    let run = async {
        let (signed, tag) = signed().await?;
        let path = records_path().map_err(failed)?;
        show_with(&signed, &mut Stores::new(flag, vault), &path, &tag).await
    };
    match run.await {
        Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
        Err(e) => e.into(),
    }
}

/// `erpc worker seal list`.
pub(crate) async fn list(json: bool) -> Outcome {
    let run = async {
        let (signed, tag) = signed().await?;
        let path = records_path().map_err(failed)?;
        let ours = recorded(&path, &tag).map_err(failed)?;
        let here = trusted(&path, &tag).map_err(failed)?;
        list_with(&signed, ours.as_ref(), &here).await
    };
    match run.await {
        Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
        Err(e) => e.into(),
    }
}

/// Who is asking, on this machine.
pub(super) fn asking_here(json: bool, yes: bool) -> Asking {
    Asking {
        yes,
        json,
        terminal: crate::account::session::has_terminal(),
        person: secrets::gate(secrets::context()),
    }
}

/// `erpc worker seal trust`.
pub(crate) async fn trust(json: bool, fingerprint: &str) -> Outcome {
    let run = async {
        let asking = asking_here(json, false);
        // Nobody to give it: refused before anything is reached.
        may_trust(&asking)?;
        let (signed, tag) = signed().await?;
        let path = records_path().map_err(failed)?;
        trust_with(
            &signed,
            &path,
            &tag,
            fingerprint,
            &asking,
            crate::node::common::confirm,
        )
        .await
    };
    match run.await {
        Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
        Err(e) => e.into(),
    }
}

/// `erpc worker seal untrust`.
pub(crate) async fn untrust(json: bool, key: &str) -> Outcome {
    let run = async {
        let (_, tag) = signed().await?;
        let path = records_path().map_err(failed)?;
        untrust_with(&path, &tag, key)
    };
    match run.await {
        Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
        Err(e) => e.into(),
    }
}

/// `erpc worker seal revoke`.
pub(crate) async fn revoke(json: bool, key: &str, yes: bool) -> Outcome {
    let run = async {
        let asking = asking_here(json, yes);
        let (signed, tag) = signed().await?;
        let path = records_path().map_err(failed)?;
        revoke_with(
            &signed,
            &path,
            &tag,
            key,
            &asking,
            crate::node::common::confirm,
        )
        .await
    };
    match run.await {
        Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
        Err(e) => e.into(),
    }
}
