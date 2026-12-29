// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Exact public-key qualification before selected concealed-field access.
use super::scope::{self, ScopeOwner, ScopeProfile};
use super::{ConsensusKey, KeyError, StoredKey, title};
use erpc_auth::store::one_password::OpRunner;

const PROFILE: ScopeProfile = ScopeProfile {
    tag_suffix: "key",
    origin_segment: "origin",
    title,
    require_origin_on_select: false,
};

/// The durable public host reservation which owns this node key.
pub struct Owner<'a> {
    /// Identifier of the original 1Password vault, never its mutable name.
    pub vault: &'a str,
    /// Qualified Arc network.
    pub network: &'a str,
    /// Original inventory node name.
    pub name: &'a str,
    /// Identifier of the original public RPC inventory item.
    pub item: &'a str,
}

impl<'a> Owner<'a> {
    const fn as_scope(&self) -> ScopeOwner<'a> {
        ScopeOwner {
            vault: self.vault,
            network: self.network,
            name: self.name,
            item: self.item,
        }
    }
}

/// Verify a pinned reference using only original-scope metadata and public fields.
/// Legacy unbound key items are accepted only through this explicit original reference.
/// # Errors
/// Refuses a changed item, wrong scope/type or public-key mismatch.
pub fn verify<R: OpRunner>(
    runner: &R,
    owner: &Owner<'_>,
    stored: &StoredKey,
) -> Result<(), KeyError> {
    scope::verify(runner, &PROFILE, &owner.as_scope(), stored)
}

/// Recover a newly created key only when its original public reservation tag matches.
/// This function never reads a private field or creates a replacement identity.
/// # Errors
/// Refuses legacy unbound adoption, ambiguity and mismatching public material.
pub fn find_original<R: OpRunner>(
    runner: &R,
    owner: &Owner<'_>,
    expected: &str,
) -> Result<Option<StoredKey>, KeyError> {
    scope::find_original(runner, &PROFILE, &owner.as_scope(), expected)
}

/// Create the original in-memory key after its public host reservation is durable.
/// Never call this to regenerate material for an existing incomplete reservation.
/// # Errors
/// An existing item, ambiguous response or failed readback is an error, not absence.
pub fn store_reserved<R: OpRunner>(
    runner: &R,
    owner: &Owner<'_>,
    key: &ConsensusKey,
) -> Result<StoredKey, KeyError> {
    scope::store_reserved(runner, &PROFILE, &owner.as_scope(), key)
}

/// Read exactly one concealed seed only after qualification of the original public binding.
/// # Errors
/// Rejects malformed references, non-concealed/multiple fields and metadata drift.
pub fn read<R: OpRunner>(
    runner: &R,
    owner: &Owner<'_>,
    stored: &StoredKey,
) -> Result<ConsensusKey, KeyError> {
    scope::read(runner, &PROFILE, &owner.as_scope(), stored)
}
