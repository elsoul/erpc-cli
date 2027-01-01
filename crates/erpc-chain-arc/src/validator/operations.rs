// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Unsigned public transaction intent; no account key, gas signing or broadcast.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceIntent {
    /// Original chain ID; the external wallet must check it independently.
    pub chain_id: u64,
    /// Original network genesis, for the external RPC qualification.
    pub genesis_hash: String,
    /// Permissioned governance manager predeploy from the pinned native source.
    pub to: String,
    /// Exact externally held EVM account authorized to sign this action.
    pub from: String,
    /// Always zero native value; this interface never prepares funding transfers.
    pub value: String,
    /// Exact ABI calldata derived from the official contract signature.
    pub data: String,
    /// Human-readable required contract role, not a claim of live authorization.
    pub required_role: String,
    /// Public original signer identity, never the native seed.
    pub consensus_public_key: String,
    /// Whether the plan itself proves live permission or successful registration.
    pub admission_verified: bool,
}

pub(super) fn selector(signature: &str) -> Vec<u8> {
    Keccak256::digest(signature.as_bytes())[..4].to_vec()
}

pub(super) fn word(number: u64) -> [u8; 32] {
    let mut result = [0; 32];
    result[24..].copy_from_slice(&number.to_be_bytes());
    result
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::from("0x"), |mut result, byte| {
        let _ = write!(result, "{byte:02x}");
        result
    })
}

pub(super) fn address_word(value: &str) -> Result<[u8; 32], &'static str> {
    if !address(value) {
        return Err("a canonical external governance address is required");
    }
    let mut bytes = [0; 32];
    for (index, destination) in bytes[12..].iter_mut().enumerate() {
        *destination = u8::from_str_radix(&value[2 + index * 2..4 + index * 2], 16)
            .map_err(|_| "invalid external governance address")?;
    }
    Ok(bytes)
}

/// Prepare the official unsigned management call without handling financial keys.
///
/// # Errors
/// Refuses another original identity, malformed governance address, zero ID/power,
/// or a controller action whose proposed sender differs from the reserved controller.
pub fn prepare_governance(
    contract: &Contract,
    step: &GovernanceStep,
    sender: &str,
) -> Result<GovernanceIntent, &'static str> {
    use base64::Engine as _;
    contract.validate()?;
    let _ = address_word(sender)?;
    let (data, role) = match step {
        GovernanceStep::Register => {
            let mut data = selector("registerValidator(bytes)");
            data.extend_from_slice(&word(32));
            data.extend_from_slice(&word(32));
            data.extend_from_slice(
                &base64::engine::general_purpose::STANDARD
                    .decode(&contract.public_key)
                    .map_err(|_| "invalid original consensus public key")?,
            );
            (data, "validator-registerer")
        }
        GovernanceStep::ConfigureController {
            registration_id,
            voting_power_limit,
        } => {
            if *registration_id == 0 || *voting_power_limit == 0 {
                return Err(
                    "external registration ID and positive voting-power limit are required",
                );
            }
            let mut data = selector("configureController(address,uint256,uint64)");
            data.extend_from_slice(&address_word(&contract.controller)?);
            data.extend_from_slice(&word(*registration_id));
            data.extend_from_slice(&word(*voting_power_limit));
            (data, "permissioned-validator-manager-owner")
        }
        GovernanceStep::Activate | GovernanceStep::Remove => {
            if sender != contract.controller {
                return Err("the externally signing account must be the original controller");
            }
            (
                selector(if matches!(step, GovernanceStep::Activate) {
                    "activateValidator()"
                } else {
                    "removeValidator()"
                }),
                "configured-controller",
            )
        }
        GovernanceStep::VotingPower { voting_power } => {
            if sender != contract.controller || *voting_power == 0 {
                return Err("the original controller and positive voting power are required");
            }
            let mut data = selector("updateValidatorVotingPower(uint64)");
            data.extend_from_slice(&word(*voting_power));
            (data, "configured-controller-with-sufficient-power-limit")
        }
    };
    Ok(GovernanceIntent {
        chain_id: contract.chain_id,
        genesis_hash: contract.genesis_hash.clone(),
        to: MANAGER.into(),
        from: sender.into(),
        value: "0x0".into(),
        data: hex(&data),
        required_role: role.into(),
        consensus_public_key: contract.public_key.clone(),
        admission_verified: false,
    })
}
