// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Original dedicated Arbitrum signer custody.

use crate::node::original_signer::{self, SignerScope};
pub(crate) use crate::node::original_signer::{Binding, Original};
use erpc_auth::store::one_password::OpRunner;
use secrecy::SecretString;

const SCOPE: SignerScope = SignerScope {
    label: "Arbitrum",
    slug: "arbitrum",
    format_tag: "arbitrum-original-signer-v1",
    networks: &["mainnet"],
};

/// `fresh` may be supplied only in the invocation that created and durably read
/// back the fresh public binding. A retry passes None and must recover the
/// existing original; an absent/ambiguous original never authorizes regeneration.
pub(crate) fn original(
    op: &impl OpRunner,
    binding: &Binding<'_>,
    fresh: Option<&SecretString>,
) -> Result<Original, String> {
    original_signer::original(op, &SCOPE, binding, fresh)
}

#[cfg(test)]
mod tests {
    use super::{Binding, original};
    use erpc_auth::store::{StoreError, one_password::OpOutput, one_password::OpRunner};
    use erpc_wallet::evm::EvmKey;
    use secrecy::{ExposeSecret, SecretString};

    struct Noop;
    impl OpRunner for Noop {
        fn run(&self, _args: &[&str], _stdin: Option<&str>) -> Result<OpOutput, StoreError> {
            panic!("invalid network must fail before op invocation")
        }
    }

    #[test]
    fn arbitrum_custody_accepts_only_mainnet_bindings() {
        let key = SecretString::from("01".repeat(32));
        let address = EvmKey::from_hex(key.expose_secret())
            .unwrap()
            .address()
            .to_string()
            .to_lowercase();
        let owner = "i".repeat(26);
        let creation = "c".repeat(32);
        let err = original(
            &Noop,
            &Binding {
                vault: "vault",
                network: "testnet",
                owner: &owner,
                creation: &creation,
                address: &address,
            },
            Some(&key),
        )
        .err()
        .expect("testnet rejected");
        assert_eq!(err, "invalid original Arbitrum signer binding");
    }
}
