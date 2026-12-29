// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The node command tree and what the chains' node commands share: the
//! dispatch (`tree`), the commands that are implemented (`nodes`), common
//! helpers, reaching a node's host (`host`), reading a concealed 1Password
//! field (`credentials`), same-owner custody backups (`custody_backup`),
//! original dedicated EVM signers (`original_signer`), reports, help, and
//! the opt-in server security check.

#[cfg(feature = "security-check-pilot")]
pub(crate) mod check;
pub(crate) mod common;
pub(crate) mod credentials;
pub(crate) mod custody_backup;
pub(crate) mod help;
pub(crate) mod host;
pub(crate) mod nodes;
pub(crate) mod original_signer;
pub(crate) mod report;
#[cfg(feature = "security-check-pilot")]
pub(crate) mod server_security;
pub(crate) mod tree;

#[cfg(test)]
mod tests {
    #[test]
    fn carried_chain_time_service_helpers_match_canonical_ops_template() {
        let canonical = erpc_ops::TIME_SERVICE;
        let copies = [
            (
                "bsc",
                erpc_chain_bsc::TEMPLATES
                    .get_file("node/time_service.py")
                    .expect("bsc time_service.py")
                    .contents(),
            ),
            (
                "eth",
                erpc_chain_eth::file("validator/time_service.py").expect("eth time_service.py"),
            ),
            (
                "near",
                erpc_chain_near::TEMPLATES
                    .get_file("node/time_service.py")
                    .expect("near time_service.py")
                    .contents(),
            ),
            (
                "polygon",
                erpc_chain_polygon::TEMPLATES
                    .get_file("setup/time_service.py")
                    .expect("polygon time_service.py")
                    .contents(),
            ),
            (
                "tron",
                erpc_chain_tron::file("jinja/time_service.py").expect("tron time_service.py"),
            ),
        ];
        for (chain, bytes) in copies {
            assert_eq!(
                bytes, canonical,
                "{chain} time_service.py drifted from erpc_ops::TIME_SERVICE"
            );
        }
    }
}
