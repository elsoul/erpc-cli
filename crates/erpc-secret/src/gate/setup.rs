// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Confirmation, Context, Denial, Network, Operation, Profile, fmt};

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NoTerminal => "no terminal is attached, and this key needs a person present",
            Self::FromAiPath => "an AI path may not resolve this key",
            Self::AiNotPermittedForWallet => {
                "this wallet is not marked for AI use; run the command yourself"
            }
            Self::ServiceAccount => "a service account may not reach this key",
            Self::OpEnvSession => {
                "a 1Password Connect or session variable is set in this \
                                   environment, which this key does not accept"
            }
            Self::SshSession => "this key may not be resolved from inside an SSH session",
            Self::OnNode => "this key may not be resolved on a node",
            Self::BiometricUnlockRequired => {
                "this key needs 1Password desktop unlock, which is switched off"
            }
        };
        f.write_str(text)
    }
}

/// The gate's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The request may proceed once the given confirmation is obtained.
    Allow(Confirmation),
    /// The request is refused, for this reason.
    Deny(Denial),
}

impl Decision {
    /// Whether the request may proceed.
    #[must_use]
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allow(_))
    }
}

/// Decides whether `profile` may be used for `operation` in `context`.
///
/// This is the whole of the design's gate table. Reading it top to bottom
/// is meant to be the same as reading that table row by row.
#[must_use]
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature is frozen and Context is expected to gain non-Copy fields"
)]
pub fn evaluate(profile: Profile, operation: Operation, context: &Context) -> Decision {
    match profile {
        Profile::SessionToken => Decision::Allow(Confirmation::None),
        Profile::AgentWallet => agent_wallet(context),
        Profile::HumanWallet { allow_ai } => human_wallet(allow_ai, operation, context),
        Profile::ValidatorIdentity { network } => validator_identity(network, context),
        Profile::NodeResident { network } => node_resident(network, context),
    }
}

/// An agent wallet is reachable from anywhere, including headless and AI.
///
/// Its limit is the balance and the policy attached to it, not the caller's
/// surroundings, so there is nothing here to refuse.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature is frozen and Context is expected to gain non-Copy fields"
)]
pub(super) fn agent_wallet(_context: &Context) -> Decision {
    Decision::Allow(Confirmation::None)
}

/// A person's wallet always needs that person at a terminal to sign.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature is frozen and Context is expected to gain non-Copy fields"
)]
pub(super) fn human_wallet(allow_ai: bool, operation: Operation, context: &Context) -> Decision {
    if context.service_account {
        return Decision::Deny(Denial::ServiceAccount);
    }
    // `allow_ai` decides whether an AI tool path may ask at all, so it is
    // checked before the shortcut below rather than after it. Asking and
    // being told no is the whole protection for a wallet not marked for
    // AI use; letting the request through as far as "prepare" and
    // refusing only the signature is a different, weaker rule than the
    // one this flag is documented to be.
    if context.ai_tool_path && !allow_ai {
        return Decision::Deny(Denial::AiNotPermittedForWallet);
    }
    // Drafting a payment reveals nothing, so the AI console may do it. The
    // signature is the step that needs the operator.
    if operation == Operation::Prepare {
        return Decision::Allow(Confirmation::None);
    }
    if context.ai_console {
        return Decision::Deny(Denial::FromAiPath);
    }
    if !context.has_tty {
        return Decision::Deny(Denial::NoTerminal);
    }
    Decision::Allow(Confirmation::Tty)
}

/// A validator identity. Mainnet is the strictest row in the table.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature is frozen and Context is expected to gain non-Copy fields"
)]
pub(super) fn validator_identity(network: Network, context: &Context) -> Decision {
    // Neither AI path, at any confirmation level. The reasoning is the
    // one that governs an unmarked human wallet: being told no is the
    // protection, and letting the request through to a confirmation is a
    // weaker rule. A validator identity is strictly more sensitive than a
    // wallet, and there is no legitimate AI-initiated use for one, so
    // there is no marker to set either.
    if context.ai_console || context.ai_tool_path {
        return Decision::Deny(Denial::FromAiPath);
    }
    if context.on_node {
        return Decision::Deny(Denial::OnNode);
    }

    if network.is_mainnet() {
        if context.service_account {
            return Decision::Deny(Denial::ServiceAccount);
        }
        if context.op_env_session {
            return Decision::Deny(Denial::OpEnvSession);
        }
        if !context.biometric_unlock {
            return Decision::Deny(Denial::BiometricUnlockRequired);
        }
        if context.in_ssh_session {
            return Decision::Deny(Denial::SshSession);
        }
        if !context.has_tty {
            return Decision::Deny(Denial::NoTerminal);
        }
        return Decision::Allow(Confirmation::TtyPhrase);
    }

    // Testnet and devnet: a service account is how CI reaches these, so it
    // is allowed and needs no terminal.
    if context.service_account {
        return Decision::Allow(Confirmation::None);
    }
    if context.in_ssh_session {
        return Decision::Deny(Denial::SshSession);
    }
    if !context.has_tty {
        return Decision::Deny(Denial::NoTerminal);
    }
    Decision::Allow(Confirmation::Tty)
}

/// Key material destined to live on a node. Only read when it is placed.
#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature is frozen and Context is expected to gain non-Copy fields"
)]
pub(super) fn node_resident(network: Network, context: &Context) -> Decision {
    if context.ai_console || context.ai_tool_path {
        return Decision::Deny(Denial::FromAiPath);
    }
    if context.service_account && network.is_mainnet() {
        return Decision::Deny(Denial::ServiceAccount);
    }
    if !context.has_tty {
        return Decision::Deny(Denial::NoTerminal);
    }
    Decision::Allow(Confirmation::Tty)
}
