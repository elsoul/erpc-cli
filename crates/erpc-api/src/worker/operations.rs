// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Deserialize, Deserializer, Serialize, Serializer, fmt, token};

open_enum! {
    /// What a refusal was about.
    Code {
        /// A name, type, length, count or address the account does not take
        /// ([`Refusal::field`](super::Refusal::field) says which).
        InvalidRequest = "invalid_request",
        /// The facts are in a format the account does not read.
        UnsupportedFactsFormat = "unsupported_facts_format",
        /// The route is erpc's alone; a browser session came.
        DeviceSessionRequired = "device_session_required",
        /// An account access token came; no worker route takes one.
        AccessTokenNotAllowed = "access_token_not_allowed",
        /// No such app on this account.
        WorkerNotFound = "worker_not_found",
        /// No such environment in the app.
        EnvNotFound = "env_not_found",
        /// No such secret in the app.
        SecretNotFound = "secret_not_found",
        /// No such sealing key on this account.
        SealKeyNotFound = "seal_key_not_found",
        /// The server, line or storage key named is not this account's
        /// ([`Refusal::field`](super::Refusal::field) says which).
        ResourceNotFound = "resource_not_found",
        /// A create (expected revision 0) found the record there.
        AlreadyExists = "already_exists",
        /// The record moved since it was read
        /// ([`Refusal::current_revision`](super::Refusal::current_revision)).
        RevisionConflict = "revision_conflict",
        /// A start is open. On a delete: the environments holding one
        /// ([`Refusal::envs`](super::Refusal::envs)). On a start, a retry or a take-in: with
        /// [`Refusal::retry`](super::Refusal::retry), this start may have bought what it was for
        /// (the same key is sent again, or the start retried); without it,
        /// another start of the environment is open ([`Refusal::start_id`](super::Refusal::start_id))
        /// and this request bought nothing: that start is settled first.
        /// [`Refusal::reason`](super::Refusal::reason) may give the refusal a start met.
        StartPending = "start_pending",
        /// A sealing key that cannot be used.
        SealKeyUnusable = "seal_key_unusable",
        /// A sealing key that is revoked.
        SealKeyRevoked = "seal_key_revoked",
        /// A fingerprint that does not match the key.
        FingerprintMismatch = "fingerprint_mismatch",
        /// The account is closed. Every route answers it, with status 401
        /// (or 409, when it closed while the request was being answered),
        /// and it is a refusal, not an ended session: signing in again
        /// does not help.
        AccountClosed = "ACCOUNT_CLOSED",
        /// The account has no user record.
        UserNotFound = "user_not_found",
        /// A limit was reached ([`Refusal::limit`](super::Refusal::limit)).
        LimitExceeded = "limit_exceeded",
        /// The server or line is already in another environment or slot.
        AlreadyAttached = "already_attached",
        /// The account does not take that product into an environment
        /// ([`Refusal::reason`](super::Refusal::reason): `bundle_part`, a line bought as part of a
        /// Bundle, which stays with the Bundle).
        NotAdoptable = "not_adoptable",
        /// That slot of the environment holds another server.
        SlotOccupied = "slot_occupied",
        /// Another slot of the environment already runs the app.
        AppRunningElsewhere = "app_running_elsewhere",
        /// A delete found servers or lines still on record
        /// ([`Refusal::servers`](super::Refusal::servers), [`Refusal::lines`](super::Refusal::lines), and for an app
        /// [`Refusal::envs`](super::Refusal::envs)). Nothing was deleted or ended.
        ServersAttached = "servers_attached",
        /// The same start key came with another request.
        IdempotencyConflict = "IDEMPOTENCY_CONFLICT",
        /// A start could not be settled now ([`Refusal::start_id`](super::Refusal::start_id)).
        /// Whatever the reason, **the key is never sent to a start again**.
        /// What comes next depends on the request it answered, and on its
        /// [`Refusal::reason`](super::Refusal::reason). Whether a start is still open is what the
        /// list of open starts ([`money::list_starts`](super::money::list_starts)) says. "Later" is
        /// within a limit, after which the start's id goes to support.
        ///
        /// On a start, or on a retry of a start that is still open (which
        /// sends the start again under the same purchase):
        /// - `start_mismatch`: it bought what cannot be put on the
        ///   environment's record, and this does not clear by waiting. When
        ///   the environment holds all the lines it may, one is ended and
        ///   the start retried; otherwise its id goes to support.
        /// - `lookup_unavailable`: whether it bought anything is not known.
        ///   The start is not retried; once it is an hour old, it is
        ///   resolved.
        /// - Any other: nothing is sent again or retried; the reason and the
        ///   start's id go to support.
        ///
        /// On a retry of a start that is no longer open, which only looks up
        /// what it bought and records it, buying nothing:
        /// - `released`: it bought nothing; a new start may be made, with a
        ///   new key.
        /// - `row_unsettled`, `commit_failed`, `lookup_unavailable`: the same
        ///   retry is sent again later.
        /// - `slot_occupied`: the slot the server would take is held; it is
        ///   freed, then the retry sent again.
        /// - `start_mismatch`: as on a start.
        /// - `ACCOUNT_CLOSED`: nothing more is done.
        /// - `IDEMPOTENCY_CONFLICT`, `start_not_found`, `resource_not_found`,
        ///   and any other: the records disagree; the start's id goes to
        ///   support.
        ///
        /// On a resolve, which buys nothing:
        /// - `not_stale`: it is not an hour old yet; it is resolved later.
        /// - `row_unsettled`, `commit_failed`, `lookup_unavailable`: the same
        ///   resolve is sent again later.
        /// - `start_mismatch`: as on a start.
        /// - Any other: the start's id goes to support.
        ///
        /// A resolve answered [`Code::StartNotFound`] for a start these
        /// steps sent to it does not mean nothing was bought: the open starts
        /// and the environment are read again, and when the environment
        /// holds nothing more, the start's id goes to support, with no new
        /// start for that purchase.
        StartUnsettled = "start_unsettled",
        /// What the start was buying was ended while it was being bought.
        /// Unlike [`Code::StartPending`], sending the same key again is not
        /// the way on: it could buy a new one.
        StartEnded = "start_ended",
        /// The start may have bought something and its outcome is not
        /// known: send the same key again, or retry it
        /// ([`Refusal::start_id`](super::Refusal::start_id)).
        PurchaseUnavailable = "purchase_unavailable",
        /// No such start in the environment.
        StartNotFound = "start_not_found",
        /// No such server in the environment.
        ServerNotFound = "server_not_found",
        /// The server has no first login to read ([`Refusal::reason`](super::Refusal::reason):
        /// `server_gone`, the server is gone or not the person's; `no_box`,
        /// it has no machine attached).
        CredentialUnavailable = "credential_unavailable",
        /// No such line in the environment.
        LineNotFound = "line_not_found",
        /// The card has to be authenticated first, in the dashboard.
        PaymentAuthRequired = "PAYMENT_AUTH_REQUIRED",
        /// The account needs a billing address first
        /// ([`Refusal::missing_fields`](super::Refusal::missing_fields)).
        BillingAddressRequired = "billing_address_required",
        /// The purchase was refused; nothing was bought.
        PurchaseRefused = "purchase_refused",
        /// The ERPC Credit balance does not cover the start.
        InsufficientCredit = "insufficient_credit",
        /// Nothing of that kind is free in that region now.
        OutOfStock = "OUT_OF_STOCK",
        /// The region is down.
        RegionDown = "REGION_DOWN",
        /// UDP Forwarding Premium is not on sale.
        UdpPremiumNotOnSale = "UDP_FORWARDING_PREMIUM_NOT_ON_SALE",
        /// That line is not sold to this account through an environment.
        UnsupportedForAccount = "unsupported_for_account",
        /// Too many requests: wait, then send the same request again
        /// ([`Refusal::retry_after`](super::Refusal::retry_after) when it says how long).
        RateLimited = "rate_limited",
        /// The server or line was not ended ([`Refusal::reason`](super::Refusal::reason)). On a
        /// delete, the reason `operation_in_progress` says another operation
        /// holds the environment: some of what the request was to end may
        /// already be ended, and it is sent again after
        /// [`Refusal::retry_after`](super::Refusal::retry_after) ([`Refusal::current_revision`](super::Refusal::current_revision)).
        EndRefused = "end_refused",
        /// A delete ended as many as one request may; send it again
        /// ([`Refusal::remaining`](super::Refusal::remaining), [`Refusal::current_revision`](super::Refusal::current_revision)).
        EndInProgress = "end_in_progress",
        /// A delete found a server or line it cannot end; nothing was ended
        /// ([`Refusal::reason`](super::Refusal::reason), [`Refusal::servers`](super::Refusal::servers), [`Refusal::lines`](super::Refusal::lines)).
        ServersNotEndable = "servers_not_endable",
        /// The environment is not ready to switch servers.
        SwitchNotReady = "switch_not_ready",
        /// Some lines are left to point at the new server
        /// ([`Refusal::repoint_lines`](super::Refusal::repoint_lines), [`Refusal::retry_after`](super::Refusal::retry_after)).
        RepointIncomplete = "repoint_incomplete",
        /// Nothing was repointed ([`Refusal::reason`](super::Refusal::reason)).
        RepointNotReady = "repoint_not_ready",
        /// A start or a take-in was sent at a price of one hour other than
        /// the account's now ([`Refusal::hourly_cents`](super::Refusal::hourly_cents): the price now, when
        /// it says): nothing was written or bought.
        PriceChanged = "price_changed",
        /// Another deploy currently holds the environment's credential lease
        /// ([`Refusal::retry_after`](super::Refusal::retry_after)).
        WorkerDeployInProgress = "worker_deploy_in_progress",
        /// The credential generation being committed or abandoned has been
        /// superseded.
        StaleGeneration = "stale_generation",
        /// The account has reached its worker credential limit.
        WorkerCredentialLimitReached = "worker_credential_limit_reached",
        /// Self-hosted environment access credentials require a human CLI
        /// session rather than CI federation.
        SelfHostedAccessRequiresCli = "self_hosted_access_requires_cli",
        /// The named server is no longer owned by this account.
        WorkerServerNotOwned = "worker_server_not_owned",
        /// The environment has no host IPv4 address on record to restrict the
        /// credential to.
        WorkerHostIpRequired = "worker_host_ip_required",
        /// A federated CI deploy credential cannot create a new environment.
        FederationCannotCreateEnv = "federation_cannot_create_env",
        /// A federated CI deploy credential cannot mutate environment facts.
        FederationFactsImmutable = "federation_facts_immutable",
    }
}

open_enum! {
    /// How a server is paid for, as the account says it of one to take into
    /// an environment ([`money::AdoptPrice::billing`](super::money::AdoptPrice::billing)).
    Billing {
        /// By the hour, from ERPC Credit.
        Hourly = "hourly",
        /// By a contract: monthly, annual, or by the month from ERPC Credit.
        Contract = "contract",
    }
}

open_enum! {
    /// Where a server sits in an environment. One environment has at most
    /// one of each: the one in use, and during a change of size the one
    /// coming in and the one going out.
    Slot {
        /// The server the environment runs on.
        Active = "active",
        /// The server taking over.
        Incoming = "incoming",
        /// The server being let go.
        Outgoing = "outgoing",
    }
}

open_enum! {
    /// The state of what a server or line is in the account: the status
    /// its product has there, or `gone` when it no longer is this
    /// account's, or no longer exists. Each kind of product has its own
    /// statuses (`available`, `provisioning`, `maintenance`, `suspended`,
    /// and for some products `applying`, `error` or `cancelled`, among
    /// others), and they grow with the products: only `active` and `gone`
    /// are named here, and the rest are kept as [`Other`](State::Other).
    State {
        /// In use.
        Active = "active",
        /// Not this account's any more, or not there.
        Gone = "gone",
    }
}

open_enum! {
    /// What kind of ERPC data line.
    LineKind {
        /// A Geyser gRPC line.
        Grpc = "grpc",
        /// A Shreds line.
        Shreds = "shreds",
        /// A UDP forwarding line.
        Udp = "udp",
        /// An Unlimited RPC endpoint.
        Unlimited = "unlimited",
    }
}

open_enum! {
    /// Where the app's wallet key is kept on the operator's side. The key
    /// itself is never sent.
    WalletSource {
        /// A 1Password item.
        OnePassword = "1password",
        /// The system keychain.
        Keychain = "keychain",
        /// erpc's encrypted keystore.
        Keystore = "keystore",
    }
}

open_enum! {
    /// Where a deployed app's secret came from.
    SecretSource {
        /// A 1Password item.
        OnePassword = "1password",
        /// The system keychain.
        Keychain = "keychain",
        /// erpc's encrypted keystore.
        Keystore = "keystore",
        /// Sealed in the ERPC account.
        Erpc = "erpc",
    }
}

open_enum! {
    /// A service the app runs beside it.
    Service {
        /// Redis.
        Redis = "redis",
        /// PostgreSQL.
        Postgres = "postgres",
    }
}

/// What kind of server is taken into an environment. Sent, never read
/// back: a reply does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServerKind {
    /// A VPS.
    Vps,
    /// A Super VPS.
    SuperVps,
    /// A Premium VPS.
    PremiumVps,
    /// A bare-metal server.
    BareMetal,
}
