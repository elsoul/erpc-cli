// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::api_client::Api;
use super::confirm::failed;
use super::server_lifecycle::{GONE_WINDOW, Seen, id_in, missing_throughout, seen, vps_charged_in};
use super::udp_query::{line_rows, udp_unread};
use super::{
    CliError, Duration, Line, LineKind, Resource, ResourceKind, Say, UDP_FAMILIES, UdpFamily,
    Value, account, is_row_of, udp_family_of,
};

/// What the account signed in to says of the hourly VPS on record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OnAccount {
    /// Among its VPSs, or charged for.
    There,
    /// Missing from it at every look over more than a minute: ended outside
    /// erpc (in the dashboard, or by support), or a VPS of
    /// another account, which the record cannot tell apart. `account` is
    /// the account signed in to, as erpc names it, for the person to judge.
    Missing { account: String },
    /// Not known: not an hourly VPS, or the account could not be read.
    Unknown,
}

impl OnAccount {
    /// The account it is missing from, when it is.
    pub(crate) fn missing_from(&self) -> Option<&str> {
        match self {
            Self::Missing { account } => Some(account),
            _ => None,
        }
    }
}

/// What the account signed in to says of the hourly VPS `resource` on
/// record: missing only when it is neither among the account's VPSs nor
/// charged for at every one of several looks over more than a minute, so
/// that a VPS bought a moment ago, which user-api can take that long to
/// show, is never missing. A VPS missing from the account signed in to may
/// still be another account's: erpc.toml does not say whose it is, so the
/// caller names the account and leaves the judgement to the person at the
/// terminal. Anything but an hourly VPS is not known.
pub(crate) async fn on_account(api: &Api, resource: &Resource, say: &Say) -> OnAccount {
    let Ok(url) = erpc_ai::ready::vps_status_url() else {
        return OnAccount::Unknown;
    };
    let replies = || async move {
        Ok::<_, CliError>((
            api.read(url).await?,
            api.read(account::CREDIT_SNAPSHOT_URL).await?,
        ))
    };
    let name = || async move {
        account_name(
            erpc_api::get_user(&api.client, &api.token)
                .await
                .ok()
                .as_ref(),
        )
    };
    on_account_by(resource, replies, name, say).await
}

/// [`on_account`] with where its replies come from: `replies` gives the
/// VPS status and the credit snapshot of one look, `name` the account's
/// name, asked only when every look found the VPS missing. The looks are
/// [`GONE_WINDOW`]'s, always.
pub(super) async fn on_account_by<R, RF, N, NF>(
    resource: &Resource,
    mut replies: R,
    name: N,
    say: &Say,
) -> OnAccount
where
    R: FnMut() -> RF,
    RF: Future<Output = Result<(Value, Value), CliError>>,
    N: FnOnce() -> NF,
    NF: Future<Output = Option<String>>,
{
    if resource.kind != ResourceKind::Vps || !resource.hourly {
        return OnAccount::Unknown;
    }
    let Ok(id) = resource.id.parse::<i64>() else {
        return OnAccount::Unknown;
    };
    let look = || {
        let reply = replies();
        async move {
            let (list, snapshot) = reply.await?;
            look_at(&list, &snapshot, id).ok_or_else(|| failed(t!("worker_vps.gone.no_list", id)))
        }
    };
    let (looks, every) = GONE_WINDOW;
    let seen = missing_throughout(looks, every, look, || {
        say.line(&t!("worker_vps.gone.looking", id));
    })
    .await;
    // Whose account it is missing from: asked only then.
    let account = if seen == Some(Seen::Missing) {
        name().await
    } else {
        None
    };
    judged(seen, account)
}

/// What one look shows of VPS `id`, from the account's VPS status (`list`)
/// and its credit snapshot: [`seen`] with the VPSs [`vps_charged_in`] reads.
pub(super) fn look_at(list: &Value, snapshot: &Value, id: i64) -> Option<Seen> {
    vps_charged_in(snapshot).and_then(|charged| seen(list, &charged, id))
}

/// The account's name as erpc says it, from the account read (`None` when
/// it could not be): `None` too when it has no name to show, which would
/// leave the person nothing to judge by.
pub(super) fn account_name(user: Option<&erpc_api::User>) -> Option<String> {
    user.map(erpc_api::User::label_for_display)
        .filter(|name| !name.trim().is_empty())
}

/// Whether a person can be asked what only they can say: at a terminal,
/// and not under `--json` (`quiet`), whose output is for a program.
/// `--yes` answers none of it.
pub(crate) const fn can_ask(quiet: bool, terminal: bool) -> bool {
    !quiet && terminal
}

/// What the looks (`seen`, `None` when one could not be read) and the
/// account's name (`None` when it could not be read) come to: missing
/// only with both, there when a look found it, else not known.
pub(super) fn judged(seen: Option<Seen>, account: Option<String>) -> OnAccount {
    match (seen, account) {
        (Some(Seen::There), _) => OnAccount::There,
        (Some(Seen::Missing), Some(account)) => OnAccount::Missing { account },
        _ => OnAccount::Unknown,
    }
}

/// How user-api names a data line of each kind.
pub(super) struct LineProduct {
    /// The hourly family that starts one.
    pub(super) family: &'static str,
    /// The start reply's field with its id.
    pub(super) id_field: &'static str,
    /// Its `productType` in the credit snapshot, which ending it takes.
    pub(super) product_type: &'static str,
    /// Its key in [`account::SERVICE_STATUS_URLS`].
    pub(super) status_key: &'static str,
    /// How long it may take to become active, and how often to look.
    pub(super) wait: Duration,
    pub(super) poll: Duration,
}

pub(super) const fn line_product(kind: LineKind) -> LineProduct {
    match kind {
        LineKind::Grpc => LineProduct {
            family: "grpc",
            id_field: "userGrpcId",
            product_type: "grpc",
            status_key: "grpc",
            wait: Duration::from_mins(3),
            poll: Duration::from_secs(5),
        },
        LineKind::Shreds => LineProduct {
            family: "shreds-shared",
            id_field: "userShredsId",
            product_type: "shreds",
            status_key: "shreds",
            wait: Duration::from_mins(3),
            poll: Duration::from_secs(5),
        },
        // Two products under one kind: the family and the product type here
        // are Standard's, and `UDP_FAMILIES` has both where it matters
        // (`udp_row`, `is_charged`, `end_line`). It is listed by its own
        // `my` routes, not a status URL, so the status key is never looked
        // up.
        LineKind::Udp => LineProduct {
            family: "udp-forwarding",
            id_field: "subscriptionId",
            product_type: "one_hop_direct",
            status_key: "udp",
            wait: Duration::from_mins(10),
            poll: Duration::from_secs(5),
        },
        // A dedicated server is set up for it: user-api allows 45 minutes.
        LineKind::Unlimited => LineProduct {
            family: "user-unlimited",
            id_field: "userUnlimitedId",
            product_type: "unlimited",
            status_key: "unlimited_rpc",
            wait: Duration::from_mins(50),
            poll: Duration::from_secs(15),
        },
    }
}

/// The hourly products the account is charged for now, as (`productType`,
/// `userProductId`), from the credit snapshot: the record of what is
/// charged, which a status list (set up, or not yet) is not.
pub(crate) async fn charged(api: &Api) -> Result<Vec<(String, i64)>, CliError> {
    let snapshot = api.read(account::CREDIT_SNAPSHOT_URL).await?;
    charged_in(&snapshot).ok_or_else(|| failed(t!("worker_vps.end.no_hourly_list")))
}

/// What a credit snapshot charges for by the hour, as [`charged`] gives
/// it, ids written as numbers or strings; `None` when it has no list.
pub(super) fn charged_in(snapshot: &Value) -> Option<Vec<(String, i64)>> {
    let rows = snapshot["message"]["hourlyResources"].as_array()?;
    Some(
        rows.iter()
            .filter_map(|r| {
                Some((
                    r["productType"].as_str()?.to_owned(),
                    id_in(&r["userProductId"])?,
                ))
            })
            .collect(),
    )
}

/// Whether a line on record is gone from the account: the one rule deploy
/// and delete both go by. Only a line billed by the hour, seen with its
/// endpoint before, and neither listed nor charged for is gone. A line just
/// started (both can be behind for a minute) or not billed by the hour never
/// is: the operator says so, with `--forget-line`.
/// `on_record` is the line's (billed by the hour, pending: its endpoint
/// never seen).
pub(crate) const fn is_gone(on_record: (bool, bool), listed: bool, charged: bool) -> bool {
    let (hourly, pending) = on_record;
    hourly && !pending && !listed && !charged
}

/// Whether `line` is among what [`charged`] lists. A UDP Forwarding line is
/// charged as either of its products.
pub(crate) fn is_charged(charged: &[(String, i64)], line: &Line) -> bool {
    line.id.parse::<i64>().is_ok_and(|id| {
        charged
            .iter()
            .any(|(t, n)| *n == id && is_product_of(line.kind, t))
    })
}

/// Whether a credit snapshot's `product_type` is one a line of `kind` is
/// charged as.
pub(crate) fn is_product_of(kind: LineKind, product_type: &str) -> bool {
    match kind {
        LineKind::Udp => UDP_FAMILIES.iter().any(|f| f.product_type == product_type),
        kind => line_product(kind).product_type == product_type,
    }
}

/// The account's data line `id` of `kind`, as its status lists it, or
/// `None` when the account has no such line.
pub(crate) async fn line_row(
    api: &Api,
    kind: LineKind,
    id: &str,
) -> Result<Option<Value>, CliError> {
    if kind == LineKind::Udp {
        return Ok(udp_row(api, id).await?.map(|(_, row)| row));
    }
    Ok(line_rows(api, kind)
        .await?
        .into_iter()
        .find(|row| is_row_of(row, id)))
}

/// UDP Forwarding line `id` as its product's `my` list has it, with the
/// product: the Standard list is read first, then the Premium one, and
/// `None` means neither lists it. A `my` reply with no list in it is an
/// error, as [`line_rows`] treats one.
pub(super) async fn udp_row(
    api: &Api,
    id: &str,
) -> Result<Option<(&'static UdpFamily, Value)>, CliError> {
    for family in &UDP_FAMILIES {
        if let Some(row) = udp_rows(api, family)
            .await?
            .into_iter()
            .find(|row| is_row_of(row, id))
        {
            // The list it is in says what it is; its own word, when it
            // has one, is the same.
            return Ok(Some((udp_family_of(&row).unwrap_or(family), row)));
        }
    }
    Ok(None)
}

/// The account's lines of UDP Forwarding `family`.
pub(super) async fn udp_rows(api: &Api, family: &UdpFamily) -> Result<Vec<Value>, CliError> {
    let reply = api
        .read_udp(family.my_url)
        .await
        .map_err(|e| udp_unread(family, &e))?;
    reply["data"]
        .as_array()
        .cloned()
        .ok_or_else(|| failed(t!("worker_vps.line.no_list", kind = LineKind::Udp.label())))
}
