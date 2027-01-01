// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::decide::{start_named, support};
use super::reach::{Agreed, Live, Owing, Plan, Planned, Priced, Reach};
use super::{
    App, CliError, Code, FILE, Kept, LineKind, Path, Say, clean, drop_owed, euros, failed,
    file_key, kept, kinds_kept, load, owe,
};

impl Owing {
    /// The lines `store` keeps owed (no start's key) for the environment
    /// filed under `pin` that `named` does not name, each with its plan's
    /// product id: asked again before a server is bought. None when
    /// `fresh`.
    pub(crate) fn owed_again(
        store: &Path,
        pin: &str,
        named: &[(LineKind, Option<String>)],
        fresh: bool,
    ) -> Result<Vec<(LineKind, String)>, CliError> {
        if fresh {
            return Ok(Vec::new());
        }
        let starts = load(store).map_err(failed)?;
        Ok(LineKind::ALL
            .into_iter()
            .filter(|kind| !named.iter().any(|(n, _)| n == kind))
            .filter_map(|kind| {
                starts
                    .starts
                    .get(&file_key(pin, kind))
                    .filter(|s| s.key.is_none())
                    .map(|s| (kind, s.product_id.clone()))
            })
            .collect())
    }

    /// What `store` keeps for environment `env`, filed under `pin`, with
    /// the lines `named` (this run's) and `again` (kept here owed, at their
    /// plans now) to ask; `fresh` when `erpc.toml` has nothing for it.
    pub(crate) fn read(
        store: &Path,
        (pin, env): (String, &str),
        (named, again): (Planned, Planned),
        fresh: bool,
    ) -> Result<Self, CliError> {
        let starts = load(store).map_err(failed)?;
        let kept_of = |kind: LineKind| starts.starts.get(&file_key(&pin, kind)).cloned();
        let mut asked: Vec<(LineKind, Plan, Option<Kept>)> = named
            .into_iter()
            .map(|(kind, plan)| (kind, plan, None))
            .collect();
        if !fresh {
            for (kind, plan) in again {
                if !asked.iter().any(|(k, ..)| *k == kind) {
                    asked.push((kind, plan, kept_of(kind).filter(|k| k.key.is_none())));
                }
            }
        }
        let started = LineKind::ALL
            .into_iter()
            .filter_map(|kind| kept_of(kind).filter(|k| k.key.is_some()).map(|k| (kind, k)))
            .collect();
        let kept = if fresh {
            Vec::new()
        } else {
            kinds_kept(&starts, &pin)
        };
        Ok(Self {
            store: store.to_path_buf(),
            pin,
            env: env.to_owned(),
            asked,
            kept,
            started,
            fresh,
        })
    }

    /// The kinds of the lines a deploy goes on to start: those asked, and
    /// those kept here.
    pub(crate) fn kinds(&self) -> Vec<LineKind> {
        LineKind::ALL
            .into_iter()
            .filter(|kind| self.asked.iter().any(|(a, ..)| a == kind) || self.kept.contains(kind))
            .collect()
    }

    /// The lines asked before the server is bought, each with its price.
    pub(crate) fn prices(&self) -> Vec<Priced> {
        self.asked
            .iter()
            .map(|(kind, plan, left)| Priced {
                kind: *kind,
                cents: plan.cents,
                left: left.is_some(),
            })
            .collect()
    }

    /// Lets the lines an earlier run left owed go, and says so.
    pub(crate) fn forget_left(&self) -> Result<(), CliError> {
        for (kind, ..) in self.asked.iter().filter(|(.., left)| left.is_some()) {
            drop_owed(&self.store, &self.pin, *kind)
                .map_err(|error| failed(t!("worker_server.unkept", error)))?;
            Say { quiet: false }.line(&t!(
                "worker_first_deploy.line_forgotten",
                kind = kind.label(),
                flag = kind.flag()
            ));
        }
        Ok(())
    }

    /// Refuses, before a server is bought, a start of a line kept here
    /// under a key for the app `name` and the environment: one kept from an
    /// earlier environment, or server, of those names, whose outcome is not
    /// known.
    pub(crate) fn refuse_kept_starts(&self, name: &str) -> Result<(), CliError> {
        let Some((kind, line)) = self.started.first() else {
            return Ok(());
        };
        let start = line.start.as_deref().map(clean);
        let named = start_named(start.as_deref());
        let (kind, env) = (kind.label(), self.env.as_str());
        let message = if line.mismatched() {
            t!(
                "worker_first_deploy.line_kept_earlier_mismatch",
                kind,
                app = name,
                env,
                start = named.as_str()
            )
        } else {
            t!(
                "worker_first_deploy.line_kept_earlier",
                kind,
                app = name,
                env,
                start = named.as_str()
            )
        };
        // erpc.toml may have nothing for the environment: the hint names
        // what is reached without it.
        Err(failed(message).hint(format!(
            "{}; {}",
            support(start.as_deref()),
            t!("worker_first_deploy.line_kept_earlier_hint")
        )))
    }

    /// Asks each line's price at the terminal (`confirm`), or says it under
    /// `yes`, then keeps the lines asked here, owed, agreed to: this run's
    /// deploy, once the server is logged in to, starts them without asking
    /// again (the kinds come back). Run after the server's yes, before its
    /// start is sent: a no (which lets go what is kept owed of that line),
    /// or a line not kept, stops before anything is bought.
    pub(crate) fn agree(
        &self,
        confirm: &dyn Fn(&str) -> Result<bool, String>,
        yes: bool,
    ) -> Result<Agreed, CliError> {
        let say = Say { quiet: false };
        let env = self.env.as_str();
        for (kind, plan, earlier) in &self.asked {
            let kind = *kind;
            if let Some(earlier) = earlier.as_ref().filter(|k| k.agreed) {
                say.line(&t!(
                    "worker_first_deploy.line_owed",
                    kind = kind.label(),
                    env,
                    was = earlier.price.as_str()
                ));
            }
            let (name, product) = (clean(&plan.name), clean(&plan.id));
            let price = euros(plan);
            let place = match kind {
                LineKind::Unlimited => t!("worker_first_deploy.line_in_worker_region"),
                _ => t!("worker_first_deploy.line_for_worker"),
            };
            let (name, product, place, price) = (
                name.as_str(),
                product.as_str(),
                place.as_str(),
                price.as_str(),
            );
            if yes {
                say.line(&t!(
                    "worker_first_deploy.line_note_first",
                    kind = kind.label(),
                    name,
                    product,
                    env,
                    place,
                    price
                ));
            } else if !confirm(&t!(
                "worker_first_deploy.line_question_first",
                kind = kind.label(),
                name,
                product,
                env,
                place,
                price
            ))
            .map_err(failed)?
            {
                // A no: what is kept owed of it goes too.
                let declined = t!(
                    "worker_first_deploy.line_declined_first",
                    kind = kind.label(),
                    env
                );
                let message = match drop_owed(&self.store, &self.pin, kind) {
                    Ok(true) => format!(
                        "{declined}\n{}",
                        t!(
                            "worker_first_deploy.line_forgotten",
                            kind = kind.label(),
                            flag = kind.flag()
                        )
                    ),
                    Ok(false) => declined,
                    Err(error) => format!("{declined}\n{}", t!("worker_server.unkept", error)),
                };
                return Err(CliError::new(Code::Declined, message));
            }
        }
        self.keep(true)?;
        Ok(self
            .asked
            .iter()
            .fold(Agreed::default(), |agreed, (kind, ..)| agreed.with(*kind)))
    }

    /// Keeps the lines asked here, owed, agreed to or not (`agreed`: a
    /// line kept owed already stays as it is when not): what a deploy that
    /// goes on starts.
    pub(crate) fn keep(&self, agreed: bool) -> Result<(), CliError> {
        let lines: Vec<(LineKind, Kept)> = self
            .asked
            .iter()
            .map(|(kind, plan, _)| (*kind, Kept::owed(plan, agreed)))
            .collect();
        owe(&self.store, &self.pin, &lines, (agreed, self.fresh))
            .map_err(|error| failed(t!("worker_server.not_kept", error)))
    }
}

/// [`Owing`] for the lines `lines` asks for (each at its plan, `None`: the
/// cheapest) of environment `app.env` of the app named `name`, and (unless
/// `fresh`) those kept here owed, through the signed-in `signed`: the plans
/// read from the hourly catalogue through user-api, only when a line is to
/// be asked. A line kept here owed whose plan the catalogue says it no
/// longer offers (it lists the line's family without it) is let go, and
/// said; a catalogue that cannot be read, or a reply that is not one, stops
/// the run, the line kept.
pub(crate) async fn owing(
    signed: &kept::Signed,
    (app, name): (&App, &str),
    lines: &[(LineKind, Option<String>)],
    fresh: bool,
) -> Result<Owing, CliError> {
    let uid = kept::Account::uid(signed).await?;
    let pin = kept::pin_key(&uid, name, &app.env);
    let store = crate::account::session::beside_config(FILE).map_err(failed)?;
    let env = app.env.as_str();
    if lines.is_empty() && Owing::owed_again(&store, &pin, lines, fresh)?.is_empty() {
        return Owing::read(&store, (pin, env), (Vec::new(), Vec::new()), fresh);
    }
    let api = crate::worker::vps::Api::open().await?;
    let live = Live { signed, api: &api };
    owing_with(&live, (pin, env), lines, (&store, fresh)).await
}

/// The kinds of the lines kept on this machine for environment `app.env`
/// of the app named `name`, through the signed-in `signed`: read only.
pub(crate) async fn kinds_kept_for(
    signed: &kept::Signed,
    (app, name): (&App, &str),
) -> Result<Vec<(LineKind, bool)>, CliError> {
    let uid = kept::Account::uid(signed).await?;
    let store = crate::account::session::beside_config(FILE).map_err(failed)?;
    kinds_kept_in(&store, &kept::pin_key(&uid, name, &app.env))
}

/// The kinds of the lines `store` keeps for the environment filed under
/// `pin`, each with whether its start is asked (all but a start the
/// account said bought a line not on the record, which is never asked or
/// sent): read only.
pub(crate) fn kinds_kept_in(store: &Path, pin: &str) -> Result<Vec<(LineKind, bool)>, CliError> {
    let starts = load(store).map_err(failed)?;
    Ok(LineKind::ALL
        .into_iter()
        .filter_map(|kind| {
            starts
                .starts
                .get(&file_key(pin, kind))
                .map(|line| (kind, !line.mismatched()))
        })
        .collect())
}

/// [`owing`] through `reach`, for the environment `env` filed under `pin`,
/// with what is kept here in `store`.
pub(super) async fn owing_with(
    reach: &impl Reach,
    (pin, env): (String, &str),
    lines: &[(LineKind, Option<String>)],
    (store, fresh): (&Path, bool),
) -> Result<Owing, CliError> {
    let mut named = Vec::new();
    for (kind, plan) in lines {
        named.push((*kind, reach.plan(*kind, plan.as_deref()).await?));
    }
    let mut again = Vec::new();
    for (kind, product) in Owing::owed_again(store, &pin, lines, fresh)? {
        // Let go only when the catalogue says it does not offer the plan;
        // one that cannot be read stops the run, the line kept.
        if let Some(plan) = reach.offered(kind, &product).await? {
            again.push((kind, plan));
        } else {
            drop_owed(store, &pin, kind).map_err(failed)?;
            Say { quiet: false }.line(&format!(
                "note: {}",
                t!(
                    "worker_first_deploy.line_kept_unoffered",
                    kind = kind.label(),
                    plan = clean(&product)
                )
            ));
        }
    }
    Owing::read(store, (pin, env), (named, again), fresh)
}

// -------------------------------------------------------------------- the run
