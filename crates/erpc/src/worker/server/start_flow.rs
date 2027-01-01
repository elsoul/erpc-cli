// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::credit_check::{
    Making, Plan, WITHOUT_LEFT, app_record, code_is, decide, first_hour, read_failed, read_state,
    short_of_credit,
};
use super::pricing::{After, Asked, KeyFate, Region, after, ask, priced, refused};
use super::questions::{PRICE_TRIES, asking, done, price_changed, price_refused};
use super::records::{Made, make, nobody};
use super::{
    AccountCode, App, Buying, CliError, Credit, Kept, Path, Priced, Say, ServerPrice, StartKey,
    StartServer, Value, WorkerError, failed, json, keep_over, kept, kept_start, let_go,
};

enum PreparedStart {
    AlreadyDone((Value, String)),
    Run(Box<AttemptState>),
}

struct AttemptState {
    file_key: String,
    saved: Option<Kept>,
    plan: Plan,
    again: Option<Kept>,
    revision: u64,
    price: ServerPrice,
    region: String,
    credit: Option<Credit>,
}

async fn prepare_start_attempt(
    api: &impl Buying,
    app: &App,
    (name, store): (&str, &Path),
    (making, asked): (&Making<'_>, &Asked<'_>),
    made: &mut Made,
) -> Result<PreparedStart, CliError> {
    let env = app.env.as_str();
    let uid = api.uid().await?;
    let file_key = kept::pin_key(&uid, name, env);
    let saved = kept_start(store, &file_key)
        .map_err(|error| failed(t!("worker_server.not_read", error)))?;
    let has_app = app_record(api, app, name, making).await?;
    let (open, record) = if has_app {
        read_state(api, app, name).await?
    } else {
        (Vec::new(), None)
    };
    let plan = decide(record.as_ref(), &open, saved.clone(), asked, app)?;
    if plan == Plan::Done
        && let (Some(record), Some(saved)) = (&record, &saved)
    {
        return Ok(PreparedStart::AlreadyDone(done(
            (store, &file_key, &saved.key),
            env,
            record,
            (None, None),
        )));
    }
    let again = match &plan {
        Plan::Again(again) => Some(again.clone()),
        Plan::Done | Plan::New => None,
    };
    // The start is made only while the environment is at the revision read
    // before the price: one changed meanwhile (a server in use of another
    // tier taken in, say) is refused by the account, buying nothing.
    let revision = if let Some(record) = &record {
        record.revision
    } else {
        // The account prices a start for an environment it has: the
        // records come first, made only when someone can then say yes.
        if !asked.yes && (asked.json || !asked.terminal) {
            return Err(nobody());
        }
        make(api, app, name, making, has_app, made).await?
    };
    let prices = api
        .prices(name, env)
        .await
        .map_err(|e| read_failed(name, app, &e, &t!("worker_server.what_prices", env)))?;
    // A start sent again is sent as it was kept; a new one as asked, the
    // cheapest size when none was.
    let mut price = priced(
        &prices,
        env,
        again.as_ref().map(|a| a.cores).or(asked.cores),
        asked.unread.filter(|_| again.is_none()),
    )?;
    let region = match (&again, asked.region) {
        (Some(again), _) => again.region.clone(),
        (None, Region::Asked(region) | Region::Else(region)) => region.to_owned(),
    };
    if let Some(cents) = again.as_ref().and_then(|a| a.hourly_cents) {
        price.hourly_cents = cents;
    }
    let credit = api.credit().await;
    Ok(PreparedStart::Run(Box::new(AttemptState {
        file_key,
        saved,
        plan,
        again,
        revision,
        price,
        region,
        credit,
    })))
}

fn check_first_hour_credit(
    app: &App,
    asked: &Asked<'_>,
    price: &ServerPrice,
    again: Option<&Kept>,
    credit: Option<Credit>,
) -> Result<(), CliError> {
    let first = first_hour(price, asked.lines);
    if again.is_none()
        && let Some(credit) = credit.filter(|c| c.balance_cents < first)
    {
        let mut short = short_of_credit(app, (price, asked.lines), Some(&credit));
        let (left, named): (Vec<Priced>, Vec<Priced>) =
            asked.lines.iter().partition(|line| line.left);
        if !left.is_empty()
            && credit.balance_cents >= first_hour(price, &named)
            && let Some(details) = &mut short.details
        {
            details[WITHOUT_LEFT] = json!(true);
        }
        return Err(short);
    }
    Ok(())
}

async fn handle_start_refusal(
    api: &impl Buying,
    app: &App,
    name: &str,
    (store, file_key, key): (&Path, &str, &StartKey),
    asked: &Asked<'_>,
    price: &ServerPrice,
    (mut start, before, e): (Kept, bool, WorkerError),
) -> Result<u64, CliError> {
    if let Some(now) = price_changed(&e) {
        let fate =
            let_go(store, file_key, key.as_str()).map_or_else(KeyFate::Unkept, |()| KeyFate::LetGo);
        let ask_again = !asked.yes;
        return match now {
            Some(now) if ask_again && fate == KeyFate::LetGo => Ok(now),
            _ => Err(price_refused(app, price, now, &fate)),
        };
    }
    let then = after(&e);
    let fate = match then {
        After::Gone => let_go(store, file_key, key.as_str()).map(|()| KeyFate::LetGo),
        After::Again => {
            start.resend = true;
            keep_over(store, file_key, &start, Some(key.as_str())).map(|()| KeyFate::KeptAgain)
        }
        After::AsItWas => {
            start.resend = before;
            keep_over(store, file_key, &start, Some(key.as_str())).map(|()| {
                if before {
                    KeyFate::KeptAgain
                } else {
                    KeyFate::KeptHeld
                }
            })
        }
        After::Held => Ok(KeyFate::KeptHeld),
    }
    .unwrap_or_else(KeyFate::Unkept);
    if code_is(&e, &AccountCode::InsufficientCredit) {
        let credit = api.credit().await;
        let mut error = short_of_credit(app, (price, asked.lines), credit.as_ref());
        if let KeyFate::Unkept(_) = fate {
            error.message = format!("{}\n{}", error.message, fate.said());
        }
        return Err(error);
    }
    Err(refused(&e, then, name, app, &fate))
}

/// The start, through `api`: what the account holds read, the price said
/// and agreed to (`confirm`), `agreed` done, the key kept in `store`, then
/// the start sent, and asked again at the price now when the account says
/// it changed. The records it makes are in `made` until `agreed` is done.
pub(super) async fn start_with(
    api: &impl Buying,
    app: &App,
    (name, store): (&str, &Path),
    (making, asked): (&Making<'_>, &Asked<'_>),
    (confirm, agreed): (
        impl FnMut(&str) -> Result<bool, String>,
        impl FnOnce() -> Result<(), CliError>,
    ),
    make_key: impl FnMut() -> Result<StartKey, CliError>,
    made: &mut Made,
) -> Result<(Value, String), CliError> {
    let env = app.env.as_str();
    let AttemptState {
        file_key,
        mut saved,
        mut plan,
        mut again,
        revision,
        mut price,
        region,
        credit,
    } = match prepare_start_attempt(api, app, (name, store), (making, asked), made).await? {
        PreparedStart::AlreadyDone(out) => return Ok(out),
        PreparedStart::Run(state) => *state,
    };
    let region = region.as_str();
    let mut expected = Some(price.hourly_cents);
    let (mut confirm, mut agreed, mut make_key) = (confirm, Some(agreed), make_key);
    let mut was_said = None;
    for _ in 0..PRICE_TRIES {
        check_first_hour_credit(app, asked, &price, again.as_ref(), credit)?;
        let (question, note) = asking(
            (app, name),
            asked,
            (&price, region, credit.as_ref()),
            (again.is_some(), was_said),
        );
        ask(asked, (&question, &note), &mut confirm)?;
        let (open, record) = read_state(api, app, name).await?;
        let was = saved.as_ref().map(|s| s.key.clone());
        if decide(record.as_ref(), &open, saved.clone(), asked, app)? != plan {
            return Err(
                failed(t!("worker_server.changed", env)).hint(t!("worker_server.changed_hint"))
            );
        }
        if let Some(agreed) = agreed.take() {
            agreed()?;
            let say = Say { quiet: false };
            let made = std::mem::take(made);
            if made.app.is_some() {
                say.line(&t!("worker_server.made_app", app = name));
            }
            if made.env.is_some() {
                say.line(&t!("worker_server.made_env", env));
            }
        }
        let key = match &again {
            Some(again) => StartKey::new(again.key.as_str()).map_err(|e| failed(e.to_string()))?,
            None => make_key()?,
        };
        let before = again.as_ref().is_some_and(|a| a.resend);
        let start = Kept {
            key: key.as_str().to_owned(),
            cores: price.cores,
            region: region.to_owned(),
            resend: false,
            hourly_cents: expected,
        };
        keep_over(store, &file_key, &start, was.as_deref())
            .map_err(|error| failed(t!("worker_server.not_kept", error)))?;
        let body = StartServer::new(price.cores, region)
            .at_revision(revision)
            .at_price(expected);
        let e = match api.start(name, env, &key, &body).await {
            Ok(written) => {
                return Ok(done(
                    (store, &file_key, key.as_str()),
                    env,
                    &written.record,
                    (
                        Some(again.is_some()),
                        again.as_ref().map(|_| price.hourly_cents),
                    ),
                ));
            }
            Err(e) => e,
        };
        let now = handle_start_refusal(
            api,
            app,
            name,
            (store, &file_key, &key),
            asked,
            &price,
            (start, before, e),
        )
        .await?;
        was_said = Some(price.hourly_cents);
        price.hourly_cents = now;
        expected = Some(now);
        (again, saved, plan) = (None, None, Plan::New);
    }
    Err(failed(format!(
        "{}\n{}",
        t!("worker_server.price_kept_changing", env),
        KeyFate::LetGo.said()
    ))
    .hint(t!("worker_server.price_changed_hint")))
}
