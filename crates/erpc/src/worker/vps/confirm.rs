// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{CliError, Code, Confirm, Ipv4Addr, Spec};

/// An ERPC server as a person reads it: "ERPC Worker" and its spec, such
/// as `ERPC Worker (1 vCPU, 4 GB memory, 10 GB NVMe)`; "ERPC Worker" alone
/// when none of it is known. Never "VPS", nor the product's own name.
pub(crate) fn worker(spec: &Spec) -> String {
    match spec.said() {
        Some(spec) => t!("worker_vps.worker.named", spec),
        None => t!("worker_vps.worker.bare"),
    }
}

/// [`worker`], with the id a person names it by: `ERPC Worker 100001 (1
/// vCPU, 4 GB memory, 10 GB NVMe)`.
pub(crate) fn worker_id(id: impl std::fmt::Display, spec: &Spec) -> String {
    let id = id.to_string();
    match spec.said() {
        Some(spec) => t!("worker_vps.worker.named_id", id, spec),
        None => t!("worker_vps.worker.bare_id", id),
    }
}

/// What `erpc ai`'s start or end of a server asks, through `inner`, with
/// the product's own name said as the ERPC Worker it is ([`worker`])
/// wherever it appears: the yes or no is `inner`'s.
pub(super) struct AsWorker<'a> {
    pub(super) inner: &'a dyn Confirm,
    pub(super) named: Named<'a>,
}

/// Which server [`AsWorker`] names.
pub(super) enum Named<'a> {
    /// The one a start buys: its product's name, and the ERPC Worker it is.
    Start { product: &'a str, worker: String },
    /// ERPC Worker `id`, which an end ends: `erpc ai` names it by its
    /// product's name, followed on the product's line by `(vps <id>)`.
    End { id: i64 },
    /// Something else, said as `erpc ai` says it.
    AsIs,
}

/// Who answers the end of `product_type` `id` that `erpc worker delete
/// --release-server` asks for: `asked` (none: nobody), with an ERPC
/// Worker said as the ERPC Worker it is.
pub(super) fn end_answerer<'a>(
    asked: Option<&'a dyn Confirm>,
    product_type: &str,
    id: i64,
) -> Option<AsWorker<'a>> {
    asked.map(|inner| AsWorker {
        inner,
        named: if product_type == "vps" {
            Named::End { id }
        } else {
            Named::AsIs
        },
    })
}

impl AsWorker<'_> {
    /// `ask`, its product's name said as the ERPC Worker.
    pub(super) fn renamed(
        &self,
        ask: &erpc_ai::confirm::Confirmation,
    ) -> erpc_ai::confirm::Confirmation {
        let (product, worker, tag) = match &self.named {
            Named::AsIs => return ask.clone(),
            Named::Start { product, worker } => ((*product).to_owned(), worker.clone(), None),
            Named::End { id } => {
                // The product's line says its name and `(vps <id>)`.
                let tag = format!(" (vps {id})");
                let Some(product) = ask.lines.iter().find_map(|(_, v)| v.strip_suffix(&tag)) else {
                    return ask.clone();
                };
                let worker = worker_id(id, &Spec::of_title(product));
                (product.to_owned(), worker, Some(tag))
            }
        };
        let name = product.trim();
        let swap = |text: &str| {
            let text = tag
                .as_deref()
                .and_then(|tag| text.strip_suffix(tag))
                .unwrap_or(text);
            if name.is_empty() {
                text.to_owned()
            } else {
                text.replace(name, &worker)
            }
        };
        erpc_ai::confirm::Confirmation {
            title: swap(&ask.title),
            lines: ask
                .lines
                .iter()
                .map(|(label, value)| (label.clone(), swap(value)))
                .collect(),
        }
    }
}

impl Confirm for AsWorker<'_> {
    fn confirm<'a>(
        &'a self,
        ask: &'a erpc_ai::confirm::Confirmation,
    ) -> core::pin::Pin<Box<dyn Future<Output = bool> + 'a>> {
        Box::pin(async move { self.inner.confirm(&self.renamed(ask)).await })
    }
}

/// How a family of hourly products is named: the servers as
/// [`worker`] names them, the others by the catalogue's word.
pub(super) fn family_said(family: &str) -> String {
    if family == "vps" {
        t!("worker_vps.worker.bare")
    } else {
        family.to_owned()
    }
}

/// The UDP port a UDP Forwarding line sends to when neither `--udp-port`
/// nor a line on record names one.
pub(crate) const DEFAULT_UDP_PORT: u16 = 10001;

/// The server a line is for: the address it lets in, the UDP port a UDP
/// Forwarding line sends to, and the region (the server's, or
/// `--udp-region`) an Unlimited RPC or a UDP Forwarding line is started in.
pub(crate) struct LineTarget {
    pub(crate) ip: Ipv4Addr,
    pub(crate) udp_port: Option<u16>,
    pub(crate) region: Option<String>,
}

pub(super) fn failed(message: impl Into<String>) -> CliError {
    CliError::new(Code::Failed, message)
}

/// Says what would have been asked, and goes ahead: the answer `--yes`
/// gives to a start, and to the ends `erpc worker delete --release-server`
/// names. An hourly product is paid from ERPC Credit, which is bought
/// beforehand, and user-api refuses a start the credit does not cover; so
/// a command line that names what to start, with `--yes`, is the yes. A
/// delete that ends the server, with `--yes`, is the yes to ending the
/// lines and the server on its record. The product and its price (on a
/// start, the credit and how long it lasts too) are still said, on
/// standard error, whether or not the output is JSON.
#[derive(Default)]
pub(super) struct Accepted;

impl Confirm for Accepted {
    fn confirm<'a>(
        &'a self,
        ask: &'a erpc_ai::confirm::Confirmation,
    ) -> core::pin::Pin<Box<dyn Future<Output = bool> + 'a>> {
        eprintln!("{}", accepted_text(&ask.text()));
        Box::pin(async { true })
    }
}

/// In a test: a person at a terminal who answers every question put to
/// them with `yes`, and keeps each one's text.
#[cfg(test)]
pub(super) struct TestPerson {
    pub(super) yes: bool,
    pub(super) asked: std::sync::Mutex<Vec<String>>,
}

#[cfg(test)]
impl Confirm for TestPerson {
    fn confirm<'a>(
        &'a self,
        ask: &'a erpc_ai::confirm::Confirmation,
    ) -> core::pin::Pin<Box<dyn Future<Output = bool> + 'a>> {
        self.asked.lock().expect("asked").push(ask.text());
        Box::pin(async move { self.yes })
    }
}

/// What [`Accepted`] says in place of the question: what would have been
/// asked, and that `--yes` answered it.
pub(super) fn accepted_text(asked: &str) -> String {
    format!("{asked}\n  {}", t!("worker_vps.accepted"))
}

/// What is asked before something is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asked {
    /// The start of an hourly product, at its price.
    Start,
    /// The first login to a server erpc has not made key-only yet: once,
    /// with its password, to put the key in and turn password logins off.
    /// It starts nothing and has no price.
    Login,
    /// The end of an hourly product.
    End,
    /// The end of what `erpc worker delete --release-server` names: one of
    /// the environment's lines, or its hourly server.
    Release,
}

/// Who answers what is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answerer {
    /// `--yes` on the command line.
    Yes,
    /// The person at the terminal.
    Person,
}

/// Who answers `asked`, from whether `--yes` was given (`None`: the
/// command has no such flag) and whether a person is at a terminal; `None`
/// when nobody can. `--yes` answers a start, a first login and the ends a
/// `delete --release-server` names, and comes first there, so that a
/// script, an agent or a person who passed it is not asked again. It
/// answers no other end (one a deploy offers after a step failed, `run`'s
/// lines): those are the person's to say, at a terminal.
pub(super) fn answerer(asked: Asked, yes: Option<bool>, terminal: bool) -> Option<Answerer> {
    match (asked, yes) {
        (Asked::Start | Asked::Login | Asked::Release, Some(true)) => Some(Answerer::Yes),
        _ => terminal.then_some(Answerer::Person),
    }
}

/// The refusal of a start or a first login that nobody can answer, in
/// words for whoever ran the command. The way out it names is one the
/// command has: `--yes` only where there is such a flag.
pub(super) fn nobody(asked: Asked, yes: Option<bool>) -> CliError {
    let (message, hint) = match (asked, yes) {
        (Asked::Login, Some(_)) => (
            t!("worker_vps.login.needs_yes"),
            t!("worker_vps.login.needs_yes_hint"),
        ),
        (Asked::Login, None) => (
            t!("worker_vps.login.needs_yes"),
            t!("worker_vps.login.needs_terminal_hint"),
        ),
        (Asked::Start | Asked::End | Asked::Release, Some(_)) => {
            (t!("worker_vps.needs_yes"), t!("worker_vps.needs_yes_hint"))
        }
        (Asked::Start | Asked::End | Asked::Release, None) => (
            t!("worker_vps.needs_yes"),
            t!("worker_vps.needs_terminal_hint"),
        ),
    };
    CliError::new(Code::NeedsTerminal, message).hint(hint)
}
