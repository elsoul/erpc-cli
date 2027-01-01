// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The ERPC servers `erpc worker deploy` puts a worker on: a VPS the
//! account has, or a new one started by the hour.
//!
//! A new one is the cheapest VPS plan the hourly catalogue offers, in the
//! region nearest this machine. Nearest is read from the machine's time
//! zone: user-api names no per-region host erpc could time, and erpc asks
//! no outside service where the operator is. `--region` and `--plan`
//! choose otherwise. Starting it, waiting for it, and making it key-only
//! go through the same steps `erpc ai` uses. A start shows the price and
//! the balance, which user-api gives, and is answered by the person at the
//! terminal, or by `--yes` on a deploy, which says them and goes ahead.
//! Ending one is the person's to answer, but for what `erpc worker delete
//! --release-server --yes` names: that command line is the yes, and each
//! end is said.
//!
//! A data line (an hourly gRPC, Shreds, UDP Forwarding or Unlimited RPC
//! line) is started for the server the same way, at the cheapest plan
//! unless one is asked for. It lets in the server's address only, and
//! takes no token. A gRPC or Shreds line is told the address when it
//! starts; an Unlimited RPC is started in the server's region, and its
//! whitelist is set after. A UDP Forwarding line is the other way about:
//! ERPC sends the leader's raw shreds from a node in a region to a UDP port
//! of the server's own, so the line is pointed at the server's address and
//! port once it is started, and the addresses it sends from (`sources`) go
//! on record for the server's firewall to let in. It comes as two
//! products, Standard and Premium, each its own hourly family with its own
//! list; which one a line is comes from the list it is in, never from the
//! record.
//!
//! A start's request is kept on record from before it leaves until its
//! outcome is known ([`StartRecord`]), so that one that got no answer is
//! sent again with the same key and never with a new one. What each answer
//! does to it is [`Answer`].

use erpc_ai::actions::StartError;
use erpc_ai::confirm::Confirm;
use erpc_ai::servers::Servers as _;
use erpc_ai::session::Access as _;
use erpc_api::udp::{
    FAMILIES as UDP_FAMILIES, FAMILY_NAMES as UDP_FAMILY_NAMES, Family as UdpFamily,
    family_of as udp_family_of, is_row_of,
};
use erpc_api::{account, hourly};
use erpc_auth::AuthClient;
use erpc_ssh::Target;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use erpc_worker::manifest::{Env, Line, LineKind, Resource, ResourceKind, Start};
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::cli::error::{CliError, Code};
use crate::node::common::Say;

/// The regions a VPS can be started in.
pub(crate) const REGIONS: [&str; 7] = [
    "amsterdam",
    "frankfurt",
    "london",
    "ny",
    "tokyo",
    "singapore",
    "sydney",
];

/// What an ERPC server is made of, as the account or its product's name
/// gives it; what neither gives is left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Spec {
    /// Its vCPUs.
    pub(crate) cores: Option<u16>,
    /// Its memory, in GB.
    pub(crate) memory_gb: Option<u32>,
    /// Its disk, in GB.
    pub(crate) disk_gb: Option<u32>,
    /// What its disk is.
    pub(crate) disk: Disk,
}

/// What a server's disk is, as its product's name says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Disk {
    /// `NVMe`.
    Nvme,
    /// SSD.
    Ssd,
    /// Not said.
    #[default]
    Unsaid,
}

/// The words a product's own name, before its first ` - `, may hold: those
/// of the names the account's servers are sold under. Any other word there
/// gives no spec.
const NAME_WORDS: [&str; 12] = [
    "🛰️", "🛰", "slv", "epyc", "vps", "vps+", "vps++", "vps+++", "super", "premium", "max", "plus",
];
/// What may follow a CPU part's `<n> vCPU`: the makers and lines the
/// account's names use, as they go together. Anything else there gives no
/// spec.
const CPU_NAMES: [&[&str]; 10] = [
    &["amd"],
    &["intel"],
    &["epyc"],
    &["epyc4g"],
    &["xeon"],
    &["ryzen"],
    &["amd", "epyc"],
    &["amd", "epyc4g"],
    &["amd", "ryzen"],
    &["intel", "xeon"],
];
/// The words that may follow a memory size: `4 GB DDR5`.
const MEMORY_WORDS: [&str; 4] = ["ddr4", "ddr5", "ram", "ecc"];
/// The words that may follow a disk size: `10 GB SSD NVMe4`.
const DISK_WORDS: [&str; 5] = ["ssd", "nvme", "nvme3", "nvme4", "hdd"];

/// One part of a product's name, read in the known form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// `<n> vCPU`, its CPU's words, and `x <size> <memory words>` if given.
    Cpu(u16, Option<u32>),
    /// `<size> <memory words>`.
    Memory(u32),
    /// `<size> <disk words>`.
    Disk(u32, Disk),
}

/// Whether `word` is one of `list`, whatever its case.
fn known(word: &str, list: &[&str]) -> bool {
    list.iter().any(|k| word.eq_ignore_ascii_case(k))
}

/// Whether `words` are one or more of `list`, none of them twice.
fn all_known(words: &[&str], list: &[&str]) -> bool {
    !words.is_empty()
        && words
            .iter()
            .enumerate()
            .all(|(i, w)| known(w, list) && !words[..i].iter().any(|v| v.eq_ignore_ascii_case(w)))
}

/// A number written in digits alone, of at most `most` digits, with no
/// nought first (so above nought).
fn digits(word: &str, most: usize) -> Option<u32> {
    let plain = (1..=most).contains(&word.len())
        && !word.starts_with('0')
        && word.chars().all(|c| c.is_ascii_digit());
    plain.then(|| word.parse().ok()).flatten()
}

/// The size `words` begins with, in GB: digits, then `GB`, or `TB` (1000
/// GB each) where `tb` allows it. Too large to count: none.
fn size_of(words: &[&str], tb: bool) -> Option<u32> {
    let [n, unit, ..] = words else {
        return None;
    };
    let n = digits(n, 9)?;
    match *unit {
        "GB" => Some(n),
        "TB" if tb => n.checked_mul(1000),
        _ => None,
    }
}

/// `words`, every one of them, as one part in the known form; none when a
/// word is not where that form has it.
fn part_of(words: &[&str]) -> Option<Part> {
    if words.get(1).is_some_and(|w| w.eq_ignore_ascii_case("vcpu")) {
        let cores = u16::try_from(digits(words[0], 3)?).ok()?;
        let rest = &words[2..];
        let cpu = rest
            .iter()
            .take_while(|w| !w.eq_ignore_ascii_case("x"))
            .count();
        let named = &rest[..cpu];
        let cpu_known = |name: &&[&str]| {
            name.len() == named.len()
                && name
                    .iter()
                    .zip(named)
                    .all(|(k, w)| w.eq_ignore_ascii_case(k))
        };
        if !named.is_empty() && !CPU_NAMES.iter().any(cpu_known) {
            return None;
        }
        let memory = match &rest[cpu..] {
            [] => None,
            [_x, size @ ..] => {
                let gb = size_of(size, false)?;
                if !all_known(&size[2..], &MEMORY_WORDS) {
                    return None;
                }
                Some(gb)
            }
        };
        return Some(Part::Cpu(cores, memory));
    }
    let kind = words.get(2..)?;
    if all_known(kind, &MEMORY_WORDS) {
        return size_of(words, false).map(Part::Memory);
    }
    if !all_known(kind, &DISK_WORDS) {
        return None;
    }
    let gb = size_of(words, true)?;
    let is = |k: &str| kind.iter().any(|w| w.eq_ignore_ascii_case(k));
    let nvme = is("nvme") || is("nvme3") || is("nvme4");
    // A disk said to be two kinds: not in the form.
    if is("hdd") && (nvme || is("ssd")) {
        return None;
    }
    let disk = if nvme {
        Disk::Nvme
    } else if is("ssd") {
        Disk::Ssd
    } else {
        Disk::Unsaid
    };
    Some(Part::Disk(gb, disk))
}

impl Spec {
    /// The cores and memory the account gives.
    pub(crate) const fn sized(cores: Option<u16>, memory_gb: Option<u32>) -> Self {
        Self {
            cores,
            memory_gb,
            disk_gb: None,
            disk: Disk::Unsaid,
        }
    }

    /// The spec in the name of a product, read only when all of the name
    /// is in the known form, word by word, case aside but for `GB` and
    /// `TB`: the product's own name from [`NAME_WORDS`] (`🛰️ SLV VPS`,
    /// `🛰️ EPYC VPS++`, a `+` there only within `VPS+`, `VPS++` or `VPS+++`), then
    /// parts split by ` - `, each one of `<n> vCPU` (1 to 3 digits, then
    /// CPU words as in [`CPU_NAMES`] and, if given, `x <n> GB <memory
    /// words>`), `<n> GB <memory words>` ([`MEMORY_WORDS`]) and `<n> GB|TB
    /// <disk words>` ([`DISK_WORDS`], one kind of disk), with a CPU, a
    /// memory and a disk part each at most once and no word twice in a
    /// part. Disk parts joined by ` + ` count as the one disk part and
    /// give no disk. `SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD
    /// NVMe4` has 1 vCPU, 4 GB of memory and a 10 GB `NVMe` disk. Any other
    /// name gives none at all.
    pub(crate) fn of_title(title: &str) -> Self {
        let words: Vec<&str> = title.split_whitespace().collect();
        let Some(at) = words.iter().position(|w| *w == "-") else {
            return Self::default();
        };
        let name = &words[..at];
        if name.is_empty() || !name.iter().all(|w| known(w, &NAME_WORDS)) {
            return Self::default();
        }
        Self::of_parts(&words[at + 1..])
    }

    /// The parts `words` holds, split by `-`, read in the known form: the
    /// spec they give together, or none when one is not in it.
    fn of_parts(words: &[&str]) -> Self {
        let mut spec = Self::default();
        let mut disks = 0_usize;
        for part in words.split(|w| *w == "-") {
            let pieces: Vec<&[&str]> = part.split(|w| *w == "+").collect();
            let twice = if pieces.len() > 1 {
                // ` + ` joins disks only: the one disk part, but not one
                // disk, so none is said.
                if !pieces
                    .iter()
                    .all(|piece| matches!(part_of(piece), Some(Part::Disk(..))))
                {
                    return Self::default();
                }
                disks += 1;
                false
            } else {
                match part_of(part) {
                    Some(Part::Cpu(cores, memory)) if spec.cores.is_none() => {
                        spec.cores = Some(cores);
                        memory.is_some_and(|gb| spec.memory_gb.replace(gb).is_some())
                    }
                    Some(Part::Memory(gb)) => spec.memory_gb.replace(gb).is_some(),
                    Some(Part::Disk(gb, disk)) => {
                        disks += 1;
                        (spec.disk_gb, spec.disk) = (Some(gb), disk);
                        false
                    }
                    Some(Part::Cpu(..)) | None => true,
                }
            };
            if twice || disks > 1 {
                return Self::default();
            }
        }
        spec
    }

    /// What is known of it, said: `1 vCPU, 4 GB memory, 10 GB NVMe`.
    pub(crate) fn said(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(cores) = self.cores {
            parts.push(t!("worker_vps.worker.cores", cores));
        }
        if let Some(memory) = self.memory_gb {
            parts.push(t!("worker_vps.worker.memory", memory));
        }
        if let Some(disk) = self.disk_gb {
            parts.push(match self.disk {
                Disk::Nvme => t!("worker_vps.worker.disk_nvme", disk),
                Disk::Ssd => t!("worker_vps.worker.disk_ssd", disk),
                Disk::Unsaid => t!("worker_vps.worker.disk", disk),
            });
        }
        (!parts.is_empty()).then(|| parts.join(&t!("worker_vps.worker.sep")))
    }
}

mod account_presence;
mod api_client;
mod catalog;
mod confirm;
mod line_provision;
mod line_wait;
mod server_lifecycle;
mod shared_rpc;
mod start_answer;
mod start_record;
#[cfg(test)]
mod tests;
mod udp_query;
mod udp_start;

pub(crate) use account_presence::{
    OnAccount, can_ask, charged, is_charged, is_gone, is_product_of, line_row, on_account,
};
#[cfg(test)]
use account_presence::{account_name, charged_in, judged, line_product, look_at, on_account_by};
pub(crate) use api_client::Api;
#[cfg(test)]
use catalog::{is_add_on, stock_rows};
pub(crate) use catalog::{line_plan, offered_line_plan, plan_cores, regions_by_nearness, stock};
#[cfg(test)]
use confirm::{
    Answerer, AsWorker, Asked, Named, accepted_text, answerer, end_answerer, failed, family_said,
    nobody,
};
pub(crate) use confirm::{DEFAULT_UDP_PORT, LineTarget, worker, worker_id};
#[cfg(test)]
use line_provision::{Pace, first_sight_within, point_again_later, whitelist};
pub(crate) use line_provision::{first_sight, start_line, wait_line};
#[cfg(test)]
use line_wait::{UdpTrouble, udp_trouble, wait_udp_line};
pub(crate) use line_wait::{end_line, is_refused_for_good, is_udp_cancelled};
#[cfg(test)]
use server_lifecycle::{Seen, id_in, missing_throughout, seen, vps_charged_in};
pub(crate) use server_lifecycle::{buy, end, secure, wait};
#[cfg(test)]
pub(crate) use shared_rpc::region_for_zone;
#[cfg(test)]
use shared_rpc::running_spec;
pub(crate) use shared_rpc::{
    AccountKey, KeySource, Server, Tried, account_keys_tried, existing, keys_refused, keys_tried,
    nearest_region, running, shared_api_key,
};
#[cfg(test)]
use start_answer::{Answer, KeyFor, failure_code};
pub(crate) use start_answer::{LineRecord, StartRecord, Stays, purchase_name};
#[cfg(test)]
use start_record::{
    QUESTION, account_keys, asked_at, elsewhere_may_do, named_id, refused_hint, usable, verdict,
};
#[cfg(test)]
pub(crate) use start_record::{Sent, Verdict, start_on_record};
#[cfg(test)]
use udp_query::{
    UdpPlan, choose_udp_plan, line_ips, udp_plans, udp_region_ok, udp_sources, udp_sources_of,
};
pub(crate) use udp_query::{
    line_endpoint, line_letting_in, udp_no_region, udp_port, udp_region_ready, udp_sources_given,
    udp_sources_now, udp_target,
};
pub(crate) use udp_start::{Got, UdpCheck, udp_ready};
#[cfg(test)]
use udp_start::{UdpStart, Unpointed, take_up_unpointed, udp_start, unpointed_udp_line};

/// The loopback server that stands in for user-api in tests.
#[cfg(test)]
#[path = "user_api_stub.rs"]
pub(crate) mod stub;

/// The conversation with user-api about a UDP Forwarding line, against
/// [`stub`].
#[cfg(test)]
#[path = "udp_line_tests.rs"]
mod udp_line_tests;

/// In a test: a [`KeySource`] that reaches neither user-api nor the RPC.
#[cfg(test)]
pub(crate) mod fake {
    use std::cell::{Cell, RefCell};

    use serde_json::{Value, json};

    use super::{CliError, KeySource, Verdict};

    /// An account as a script describes it: what user-api answers for its
    /// dashboard, and what the shared RPC makes of each of its keys, which
    /// is that it takes them unless the script says otherwise. It keeps
    /// the keys it was asked about, in order, and counts the reads of the
    /// dashboard.
    pub(crate) struct Scripted {
        reply: Result<Value, CliError>,
        verdicts: Vec<(&'static str, Verdict)>,
        pub(crate) asked: RefCell<Vec<String>>,
        pub(crate) reads: Cell<usize>,
    }

    impl Scripted {
        /// An account whose dashboard answers `message`.
        pub(crate) fn account(message: &Value) -> Self {
            Self::answering(Ok(json!({ "message": message })))
        }

        /// An account whose dashboard read ends as `reply`.
        pub(crate) fn answering(reply: Result<Value, CliError>) -> Self {
            Self {
                reply,
                verdicts: Vec::new(),
                asked: RefCell::new(Vec::new()),
                reads: Cell::new(0),
            }
        }

        /// The same, with the shared RPC making `verdict` of `key`.
        #[must_use]
        pub(crate) fn with(mut self, key: &'static str, verdict: Verdict) -> Self {
            self.verdicts.push((key, verdict));
            self
        }

        /// The keys the shared RPC was asked about, in order.
        pub(crate) fn asked(&self) -> Vec<String> {
            self.asked.borrow().clone()
        }
    }

    impl KeySource for Scripted {
        fn dashboard(&self) -> impl Future<Output = Result<Value, CliError>> {
            self.reads.set(self.reads.get() + 1);
            core::future::ready(self.reply.clone())
        }

        fn takes(&self, key: zeroize::Zeroizing<String>) -> impl Future<Output = Verdict> {
            self.asked.borrow_mut().push(key.as_str().to_owned());
            let verdict = self
                .verdicts
                .iter()
                .find(|(named, _)| *named == key.as_str())
                .map_or(Verdict::Accepted, |(_, verdict)| *verdict);
            core::future::ready(verdict)
        }
    }

    /// The same account, lent: a test that hands it over to be opened can
    /// still look at what it was asked.
    impl KeySource for &Scripted {
        fn dashboard(&self) -> impl Future<Output = Result<Value, CliError>> {
            Scripted::dashboard(self)
        }

        fn takes(&self, key: zeroize::Zeroizing<String>) -> impl Future<Output = Verdict> {
            Scripted::takes(self, key)
        }
    }
}
