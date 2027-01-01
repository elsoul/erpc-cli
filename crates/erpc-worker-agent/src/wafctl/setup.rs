// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Whether a proxy was started after its files last changed: its config
/// and its unit, the later of the two. The proxy reads its config once,
/// when it starts, and runs under the unit systemd had read then: only
/// one started after the last change to either runs both as they are.
///
/// An apply that wrote one of the files and ended before it restarted the
/// proxy is told by the note it left ([`Host::unfinished`]), not by the
/// two times. What is left to the times alone is a file changed by
/// anything else: there, a clock set back between the proxy's start and
/// the change, or a restart by systemd itself before it had read a unit
/// changed that way, dates the start after a file the proxy does not run.
///
/// The names `status` gives them say "config", from when the config was
/// the one file looked at; they mean the config or the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Started {
    /// After both files last changed, by a tick or more
    /// ([`TICK_MICROS`]), with no apply left unfinished: it was started
    /// with the files as they are.
    AfterConfig,
    /// Before one of the files last changed, or less than a tick after:
    /// it was started with a file from before, or may have been. Or an
    /// apply that wrote one of them ended before it restarted the proxy,
    /// whenever the proxy was started since.
    BeforeConfig,
    /// It could not be told: systemd did not say when the proxy was
    /// started, or the time of one of the files could not be read.
    Unknown,
}

impl Started {
    /// As `status` names it.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AfterConfig => "after_config",
            Self::BeforeConfig => "before_config",
            Self::Unknown => "unknown",
        }
    }
}

/// The microseconds since 1970 that `text` names, when it is a time as
/// `systemctl show --timestamp=us+utc` prints one: the day's name, the
/// date, the time to the microsecond, and `UTC`
/// (`Thu 2026-11-12 04:40:01.123456 UTC`). None for anything else: no
/// time (a unit never started), a time without microseconds or in another
/// zone, or other text.
pub(super) fn micros(text: &str) -> Option<u64> {
    let number = |digits: &str, width: usize, most: u64| {
        (digits.len() == width && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| digits.parse::<u64>().ok())
            .flatten()
            .filter(|n| *n <= most)
    };
    let mut words = text.split(' ');
    let (day, date, time, zone) = (words.next()?, words.next()?, words.next()?, words.next()?);
    let named = day.len() == 3 && day.bytes().all(|b| b.is_ascii_alphabetic());
    if !named || zone != "UTC" || words.next().is_some() {
        return None;
    }
    let mut date = date.split('-');
    let (year, month, day) = (date.next()?, date.next()?, date.next()?);
    let (clock, fraction) = time.split_once('.')?;
    let mut clock = clock.split(':');
    let (hour, minute, second) = (clock.next()?, clock.next()?, clock.next()?);
    if date.next().is_some() || clock.next().is_some() {
        return None;
    }
    let year = number(year, 4, 9999).filter(|y| *y >= 1970)?;
    let month = number(month, 2, 12).filter(|m| *m >= 1)?;
    let day = number(day, 2, 31).filter(|d| *d >= 1)?;
    // Howard Hinnant's days-from-civil, for the proleptic Gregorian
    // calendar: the year counted from March, in eras of 400 years.
    let year = year - u64::from(month <= 2);
    let (era, year_of_era) = (year / 400, year % 400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era).checked_sub(719_468)?;
    let seconds =
        number(hour, 2, 23)? * 3600 + number(minute, 2, 59)? * 60 + number(second, 2, 59)?;
    Some((days * 86_400 + seconds) * 1_000_000 + number(fraction, 6, 999_999)?)
}

/// When the file at `path` last changed, content or anything else of it,
/// in microseconds since 1970 as the kernel dated it: none when it cannot
/// be looked at. Not the time it was last modified, which whoever writes a
/// file can set.
pub(super) fn changed_at(path: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    let seconds = u64::try_from(meta.ctime()).ok()?;
    let nanos = u64::try_from(meta.ctime_nsec()).ok()?;
    seconds.checked_mul(1_000_000)?.checked_add(nanos / 1000)
}

/// How long until the clock, at `now`, is a tick past a file's time,
/// `changed` (both in microseconds since 1970): what a start is to be
/// dated after the file by ([`TICK_MICROS`]). Never longer than a tick: a
/// file dated ahead of the clock is not waited out, and a proxy started
/// under it reads as started before it until the clock has passed it.
pub(super) fn until_past(now: u64, changed: u64) -> Duration {
    let wait = changed.saturating_add(TICK_MICROS).saturating_sub(now);
    Duration::from_micros(wait.min(TICK_MICROS))
}

/// What `waf-apply` does with the proxy, once the files are as asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Next {
    /// It does not run: started.
    Start,
    /// It runs, and not with the files or the agent there are now, or
    /// that cannot be told: restarted, for this reason.
    Restart(&'static str),
    /// It runs the agent installed, and was started after its files last
    /// changed: left running.
    Leave,
}

/// What the note of an apply that has not finished says, for whoever
/// finds it on the server.
pub(super) const UNFINISHED: &str = "erpc: a deploy was writing this worker's WAF config or its unit and has \
                          not restarted the WAF from them yet. The next deploy does, and removes \
                          this file.\n";

/// What keeps a note from being removed, by what is at its path: a
/// directory is not a file to remove, and a file its filesystem calls
/// immutable or append-only (`chattr +i`, `+a`) is not removed, by root
/// either, until that is undone. None for anything else. The kernel's
/// other refusals here (a filesystem mounted read-only, a directory made
/// immutable or append-only) end an apply before it writes, with their
/// reason, at the change to the directory's mode.
pub(super) fn kept_by(
    kind: rustix::fs::FileType,
    attributes: rustix::fs::StatxAttributes,
) -> Option<&'static str> {
    use rustix::fs::{FileType, StatxAttributes};
    if kind == FileType::Directory {
        Some("is a directory")
    } else if attributes.intersects(StatxAttributes::IMMUTABLE | StatxAttributes::APPEND) {
        Some("is immutable or append-only")
    } else {
        None
    }
}
