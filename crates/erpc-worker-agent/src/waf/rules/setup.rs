// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{At, Block, Pattern, Probe, Reason, Target, WafConfig, hex_pair, normalise};

/// What scanners ask every address on the internet for, and an app made
/// with `erpc worker` does not serve. Compared in lower case with the
/// decoded path, and with the query decoded once (`+` as a space). Kept
/// short on purpose: it takes the noise off the app and out of its logs,
/// and is no substitute for the app checking its own input.
pub(super) const PROBES: &[Probe] = &[
    Probe {
        needle: ".env",
        at: At::SegmentStart,
        why: "an environment file, where credentials are kept",
    },
    Probe {
        needle: ".git",
        at: At::Segment,
        why: "a Git directory, which holds the source and its history",
    },
    Probe {
        needle: ".aws",
        at: At::Segment,
        why: "a cloud credentials directory",
    },
    Probe {
        needle: "wp-admin",
        at: At::Segment,
        why: "the WordPress admin",
    },
    Probe {
        needle: "wp-login.php",
        at: At::Segment,
        why: "the WordPress login",
    },
    Probe {
        needle: "phpmyadmin",
        at: At::Segment,
        why: "a database admin tool",
    },
    Probe {
        needle: "cgi-bin",
        at: At::Segment,
        why: "CGI scripts",
    },
    Probe {
        needle: ".php",
        at: At::SegmentEnd,
        why: "a PHP script",
    },
    Probe {
        needle: ".asp",
        at: At::SegmentEnd,
        why: "an ASP script",
    },
    Probe {
        needle: ".aspx",
        at: At::SegmentEnd,
        why: "an ASP.NET page",
    },
    Probe {
        needle: ".jsp",
        at: At::SegmentEnd,
        why: "a JSP page",
    },
    Probe {
        needle: "etc/passwd",
        at: At::Anywhere,
        why: "a read of the password file",
    },
    Probe {
        needle: "${jndi:",
        at: At::Anywhere,
        why: "a Log4Shell lookup",
    },
    Probe {
        needle: "<script",
        at: At::Anywhere,
        why: "script injection",
    },
    Probe {
        needle: "union select",
        at: At::Anywhere,
        why: "SQL injection",
    },
];

/// A query decoded once: `+` as a space, `%XX` as its byte, and a `%` that
/// is not followed by two hex digits left as it is.
pub(super) fn decode_query(query: &str) -> Vec<u8> {
    let bytes = query.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        at += 1;
        match byte {
            b'+' => out.push(b' '),
            b'%' => match hex_pair(bytes.get(at..at + 2)) {
                Some(decoded) => {
                    out.push(decoded);
                    at += 2;
                }
                None => out.push(byte),
            },
            _ => out.push(byte),
        }
    }
    out
}

/// The probe a target is, when it is one.
pub(super) fn probe(target: &Target<'_>) -> Option<&'static Probe> {
    let path = target.path.to_ascii_lowercase();
    // The path and the query in one line of lower case, every run of
    // spaces and control bytes as one space.
    let mut line = path.clone();
    if let Some(query) = target.query {
        line.push(b'?');
        line.extend(decode_query(query).to_ascii_lowercase());
    }
    let mut spaced = Vec::with_capacity(line.len());
    for byte in line {
        let byte = if byte <= b' ' || byte == 0x7f {
            b' '
        } else {
            byte
        };
        if byte != b' ' || spaced.last() != Some(&b' ') {
            spaced.push(byte);
        }
    }
    PROBES.iter().find(|probe| {
        let needle = probe.needle.as_bytes();
        let mut segments = path.split(|b| *b == b'/');
        match probe.at {
            At::Segment => segments.any(|s| s == needle),
            At::SegmentStart => segments.any(|s| s.starts_with(needle)),
            At::SegmentEnd => segments.any(|s| s.ends_with(needle)),
            At::Anywhere => spaced.windows(needle.len()).any(|w| w == needle),
        }
    })
}

/// The rules of one config that need nothing but the request's method and
/// target.
#[derive(Debug)]
pub(in crate::waf) struct Rules {
    pub(super) methods: Vec<String>,
    pub(super) allow: Vec<Pattern>,
    pub(super) deny: Vec<Pattern>,
    pub(super) probes: bool,
}

impl Rules {
    pub(in crate::waf) fn new(config: &WafConfig) -> Self {
        let patterns = |list: &[String]| list.iter().map(|p| Pattern::new(p)).collect();
        Self {
            methods: config.methods.clone(),
            allow: patterns(&config.allow_paths),
            deny: patterns(&config.deny_paths),
            probes: config.block_probes,
        }
    }

    /// The methods forwarded, as an `Allow` header lists them.
    pub(in crate::waf) fn allowed_methods(&self) -> String {
        self.methods.join(", ")
    }

    /// Judges a request by its method and its target, in this order, the
    /// first rule that fails being the answer: the method, the path's
    /// normal form, `deny_paths`, `allow_paths`, the probe list.
    pub(in crate::waf) fn judge(&self, method: &str, target: &str) -> Result<(), Block> {
        if !self.methods.iter().any(|m| m == method) {
            return Err(Block::new(Reason::Method, 405, "the method is not listed"));
        }
        let target = normalise(target).map_err(|why| Block::new(Reason::Path, 400, why))?;
        if self.deny.iter().any(|p| p.matches(&target.path)) {
            return Err(Block::new(Reason::Denied, 403, "the path is denied"));
        }
        if !self.allow.is_empty() && !self.allow.iter().any(|p| p.matches(&target.path)) {
            return Err(Block::new(
                Reason::NotAllowed,
                404,
                "the path is not allowed",
            ));
        }
        if self.probes
            && let Some(probe) = probe(&target)
        {
            return Err(Block::new(Reason::Probe, 403, probe.why));
        }
        Ok(())
    }
}
