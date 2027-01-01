// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A class as the collector names it.
pub(in crate::node::server_security) fn wire(value: impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::new(),
    }
}

/// The plain-text key search's section of the collector's report.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct Keys {
    pub(in crate::node::server_security) coverage: Coverage,
    pub(in crate::node::server_security) groups: Vec<Group>,
}

impl Keys {
    /// Whether the section keeps to the collector's bounds: groups of
    /// consistent classes, each once and in order, counts in range, at most
    /// [`PLACES_SHOWN`] places a group, each a well-formed encoding of at
    /// most [`PLACE_LIMIT`] characters, all within [`PLACES_BUDGET`].
    pub(in crate::node::server_security) fn valid(&self) -> bool {
        let spent: usize = self
            .groups
            .iter()
            .flat_map(|group| &group.places)
            .map(|place| place.len() + 3)
            .sum();
        (self.coverage != Coverage::Unreadable || self.groups.is_empty())
            && self
                .groups
                .windows(2)
                .all(|pair| pair[0].key() < pair[1].key())
            && self.groups.iter().all(Group::valid)
            && spent <= PLACES_BUDGET
    }

    /// The local findings the groups raise, by id, for `localFindings`.
    pub(in crate::node::server_security) fn findings(&self) -> Vec<&'static str> {
        let mut ids: Vec<&'static str> = Finding::ALL
            .into_iter()
            .filter(|finding| self.groups.iter().any(|g| g.finding() == Some(*finding)))
            .map(Finding::id)
            .collect();
        if self
            .groups
            .iter()
            .any(|group| group.access == Access::World)
        {
            ids.push(WORLD_READABLE);
        }
        ids
    }

    pub(in crate::node::server_security) fn describe(&self, text: &mut String) {
        let heading = match self.coverage {
            Coverage::Complete => t!("node_check.key_search_complete"),
            Coverage::Partial => t!("node_check.key_search_partial"),
            Coverage::Unreadable => t!("node_check.key_search_unreadable"),
        };
        let _ = writeln!(text, "{heading}");
        if self.groups.is_empty() {
            if self.coverage != Coverage::Unreadable {
                let _ = writeln!(text, "{}", t!("node_check.key_none"));
            }
            return;
        }
        for finding in Finding::ALL {
            let mut groups = self
                .groups
                .iter()
                .filter(|group| group.finding() == Some(finding))
                .peekable();
            if groups.peek().is_some() {
                let _ = writeln!(text, "{}", finding.text());
                groups.for_each(|group| group.describe(text, true));
            }
        }
        let mut kept = self
            .groups
            .iter()
            .filter(|group| group.finding().is_none())
            .peekable();
        if kept.peek().is_some() {
            let _ = writeln!(text, "{}", t!("node_check.key_identity_kept"));
            kept.for_each(|group| group.describe(text, true));
        }
        let mut open = self
            .groups
            .iter()
            .filter(|group| group.access == Access::World)
            .peekable();
        if open.peek().is_some() {
            let _ = writeln!(
                text,
                "{}",
                t!(
                    "node_check.key_finding",
                    finding = t!("node_check.finding_key_world_readable"),
                    fix = t!("node_check.fix_key_world_readable")
                )
            );
            // The places are listed above, under the group's own finding.
            open.for_each(|group| group.describe(text, false));
        }
    }
}

/// Whether the collector writes `byte` as itself: printable ASCII other
/// than `%`, `"` and `\`, so that JSON leaves it as it is.
pub(in crate::node::server_security) const fn plain(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7e) && !matches!(byte, b'"' | b'%' | b'\\')
}

/// The bytes of a path as the collector encodes it: an absolute path of at
/// most [`PLACE_LIMIT`] characters, each byte either itself (see [`plain`])
/// or `%` and two upper-case hexadecimal digits, and only a byte that is not
/// written as itself, never NUL. `None` for anything else.
pub(in crate::node::server_security) fn decode(place: &str) -> Option<Vec<u8>> {
    let encoded = place.as_bytes();
    if encoded.len() > PLACE_LIMIT || encoded.first() != Some(&b'/') {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let mut bytes = Vec::with_capacity(encoded.len());
    let mut at = 0;
    while let Some(&byte) = encoded.get(at) {
        if byte == b'%' {
            let high = digit(*encoded.get(at + 1)?)?;
            let low = digit(*encoded.get(at + 2)?)?;
            let value = (high << 4) | low;
            if value == 0 || plain(value) {
                return None;
            }
            bytes.push(value);
            at += 3;
        } else if plain(byte) {
            bytes.push(byte);
            at += 1;
        } else {
            return None;
        }
    }
    Some(bytes)
}

/// A place as the operator reads it: its characters, with `\` doubled,
/// control and bidirectional characters and the formatting characters
/// listed below escaped as `\u{…}`, and each byte that is not UTF-8 as
/// `\xHH`. So a file's name cannot drive the terminal. Other characters are
/// shown as they are, including look-alike letters and invisible ones not
/// listed here (tag characters, variation selectors).
pub(in crate::node::server_security) fn shown(place: &str) -> String {
    let hidden = |c: char| {
        matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
        )
    };
    let mut text = String::new();
    for chunk in decode(place).unwrap_or_default().utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                text.push_str("\\\\");
            } else if c.is_control() || hidden(c) {
                let _ = write!(text, "{}", c.escape_unicode());
            } else {
                text.push(c);
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(text, "\\x{byte:02x}");
        }
    }
    text
}
