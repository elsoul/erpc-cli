// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    IANA_ASCII_TLDS, IANA_UNICODE_IDN_TLDS, LabelMode, adapt_punycode_bias, is_label_char,
    is_medial_connector, is_non_leading_mark, is_scheme_host_label_char,
};

/// Computes the RFC 3492 Punycode ASCII label length (`1..=63` octets) so
/// non-ASCII IDN labels obey the same 63-octet DNS limit as `twitter-text` v3.
pub(super) fn is_valid_idna_label_length(label: &[char]) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.iter().all(char::is_ascii) {
        return label.len() <= 63;
    }
    let filtered: Vec<u32> = label
        .iter()
        .copied()
        .filter(|&c| !matches!(c, '\u{FE00}'..='\u{FE0F}'))
        .map(|c| c.to_lowercase().next().unwrap_or(c) as u32)
        .collect();
    if filtered.is_empty() {
        return false;
    }
    let basic_count = filtered.iter().filter(|&&cp| cp < 0x80).count();
    if basic_count == filtered.len() {
        return basic_count <= 63;
    }
    let mut out_len = 4usize + basic_count + usize::from(basic_count > 0);
    let mut cur_cp = 0x80u32;
    let mut delta = 0u32;
    let mut bias = 72u32;
    let mut handled = u32::try_from(basic_count).unwrap_or(u32::MAX);
    let b_u32 = handled;
    let total = u32::try_from(filtered.len()).unwrap_or(u32::MAX);

    while handled < total {
        let Some(&next_min) = filtered.iter().filter(|&&cp| cp >= cur_cp).min() else {
            return false;
        };
        let Some(step) = (next_min - cur_cp).checked_mul(handled + 1) else {
            return false;
        };
        delta = match delta.checked_add(step) {
            Some(d) => d,
            None => return false,
        };
        cur_cp = next_min;
        for &cp in &filtered {
            if cp < cur_cp {
                delta = match delta.checked_add(1) {
                    Some(d) => d,
                    None => return false,
                };
            } else if cp == cur_cp {
                let mut quotient = delta;
                let mut step_k = 36u32;
                loop {
                    let thresh = if step_k <= bias {
                        1
                    } else if step_k >= bias + 26 {
                        26
                    } else {
                        step_k - bias
                    };
                    if quotient < thresh {
                        break;
                    }
                    out_len += 1;
                    quotient = (quotient - thresh) / (36 - thresh);
                    step_k += 36;
                }
                out_len += 1;
                if out_len > 63 {
                    return false;
                }
                bias = adapt_punycode_bias(delta, handled + 1, handled == b_u32);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        cur_cp += 1;
    }
    out_len <= 63
}

/// Reads one DNS label (`alnum(?:[alnum_-]*alnum)?` with Punycode length <= 63),
/// leaving trailing `-` and `_` (`example.com- best`, `example.com--`) outside
/// the label.
pub(super) fn read_dns_label_end(
    chars: &[char],
    start: usize,
    mode: LabelMode,
    allow_medial_underscore: bool,
) -> Option<usize> {
    let first = *chars.get(start)?;
    if !is_label_char(first, mode) || is_non_leading_mark(first) {
        return None;
    }
    let mut count = 1usize;
    let mut i = start + 1;
    while i < chars.len() {
        let ch = chars[i];
        if is_label_char(ch, mode) {
            if count >= 253 {
                return None;
            }
            i += 1;
            count += 1;
            continue;
        }
        if !is_medial_connector(ch, allow_medial_underscore) {
            break;
        }
        let mut after_connectors = i;
        while after_connectors < chars.len()
            && is_medial_connector(chars[after_connectors], allow_medial_underscore)
        {
            after_connectors += 1;
        }
        if after_connectors >= chars.len() || !is_label_char(chars[after_connectors], mode) {
            break;
        }
        let connector_count = after_connectors - i;
        if count + connector_count >= 253 {
            return None;
        }
        count += connector_count;
        i = after_connectors;
    }
    is_valid_idna_label_length(&chars[start..i]).then_some(i)
}

pub(super) fn is_unicode_idn_tld(lower: &str) -> bool {
    IANA_UNICODE_IDN_TLDS.contains(&lower)
}

pub(super) fn is_known_tld(chars: &[char]) -> bool {
    let lower: String = chars.iter().collect::<String>().to_lowercase();
    IANA_ASCII_TLDS.binary_search(&lower.as_str()).is_ok() || is_unicode_idn_tld(&lower)
}

pub(super) enum LabelStep {
    Continue {
        end: usize,
        is_valid_tld: bool,
        is_non_latin: bool,
    },
    Stop {
        invalidate_previous: bool,
    },
}

pub(super) fn step_mixed_script_label(
    chars: &[char],
    after_dot: usize,
    latin_end: usize,
    unicode_end: Option<usize>,
    allow_unicode_host: bool,
) -> LabelStep {
    if allow_unicode_host
        && let Some(u_end) = unicode_end
        && u_end > latin_end
        && chars.get(u_end) == Some(&'.')
        && read_dns_label_end(chars, u_end + 1, LabelMode::SchemeUnicode, true).is_some()
    {
        return LabelStep::Continue {
            end: u_end,
            is_valid_tld: false,
            is_non_latin: true,
        };
    }
    let boundary = chars.get(latin_end).copied();
    if !matches!(boundary, Some('-' | '_')) && is_known_tld(&chars[after_dot..latin_end]) {
        return LabelStep::Continue {
            end: latin_end,
            is_valid_tld: true,
            is_non_latin: false,
        };
    }
    if allow_unicode_host && let Some(u_end) = unicode_end {
        return LabelStep::Continue {
            end: u_end,
            is_valid_tld: false,
            is_non_latin: true,
        };
    }
    LabelStep::Stop {
        invalidate_previous: true,
    }
}

pub(super) fn step_domain_label_after_dot(
    chars: &[char],
    after_dot: usize,
    allow_unicode_host: bool,
) -> LabelStep {
    let latin_end = read_dns_label_end(chars, after_dot, LabelMode::BareLatin, true);
    let unicode_end = read_dns_label_end(chars, after_dot, LabelMode::SchemeUnicode, true);

    if let Some(l_end) = latin_end {
        if unicode_end == Some(l_end) {
            return LabelStep::Continue {
                end: l_end,
                is_valid_tld: is_known_tld(&chars[after_dot..l_end]),
                is_non_latin: false,
            };
        }
        return step_mixed_script_label(chars, after_dot, l_end, unicode_end, allow_unicode_host);
    }
    if let Some(u_end) = unicode_end {
        let lower: String = chars[after_dot..u_end]
            .iter()
            .collect::<String>()
            .to_lowercase();
        if is_unicode_idn_tld(&lower) {
            return LabelStep::Continue {
                end: u_end,
                is_valid_tld: true,
                is_non_latin: true,
            };
        }
        if allow_unicode_host {
            return LabelStep::Continue {
                end: u_end,
                is_valid_tld: false,
                is_non_latin: true,
            };
        }
        return LabelStep::Stop {
            invalidate_previous: false,
        };
    }
    let invalidate_previous = chars
        .get(after_dot)
        .is_some_and(|&ch| is_scheme_host_label_char(ch) || is_non_leading_mark(ch));
    LabelStep::Stop {
        invalidate_previous,
    }
}

pub(super) fn can_follow_rfc3490_alt_dot(
    chars: &[char],
    dot_idx: usize,
    has_non_latin_host: bool,
) -> bool {
    !has_non_latin_host
        && read_dns_label_end(chars, dot_idx + 1, LabelMode::BareLatin, true).is_some()
}
