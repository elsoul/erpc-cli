// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    LabelMode, LabelStep, can_follow_rfc3490_alt_dot, is_bare_domain_label_alnum, is_domain_dot,
    is_forbidden_scheme_prefix_char, is_invalid_bare_preceding_boundary, is_rfc3490_alt_dot,
    is_scheme_host_label_char, read_dns_label_end, step_domain_label_after_dot,
};

pub(super) fn has_valid_domain_host_at(
    chars: &[char],
    start: usize,
    allow_unicode_host: bool,
) -> bool {
    let first_mode = if allow_unicode_host {
        LabelMode::SchemeUnicode
    } else {
        LabelMode::BareLatin
    };
    let Some(first_end) = read_dns_label_end(chars, start, first_mode, true) else {
        return false;
    };
    let mut cur_end = first_end;
    let mut has_non_latin_host = allow_unicode_host
        && read_dns_label_end(chars, start, LabelMode::BareLatin, true) != Some(first_end);
    let mut last_label_is_valid_tld = false;
    let mut prev_label_has_underscore = false;
    let mut cur_label_has_underscore = chars[start..first_end].contains(&'_');
    let mut label_count = 1usize;
    let mut saved_alt_dot_valid_end: Option<usize> = None;

    while cur_end < chars.len() && is_domain_dot(chars[cur_end]) {
        let dot_ch = chars[cur_end];
        if is_rfc3490_alt_dot(dot_ch) {
            if !can_follow_rfc3490_alt_dot(chars, cur_end, has_non_latin_host) {
                break;
            }
            if label_count >= 2
                && last_label_is_valid_tld
                && !prev_label_has_underscore
                && saved_alt_dot_valid_end.is_none()
            {
                saved_alt_dot_valid_end = Some(cur_end);
            }
        }
        let after_dot = cur_end + 1;
        match step_domain_label_after_dot(chars, after_dot, allow_unicode_host) {
            LabelStep::Continue {
                end,
                is_valid_tld,
                is_non_latin,
            } => {
                if !allow_unicode_host && has_non_latin_host {
                    last_label_is_valid_tld = false;
                    break;
                }
                prev_label_has_underscore = cur_label_has_underscore;
                cur_label_has_underscore = chars[after_dot..end].contains(&'_');
                cur_end = end;
                last_label_is_valid_tld = is_valid_tld;
                if is_non_latin {
                    has_non_latin_host = true;
                }
                label_count += 1;
            }
            LabelStep::Stop {
                invalidate_previous,
            } => {
                if invalidate_previous {
                    last_label_is_valid_tld = false;
                }
                break;
            }
        }
    }

    if (!last_label_is_valid_tld || prev_label_has_underscore)
        && let Some(saved_end) = saved_alt_dot_valid_end
    {
        cur_end = saved_end;
        last_label_is_valid_tld = true;
        prev_label_has_underscore = false;
    }

    if label_count < 2 || !last_label_is_valid_tld || prev_label_has_underscore {
        return false;
    }
    if matches!(chars.get(cur_end), Some('@' | '\u{FF20}')) {
        return false;
    }
    chars.get(cur_end..cur_end + 3) != Some(&[':', '/', '/'])
}

pub(super) fn is_unicode_word_or_at(ch: char) -> bool {
    is_scheme_host_label_char(ch) || matches!(ch, '\u{0300}'..='\u{036F}' | '@' | '\u{FF20}')
}

pub(super) fn matches_ipv4_after_scheme(chars: &[char], start: usize) -> bool {
    let mut i = start;
    for octet_idx in 0..4 {
        if octet_idx > 0 {
            if chars.get(i) != Some(&'.') {
                return false;
            }
            i += 1;
        }
        let mut digits = 0usize;
        let mut val = 0u32;
        while let Some(&ch) = chars.get(i) {
            if !ch.is_ascii_digit() || digits == 3 {
                break;
            }
            val = val * 10 + (ch as u32 - '0' as u32);
            digits += 1;
            i += 1;
        }
        if digits == 0 || (digits > 1 && chars[i - digits] == '0') || val > 255 {
            return false;
        }
    }
    let Some(&trailing) = chars.get(i) else {
        return true;
    };
    if is_unicode_word_or_at(trailing) || trailing == '-' || trailing == '_' {
        return false;
    }
    if trailing == '.'
        && chars
            .get(i + 1)
            .is_some_and(|&ch| is_scheme_host_label_char(ch))
    {
        return false;
    }
    if is_rfc3490_alt_dot(trailing) && chars.get(i + 1).is_some_and(char::is_ascii_digit) {
        return false;
    }
    true
}

pub(super) fn read_explicit_scheme_host_start(chars: &[char], idx: usize) -> Option<usize> {
    let rest = chars.get(idx..)?;
    if rest.len() >= 8
        && rest[..5]
            .iter()
            .zip(['h', 't', 't', 'p', 's'])
            .all(|(a, b)| a.eq_ignore_ascii_case(&b))
        && rest[5..8] == [':', '/', '/']
    {
        return Some(idx + 8);
    }
    if rest.len() >= 7
        && rest[..4]
            .iter()
            .zip(['h', 't', 't', 'p'])
            .all(|(a, b)| a.eq_ignore_ascii_case(&b))
        && rest[4..7] == [':', '/', '/']
    {
        return Some(idx + 7);
    }
    None
}

pub(super) enum SchemeOutcome {
    Matched,
    Failed { next_idx: usize },
}

pub(super) fn evaluate_explicit_scheme_at(chars: &[char], idx: usize) -> Option<SchemeOutcome> {
    let host_start = read_explicit_scheme_host_start(chars, idx)?;
    if idx > 0 && is_forbidden_scheme_prefix_char(chars[idx - 1]) {
        return None;
    }
    if has_valid_domain_host_at(chars, host_start, true)
        || matches_ipv4_after_scheme(chars, host_start)
    {
        return Some(SchemeOutcome::Matched);
    }
    let mut j = host_start;
    while let Some(&ch) = chars.get(j) {
        if ch == '.' || ch == '-' || ch == '_' || is_scheme_host_label_char(ch) {
            j += 1;
        } else {
            break;
        }
    }
    Some(SchemeOutcome::Failed {
        next_idx: j.max(host_start),
    })
}

/// Returns `true` when `text` contains a URL or bare-domain entity under X's
/// `twitter-text` v3 rules.
#[must_use]
pub(crate) fn detect_x_post_url_entity(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if let Some(outcome) = evaluate_explicit_scheme_at(&chars, i) {
            match outcome {
                SchemeOutcome::Matched => return true,
                SchemeOutcome::Failed { next_idx } => {
                    i = next_idx;
                    continue;
                }
            }
        }
        if is_bare_domain_label_alnum(chars[i])
            && !is_invalid_bare_preceding_boundary(&chars, i)
            && has_valid_domain_host_at(&chars, i, false)
        {
            return true;
        }
        i += 1;
    }
    false
}
