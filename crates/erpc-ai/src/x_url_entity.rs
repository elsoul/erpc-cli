// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Detects whether an X post body carries a URL or bare-domain entity, so the
//! confirmation shown before `x_create_post` can quote the ERPC AI token cost:
//! `75,000` tokens when it finds one, and both `5,625` and `75,000` when it
//! finds none, since `user-api` may count a link this does not.

use crate::x_url_entity_tlds::{IANA_ASCII_TLDS, IANA_UNICODE_IDN_TLDS};

const fn is_rfc3490_alt_dot(ch: char) -> bool {
    matches!(ch, '\u{FF0E}' | '\u{3002}' | '\u{FF61}')
}

const fn is_domain_dot(ch: char) -> bool {
    ch == '.' || is_rfc3490_alt_dot(ch)
}

const fn is_ascii_alnum(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
}

const fn is_variation_or_joiner(ch: char) -> bool {
    matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{200D}')
}

const fn is_latin_supplement_or_combining(ch: char) -> bool {
    matches!(
        ch,
        '\u{00C0}'..='\u{00D6}'
            | '\u{00D8}'..='\u{00F6}'
            | '\u{00F8}'..='\u{024F}'
            | '\u{0253}'..='\u{0254}'
            | '\u{0256}'..='\u{0257}'
            | '\u{0259}'
            | '\u{025B}'
            | '\u{0263}'
            | '\u{0268}'
            | '\u{026F}'
            | '\u{0272}'
            | '\u{0289}'
            | '\u{028B}'
            | '\u{02BB}'
            | '\u{0300}'..='\u{036F}'
            | '\u{1E00}'..='\u{1EFF}'
    )
}

const fn is_bare_domain_label_alnum(ch: char) -> bool {
    is_ascii_alnum(ch) || is_latin_supplement_or_combining(ch)
}

const fn is_emoji_or_dingbat_symbol(ch: char) -> bool {
    matches!(
        ch,
        '\u{231A}'..='\u{23FF}'
            | '\u{2600}'..='\u{27BF}'
            | '\u{2B00}'..='\u{2BFF}'
            | '\u{1F000}'..='\u{1FAFF}'
    )
}

fn is_unicode_combining_mark(ch: char) -> bool {
    if ch <= '\u{02FF}' || ch.is_control() {
        return false;
    }
    if matches!(
        ch,
        '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202F}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
    ) {
        return false;
    }
    if unicode_width::UnicodeWidthChar::width(ch) == Some(0) {
        return true;
    }
    matches!(
        ch,
        '\u{0901}'..='\u{0903}'
            | '\u{093A}'..='\u{094F}'
            | '\u{0981}'..='\u{0983}'
            | '\u{09BE}'..='\u{09CC}'
            | '\u{09D7}'
            | '\u{0A01}'..='\u{0A03}'
            | '\u{0A3E}'..='\u{0A4C}'
            | '\u{0A81}'..='\u{0A83}'
            | '\u{0ABE}'..='\u{0ACC}'
            | '\u{0B01}'..='\u{0B03}'
            | '\u{0B3E}'..='\u{0B57}'
            | '\u{0B82}'..='\u{0B83}'
            | '\u{0BBE}'..='\u{0BD7}'
            | '\u{0C01}'..='\u{0C04}'
            | '\u{0C3E}'..='\u{0C56}'
            | '\u{0C82}'..='\u{0C83}'
            | '\u{0CBE}'..='\u{0CD6}'
            | '\u{0D02}'..='\u{0D03}'
            | '\u{0D3E}'..='\u{0D57}'
            | '\u{0D82}'..='\u{0D83}'
            | '\u{0DCF}'..='\u{0DDF}'
            | '\u{0DF2}'..='\u{0DF3}'
            | '\u{0E30}'..='\u{0E3A}'
            | '\u{0E40}'..='\u{0E4E}'
            | '\u{0EB0}'..='\u{0EBC}'
            | '\u{0EC0}'..='\u{0ECD}'
            | '\u{0F71}'..='\u{0F87}'
            | '\u{102B}'..='\u{103E}'
            | '\u{1056}'..='\u{1059}'
            | '\u{3099}'..='\u{309A}'
    )
}

fn is_non_leading_mark(ch: char) -> bool {
    is_variation_or_joiner(ch)
        || is_unicode_combining_mark(ch)
        || matches!(ch, '\u{0300}'..='\u{036F}')
}

fn is_scheme_host_label_char(ch: char) -> bool {
    if ch.is_ascii() {
        return is_ascii_alnum(ch);
    }
    ch.is_alphabetic()
        || ch.is_numeric()
        || is_unicode_combining_mark(ch)
        || is_emoji_or_dingbat_symbol(ch)
        || is_variation_or_joiner(ch)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LabelMode {
    BareLatin,
    SchemeUnicode,
}

fn is_label_char(ch: char, mode: LabelMode) -> bool {
    if ch.is_ascii() {
        return is_ascii_alnum(ch);
    }
    match mode {
        LabelMode::BareLatin => is_bare_domain_label_alnum(ch) || is_unicode_combining_mark(ch),
        LabelMode::SchemeUnicode => is_scheme_host_label_char(ch),
    }
}

const fn is_tag_or_mention_prefix(ch: char) -> bool {
    matches!(ch, '@' | '\u{FF20}' | '#' | '\u{FF03}' | '$')
}

const fn is_forbidden_scheme_prefix_char(ch: char) -> bool {
    is_ascii_alnum(ch) || is_tag_or_mention_prefix(ch)
}

fn is_continuation_char(ch: char) -> bool {
    ch == '_' || is_scheme_host_label_char(ch) || matches!(ch, '\u{0300}'..='\u{036F}')
}

fn has_preceding_continuation(
    chars: &[char],
    before_idx: usize,
    allow_dot_slash: bool,
    allow_dash: bool,
) -> bool {
    if before_idx == 0 {
        return false;
    }
    let prev = chars[before_idx - 1];
    is_continuation_char(prev)
        || (allow_dot_slash && (is_domain_dot(prev) || prev == '/'))
        || (allow_dash && prev == '-')
}

fn is_invalid_bare_preceding_boundary(chars: &[char], idx: usize) -> bool {
    if idx == 0 {
        return false;
    }
    let prev_idx = idx - 1;
    let prev = chars[prev_idx];
    if is_bare_domain_label_alnum(prev)
        || is_tag_or_mention_prefix(prev)
        || is_non_leading_mark(prev)
    {
        return true;
    }
    if prev == '_' {
        return has_preceding_continuation(chars, prev_idx, true, true);
    }
    if is_domain_dot(prev) || prev == '/' {
        return has_preceding_continuation(chars, prev_idx, false, true);
    }
    if prev == '-' {
        return has_preceding_continuation(chars, prev_idx, true, false);
    }
    false
}

const fn is_medial_connector(ch: char, allow_medial_underscore: bool) -> bool {
    ch == '-' || (allow_medial_underscore && ch == '_')
}

fn adapt_punycode_bias(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
    delta = if first_time { delta / 700 } else { delta / 2 };
    delta += delta / num_points;
    let mut k = 0u32;
    while delta > ((36 - 1) * 26) / 2 {
        delta /= 36 - 1;
        k += 36;
    }
    k + ((36 - 1 + 1) * delta) / (delta + 38)
}

mod operations;
mod setup;

pub(crate) use operations::detect_x_post_url_entity;
use setup::{
    LabelStep, can_follow_rfc3490_alt_dot, read_dns_label_end, step_domain_label_after_dot,
};

#[cfg(test)]
mod tests {
    use super::detect_x_post_url_entity;
    use crate::x_url_entity_tlds::IANA_ASCII_TLDS;

    #[test]
    fn ascii_tld_table_is_strictly_sorted_for_binary_search() {
        assert!(IANA_ASCII_TLDS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn detects_scheme_urls_bare_domains_cjk_boundaries_unicode_idns_and_rfc3490_dots() {
        let https_url = format!("{}erpc.global/en", "https://");
        let http_upper = format!("{}EXAMPLE.COM", "HTTP://");
        let https_jp_idn = format!("{}日本語.jp", "https://");
        let https_jp_underscore = format!("_{}日本語.jp_", "https://");
        let https_jp_kuten = format!("{}日本語.jp。次の文", "https://");
        let https_jp_desu = format!("{}日本語.jpです。よろしく", "https://");
        let https_sub_jp_idn = format!("{}sub.日本語.jp/index.html", "https://");
        let https_minna = format!("{}テスト.みんな", "https://");
        let https_minna_kuten = format!("{}例え.みんな。次の文", "https://");
        let https_cn = format!("{}例子.中国", "https://");
        let https_ru = format!("{}президент.рф", "https://");
        let korean_url = format!("{}한국.kr", "https://");
        let arabic_url = format!("{}موقع.السعودية", "https://");
        let vietnamese_url = format!("{}việt.vn", "https://");
        let https_vermoegen = format!("{}deutsche.vermögensberatungです。よろしく", "https://");
        let https_turkish = format!("İstanbul {}erpc.global", "https://");
        let https_bidi = format!("Check \u{202a}{}日本語.jp\u{202c}", "https://");
        let https_cafe = format!("café{}日本語.jp", "https://");
        let https_emoji = format!("{}i❤.ws and {}☕.ws", "https://", "https://");
        let https_underscore_sub = format!("{}my_sub.example.com", "https://");
        let ipv4_comma = format!("Check {}127.0.0.1, fast!", "http://");
        let ipv4_bang = format!("Check {}127.0.0.1!", "http://");
        let ipv4_dot = format!("Check {}127.0.0.1.", "http://");
        let slash_double = format!("{}example.com", "//");
        let https_no_colon = format!("https{}example.com", "//");

        for positive in [
            https_url.as_str(),
            http_upper.as_str(),
            "http://127.0.0.1:8080/health",
            ipv4_comma.as_str(),
            ipv4_bang.as_str(),
            ipv4_dot.as_str(),
            https_jp_idn.as_str(),
            https_jp_underscore.as_str(),
            https_jp_kuten.as_str(),
            https_jp_desu.as_str(),
            https_sub_jp_idn.as_str(),
            https_minna.as_str(),
            https_minna_kuten.as_str(),
            https_cn.as_str(),
            https_ru.as_str(),
            korean_url.as_str(),
            arabic_url.as_str(),
            vietnamese_url.as_str(),
            https_vermoegen.as_str(),
            "deutsche.vermögensberatungです and example.vermögensberater",
            https_turkish.as_str(),
            https_bidi.as_str(),
            "Check \u{202a}erpc.global\u{202c}",
            https_cafe.as_str(),
            https_emoji.as_str(),
            "İstanbul erpc.global and İzmir.com",
            "Bare extended Latin phở.vn and việt.vn",
            https_underscore_sub.as_str(),
            "Check erpc.global/rpc right now!",
            "New release at (validators.solutions) today",
            "Visit sub.domain.co.jp for details",
            "Fullwidth example．com link",
            "Ideographic erpc。global and erpc。global/en and example｡com/en",
            "参照先は erpc.global。slv.toml を編集してください",
            "参照先は erpc.global.次の文",
            "詳細はerpc.globalで今すぐ最新のソラナバリデータ構成を確認してください",
            "한국twitter.comテストexample2.comテスト",
            "Wait...example.com",
            "Wait...example.com/en",
            "-erpc.global",
            "--example.com",
            "_erpc.global_",
            "100%erpc.global",
            "rpc&erpc.global",
            slash_double.as_str(),
            https_no_colon.as_str(),
            "check /example.com",
            "example.com- best site",
            "example.com--",
            "Visit erpc.global.",
            "erpc.global。次の文",
            "Latin IDN münchen.de and café.fr and cafe\u{0301}.fr",
            "Punycode test.xn--q9jyb4c domain",
            "IDN ドメイン example.みんな 公開",
            "Docs at docs.rs/solana-sdk",
        ] {
            assert!(
                detect_x_post_url_entity(positive),
                "expected true for: {positive}"
            );
        }

        let bad_scheme_toml = format!("{}slv.toml", "https://");
        let bad_scheme_minna_toml = format!("{}sub.みんな.toml", "https://");
        let bad_scheme_minna_hyphen = format!("{}sub.みんな-1.toml", "https://");
        let bad_scheme_minna_underscore = format!("{}example.みんな_test", "https://");
        let bad_scheme_kuten_minna = format!("{}slv.tomlです。みんな！", "https://");
        let bad_scheme_sld_underscore = format!("{}foo_bar.com", "http://");
        let bad_scheme_lead_underscore = format!("{}_leading.example.com", "http://");
        let bad_scheme_trail_underscore = format!("{}trailing_.example.com", "http://");
        let bad_scheme_mixed_toml = format!("{}a.com日本語.toml", "https://");
        let bad_scheme_oversized_idn = format!(
            "{}亜哀挨愛曖悪握圧扱宛嵐安案暗以衣位囲医依委威為畏胃尉異移萎偉.jp",
            "https://"
        );
        let bad_ipv4_five = format!("{}127.0.0.1.2", "http://");
        let bad_ipv4_toml = format!("{}127.0.0.1.toml", "http://");
        for negative in [
            "Hello from @erpc_official and #Solana $SOL!",
            "Contact support@erpc.global or support@sub.example.com or john.ai@gmail.com or john.ai.smith@gmail.com",
            "Hashtag #erpc.global and cashtag $erpc.global and fullwidth ＠erpc.global ＃erpc.global",
            "Upgraded validator to v2.1.18 with 0.15ms jitter and $100.50 credit and 127.0.0.1",
            "Edited crates/erpc-ai/src/lib.rs and scripts/deploy.sh cleanly",
            "日本語/deploy.sh and フォルダ/lib.rs and __pycache__/init.py and a\u{0902}/deploy.sh",
            "Checked user_account.id and api_key.dev and Read ctx.user_account.id",
            "Config files: slv.toml, package.json, index.js, server.log, config.dev.toml, app.io.json",
            bad_scheme_toml.as_str(),
            bad_scheme_minna_toml.as_str(),
            bad_scheme_minna_hyphen.as_str(),
            bad_scheme_minna_underscore.as_str(),
            bad_scheme_kuten_minna.as_str(),
            bad_scheme_sld_underscore.as_str(),
            bad_scheme_lead_underscore.as_str(),
            bad_scheme_trail_underscore.as_str(),
            bad_scheme_mixed_toml.as_str(),
            bad_scheme_oversized_idn.as_str(),
            bad_ipv4_five.as_str(),
            bad_ipv4_toml.as_str(),
            "example.みんな-テスト and example.セール-2026 and example.みんな_test",
            "example.co-テスト and example.jp_テスト",
            "İİİİ dev.tsx and İİİ slv.toml",
            "Edited config.co-é.toml and datei.de-ü.txt and example.co-é",
            "Combining tails example.भारतीय and example.भारती and example.भारतं and example.dev\u{0301}",
            "Node.js 24 and Built with Next.js and console.log(Done.Thanks)",
            "こんにちは。今日もバリデータは安定稼働中です。",
            "今日は晴天．明日は雨",
            "お疲れ様でした。みんな！",
            "設定は slv.toml。みんな！",
            "sub.みんな.com and sub.みんな.toml and sub.みんな.co.jp and 日本語.example.com and support@日本語.example.com",
            "Just shipped our fastest Shreds relay yet.",
        ] {
            assert!(
                !detect_x_post_url_entity(negative),
                "expected false for: {negative}"
            );
        }
    }
}
