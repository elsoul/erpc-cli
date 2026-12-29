// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Ban, Blocked, MAX_STATS_BYTES, Rate, WAF_FORMAT, WafConfig, WafStats, is_timestamp,
    path_pattern,
};

/// The example in the contract, as erpc writes it.
const EXAMPLE: &str = r#"{
      "format": 1,
      "listen": "0.0.0.0:8080",
      "upstream": "127.0.0.1:3000",
      "methods": ["GET", "POST", "PUT", "DELETE"],
      "allow_paths": ["/api/*", "/healthz"],
      "deny_paths": ["/api/admin/*"],
      "max_body_bytes": 1048576,
      "max_header_bytes": 16384,
      "rate": { "per_second": 50, "burst": 100 },
      "max_connections_per_address": 32,
      "ban": { "after": 100, "window_secs": 60, "for_secs": 600 },
      "block_probes": true,
      "header_timeout_secs": 10,
      "body_timeout_secs": 30,
      "upstream_timeout_secs": 30,
      "stats_path": "/run/erpc-waf-bot-prod/stats.json"
    }"#;

#[test]
fn the_example_is_accepted_and_is_the_default_plus_its_paths() {
    let config = WafConfig::parse(EXAMPLE).expect("the example");
    assert_eq!(config.listen.port(), 8080);
    assert!(config.upstream.ip().is_loopback());
    let mut default = WafConfig::default_for(
        "bot-prod",
        "0.0.0.0:8080".parse().expect("listen"),
        "127.0.0.1:3000".parse().expect("upstream"),
    );
    default.validate().expect("the default is valid");
    assert!(default.allow_paths.is_empty() && default.deny_paths.is_empty());
    assert_eq!(
        default.rate,
        Some(Rate {
            per_second: 50,
            burst: 100
        })
    );
    assert_eq!(
        default.ban,
        Some(Ban {
            after: 100,
            window_secs: 60,
            for_secs: 600
        })
    );
    default.allow_paths = vec!["/api/*".to_owned(), "/healthz".to_owned()];
    default.deny_paths = vec!["/api/admin/*".to_owned()];
    assert_eq!(default, config);
    // What erpc writes is what the proxy reads.
    let written = serde_json::to_string_pretty(&config).expect("json");
    assert_eq!(WafConfig::parse(&written).expect("reparse"), config);
}

#[test]
fn the_protections_that_may_be_left_out_are_off_when_they_are() {
    let without = EXAMPLE
        .replace(r#""rate": { "per_second": 50, "burst": 100 },"#, "")
        .replace(r#""max_connections_per_address": 32,"#, "")
        .replace(
            r#""ban": { "after": 100, "window_secs": 60, "for_secs": 600 },"#,
            "",
        );
    let config = WafConfig::parse(&without).expect("without the optional ones");
    assert_eq!(config.rate, None);
    assert_eq!(config.ban, None);
    assert_eq!(config.max_connections_per_address, None);
    let written = serde_json::to_string(&config).expect("json");
    assert!(!written.contains("rate") && !written.contains("ban"));
    // A config written before `body_timeout_secs` reads with its
    // default, and is written out with the key.
    let before = EXAMPLE.replace(r#""body_timeout_secs": 30,"#, "");
    assert_ne!(before, EXAMPLE);
    let read = WafConfig::parse(&before).expect("a config from before");
    assert_eq!(read, WafConfig::parse(EXAMPLE).expect("the example"));
    assert_eq!(read.body_timeout_secs, 30);
    assert!(
        serde_json::to_string(&read)
            .expect("json")
            .contains("\"body_timeout_secs\":30")
    );
    // Every other field is required: none has a default to hide behind.
    for field in [
        "format",
        "listen",
        "upstream",
        "methods",
        "allow_paths",
        "deny_paths",
        "max_body_bytes",
        "max_header_bytes",
        "block_probes",
        "header_timeout_secs",
        "upstream_timeout_secs",
        "stats_path",
    ] {
        let renamed = EXAMPLE.replace(&format!("\"{field}\""), "\"other\"");
        assert_ne!(renamed, EXAMPLE, "{field}");
        let refused = WafConfig::parse(&renamed).expect_err(field);
        assert!(refused.contains("not valid"), "{field}: {refused}");
    }
}

/// The example with one field's value replaced.
fn with(field: &str, was: &str, now: &str) -> Result<WafConfig, String> {
    let from = format!("\"{field}\": {was}");
    assert!(EXAMPLE.contains(&from), "the example has no {from}");
    WafConfig::parse(&EXAMPLE.replace(&from, &format!("\"{field}\": {now}")))
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table of fields")]
fn each_bad_field_is_refused() {
    for (field, was, now, says) in [
        ("format", "1", "2", "format 2"),
        ("listen", "\"0.0.0.0:8080\"", "\"0.0.0.0:80\"", "below 1024"),
        ("listen", "\"0.0.0.0:8080\"", "\"0.0.0.0\"", "not valid"),
        (
            "listen",
            "\"0.0.0.0:8080\"",
            "\"localhost:8080\"",
            "not valid",
        ),
        ("listen", "\"0.0.0.0:8080\"", "\"0.0.0.0:3000\"", "itself"),
        ("listen", "\"0.0.0.0:8080\"", "\"127.0.0.1:3000\"", "itself"),
        (
            "upstream",
            "\"127.0.0.1:3000\"",
            "\"198.51.100.7:3000\"",
            "loopback",
        ),
        (
            "upstream",
            "\"127.0.0.1:3000\"",
            "\"0.0.0.0:3000\"",
            "loopback",
        ),
        (
            "upstream",
            "\"127.0.0.1:3000\"",
            "\"[::ffff:127.0.0.1]:3000\"",
            "loopback",
        ),
        ("upstream", "\"127.0.0.1:3000\"", "\"127.0.0.1:0\"", "port"),
        (
            "upstream",
            "\"127.0.0.1:3000\"",
            "\"127.0.0.1\"",
            "not valid",
        ),
        ("max_body_bytes", "1048576", "67108865", "max_body_bytes"),
        ("max_body_bytes", "1048576", "-1", "not valid"),
        ("max_header_bytes", "16384", "1023", "max_header_bytes"),
        ("max_header_bytes", "16384", "65537", "max_header_bytes"),
        (
            "rate",
            "{ \"per_second\": 50, \"burst\": 100 }",
            "{ \"per_second\": 0, \"burst\": 40 }",
            "rate.per_second",
        ),
        (
            "rate",
            "{ \"per_second\": 50, \"burst\": 100 }",
            "{ \"per_second\": 10001, \"burst\": 20000 }",
            "rate.per_second",
        ),
        (
            "rate",
            "{ \"per_second\": 50, \"burst\": 100 }",
            "{ \"per_second\": 20, \"burst\": 19 }",
            "rate.burst",
        ),
        (
            "rate",
            "{ \"per_second\": 50, \"burst\": 100 }",
            "{ \"per_second\": 20, \"burst\": 100001 }",
            "rate.burst",
        ),
        (
            "rate",
            "{ \"per_second\": 50, \"burst\": 100 }",
            "{ \"per_second\": 20 }",
            "not valid",
        ),
        (
            "max_connections_per_address",
            "32",
            "0",
            "max_connections_per_address",
        ),
        (
            "max_connections_per_address",
            "32",
            "1025",
            "max_connections_per_address",
        ),
        (
            "ban",
            "{ \"after\": 100, \"window_secs\": 60, \"for_secs\": 600 }",
            "{ \"after\": 0, \"window_secs\": 60, \"for_secs\": 600 }",
            "ban.after",
        ),
        (
            "ban",
            "{ \"after\": 100, \"window_secs\": 60, \"for_secs\": 600 }",
            "{ \"after\": 1001, \"window_secs\": 60, \"for_secs\": 600 }",
            "ban.after",
        ),
        (
            "ban",
            "{ \"after\": 100, \"window_secs\": 60, \"for_secs\": 600 }",
            "{ \"after\": 20, \"window_secs\": 0, \"for_secs\": 600 }",
            "ban.window_secs",
        ),
        (
            "ban",
            "{ \"after\": 100, \"window_secs\": 60, \"for_secs\": 600 }",
            "{ \"after\": 20, \"window_secs\": 86401, \"for_secs\": 600 }",
            "ban.window_secs",
        ),
        (
            "ban",
            "{ \"after\": 100, \"window_secs\": 60, \"for_secs\": 600 }",
            "{ \"after\": 20, \"window_secs\": 60, \"for_secs\": 0 }",
            "ban.for_secs",
        ),
        (
            "ban",
            "{ \"after\": 100, \"window_secs\": 60, \"for_secs\": 600 }",
            "{ \"after\": 20, \"window_secs\": 60, \"for_secs\": 2592001 }",
            "ban.for_secs",
        ),
        ("block_probes", "true", "\"yes\"", "not valid"),
        ("header_timeout_secs", "10", "0", "header_timeout_secs"),
        ("header_timeout_secs", "10", "121", "header_timeout_secs"),
        ("body_timeout_secs", "30", "0", "body_timeout_secs"),
        ("body_timeout_secs", "30", "601", "body_timeout_secs"),
        ("upstream_timeout_secs", "30", "0", "upstream_timeout_secs"),
        (
            "upstream_timeout_secs",
            "30",
            "601",
            "upstream_timeout_secs",
        ),
        (
            "stats_path",
            "\"/run/erpc-waf-bot-prod/stats.json\"",
            "\"stats.json\"",
            "stats_path",
        ),
        (
            "stats_path",
            "\"/run/erpc-waf-bot-prod/stats.json\"",
            "\"/run/erpc-waf-bot-prod/\"",
            "stats_path",
        ),
        (
            "stats_path",
            "\"/run/erpc-waf-bot-prod/stats.json\"",
            "\"/run/../etc/stats.json\"",
            "stats_path",
        ),
    ] {
        let refused = with(field, was, now).expect_err(now);
        assert!(refused.contains(says), "{field} = {now}: {refused}");
    }
    // The bounds themselves are inside.
    for (field, was, now) in [
        ("listen", "\"0.0.0.0:8080\"", "\"[::]:1024\""),
        ("listen", "\"0.0.0.0:8080\"", "\"198.51.100.7:3000\""),
        ("upstream", "\"127.0.0.1:3000\"", "\"[::1]:3000\""),
        ("upstream", "\"127.0.0.1:3000\"", "\"127.8.9.10:3000\""),
        ("max_body_bytes", "1048576", "0"),
        ("max_body_bytes", "1048576", "67108864"),
        ("max_header_bytes", "16384", "1024"),
        ("max_header_bytes", "16384", "65536"),
        ("header_timeout_secs", "10", "120"),
        ("body_timeout_secs", "30", "1"),
        ("body_timeout_secs", "30", "600"),
        ("upstream_timeout_secs", "30", "600"),
        ("max_connections_per_address", "32", "1024"),
    ] {
        with(field, was, now).unwrap_or_else(|e| panic!("{field} = {now}: {e}"));
    }
    // And a field the proxy does not know is not ignored.
    let unknown = EXAMPLE.replace("\"block_probes\"", "\"tls\": true, \"block_probes\"");
    assert!(WafConfig::parse(&unknown).is_err());
}

#[test]
fn every_problem_is_listed_and_the_first_is_what_validate_says() {
    let mut config = WafConfig::parse(EXAMPLE).expect("the example");
    assert!(config.problems().is_empty());
    assert!(config.rule_problems().is_empty());
    config.listen = "0.0.0.0:80".parse().expect("listen");
    config.methods = vec!["get".to_owned(), "POST".to_owned(), "POST".to_owned()];
    config.deny_paths = vec!["admin".to_owned()];
    config.max_header_bytes = 10;
    config.rate = Some(Rate {
        per_second: 0,
        burst: 0,
    });
    config.ban = Some(Ban {
        after: 0,
        window_secs: 0,
        for_secs: 0,
    });
    let problems = config.problems();
    let starts: Vec<&str> = problems
        .iter()
        .map(|p| p.split([' ', ':']).next().unwrap_or_default())
        .collect();
    assert_eq!(
        starts,
        [
            "listen",
            "methods",
            "methods",
            "deny_paths",
            "max_header_bytes",
            "rate.per_second",
            "ban.after",
            "ban.window_secs",
            "ban.for_secs"
        ],
        "{problems:#?}"
    );
    assert_eq!(config.validate().as_ref(), Err(&problems[0]));
    // The rules alone leave out what it listens on and forwards to.
    assert_eq!(config.rule_problems(), problems[1..]);
}

#[test]
fn a_ban_takes_more_blocked_requests_than_a_burst_lets_through() {
    let default = WafConfig::default_for(
        "bot-prod",
        "0.0.0.0:8080".parse().expect("listen"),
        "127.0.0.1:3000".parse().expect("upstream"),
    );
    let (rate, ban) = (default.rate.expect("rate"), default.ban.expect("ban"));
    assert_eq!((rate.per_second, rate.burst), (50, 100));
    assert_eq!((ban.after, ban.window_secs, ban.for_secs), (100, 60, 600));
    // Each request over the rate is a blocked request: it takes a
    // burst's worth of those, on top of the burst, to be banned.
    assert!(ban.after >= rate.burst);
}

#[test]
fn methods_are_upper_case_letters_listed_once() {
    let methods = "[\"GET\", \"POST\", \"PUT\", \"DELETE\"]";
    for good in ["[\"GET\"]", "[\"GET\", \"HEAD\", \"OPTIONS\", \"PATCH\"]"] {
        with("methods", methods, good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for bad in [
        "[]",
        "[\"get\"]",
        "[\"GET \"]",
        "[\"G-T\"]",
        "[\"\"]",
        "[\"GET\", \"GET\"]",
        "[\"CONNECT\"]",
        "[\"ABCDEFGHIJKLMNOPQ\"]",
        "[\"A\",\"B\",\"C\",\"D\",\"E\",\"F\",\"G\",\"H\",\"I\",\"J\",\"K\",\"L\",\"M\",\"N\",\"O\",\"P\",\"Q\"]",
    ] {
        let refused = with("methods", methods, bad).expect_err(bad);
        assert!(refused.contains("methods"), "{bad}: {refused}");
    }
}

#[test]
fn a_path_pattern_starts_with_a_slash_and_only_ends_in_a_star() {
    for good in [
        "/",
        "/*",
        "/healthz",
        "/api/*",
        "/api*",
        "/api/v1/",
        "/a.b/c-d_e",
        "/caf\u{e9}",
    ] {
        assert_eq!(path_pattern(good), Ok(()), "{good}");
    }
    for bad in [
        "",
        "api",
        "*",
        "/api/*/x",
        "/**",
        "/a*b",
        "/api/%61dmin",
        "/api?x=1",
        "/api#x",
        "/a b",
        "/a\\b",
        "/a\tb",
        "/a\0b",
        "/a\u{7f}b",
        "/a\u{85}b",
        "/a\u{9b}2J",
        "/a\u{202e}b",
        "/a\u{200f}",
        "/a\u{2066}b/*",
        "//",
        "/a//b",
        "//a",
        "/a/./b",
        "/a/..",
        "/../a",
        "/a/../*",
    ] {
        assert!(path_pattern(bad).is_err(), "{bad:?}");
    }
    assert!(path_pattern(&format!("/{}", "a".repeat(1024))).is_err());
    let refused =
        with("deny_paths", "[\"/api/admin/*\"]", "[\"/api/*/admin\"]").expect_err("a star inside");
    assert!(
        refused.contains("deny_paths") && refused.contains("/api/*/admin"),
        "{refused}"
    );
    let many: Vec<String> = (0..257).map(|i| format!("\"/p{i}\"")).collect();
    let refused = with(
        "allow_paths",
        "[\"/api/*\", \"/healthz\"]",
        &format!("[{}]", many.join(",")),
    )
    .expect_err("too many");
    assert!(refused.contains("allow_paths"), "{refused}");
}

#[test]
fn stats_read_back_and_another_format_is_refused() {
    let text = r#"{"format":1,"since":"2026-11-11T09:00:00Z","requests":12,"forwarded":7,
            "blocked":{"method":1,"path":0,"denied":1,"not_allowed":0,"probe":2,"rate":0,
            "body":0,"malformed":1,"banned":3,"connections":0},"banned_now":1,
            "upstream_errors":0}"#;
    let stats = WafStats::parse(text).expect("stats");
    assert_eq!(stats.format, WAF_FORMAT);
    assert_eq!((stats.requests, stats.forwarded), (12, 7));
    assert_eq!((stats.blocked.probe, stats.blocked.banned), (2, 3));
    // Written before `upgrade` and `body_timeout` were counted.
    assert_eq!((stats.blocked.upgrade, stats.blocked.body_timeout), (0, 0));
    let written = serde_json::to_string(&stats).expect("json");
    assert_eq!(WafStats::parse(&written).expect("reparse"), stats);
    // A newer proxy's extra count does not make the file unreadable.
    let newer = text.replace("\"banned_now\"", "\"later\":5,\"banned_now\"");
    assert_eq!(WafStats::parse(&newer).expect("newer"), stats);
    assert!(WafStats::parse(&text.replace("\"format\":1", "\"format\":2")).is_err());
    assert!(WafStats::parse("{}").is_err());
}

#[test]
fn a_since_is_a_time_and_nothing_else() {
    for good in [
        "2026-11-11T09:00:00Z",
        "1970-01-01T00:00:00Z",
        "2026-12-31T23:59:60Z",
        "2026-11-11T09:00:00.5Z",
        "2026-11-11T09:00:00.123456789Z",
        "2026-11-11T18:00:00+09:00",
        "2026-11-11T04:00:00.25-05:00",
    ] {
        assert!(is_timestamp(good), "{good}");
    }
    for bad in [
        "",
        "now",
        "2026-11-11",
        "2026-11-11 09:00:00Z",
        "2026-11-11T09:00:00",
        "2026-11-11T09:00:00z",
        "2026-13-11T09:00:00Z",
        "2026-11-32T09:00:00Z",
        "2026-00-11T09:00:00Z",
        "2026-11-11T24:00:00Z",
        "2026-11-11T09:60:00Z",
        "2026-11-11T09:00:61Z",
        "2026-11-11T09:00:00.Z",
        "2026-11-11T09:00:00.1234567890Z",
        "2026-11-11T09:00:00+0900",
        "2026-11-11T09:00:00+24:00",
        "2026-11-11T09:00:00+09:60",
        // An offset is hours, a colon and minutes, and the colon is
        // nothing else.
        "2026-11-11T18:00:00+09 00",
        "2026-11-11T18:00:00+09-00",
        "2026-11-11T18:00:00+09000",
        "2026-11-11T18:00:00+09\u{1b}00",
        "2026-11-11T04:00:00.25-05\n00",
        // Nothing follows an offset, as nothing follows `Z`.
        "2026-11-11T18:00:00+09:00 ",
        "2026-11-11T18:00:00+09:00Z",
        "2026-11-11T18:00:00+09:00:00",
        "2026-11-11T18:00:00+09:00\n",
        "2026-11-11T18:00:00+09:00\u{1b}[2J",
        "2026-11-11T04:00:00.25-05:00\u{1b}]0;owned\u{7}",
        "2026-11-11T09:00:00Z ",
        " 2026-11-11T09:00:00Z",
        "2026-11-11T09:00:00Z\n",
        "2026-11-11T09:00:00Z\u{1b}[2J",
        "\u{1b}]0;owned\u{7}\u{1b}[2J",
        "２０２６-11-11T09:00:00Z",
        "+026-11-11T09:00:00Z",
    ] {
        assert!(!is_timestamp(bad), "{bad:?}");
    }
    // Stats whose `since` is anything else do not read, and why they
    // do not says nothing of what was there.
    let stats = |since: &str| {
        serde_json::to_string(&WafStats {
            format: WAF_FORMAT,
            since: since.to_owned(),
            ..WafStats::default()
        })
        .expect("json")
    };
    assert!(WafStats::parse(&stats("2026-11-11T09:00:00Z")).is_ok());
    let refused = WafStats::parse(&stats("\u{1b}]0;owned\u{7}")).expect_err("not a time");
    assert_eq!(
        refused,
        "the WAF stats are not valid: `since` is not a time"
    );
}

#[test]
fn the_largest_stats_the_proxy_can_write_are_well_under_what_is_read() {
    let most = u64::MAX;
    let largest = WafStats {
        format: u32::MAX,
        since: "2026-11-11T09:00:00.123456789+09:00".to_owned(),
        requests: most,
        forwarded: most,
        blocked: Blocked {
            method: most,
            path: most,
            denied: most,
            not_allowed: most,
            probe: most,
            rate: most,
            body: most,
            malformed: most,
            banned: most,
            connections: most,
            upgrade: most,
            body_timeout: most,
        },
        banned_now: most,
        upstream_errors: most,
    };
    let written = serde_json::to_string_pretty(&largest).expect("json");
    let size = u64::try_from(written.len()).expect("small");
    assert!(size * 5 < MAX_STATS_BYTES, "{size} bytes");
}
