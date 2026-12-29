// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{BACKUP_REPOSITORY, RESTIC_PATH};

#[test]
fn needrestart_is_told_to_leave_every_worker_unit_alone() {
    let conf = super::needrestart_conf();
    // One Perl statement that adds to the hash needrestart.conf sets,
    // with a pattern every worker unit's name starts with. The worker
    // firewall's units start with it too (`erpc-worker-firewall.service`,
    // and the `erpc-worker-firewall-rollback` timer and service): each
    // runs a command and ends, so there is no process for needrestart
    // to restart. A backup's units do not start with it, and neither
    // does the WAF's: it holds no key, and may be restarted.
    let rule = conf
        .lines()
        .find(|l| !l.starts_with('#'))
        .expect("a statement");
    assert_eq!(rule, "$nrconf{override_rc}{qr(^erpc-worker-)} = 0;");
    assert!(super::unit_name("bot-prod").starts_with("erpc-worker-"));
    assert!(!super::backup_service_name("bot-prod").starts_with("erpc-worker-"));
    assert!(!super::backup_timer_name("bot-prod").starts_with("erpc-worker-"));
    assert!(!super::waf_unit_name("bot-prod").starts_with("erpc-worker-"));
    assert!(
        super::NEEDRESTART_CONF.starts_with("/etc/needrestart/conf.d/")
            && std::path::Path::new(super::NEEDRESTART_CONF)
                .extension()
                .is_some_and(|ext| ext == "conf"),
        "needrestart reads conf.d/*.conf only"
    );
}

#[test]
fn a_taken_port_is_read_back_from_its_refusal() {
    use super::{port_taken, taken_port};
    assert_eq!(taken_port(&port_taken(3000, None)), Some(3000));
    assert_eq!(
        taken_port(&port_taken(8080, Some("api-default"))),
        Some(8080)
    );
    assert!(port_taken(8080, Some("api-default")).contains("api-default"));
    for other in [
        "locked: no value for API_TOKEN",
        "port is taken",
        "port x is taken: y",
    ] {
        assert_eq!(taken_port(other), None, "{other}");
    }
}

#[test]
fn only_a_listener_makes_a_health_port_taken() {
    use super::{health_address, listened_on};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let url = format!("http://127.0.0.1:{port}/healthz");
    assert_eq!(health_address(&url).map(|a| a.port()), Some(port));
    assert_eq!(listened_on(&url), Some(port));
    drop(listener);
    assert_eq!(listened_on(&url), None, "nothing listens there now");
    // Only a loopback URL is a health URL, so nothing else is asked.
    let elsewhere = ["http:", "//192.0.2.1:80/"].concat();
    assert_eq!(health_address(&elsewhere), None);
    assert_eq!(listened_on("https://127.0.0.1:1/"), None);
}

#[test]
fn a_backup_credentials_file_holds_the_five_variables_only() {
    let good = format!(
        "RESTIC_REPOSITORY={BACKUP_REPOSITORY}\nRESTIC_REST_USERNAME=erpcsk_TESTONLY\n\
             RESTIC_REST_PASSWORD=abc-DEF_123\nRESTIC_PASSWORD=0123abcd\n\
             RESTIC_HOST=erpc-worker-bot-default-0a1b2c3d\n"
    );
    assert!(super::backup_env_ok("bot-default", &good));
    assert!(!super::backup_env_ok("bot-prod", &good));
    for bad in [
        good.replace("RESTIC_PASSWORD=0123abcd", "RESTIC_PASSWORD=a b"),
        good.replace("RESTIC_PASSWORD=0123abcd", "RESTIC_PASSWORD=$(id)"),
        good.replace("RESTIC_PASSWORD=0123abcd\n", ""),
        format!("{good}LD_PRELOAD=/tmp/x\n"),
        format!("{good}RESTIC_PASSWORD=again\n"),
        good.replace(
            BACKUP_REPOSITORY,
            &BACKUP_REPOSITORY.replace("user-api", "other"),
        ),
        good.replace("RESTIC_REST_PASSWORD=abc-DEF_123", "RESTIC_REST_PASSWORD="),
        good.replace('\n', "\r\n"),
        good.replace("-0a1b2c3d", "-0A1B2C3D"),
        good.replace("-0a1b2c3d", "-0a1b2c"),
        good.replace("-0a1b2c3d", ""),
        good.replace("RESTIC_HOST=erpc-worker-bot-default-0a1b2c3d\n", ""),
    ] {
        assert!(!super::backup_env_ok("bot-default", &bad), "{bad}");
    }
}

#[test]
fn the_backup_units_back_up_the_state_where_it_really_is() {
    let service = super::backup_service("bot-default");
    assert!(service.contains(&format!(
        "ExecStart={RESTIC_PATH} backup --host ${{RESTIC_HOST}} --tag erpc-worker \
             --tag bot-default /var/lib/private/erpc-worker-bot-default\n"
    )));
    assert!(service.contains("EnvironmentFile=/etc/erpc/backup/bot-default.env\n"));
    assert!(service.contains("IOSchedulingClass=idle\n"));
    let timer = super::backup_timer("bot-default", (3, 5));
    assert!(timer.contains("OnCalendar=*-*-* 03:05:00\n"));
    assert!(timer.contains("Persistent=true\n"));
    assert!(super::is_backup_host(
        "bot-default",
        &super::backup_host("bot-default", "0a1b2c3d")
    ));
    for bad in [
        "erpc-worker-bot-default",
        "erpc-worker-bot-0a1b2c3d",
        "erpc-worker-bot-default-0a1b2c3d-x",
    ] {
        assert!(!super::is_backup_host("bot-default", bad), "{bad}");
    }
    assert_eq!(super::time_of_day("03:05"), Some((3, 5)));
    for bad in ["3:05", "24:00", "03:60", "0305", "aa:bb", "03:05 "] {
        assert_eq!(super::time_of_day(bad), None, "{bad}");
    }
}

use std::io::{Read as _, Write as _};

use super::{Launch, Request, is_unit_id, probe, unit};

/// A deploy's setup waits for the status of the agent that runs, with
/// the `ctl` of the agent it has just installed: an older agent's
/// answer has to parse, or no deploy reaches the restart that replaces
/// it. These are the answers as an agent has sent them since the
/// first; a field added to [`super::Status`] or [`super::Reply`] must
/// leave them readable.
#[test]
fn an_older_agents_answer_stays_readable() {
    use super::Reply;
    let locked = r#"{"ok":true,"status":{"state":"locked","healthy":false,"wanted":true,"key_held":false,"secrets_held":[],"restarts":0}}"#;
    let reply: Reply = serde_json::from_str(locked).expect("an older agent, locked");
    let status = reply.status.expect("status");
    assert_eq!((status.state.as_str(), status.key_held), ("locked", false));
    assert_eq!(
        (status.release, status.pid, status.reason),
        (None, None, None)
    );
    let running = r#"{"ok":true,"status":{"state":"running","healthy":true,"wanted":true,"key_held":true,"secrets_held":["API_TOKEN"],"release":"20261029T121314Z-1a2b3c4d","pid":4242,"up_secs":90,"restarts":1,"last_exit":"exit status: 1"}}"#;
    let reply: Reply = serde_json::from_str(running).expect("an older agent, running");
    let status = reply.status.expect("status");
    assert!(status.healthy && status.key_held);
    assert_eq!(status.secrets_held, ["API_TOKEN"]);
    // A refusal carries no status.
    let refused: Reply =
        serde_json::from_str(r#"{"ok":false,"error":"locked"}"#).expect("a refusal");
    assert_eq!((refused.ok, refused.status), (false, None));
    // The other way round too: a newer agent's answer, with a field
    // this version does not know, is read by an older `ctl`.
    let newer = locked.replace(r#""restarts":0"#, r#""restarts":0,"since":"2026-11-11""#);
    assert!(serde_json::from_str::<Reply>(&newer).is_ok());
}

#[test]
fn a_unit_is_written_for_a_worker_id_only() {
    assert!(is_unit_id("pump-sniper-default"));
    assert!(!is_unit_id("../etc"));
    assert!(!is_unit_id("Bot"));
    let text = unit("bot-prod");
    assert!(
        text.contains("ExecStart=/usr/local/lib/erpc/erpc-worker-agent supervise --id bot-prod")
    );
    for line in [
        "DynamicUser=yes",
        "LimitCORE=0",
        "MemorySwapMax=0",
        "NoNewPrivileges=yes",
        "KillMode=control-group",
    ] {
        assert!(text.lines().any(|l| l == line), "missing {line}");
    }
}

#[test]
fn the_waf_is_a_unit_of_its_own_with_nothing_of_the_workers() {
    use super::{WAF_DIR, waf_config_path, waf_note_path, waf_stats_path, waf_unit, waf_unit_name};
    assert_eq!(waf_unit_name("bot-prod"), "erpc-waf-bot-prod.service");
    assert_eq!(
        waf_config_path("bot-prod"),
        "/etc/erpc/worker-waf/bot-prod.json"
    );
    assert!(waf_config_path("bot-prod").starts_with(WAF_DIR));
    assert_eq!(
        waf_note_path("bot-prod"),
        "/etc/erpc/worker-waf/bot-prod.applying"
    );
    assert_eq!(
        waf_stats_path("bot-prod"),
        "/run/erpc-waf-bot-prod/stats.json"
    );
    let text = waf_unit("bot-prod");
    for line in [
        "ExecStart=/usr/local/lib/erpc/erpc-worker-agent waf --config \
             /etc/erpc/worker-waf/bot-prod.json",
        "After=network-online.target erpc-worker-bot-prod.service",
        "Wants=network-online.target erpc-worker-bot-prod.service",
        "DynamicUser=yes",
        "RuntimeDirectory=erpc-waf-bot-prod",
        "RuntimeDirectoryMode=0755",
        "Restart=on-failure",
        "RestartPreventExitStatus=2",
        "TimeoutStopSec=20",
        "LimitNOFILE=4096",
        "LimitCORE=0",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "ProtectSystem=strict",
        "KillMode=control-group",
        // Its own, as the unit that faces the network: a ceiling on
        // its memory, the system calls of a service and no others, in
        // the machine's own architecture, and sockets of the three
        // families it uses.
        "MemoryMax=1G",
        "SystemCallFilter=@system-service",
        "SystemCallArchitectures=native",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    ] {
        assert!(text.lines().any(|l| l == line), "missing {line}");
        assert_eq!(text.matches(line).count(), 1, "{line} is there once");
    }
    // Every directive is in [Service], where systemd reads it.
    let service: Vec<&str> = text
        .lines()
        .skip_while(|l| *l != "[Service]")
        .take_while(|l| *l != "[Install]")
        .collect();
    for line in ["MemoryMax=1G", "SystemCallFilter=@system-service"] {
        assert!(service.contains(&line), "{line} is not in [Service]");
    }
    // The stats file is where the unit's runtime directory is.
    assert!(waf_stats_path("bot-prod").starts_with("/run/erpc-waf-bot-prod/"));
    // A worker called `waf-<x>` and the WAF of worker `<x>` are two
    // units and two runtime directories.
    assert_ne!(waf_unit_name("bot-prod"), super::unit_name("waf-bot-prod"));
    assert!(
        !waf_stats_path("bot-prod").starts_with(
            super::socket_path("waf-bot-prod")
                .parent()
                .expect("its directory")
                .to_str()
                .expect("a plain path")
        )
    );
    // Every confinement of the worker's unit is on this one too, but
    // for what it has no use for: locked memory and no swap are for a
    // key, and netlink for nothing the proxy does.
    let worker = unit("bot-prod");
    let hardening = worker.lines().skip_while(|l| *l != "LimitCORE=0");
    for line in hardening.take_while(|l| !l.is_empty()) {
        let dropped = line.starts_with("LimitMEMLOCK=")
            || line.starts_with("MemorySwapMax=")
            || line.starts_with("ReadOnlyPaths=");
        if line.starts_with("RestrictAddressFamilies=") {
            assert!(
                text.lines()
                    .any(|l| l == "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
            );
        } else {
            assert_eq!(text.lines().any(|l| l == line), !dropped, "{line}");
        }
    }
    // It has no state to keep, and nothing of the worker's to reach.
    for absent in ["StateDirectory", "supervise", "agent.sock", "/opt/erpc"] {
        assert!(!text.contains(absent), "{absent}");
    }
}

#[test]
fn the_firewall_drops_what_it_does_not_name() {
    use super::{Opening, firewall_table};
    use crate::net::Cidr;
    let mut openings = std::collections::BTreeMap::new();
    openings.insert(
        "bot-default".to_owned(),
        Opening {
            port: 3000,
            allow: vec![
                Cidr::parse("198.51.100.7").expect("v4"),
                Cidr::parse("203.0.113.0/24").expect("net"),
                Cidr::parse("2001:db8::1").expect("v6"),
            ],
            limit: None,
            udp: None,
        },
    );
    let table = firewall_table(22, &openings);
    for line in [
        "type filter hook input priority filter; policy drop;",
        "tcp dport 22 accept",
        "tcp dport 3000 ip saddr { 198.51.100.7/32, 203.0.113.0/24 } accept",
        "tcp dport 3000 ip6 saddr { 2001:db8::1/128 } accept",
    ] {
        assert!(
            table.lines().any(|l| l.trim() == line),
            "missing {line} in:\n{table}"
        );
    }
    // DHCP's two rules are the only UDP ones.
    assert_eq!(table.matches("udp dport").count(), 2, "{table}");
    assert!(!firewall_table(22, &std::collections::BTreeMap::new()).contains("3000"));
}

/// The table an opening without a limit makes: what it was before an
/// opening could have one, byte for byte.
const PLAIN_TABLE: &str = "\
table inet erpc_worker
delete table inet erpc_worker
table inet erpc_worker {
  chain input {
    type filter hook input priority filter; policy drop;
    iif \"lo\" accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto icmp accept
    meta l4proto ipv6-icmp accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    tcp dport 22 accept
    # worker api-prod
    tcp dport 8080 ip6 saddr { 2001:db8::/32 } accept
    # worker bot-default
    tcp dport 3000 ip saddr { 198.51.100.7/32, 203.0.113.0/24 } accept
    tcp dport 3000 ip6 saddr { 2001:db8::1/128 } accept
  }
}
";

/// The same two workers, the first now behind a WAF on 8080 with the
/// default limit on new connections.
const LIMITED_TABLE: &str = "\
table inet erpc_worker
delete table inet erpc_worker
table inet erpc_worker {
  set flood4_api_prod { type ipv4_addr; flags dynamic; timeout 1m; size 65536; }
  set flood6_api_prod { type ipv6_addr; flags dynamic; timeout 1m; size 65536; }
  chain input {
    type filter hook input priority filter; policy drop;
    iif \"lo\" accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto icmp accept
    meta l4proto ipv6-icmp accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    tcp dport 22 accept
    # worker api-prod
    tcp dport 8080 ct state new add @flood4_api_prod { ip saddr limit rate over 50/second burst 100 packets } drop
    tcp dport 8080 ct state new add @flood6_api_prod { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 50/second burst 100 packets } drop
    tcp dport 8080 ip6 saddr { 2001:db8::/32 } accept
    # worker bot-default
    tcp dport 3000 ip saddr { 198.51.100.7/32, 203.0.113.0/24 } accept
    tcp dport 3000 ip6 saddr { 2001:db8::1/128 } accept
  }
}
";

fn two_openings() -> std::collections::BTreeMap<String, super::Opening> {
    use super::Opening;
    use crate::net::Cidr;
    let mut openings = std::collections::BTreeMap::new();
    openings.insert(
        "api-prod".to_owned(),
        Opening {
            port: 8080,
            allow: vec![Cidr::parse("2001:db8::/32").expect("v6")],
            limit: None,
            udp: None,
        },
    );
    openings.insert(
        "bot-default".to_owned(),
        Opening {
            port: 3000,
            allow: vec![
                Cidr::parse("198.51.100.7").expect("v4"),
                Cidr::parse("203.0.113.0/24").expect("net"),
                Cidr::parse("2001:db8::1").expect("v6"),
            ],
            limit: None,
            udp: None,
        },
    );
    openings
}

#[test]
fn behind_a_waf_it_is_the_wafs_port_that_is_opened() {
    use super::{NewConnections, Opening};
    use crate::manifest::Manifest;
    let manifest = |waf: &str, allow: &str| {
        Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n{waf}\
                 [env.prod]\nhost = \"203.0.113.10\"\n\
                 [env.prod.firewall]\napp_allow = [{allow}]\n"
        ))
        .expect("valid")
    };
    let opening = |m: &Manifest| Opening::for_app(m, &m.env["prod"]);
    // The app's own port, and no limit, as before.
    let direct = opening(&manifest("", "\"198.51.100.0/24\"")).expect("an opening");
    assert_eq!((direct.port, direct.limit), (3000, None));
    // Behind a WAF: its port, never the app's, with the firewall's limit.
    let behind = manifest("[waf]\nport = 8080\n", "\"0.0.0.0/0\"");
    let waf = opening(&behind).expect("an opening");
    assert_eq!((waf.port, waf.limit), (8080, Some(NewConnections::DEFAULT)));
    assert_eq!(waf.allow, behind.env["prod"].firewall.app_allow);
    let unlimited = manifest("[waf]\nport = 8080\nnew_connections = false\n", "\"::/0\"");
    let waf = opening(&unlimited).expect("an opening");
    assert_eq!((waf.port, waf.limit), (8080, None));
    // Nobody listed: nothing is opened, WAF or not.
    assert_eq!(opening(&manifest("[waf]\nport = 8080\n", "")), None);
    assert_eq!(opening(&manifest("", "")), None);
}

#[test]
fn an_opening_without_a_limit_makes_the_table_it_always_made() {
    use super::{Opening, firewall_table};
    let openings = two_openings();
    assert_eq!(firewall_table(22, &openings), PLAIN_TABLE);
    // And is kept on the server as it always was: no `limit` key, so an
    // agent from before reads it.
    let kept = serde_json::to_string(&openings["api-prod"]).expect("json");
    assert_eq!(kept, r#"{"port":8080,"allow":["2001:db8::/32"]}"#);
    let read: Opening = serde_json::from_str(&kept).expect("read");
    assert_eq!(read.limit, None);
}

#[test]
fn a_limit_on_new_connections_comes_before_the_openings_accepts() {
    use super::{NewConnections, firewall_table};
    let mut openings = two_openings();
    openings.get_mut("api-prod").expect("there").limit = Some(NewConnections::DEFAULT);
    assert_eq!(
        NewConnections::DEFAULT,
        NewConnections {
            per_second: 50,
            burst: 100
        }
    );
    assert_eq!(firewall_table(22, &openings), LIMITED_TABLE);
    // The limit's own numbers, and only its worker's rules, change.
    openings.get_mut("api-prod").expect("there").limit = Some(NewConnections {
        per_second: 5,
        burst: 7,
    });
    let table = firewall_table(22, &openings);
    assert_eq!(
        table,
        LIMITED_TABLE.replace("50/second burst 100 packets", "5/second burst 7 packets")
    );
    let kept = serde_json::to_string(&openings["api-prod"]).expect("json");
    assert_eq!(
        kept,
        r#"{"port":8080,"allow":["2001:db8::/32"],"limit":{"per_second":5,"burst":7}}"#
    );
}

#[test]
fn a_limit_is_within_its_bounds_or_said_not_to_be() {
    use super::{MAX_NEW_CONNECTIONS_BURST, MAX_NEW_CONNECTIONS_PER_SECOND, NewConnections};
    let limit = |per_second, burst| NewConnections { per_second, burst };
    assert!(NewConnections::DEFAULT.problems().is_empty());
    assert!(limit(1, 1).problems().is_empty());
    assert!(
        limit(MAX_NEW_CONNECTIONS_PER_SECOND, MAX_NEW_CONNECTIONS_BURST)
            .problems()
            .is_empty()
    );
    assert_eq!(
        limit(0, 0).problems(),
        [
            "per_second is 0; it is 1 to 10000",
            "burst is 0; it is 1 to 100000"
        ]
    );
    assert_eq!(limit(10_001, 1).problems().len(), 1);
    assert_eq!(limit(1, 100_001).problems().len(), 1);
}

#[test]
fn a_set_is_named_after_its_worker_within_what_nftables_takes() {
    use super::opening::flood_sets;
    assert_eq!(
        flood_sets("bot-default"),
        (
            "flood4_bot_default".to_owned(),
            "flood6_bot_default".to_owned()
        )
    );
    // 24 characters is the longest id named as it is.
    let longest = "abcdefghij-klmnopqrst-12";
    assert_eq!(longest.len(), 24);
    assert_eq!(flood_sets(longest).0, "flood4_abcdefghij_klmnopqrst_12");
    // A longer one is its start and a hash of all of it, so two that
    // start alike differ, and neither is another worker's plain name.
    let (a, b) = (
        "pump-sniper-with-a-long-name-default",
        "pump-sniper-with-a-long-name-staging",
    );
    let (four, six) = flood_sets(a);
    assert_eq!(four, "flood4_pump_sniper_wi__0a31d5bd");
    assert_eq!(six, "flood6_pump_sniper_wi__0a31d5bd");
    assert_ne!(flood_sets(a), flood_sets(b));
    // The longest id there is, and every name in between.
    let id = format!("a{}", "-b".repeat(24));
    assert!(super::is_unit_id(&id) && id.len() == 49);
    for len in 1..=id.len() {
        let Some(id) = id.get(..len).filter(|id| super::is_unit_id(id)) else {
            continue;
        };
        for name in [flood_sets(id).0, flood_sets(id).1] {
            assert!(name.len() <= 31, "{name}");
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{name}"
            );
            assert_eq!(name.contains("__"), id.len() > 24, "{name}");
        }
    }
}

#[test]
fn everyone_is_let_in_by_family_without_a_set() {
    use super::{NewConnections, Opening, firewall_table};
    use crate::net::Cidr;
    let open_to = |allow: &[&str]| {
        let mut openings = std::collections::BTreeMap::new();
        openings.insert(
            "api-prod".to_owned(),
            Opening {
                port: 8080,
                allow: allow
                    .iter()
                    .map(|a| Cidr::parse_any(a).expect("cidr"))
                    .collect(),
                limit: Some(NewConnections::DEFAULT),
                udp: None,
            },
        );
        // What follows the limit's two rules: the opening's accepts.
        firewall_table(22, &openings)
            .lines()
            .skip_while(|l| !l.contains("add @flood6_api_prod {"))
            .skip(1)
            .take_while(|l| l.trim() != "}")
            .map(|l| l.trim().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        open_to(&["0.0.0.0/0", "::/0"]),
        [
            "tcp dport 8080 meta nfproto ipv4 accept",
            "tcp dport 8080 meta nfproto ipv6 accept"
        ]
    );
    // One family to everyone, the other to those it names; an address
    // beside "everyone" of its family adds nothing.
    assert_eq!(
        open_to(&["0.0.0.0/0", "198.51.100.7", "2001:db8::1"]),
        [
            "tcp dport 8080 meta nfproto ipv4 accept",
            "tcp dport 8080 ip6 saddr { 2001:db8::1/128 } accept"
        ]
    );
    assert_eq!(
        open_to(&["0.0.0.0/0"]),
        ["tcp dport 8080 meta nfproto ipv4 accept"]
    );
}

#[test]
fn a_udp_port_is_open_to_the_sources_named_or_to_any_ipv4_address_when_said() {
    use super::{Opening, UdpOpening, firewall_table};
    use crate::net::Cidr;
    use std::net::Ipv4Addr;
    let mut openings = std::collections::BTreeMap::new();
    // An app on loopback, with a UDP Forwarding line from two sources.
    openings.insert(
        "bot-default".to_owned(),
        Opening {
            port: 0,
            allow: Vec::new(),
            limit: None,
            udp: Some(UdpOpening {
                port: 10001,
                allow: vec![
                    Ipv4Addr::new(198, 51, 100, 20),
                    Ipv4Addr::new(198, 51, 100, 21),
                ],
                any_source: false,
            }),
        },
    );
    // An app with its own port, and a line whose port the operator
    // opened to any address.
    openings.insert(
        "other-prod".to_owned(),
        Opening {
            port: 3000,
            allow: vec![Cidr::parse("203.0.113.0/24").expect("net")],
            limit: None,
            udp: Some(UdpOpening {
                port: 10002,
                allow: Vec::new(),
                any_source: true,
            }),
        },
    );
    // A UDP opening that names no sender and does not say any: kept by
    // mistake, it opens nothing.
    openings.insert(
        "third-prod".to_owned(),
        Opening {
            port: 3001,
            allow: vec![Cidr::parse("203.0.113.9").expect("ip")],
            limit: None,
            udp: Some(UdpOpening {
                port: 10003,
                allow: Vec::new(),
                any_source: false,
            }),
        },
    );
    let table = firewall_table(22, &openings);
    for line in [
        "udp dport 10001 ip saddr { 198.51.100.20, 198.51.100.21 } accept",
        "tcp dport 3000 ip saddr { 203.0.113.0/24 } accept",
        "meta nfproto ipv4 udp dport 10002 accept",
        "tcp dport 3001 ip saddr { 203.0.113.9/32 } accept",
    ] {
        assert!(
            table.lines().any(|l| l.trim() == line),
            "missing {line} in:\n{table}"
        );
    }
    assert!(
        !table.contains("tcp dport 0"),
        "no TCP port is open:\n{table}"
    );
    // No UDP rule lets in IPv6, or any address without saying IPv4.
    for line in table.lines().filter(|l| l.contains("udp dport 1000")) {
        assert!(
            line.contains("ip saddr {") || line.contains("meta nfproto ipv4"),
            "{line}"
        );
        assert!(!line.contains("ip6"), "{line}");
    }
    assert!(!table.contains("10003"), "{table}");
}

#[test]
fn an_opening_kept_before_udp_lines_still_reads_and_writes_the_same() {
    use super::{Opening, UdpOpening};
    let kept = r#"{"port":3000,"allow":["198.51.100.7/32"]}"#;
    let opening: Opening = serde_json::from_str(kept).expect("kept on a server");
    assert_eq!(opening.udp, None);
    assert_eq!(serde_json::to_string(&opening).expect("json"), kept);
    let with_udp = Opening {
        udp: Some(UdpOpening {
            port: 10001,
            allow: vec![std::net::Ipv4Addr::new(198, 51, 100, 20)],
            any_source: false,
        }),
        ..opening
    };
    let text = serde_json::to_string(&with_udp).expect("json");
    assert!(
        text.contains(r#""udp":{"port":10001,"allow":["198.51.100.20"]}"#),
        "{text}"
    );
    assert_eq!(
        serde_json::from_str::<Opening>(&text).expect("reparse"),
        with_udp
    );
    assert!(serde_json::from_str::<Opening>(&text.replace("\"udp\"", "\"quic\"")).is_err());
    // A sender is one IPv4 address: no network, and no IPv6.
    for not_ipv4 in ["198.51.100.0/24", "2001:db8::1", "sender.example"] {
        let text = text.replace("198.51.100.20", not_ipv4);
        assert!(
            serde_json::from_str::<Opening>(&text).is_err(),
            "{not_ipv4}"
        );
    }
    // Any address is said, never implied by an empty list.
    let any: UdpOpening =
        serde_json::from_str(r#"{"port":10001,"allow":[],"any_source":true}"#).expect("any");
    assert!(any.names_senders());
    let nobody: UdpOpening = serde_json::from_str(r#"{"port":10001,"allow":[]}"#).expect("none");
    assert!(!nobody.any_source && !nobody.names_senders());
    let both: UdpOpening =
        serde_json::from_str(r#"{"port":10001,"allow":["198.51.100.20"],"any_source":true}"#)
            .expect("both");
    assert!(!both.names_senders());
}

#[test]
fn a_launch_file_of_another_format_is_refused() {
    let text = r#"{"format":1,"bin":"bot","health":{"timeout_secs":30},"keep_releases":5}"#;
    assert_eq!(Launch::parse(text).expect("valid").bin, "bot");
    assert!(Launch::parse(&text.replace("\"format\":1", "\"format\":2")).is_err());
    assert!(Launch::parse(&text.replace("\"bin\"", "\"binary\"")).is_err());
}

#[test]
fn requests_are_one_object_each_and_unknown_ones_are_refused() {
    let r: Request =
        serde_json::from_str(r#"{"op":"unlock","secrets":{"A":"b"},"key":[1,2]}"#).expect("unlock");
    assert!(
        matches!(r, Request::Unlock { ref secrets, ref key } if secrets.len() == 1 && key.as_ref().is_some_and(|k| k.len() == 2))
    );
    let patch: Request = serde_json::from_str(
        r#"{"op":"patch-secrets","set":{"ERPC_API_KEY":"k1"},"unset":["ERPC_AI_TOKEN"]}"#,
    )
    .expect("patch-secrets");
    assert!(
        matches!(patch, Request::PatchSecrets { ref set, ref unset, ref key } if set.len() == 1 && unset == &["ERPC_AI_TOKEN"] && key.is_none())
    );
    let patch_with_key: Request =
        serde_json::from_str(r#"{"op":"patch-secrets","set":{},"unset":[],"key":[9,8,7]}"#)
            .expect("patch-secrets with key");
    assert!(
        matches!(patch_with_key, Request::PatchSecrets { ref key, .. } if key.as_ref().is_some_and(|k| k.as_slice() == [9, 8, 7]))
    );
    assert_eq!(super::base58_pubkey(&[0_u8; 32]), "1".repeat(32));
    assert_eq!(
        super::base58_pubkey(&[1_u8; 32]),
        "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi"
    );
    assert!(serde_json::from_str::<Request>(r#"{"op":"status"}"#).is_ok());
    assert!(serde_json::from_str::<Request>(r#"{"op":"dump-key"}"#).is_err());
    assert!(serde_json::from_str::<Request>(r#"{"op":"status","x":1}"#).is_err());
}

#[test]
fn launch_includes_access_secret_names_sorted_and_deduped() {
    use crate::manifest::{Manifest, ResolvedAccess};
    let m = Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n\
             [secrets]\nCUSTOM_SECRET = \"keystore:erpc-worker/bot.CUSTOM_SECRET\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = 100000\nrpc = true\n\
             [env.prod]\naccount = true\n",
    )
    .expect("manifest");
    let env = m.env("prod").expect("prod");
    let launch = Launch::for_app(&m, env).expect("launch");
    assert_eq!(
        launch.secrets,
        vec![
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
            "CUSTOM_SECRET",
            "ERPC_AI_TOKEN",
            "ERPC_API_KEY",
            "SOLANA_RPC_ENDPOINT",
        ]
    );
    let rpc_only = ResolvedAccess {
        ai: false,
        ai_monthly_cap_tokens: None,
        rpc: true,
    };
    let overridden = Launch::for_app_with_access(&m, env, Some(&rpc_only)).expect("launch");
    assert_eq!(
        overridden.secrets,
        vec!["CUSTOM_SECRET", "ERPC_API_KEY", "SOLANA_RPC_ENDPOINT"]
    );
    let no_access = Launch::for_app_with_access(&m, env, None).expect("launch");
    assert_eq!(no_access.secrets, vec!["CUSTOM_SECRET"]);

    // When `[vars]` overrides ANTHROPIC_BASE_URL or SOLANA_RPC_ENDPOINT,
    // `Launch.vars` holds the override and `Launch.secrets` omits it.
    let rpc_override = ["https", "custom-rpc.example.net"].join("://");
    let ai_override = ["https", "custom-ai.example.net"].join("://");
    let m_vars = Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n\
             [vars]\nANTHROPIC_BASE_URL = \"{ai_override}\"\nSOLANA_RPC_ENDPOINT = \"{rpc_override}\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = 100000\nrpc = true\n\
             [env.prod]\naccount = true\n"
        ))
        .expect("manifest with vars overrides");
    let launch_vars = Launch::for_app(&m_vars, m_vars.env("prod").expect("prod")).expect("ok");
    assert_eq!(
        launch_vars.secrets,
        vec!["ANTHROPIC_AUTH_TOKEN", "ERPC_AI_TOKEN", "ERPC_API_KEY"]
    );
    assert_eq!(
        launch_vars
            .vars
            .get("SOLANA_RPC_ENDPOINT")
            .map(String::as_str),
        Some(rpc_override.as_str())
    );
}

#[test]
fn a_loopback_health_url_is_probed_and_another_is_not() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        for answer in ["HTTP/1.1 200 OK\r\n\r\nok", "HTTP/1.1 503 Busy\r\n\r\n"] {
            let (mut s, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 256];
            let _ = s.read(&mut buf);
            let _ = s.write_all(answer.as_bytes());
        }
    });
    let url = format!("http://127.0.0.1:{port}/healthz");
    assert!(probe(&url));
    assert!(!probe(&url));
    server.join().expect("server");
    assert!(!probe("http://127.0.0.1:1/healthz"));
    assert!(!probe("https://127.0.0.1:1/"));
}
