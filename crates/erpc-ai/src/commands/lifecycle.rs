// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::positionals;

/// `curl -q` of an echo service's address, and nothing more: no path, no
/// other host, no option that writes or follows. `-q`, first, keeps
/// `~/.curlrc` from adding anything to the request.
pub(super) fn curl(args: &[&str]) -> bool {
    const FLAGS: &[&str] = &[
        "-4",
        "-6",
        "-s",
        "-S",
        "-f",
        "-sS",
        "-fsS",
        "-sSf",
        "--silent",
        "--show-error",
        "--fail",
        "--ipv4",
        "--ipv6",
    ];
    let ["-q", rest @ ..] = args else {
        return false;
    };
    let urls: Vec<&&str> = rest.iter().filter(|a| !FLAGS.contains(a)).collect();
    let [url] = urls.as_slice() else {
        return false;
    };
    let host = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    erpc_core::endpoints::ADDRESS_ECHO_HOSTS.contains(&host.strip_suffix('/').unwrap_or(host))
}

/// `ip` showing addresses, routes, links, neighbours or rules. Its verbs
/// match on any prefix (`a` is `add`), so only these exact ones count.
pub(super) fn ip(args: &[&str]) -> bool {
    const FLAGS: &[&str] = &[
        "-4", "-6", "-br", "-brief", "-s", "-stats", "-d", "-details", "-j", "-json", "-p",
        "-pretty", "-o", "-oneline", "-c", "-color",
    ];
    const OBJECTS: &[&str] = &[
        "a",
        "addr",
        "address",
        "r",
        "route",
        "l",
        "link",
        "n",
        "neigh",
        "neighbor",
        "neighbour",
        "rule",
        "maddr",
        "maddress",
    ];
    const VERBS: &[&str] = &["show", "list", "get"];
    let mut rest = args.iter().skip_while(|a| FLAGS.contains(a));
    let (Some(object), verb) = (rest.next(), rest.next()) else {
        return false;
    };
    OBJECTS.contains(object)
        && verb.is_none_or(|v| VERBS.contains(v))
        && rest.all(|a| !a.starts_with('-'))
}

/// `ss`, without `-K` (which ends sockets), `-D` (which writes a file) or
/// `-r` (which asks the resolver).
pub(super) fn ss(args: &[&str]) -> bool {
    const LONG: &[&str] = &[
        "--all",
        "--listening",
        "--tcp",
        "--udp",
        "--unix",
        "--raw",
        "--numeric",
        "--processes",
        "--extended",
        "--info",
        "--memory",
        "--summary",
        "--options",
        "--ipv4",
        "--ipv6",
        "--no-header",
    ];
    args.iter().all(|a| {
        if a.starts_with("--") {
            LONG.contains(a)
        } else if let Some(letters) = a.strip_prefix('-') {
            !letters.is_empty() && letters.chars().all(|c| "atulnpxeimosH46w0S".contains(c))
        } else {
            true
        }
    })
}

/// `systemctl` asking how units are, never `show` or `cat`, which print
/// their environment.
pub(super) fn systemctl(args: &[&str]) -> bool {
    const VERBS: &[&str] = &[
        "status",
        "is-active",
        "is-enabled",
        "is-failed",
        "list-units",
        "list-unit-files",
        "list-timers",
    ];
    const PLAIN: &[&str] = &[
        "--no-pager",
        "--all",
        "-a",
        "-l",
        "--full",
        "--failed",
        "--plain",
        "--no-legend",
        "--user",
        "--system",
        "-q",
        "--quiet",
    ];
    const VALUED: &[&str] = &["-n", "--lines", "-t", "--type", "--state", "-o", "--output"];
    plain_output(args)
        && positionals(args, PLAIN, VALUED)
            .is_some_and(|p| p.first().is_some_and(|v| VERBS.contains(v)))
}

/// `journalctl` reading, without following and without the options that
/// rotate, vacuum or flush the journal.
pub(super) fn journalctl(args: &[&str]) -> bool {
    const PLAIN: &[&str] = &[
        "--no-pager",
        "-r",
        "--reverse",
        "-k",
        "--dmesg",
        "-q",
        "--quiet",
        "-x",
        "--catalog",
        "-e",
        "--pager-end",
        "--utc",
        "--no-hostname",
        "-a",
        "--all",
        "--system",
        "--user",
        "--list-boots",
        "--disk-usage",
    ];
    const VALUED: &[&str] = &[
        "-u",
        "--unit",
        "--user-unit",
        "-n",
        "--lines",
        "-p",
        "--priority",
        "-o",
        "--output",
        "-S",
        "--since",
        "-U",
        "--until",
        "-t",
        "--identifier",
        "-g",
        "--grep",
        "-b",
        "--boot",
    ];
    plain_output(args) && positionals(args, PLAIN, VALUED).is_some()
}

/// Whether every journal output format named in `args` is one of the
/// short ones: `verbose`, `json` and `export` add each process's command
/// line.
pub(super) fn plain_output(args: &[&str]) -> bool {
    const SHORT: &[&str] = &[
        "short",
        "short-full",
        "short-iso",
        "short-iso-precise",
        "short-precise",
        "short-monotonic",
        "short-unix",
        "cat",
        "with-unit",
    ];
    args.iter().enumerate().all(|(i, a)| match *a {
        "-o" | "--output" => args.get(i + 1).is_some_and(|v| SHORT.contains(v)),
        a => a
            .strip_prefix("--output=")
            .is_none_or(|v| SHORT.contains(&v)),
    })
}

/// `docker` listing containers and images or reading logs, without
/// following them.
pub(super) fn docker(args: &[&str]) -> bool {
    // These options apply after the subcommand too, and point docker at
    // another daemon.
    let elsewhere = |a: &&str| {
        ["-H", "--host", "-c", "--context", "--config", "--tls"]
            .iter()
            .any(|o| a.starts_with(o))
    };
    if args.iter().any(elsewhere) {
        return false;
    }
    match args {
        // Not --no-trunc or --format, which print each container's whole
        // command.
        ["ps" | "images", rest @ ..] => !rest
            .iter()
            .any(|a| a.starts_with("--no-trunc") || a.starts_with("--format")),
        ["version" | "info", ..] => true,
        ["stats", rest @ ..] => rest.contains(&"--no-stream"),
        ["logs", rest @ ..] => !rest.iter().any(|a| {
            let short = a.starts_with('-') && !a.starts_with("--");
            a.starts_with("--follow") || (short && a.contains('f'))
        }),
        _ => false,
    }
}

/// `solana` reading the chain, from the RPC in its configuration or a
/// public cluster named by its short name. Only the options listed here,
/// each with a value listed here: not `-k` or `-C`, which name files, not
/// `--ws` or a URL, which reach any host, not `-o`, which writes a file,
/// and not `config get` or `-v`, which print the RPC URL and the API key
/// in it.
pub(super) fn solana(args: &[&str]) -> bool {
    const READS: &[&str] = &[
        "account",
        "address",
        "balance",
        "block-height",
        "block-production",
        "block-time",
        "cluster-version",
        "epoch",
        "epoch-info",
        "genesis-hash",
        "gossip",
        "inflation",
        "leader-schedule",
        "slot",
        "stake-account",
        "stakes",
        "supply",
        "transaction-count",
        "validators",
        "vote-account",
    ];
    const CLUSTERS: &[&str] = &[
        "m",
        "mainnet-beta",
        "t",
        "testnet",
        "d",
        "devnet",
        "l",
        "localhost",
    ];
    let mut words = Vec::new();
    let mut rest = args.iter();
    while let Some(&arg) = rest.next() {
        if !arg.starts_with('-') {
            words.push(arg);
            continue;
        }
        if arg == "--lamports" {
            continue;
        }
        let (name, attached) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (arg, None),
        };
        let allowed: &[&str] = match name {
            "-u" | "--url" => CLUSTERS,
            "--output" => &["json", "json-compact", "display"],
            "--commitment" => &["processed", "confirmed", "finalized"],
            _ => return false,
        };
        let Some(value) = attached.or_else(|| rest.next().copied()) else {
            return false;
        };
        if !allowed.contains(&value) {
            return false;
        }
    }
    words.first().is_some_and(|sub| READS.contains(sub))
}
