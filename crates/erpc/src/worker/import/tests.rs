// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Build, Found, Links, MAX_TEXT, Request, Unread, cargo_package, dotenv, manifest_text,
    next_steps, slug, survey, written,
};

/// A file read as every file but an example is: a link is followed to
/// a file inside the app.
fn read_text(root: &std::path::Path, name: &str) -> Result<Option<String>, Unread> {
    super::read_text(root, name, Links::Inside).map(|read| read.map(|(text, _)| text))
}
use crate::worker::shell_word;
use erpc_worker::manifest::{Chain, Manifest, Services};

fn request<'a>() -> Request<'a> {
    Request {
        dir: None,
        name: None,
        binary: None,
        bin: None,
        port: None,
        health: None,
        chain: Chain::Solana,
    }
}

#[test]
fn a_dotenv_file_gives_its_names_and_values_and_runs_nothing() {
    let read = dotenv(
        "# a comment\n\nPORT=8080\nexport NAME = \"my bot\"\nQUOTED='a b'\n\
             URL=http_like_value # the rest is a comment\nEMPTY=\nNOT A SETTING\n=value\n\
             SUB=$(rm -rf nothing)\n",
    );
    assert_eq!(
        read,
        [
            ("PORT", "8080"),
            ("NAME", "my bot"),
            ("QUOTED", "a b"),
            ("URL", "http_like_value"),
            ("EMPTY", ""),
            ("SUB", "$(rm -rf nothing)"),
        ]
        .map(|(n, v)| (n.to_owned(), Some(v.to_owned())))
    );
}

/// The settings `text` gives, with `-` for a value whose quote never
/// closes.
fn settings_of(text: &str) -> Vec<(String, String)> {
    dotenv(text)
        .into_iter()
        .map(|(name, value)| (name, value.unwrap_or_else(|| "-".to_owned())))
        .collect()
}

fn pairs<const N: usize>(pairs: [(&str, &str); N]) -> Vec<(String, String)> {
    pairs
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .to_vec()
}

/// What the review found: a value over several lines, whose later
/// lines are shaped like settings. They are the value's.
#[test]
fn a_quoted_value_runs_to_its_closing_quote_over_any_lines() {
    let seeds = "TOTP_SEEDS=\"FIRSTSEEDLINE====\nSECONDSEEDLINE====\nTHIRD=x\n\"\nAFTER=1\n";
    assert_eq!(
        settings_of(seeds),
        pairs([
            (
                "TOTP_SEEDS",
                "FIRSTSEEDLINE====\nSECONDSEEDLINE====\nTHIRD=x\n"
            ),
            ("AFTER", "1"),
        ])
    );
    // Single quotes, where a backslash is a character like any other,
    // and `export` before the name.
    assert_eq!(
        settings_of("export PEM='line one\\\nINNER=2\n# not a comment\n'\nAFTER=1\n"),
        pairs([
            ("PEM", "line one\\\nINNER=2\n# not a comment\n"),
            ("AFTER", "1"),
        ])
    );
    // A quote escaped inside double quotes does not close the value,
    // nor does the other kind of quote.
    assert_eq!(
        settings_of(
            "MOTD=\"she said \\\"hi\\\"\nINNER=\\\"2\\\"\nit's \\\\ fine\" # closed\nAFTER=1\n"
        ),
        pairs([
            ("MOTD", "she said \"hi\"\nINNER=\"2\"\nit's \\ fine"),
            ("AFTER", "1"),
        ])
    );
    // An escaped line break, and an escape that is none.
    assert_eq!(
        settings_of("A=\"one\\ntwo \\d\"\nB=''\nC=\"\"\n"),
        pairs([("A", "one\ntwo \\d"), ("B", ""), ("C", "")])
    );
}

#[test]
fn a_quote_that_never_closes_takes_the_rest_of_the_file() {
    for open in ["\"", "'"] {
        let text = format!("BEFORE=1\nOPEN={open}first\nINNER=2\nexport ALSO=3\n");
        assert_eq!(
            settings_of(&text),
            pairs([("BEFORE", "1"), ("OPEN", "-")]),
            "{text}"
        );
    }
    // An escaped quote at the very end closes nothing either.
    assert_eq!(settings_of("OPEN=\"x\\\"\nINNER=2"), pairs([("OPEN", "-")]));
}

#[test]
fn an_unquoted_value_ends_at_its_line_unless_a_backslash_joins_the_next() {
    assert_eq!(
        settings_of("LIST=one,\\\nTWO=2,\\\n  three # the end\nAFTER=1\r\nNOTE=a # c \\\nLAST=x\\"),
        pairs([
            ("LIST", "one,TWO=2,  three"),
            ("AFTER", "1"),
            ("NOTE", "a"),
            ("LAST", "x\\"),
        ])
    );
    // A quote inside an unquoted value is a character of it.
    assert_eq!(
        settings_of("MOTD=don't panic\nAFTER=1\n"),
        pairs([("MOTD", "don't panic"), ("AFTER", "1")])
    );
}

#[test]
fn no_line_of_a_value_reaches_erpc_toml_as_a_name() {
    let dir = bot();
    let seeds = "TOTP_SEEDS=\"FIRSTSEEDLINE====\nSECONDSEEDLINE====\n\"\nREGION=tokyo\n";
    std::fs::write(dir.path().join(".env"), seeds).expect("a .env");
    std::fs::write(
        dir.path().join(".env.example"),
        "GREETING=\"hello, world\"\nBANNER=\"line one\nFAKE_NAME=inside\n\"\n\
             OPEN='never closed\nLOST=1\n",
    )
    .expect("an example");
    let found = survey(dir.path(), &request()).expect("read");
    assert_eq!(found.vars, pairs([("GREETING", "hello, world")]));
    // Named and not copied: a value of several lines, which [vars]
    // does not hold, the one that never closed, and what only `.env`
    // has.
    assert_eq!(
        found.unset,
        [
            ("BANNER", ".env.example"),
            ("OPEN", ".env.example"),
            ("REGION", ".env")
        ]
        .map(|(name, file)| (name.to_owned(), file))
    );
    assert_eq!(found.secrets, ["TOTP_SEEDS"]);
    let text = manifest_text(&found, Chain::Solana);
    for line in [
        "SECONDSEEDLINE",
        "FIRSTSEEDLINE",
        "FAKE_NAME",
        "LOST",
        "never closed",
    ] {
        assert!(!text.contains(line), "{line} reached erpc.toml:\n{text}");
    }
    let m = Manifest::parse(&text).expect("a manifest check accepts");
    assert_eq!(m.vars.len(), 1, "{:?}", m.vars);
}

#[test]
fn a_value_is_written_on_one_line_and_reads_back_as_it_was() {
    for value in [
        "plain",
        "",
        "two\nlines\r\n",
        "a \"quote\" and a \\ backslash",
        "tab\there",
        "bell \u{7} escape \u{1b}[31m del \u{7f} c1 \u{85}",
        "日本語 and ✓",
    ] {
        let written = super::quoted(value);
        assert!(!written.contains(char::is_control), "{written:?}");
        let read: toml::Table = format!("v = {written}").parse().expect("TOML");
        assert_eq!(read["v"].as_str(), Some(value), "{written}");
    }
}

#[test]
fn a_name_is_made_from_what_the_package_or_binary_is_called() {
    assert_eq!(slug("my_trading_bot").as_deref(), Some("my-trading-bot"));
    assert_eq!(slug("Sniper.v2").as_deref(), Some("sniper-v2"));
    assert_eq!(slug("--bot--").as_deref(), Some("bot"));
    assert_eq!(slug("9lives").as_deref(), Some("lives"));
    assert_eq!(slug("ボット"), None, "nothing a name can be made of");
    assert_eq!(slug(&"x".repeat(40)), None, "too long to be a name");
}

#[test]
fn a_cargo_package_names_the_binary_to_build() {
    let one = "[package]\nname = \"sniper\"\n";
    assert_eq!(
        cargo_package(one, true, None),
        Ok(("sniper".to_owned(), "sniper".to_owned()))
    );
    // No src/main.rs and no [[bin]]: a library, nothing to run.
    assert!(cargo_package(one, false, None).is_err());
    let two = "[package]\nname = \"tools\"\n[[bin]]\nname = \"bot\"\n[[bin]]\nname = \"probe\"\n";
    let several = cargo_package(two, false, None).expect_err("which one");
    assert!(several.contains("bot, probe"), "{several}");
    assert_eq!(
        cargo_package(two, false, Some("probe")),
        Ok(("tools".to_owned(), "probe".to_owned()))
    );
    assert!(cargo_package(two, false, Some("nope")).is_err());
    // A workspace root is not an app.
    let workspace =
        cargo_package("[workspace]\nmembers = [\"a\"]\n", false, None).expect_err("a workspace");
    assert!(workspace.contains("workspace"), "{workspace}");
    assert!(cargo_package("not toml =", false, None).is_err());
    // A name in it is said without what a terminal would act on.
    let odd =
        "[package]\nname = \"tools\"\n[[bin]]\nname = \"a\\u001b[2J\"\n[[bin]]\nname = \"b\"\n";
    let said = cargo_package(odd, false, None).expect_err("which one");
    assert!(said.contains("a?[2J, b"), "{said:?}");
    let said = cargo_package(odd, false, Some("c")).expect_err("no such one");
    assert!(!said.contains('\u{1b}'), "{said:?}");
}

/// An existing bot's directory: a Cargo package with a `.env`, an
/// example of it, a key file and a compose file.
fn bot() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, text).expect("a file");
    };
    write(
        "Cargo.toml",
        "[package]\nname = \"my_bot\"\nversion = \"0.1.0\"\n",
    );
    write("src/main.rs", "fn main() {}\n");
    write(
        ".env.example",
        "PORT=8080\nLOG_LEVEL=info\nRPC_URL=\nAPI_TOKEN=changeme\nGRPC_ENDPOINT=\n\
             FEED=wss_host/?token=abc\nlowercase=skipped\n",
    );
    write(
        ".env",
        "PORT=9090\nLOG_LEVEL=debug\nPRIVATE_KEY=5Jsecretsecretsecret\nREGION=tokyo\n\
             WEBHOOK_URL=hooks_value\n",
    );
    write("wallet.json", "[1,2,3]");
    write(
        "docker-compose.yml",
        "services:\n  cache:\n    image: redis:7\n",
    );
    dir
}

#[test]
fn an_apps_directory_is_read_without_its_secret_values() {
    let dir = bot();
    let found = survey(dir.path(), &request()).expect("read");
    assert_eq!(found.name, "my-bot");
    assert_eq!(
        found.build,
        Build::Cargo {
            bin: Some("my_bot".to_owned())
        }
    );
    // Values come from the example file only; the example's port wins.
    assert_eq!(found.port, Some(8080));
    assert_eq!(
        found.vars,
        [("PORT", "8080"), ("LOG_LEVEL", "info")].map(|(n, v)| (n.to_owned(), v.to_owned()))
    );
    // Named, never valued: an empty example, and what only `.env` has.
    assert_eq!(
        found.unset,
        [("RPC_URL", ".env.example"), ("REGION", ".env")]
            .map(|(name, file)| (name.to_owned(), file))
    );
    // A secret by its name, or by the credential its example carries.
    assert_eq!(
        found.secrets,
        ["API_TOKEN", "FEED", "PRIVATE_KEY", "WEBHOOK_URL"]
    );
    assert_eq!(found.lines, [("GRPC_ENDPOINT".to_owned(), "grpc")]);
    assert_eq!(found.key_files, ["wallet.json"]);
    assert!(found.services.redis && !found.services.postgres && found.docker);

    let text = manifest_text(&found, Chain::Solana);
    for omitted in [
        "5Jsecretsecretsecret",
        "hooks_value",
        "changeme",
        "debug",
        "tokyo",
        "abc",
    ] {
        assert!(!text.contains(omitted));
    }
    let m = Manifest::parse(&text).expect("a manifest check accepts");
    assert_eq!(m.name, "my-bot");
    assert_eq!(m.bin(), "my_bot");
    assert_eq!(m.run.port, Some(8080));
    assert!(m.services.redis);
    assert_eq!(m.vars.get("LOG_LEVEL").map(String::as_str), Some("info"));
    assert!(m.secrets.is_empty() && m.wallet.is_none());
    assert!(m.warnings().is_empty(), "{:?}", m.warnings());
}

/// A credential's shape, joined from parts so that no file holds one
/// whole: the gates that look for real ones read this file too.
fn joined(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn a_credential_in_an_examples_value_is_kept_as_a_secret_not_copied() {
    let dir = bot();
    let jwt = joined(&[
        "eyJ",
        "hbGciOiJIUzI1NiJ9",
        ".",
        "eyJ",
        "zdWIiOiIxIn0",
        ".",
        "c2ln",
    ]);
    // Under names that say nothing: only the value tells.
    let hostile = [
        (
            "UPSTREAM",
            joined(&["https", "://user:hunter2", "@", "rpc-host/"]),
        ),
        ("STORE", joined(&["postgres", "://admin:pw", "@", "db/app"])),
        ("HEADER", format!("Bearer {jwt}")),
        ("BILLING", joined(&["sk_", "live_", "abc123"])),
        ("BUCKET_ID", joined(&["AKIA", "ABCDEFGHIJKLMNOP"])),
        ("FORGE", joined(&["ghp", "_", "abc123"])),
        (
            "NOTIFY",
            joined(&["https", "://", "hooks.slack.com", "/services/", "T0/B0/x"]),
        ),
        ("FEED", "rpc-host/?api-key=abc".to_owned()),
    ];
    let example: String = hostile
        .iter()
        .map(|(name, value)| format!("{name}={value}\n"))
        .chain(["LOG_LEVEL=info\nLABELS=key=value\n".to_owned()])
        .collect();
    std::fs::write(dir.path().join(".env.example"), example).expect("an example");
    std::fs::remove_file(dir.path().join(".env")).expect("no .env");
    let found = survey(dir.path(), &request()).expect("read");
    let names: Vec<&str> = hostile.iter().map(|(name, _)| *name).collect();
    assert_eq!(found.secrets, names);
    // What only looks like one is a plain setting still.
    assert_eq!(
        found.vars,
        [("LOG_LEVEL", "info"), ("LABELS", "key=value")].map(|(n, v)| (n.to_owned(), v.to_owned()))
    );
    let text = manifest_text(&found, Chain::Solana);
    for (name, value) in &hostile {
        assert!(!text.contains(value.as_str()), "{name} reached erpc.toml");
    }
    let m = Manifest::parse(&text).expect("a manifest check accepts");
    assert!(m.credentials_in_vars().is_empty());
    // Each is named with the command that keeps it.
    let next = next_steps(&found, dir.path(), " bot", " --dir bot");
    assert!(next.contains(&"erpc worker secret put UPSTREAM --dir bot".to_owned()));
    assert!(text.contains("no value into it that it recognised as a secret"));
}

#[test]
fn a_service_is_told_by_an_entry_of_the_compose_file_not_by_the_word() {
    let (redis, postgres, both, none) = (
        Services {
            redis: true,
            postgres: false,
        },
        Services {
            redis: false,
            postgres: true,
        },
        Services {
            redis: true,
            postgres: true,
        },
        Services::default(),
    );
    // By its image, with a registry, a tag or a digest, quoted or not.
    for (compose, told) in [
        ("services:\n  cache:\n    image: redis:7-alpine\n", redis),
        (
            "services:\n  db:\n    image: \"docker.io/library/postgres:16\"\n",
            postgres,
        ),
        (
            "services:\n  db:\n    restart: always\n    image: bitnami/postgresql@sha256:0a\n",
            postgres,
        ),
        // By its name, built from a Dockerfile of its own.
        ("services:\n  redis:\n    build: ./redis\n", redis),
        (
            "version: \"3\"\nservices:\n    bot:\n        build: .\n    Postgres:\n        build: db\n\
                 \n    redis:\n        image: 'redis'\n",
            both,
        ),
        // The word where it names no service: a comment, a service
        // taken out, what another service depends on and is given,
        // a volume, another tool's image, a key under another table.
        (
            "# redis and postgres ran here once\nservices:\n  bot:\n    build: .\n",
            none,
        ),
        (
            "services:\n  bot:\n    build: .\n#  cache:\n#    image: redis:7\n",
            none,
        ),
        (
            "services:\n  bot:\n    build: .  # talks to redis\n    depends_on:\n      - redis\n\
                 \x20   environment:\n      REDIS_URL: redis-address\n      image: postgres\n",
            none,
        ),
        (
            "services:\n  bot:\n    build: .\nvolumes:\n  redis:\n  postgres:\n",
            none,
        ),
        (
            "services:\n  metrics:\n    image: tools/redis_exporter:1\n  ui:\n    image: pgadmin\n",
            none,
        ),
        ("x-defaults:\n  redis:\n    image: redis\n", none),
        ("", none),
    ] {
        assert_eq!(super::composed(compose), told, "{compose}");
    }
}

/// What the review found: PostgreSQL in the compose file and the
/// address of the developer's own in the example. Written together,
/// `[vars]` wins on the server, and the app is pointed at a role the
/// PostgreSQL deploy installs does not have.
#[test]
fn a_setting_a_service_provides_is_left_out_of_vars() {
    let dir = bot();
    let local = joined(&["postgres", "://app:devpass", "@", "localhost/app"]);
    std::fs::write(
        dir.path().join(".env.example"),
        format!("DATABASE_URL={local}\nREDIS_URL=redis-at-home\nLOG_LEVEL=info\n"),
    )
    .expect("an example");
    std::fs::write(dir.path().join(".env"), "DATABASE_URL=other\n").expect("a .env");
    std::fs::write(
        dir.path().join("docker-compose.yml"),
        "services:\n  db:\n    image: postgres:16\n",
    )
    .expect("a compose file");
    let found = survey(dir.path(), &request()).expect("read");
    assert!(found.services.postgres && !found.services.redis);
    assert_eq!(found.served, [("DATABASE_URL".to_owned(), "postgres")]);
    // Redis is not asked for: its address is the app's own setting.
    assert_eq!(
        found.vars,
        pairs([("REDIS_URL", "redis-at-home"), ("LOG_LEVEL", "info")])
    );
    assert!(found.secrets.is_empty() && found.unset.is_empty());
    let text = manifest_text(&found, Chain::Solana);
    assert!(!text.contains("devpass"), "{text}");
    assert!(
        text.contains("#   DATABASE_URL: set by the postgres service above"),
        "{text}"
    );
    let m = Manifest::parse(&text).expect("a manifest check accepts");
    assert!(m.services.postgres);
    assert!(!m.vars.contains_key("DATABASE_URL"), "{:?}", m.vars);
    let said = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        super::report(&found, dir.path(), None, &[], "").text()
    });
    assert!(said.contains("DATABASE_URL (postgres)"), "{said}");
    // Without the service the same line is the app's own, and its
    // password keeps it out of [vars] all the same.
    std::fs::remove_file(dir.path().join("docker-compose.yml")).expect("removed");
    let found = survey(dir.path(), &request()).expect("read");
    assert!(found.served.is_empty());
    assert_eq!(found.secrets, ["DATABASE_URL"]);
}

#[test]
fn the_next_steps_take_the_key_and_the_secrets_in_first() {
    let dir = bot();
    let found = survey(dir.path(), &request()).expect("read");
    // The key file by its whole path: `key import` reads it from the
    // directory the step is run in, and that may be any.
    let wallet = shell_word(&dir.path().join("wallet.json").to_string_lossy());
    assert_eq!(
        next_steps(&found, dir.path(), " my-bot", " --dir my-bot"),
        [
            &format!("erpc worker key import {wallet} --wipe --dir my-bot"),
            "erpc worker secret put API_TOKEN --dir my-bot",
            "erpc worker secret put FEED --dir my-bot",
            "erpc worker secret put PRIVATE_KEY --dir my-bot",
            "erpc worker secret put WEBHOOK_URL --dir my-bot",
            "erpc worker check my-bot",
            "erpc worker run my-bot",
            "erpc worker deploy my-bot --grpc",
        ]
    );
}

/// The words of `line` as a POSIX shell splits it, and nothing when
/// the shell would do more than split: an expansion, a second
/// command, a redirection or a pattern, left outside single quotes.
fn sh_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => words.extend(word.take()),
            '\'' => {
                let word = word.get_or_insert_with(String::new);
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
            }
            '\\' => word.get_or_insert_with(String::new).push(chars.next()?),
            c if "\"$`;&|()<>*?[]{}~#!\n\r".contains(c) => return None,
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    words.extend(word);
    Some(words)
}

fn parses(words: &[String]) -> bool {
    <crate::Cli as clap::Parser>::try_parse_from(words).is_ok()
}

/// The words `erpc` is run with when `step` is given to `sh` in
/// `cwd`, with `erpc` a function that writes them out.
#[cfg(unix)]
fn words_sh_runs(step: &str, cwd: &std::path::Path) -> Vec<String> {
    let script =
        format!("erpc() {{ for word in \"$@\"; do printf '%s\\000' \"$word\"; done; }}\n{step}\n");
    let out = std::process::Command::new("sh")
        .args(["-c", &script])
        .current_dir(cwd)
        .output()
        .expect("sh");
    assert!(out.status.success(), "{step}: {out:?}");
    let mut words: Vec<String> = String::from_utf8(out.stdout)
        .expect("UTF-8")
        .split('\0')
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(words.pop().as_deref(), Some(""), "{step}");
    words
}

/// What the review found: a file's name went into the steps as it
/// was. Given to a shell, `x;touch INJECTED;-keypair.json` ran
/// `touch`; printed, an escape in a name reached the terminal.
#[cfg(unix)]
#[test]
fn a_key_files_name_is_nothing_a_shell_or_a_terminal_acts_on() {
    let dir = bot();
    let root = std::fs::canonicalize(dir.path()).expect("its real path");
    let hostile = [
        "$(touch INJECTED2)-keypair.json",
        "-keypair.json",
        "`touch INJECTED3`-keypair.json",
        "it's a key && more > out-keypair.json",
        "x;touch INJECTED;-keypair.json",
    ];
    let odd = [
        "\u{1b}[31mred-keypair.json",
        "two\nlines-keypair.json",
        "\u{202e}txt.-keypair.json",
    ];
    for name in hostile.iter().chain(&odd) {
        std::fs::write(root.join(name), "[1,2,3]").expect("a key file");
    }
    let found = survey(&root, &request()).expect("read");
    // Named in a step: every name that can be printed. The others
    // are told apart and shown with the character replaced.
    let mut named: Vec<&str> = hostile.iter().copied().chain(["wallet.json"]).collect();
    named.sort_unstable();
    assert_eq!(found.key_files, named);
    assert_eq!(
        found.odd_keys,
        [
            "?[31mred-keypair.json",
            "?txt.-keypair.json",
            "two?lines-keypair.json"
        ]
    );
    // Each step is one command, to a parser that splits as a shell
    // does and to a shell: the file by its whole path, as one word.
    let next = next_steps(&found, &root, " my-bot", " --dir my-bot");
    let elsewhere = tempfile::tempdir().expect("another directory");
    for (step, name) in next.iter().zip(&found.key_files) {
        let file = root.join(name).to_string_lossy().into_owned();
        let meant = [
            "erpc", "worker", "key", "import", &file, "--wipe", "--dir", "my-bot",
        ];
        let words = sh_words(step).unwrap_or_else(|| panic!("more than words: {step}"));
        assert_eq!(words, meant, "{step}");
        assert_eq!(words_sh_runs(step, elsewhere.path()), meant[1..], "{step}");
    }
    for step in &next {
        let words = sh_words(step).unwrap_or_else(|| panic!("more than words: {step}"));
        assert!(parses(&words), "`{step}` does not parse");
    }
    let made: Vec<_> = std::fs::read_dir(elsewhere.path()).expect("it").collect();
    assert!(made.is_empty(), "a step did more than run erpc: {made:?}");
    // Nothing a terminal acts on is printed, as text or as JSON.
    let said = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        super::report(
            &found,
            &root.join("erpc.toml"),
            None,
            &next,
            " --dir my-bot",
        )
        .text()
    });
    let json = super::as_json(&found, &root, &root.join("erpc.toml"), true, &next).to_string();
    for out in [&said, &json] {
        assert!(
            !out.chars().any(|c| c != '\n' && super::unprintable(c)),
            "{out:?}"
        );
        assert!(!out.contains("u001b") && !out.contains("u202e"), "{out}");
        assert!(out.contains("?[31mred-keypair.json"), "{out}");
    }
    assert!(said.contains("rename each"), "{said}");
}

#[test]
fn an_app_whose_name_another_has_is_named_by_its_directory() {
    use erpc_worker::index::Index;
    let (one, two) = (bot(), bot());
    for dir in [&one, &two] {
        std::fs::write(
            dir.path().join("erpc.toml"),
            "name = \"my-bot\"\nchain = \"solana\"\n",
        )
        .expect("its erpc.toml");
    }
    let by_name = (" my-bot".to_owned(), " --dir my-bot".to_owned());
    let by_dir = |dir: &tempfile::TempDir| {
        let scope = format!(" --dir {}", shell_word(&dir.path().to_string_lossy()));
        (scope.clone(), scope)
    };
    // The only app of its name on the list: named by it.
    let mut index = Index::default();
    index.remember("my-bot", one.path()).expect("absolute");
    let listed = crate::worker::named(&index, "my-bot").ok();
    assert_eq!(listed.as_deref(), Some(one.path()));
    assert_eq!(
        super::scopes("my-bot", one.path(), listed.as_deref()),
        by_name
    );
    // A second one: the name finds neither, and each step would fail
    // as ambiguous. Named by its directory, each parses.
    index.remember("my-bot", two.path()).expect("absolute");
    let listed = crate::worker::named(&index, "my-bot").ok();
    assert_eq!(listed, None);
    let (app, flag) = super::scopes("my-bot", two.path(), listed.as_deref());
    assert_eq!((app.clone(), flag.clone()), by_dir(&two));
    let found = survey(two.path(), &request()).expect("read");
    for step in next_steps(&found, two.path(), &app, &flag) {
        let words = sh_words(&step).unwrap_or_else(|| panic!("more than words: {step}"));
        assert!(parses(&words), "`{step}` does not parse");
        assert!(step.contains(&two.path().display().to_string()), "{step}");
    }
    // A name the list has for another directory is not this app's.
    assert_eq!(
        super::scopes("my-bot", two.path(), Some(one.path())),
        by_dir(&two)
    );
}

#[test]
fn a_binary_built_another_way_is_shipped_as_it_is() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(dir.path().join("dist")).expect("dist");
    std::fs::write(dir.path().join("dist/Sniper_Go"), b"\x7fELF").expect("a binary");
    let req = Request {
        binary: Some("dist/Sniper_Go"),
        port: Some(8080),
        health: Some("/healthz"),
        ..request()
    };
    let found = survey(dir.path(), &req).expect("read");
    assert_eq!(found.name, "sniper-go");
    assert_eq!(found.build, Build::Prebuilt("dist/Sniper_Go".to_owned()));
    let text = manifest_text(&found, Chain::Solana);
    let m = Manifest::parse(&text).expect("a manifest check accepts");
    assert_eq!(m.build.prebuilt.as_deref(), Some("dist/Sniper_Go"));
    let health = m.run.health.expect("health").http.expect("a url");
    assert!(health.ends_with(":8080/healthz"), "{health}");
    // It cannot be run here by building it: the steps go to the deploy.
    assert!(
        !next_steps(&found, dir.path(), "", "")
            .iter()
            .any(|s| s.contains(" run"))
    );

    // A binary that is not there, a path that is not a path, a
    // directory with nothing to build: each refused, nothing written.
    for bad in [
        Request {
            binary: Some("dist/absent"),
            ..request()
        },
        Request {
            binary: Some("/bin/sh"),
            ..request()
        },
        Request {
            health: Some("healthz"),
            port: Some(1),
            binary: Some("dist/Sniper_Go"),
            ..request()
        },
        request(),
    ] {
        assert!(survey(dir.path(), &bad).is_err());
    }
    assert!(!dir.path().join("erpc.toml").exists());
}

#[test]
fn the_manifest_is_written_new_and_never_over_one_that_is_there() {
    let dir = bot();
    let (found, path) = written(dir.path(), &request()).expect("written");
    assert_eq!(found.name, "my-bot");
    assert_eq!(path, dir.path().join("erpc.toml"));
    let text = std::fs::read_to_string(&path).expect("the file");
    assert_eq!(Manifest::parse(&text).expect("valid").name, "my-bot");
    // A second import is refused with the check to run, and the file
    // is as it was.
    std::fs::write(&path, "name = \"mine\"\nchain = \"solana\"\n").expect("edited");
    let again = written(dir.path(), &request()).expect_err("there already");
    assert!(
        again
            .hint
            .is_some_and(|hint| hint.contains("erpc worker check --dir "))
    );
    let kept = std::fs::read_to_string(&path).expect("the file");
    assert!(kept.contains("mine"), "{kept}");
}

/// What the review found: a repository with `erpc.toml` as a link to a
/// path outside it, which nothing is at yet. `exists` called it absent
/// and the write went through it.
#[cfg(unix)]
#[test]
fn a_link_at_erpc_toml_is_never_written_through() {
    use std::os::unix::fs::symlink;
    let dir = bot();
    let outside = tempfile::tempdir().expect("another directory");
    let target = outside.path().join("planted-profile");
    let link = dir.path().join("erpc.toml");
    symlink(&target, &link).expect("a link that leads nowhere");
    written(dir.path(), &request()).expect_err("refused");
    assert!(!target.exists(), "the import wrote through the link");
    // The write itself refuses, for a link put there after the look.
    let write_new = super::write_report::write_new;
    write_new(&link, "name = \"x\"\n").expect_err("refused");
    assert!(!target.exists(), "the write went through the link");
    // A link to a file that is there: refused, the file untouched.
    std::fs::write(&target, "mine").expect("a file outside");
    written(dir.path(), &request()).expect_err("refused");
    write_new(&link, "name = \"x\"\n").expect_err("refused");
    assert_eq!(std::fs::read_to_string(&target).expect("it"), "mine");
    // The link is still a link, and nothing else was made beside it.
    let still = std::fs::symlink_metadata(&link).expect("the link");
    assert!(still.file_type().is_symlink());
    // A directory under the name is in the way too.
    std::fs::remove_file(&link).expect("unlinked");
    std::fs::create_dir(&link).expect("a directory");
    written(dir.path(), &request()).expect_err("refused");
}

#[test]
fn only_a_bounded_regular_file_is_read() {
    let dir = bot();
    let root = std::fs::canonicalize(dir.path()).expect("its real path");
    assert_eq!(read_text(&root, "absent"), Ok(None));
    let text = read_text(&root, ".env.example").expect("read");
    assert!(text.is_some_and(|text| text.starts_with("PORT=8080")));
    // A directory under a file's name, and text that is not UTF-8.
    assert_eq!(read_text(&root, "src"), Err(Unread::NotAFile));
    std::fs::write(root.join("latin"), b"NAME=caf\xe9\n").expect("a file");
    assert_eq!(read_text(&root, "latin"), Err(Unread::NotText));
    // A file of exactly the most that is read, and one byte more:
    // sparse, so nothing of that size is written.
    let sized = |name: &str, len: u64| {
        let file = std::fs::File::create(root.join(name)).expect("a file");
        file.set_len(len).expect("its length");
    };
    sized("full", MAX_TEXT);
    sized("over", MAX_TEXT + 1);
    assert!(read_text(&root, "full").expect("read").is_some());
    assert_eq!(read_text(&root, "over"), Err(Unread::TooLarge));
    // What the review made: 3 GiB, where a file can be that long and
    // hold nothing.
    #[cfg(unix)]
    {
        sized("huge", 3 << 30);
        assert_eq!(read_text(&root, "huge"), Err(Unread::TooLarge));
    }
}

#[cfg(unix)]
#[test]
fn a_link_out_of_the_app_a_pipe_and_a_device_are_not_read() {
    use std::os::unix::fs::symlink;
    let dir = bot();
    let root = std::fs::canonicalize(dir.path()).expect("its real path");
    let outside = tempfile::tempdir().expect("another directory");
    let other = outside.path().join("other.env");
    std::fs::write(&other, "ELSEWHERE=not-this-apps\n").expect("a file outside");
    // A link to a file inside the app is the app's own file.
    std::fs::create_dir(root.join("config")).expect("config");
    std::fs::write(root.join("config/shared"), "INSIDE=yes\n").expect("a file inside");
    symlink("config/shared", root.join("inside")).expect("a link inside");
    assert_eq!(
        read_text(&root, "inside"),
        Ok(Some("INSIDE=yes\n".to_owned()))
    );
    // One that leads out, to nothing, or to a device is not followed.
    symlink(&other, root.join("out")).expect("a link out");
    symlink(outside.path().join("nothing"), root.join("nowhere")).expect("a link");
    symlink("/dev/zero", root.join("zero")).expect("a link to a device");
    for name in ["out", "nowhere", "zero"] {
        assert_eq!(read_text(&root, name), Err(Unread::Link), "{name}");
    }
    // A pipe is not opened: opening one waits for a writer.
    let made = std::process::Command::new("mkfifo")
        .arg(root.join("pipe"))
        .status()
        .expect("mkfifo");
    assert!(made.success(), "mkfifo");
    assert_eq!(read_text(&root, "pipe"), Err(Unread::NotAFile));
}

/// What the review found, each in the place of a file import reads:
/// an example that is a link to another app's, a `.env` that is a
/// pipe, a Dockerfile that is a device, a compose file of 3 GiB.
#[cfg(unix)]
#[test]
fn what_import_does_not_read_is_said_and_nothing_of_it_is_taken() {
    use std::os::unix::fs::symlink;
    let dir = bot();
    let outside = tempfile::tempdir().expect("another directory");
    let other = outside.path().join("other.env");
    std::fs::write(&other, "ELSEWHERE=not-this-apps\nPORT=7777\n").expect("outside");
    for name in [".env.example", ".env", "docker-compose.yml"] {
        std::fs::remove_file(dir.path().join(name)).expect("removed");
    }
    symlink(&other, dir.path().join(".env.example")).expect("a link out");
    let made = std::process::Command::new("mkfifo")
        .arg(dir.path().join(".env"))
        .status()
        .expect("mkfifo");
    assert!(made.success(), "mkfifo");
    symlink("/dev/zero", dir.path().join("Dockerfile")).expect("a device");
    let compose = std::fs::File::create(dir.path().join("compose.yml")).expect("a file");
    compose.set_len(3 << 30).expect("sparse");
    std::fs::write(dir.path().join(".env.sample"), b"\xff\xfeNAME=x\n").expect("a file");

    let found = survey(dir.path(), &request()).expect("read");
    assert_eq!(
        found.unread,
        [
            ("Dockerfile", Unread::Link),
            ("compose.yml", Unread::TooLarge),
            (".env.example", Unread::LinkedExample),
            (".env.sample", Unread::NotText),
            (".env", Unread::NotAFile),
        ]
        .map(|(file, why)| (file.to_owned(), why))
    );
    assert!(found.vars.is_empty() && found.unset.is_empty(), "{found:?}");
    assert_eq!(found.port, None);
    assert!(found.services.is_empty() && !found.docker);
    let text = manifest_text(&found, Chain::Solana);
    assert!(!text.contains("ELSEWHERE"), "{text}");
    // Each is said, by its own name.
    let said = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        super::report(&found, dir.path(), None, &[], "").text()
    });
    for line in [
        ".env.example is a link, and an example file is read only when it is a file itself",
        ".env.sample is not UTF-8 text",
        ".env is not a regular file",
        "compose.yml is larger than 1 MiB",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    // A Cargo.toml that cannot be read stops the import, said as such.
    std::fs::remove_file(dir.path().join("Cargo.toml")).expect("removed");
    symlink(
        outside.path().join("Cargo.toml"),
        dir.path().join("Cargo.toml"),
    )
    .expect("a link");
    let refused = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        survey(dir.path(), &request()).expect_err("refused")
    });
    assert!(
        refused.message.contains("Cargo.toml is a link"),
        "{}",
        refused.message
    );
}

/// What the review found: `.env.example` as a link to the app's own
/// `.env` had `.env`'s values copied, since the names-only rule went by
/// the name asked for and the link was followed inside the app. An
/// example is now read only when it is a file itself.
#[cfg(unix)]
#[test]
fn an_example_that_is_a_link_copies_nothing_of_what_it_leads_to() {
    use std::os::unix::fs::symlink;
    let private = "REGION=tokyo\nFEED_HOST=feed.internal\nWORKERS=7\n";
    // One hop to `.env`; two hops, through a directory; and a link to
    // another file inside the app that is no example either.
    let cases: [(&str, &[(&str, &str)]); 3] = [
        (".env.example", &[(".env", ".env.example")]),
        (
            ".env.dist",
            &[("../.env", "cfg/shared"), ("cfg/shared", ".env.dist")],
        ),
        (".env.sample", &[("local/prod.env", ".env.sample")]),
    ];
    for (example, links) in cases {
        let dir = bot();
        let root = dir.path();
        for name in [".env.example", ".env"] {
            std::fs::remove_file(root.join(name)).expect("removed");
        }
        std::fs::write(root.join(".env"), private).expect(".env");
        std::fs::create_dir(root.join("cfg")).expect("cfg");
        std::fs::create_dir(root.join("local")).expect("local");
        std::fs::write(root.join("local/prod.env"), private).expect("a private file");
        for (to, at) in links {
            symlink(to, root.join(at)).expect("a link");
        }

        let found = survey(root, &request()).expect("read");
        assert!(found.vars.is_empty(), "{example}: {:?}", found.vars);
        assert_eq!(
            found.unread,
            [(example.to_owned(), Unread::LinkedExample)],
            "{example}"
        );
        // `.env` still gives its names, and only those.
        assert_eq!(
            found.unset,
            [
                ("REGION", ".env"),
                ("FEED_HOST", ".env"),
                ("WORKERS", ".env")
            ]
            .map(|(name, file)| (name.to_owned(), file)),
            "{example}"
        );
        let text = manifest_text(&found, Chain::Solana);
        for value in ["tokyo", "feed.internal", "= \"7\""] {
            assert!(!text.contains(value), "{example}: {value} in\n{text}");
        }
    }
}

/// `.env` under an example's name by a hard link is one file with two
/// names: read as `.env` is, whichever name is asked for.
#[cfg(unix)]
#[test]
fn an_example_that_is_env_itself_gives_names_only() {
    let dir = bot();
    let root = dir.path();
    std::fs::remove_file(root.join(".env.example")).expect("removed");
    std::fs::write(root.join(".env"), "PORT=9090\nREGION=tokyo\nWORKERS=7\n").expect(".env");
    std::fs::hard_link(root.join(".env"), root.join(".env.example")).expect("a hard link");

    let found = survey(root, &request()).expect("read");
    // The port is the one value `.env` gives.
    assert_eq!(found.port, Some(9090));
    assert_eq!(found.vars, [("PORT".to_owned(), "9090".to_owned())]);
    assert_eq!(
        found.unset,
        [("REGION", ".env"), ("WORKERS", ".env")].map(|(name, file)| (name.to_owned(), file))
    );
    assert!(found.unread.is_empty(), "{:?}", found.unread);
    assert_eq!(found.names_only, [".env.example"]);
    let text = manifest_text(&found, Chain::Solana);
    assert!(
        !text.contains("tokyo") && !text.contains("= \"7\""),
        "{text}"
    );
    // Said, and there for a script.
    let said = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        super::report(&found, root, None, &[], "").text()
    });
    assert!(
        said.contains(".env.example is one file with another name"),
        "{said}"
    );
    let json = super::as_json(&found, root, root, false, &[]);
    assert_eq!(json["names_only"], serde_json::json!([".env.example"]));
    // An example of its own beside `.env` is copied as before.
    std::fs::remove_file(root.join(".env.example")).expect("removed");
    std::fs::write(root.join(".env.example"), "REGION=frankfurt\n").expect("an example");
    let found = survey(root, &request()).expect("read");
    assert!(
        found
            .vars
            .contains(&("REGION".to_owned(), "frankfurt".to_owned())),
        "{:?}",
        found.vars
    );
    assert!(found.names_only.is_empty());
}

/// What the third review found: the rule knew `.env` alone, and by
/// its path. An example is one file with another name when it has a
/// second name of any kind, or when another dotenv file of the app is
/// a link to it; what is written under that other name is in it.
#[cfg(unix)]
#[test]
fn an_example_that_is_one_file_with_another_name_gives_names_only() {
    use std::os::unix::fs::symlink;
    let private = "REGION=tokyo\nWORKERS=7\n";
    // How the example comes to be one file with another: a hard link
    // to a private file that is not `.env`, a private file that is a
    // link to it, and `.env` itself as a link to it.
    let cases: [&dyn Fn(&std::path::Path); 3] = [
        &|root| {
            std::fs::write(root.join(".env.local"), private).expect("a private file");
            std::fs::hard_link(root.join(".env.local"), root.join(".env.example"))
                .expect("a hard link");
        },
        &|root| {
            std::fs::write(root.join(".env.example"), private).expect("an example");
            symlink(".env.example", root.join(".env.local")).expect("a link");
        },
        &|root| {
            std::fs::write(root.join(".env.example"), private).expect("an example");
            symlink(".env.example", root.join(".env")).expect("a link");
        },
    ];
    for (case, make) in cases.iter().enumerate() {
        let dir = bot();
        let root = dir.path();
        for name in [".env.example", ".env"] {
            std::fs::remove_file(root.join(name)).expect("removed");
        }
        make(root);
        let found = survey(root, &request()).expect("read");
        assert!(found.vars.is_empty(), "case {case}: {:?}", found.vars);
        assert_eq!(found.names_only, [".env.example"], "case {case}");
        assert_eq!(
            found.unset,
            [("REGION", ".env"), ("WORKERS", ".env")].map(|(name, file)| (name.to_owned(), file)),
            "case {case}"
        );
        let text = manifest_text(&found, Chain::Solana);
        assert!(!text.contains("tokyo"), "case {case}:\n{text}");
    }
    // One example as a link to another is no private file's doing:
    // the link is not read, and the file it leads to is copied.
    let dir = bot();
    let root = dir.path();
    std::fs::remove_file(root.join(".env")).expect("removed");
    std::fs::write(root.join(".env.example"), "REGION=frankfurt\n").expect("an example");
    symlink(".env.example", root.join(".env.sample")).expect("a link");
    let found = survey(root, &request()).expect("read");
    assert_eq!(found.vars, [("REGION".to_owned(), "frankfurt".to_owned())]);
    assert!(found.names_only.is_empty());
    assert_eq!(
        found.unread,
        [(".env.sample".to_owned(), Unread::LinkedExample)]
    );
}

/// What the fourth review still saw: the example's name given to a
/// plain file while the hard link to `.env` it had been was being
/// read. What was read is told by the file that was opened, whatever
/// its name leads to afterwards.
#[cfg(unix)]
#[test]
fn a_file_that_was_env_when_it_was_opened_is_private_whatever_its_name_leads_to_now() {
    use super::files::{Files, Opened};
    let dir = bot();
    let files = Files::of(dir.path());
    let opened = |name: &str| Opened::of(&std::fs::metadata(files.root.join(name)).expect("there"));
    // The example is a file of its own now, with one name.
    let example = opened(".env.example");
    assert_eq!(example.names, 1);
    assert!(!files.is_private(".env.example", example));
    // But the file that was read under its name was `.env`.
    assert!(files.is_private(".env.example", opened(".env")));
    // Any private dotenv file of the app counts, not `.env` alone.
    std::fs::write(files.root.join(".env.local"), "REGION=tokyo\n").expect("a private file");
    assert!(files.is_private(".env.example", opened(".env.local")));
    // Another example does not: its values are for copying too.
    std::fs::write(files.root.join(".env.sample"), "REGION=tokyo\n").expect("an example");
    assert!(!files.is_private(".env.example", opened(".env.sample")));
}

/// Each of the three ways an example is told to be one file with
/// another name, alone: the fifth review found that the newest of them
/// answered for the other two in every test.
#[cfg(unix)]
#[test]
fn each_way_an_example_is_told_to_be_another_file_holds_alone() {
    use super::files::{Files, Opened};
    use std::os::unix::fs::symlink;
    // A second name that is no dotenv file's: only the count of names
    // tells it.
    let dir = bot();
    let root = dir.path();
    std::fs::remove_file(root.join(".env.example")).expect("removed");
    std::fs::write(root.join("notes.txt"), "REGION=tokyo\n").expect("a file");
    std::fs::hard_link(root.join("notes.txt"), root.join(".env.example")).expect("a link");
    let found = survey(root, &request()).expect("read");
    assert_eq!(found.names_only, [".env.example"]);
    assert!(
        !found
            .vars
            .contains(&("REGION".to_owned(), "tokyo".to_owned())),
        "{:?}",
        found.vars
    );
    // Where a file has no device and inode to go by, a private dotenv
    // file that is a link to the example is told by its real path.
    let dir = bot();
    let files = Files::of(dir.path());
    let unnumbered = Opened { names: 1, id: None };
    assert!(!files.is_private(".env.example", unnumbered));
    symlink(".env.example", files.root.join(".env.local")).expect("a link");
    assert!(files.is_private(".env.example", unnumbered));
    // A link from another example, or to another file, is not that.
    std::fs::remove_file(files.root.join(".env.local")).expect("removed");
    symlink(".env.example", files.root.join(".env.sample")).expect("a link");
    symlink("Cargo.toml", files.root.join(".env.local")).expect("a link");
    assert!(!files.is_private(".env.example", unnumbered));
}

/// A line whose text before `=` can be no setting's name is left out,
/// and that is said by number: the app would otherwise be deployed
/// without a setting and nothing says so. What the text is, is not
/// said. The sixth review found it printed, and in `.env` it can be
/// anything: a URL with its password, the last line of a key.
#[test]
fn a_line_that_names_no_setting_is_counted_and_never_shown() {
    let dir = bot();
    let root = dir.path();
    std::fs::write(
            root.join(".env.example"),
            "db_url=postgres_like\nMixed_Case=1\nERPC_WORKER_PORT=1\nLD_PRELOAD=x\n1ST=x\nLOG_LEVEL=info\n",
        )
        .expect("an example");
    // `.env` with lines that are no settings, each with a marker
    // before its first `=`.
    std::fs::write(
        root.join(".env"),
        "postgres://app:MARKERONE@db.internal/app?sslmode=require\n\
             SESSION: MARKERTWO==\n\
             MARKERTHREE0a1b2c3d==\n\
             curl -H \"Authorization: Bearer MARKERFOUR\" host/x?a=1\n\
             note MARKERFIVE=\"never closed\nREGION=tokyo\n",
    )
    .expect(".env");
    let found = survey(root, &request()).expect("read");
    assert_eq!(found.skipped, [(".env.example", 5), (".env", 5)]);
    // The quote that never closes is in a line that names no setting:
    // said without its text.
    assert_eq!(found.unclosed, [(None, ".env")]);
    assert!(
        found
            .vars
            .contains(&("LOG_LEVEL".to_owned(), "info".to_owned()))
    );
    let text = manifest_text(&found, Chain::Solana);
    let said = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        super::report(&found, root, None, &[], "").text()
    });
    let json = super::as_json(&found, root, root, false, &[]).to_string();
    for out in [&text, &said, &json] {
        for marker in [
            "MARKERONE",
            "MARKERTWO",
            "MARKERTHREE",
            "MARKERFOUR",
            "MARKERFIVE",
            "db_url",
            "Mixed_Case",
            "sslmode",
        ] {
            assert!(!out.contains(marker), "{marker} in:\n{out}");
        }
    }
    assert!(
        said.contains(".env.example has 5 lines that name no setting")
            && said.contains(".env has 5 lines that name no setting")
            && said.contains("in .env, a quote never closes"),
        "{said}"
    );
    let json = super::as_json(&found, root, root, false, &[]);
    assert_eq!(
        json["names_skipped"],
        serde_json::json!([
            { "file": ".env.example", "count": 5 },
            { "file": ".env", "count": 5 },
        ])
    );
    assert_eq!(
        json["unclosed"],
        serde_json::json!([{ "file": ".env", "name": null }])
    );
    // One line is said as one.
    std::fs::write(root.join(".env.example"), "db_url=x\n").expect("an example");
    std::fs::remove_file(root.join(".env")).expect("removed");
    let found = survey(root, &request()).expect("read");
    let said = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        super::report(&found, root, None, &[], "").text()
    });
    assert!(
        said.contains(".env.example has 1 line that names no setting"),
        "{said}"
    );
}

/// The dotenv reader and the whole reading of a directory meet
/// whatever text a file holds. This runs them over text made from the
/// pieces they part at, with characters of every width, and asks only
/// that they answer.
#[test]
fn the_dotenv_reader_and_the_import_answer_for_any_text() {
    let pieces: [&str; 40] = [
        "=", "\n", "\r\n", "\"", "'", "\\", "#", " #", "export ", " ", "\t", "\u{a0}", "\u{2028}",
        "\u{3000}", "\u{feff}", "é", "日本", "🔑", "\u{130}", "\u{1e9e}", "\0", "\u{202e}", "PORT",
        "API_PORT", "NAME", "name", "8080", "://", "@", ":", "/", "?", "&", ",", ";", "\\n",
        "\\\"", "$(", "password", "Ab3",
    ];
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % 1_000_003).expect("small") % below
    };
    let dir = bot();
    for round in 0..30_000 {
        let mut text = String::new();
        for _ in 0..=next(30) {
            text.push_str(pieces[next(pieces.len())]);
        }
        let _ = dotenv(&text);
        // The whole import now and then: what is found, written, said.
        if round % 100 == 0 {
            std::fs::write(dir.path().join(".env.example"), &text).expect("an example");
            std::fs::write(dir.path().join(".env"), &text).expect(".env");
            if let Ok(found) = survey(dir.path(), &request()) {
                let _ = Manifest::parse(&manifest_text(&found, Chain::Solana));
                let _ = super::report(&found, dir.path(), None, &[], "").text();
                let _ = super::as_json(&found, dir.path(), dir.path(), false, &[]);
            }
        }
    }
}

/// `import --binary` takes a file of the app, as `check` and a deploy
/// do: one a link under that name leads to elsewhere is refused.
#[cfg(unix)]
#[test]
fn a_binary_a_link_leads_to_outside_the_app_is_refused_at_import() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().expect("a directory");
    let outside = tempfile::tempdir().expect("another directory");
    std::fs::write(outside.path().join("service"), b"\x7fELF").expect("a file elsewhere");
    std::fs::create_dir(dir.path().join("dist")).expect("dist");
    symlink(
        outside.path().join("service"),
        dir.path().join("dist/service"),
    )
    .expect("a link");
    let req = Request {
        binary: Some("dist/service"),
        ..request()
    };
    let refused = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        survey(dir.path(), &req).expect_err("refused")
    });
    assert!(
        refused.message.contains("is not a file inside the app"),
        "{}",
        refused.message
    );
    // The same file inside the app, and a link to it there, are taken.
    std::fs::remove_file(dir.path().join("dist/service")).expect("removed");
    std::fs::write(dir.path().join("dist/real"), b"\x7fELF").expect("a file inside");
    symlink("real", dir.path().join("dist/service")).expect("a link inside");
    let found = survey(dir.path(), &req).expect("read");
    assert_eq!(found.build, Build::Prebuilt("dist/service".to_owned()));
}

/// What the review measured: 80 KB of `=` as an example's value took
/// 48 seconds to read for a credential's shape. A value `[vars]` could
/// not hold is not read for one; it is named, with no value.
#[test]
fn a_value_too_long_for_vars_is_named_and_not_read_for_a_credential() {
    let dir = bot();
    let long = "=".repeat(48 * 1024);
    let jwts = "eyJ".repeat(16 * 1024);
    // One byte longer than `[vars]` holds, with a key in a query at
    // its start: what tells, without a clock, that it was not read.
    let keyed = format!("feed-host/?api-key=abc&pad={}", "x".repeat(4097 - 27));
    assert_eq!(keyed.len(), super::manifest::MAX_VAR_VALUE + 1);
    assert!(super::manifest::carries_credential(&keyed));
    std::fs::write(
        dir.path().join(".env.example"),
        format!("PADDING={long}\nHEADERS={jwts}\nFEED_URL={keyed}\nLOG_LEVEL=info\n"),
    )
    .expect("an example");
    let started = std::time::Instant::now();
    let found = survey(dir.path(), &request()).expect("read");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    // The example's plain value, and the port `.env` gives.
    assert_eq!(
        found.vars,
        [("LOG_LEVEL", "info"), ("PORT", "9090")].map(|(n, v)| (n.to_owned(), v.to_owned()))
    );
    // Named with no value, and not as a secret: nothing of them was
    // read for one.
    for name in ["PADDING", "HEADERS", "FEED_URL"] {
        assert!(
            found.unset.contains(&(name.to_owned(), ".env.example")),
            "{name}: {:?}",
            found.unset
        );
        assert!(!found.secrets.contains(&name.to_owned()), "{name}");
    }
    // One byte shorter, and the same value is read and held.
    let fits = format!("feed-host/?api-key=abc&pad={}", "x".repeat(4096 - 27));
    std::fs::write(
        dir.path().join(".env.example"),
        format!("FEED_URL={fits}\n"),
    )
    .expect("an example");
    let found = survey(dir.path(), &request()).expect("read");
    assert!(found.secrets.contains(&"FEED_URL".to_owned()));
}

/// A file saved on Windows can start with a byte order mark: the first
/// setting is read all the same.
#[test]
fn a_byte_order_mark_is_not_part_of_the_first_name() {
    assert_eq!(
        settings_of("\u{feff}LOG_LEVEL=info\nREGION=tokyo\n"),
        pairs([("LOG_LEVEL", "info"), ("REGION", "tokyo")])
    );
    let dir = bot();
    std::fs::write(
        dir.path().join(".env.example"),
        "\u{feff}LOG_LEVEL=info\nREGION=tokyo\n",
    )
    .expect("an example");
    let found = survey(dir.path(), &request()).expect("read");
    // Both of the example's, and the port `.env` gives.
    assert_eq!(
        found.vars,
        [("LOG_LEVEL", "info"), ("REGION", "tokyo"), ("PORT", "9090")]
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
    );
}

/// A quote that never closes takes the rest of its file. That is said,
/// by the setting it opens at, and the settings after it are not
/// passed over in silence.
#[test]
fn a_quote_that_never_closes_is_said() {
    let dir = bot();
    std::fs::write(
        dir.path().join(".env.example"),
        "LOG_LEVEL=info\nGREETING=\"hello\nREGION=tokyo\n",
    )
    .expect("an example");
    let found = survey(dir.path(), &request()).expect("read");
    assert_eq!(
        found.unclosed,
        [(Some("GREETING".to_owned()), ".env.example")]
    );
    assert!(
        found
            .unset
            .contains(&("GREETING".to_owned(), ".env.example"))
    );
    let said = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        super::report(&found, dir.path(), None, &[], "").text()
    });
    assert!(
        said.contains("in .env.example, the quote that opens GREETING's value never closes"),
        "{said}"
    );
    let json = super::as_json(&found, dir.path(), dir.path(), false, &[]);
    assert_eq!(
        json["unclosed"],
        serde_json::json!([{ "file": ".env.example", "name": "GREETING" }])
    );
}

/// What import says is said once. `erpc.toml` is what is read before a
/// deploy: a setting taken for a secret is named there too, since one
/// that is in neither table is one the app is deployed without.
#[test]
fn a_setting_taken_for_a_secret_is_named_in_erpc_toml() {
    let dir = bot();
    let found = survey(dir.path(), &request()).expect("read");
    let text = manifest_text(&found, Chain::Solana);
    for item_name in &found.secrets {
        assert!(text.contains(&format!("\n#   {item_name}\n")));
    }
    assert!(text.contains("# Taken for secrets"), "{text}");
    // Comments only: the file reads as it did.
    let m = Manifest::parse(&text).expect("valid");
    assert!(m.secrets.is_empty());
    // And nothing is said of secrets where none was found.
    std::fs::write(dir.path().join(".env.example"), "LOG_LEVEL=info\n").expect("an example");
    std::fs::remove_file(dir.path().join(".env")).expect("removed");
    let found = survey(dir.path(), &request()).expect("read");
    assert!(found.secrets.is_empty());
    assert!(!manifest_text(&found, Chain::Solana).contains("Taken for secrets"));
}

/// What the review found: `PORT=0` and `EXPOSE 0` stopped the import
/// with the manifest's refusal printed as Rust prints a value.
#[test]
fn what_is_not_a_port_is_skipped_and_said_plainly() {
    use erpc_core::i18n::Lang;
    assert_eq!(super::port_of("8080"), Some(8080));
    assert_eq!(super::port_of(" 65535 "), Some(65535));
    for none in ["0", "65536", "70000", "-1", "http", "", "80 80"] {
        assert_eq!(super::port_of(none), None, "{none}");
    }
    assert_eq!(
        super::exposed("FROM x\nEXPOSE 8080/tcp 9090\n"),
        (Some(8080), false)
    );
    assert_eq!(
        super::exposed("expose 0\nEXPOSE $PORT 70000 3000/udp\n"),
        (Some(3000), true)
    );
    assert_eq!(super::exposed("# EXPOSE 80\nEXPOSE 0\n"), (None, true));
    assert_eq!(super::exposed("FROM x\n"), (None, false));

    let dir = bot();
    let write = |name: &str, text: &str| {
        std::fs::write(dir.path().join(name), text).expect("a file");
    };
    // The first setting that names a port gives it; the ones that
    // name none are said, and the import goes on.
    write(
        ".env.example",
        "PORT=0\nAPI_PORT=70000\nHTTP_PORT=8081\nLISTEN_PORT=\n",
    );
    write(".env", "SERVER_PORT=not-a-port-at-all\nAPP_PORT=9000\n");
    write("Dockerfile", "FROM scratch\nEXPOSE 0\n");
    let found = survey(dir.path(), &request()).expect("read");
    assert_eq!(found.port, Some(8081));
    assert_eq!(
        found.bad_ports,
        [
            ("PORT", ".env.example"),
            ("API_PORT", ".env.example"),
            ("SERVER_PORT", ".env")
        ]
        .map(|(name, file)| (name.to_owned(), file))
    );
    // Out of `.env` a port is taken and nothing else, said or not.
    assert!(
        found
            .vars
            .contains(&("APP_PORT".to_owned(), "9000".to_owned()))
    );
    let text = manifest_text(&found, Chain::Solana);
    let said = crate::cli::i18n::speaking(Lang::En, || {
        super::report(&found, dir.path(), None, &[], "").text()
    });
    for out in [&text, &said] {
        assert!(!out.contains("not-a-port-at-all"), "{out}");
    }
    assert!(
        said.contains(".env gives SERVER_PORT something that is not a port from 1 to 65535"),
        "{said}"
    );
    assert_eq!(Manifest::parse(&text).expect("valid").run.port, Some(8081));

    // No setting names a port: the Dockerfile's, which names none.
    write(".env.example", "PORT=0\n");
    write(".env", "");
    let found = survey(dir.path(), &request()).expect("read");
    assert_eq!(found.port, None);
    assert_eq!(
        found.bad_ports,
        [("PORT", ".env.example"), ("EXPOSE", "Dockerfile")]
            .map(|(name, file)| (name.to_owned(), file))
    );
    let (_, path) = written(dir.path(), &request()).expect("written all the same");
    let m = Manifest::load(&path).expect("valid");
    assert_eq!(m.run.port, None);

    // --port 0 is refused in words, and so is a manifest check would
    // refuse: never as Rust prints a value.
    std::fs::remove_file(&path).expect("removed");
    let zero = Request {
        port: Some(0),
        ..request()
    };
    let refused = crate::cli::i18n::speaking(Lang::En, || {
        written(dir.path(), &zero).expect_err("no port")
    });
    assert_eq!(refused.message, "--port takes a port from 1 to 65535");
    write(
        "Cargo.toml",
        "[package]\nname = \"my_bot\"\n[[bin]]\nname = \"my.bot\"\npath = \"src/main.rs\"\n",
    );
    let dotted = Request {
        bin: Some("my.bot"),
        ..request()
    };
    let refused = crate::cli::i18n::speaking(Lang::En, || {
        written(dir.path(), &dotted).expect_err("a name check refuses")
    });
    assert!(
        refused.message.contains("build.bin `my.bot` must be"),
        "{}",
        refused.message
    );
    assert!(!refused.message.contains("Invalid("), "{}", refused.message);
    assert!(!path.exists(), "nothing was written");
}

#[test]
fn a_setting_is_reported_from_the_file_that_names_it() {
    let dir = bot();
    std::fs::write(dir.path().join(".env.sample"), "CLUSTER=\nRPC_URL=late\n").expect("a file");
    let found = survey(dir.path(), &request()).expect("read");
    assert_eq!(
        found.unset,
        [
            ("RPC_URL", ".env.example"),
            ("CLUSTER", ".env.sample"),
            ("REGION", ".env")
        ]
        .map(|(name, file)| (name.to_owned(), file))
    );
    let said = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        super::report(&found, dir.path(), None, &[], "").text()
    });
    assert!(
        said.contains("in .env.example, .env.sample with no value erpc could copy")
            && said.contains(": RPC_URL, CLUSTER\n"),
        "{said}"
    );
    assert!(
        said.contains("named only where erpc reads no values") && said.contains(": REGION\n"),
        "{said}"
    );
    // In erpc.toml each is a comment under the reason it has no value.
    let text = manifest_text(&found, Chain::Solana);
    let example = text
        .find("# In an example file with no value")
        .expect("said");
    let env = text
        .find("# Named only where erpc reads no values")
        .expect("said");
    let at = |name: &str| text.find(&format!("# {name} = \"\"")).expect("named");
    assert!(
        example < at("RPC_URL") && at("CLUSTER") < env && env < at("REGION"),
        "{text}"
    );
    let json = super::as_json(&found, dir.path(), dir.path(), true, &[]);
    assert_eq!(
        json["unset"],
        serde_json::json!(["RPC_URL", "CLUSTER", "REGION"])
    );
    assert_eq!(json["unset_from"]["REGION"], ".env");
    assert_eq!(json["unset_from"]["CLUSTER"], ".env.sample");
}

#[test]
fn a_manifest_with_nothing_found_is_still_one() {
    let found = Found {
        name: "plain".to_owned(),
        build: Build::Cargo { bin: None },
        vars: Vec::new(),
        unset: Vec::new(),
        secrets: Vec::new(),
        lines: Vec::new(),
        port: None,
        bad_ports: Vec::new(),
        health: None,
        key_files: Vec::new(),
        odd_keys: Vec::new(),
        served: Vec::new(),
        services: Services::default(),
        docker: false,
        unread: Vec::new(),
        unclosed: Vec::new(),
        names_only: Vec::new(),
        skipped: Vec::new(),
    };
    let m = Manifest::parse(&manifest_text(&found, Chain::Solana)).expect("valid");
    assert_eq!((m.name.as_str(), m.bin()), ("plain", "plain"));
}
