// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Delivery, Pace, deliver, transfer_message};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::sync::{Arc, Mutex};

const QUICK: Pace = Pace {
    every: std::time::Duration::from_millis(5),
    at_most: std::time::Duration::from_millis(400),
};

/// A JSON-RPC server on loopback for one test. `answer` gets each
/// request's method and gives the `result` to answer with as JSON text,
/// `Err` text for a JSON-RPC error, or `None` to drop the connection
/// with no answer, as a timeout or a broken connection leaves it.
/// Returns its URL and the methods asked, in order.
fn rpc_server(
    answer: impl Fn(&str, usize) -> Option<Result<String, String>> + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            if reader.read_exact(&mut body).is_err() {
                continue;
            }
            let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let method = request["method"].as_str().unwrap().to_owned();
            let nth = {
                let mut seen = seen.lock().unwrap();
                seen.push(method.clone());
                seen.iter().filter(|m| **m == method).count()
            };
            let body = match answer(&method, nth) {
                None => continue,
                Some(Ok(result)) => format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#),
                // A message that starts with `gateway:` comes with the
                // code a proxy uses; any other with a node's refusal.
                Some(Err(message)) => format!(
                    r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{},"message":"{message}"}}}}"#,
                    if message.starts_with("gateway:") {
                        -32_603
                    } else {
                        -32_002
                    }
                ),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (format!("http://127.0.0.1:{port}"), asked)
}

const CONFIRMED: &str = r#"{"value":[{"err":null,"confirmationStatus":"confirmed"}]}"#;
const NO_TRACE: &str = r#"{"value":[null]}"#;

/// The case that sent SOL twice: the RPC forwards the transfer and the
/// answer never arrives. It is not called unsent; it is followed by its
/// own signature and found on the chain.
#[tokio::test]
async fn a_send_that_got_no_answer_is_followed_and_found_landed() {
    let (url, asked) = rpc_server(|method, nth| match method {
        "sendTransaction" => None,
        "getSignatureStatuses" if nth < 3 => Some(Ok(NO_TRACE.to_owned())),
        "getSignatureStatuses" => Some(Ok(CONFIRMED.to_owned())),
        _ => Some(Ok("10".to_owned())),
    });
    let end = deliver(&url, &[1, 2, 3], "SiG", Some(100), QUICK).await;
    assert_eq!(end, Delivery::Confirmed);
    let asked = asked.lock().unwrap();
    // Sent once: nothing here signs or sends a second time.
    assert_eq!(asked.iter().filter(|m| *m == "sendTransaction").count(), 1);
}

/// The same silence, and the chain never shows the transfer: only once
/// its blockhash is past is it said not to have been made.
#[tokio::test]
async fn a_send_that_got_no_answer_is_unsent_only_once_its_blockhash_is_past() {
    let (url, asked) = rpc_server(|method, nth| match method {
        "getSignatureStatuses" => Some(Ok(NO_TRACE.to_owned())),
        // Two looks inside the blockhash's life, then past it.
        "getBlockHeight" => Some(Ok(if nth < 3 { "100" } else { "101" }.to_owned())),
        // The send gets no answer.
        _ => None,
    });
    let end = deliver(&url, &[1, 2, 3], "SiG", Some(100), QUICK).await;
    assert_eq!(end, Delivery::Expired);
    let asked = asked.lock().unwrap();
    assert_eq!(asked.iter().filter(|m| *m == "getBlockHeight").count(), 3);
    // The last word is the chain's: asked once more after the height.
    assert_eq!(
        asked.last().map(String::as_str),
        Some("getSignatureStatuses")
    );
}

/// Past the blockhash, a transfer that landed in its last block is
/// still found, by the look taken after the height.
#[tokio::test]
async fn a_transfer_that_landed_in_its_last_block_is_not_called_expired() {
    let (url, _) = rpc_server(|method, nth| match method {
        "getSignatureStatuses" if nth < 2 => Some(Ok(NO_TRACE.to_owned())),
        "getSignatureStatuses" => Some(Ok(CONFIRMED.to_owned())),
        "getBlockHeight" => Some(Ok("101".to_owned())),
        // The send gets no answer.
        _ => None,
    });
    let end = deliver(&url, &[1, 2, 3], "SiG", Some(100), QUICK).await;
    assert_eq!(end, Delivery::Confirmed);
}

/// With an RPC that says nothing at all, nothing is known: neither
/// landed nor unsent.
#[tokio::test]
async fn an_rpc_that_stays_silent_leaves_the_transfer_unknown() {
    let (url, _) = rpc_server(|_, _| None);
    let end = deliver(&url, &[1, 2, 3], "SiG", Some(100), QUICK).await;
    assert_eq!(end, Delivery::Unknown);
}

/// An error from something between here and the node, a gateway that
/// gave up waiting, says nothing of the transfer: it is followed by its
/// signature like a send that got no answer, and found landed.
#[tokio::test]
async fn a_send_answered_with_a_gateways_error_is_followed_and_found_landed() {
    let (url, asked) = rpc_server(|method, nth| match method {
        "sendTransaction" => Some(Err("gateway: upstream timed out".to_owned())),
        "getSignatureStatuses" if nth < 2 => Some(Ok(NO_TRACE.to_owned())),
        "getSignatureStatuses" => Some(Ok(CONFIRMED.to_owned())),
        _ => Some(Ok("10".to_owned())),
    });
    let end = deliver(&url, &[1, 2, 3], "SiG", Some(100), QUICK).await;
    assert_eq!(end, Delivery::Confirmed);
    let asked = asked.lock().unwrap();
    assert_eq!(asked.iter().filter(|m| *m == "sendTransaction").count(), 1);
}

/// The node's own refusal of the transaction is the one case where
/// nothing went out, and it is not waited on.
#[tokio::test]
async fn a_send_the_rpc_refused_sent_nothing() {
    let (url, asked) = rpc_server(|method, _| match method {
        "sendTransaction" => Some(Err("Blockhash not found".to_owned())),
        _ => Some(Ok(CONFIRMED.to_owned())),
    });
    let end = deliver(&url, &[1, 2, 3], "SiG", Some(100), QUICK).await;
    assert_eq!(end, Delivery::Refused("Blockhash not found".to_owned()));
    assert_eq!(*asked.lock().unwrap(), ["sendTransaction"]);
}

/// A transfer that landed and failed is the chain's refusal, with its
/// reason, whatever the RPC answered to the send.
#[tokio::test]
async fn a_transfer_that_failed_on_the_chain_says_why() {
    let (url, _) = rpc_server(|method, _| {
        match method {
            "sendTransaction" => Some(Ok(r#""an-answer-that-is-not-read""#.to_owned())),
            "getSignatureStatuses" => Some(Ok(
                r#"{"value":[{"err":{"InstructionError":[0,"Custom"]},"confirmationStatus":"processed"}]}"#.to_owned(),
            )),
            _ => None,
        }
    });
    let end = deliver(&url, &[1, 2, 3], "SiG", Some(100), QUICK).await;
    assert_eq!(
        end,
        Delivery::Failed(r#"{"InstructionError":[0,"Custom"]}"#.to_owned())
    );
}

#[test]
fn a_transfer_message_is_laid_out_as_the_system_program_reads_it() {
    let from = [1_u8; 32];
    let to = [2_u8; 32];
    let blockhash = [3_u8; 32];
    let m = transfer_message(&from, &to, &blockhash, 1_500_000_000);
    assert_eq!(m.len(), 150);
    // One signer, one read-only unsigned account (the program); three keys.
    assert_eq!(&m[..4], &[1, 0, 1, 3]);
    assert_eq!(&m[4..36], &from);
    assert_eq!(&m[36..68], &to);
    assert_eq!(&m[68..100], &[0_u8; 32]);
    assert_eq!(&m[100..132], &blockhash);
    // One instruction: program index 2, accounts 0 and 1, 12 bytes of data.
    assert_eq!(&m[132..138], &[1, 2, 2, 0, 1, 12]);
    assert_eq!(&m[138..142], &2_u32.to_le_bytes());
    assert_eq!(&m[142..150], &1_500_000_000_u64.to_le_bytes());
}

#[tokio::test]
async fn access_enabled_refuses_secret_put_before_touching_stores_and_omits_missing_in_list() {
    use super::{Sources, Value, list, put_from};
    use crate::account::commands::Outcome;
    use crate::cli::error::{CliError, Code};
    use crate::worker::secrets::Store;
    use crate::worker::vps::Tried;
    use crate::worker::{Dir, StoreFlag};
    use zeroize::Zeroizing;

    struct UnreachableSources;
    impl Sources for UnreachableSources {
        fn store(&self, _: Option<StoreFlag>, _: Option<&str>) -> Result<Store, String> {
            panic!("store must not be chosen when [access] forbids secret put")
        }
        fn typed(&self, _: &str) -> Result<Zeroizing<String>, CliError> {
            panic!("secret value must not be prompted when [access] forbids secret put")
        }
        #[allow(
            clippy::unused_async_trait_impl,
            reason = "trait method is async; panics synchronously if called"
        )]
        async fn account(&self) -> Result<Tried, CliError> {
            panic!("account keys must not be fetched when [access] forbids secret put")
        }
    }

    let tmp = tempfile::tempdir().expect("dir");
    std::fs::write(
            tmp.path().join("erpc.toml"),
            "name = \"bot\"\nchain = \"solana\"\n\
             [run]\nrequires = [\"ANTHROPIC_AUTH_TOKEN\", \"ERPC_API_KEY\", \"CUSTOM_API_SECRET\"]\n\
             [access]\nai = true\nai_monthly_cap_tokens = 500000\nrpc = true\n\
             [env.prod]\naccount = true\n",
        )
        .expect("write erpc.toml");
    let dir = Dir::at(tmp.path());

    for (forbidden, how) in [
        ("ERPC_API_KEY", Value::Account),
        ("ANTHROPIC_AUTH_TOKEN", Value::Typed),
        ("ANTHROPIC_API_KEY", Value::Typed),
        ("ERPC_AI_TOKEN", Value::Generated),
        ("SOLANA_RPC_ENDPOINT", Value::Typed),
        ("ANTHROPIC_BASE_URL", Value::Typed),
    ] {
        let Err(err) = put_from(
            &UnreachableSources,
            &dir,
            forbidden,
            (None, None),
            false,
            how,
        )
        .await
        else {
            panic!("{forbidden} must be refused");
        };
        assert_eq!(err.code, Code::Usage, "{forbidden}: {err:?}");
        assert!(
            err.message.contains("conflicts with [access]"),
            "{forbidden}: {}",
            err.message
        );
    }

    let Outcome::Done(listed) = list(false, &dir) else {
        panic!("list failed");
    };
    assert!(listed.contains("CUSTOM_API_SECRET"), "{listed}");
    assert!(!listed.contains("ANTHROPIC_AUTH_TOKEN"), "{listed}");
    assert!(!listed.contains("ERPC_API_KEY"), "{listed}");
}
