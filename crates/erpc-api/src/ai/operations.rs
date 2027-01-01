// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Answer, Refusal, Value};

/// Applies one event to `answer`, calling `on_text` with any new text.
///
/// # Errors
///
/// Returns the `type` of an `error` event, or why the stream cannot be
/// read.
pub fn apply(
    answer: &mut Answer,
    event: &str,
    data: &str,
    on_text: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let Ok(value) = serde_json::from_str::<Value>(data) else {
        return Ok(());
    };
    let kind = value.get("type").and_then(Value::as_str).unwrap_or(event);
    let index = value
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|i| usize::try_from(i).ok());
    match kind {
        "message_start" => {
            answer.input_tokens = value
                .pointer("/message/usage/input_tokens")
                .and_then(Value::as_u64);
            answer.cache_read_tokens = value
                .pointer("/message/usage/cache_read_input_tokens")
                .and_then(Value::as_u64);
        }
        "content_block_start" => {
            if let (Some(index), Some(block)) = (index, value.get("content_block")) {
                while answer.content.len() <= index {
                    answer.content.push(Value::Null);
                }
                answer.content[index] = block.clone();
            }
        }
        "content_block_delta" => {
            let block = index.and_then(|i| answer.content.get_mut(i));
            let delta = value.get("delta");
            match delta.and_then(|d| d.get("type")).and_then(Value::as_str) {
                Some("text_delta") => {
                    let text = delta
                        .and_then(|d| d.get("text"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if let Some(block) = block {
                        append(block, "text", text);
                    }
                    answer.text.push_str(text);
                    on_text(text);
                }
                // The rest add to a field of the block: the delta's field,
                // and the block's. A tool call's input arrives as pieces of
                // JSON text, kept aside until the block ends.
                kind => {
                    let fields = match kind {
                        Some("thinking_delta") => Some(("thinking", "thinking")),
                        Some("signature_delta") => Some(("signature", "signature")),
                        Some("input_json_delta") => Some(("partial_json", PARTIAL_INPUT)),
                        _ => None,
                    };
                    if let (Some(block), Some((from, to))) = (block, fields)
                        && let Some(text) = delta.and_then(|d| d.get(from)).and_then(Value::as_str)
                    {
                        append(block, to, text);
                    }
                }
            }
        }
        "content_block_stop" => {
            if let Some(Value::Object(block)) = index.and_then(|i| answer.content.get_mut(i))
                && let Some(Value::String(json)) = block.remove(PARTIAL_INPUT)
                && !json.is_empty()
            {
                let input = serde_json::from_str::<Value>(&json)
                    .map_err(|_| "a tool call's input was not JSON".to_owned())?;
                block.insert("input".to_owned(), input);
            }
        }
        "message_delta" => {
            answer.stop_reason = value
                .pointer("/delta/stop_reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if answer.stop_reason.as_deref() == Some("refusal") {
                let detail = |field: &str| {
                    value
                        .pointer(&format!("/delta/stop_details/{field}"))
                        .and_then(Value::as_str)
                        .map(printable)
                };
                answer.refusal = Some(Refusal {
                    category: detail("category"),
                    explanation: detail("explanation"),
                });
            }
            answer.output_tokens = value
                .pointer("/usage/output_tokens")
                .and_then(Value::as_u64);
        }
        "error" => {
            // Its kind only: the message is the provider's, in its words.
            let kind = value
                .pointer("/error/type")
                .and_then(Value::as_str)
                .unwrap_or("error");
            return Err(printable(kind));
        }
        _ => {}
    }
    Ok(())
}

/// Where a tool call's input collects while it streams. Not a field of
/// the chat format: removed when the block ends.
pub(super) const PARTIAL_INPUT: &str = "erpc_partial_input";

/// Appends `text` to the string field `field` of a content block.
pub(super) fn append(block: &mut Value, field: &str, text: &str) {
    if let Some(object) = block.as_object_mut() {
        let current = object
            .entry(field)
            .or_insert_with(|| Value::String(String::new()));
        if let Value::String(s) = current {
            s.push_str(text);
        }
    }
}

/// A message from the server, cut to one printable line.
pub(super) fn printable(text: &str) -> String {
    text.chars()
        .filter(|&c| !c.is_control() && !crate::reorders(c))
        .take(300)
        .collect()
}

/// Why ERPC AI could not answer, as a person can act on it.
///
/// Built from the refusal's status and kind, never from its words: a
/// provider's or a proxy's message is theirs, names them, and can say more
/// than a user should see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChatTrouble {
    /// ERPC's security check stopped the request before it was read.
    Blocked,
    /// The account's tokens do not cover the request.
    NoTokens,
    /// The same on the Free plan, whose tokens are never reset: buying tokens
    /// or starting a plan is the way on.
    NoTokensFree,
    /// ERPC AI is paused for this account, and only ERPC can lift it.
    Suspended,
    /// Paused because the plan ended or was cancelled: buying tokens or
    /// starting a plan lifts it.
    PlanOver,
    /// Paused because a payment for the plan failed: paying lifts it.
    Unpaid,
    /// The conversation is too long to send.
    TooLong,
    /// ERPC AI is busy or briefly unavailable.
    Busy,
    /// The request was not accepted as it was sent.
    NotAccepted,
    /// Anything else.
    Failed,
}
