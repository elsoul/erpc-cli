// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{ApiError, Audience, AuthClient, SecretString, USAGE_URL, Value, json};

/// The account's AI plan, as `GET /v3/ai/usage` reports it.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub struct Usage {
    /// The plan's key: `free`, `freeAuth`, `developer`, `business`, `pro`,
    /// or one of those with `Hourly` after it.
    pub ai_plan: String,
    /// Tokens left to use.
    pub remaining_tokens: f64,
    /// The plan's allowance, bonus included.
    pub max_tokens: f64,
    /// Whether the account is suspended from AI use.
    #[serde(default)]
    pub suspended: bool,
}

/// Fetches the account's AI plan and remaining tokens.
///
/// # Errors
///
/// Returns [`ApiError`] when the request fails or the reply cannot be read.
pub async fn usage(client: &AuthClient, access_token: &SecretString) -> Result<Usage, ApiError> {
    let (status, body) = client
        .get_with_token(Audience::AuthApi, USAGE_URL, access_token)
        .await?;
    match status {
        200 => parse_usage(&body),
        401 | 403 => Err(ApiError::Unauthorized),
        other => Err(ApiError::Status(other)),
    }
}

/// Reads the plan out of `{"success": true, "message": {...}}`.
pub(super) fn parse_usage(body: &str) -> Result<Usage, ApiError> {
    let value: Value =
        serde_json::from_str(body).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let object = value.get("message").unwrap_or(&value);
    serde_json::from_value(object.clone()).map_err(|e| ApiError::Malformed(e.to_string()))
}

/// A model size. The service names its models by size and decides itself
/// which model each size is: this client asks for a size, never a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    /// The quickest.
    Small,
    /// Between small and large.
    Medium,
    /// The one ordinary turns use.
    Large,
    /// The most capable, which uses more of the plan per token.
    Xlarge,
}

impl Size {
    /// Every size, smallest first.
    pub const ALL: [Self; 4] = [Self::Small, Self::Medium, Self::Large, Self::Xlarge];

    /// The name a person types: `small`, `medium`, `large` or `xlarge`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
            Self::Xlarge => "xlarge",
        }
    }

    /// What a request's `model` says for it.
    #[must_use]
    pub const fn model(self) -> &'static str {
        match self {
            Self::Small => "erpc-ai-small",
            Self::Medium => "erpc-ai-medium",
            Self::Large => "erpc-ai-large",
            Self::Xlarge => "erpc-ai-xlarge",
        }
    }
}

impl core::str::FromStr for Size {
    type Err = String;

    /// A size by its name, `xlarge`, or by its model, `erpc-ai-xlarge`,
    /// in any case.
    fn from_str(text: &str) -> Result<Self, String> {
        let text = text.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|size| text == size.name() || text == size.model())
            .ok_or_else(|| {
                let names: Vec<&str> = Self::ALL.iter().map(|size| size.name()).collect();
                format!("{text}: not one of {}", names.join(", "))
            })
    }
}

/// The large model, for ordinary turns.
pub const DEFAULT_MODEL: &str = Size::Large.model();

/// The small model, for small talk. The large model thinks before every
/// answer, which is wasted on a greeting; this one answers at once.
pub const QUICK_MODEL: &str = Size::Small.model();

/// No model at all, which every version of the service answers with its
/// recommended one. Asked for when a size is turned down; the request then
/// carries no `model` field.
pub const FALLBACK_MODEL: &str = "";

/// How hard the model works on a turn, as the chat endpoint names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effort {
    /// Quick replies: greetings, thanks, one-line facts.
    Low,
    /// Ordinary questions.
    Medium,
    /// Operations where a mistake costs something.
    High,
}

impl Effort {
    /// The API's name for it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// One request: what to send, and how hard to think about it.
#[derive(Debug, Clone)]
pub struct ChatRequest<'a> {
    /// The system prompt, as text blocks; the last one is marked for the
    /// prompt cache.
    pub system: &'a [String],
    /// The conversation, ending with the user's turn.
    pub messages: &'a [Value],
    /// The model.
    pub model: &'a str,
    /// The longest answer asked for, in tokens.
    pub max_tokens: u32,
    /// How hard to think.
    pub effort: Effort,
    /// Whether to think at all before answering. Off is the fastest reply.
    pub thinking: bool,
    /// Tools the model may call, as the chat endpoint takes them (`name`,
    /// `description`, `input_schema`). Empty sends none. The gateway takes
    /// only tools the caller runs: tools the service would run itself are
    /// refused.
    pub tools: &'a [Value],
}

/// The conversation with a cache breakpoint on its last message, so the
/// history up to it is read from the cache on the next turn instead of
/// processed again.
pub(super) fn with_history_breakpoint(messages: &[Value]) -> Vec<Value> {
    let mut out = messages.to_vec();
    if let Some(last) = out.last_mut() {
        let content = last.get("content").cloned().unwrap_or(Value::Null);
        let mut blocks = match content {
            Value::String(text) => vec![json!({ "type": "text", "text": text })],
            Value::Array(blocks) => blocks,
            _ => return out,
        };
        if let Some(Value::Object(block)) = blocks.last_mut() {
            block.insert("cache_control".to_owned(), json!({ "type": "ephemeral" }));
        }
        last["content"] = Value::Array(blocks);
    }
    out
}

impl ChatRequest<'_> {
    /// The request body.
    #[must_use]
    pub fn body(&self) -> Value {
        let last = self.system.len().saturating_sub(1);
        let system: Vec<Value> = self
            .system
            .iter()
            .enumerate()
            .map(|(n, text)| {
                if n == last {
                    // Cached across turns: the prompt is the same each time,
                    // so after the first turn it is not read again.
                    json!({ "type": "text", "text": text, "cache_control": { "type": "ephemeral" } })
                } else {
                    json!({ "type": "text", "text": text })
                }
            })
            .collect();
        let mut body = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "stream": true,
            "messages": with_history_breakpoint(self.messages),
        });
        if self.model.is_empty()
            && let Some(fields) = body.as_object_mut()
        {
            fields.remove("model");
        }
        if self.thinking {
            // Thought, but not shown: the console prints the answer only,
            // and a summary streamed first would only delay it.
            body["thinking"] = json!({ "type": "adaptive", "display": "omitted" });
            body["output_config"] = json!({ "effort": self.effort.as_str() });
        }
        if !self.tools.is_empty() {
            body["tools"] = Value::Array(self.tools.to_vec());
        }
        body
    }
}

/// One finished answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// The text of the answer.
    pub text: String,
    /// Every content block, as the model produced it: thinking (with its
    /// signature), text, tool calls with their input, and anything else.
    /// This, not `text`, goes back into the history -- models that think
    /// expect their thinking blocks returned unchanged on the next turn.
    pub content: Vec<Value>,
    /// Why it ended, as the stream said: `end_turn`, `max_tokens`,
    /// `refusal`, …
    pub stop_reason: Option<String>,
    /// Why the model declined, when `stop_reason` is `refusal`.
    pub refusal: Option<Refusal>,
    /// Tokens read and written, when the stream said.
    pub input_tokens: Option<u64>,
    /// Tokens read from the prompt cache.
    pub cache_read_tokens: Option<u64>,
    /// Tokens written.
    pub output_tokens: Option<u64>,
}

/// A refusal's details, as the stream gave them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refusal {
    /// The category, when there is one: `cyber`, `bio`, …
    pub category: Option<String>,
    /// A sentence for a person, when there is one.
    pub explanation: Option<String>,
}

/// Splits a server-sent event stream into `(event, data)` pairs as bytes
/// arrive.
///
/// Kept as bytes until an event is complete: a chunk can end inside a
/// character, and decoding each chunk on its own would turn the halves of
/// one into two replacement characters.
#[derive(Debug, Default)]
pub struct SseParser {
    pub(super) pending: Vec<u8>,
}

impl SseParser {
    /// Feeds bytes in, and returns every event they complete.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<(String, String)> {
        // A carriage return is only ever part of a line ending: the data
        // is JSON, which writes one inside a string as `\r`.
        self.pending
            .extend(bytes.iter().copied().filter(|&b| b != b'\r'));
        let mut events = Vec::new();
        while let Some(end) = self.pending.windows(2).position(|w| w == b"\n\n") {
            let raw: Vec<u8> = self.pending.drain(..end + 2).collect();
            let block = String::from_utf8_lossy(&raw[..end]);
            let mut event = String::from("message");
            let mut data = Vec::new();
            for line in block.lines() {
                if let Some(v) = line.strip_prefix("event:") {
                    v.trim().clone_into(&mut event);
                } else if let Some(v) = line.strip_prefix("data:") {
                    data.push(v.strip_prefix(' ').unwrap_or(v).to_owned());
                }
            }
            if !data.is_empty() {
                events.push((event, data.join("\n")));
            }
        }
        events
    }
}
