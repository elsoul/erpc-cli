// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Access, ApiError, ChatRequest, Future, MAX_ROUNDS, SecretString, Session, SessionEvent, Turn,
    Value, Watched, describe, json, t,
};

impl<A: Access> Session<A> {
    /// Asks the model, runs the tools it calls and hands back what they
    /// returned, until it answers. `text` is the user's question, which
    /// decides the model for the whole turn.
    pub(super) async fn run(
        &mut self,
        text: &str,
        abort: impl Future<Output = ()>,
        emit: &mut dyn FnMut(SessionEvent),
    ) -> Turn {
        let mut policy = self.turn_policy(text);
        let tools = crate::tools::definitions();
        tokio::pin!(abort);
        for _ in 0..MAX_ROUNDS {
            let token = match self.access.access_token().await {
                Ok(token) => {
                    self.turn_token = Some(token.clone());
                    token
                }
                Err(message) => {
                    emit(SessionEvent::Error { message });
                    return Turn::Failed;
                }
            };
            let answer = match self
                .ask(text, &mut policy, &token, &tools, &mut abort, emit)
                .await
            {
                None => {
                    emit(SessionEvent::Aborted { reason: None });
                    return Turn::Aborted;
                }
                Some(Err(e)) => {
                    emit(SessionEvent::Error {
                        message: describe(&e),
                    });
                    return Turn::Failed;
                }
                Some(Ok(answer)) if answer.stop_reason.as_deref() == Some("refusal") => {
                    let refusal = answer.refusal.unwrap_or_default();
                    emit(SessionEvent::Refusal {
                        category: refusal.category,
                        explanation: refusal.explanation,
                    });
                    return Turn::Failed;
                }
                Some(Ok(answer)) => answer,
            };
            // The blocks as produced, thinking and its signature included:
            // the next request hands them back unchanged.
            let is_call = |b: &Value| b.get("type").and_then(Value::as_str) == Some("tool_use");
            let calling = answer.stop_reason.as_deref() == Some("tool_use");
            // A call in an answer that stopped for another reason (cut off
            // at its length) is never run, and a call left without its
            // result would make the API refuse the conversation from then
            // on: it is not kept.
            let content: Vec<Value> = answer
                .content
                .into_iter()
                .filter(|b| !b.is_null() && (calling || !is_call(b)))
                .collect();
            let calls: Vec<Value> = content.iter().filter(|b| is_call(b)).cloned().collect();
            let says_something = content.iter().any(|b| {
                b.get("type").and_then(Value::as_str) == Some("text")
                    && b.get("text")
                        .and_then(Value::as_str)
                        .is_some_and(|t| !t.trim().is_empty())
            });
            // The API refuses an empty message, so an empty answer is
            // recorded as saying so.
            let content = if !calls.is_empty() || says_something {
                Value::Array(content)
            } else if answer.text.trim().is_empty() {
                json!("(no answer)")
            } else {
                json!(answer.text)
            };
            self.history
                .push(json!({ "role": "assistant", "content": content }));
            emit(SessionEvent::Usage {
                input_tokens: answer.input_tokens,
                cache_read_tokens: answer.cache_read_tokens,
                output_tokens: answer.output_tokens,
            });
            if answer.stop_reason.as_deref() != Some("tool_use") || calls.is_empty() {
                if answer.stop_reason.as_deref() == Some("max_tokens") {
                    emit(SessionEvent::Error {
                        message: t!("session.cut_off"),
                    });
                }
                emit(SessionEvent::Complete);
                return Turn::Answered;
            }
            let (results, stopped) = self.call_tools(calls, &token, &mut abort, emit).await;
            self.history
                .push(json!({ "role": "user", "content": results }));
            if stopped {
                emit(SessionEvent::Aborted { reason: None });
                return Turn::Aborted;
            }
        }
        emit(SessionEvent::Error {
            message: t!("session.too_many_rounds", rounds = MAX_ROUNDS),
        });
        Turn::Failed
    }

    /// Summarises the turns before the last few and goes on from the
    /// summary. When there are none to summarise, or no summary can be
    /// had, the older tool results are cut short instead and a summary is
    /// not tried again until the history grows. `None` only when `abort`
    /// came first.
    pub(super) async fn compact<F: Future<Output = ()>>(
        &mut self,
        abort: &mut core::pin::Pin<&mut F>,
        emit: &mut dyn FnMut(SessionEvent),
    ) -> Option<()> {
        let summarised = self.summarise(abort, emit).await?;
        // With no summary, or turns kept that are long by themselves: cut
        // them short, and wait for growth before summarising again.
        self.compact_not_before =
            if !summarised || crate::compact::size(&self.history) > crate::compact::COMPACT_AT {
                crate::compact::shrink(&mut self.history);
                crate::compact::size(&self.history) + crate::compact::RETRY_AFTER
            } else {
                0
            };
        Some(())
    }

    /// The summary step of [`Self::compact`]: whether it was done; `None`
    /// when `abort` came first.
    pub(super) async fn summarise<F: Future<Output = ()>>(
        &mut self,
        abort: &mut core::pin::Pin<&mut F>,
        emit: &mut dyn FnMut(SessionEvent),
    ) -> Option<bool> {
        let Some(at) = crate::compact::cut(&self.history) else {
            return Some(false);
        };
        let Ok(token) = self.access.access_token().await else {
            return Some(false);
        };
        let system = vec!["You summarise conversations for the ERPC assistant.".to_owned()];
        let messages = vec![json!({
            "role": "user",
            "content": format!(
                "{}\n\n<conversation>\n{}</conversation>",
                crate::compact::INSTRUCTIONS,
                crate::compact::transcript(&self.history[..at])
            ),
        })];
        let request = ChatRequest {
            system: &system,
            messages: &messages,
            model: if self.sizes_refused {
                erpc_api::ai::FALLBACK_MODEL
            } else {
                erpc_api::ai::QUICK_MODEL
            },
            max_tokens: 1500,
            effort: erpc_api::ai::Effort::Low,
            thinking: false,
            tools: &[],
        };
        let mut quiet = |_: &str| {};
        let chat = erpc_api::ai::chat(&self.client, &token, &request, &mut quiet);
        tokio::pin!(chat);
        let result = tokio::select! {
            result = &mut chat => result,
            () = abort.as_mut() => return None,
        };
        let summary = match result {
            Ok(answer)
                if answer.stop_reason.as_deref() != Some("refusal")
                    && !answer.text.trim().is_empty() =>
            {
                answer.text
            }
            _ => return Some(false),
        };
        let kept = self.history.split_off(at);
        self.archived.append(&mut self.history);
        self.history = crate::compact::rebuilt(&summary, &kept);
        emit(SessionEvent::Compacted { messages: at });
        Some(true)
    }

    /// One request, streamed through `emit`; none when `abort` came first.
    pub(super) async fn ask<F: Future<Output = ()>>(
        &mut self,
        text: &str,
        policy: &mut crate::policy::TurnPolicy,
        token: &SecretString,
        tools: &[Value],
        abort: &mut core::pin::Pin<&mut F>,
        emit: &mut dyn FnMut(SessionEvent),
    ) -> Option<Result<erpc_api::ai::Answer, ApiError>> {
        loop {
            // The request borrows the session and `emit` until it ends here.
            let result = {
                let mut on_text = |text: &str| {
                    emit(SessionEvent::TextDelta {
                        text: text.to_owned(),
                    });
                };
                let request = ChatRequest {
                    system: &self.system,
                    messages: &self.history,
                    model: policy.model,
                    max_tokens: policy.max_tokens,
                    effort: policy.effort,
                    thinking: policy.thinking,
                    tools,
                };
                let chat = erpc_api::ai::chat(&self.client, token, &request, &mut on_text);
                tokio::pin!(chat);
                tokio::select! {
                    result = &mut chat => Some(result),
                    () = abort.as_mut() => None,
                }
            };
            if matches!(result, Some(Err(ApiError::ModelNotAllowed(_)))) {
                let (again, turned_down) = self.on_not_offered(text, policy);
                if let Some(size) = turned_down {
                    emit(SessionEvent::SizeRefused {
                        size: size.name().to_owned(),
                    });
                }
                if again {
                    continue;
                }
            }
            self.settled |= policy.model != erpc_api::ai::QUICK_MODEL;
            return result;
        }
    }

    /// Runs the tools the model called, in order, and returns their
    /// results as `tool_result` blocks, one for each call, and whether
    /// `abort` came first. Calls not run then say so; a tool the person
    /// already said yes to is waited for, as what it sends cannot be called
    /// back (a start, a payment, a change to a server).
    pub(super) async fn call_tools<F: Future<Output = ()>>(
        &self,
        calls: Vec<Value>,
        token: &SecretString,
        abort: &mut core::pin::Pin<&mut F>,
        emit: &mut dyn FnMut(SessionEvent),
    ) -> (Vec<Value>, bool) {
        let mut results = Vec::with_capacity(calls.len());
        let mut stopped = false;
        for call in calls {
            let field = |name: &str| {
                call.get(name)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            let (id, name) = (field("id"), field("name"));
            if stopped {
                results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": id,
                    "content": "not run: the user stopped the turn",
                    "is_error": true,
                }));
                continue;
            }
            emit(SessionEvent::ToolUseStart {
                id: id.clone(),
                name: name.clone(),
                args: call.get("input").cloned().unwrap_or_else(|| json!({})),
            });
            let input = call.get("input").cloned().unwrap_or_else(|| json!({}));
            let said_yes = core::cell::Cell::new(false);
            let watched = self.confirm.as_deref().map(|inner| Watched {
                inner,
                said_yes: &said_yes,
            });
            let tool = crate::tools::run(
                &name,
                &input,
                &self.client,
                token,
                self.helpers(watched.as_ref().map(|w| w as &dyn crate::confirm::Confirm)),
            );
            tokio::pin!(tool);
            let finished = tokio::select! {
                result = &mut tool => Some(result),
                () = abort.as_mut() => None,
            };
            let result = if let Some(result) = finished {
                result
            } else {
                stopped = true;
                // A command is stopped as Ctrl-C would stop it in a
                // terminal: dropping it kills it.
                if said_yes.get() && name != "run_command" {
                    emit(SessionEvent::ToolProgress {
                        label: t!("session.finishing"),
                    });
                    tool.await
                } else {
                    Err("stopped by the user before it finished".to_owned())
                }
            };
            let ok = result.is_ok();
            // Sent to the AI service with the conversation, so its secrets
            // are masked first; the person is shown what is sent.
            let content = crate::secrets::tool_result(&result.unwrap_or_else(|why| why));
            emit(SessionEvent::ToolResult {
                id: id.clone(),
                ok,
                content: content.clone(),
            });
            let mut block = json!({ "type": "tool_result", "tool_use_id": id, "content": content });
            if !ok {
                block["is_error"] = json!(true);
            }
            results.push(block);
        }
        (results, stopped)
    }
}
