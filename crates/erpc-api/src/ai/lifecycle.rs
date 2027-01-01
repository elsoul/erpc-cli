// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Answer, ApiError, Audience, AuthClient, CHAT_URL, ChatRequest, ChatTrouble, Lang, SecretString,
    SseParser, Value, apply, printable,
};

impl ChatTrouble {
    /// What happened and what to do, in `lang`.
    #[must_use]
    pub const fn text(self, lang: Lang) -> &'static str {
        match lang {
            Lang::En => self.en(),
            Lang::Ja => self.ja(),
            Lang::Zh => self.zh(),
            Lang::Ru => self.ru(),
        }
    }

    pub(super) const fn en(self) -> &'static str {
        match self {
            Self::Blocked => {
                "ERPC's security check stopped this request. If the conversation quotes commands, start a new one with /new and try again."
            }
            Self::NoTokens => {
                "Your ERPC AI tokens do not cover this request. Add tokens in the ERPC dashboard, or wait for the next reset. A long conversation sends more with every message: /new starts a short one, which may still fit."
            }
            Self::NoTokensFree => {
                "Your ERPC AI tokens do not cover this request. Buy tokens or start a plan in the ERPC dashboard. If some are left, /new starts a short conversation, which may still fit."
            }
            Self::Suspended => "ERPC AI is paused for this account. Please contact ERPC support.",
            Self::PlanOver => {
                "Your ERPC AI plan has ended. Buy tokens or start a plan in the ERPC dashboard to use ERPC AI again."
            }
            Self::Unpaid => {
                "ERPC AI is paused because a payment for your plan failed. Pay it in the ERPC dashboard to use ERPC AI again."
            }
            Self::TooLong => "This conversation is too long to send. Start a new one with /new.",
            Self::Busy => "ERPC AI is busy right now. Please try again in a moment.",
            Self::NotAccepted => {
                "ERPC AI could not process this request. Try again, or start a new conversation with /new."
            }
            Self::Failed => "ERPC AI ran into an error. Please try again.",
        }
    }

    pub(super) const fn ja(self) -> &'static str {
        match self {
            Self::Blocked => {
                "ERPC のセキュリティチェックでリクエストが止められました。会話にコマンドが含まれている場合は、/new で新しい会話を始めてお試しください。"
            }
            Self::NoTokens => {
                "ERPC AI のトークンが足りません。ERPC のダッシュボードでトークンを追加するか、次のリセットをお待ちください。長い会話はメッセージごとに多く消費します。/new で新しい会話にすると、残りで足りることがあります。"
            }
            Self::NoTokensFree => {
                "ERPC AI のトークンが足りません。ERPC のダッシュボードでトークンを購入するか、プランを始めてください。トークンが残っていれば、/new で新しい会話にすると足りることがあります。"
            }
            Self::Suspended => {
                "このアカウントでは ERPC AI が一時停止されています。ERPC サポートにお問い合わせください。"
            }
            Self::PlanOver => {
                "ERPC AI のプランが終了しています。ERPC のダッシュボードでトークンを購入するか、プランを始めると、また使えます。"
            }
            Self::Unpaid => {
                "プランのお支払いが完了していないため、ERPC AI が一時停止されています。ERPC のダッシュボードでお支払いを済ませると、また使えます。"
            }
            Self::TooLong => "会話が長くなりすぎて送れません。/new で新しい会話を始めてください。",
            Self::Busy => "ERPC AI が混み合っています。少し待ってからもう一度お試しください。",
            Self::NotAccepted => {
                "このリクエストは処理できませんでした。もう一度送るか、/new で新しい会話を始めてお試しください。"
            }
            Self::Failed => "ERPC AI でエラーが発生しました。もう一度お試しください。",
        }
    }

    pub(super) const fn zh(self) -> &'static str {
        match self {
            Self::Blocked => {
                "ERPC 的安全检查拦截了此请求。如果对话中引用了命令，请用 /new 开始新对话后重试。"
            }
            Self::NoTokens => {
                "ERPC AI 的 Token 不足以完成此请求。请在 ERPC 控制台添加 Token，或等待下次重置。对话越长，每条消息消耗越多：用 /new 开始新对话，剩余的 Token 可能仍然够用。"
            }
            Self::NoTokensFree => {
                "ERPC AI 的 Token 不足以完成此请求。请在 ERPC 控制台购买 Token 或开通套餐。如果还有剩余 Token，用 /new 开始新对话可能仍然够用。"
            }
            Self::Suspended => "此账户的 ERPC AI 已暂停。请联系 ERPC 支持。",
            Self::PlanOver => {
                "您的 ERPC AI 套餐已结束。请在 ERPC 控制台购买 Token 或开通套餐，即可继续使用。"
            }
            Self::Unpaid => {
                "套餐付款失败，ERPC AI 已暂停。请在 ERPC 控制台完成付款，即可继续使用。"
            }
            Self::TooLong => "对话太长，无法发送。请用 /new 开始新对话。",
            Self::Busy => "ERPC AI 当前繁忙，请稍后重试。",
            Self::NotAccepted => "ERPC AI 无法处理此请求。请重试，或用 /new 开始新对话。",
            Self::Failed => "ERPC AI 出错了，请重试。",
        }
    }

    pub(super) const fn ru(self) -> &'static str {
        match self {
            Self::Blocked => {
                "Проверка безопасности ERPC остановила этот запрос. Если в разговоре цитируются команды, начните новый с /new и повторите."
            }
            Self::NoTokens => {
                "Токенов ERPC AI не хватает на этот запрос. Добавьте токены в панели ERPC или дождитесь следующего сброса. Длинный разговор расходует больше на каждое сообщение: новый, начатый с /new, может уложиться в остаток."
            }
            Self::NoTokensFree => {
                "Токенов ERPC AI не хватает на этот запрос. Купите токены или подключите план в панели ERPC. Если токены ещё остались, новый короткий разговор, начатый с /new, может уложиться в остаток."
            }
            Self::Suspended => {
                "ERPC AI приостановлен для этой учётной записи. Обратитесь в поддержку ERPC."
            }
            Self::PlanOver => {
                "Ваш план ERPC AI закончился. Купите токены или подключите план в панели ERPC, чтобы снова пользоваться ERPC AI."
            }
            Self::Unpaid => {
                "ERPC AI приостановлен: платёж за план не прошёл. Оплатите его в панели ERPC, чтобы снова пользоваться ERPC AI."
            }
            Self::TooLong => "Разговор слишком длинный, чтобы его отправить. Начните новый с /new.",
            Self::Busy => "ERPC AI сейчас перегружен. Повторите чуть позже.",
            Self::NotAccepted => {
                "ERPC AI не смог обработать этот запрос. Повторите или начните новый разговор с /new."
            }
            Self::Failed => "В ERPC AI произошла ошибка. Повторите попытку.",
        }
    }

    /// The text with the status and the reference ERPC support asks for.
    #[must_use]
    pub fn line(self, status: u16, reference: Option<&str>, lang: Lang) -> String {
        let text = self.text(lang);
        match (lang, reference) {
            (Lang::En, Some(r)) => format!("{text} (error {status}, reference {r})"),
            (Lang::En, None) => format!("{text} (error {status})"),
            (Lang::Ja, Some(r)) => format!("{text}（エラー {status}・参照 ID {r}）"),
            (Lang::Ja, None) => format!("{text}（エラー {status}）"),
            (Lang::Zh, Some(r)) => format!("{text}（错误 {status}，参考 ID {r}）"),
            (Lang::Zh, None) => format!("{text}（错误 {status}）"),
            (Lang::Ru, Some(r)) => format!("{text} (ошибка {status}, номер обращения {r})"),
            (Lang::Ru, None) => format!("{text} (ошибка {status})"),
        }
    }

    /// From the status alone.
    pub(super) const fn of_status(status: u16) -> Self {
        match status {
            413 => Self::TooLong,
            429 | 500..=599 => Self::Busy,
            400..=499 => Self::NotAccepted,
            _ => Self::Failed,
        }
    }

    /// From the `type` of an error in the chat format, which user-api
    /// passes on from the provider and which can end a stream.
    pub(super) fn of_provider_kind(kind: &str) -> Option<Self> {
        match kind {
            "rate_limit_error" | "overloaded_error" | "api_error" | "timeout_error" => {
                Some(Self::Busy)
            }
            "request_too_large" => Some(Self::TooLong),
            _ => None,
        }
    }

    /// From one of user-api's own error codes.
    pub(super) fn of_code(code: &str) -> Option<Self> {
        match code {
            "ai_token_limit_reached" => Some(Self::NoTokens),
            "ai_suspended" => Some(Self::Suspended),
            "request_too_large" => Some(Self::TooLong),
            _ => None,
        }
    }

    /// An empty balance, by the `plan` the refusal names.
    pub(super) fn of_empty(plan: Option<&str>) -> Self {
        match plan {
            Some("free" | "freeAuth") => Self::NoTokensFree,
            _ => Self::NoTokens,
        }
    }

    /// From the `suspended_reason` of an `ai_suspended` refusal. A reason
    /// this version does not know, or none, is one for ERPC support.
    pub(super) fn of_suspension(reason: Option<&str>, plan: Option<&str>) -> Self {
        match reason {
            Some("balance") => Self::of_empty(plan),
            Some("canceled" | "plan_ended") => Self::PlanOver,
            Some("payment_failed") => Self::Unpaid,
            _ => Self::Suspended,
        }
    }
}

/// What the firewall's block page says; the other error pages in front of
/// user-api (a 5xx from the origin, a rate limit) do not.
pub(super) const BLOCK_PAGE_MARKS: [&str; 2] =
    ["Attention Required! | Cloudflare", "you have been blocked"];

/// The error for a refused chat request, from its status and body. `ray`
/// is the reply's `cf-ray` header, when it has one: it is on every reply on
/// this host, user-api's own included, and finds the request in the logs.
pub(super) fn refusal(status: u16, text: &str, ray: Option<String>, model: &str) -> ApiError {
    let parsed = serde_json::from_str::<Value>(text).ok();
    let field = |pointer: &str| {
        parsed
            .as_ref()
            .and_then(|v| v.pointer(pointer))
            .and_then(Value::as_str)
    };
    if status == 400 && field("/error") == Some("model_not_allowed") {
        return ApiError::ModelNotAllowed(model.to_owned());
    }
    let trouble = if parsed.is_none() {
        let blocked = status == 403
            && ray.is_some()
            && text.trim_start().starts_with('<')
            && BLOCK_PAGE_MARKS.iter().any(|mark| text.contains(mark));
        if blocked {
            ChatTrouble::Blocked
        } else {
            ChatTrouble::of_status(status)
        }
    } else if matches!(status, 429 | 500..=599) {
        // Whatever it says, it is worth waiting for: "no allocation right
        // now" comes back as a 503 under the same code as "no tokens".
        ChatTrouble::Busy
    } else {
        // user-api's own refusals carry a code in `error`. One it passes on
        // from the provider is in the chat format's error shape,
        // `{"type":"error","error":{"type":…,"message":…}}`.
        field("/error")
            .and_then(ChatTrouble::of_code)
            .map(|trouble| match trouble {
                ChatTrouble::Suspended => {
                    ChatTrouble::of_suspension(field("/suspended_reason"), field("/plan"))
                }
                ChatTrouble::NoTokens => ChatTrouble::of_empty(field("/plan")),
                other => other,
            })
            .or_else(|| field("/error/type").and_then(ChatTrouble::of_provider_kind))
            .unwrap_or_else(|| ChatTrouble::of_status(status))
    };
    ApiError::Chat {
        trouble,
        status,
        reference: ray,
    }
}

/// Sends the conversation and streams the answer through `on_text`.
///
/// `request.messages` is the conversation so far, in the chat format,
/// ending with the user's turn.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] for a refused session,
/// [`ApiError::ModelNotAllowed`] for a model the service does not offer,
/// [`ApiError::Chat`] for any other refusal or an error inside the answer,
/// and [`ApiError::Malformed`] when the stream breaks.
pub async fn chat(
    client: &AuthClient,
    access_token: &SecretString,
    request: &ChatRequest<'_>,
    on_text: &mut dyn FnMut(&str),
) -> Result<Answer, ApiError> {
    let body =
        serde_json::to_vec(&request.body()).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let mut reply = client
        .post_json_streaming(Audience::AuthApi, CHAT_URL, access_token, body)
        .await?;
    match reply.status {
        200 => {}
        401 => return Err(ApiError::Unauthorized),
        status => {
            let ray = reply.header("cf-ray").map(printable);
            let text = reply.text().await;
            return Err(refusal(status, &text, ray, request.model));
        }
    }
    let mut parser = SseParser::default();
    let mut answer = Answer::default();
    while let Some(chunk) = reply.next_chunk().await.map_err(ApiError::Malformed)? {
        for (event, data) in parser.push(&chunk) {
            apply(&mut answer, &event, &data, on_text).map_err(|kind| ApiError::Chat {
                trouble: ChatTrouble::of_provider_kind(&kind).unwrap_or(ChatTrouble::Failed),
                status: 200,
                reference: None,
            })?;
        }
    }
    Ok(answer)
}
