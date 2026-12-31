// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
use super::confirm::TestPerson;
use super::confirm::{Accepted, Answerer, Asked, answerer, nobody};
use super::*;

/// A session with user-api, and a way to ask the person.
pub(crate) struct Api {
    pub(super) client: AuthClient,
    pub(super) token: SecretString,
    pub(super) confirm: crate::ai::TerminalConfirm,
    /// Whether `--yes` answers what a start asks; `None` for a command that
    /// has no such flag, which a refusal then does not name.
    pub(super) yes: Option<bool>,
    /// In the session that ends what `erpc worker delete --release-server`
    /// names ([`Api::releasing`]): whether its `--yes` answers those ends.
    /// `None` elsewhere, where `--yes` answers no end.
    pub(super) release: Option<bool>,
    pub(super) accepted: Accepted,
    /// In a test, the loopback server that stands in for user-api
    /// ([`stub`]): the reads, and the pointing of a UDP Forwarding line, go
    /// to it by their path. The session's client reaches user-api alone and
    /// is never pointed elsewhere.
    #[cfg(test)]
    pub(super) stub: Option<std::net::SocketAddr>,
    /// In a test, the person at a terminal ([`Api::with_person`]). Only
    /// the offer to take up a line pointed nowhere is put to them: a
    /// stubbed session still refuses every start and every end.
    #[cfg(test)]
    pub(super) person: Option<TestPerson>,
}

impl Api {
    /// Signs in with the stored session.
    pub(crate) async fn open() -> Result<Self, CliError> {
        let client = AuthClient::new().map_err(|e| CliError::new(Code::Network, e.to_string()))?;
        let access = crate::ai::StoreAccess::open(client.clone()).map_err(|o| {
            o.error()
                .unwrap_or_else(|| CliError::new(Code::NotSignedIn, t!("worker_vps.no_session")))
        })?;
        let token = access
            .access_token()
            .await
            .map_err(|e| CliError::new(Code::NotSignedIn, e).hint(t!("worker_vps.login_hint")))?;
        Ok(Self {
            client,
            token,
            confirm: crate::ai::TerminalConfirm::default(),
            yes: None,
            release: None,
            accepted: Accepted,
            #[cfg(test)]
            stub: None,
            #[cfg(test)]
            person: None,
        })
    }

    /// The same session, with `--yes` answering what a start asks (the
    /// price of an hourly product) and the first login to a server erpc
    /// has not made key-only yet. An end it makes is still the person's to
    /// say.
    #[must_use]
    pub(crate) fn accepting(mut self, yes: bool) -> Self {
        self.yes = Some(yes);
        self
    }

    /// The same session, for what `erpc worker delete --release-server`
    /// ends (the environment's lines and its hourly server): `--yes`
    /// (`yes`) answers each end, which is said on standard error; without
    /// it each is the person's to say, at a terminal. It answers no start
    /// and no first login.
    #[must_use]
    pub(crate) fn releasing(mut self, yes: bool) -> Self {
        self.release = Some(yes);
        self
    }

    /// One that reaches nothing, for tests that never call user-api.
    #[cfg(test)]
    pub(crate) fn offline() -> Self {
        Self {
            client: AuthClient::new().expect("client"),
            token: SecretString::from(String::new()),
            confirm: crate::ai::TerminalConfirm::default(),
            yes: None,
            release: None,
            accepted: Accepted,
            stub: None,
            person: None,
        }
    }

    /// One whose reads, and whose pointing of a UDP Forwarding line, are
    /// answered by the loopback server at `stub`.
    #[cfg(test)]
    pub(crate) fn stubbed(stub: std::net::SocketAddr) -> Self {
        Self {
            stub: Some(stub),
            ..Self::offline()
        }
    }

    /// The same stubbed session, with a person at a terminal who says yes
    /// (`yes`) or no to the offer to take up a line pointed nowhere
    /// ([`take_up_unpointed`]). A start and an end are still refused
    /// before they are sent.
    #[cfg(test)]
    pub(crate) fn with_person(mut self, yes: bool) -> Self {
        self.person = Some(TestPerson {
            yes,
            asked: std::sync::Mutex::new(Vec::new()),
        });
        self
    }

    /// What the person [`Api::with_person`] gave was asked, in order.
    #[cfg(test)]
    pub(crate) fn person_asked(&self) -> Vec<String> {
        self.person
            .as_ref()
            .map_or_else(Vec::new, |p| p.asked.lock().expect("asked").clone())
    }

    /// Who is asked to take up a line pointed nowhere when the person at
    /// the terminal answers ([`Answerer::Person`]): they, or in a test the
    /// one [`Api::with_person`] gave.
    pub(super) fn person(&self) -> &dyn Confirm {
        #[cfg(test)]
        if let Some(person) = &self.person {
            return person;
        }
        &self.confirm
    }

    /// The confirmation `who` gives.
    pub(super) fn by(&self, who: Answerer) -> &dyn Confirm {
        match who {
            Answerer::Yes => &self.accepted,
            Answerer::Person => &self.confirm,
        }
    }

    /// Who answers an end: `--yes`, in a session [`Api::releasing`] made
    /// with it; else the person at the terminal, or nobody.
    pub(super) fn confirm(&self) -> Option<&dyn Confirm> {
        // A stubbed session has no one to ask, so no end gets as far as a
        // request.
        #[cfg(test)]
        if self.stub.is_some() {
            return None;
        }
        self.end_answerer(crate::account::session::has_terminal())
            .map(|who| self.by(who))
    }

    /// Who answers an end, with a person at a terminal (`terminal`) or
    /// not: `--yes`, in a session [`Api::releasing`] made with it; else the
    /// person, or nobody.
    pub(super) fn end_answerer(&self, terminal: bool) -> Option<Answerer> {
        match self.release {
            Some(yes) => answerer(Asked::Release, Some(yes), terminal),
            None => answerer(Asked::End, self.yes, terminal),
        }
    }

    /// Who answers a start: `--yes`, else the person at the terminal.
    ///
    /// # Errors
    ///
    /// With neither, what to do about it: a start is never refused with
    /// words meant for a model.
    pub(super) fn confirm_start(&self) -> Result<&dyn Confirm, CliError> {
        // Nor any start.
        #[cfg(test)]
        if self.stub.is_some() {
            return Err(nobody(Asked::Start, self.yes));
        }
        answerer(
            Asked::Start,
            self.yes,
            crate::account::session::has_terminal(),
        )
        .map(|who| self.by(who))
        .ok_or_else(|| nobody(Asked::Start, self.yes))
    }

    /// Who answers a start now: `--yes`, the person at the terminal, or
    /// nobody. A stubbed session has no terminal, unless a test gave it a
    /// person ([`Api::with_person`]).
    pub(super) fn start_answerer(&self) -> Option<Answerer> {
        #[cfg(test)]
        if self.stub.is_some() {
            return answerer(Asked::Start, self.yes, self.person.is_some());
        }
        answerer(
            Asked::Start,
            self.yes,
            crate::account::session::has_terminal(),
        )
    }

    /// Who answers the first login to a server: `--yes`, else the person
    /// at the terminal.
    ///
    /// # Errors
    ///
    /// With neither, what the login is and what to do about it: it starts
    /// nothing and has no price, and is not refused as a start is.
    pub(super) fn confirm_login(&self) -> Result<&dyn Confirm, CliError> {
        answerer(
            Asked::Login,
            self.yes,
            crate::account::session::has_terminal(),
        )
        .map(|who| self.by(who))
        .ok_or_else(|| nobody(Asked::Login, self.yes))
    }

    /// What user-api answers at `url`, one of the account's own reads.
    pub(crate) async fn read(&self, url: &str) -> Result<Value, CliError> {
        let silent = |e| CliError::new(Code::Network, t!("worker_vps.api_silent", error = e));
        #[cfg(test)]
        if let Some(stub) = self.stub {
            let (status, body) = stub::send(stub, "GET", url, None).await;
            return account::read_reply(status, &body).map_err(silent);
        }
        account::read(&self.client, &self.token, url)
            .await
            .map_err(silent)
    }

    /// Reads a UDP Forwarding `my` list, whose refusal is user-api's own
    /// word rather than a refused session.
    pub(super) async fn read_udp(&self, url: &str) -> Result<Value, erpc_api::ApiError> {
        #[cfg(test)]
        if let Some(stub) = self.stub {
            let (status, body) = stub::send(stub, "GET", url, None).await;
            return account::udp_forwarding_reply(status, &body);
        }
        account::read_udp_forwarding(&self.client, &self.token, url).await
    }

    /// Points UDP Forwarding line `number` at `destination` from `region`.
    pub(super) async fn set_udp_destination(
        &self,
        url: &str,
        number: i64,
        region: &str,
        destination: &str,
    ) -> Result<Value, erpc_api::ApiError> {
        #[cfg(test)]
        if let Some(stub) = self.stub {
            let body = account::udp_destination(number, region, destination);
            let (status, text) = stub::send(stub, "PUT", url, Some(&body)).await;
            return account::udp_forwarding_reply(status, &text);
        }
        account::set_udp_destination(&self.client, &self.token, url, number, region, destination)
            .await
    }
}
