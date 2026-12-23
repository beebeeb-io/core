//! The one request a session that this process stopped using still makes: ending itself at the server.

use beebeeb_api::Endpoint;
use beebeeb_api::routes::auth::{LogoutResponse, logout, logout_keeping_installs};
use serde::Serialize;

use super::{Client, ClientError};

impl Client {
    /// Ends a session this process no longer uses with that session's own token, as a sign-out: the
    /// install of the app goes with it at the server. It is the only request a retired token makes,
    /// and its refusal raises no event: a session that is already gone is the goal.
    pub(crate) async fn end_retired_session(&self, token: &str, owner: &str) -> Result<(), ClientError> {
        self.send_on_retired(&logout(), &(), token, owner).await
    }

    /// [`Self::end_retired_session`] where nobody signs out: a vault lock, or the session a strong unlock
    /// replaced. The install stays at the server, for the next session of this app to take over.
    pub(crate) async fn end_replaced_session(&self, token: &str, owner: &str) -> Result<(), ClientError> {
        let endpoint = logout_keeping_installs();
        self.send_on_retired(&endpoint, &Default::default(), token, owner).await
    }

    async fn send_on_retired<Req: Serialize>(
        &self,
        endpoint: &Endpoint<Req, LogoutResponse>,
        body: &Req,
        token: &str,
        owner: &str,
    ) -> Result<(), ClientError> {
        let builder = self.request_builder().with_auth(token, owner);
        let request = endpoint.build(&builder, body)?;
        let answer = self.transport.send(request, endpoint.max_response_bytes()).await?;
        endpoint.parse(answer).map(|_| ()).map_err(ClientError::Api)
    }
}
