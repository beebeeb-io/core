//! Sign in at the account page or with another device, driven over the client's transport.
//! The protocol, the keys and the error mapping are core's
//! ([`beebeeb_core::auth_flow::account_signin`]); this file only sends the requests the flow
//! hands out, gives the answers back, and installs the finished session and key the way
//! `install_new_device` does for a password sign-in.
//!
//! **New device:** [`Client::account_signin_start`] -> show [`Shown`] -> [`Client::account_signin_poll`]
//! (or [`Client::account_signin_finish_redirect`] after the browser came back) until
//! [`SignInStep::Done`] -> [`Client::account_signin_install`].
//!
//! **Approver (signed in):** [`Client::account_approval_from_scan`] / `_from_typed` /
//! `_from_authorize_url` -> [`AccountApprovalProgress::Review`] -> [`Client::account_approval_approve`]
//! or [`Client::account_approval_deny`].
//!
//! **A device that was signed out:** [`AccountSigninError::DeviceRevoked`] says what [`Client::device_revoked`]
//! says of every other call, for the same session and by the same rule. The app then does what it always
//! does: it deletes its own data of the account and calls [`Client::leave_revoked_device`], never
//! `sign_out_this_app`. Any other 401, a 5xx or no network keeps everything on the device.
//!
//! Never log a code, QR text, token, key or callback address: nothing here does.
use beebeeb_api::ApiError;
pub use beebeeb_core::auth_flow::account_signin::{
    Approval, ApprovalStep, ClientInfo, DenyReason, EndReason, Measured, RequestFacts, Shown, SignIn, SignInStep,
    SignedIn,
};
use beebeeb_core::auth_flow::{AuthFlowError, HttpRequest, HttpResponse};

use super::*;

/// Why a sign-in or approval call failed.
#[derive(Debug, thiserror::Error)]
pub enum AccountSigninError {
    /// Somebody signed this device out: [`Client::device_revoked`] is true
    /// ([`Client::leave_revoked_device`]).
    #[error("this device was signed out of the account")]
    DeviceRevoked,
    /// The flow refused or could not read an answer.
    #[error(transparent)]
    Flow(#[from] AuthFlowError),
    #[error(transparent)]
    Client(#[from] ClientError),
    /// Installing the finished session failed.
    #[error(transparent)]
    Install(AuthError),
    /// The account page's session is a cookie: a key client has no use for it.
    #[error("the finished sign-in has no session token")]
    NoSessionToken,
}

/// One sign-in of this device, between [`Client::account_signin_start`] and its end.
pub struct AccountSignInRun {
    flow: SignIn,
    generation: u64,
}

impl std::fmt::Debug for AccountSignInRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountSignInRun")
    }
}

/// One approval, between the first look-up and its end.
pub struct AccountApprovalRun {
    approval: Approval,
    generation: u64,
}

impl std::fmt::Debug for AccountApprovalRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountApprovalRun")
    }
}

impl AccountApprovalRun {
    /// The facts to review, once the request was looked up.
    pub fn facts(&self) -> Option<&RequestFacts> {
        self.approval.facts()
    }

    /// After a denial or [`EndReason::ProductOff`] ended the approval: where to send the browser,
    /// when it is the one on the new device and the app there has a return address.
    pub fn denied_redirect_to(&self) -> Option<&str> {
        self.approval.denied_redirect_to()
    }

    /// Drops the copy of the account key that an approval without an answer still holds, for an app
    /// that stopped waiting for [`Client::account_approval_approve`] or is locked. The approval
    /// goes back to the review.
    pub fn cancel(&mut self) {
        self.approval.cancel();
    }
}

/// Where an approval stands. Requests in between are sent by the client.
#[derive(Debug)]
pub enum AccountApprovalProgress {
    /// The new device has not answered the typed code yet, or the server did not answer: call
    /// [`Client::account_approval_poll`] after `secs`.
    WaitForDevice {
        secs: u64,
    },
    /// Show the facts (measured apart from what the device says; warn when `same_network` is
    /// false), then the device's own user check, then approve or deny.
    Review(Box<RequestFacts>),
    /// Approved. With a redirect (the new device is on the account page's browser), send the
    /// browser to `redirect_to`.
    Approved {
        redirect_to: Option<String>,
    },
    Ended(EndReason),
}

/// Seconds until the next try after a server error or no network, when the server names none.
#[cfg(feature = "shares")]
const RETRY_SECS: u64 = 2;

/// Seconds until the next try for an error that says nothing of the request itself; `None` for any
/// other error.
#[cfg(feature = "shares")]
fn retry_after(error: &AccountSigninError) -> Option<u64> {
    match error {
        AccountSigninError::Flow(AuthFlowError::RateLimited { retry_after_secs }) => Some(*retry_after_secs),
        AccountSigninError::Flow(AuthFlowError::Server { status }) if *status >= 500 => Some(RETRY_SECS),
        AccountSigninError::Client(ClientError::Transport(_)) => Some(RETRY_SECS),
        _ => None,
    }
}

#[cfg(feature = "shares")]
impl Client {
    /// Sends one request of the account sign-in flow and gives the flow the answer whatever its
    /// status. The `/oauth/...` requests go out as forms with no credential; the approver's
    /// requests carry this app's session.
    async fn account_signin_send(
        &self,
        request: HttpRequest,
        generation: u64,
    ) -> Result<HttpResponse, AccountSigninError> {
        self.execute_share_flow(request, generation)
            .await
            .map_err(|error| self.account_signin_refused(error))
    }

    /// Starts a sign-in on this device: asks the server for a request and returns what to show
    /// (the QR text, the 12-character code and, with a redirect address, the authorize address).
    pub async fn account_signin_start(
        &self,
        info: ClientInfo,
    ) -> Result<(AccountSignInRun, Shown), AccountSigninError> {
        let generation = self.generation();
        let (mut flow, request) = SignIn::start(info)?;
        let response = self.account_signin_send(request, generation).await?;
        let shown = flow.on_started(response)?;
        Ok((AccountSignInRun { flow, generation }, shown))
    }

    /// One poll of the token route. `Waiting { secs }`: poll again after `secs`.
    pub async fn account_signin_poll(&self, run: &mut AccountSignInRun) -> Result<SignInStep, AccountSigninError> {
        let request = run.flow.poll()?;
        let response = self.account_signin_send(request, run.generation).await?;
        Ok(run.flow.on_token(response))
    }

    /// The browser came back to the registered redirect address: collect with the code and the
    /// PKCE verifier this run made. A callback that is not for this run is refused by the flow.
    pub async fn account_signin_finish_redirect(
        &self,
        run: &mut AccountSignInRun,
        callback_url: &str,
    ) -> Result<SignInStep, AccountSigninError> {
        let request = run.flow.finish_redirect(callback_url)?;
        let response = self.account_signin_send(request, run.generation).await?;
        Ok(run.flow.on_token(response))
    }

    /// Looks up the request in a scanned QR (`beebeeb-link:v3:…`).
    pub async fn account_approval_from_scan(
        &self,
        scanned: &str,
    ) -> Result<(AccountApprovalRun, AccountApprovalProgress), AccountSigninError> {
        let (approval, request) = Approval::from_scan(scanned)?;
        self.account_approval_begin(approval, request).await
    }

    /// Looks up the request behind a typed 12-character code (Station's 8 characters: no key
    /// moves). Only the first 4 of 12 characters reach the server. Once the request was found the
    /// run stays usable: a server error or no network is `WaitForDevice`, because the same code typed
    /// again would be a second guess and end the request.
    pub async fn account_approval_from_typed(
        &self,
        typed: &str,
    ) -> Result<(AccountApprovalRun, AccountApprovalProgress), AccountSigninError> {
        let (approval, request) = Approval::from_typed(typed)?;
        self.account_approval_begin(approval, request).await
    }

    /// Looks up the request behind an authorize address (`{page}/authorize?request=…#<QR text>`).
    pub async fn account_approval_from_authorize_url(
        &self,
        url: &str,
    ) -> Result<(AccountApprovalRun, AccountApprovalProgress), AccountSigninError> {
        let (approval, request) = Approval::from_authorize_url(url)?;
        self.account_approval_begin(approval, request).await
    }

    async fn account_approval_begin(
        &self,
        approval: Approval,
        request: HttpRequest,
    ) -> Result<(AccountApprovalRun, AccountApprovalProgress), AccountSigninError> {
        self.person_call(crate::LockedAction::ApproveDevice)?;
        let mut run = AccountApprovalRun {
            approval,
            generation: self.generation(),
        };
        let response = self.account_signin_send(request, run.generation).await?;
        let step = run.approval.on_response(response)?;
        match self.account_approval_settle(&mut run, step).await {
            Ok(progress) => Ok((run, progress)),
            Err(error) => match retry_after(&error) {
                Some(secs) if run.approval.poll().is_ok() => Ok((run, AccountApprovalProgress::WaitForDevice { secs })),
                _ => Err(error),
            },
        }
    }

    /// After `WaitForDevice { secs }`: asks for the new device's answer again. After a server error or
    /// no network the run is still good: call this again.
    pub async fn account_approval_poll(
        &self,
        run: &mut AccountApprovalRun,
    ) -> Result<AccountApprovalProgress, AccountSigninError> {
        self.person_call(crate::LockedAction::ApproveDevice)?;
        let request = run.approval.poll()?;
        let response = self.account_signin_send(request, run.generation).await?;
        let step = run.approval.on_response(response)?;
        self.account_approval_settle(run, step).await
    }

    /// Approves with this app's own account key: proves it holds the key for this request,
    /// seals it to the new device and sends the approval. Only after `Review` and the device's
    /// own user check. Needs the vault open. When the first request got no answer or an error, the key
    /// is dropped and the approval is back at the review: call this again, or deny.
    pub async fn account_approval_approve(
        &self,
        run: &mut AccountApprovalRun,
    ) -> Result<AccountApprovalProgress, AccountSigninError> {
        self.person_call(crate::LockedAction::ApproveDevice)?;
        let key = self.session_key()?;
        let account_id = self.authenticated_owner()?;
        let request = run.approval.approve(key.master_key(), &account_id)?;
        let sent = self.account_signin_send(request, run.generation).await;
        let response = sent.inspect_err(|_| run.approval.cancel())?;
        let step = run.approval.on_response(response)?;
        self.account_approval_settle(run, step).await
    }

    /// Approves a Station request, where no key moves, with an `X-Confirm-Token` of purpose
    /// `device_approval` bound to this request.
    pub async fn account_approval_approve_without_key(
        &self,
        run: &mut AccountApprovalRun,
        confirm_token: &str,
        name: Option<&str>,
    ) -> Result<AccountApprovalProgress, AccountSigninError> {
        self.person_call(crate::LockedAction::ApproveDevice)?;
        let request = run.approval.approve_without_key(confirm_token, name)?;
        let response = self.account_signin_send(request, run.generation).await?;
        let step = run.approval.on_response(response)?;
        self.account_approval_settle(run, step).await
    }

    /// Says no. After `Ended`, [`AccountApprovalRun::denied_redirect_to`]. On an error the server
    /// may not have the refusal: call this again.
    pub async fn account_approval_deny(
        &self,
        run: &mut AccountApprovalRun,
        reason: DenyReason,
    ) -> Result<AccountApprovalProgress, AccountSigninError> {
        self.person_call(crate::LockedAction::ApproveDevice)?;
        let request = run.approval.deny(reason)?;
        let response = self.account_signin_send(request, run.generation).await?;
        let step = run.approval.on_response(response)?;
        self.account_approval_settle(run, step).await
    }

    /// Sends what the flow asks for until it has something for the person.
    async fn account_approval_settle(
        &self,
        run: &mut AccountApprovalRun,
        mut step: ApprovalStep,
    ) -> Result<AccountApprovalProgress, AccountSigninError> {
        loop {
            match step {
                ApprovalStep::Send(request) => {
                    let response = self.account_signin_send(request, run.generation).await?;
                    step = run.approval.on_response(response)?;
                }
                ApprovalStep::WaitForDevice { secs } => return Ok(AccountApprovalProgress::WaitForDevice { secs }),
                ApprovalStep::Review(facts) => return Ok(AccountApprovalProgress::Review(facts)),
                ApprovalStep::Approved { redirect_to } => {
                    return Ok(AccountApprovalProgress::Approved { redirect_to });
                }
                ApprovalStep::Ended(reason) => return Ok(AccountApprovalProgress::Ended(reason)),
            }
        }
    }
}

impl Client {
    /// `DeviceRevoked` only when the server said it of the session this app holds: what it says of an
    /// older session, or of one that a password change ended here, is an ordinary error.
    fn account_signin_refused(&self, error: ClientError) -> AccountSigninError {
        let said = matches!(&error, ClientError::Api(ApiError::Server(server))
            if server.status == 401 && server.is_code("device_revoked"));
        if said && self.device_revoked() {
            AccountSigninError::DeviceRevoked
        } else {
            AccountSigninError::Client(error)
        }
    }

    /// Installs a finished sign-in as `install_new_device` installs a password sign-in: the
    /// session is proven with the key, this device is reported, and the session and key are
    /// saved. Then offer in-app unlock.
    pub async fn account_signin_install(
        &self,
        signed_in: SignedIn,
        api_url: &str,
        store: &dyn SecretStore,
    ) -> Result<InstalledSession, AccountSigninError> {
        let SignedIn {
            session_token,
            account_id,
            email,
            master_key,
            ..
        } = signed_in;
        let session_token = session_token.ok_or(AccountSigninError::NoSessionToken)?;
        let accepted = PasswordAccepted {
            session_token,
            canonical_email: canonical_email(&email),
            owner: account_id,
            key_state: SessionKeyState::Unknown,
            legacy_upgrade_required: false,
            factor_satisfied: false,
            email_code_satisfied: false,
            authenticator_required: false,
            hardware_id: None,
            hardware_identity_secret: None,
            screen_check: None,
        };
        let ready = ReadyNewDevice {
            accepted,
            master_key,
            email_code_ticket: None,
        };
        // The strong install, as a password sign-in uses it (it is exempt from the lock gate: its
        // proof is stronger than the screen lock). Called by path: it is not a gated call.
        Client::install_new_device(self, ready, api_url, store)
            .await
            .map_err(|error| match error {
                AuthError::Client(client) => self.account_signin_refused(client),
                other => AccountSigninError::Install(other),
            })
    }
}
