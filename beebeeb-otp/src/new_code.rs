//! A code that is not saved yet: typed in, scanned or from a link.

use std::fmt;

use zeroize::Zeroizing;

use crate::OtpError;
use crate::code::{check_options, code_at};
use crate::item::{OtpCode, OtpDetails, OtpOptions, Secret};
use crate::{base32, uri};

/// A code before it is saved. It can always make codes: key and options are checked when it is made.
#[derive(Clone)]
pub struct OtpNewCode {
    details: OtpDetails,
    issuer: String,
    options: OtpOptions,
    secret: Secret,
}

impl OtpNewCode {
    /// A typed setup key. A whole `otpauth://` link is fine too; its own options then count.
    pub fn from_key(key: &str, options: OtpOptions) -> Result<Self, OtpError> {
        if uri::is_link(key) {
            return Self::from_link(key);
        }
        check_options(&options)?;
        Self::from_parts(OtpDetails::default(), options, base32::decode(key)?)
    }

    pub fn from_link(link: &str) -> Result<Self, OtpError> {
        let link = uri::parse(link)?;
        let details = OtpDetails {
            service: link.service,
            account: link.account,
            ..OtpDetails::default()
        };
        Self::from_parts(details, link.options, link.secret)
    }

    /// The service in `details` counts as the issuer.
    pub(crate) fn from_parts(
        details: OtpDetails,
        options: OtpOptions,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<Self, OtpError> {
        check_options(&options)?;
        if secret.is_empty() || secret.len() > base32::MAX_SECRET_BYTES {
            return Err(OtpError::BadKey);
        }
        let details = details.cleaned();
        Ok(Self {
            issuer: details.service.clone(),
            details,
            options,
            secret: Secret::new(secret),
        })
    }

    /// What the link said; the service is empty when it named none.
    pub fn details(&self) -> OtpDetails {
        self.details.clone()
    }

    pub fn options(&self) -> OtpOptions {
        self.options
    }

    /// The live code, with an empty id. A counter code is the one of its first counter; nothing moves.
    pub fn preview(&self, now_ms: i64) -> OtpCode {
        // Key and options were checked, so this does not fail; an empty code is better than a crash.
        code_at("", self.secret.bytes(), &self.options, now_ms).unwrap_or_else(|_| OtpCode {
            id: String::new(),
            code: String::new(),
            next: None,
            valid_from_ms: 0,
            valid_until_ms: 0,
        })
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.secret
    }
}

impl fmt::Debug for OtpNewCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpNewCode")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}
