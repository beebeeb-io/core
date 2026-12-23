//! Plan offers for mobile (`beebeeb_account::offers`). Thin: JSON strings in and out, the Offers
//! shape of the shared-account-plans epic; no rule lives here. The app's transport sends the
//! catalog request and passes the answer back. Store products come from StoreKit, as JSON.
use beebeeb_account::offers::{self, CatalogSource, StoreProduct};

use crate::auth_flow::{AuthHttpRequest, AuthHttpResponse};

/// The store the offers are merged for: these bindings serve the iOS apps.
const PROVIDER: &str = "apple";

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum OffersFfiError {
    /// `code` is `bad_source`, `bad_products`, `bad_catalog` or `http`.
    #[error("{code}")]
    Offers { code: String },
}

fn fail(code: &str) -> OffersFfiError {
    OffersFfiError::Offers { code: code.to_owned() }
}

/// The built-in catalog, as JSON.
#[uniffi::export]
pub fn default_catalog() -> String {
    offers::default_catalog().to_json()
}

/// The request for the public plan catalog.
#[uniffi::export]
pub fn catalog_request() -> AuthHttpRequest {
    AuthHttpRequest {
        method: "GET".to_owned(),
        path: "/api/v1/billing/plans".to_owned(),
        body_json: None,
        needs_session: false,
        confirm_token: None,
        capabilities: None,
    }
}

/// The catalog JSON from the answer to [`catalog_request`].
#[uniffi::export]
pub fn parse_catalog(response: AuthHttpResponse) -> Result<String, OffersFfiError> {
    if response.status != 200 {
        return Err(fail("http"));
    }
    offers::parse_catalog(&response.body_json)
        .map(|c| c.to_json())
        .map_err(|_| fail("bad_catalog"))
}

/// Merge a catalog with the store's products. `source` is "default", "cache" or "server";
/// `app` is the app id (`pass-ios`, `mobile-ios`); `store_products_json` is a JSON array of
/// `{product_id, price, currency, display_price, trial_days}`. Returns the Offers JSON.
#[uniffi::export]
pub fn offers_merge(
    catalog_json: String,
    source: String,
    app: String,
    store_products_json: String,
) -> Result<String, OffersFfiError> {
    let source = match source.as_str() {
        "default" => CatalogSource::Default,
        "cache" => CatalogSource::Cache,
        "server" => CatalogSource::Server,
        _ => return Err(fail("bad_source")),
    };
    let catalog = offers::parse_catalog(&catalog_json).map_err(|_| fail("bad_catalog"))?;
    let products: Vec<StoreProduct> = serde_json::from_str(&store_products_json).map_err(|_| fail("bad_products"))?;
    let merged = offers::merge(&catalog, source, &app, PROVIDER, &products);
    serde_json::to_string(&merged).map_err(|_| fail("bad_catalog"))
}
