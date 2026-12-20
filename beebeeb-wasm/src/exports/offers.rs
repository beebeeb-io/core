//! WASM surface for plan offers (`beebeeb_account::offers`). Thin: JSON strings in and out, the
//! Offers shape of the shared-account-plans epic; no rule lives here. JS sends the catalog request
//! with `fetch` and feeds the answer back. Errors are thrown as a code (`bad_source`,
//! `bad_products`, `bad_catalog`, `http`).
use beebeeb_account::offers::{self, CatalogSource, StoreProduct};
use wasm_bindgen::prelude::*;

use super::auth_flow::to_js;

const PROVIDER: &str = "apple";

/// The built-in catalog, as JSON.
#[wasm_bindgen(js_name = defaultCatalog)]
pub fn default_catalog() -> String {
    offers::default_catalog().to_json()
}

/// The request for the public plan catalog: `{method, path, body, needsSession}`.
#[wasm_bindgen(js_name = catalogRequest)]
pub fn catalog_request() -> Result<JsValue, JsError> {
    to_js(&serde_json::json!({
        "method": "GET",
        "path": "/api/v1/billing/plans",
        "needsSession": false,
    }))
}

/// The catalog JSON from the answer to `catalogRequest`.
#[wasm_bindgen(js_name = parseCatalog)]
pub fn parse_catalog(status: u16, body: &str) -> Result<String, JsError> {
    if status != 200 {
        return Err(JsError::new("http"));
    }
    offers::parse_catalog(body)
        .map(|c| c.to_json())
        .map_err(|_| JsError::new("bad_catalog"))
}

/// Merge a catalog with the store's products (see the uniffi `offers_merge`). Returns Offers JSON.
#[wasm_bindgen(js_name = offersMerge)]
pub fn offers_merge(catalog_json: &str, source: &str, app: &str, store_products_json: &str) -> Result<String, JsError> {
    let source = match source {
        "default" => CatalogSource::Default,
        "cache" => CatalogSource::Cache,
        "server" => CatalogSource::Server,
        _ => return Err(JsError::new("bad_source")),
    };
    let catalog = offers::parse_catalog(catalog_json).map_err(|_| JsError::new("bad_catalog"))?;
    let products: Vec<StoreProduct> =
        serde_json::from_str(store_products_json).map_err(|_| JsError::new("bad_products"))?;
    let merged = offers::merge(&catalog, source, app, PROVIDER, &products);
    serde_json::to_string(&merged).map_err(|_| JsError::new("bad_catalog"))
}
