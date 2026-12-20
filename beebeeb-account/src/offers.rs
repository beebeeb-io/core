//! Plan catalog and store offers (task 05 fills the bodies).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::{AccountHttp, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreProduct {
    pub product_id: String,
    /// Decimal string, e.g. "4.99".
    pub price: String,
    pub currency: String,
    pub display_price: String,
    pub trial_days: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CatalogSource {
    Default,
    Cache,
    Server,
}

/// The public plan catalog (shape filled by task 05).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    pub default_plan: String,
}

/// Offers: the JSON that crosses to Swift (task 05 fixes the fields).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Offers {
    pub v: u32,
    pub source: CatalogSource,
    pub default_plan: String,
}

impl Catalog {
    pub fn to_json(&self) -> String {
        todo!()
    }
}

pub fn default_catalog() -> Catalog {
    todo!()
}

pub fn parse_catalog(_json: &str) -> Result<Catalog> {
    todo!()
}

pub async fn fetch_catalog<H: AccountHttp>(_http: &H) -> Result<Catalog> {
    todo!()
}

pub fn merge(
    _catalog: &Catalog,
    _source: CatalogSource,
    _app: &str,
    _provider: &str,
    _products: &[StoreProduct],
) -> Offers {
    todo!()
}
