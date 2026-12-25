//! Plan catalog and store offers: the server's public plan list merged with the store's products.
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.
//!
//! Money: prices are decimal strings end to end; every sum here is integer maths on a scaled
//! mantissa (no floats). A price that does not parse makes its period unpriced (never a guess).

use crate::{AccountError, AccountHttp, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const DEFAULT_CATALOG_JSON: &str = include_str!("../data/default_catalog.json");
const FALLBACK_DEFAULT_PLAN: &str = "basic";
/// The stores a plan can be sold through, as `store_products` names them.
const PROVIDERS: [&str; 2] = ["apple", "google_play"];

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

/// Store product ids of one plan for one app: the id of each period.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodIds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yearly: Option<String>,
}

/// One plan of the public catalog (the fields of `GET /v1/billing/plans` this crate reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogPlan {
    pub id: String,
    pub name: String,
    pub storage_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_order: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_rank: Option<i32>,
    #[serde(default)]
    pub features: Vec<String>,
    /// `{provider: {app: {monthly, yearly}}}`; absent or null when the plan has no store rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_products: Option<BTreeMap<String, BTreeMap<String, PeriodIds>>>,
}

/// The public plan catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(default = "fallback_default_plan")]
    pub default_plan: String,
    #[serde(default)]
    pub plans: Vec<CatalogPlan>,
}

fn fallback_default_plan() -> String {
    FALLBACK_DEFAULT_PLAN.to_string()
}

/// Offers: the JSON that crosses to Swift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offers {
    pub v: u32,
    pub source: CatalogSource,
    pub default_plan: String,
    pub plans: Vec<OfferPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferPlan {
    pub id: String,
    pub name: String,
    pub storage_bytes: u64,
    pub storage_amount: String,
    pub storage_unit: String,
    pub sort_order: i32,
    pub features: Vec<String>,
    /// True when the app sells the plan and every period has a store price.
    pub available: bool,
    /// Whole percent a year saves against 12 months; null when yearly is not cheaper.
    pub savings_percent: Option<u32>,
    pub periods: Vec<OfferPeriod>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferPeriod {
    /// "monthly" or "yearly".
    pub period: String,
    pub product_id: String,
    pub price: Option<String>,
    pub currency: Option<String>,
    pub display_price: Option<String>,
    /// Price per month, two decimals (the yearly price / 12).
    pub per_month: Option<String>,
    pub trial_days: Option<u32>,
}

impl Catalog {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("catalog serialises")
    }
}

/// The built-in catalog: the seeded starter 100 GB / basic 200 GB / pro 1 TB, default basic,
/// with both apps' Apple ids.
pub fn default_catalog() -> Catalog {
    parse_catalog(DEFAULT_CATALOG_JSON).expect("built-in catalog parses")
}

/// Parse the server's answer (or this crate's own `to_json`). Unknown keys are ignored; a
/// missing `store_products` or `default_plan` is tolerated.
pub fn parse_catalog(json: &str) -> Result<Catalog> {
    serde_json::from_str(json).map_err(|e| AccountError::Format(format!("catalog: {e}")))
}

pub async fn fetch_catalog<H: AccountHttp>(http: &H) -> Result<Catalog> {
    let (status, body) = http.request("GET", "/v1/billing/plans", None).await?;
    if status != 200 {
        return Err(AccountError::Http { status, body });
    }
    parse_catalog(&body)
}

// ---- decimal maths (no floats) ----

/// A non-negative decimal: `mant / 10^scale`.
#[derive(Clone, Copy)]
struct Dec {
    mant: u128,
    scale: u32,
}

impl Dec {
    fn parse(s: &str) -> Option<Dec> {
        let s = s.trim();
        let (int, frac) = match s.split_once('.') {
            Some((i, f)) => (i, f),
            None => (s, ""),
        };
        let digits_ok = |x: &str| x.bytes().all(|b| b.is_ascii_digit());
        if int.is_empty() || !digits_ok(int) || !digits_ok(frac) || frac.len() > 12 || int.len() > 15 {
            return None;
        }
        let mant: u128 = format!("{int}{frac}").parse().ok()?;
        Some(Dec {
            mant,
            scale: frac.len() as u32,
        })
    }

    fn at(self, scale: u32) -> u128 {
        self.mant * 10u128.pow(scale - self.scale)
    }
}

/// Whole percent a year (`yearly`) saves against 12 months of `monthly`, half up; None when
/// the year is not cheaper (or the monthly price is zero).
fn savings_percent(monthly: Dec, yearly: Dec) -> Option<u32> {
    let s = monthly.scale.max(yearly.scale);
    let a = monthly.at(s) * 12;
    let b = yearly.at(s);
    if a == 0 || b >= a {
        return None;
    }
    Some(((200 * (a - b) + a) / (2 * a)) as u32)
}

/// `yearly / 12` to two decimals, half up.
fn per_month(yearly: Dec) -> String {
    let d = 10u128.pow(yearly.scale);
    let cents = (200 * yearly.mant + 12 * d) / (24 * d);
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// Storage as the paywall draws it: "100" "GB", "200" "GB", "1" "TB" (decimal units).
fn storage_parts(bytes: u64) -> (String, String) {
    let (div, unit) = if bytes >= 1_000_000_000_000 {
        (10_000_000_000u64, "TB")
    } else {
        (10_000_000u64, "GB")
    };
    // hundredths of the unit, half up
    let h = (bytes + div / 2) / div;
    let amount = if h % 100 == 0 {
        format!("{}", h / 100)
    } else if h % 10 == 0 {
        format!("{}.{}", h / 100, (h % 100) / 10)
    } else {
        format!("{}.{:02}", h / 100, h % 100)
    };
    (amount, unit.to_string())
}

/// Whether `provider` is a store this crate knows.
pub fn is_provider(provider: &str) -> bool {
    PROVIDERS.contains(&provider)
}

/// The product ids of one plan for one app in one store; `None` when it has none.
fn store_ids<'a>(plan: &'a CatalogPlan, app: &str, provider: &str) -> Option<&'a PeriodIds> {
    plan.store_products
        .as_ref()
        .and_then(|p| p.get(provider))
        .and_then(|a| a.get(app))
        .filter(|ids| ids.monthly.is_some() || ids.yearly.is_some())
}

/// Merge the catalog with the store's products for one app and provider. An app that sells there
/// gets the plans it sells. An app without products gets every plan of the catalog, with no periods
/// and `available` false: it can name the plans and sells none.
pub fn merge(catalog: &Catalog, source: CatalogSource, app: &str, provider: &str, products: &[StoreProduct]) -> Offers {
    let sells = catalog
        .plans
        .iter()
        .any(|plan| store_ids(plan, app, provider).is_some());
    let none = PeriodIds::default();
    let mut plans: Vec<OfferPlan> = Vec::new();
    for (index, plan) in catalog.plans.iter().enumerate() {
        let ids = match store_ids(plan, app, provider) {
            Some(ids) => ids,
            None if sells => continue,
            None => &none,
        };
        let mut periods = Vec::new();
        let mut dec: [Option<Dec>; 2] = [None, None];
        for (slot, (name, id)) in [("monthly", &ids.monthly), ("yearly", &ids.yearly)]
            .into_iter()
            .enumerate()
        {
            let Some(id) = id else { continue };
            let product = products.iter().find(|p| &p.product_id == id);
            let parsed = product.and_then(|p| Dec::parse(&p.price).map(|d| (p, d)));
            dec[slot] = parsed.map(|(_, d)| d);
            periods.push(match parsed {
                Some((p, d)) => OfferPeriod {
                    period: name.to_string(),
                    product_id: id.clone(),
                    price: Some(p.price.trim().to_string()),
                    currency: Some(p.currency.clone()),
                    display_price: Some(p.display_price.clone()),
                    per_month: Some(if slot == 1 {
                        per_month(d)
                    } else {
                        per_month(Dec {
                            mant: d.mant * 12,
                            scale: d.scale,
                        })
                    }),
                    trial_days: p.trial_days,
                },
                None => OfferPeriod {
                    period: name.to_string(),
                    product_id: id.clone(),
                    price: None,
                    currency: None,
                    display_price: None,
                    per_month: None,
                    trial_days: None,
                },
            });
        }
        let savings = match dec {
            [Some(m), Some(y)] => savings_percent(m, y),
            _ => None,
        };
        let (storage_amount, storage_unit) = storage_parts(plan.storage_bytes);
        plans.push(OfferPlan {
            id: plan.id.clone(),
            name: plan.name.clone(),
            storage_bytes: plan.storage_bytes,
            storage_amount,
            storage_unit,
            sort_order: plan.sort_order.or(plan.tier_rank).unwrap_or(index as i32),
            features: plan.features.clone(),
            available: !periods.is_empty() && periods.iter().all(|p| p.price.is_some()),
            savings_percent: savings,
            periods,
        });
    }
    plans.sort_by_key(|p| p.sort_order); // stable: equal orders keep catalog order
    let default_plan = if plans.iter().any(|p| p.id == catalog.default_plan) {
        catalog.default_plan.clone()
    } else {
        plans
            .iter()
            .find(|p| p.available)
            .or(plans.first())
            .map(|p| p.id.clone())
            .unwrap_or_else(|| catalog.default_plan.clone())
    };
    Offers {
        v: 1,
        source,
        default_plan,
        plans,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prod(id: &str, price: &str, trial: Option<u32>) -> StoreProduct {
        StoreProduct {
            product_id: id.into(),
            price: price.into(),
            currency: "EUR".into(),
            display_price: format!("€{price}"),
            trial_days: trial,
        }
    }

    #[test]
    fn default_catalog_has_seeded_plans_and_both_apps() {
        let c = default_catalog();
        let ids: Vec<_> = c.plans.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["starter", "basic", "pro"]);
        assert_eq!(c.default_plan, "basic");
        let basic = &c.plans[1].store_products.as_ref().unwrap()["apple"];
        assert_eq!(
            basic["pass-ios"].yearly.as_deref(),
            Some("io.beebeeb.pass.basic.yearly")
        );
        assert_eq!(
            basic["mobile-ios"].monthly.as_deref(),
            Some("io.beebeeb.drive.basic.monthly")
        );
        assert_eq!(parse_catalog(&c.to_json()).unwrap(), c);
    }

    #[test]
    fn merge_picks_only_the_apps_own_ids() {
        let c = default_catalog();
        let products = [
            prod("io.beebeeb.pass.basic.monthly", "4.99", Some(14)),
            prod("io.beebeeb.pass.basic.yearly", "46.99", Some(14)),
            prod("io.beebeeb.drive.basic.monthly", "9.99", None),
            prod("io.beebeeb.drive.basic.yearly", "99.99", None),
        ];
        let o = merge(&c, CatalogSource::Server, "pass-ios", "apple", &products);
        let basic = o.plans.iter().find(|p| p.id == "basic").unwrap();
        assert!(basic.available);
        assert_eq!(basic.periods[0].product_id, "io.beebeeb.pass.basic.monthly");
        assert_eq!(basic.periods[0].price.as_deref(), Some("4.99"));
        assert_eq!(basic.periods[1].price.as_deref(), Some("46.99"));
        assert_eq!(basic.periods[1].per_month.as_deref(), Some("3.92"));
        assert_eq!(basic.periods[0].trial_days, Some(14));
        assert_eq!(basic.savings_percent, Some(22));
        assert_eq!(
            (basic.storage_amount.as_str(), basic.storage_unit.as_str()),
            ("200", "GB")
        );
    }

    #[test]
    fn an_app_without_products_gets_every_plan_and_no_offer() {
        let c = default_catalog();
        let products = [prod("io.beebeeb.pass.basic.monthly", "4.99", None)];
        for (app, provider) in [("another-ios", "apple"), ("pass-ios", "google_play")] {
            let o = merge(&c, CatalogSource::Server, app, provider, &products);
            let ids: Vec<_> = o.plans.iter().map(|p| p.id.as_str()).collect();
            assert_eq!(ids, ["starter", "basic", "pro"]);
            assert!(o.plans.iter().all(|p| p.periods.is_empty() && !p.available));
            assert_eq!(o.default_plan, "basic");
        }
    }

    #[test]
    fn google_play_products_have_their_own_place() {
        let c = parse_catalog(
            r#"{"plans":[{"id":"a","name":"A","storage_bytes":1,"store_products":{"google_play":{"pass-android":{"monthly":"a.monthly"}}}},
                {"id":"b","name":"B","storage_bytes":2}]}"#,
        )
        .unwrap();
        let o = merge(
            &c,
            CatalogSource::Server,
            "pass-android",
            "google_play",
            &[prod("a.monthly", "4.99", None)],
        );
        assert_eq!(o.plans.len(), 1);
        assert!(o.plans[0].available);
        assert!(is_provider("google_play") && is_provider("apple") && !is_provider("Apple") && !is_provider(""));
    }

    #[test]
    fn missing_store_product_means_not_available() {
        let c = default_catalog();
        let products = [prod("io.beebeeb.pass.pro.monthly", "10.99", None)];
        let o = merge(&c, CatalogSource::Default, "pass-ios", "apple", &products);
        let pro = o.plans.iter().find(|p| p.id == "pro").unwrap();
        assert!(!pro.available);
        assert_eq!(pro.savings_percent, None);
        assert_eq!(pro.periods[1].price, None);
        assert_eq!((pro.storage_amount.as_str(), pro.storage_unit.as_str()), ("1", "TB"));
        assert!(!o.plans.iter().find(|p| p.id == "starter").unwrap().available);
    }

    #[test]
    fn bad_price_is_unpriced_and_no_saving_when_not_cheaper() {
        let c = default_catalog();
        let products = [
            prod("io.beebeeb.pass.starter.monthly", "1.99", None),
            prod("io.beebeeb.pass.starter.yearly", "23.88", None),
            prod("io.beebeeb.pass.basic.monthly", "4,99", None),
            prod("io.beebeeb.pass.basic.yearly", "46.99", None),
        ];
        let o = merge(&c, CatalogSource::Cache, "pass-ios", "apple", &products);
        let starter = &o.plans[0];
        assert_eq!(starter.savings_percent, None);
        let basic = &o.plans[1];
        assert!(!basic.available);
        assert_eq!(basic.periods[0].price, None);
    }

    #[test]
    fn default_plan_falls_back_to_first_available() {
        let mut c = default_catalog();
        c.default_plan = "business".into();
        let products = [
            prod("io.beebeeb.pass.basic.monthly", "4.99", None),
            prod("io.beebeeb.pass.basic.yearly", "46.99", None),
        ];
        let o = merge(&c, CatalogSource::Server, "pass-ios", "apple", &products);
        assert_eq!(o.default_plan, "basic");
        // the named plan is kept when offered
        c.default_plan = "pro".into();
        assert_eq!(
            merge(&c, CatalogSource::Server, "pass-ios", "apple", &products).default_plan,
            "pro"
        );
    }

    #[test]
    fn parses_real_server_sample() {
        let json = r#"{"default_plan":"basic","plans":[
          {"id":"free","name":"Free","price_eur":0,"price_yearly_eur":0,"storage_bytes":5000000000,
           "storage_label":"5 GB","per_seat":false,"min_seats":1,"is_active":true,"sort_order":0,
           "purchasable":false,"purchasable_here":false,"tier_rank":0,"features":["E2E"],"addon_per_tb_cents":null},
          {"id":"basic","name":"Basic","storage_bytes":200000000000,"storage_label":"200 GB",
           "sort_order":2,"tier_rank":2,"purchasable_here":true,"trial_days":14,"features":["200 GB encrypted storage"],
           "store_products":{"apple":{"pass-ios":{"monthly":"io.beebeeb.pass.basic.monthly","yearly":"io.beebeeb.pass.basic.yearly"}}}},
          {"id":"pro","name":"Pro","storage_bytes":1000000000000,"sort_order":3,"features":[],"store_products":null}]}"#;
        let c = parse_catalog(json).unwrap();
        assert_eq!(c.plans.len(), 3);
        let o = merge(
            &c,
            CatalogSource::Server,
            "pass-ios",
            "apple",
            &[
                prod("io.beebeeb.pass.basic.monthly", "4.99", None),
                prod("io.beebeeb.pass.basic.yearly", "46.99", None),
            ],
        );
        assert_eq!(o.plans.len(), 1);
        assert_eq!(o.plans[0].savings_percent, Some(22));
        // no default_plan and no store_products at all
        let c = parse_catalog(r#"{"plans":[{"id":"a","name":"A","storage_bytes":1}]}"#).unwrap();
        assert_eq!(c.default_plan, "basic");
        let named = merge(&c, CatalogSource::Server, "pass-ios", "apple", &[]).plans;
        assert!(named.len() == 1 && !named[0].available && named[0].periods.is_empty());
        assert!(parse_catalog("nope").is_err());
    }

    #[test]
    fn decimal_edges() {
        assert_eq!(
            savings_percent(Dec::parse("4.99").unwrap(), Dec::parse("46.99").unwrap()),
            Some(22)
        );
        assert_eq!(
            savings_percent(Dec::parse("1.99").unwrap(), Dec::parse("19.9").unwrap()),
            Some(17)
        );
        assert_eq!(
            savings_percent(Dec::parse("5").unwrap(), Dec::parse("60").unwrap()),
            None
        );
        assert_eq!(per_month(Dec::parse("19.90").unwrap()), "1.66");
        assert_eq!(per_month(Dec::parse("60").unwrap()), "5.00");
        assert!(Dec::parse("").is_none() && Dec::parse("1.2.3").is_none() && Dec::parse("-1").is_none());
        assert_eq!(storage_parts(100_000_000_000), ("100".into(), "GB".into()));
        assert_eq!(storage_parts(5_000_000_000_000), ("5".into(), "TB".into()));
    }

    struct Fake(u16, &'static str);
    impl AccountHttp for Fake {
        async fn request(&self, m: &str, p: &str, b: Option<String>) -> Result<(u16, String)> {
            assert_eq!((m, p, b), ("GET", "/v1/billing/plans", None));
            Ok((self.0, self.1.to_string()))
        }
        fn set_session_token(&self, _t: Option<&str>) {}
    }

    #[test]
    fn fetch_maps_status_and_body() {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn block<F: Future>(f: F) -> F::Output {
            fn noop(_: *const ()) {}
            fn clone(_: *const ()) -> RawWaker {
                RawWaker::new(std::ptr::null(), &VT)
            }
            static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            let w = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VT)) };
            let mut f = pin!(f);
            match f.as_mut().poll(&mut Context::from_waker(&w)) {
                Poll::Ready(v) => v,
                Poll::Pending => panic!("pending"),
            }
        }
        assert_eq!(
            block(fetch_catalog(&Fake(200, r#"{"default_plan":"pro","plans":[]}"#)))
                .unwrap()
                .default_plan,
            "pro"
        );
        assert!(matches!(
            block(fetch_catalog(&Fake(500, "x"))),
            Err(AccountError::Http { status: 500, .. })
        ));
        assert!(matches!(
            block(fetch_catalog(&Fake(200, "x"))),
            Err(AccountError::Format(_))
        ));
    }
}
