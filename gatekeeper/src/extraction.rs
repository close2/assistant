//! Types for AI results. These mirror `aiworker/src/aiworker/schemas.py`.
//! Everything coming from the aiworker is untrusted: we deserialize strictly
//! (`deny_unknown_fields`) and then sanitize/limit every field before use.

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DocKind {
    OrderConfirmation,
    ShippingNotice,
    DeliveryNotice,
    Invoice,
    PaymentConfirmation,
    PaymentReminder,
    DomainRenewal,
    MedicalInvoice,
    InsuranceCorrespondence,
    Other,
}

impl DocKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DocKind::OrderConfirmation => "order_confirmation",
            DocKind::ShippingNotice => "shipping_notice",
            DocKind::DeliveryNotice => "delivery_notice",
            DocKind::Invoice => "invoice",
            DocKind::PaymentConfirmation => "payment_confirmation",
            DocKind::PaymentReminder => "payment_reminder",
            DocKind::DomainRenewal => "domain_renewal",
            DocKind::MedicalInvoice => "medical_invoice",
            DocKind::InsuranceCorrespondence => "insurance_correspondence",
            DocKind::Other => "other",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Triage {
    pub relevant: bool,
    pub kinds: Vec<DocKind>,
    pub reason: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Paid,
    Unpaid,
    Unknown,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaxCategory {
    Computer,
    Other,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct DomainItem {
    pub name: String,
    pub paid_until: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Medical {
    pub provider: Option<String>,
    pub patient: Option<String>,
    pub treatment_date: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Doc {
    pub kind: DocKind,
    pub vendor_name: Option<String>,
    pub vendor_domain: Option<String>,
    pub order_number: Option<String>,
    pub invoice_number: Option<String>,
    pub document_date: Option<String>,
    pub due_date: Option<String>,
    pub amount_total: Option<f64>,
    pub currency: Option<String>,
    pub payment_status: PaymentStatus,
    pub payment_method: Option<String>,
    pub iban: Option<String>,
    pub payment_reference: Option<String>,
    pub carrier: Option<String>,
    pub tracking_number: Option<String>,
    pub tracking_url: Option<String>,
    pub expected_delivery: Option<String>,
    pub items: Vec<String>,
    pub tax_category: TaxCategory,
    pub tax_category_reason: String,
    pub domains: Vec<DomainItem>,
    pub medical: Option<Medical>,
    pub attachment_filename: Option<String>,
    pub confidence: f64,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Extraction {
    pub summary: String,
    pub documents: Vec<Doc>,
}

/// Trims, strips control characters and bounds the length of a model-produced string.
pub fn clean(s: &str, max: usize) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    let s = s.trim();
    match s.char_indices().nth(max) {
        Some((i, _)) => s[..i].to_string(),
        None => s.to_string(),
    }
}

pub fn clean_opt(s: &Option<String>, max: usize) -> Option<String> {
    s.as_deref()
        .map(|v| clean(v, max))
        .filter(|v| !v.is_empty())
}

/// Parses YYYY-MM-DD into a unix timestamp (noon UTC, avoids TZ edge effects).
pub fn parse_date(s: &Option<String>) -> Option<i64> {
    let s = s.as_deref()?.trim();
    let d = chrono::NaiveDate::parse_from_str(s.get(..10)?, "%Y-%m-%d").ok()?;
    if !(2000..=2100).contains(&chrono::Datelike::year(&d)) {
        return None;
    }
    Some(d.and_hms_opt(12, 0, 0)?.and_utc().timestamp())
}

/// Only http(s) URLs are kept (they are rendered as links in the dashboard).
pub fn clean_url(s: &Option<String>) -> Option<String> {
    let u = clean_opt(s, 500)?;
    let lower = u.to_ascii_lowercase();
    if (lower.starts_with("https://") || lower.starts_with("http://"))
        && !u.contains(['"', '<', '>', ' '])
    {
        Some(u)
    } else {
        None
    }
}

pub fn clean_amount(a: Option<f64>) -> Option<f64> {
    a.filter(|v| v.is_finite() && v.abs() < 1_000_000.0)
        .map(|v| (v * 100.0).round() / 100.0)
}

pub fn clean_currency(c: &Option<String>) -> Option<String> {
    let c = clean_opt(c, 8)?.to_ascii_uppercase();
    if c == "€" {
        return Some("EUR".into());
    }
    (c.len() == 3 && c.chars().all(|ch| ch.is_ascii_alphabetic())).then_some(c)
}

pub fn clean_iban(s: &Option<String>) -> Option<String> {
    let v: String = s
        .as_deref()?
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();
    (v.len() >= 15 && v.len() <= 34 && v[..2].chars().all(|c| c.is_ascii_alphabetic())).then_some(v)
}

/// Normalizes a domain-ish string to its registrable part ("mail.ebay.at" -> "ebay.at").
pub fn registrable_domain(d: &str) -> Option<String> {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    let d = d.rsplit('@').next()?;
    let d = d.trim_start_matches("www.");
    if d.is_empty()
        || !d.contains('.')
        || !d
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return None;
    }
    let labels: Vec<&str> = d.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let n = labels.len();
    let second = labels[n - 2];
    let take = if n >= 3
        && labels[n - 1].len() == 2
        && ["co", "com", "or", "ac", "gv", "org", "net"].contains(&second)
    {
        3
    } else {
        2
    };
    Some(labels[n - take.min(n)..].join("."))
}

/// Vendor identity used for matching across mails: registrable domain if
/// known, else a normalized name.
pub fn vendor_key(doc: &Doc, sender: Option<&str>) -> String {
    if let Some(d) = doc.vendor_domain.as_deref().and_then(registrable_domain) {
        return d;
    }
    if let Some(name) = doc.vendor_name.as_deref() {
        let n: String = name
            .to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect();
        if !n.is_empty() {
            return n;
        }
    }
    sender
        .and_then(registrable_domain)
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert_eq!(
            registrable_domain("mail.ebay.at").as_deref(),
            Some("ebay.at")
        );
        assert_eq!(
            registrable_domain("x@shop.co.uk").as_deref(),
            Some("shop.co.uk")
        );
        assert_eq!(
            registrable_domain("www.reichelt.de").as_deref(),
            Some("reichelt.de")
        );
        assert_eq!(registrable_domain("gv.at").as_deref(), Some("gv.at"));
        assert_eq!(registrable_domain("nonsense"), None);
    }

    #[test]
    fn misc() {
        assert_eq!(
            clean_iban(&Some("AT61 1904 3002 3457 3201".into())).as_deref(),
            Some("AT611904300234573201")
        );
        assert_eq!(clean_currency(&Some("eur".into())).as_deref(), Some("EUR"));
        assert!(clean_url(&Some("javascript:alert(1)".into())).is_none());
        assert!(parse_date(&Some("2026-02-30".into())).is_none());
        assert!(parse_date(&Some("2026-02-28".into())).is_some());
    }
}
