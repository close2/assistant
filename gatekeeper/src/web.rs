//! Owner dashboard (server-rendered HTML, no JavaScript) and projector JSON.

use crate::apply;
use crate::config::{Config, env_secret};
use crate::db::{self, audit};
use crate::store::Store;
use anyhow::anyhow;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use maud::{DOCTYPE, Markup, PreEscaped, html};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub store: Store,
    pub sync_trigger: Arc<Notify>,
    pub dashboard_password: Option<String>,
    pub projector_token: Option<String>,
}

impl AppState {
    pub fn new(cfg: Arc<Config>, store: Store, sync_trigger: Arc<Notify>) -> Self {
        AppState {
            cfg,
            store,
            sync_trigger,
            dashboard_password: env_secret("DASHBOARD_PASSWORD"),
            projector_token: env_secret("PROJECTOR_TOKEN"),
        }
    }
}

pub fn router(st: AppState) -> Router {
    Router::new()
        .route("/", get(overview))
        .route("/orders", get(orders))
        .route("/orders/{id}/status", post(order_status))
        .route("/orders/{id}/hide", post(order_hide))
        .route("/invoices", get(invoices))
        .route("/invoices/{id}", get(invoice_detail).post(invoice_edit))
        .route("/invoices/{id}/paid", post(invoice_paid))
        .route("/invoices/{id}/unpaid", post(invoice_unpaid))
        .route("/invoices/{id}/category", post(invoice_category))
        .route("/medical", get(medical))
        .route("/medical/{id}", post(medical_update))
        .route("/domains", get(domains))
        .route("/tax", get(tax))
        .route("/tax/{year}", get(tax_zip))
        .route("/mail", get(mail_list))
        .route("/mail/{id}", get(mail_detail))
        .route("/mail/{id}/rerun", post(mail_rerun))
        .route("/attachments/{id}", get(attachment))
        .route("/upload", get(upload_form).post(upload))
        .route("/sync", post(sync_now))
        .route("/audit", get(audit_log))
        .route("/api/projector/summary", get(projector))
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(40 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        .with_state(st)
}

// ---------------------------------------------------------------------------
// Security middleware: optional basic auth, CSRF origin check, headers.

async fn guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    if path == "/healthz" {
        return next.run(req).await;
    }
    if path.starts_with("/api/projector/") {
        if let Some(tok) = &st.projector_token {
            let given = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(|s| s.to_string())
                .or_else(|| {
                    req.uri().query().and_then(|q| {
                        q.split('&')
                            .find_map(|kv| kv.strip_prefix("token=").map(|s| s.to_string()))
                    })
                });
            if given.as_deref().map(|g| ct_eq(g, tok)) != Some(true) {
                return StatusCode::UNAUTHORIZED.into_response();
            }
        }
        let mut resp = next.run(req).await;
        resp.headers_mut()
            .insert("Access-Control-Allow-Origin", HeaderValue::from_static("*"));
        return resp;
    }
    if let Some(pw) = &st.dashboard_password {
        let ok = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Basic "))
            .and_then(|b| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b).ok()
            })
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.split_once(':').map(|(_, p)| ct_eq(p, pw)))
            .unwrap_or(false);
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Basic realm=\"assistant\"")],
            )
                .into_response();
        }
    }
    if req.method() != axum::http::Method::GET && req.method() != axum::http::Method::HEAD {
        // Browsers send Sec-Fetch-Site; otherwise compare Origin with the
        // request authority (HTTP/1.1 Host header or HTTP/2 :authority).
        let site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
        let authority = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_string)
            .or_else(|| req.uri().authority().map(|a| a.to_string()));
        let cross = match site {
            Some(s) => s != "same-origin" && s != "none",
            None => match headers.get(header::ORIGIN) {
                None => false, // non-browser client (curl, scripts)
                Some(o) => {
                    let o = o.to_str().unwrap_or("");
                    let o = o.split("://").nth(1).unwrap_or(o);
                    authority.as_deref() != Some(o)
                }
            },
        };
        if cross {
            return (StatusCode::FORBIDDEN, "cross-site request rejected").into_response();
        }
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.entry(header::CONTENT_SECURITY_POLICY).or_insert(HeaderValue::from_static(
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

// ---------------------------------------------------------------------------
// Errors & helpers

pub struct WebErr(anyhow::Error);
impl IntoResponse for WebErr {
    fn into_response(self) -> Response {
        tracing::warn!(error = %format!("{:#}", self.0), "web error");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("error: {:#}", self.0),
        )
            .into_response()
    }
}
impl<E: Into<anyhow::Error>> From<E> for WebErr {
    fn from(e: E) -> Self {
        WebErr(e.into())
    }
}
type WebResult<T> = Result<T, WebErr>;

fn fmt_date(ts: Option<i64>) -> String {
    ts.and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%d")
                .to_string()
        })
        .unwrap_or_default()
}

fn fmt_datetime(ts: Option<i64>) -> String {
    ts.and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

fn fmt_money(a: Option<f64>, c: &Option<String>) -> String {
    match a {
        Some(v) => format!("{v:.2} {}", c.as_deref().unwrap_or(""))
            .trim()
            .to_string(),
        None => String::new(),
    }
}

fn days_until(ts: Option<i64>) -> Option<i64> {
    ts.map(|t| (t - db::now()).div_euclid(86400))
}

fn safe_back(back: &Option<String>, default: &str) -> String {
    match back {
        Some(b) if b.starts_with('/') && !b.starts_with("//") && !b.contains('\\') => b.clone(),
        _ => default.to_string(),
    }
}

fn parse_form_date(s: &str) -> Option<i64> {
    crate::extraction::parse_date(&Some(s.to_string()))
}

const CSS: &str = r#"
:root{--bg:#f6f7f9;--fg:#1d2330;--muted:#6b7280;--card:#fff;--line:#e5e7eb;--accent:#2563eb;--warn:#b45309;--bad:#b91c1c;--ok:#15803d}
@media (prefers-color-scheme: dark){:root{--bg:#111418;--fg:#e5e7eb;--muted:#9ca3af;--card:#1a1f26;--line:#2a313b;--accent:#60a5fa;--warn:#f59e0b;--bad:#f87171;--ok:#4ade80}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
nav{display:flex;gap:4px;flex-wrap:wrap;padding:8px 16px;background:var(--card);border-bottom:1px solid var(--line);align-items:center}
nav a{padding:6px 10px;border-radius:6px;color:var(--fg);text-decoration:none}nav a:hover{background:var(--bg)}
nav .brand{font-weight:600;margin-right:12px}main{padding:16px;max-width:1400px;margin:0 auto}
h1{font-size:20px;margin:4px 0 16px}h2{font-size:16px;margin:0 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;overflow-x:auto}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:500;font-size:12px;text-transform:uppercase}
td.num{text-align:right;white-space:nowrap}.muted{color:var(--muted)}.bad{color:var(--bad);font-weight:600}.warn{color:var(--warn)}.ok{color:var(--ok)}
.pill{display:inline-block;padding:1px 7px;border-radius:99px;font-size:12px;border:1px solid var(--line)}
form.inline{display:inline}button,select,input{font:inherit;padding:3px 8px;border-radius:6px;border:1px solid var(--line);background:var(--bg);color:var(--fg)}
button{cursor:pointer}button.primary{background:var(--accent);color:#fff;border-color:var(--accent)}
a{color:var(--accent)}pre{white-space:pre-wrap;word-break:break-word;background:var(--bg);padding:10px;border-radius:8px;max-height:600px;overflow:auto}
.filters a{margin-right:8px}.stat{font-size:22px;font-weight:600}
"#;

fn page(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · assistant" }
                style { (PreEscaped(CSS)) }
            }
            body {
                nav {
                    span.brand { "assistant" }
                    a href="/" { "Overview" }
                    a href="/orders" { "Orders" }
                    a href="/invoices" { "Invoices" }
                    a href="/medical" { "Medical" }
                    a href="/domains" { "Domains" }
                    a href="/tax" { "Tax" }
                    a href="/mail" { "Mail" }
                    a href="/upload" { "Upload" }
                    a href="/audit" { "Log" }
                }
                main { h1 { (title) } (body) }
            }
        }
    }
}

fn post_button(action: &str, label: &str, back: &str) -> Markup {
    html! {
        form.inline method="post" action=(action) {
            input type="hidden" name="back" value=(back);
            button { (label) }
        }
    }
}

// ---------------------------------------------------------------------------
// Row types

#[derive(Clone)]
struct OrderRow {
    id: i64,
    vendor: String,
    order_number: Option<String>,
    items: Vec<String>,
    amount: Option<f64>,
    currency: Option<String>,
    status: String,
    ordered_at: Option<i64>,
    shipped_at: Option<i64>,
    expected_at: Option<i64>,
    delivered_at: Option<i64>,
    carrier: Option<String>,
    tracking_number: Option<String>,
    tracking_url: Option<String>,
    hidden: bool,
}

const ORDER_COLS: &str = "id, COALESCE(vendor_name, vendor_key), order_number, items, amount, currency, status, ordered_at, shipped_at, expected_at, delivered_at, carrier, tracking_number, tracking_url, hidden";

fn order_row(r: &rusqlite::Row) -> rusqlite::Result<OrderRow> {
    let items: Option<String> = r.get(3)?;
    Ok(OrderRow {
        id: r.get(0)?,
        vendor: r.get(1)?,
        order_number: r.get(2)?,
        items: items
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        amount: r.get(4)?,
        currency: r.get(5)?,
        status: r.get(6)?,
        ordered_at: r.get(7)?,
        shipped_at: r.get(8)?,
        expected_at: r.get(9)?,
        delivered_at: r.get(10)?,
        carrier: r.get(11)?,
        tracking_number: r.get(12)?,
        tracking_url: r.get(13)?,
        hidden: r.get(14)?,
    })
}

#[derive(Clone)]
struct InvoiceRow {
    id: i64,
    vendor: String,
    invoice_number: Option<String>,
    kind: String,
    issue_date: Option<i64>,
    due_date: Option<i64>,
    amount: Option<f64>,
    currency: Option<String>,
    status: String,
    paid_at: Option<i64>,
    paid_source: Option<String>,
    iban: Option<String>,
    payment_reference: Option<String>,
    iban_changed: bool,
    tax_year: Option<i64>,
    tax_category: String,
    tax_category_reason: Option<String>,
    attachment_id: Option<i64>,
    message_id: Option<i64>,
    order_number: Option<String>,
    vendor_key: String,
}

const INVOICE_COLS: &str = "id, COALESCE(vendor_name, vendor_key), invoice_number, kind, issue_date, due_date, amount, currency, status, paid_at, paid_source, iban, payment_reference, iban_changed, tax_year, tax_category, tax_category_reason, attachment_id, message_id, order_number, vendor_key";

fn invoice_row(r: &rusqlite::Row) -> rusqlite::Result<InvoiceRow> {
    Ok(InvoiceRow {
        id: r.get(0)?,
        vendor: r.get(1)?,
        invoice_number: r.get(2)?,
        kind: r.get(3)?,
        issue_date: r.get(4)?,
        due_date: r.get(5)?,
        amount: r.get(6)?,
        currency: r.get(7)?,
        status: r.get(8)?,
        paid_at: r.get(9)?,
        paid_source: r.get(10)?,
        iban: r.get(11)?,
        payment_reference: r.get(12)?,
        iban_changed: r.get(13)?,
        tax_year: r.get(14)?,
        tax_category: r.get(15)?,
        tax_category_reason: r.get(16)?,
        attachment_id: r.get(17)?,
        message_id: r.get(18)?,
        order_number: r.get(19)?,
        vendor_key: r.get(20)?,
    })
}

fn query<T, P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    p: P,
    f: impl FnMut(&rusqlite::Row) -> rusqlite::Result<T>,
) -> anyhow::Result<Vec<T>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(p, f)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn order_status_cell(o: &OrderRow) -> Markup {
    let overdue = o.status == "shipped" && o.expected_at.is_some_and(|e| e + 86400 < db::now());
    let stale = o.status == "ordered" && o.ordered_at.is_some_and(|t| t < db::now() - 14 * 86400);
    html! {
        span.pill { (o.status) }
        @if overdue { " " span.warn { "should have arrived" } }
        @if stale { " " span.warn { "not shipped yet?" } }
    }
}

fn tracking_cell(o: &OrderRow) -> Markup {
    html! {
        @if let Some(c) = &o.carrier { (c) " " }
        @match (&o.tracking_url, &o.tracking_number) {
            (Some(u), t) => { a href=(u) rel="noreferrer noopener" target="_blank" { (t.clone().unwrap_or_else(|| "track".into())) } }
            (None, Some(t)) => { code { (t) } }
            _ => {}
        }
    }
}

fn orders_table(rows: &[OrderRow], back: &str, actions: bool) -> Markup {
    html! {
        table {
            tr { th { "Vendor" } th { "Items" } th { "Status" } th { "Ordered" } th { "Expected / delivered" } th { "Tracking" } th.num { "Amount" } @if actions { th {} } }
            @for o in rows {
                tr {
                    td { (o.vendor) @if let Some(n) = &o.order_number { br; span.muted { "#" (n) } } }
                    td { @for i in o.items.iter().take(3) { (i) br; } @if o.items.len() > 3 { span.muted { "+" (o.items.len() - 3) " more" } } }
                    td { (order_status_cell(o)) }
                    td { (fmt_date(o.ordered_at)) }
                    td { @if o.status == "delivered" { span.ok { (fmt_date(o.delivered_at)) } } @else { (fmt_date(o.expected_at)) @if o.shipped_at.is_some() { br; span.muted { "shipped " (fmt_date(o.shipped_at)) } } } }
                    td { (tracking_cell(o)) }
                    td.num { (fmt_money(o.amount, &o.currency)) }
                    @if actions {
                        td {
                            form.inline method="post" action=(format!("/orders/{}/status", o.id)) {
                                input type="hidden" name="back" value=(back);
                                select name="status" {
                                    @for s in ["ordered", "shipped", "delivered", "cancelled"] {
                                        option value=(s) selected[s == o.status] { (s) }
                                    }
                                }
                                button { "set" }
                            }
                            " "
                            (post_button(&format!("/orders/{}/hide", o.id), if o.hidden { "unhide" } else { "hide" }, back))
                        }
                    }
                }
            }
        }
    }
}

fn invoices_table(rows: &[InvoiceRow], back: &str) -> Markup {
    html! {
        table {
            tr { th { "Vendor" } th { "Date" } th { "Due" } th.num { "Amount" } th { "Status" } th { "Category" } th { "Doc" } th {} }
            @for i in rows {
                @let due = days_until(i.due_date);
                tr {
                    td {
                        a href=(format!("/invoices/{}", i.id)) { (i.vendor) }
                        @if i.kind != "invoice" { " " span.pill { (i.kind) } }
                        @if let Some(n) = &i.invoice_number { br; span.muted { "#" (n) } }
                        @if i.iban_changed { br; span.bad { "⚠ IBAN changed vs. earlier invoices" } }
                    }
                    td { (fmt_date(i.issue_date)) }
                    td {
                        @if i.status == "open" {
                            @match due {
                                Some(d) if d < 0 => span.bad { (fmt_date(i.due_date)) " (overdue)" },
                                Some(d) if d <= 7 => span.warn { (fmt_date(i.due_date)) },
                                _ => (fmt_date(i.due_date)),
                            }
                        } @else { span.muted { (fmt_date(i.due_date)) } }
                    }
                    td.num { (fmt_money(i.amount, &i.currency)) }
                    td {
                        @if i.status == "paid" {
                            span.ok { "paid " (fmt_date(i.paid_at)) }
                            @if let Some(s) = &i.paid_source { br; span.muted { (s) } }
                        } @else { span.bad { "open" } }
                    }
                    td { (i.tax_category) }
                    td {
                        @if let Some(a) = i.attachment_id { a href=(format!("/attachments/{a}")) target="_blank" { "pdf" } " " }
                        @if let Some(m) = i.message_id { a href=(format!("/mail/{m}")) { "mail" } }
                    }
                    td {
                        @if i.status == "open" {
                            form.inline method="post" action=(format!("/invoices/{}/paid", i.id)) {
                                input type="hidden" name="back" value=(back);
                                button.primary { "mark paid" }
                            }
                        } @else {
                            (post_button(&format!("/invoices/{}/unpaid", i.id), "unpaid", back))
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Overview

async fn overview(State(st): State<AppState>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    let now = db::now();
    let open = query(
        &conn,
        &format!(
            "SELECT {INVOICE_COLS} FROM invoices WHERE status='open' ORDER BY COALESCE(due_date, issue_date + 14*86400)"
        ),
        [],
        invoice_row,
    )?;
    let active = query(
        &conn,
        &format!(
            "SELECT {ORDER_COLS} FROM orders WHERE hidden=0 AND (status IN ('ordered','shipped') OR (status='delivered' AND delivered_at >= ?))
             ORDER BY CASE status WHEN 'shipped' THEN 0 WHEN 'ordered' THEN 1 ELSE 2 END, COALESCE(expected_at, ordered_at) DESC"
        ),
        [now - st.cfg.delivered_visible_days * 86400],
        order_row,
    )?;
    let claims = query(
        &conn,
        "SELECT id, provider, amount, currency, stage, treatment_date FROM medical_claims WHERE stage NOT IN ('done','not_applicable') ORDER BY created_at",
        [],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<f64>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        },
    )?;
    let doms = query(
        &conn,
        "SELECT name, registrar, last_paid_at, last_amount, currency, paid_until FROM domains
         WHERE last_paid_at >= ? OR (paid_until IS NOT NULL AND paid_until <= ?) ORDER BY COALESCE(last_paid_at, 0) DESC LIMIT 20",
        params![now - 90 * 86400, now + 45 * 86400],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<i64>>(2)?, r.get::<_, Option<f64>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<i64>>(5)?)),
    )?;
    let status = system_status(&conn)?;
    drop(conn);
    let total: HashMap<String, f64> = open.iter().fold(HashMap::new(), |mut m, i| {
        *m.entry(i.currency.clone().unwrap_or_default()).or_default() += i.amount.unwrap_or(0.0);
        m
    });
    Ok(page(
        "Overview",
        html! {
            div.grid {
                div.card {
                    h2 { "Invoices to pay (" (open.len()) ")" }
                    p.muted { @for (c, v) in &total { (format!("{v:.2} {c}")) " " } }
                    (invoices_table(&open, "/"))
                }
                div.card {
                    h2 { "Orders" }
                    (orders_table(&active, "/", false))
                }
                div.card {
                    h2 { a href="/medical" { "Medical reimbursements in progress" } }
                    table {
                        tr { th { "Provider" } th { "Treatment" } th.num { "Amount" } th { "Next step" } }
                        @for c in &claims {
                            tr { td { (c.1.clone().unwrap_or_default()) } td { (fmt_date(c.5)) } td.num { (fmt_money(c.2, &c.3)) } td { (next_step(&c.4)) } }
                        }
                    }
                }
                div.card {
                    h2 { a href="/domains" { "Domains: recently paid / expiring" } }
                    table {
                        tr { th { "Domain" } th { "Registrar" } th { "Paid" } th.num { "Amount" } th { "Paid until" } }
                        @for d in &doms {
                            tr { td { (d.0) } td { (d.1.clone().unwrap_or_default()) } td { (fmt_date(d.2)) } td.num { (fmt_money(d.3, &d.4)) } td { (fmt_date(d.5)) } }
                        }
                    }
                }
                div.card { h2 { "System" } (status) }
            }
        },
    ))
}

fn next_step(stage: &str) -> &'static str {
    match stage {
        "unpaid" => "pay invoice",
        "paid" => "submit to ÖGK",
        "ogk_submitted" => "waiting for ÖGK refund",
        "ogk_refunded" => "submit to Generali",
        "generali_submitted" => "waiting for Generali refund",
        "done" => "done",
        _ => "",
    }
}

fn system_status(conn: &Connection) -> anyhow::Result<Markup> {
    let syncs = query(
        conn,
        "SELECT account, mailbox, last_sync_at, last_error, last_uid FROM sync_state ORDER BY account",
        [],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        },
    )?;
    let counts = query(
        conn,
        "SELECT triage_status, extract_status, COUNT(*) FROM messages GROUP BY 1,2 ORDER BY 1,2",
        [],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        },
    )?;
    let month_start = chrono::Local::now()
        .date_naive()
        .with_day0(0)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc()
        .timestamp();
    let (spend_month, spend_total): (f64, f64) = conn.query_row(
        "SELECT COALESCE(SUM(CASE WHEN created_at >= ? THEN cost_usd END),0), COALESCE(SUM(cost_usd),0) FROM ai_runs",
        [month_start],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(html! {
        table {
            tr { th { "Account" } th { "Last sync" } th { "Status" } }
            @for s in &syncs {
                tr { td { (s.0) br; span.muted { (s.1) } } td { (fmt_datetime(s.2)) } td { @if let Some(e) = &s.3 { span.bad { (e) } } @else { span.ok { "ok" } } } }
            }
        }
        form method="post" action="/sync" { input type="hidden" name="back" value="/"; button { "sync now" } }
        p { "AI spend: " b { (format!("${spend_month:.2}")) } " this month, " (format!("${spend_total:.2}")) " total" }
        table {
            tr { th { "Triage" } th { "Extraction" } th.num { "Messages" } }
            @for c in &counts { tr { td { a href=(format!("/mail?triage={}", c.0)) { (c.0) } } td { a href=(format!("/mail?extract={}", c.1)) { (c.1) } } td.num { (c.2) } } }
        }
    })
}

use chrono::Datelike;

// ---------------------------------------------------------------------------
// Orders

#[derive(Deserialize)]
struct OrdersQuery {
    status: Option<String>,
}

async fn orders(State(st): State<AppState>, Query(q): Query<OrdersQuery>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    let filter = q.status.clone().unwrap_or_else(|| "active".into());
    let (where_, back) = match filter.as_str() {
        "all" => ("1=1", "/orders?status=all"),
        "hidden" => ("hidden=1", "/orders?status=hidden"),
        "delivered" => ("status='delivered'", "/orders?status=delivered"),
        _ => ("status IN ('ordered','shipped') AND hidden=0", "/orders"),
    };
    let rows = query(
        &conn,
        &format!(
            "SELECT {ORDER_COLS} FROM orders WHERE {where_} ORDER BY COALESCE(ordered_at, created_at) DESC LIMIT 500"
        ),
        [],
        order_row,
    )?;
    Ok(page(
        "Orders",
        html! {
            p.filters { a href="/orders" { "active" } a href="/orders?status=delivered" { "delivered" } a href="/orders?status=hidden" { "hidden" } a href="/orders?status=all" { "all" } }
            div.card { (orders_table(&rows, back, true)) }
        },
    ))
}

#[derive(Deserialize)]
struct StatusForm {
    status: String,
    back: Option<String>,
}

async fn order_status(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Form(f): Form<StatusForm>,
) -> WebResult<Redirect> {
    if !["ordered", "shipped", "delivered", "cancelled"].contains(&f.status.as_str()) {
        return Err(anyhow!("bad status").into());
    }
    let conn = st.store.db.lock();
    let ts_col = match f.status.as_str() {
        "shipped" => Some("shipped_at"),
        "delivered" => Some("delivered_at"),
        _ => None,
    };
    conn.execute(
        "UPDATE orders SET status=?, status_locked=1, updated_at=? WHERE id=?",
        params![f.status, db::now(), id],
    )?;
    if let Some(c) = ts_col {
        conn.execute(
            &format!("UPDATE orders SET {c}=COALESCE({c}, ?) WHERE id=?"),
            params![db::now(), id],
        )?;
    }
    audit(
        &conn,
        "owner",
        "order_status",
        Some(("order", id)),
        &f.status,
    )?;
    Ok(Redirect::to(&safe_back(&f.back, "/orders")))
}

#[derive(Deserialize)]
struct BackForm {
    back: Option<String>,
}

async fn order_hide(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Form(f): Form<BackForm>,
) -> WebResult<Redirect> {
    let conn = st.store.db.lock();
    conn.execute(
        "UPDATE orders SET hidden = 1 - hidden, updated_at=? WHERE id=?",
        params![db::now(), id],
    )?;
    audit(&conn, "owner", "order_hide_toggle", Some(("order", id)), "")?;
    Ok(Redirect::to(&safe_back(&f.back, "/orders")))
}

// ---------------------------------------------------------------------------
// Invoices

#[derive(Deserialize)]
struct InvoicesQuery {
    status: Option<String>,
    year: Option<i64>,
    kind: Option<String>,
}

async fn invoices(State(st): State<AppState>, Query(q): Query<InvoicesQuery>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    let mut where_ = vec!["1=1".to_string()];
    let mut args: Vec<rusqlite::types::Value> = vec![];
    match q.status.as_deref() {
        Some("paid") => where_.push("status='paid'".into()),
        Some("all") => {}
        _ => where_.push("status='open'".into()),
    }
    if let Some(y) = q.year {
        where_.push("tax_year = ?".into());
        args.push(y.into());
    }
    if let Some(k) = &q.kind {
        where_.push("kind = ?".into());
        args.push(k.clone().into());
    }
    let rows = query(
        &conn,
        &format!(
            "SELECT {INVOICE_COLS} FROM invoices WHERE {} ORDER BY COALESCE(issue_date, created_at) DESC LIMIT 1000",
            where_.join(" AND ")
        ),
        rusqlite::params_from_iter(args),
        invoice_row,
    )?;
    let back = format!(
        "/invoices?status={}{}{}",
        q.status.as_deref().unwrap_or("open"),
        q.year.map(|y| format!("&year={y}")).unwrap_or_default(),
        q.kind
            .as_ref()
            .map(|k| format!("&kind={k}"))
            .unwrap_or_default()
    );
    Ok(page(
        "Invoices",
        html! {
            p.filters {
                a href="/invoices" { "open" } a href="/invoices?status=paid" { "paid" } a href="/invoices?status=all" { "all" }
                " | " a href="/invoices?status=all&kind=domain" { "domains" } a href="/invoices?status=all&kind=medical" { "medical" }
            }
            div.card { (invoices_table(&rows, &back)) }
        },
    ))
}

async fn invoice_detail(State(st): State<AppState>, Path(id): Path<i64>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    let i = conn.query_row(
        &format!("SELECT {INVOICE_COLS} FROM invoices WHERE id=?"),
        [id],
        invoice_row,
    )?;
    let sources = query(
        &conn,
        "SELECT rs.message_id, rs.role, m.subject, m.date FROM record_sources rs JOIN messages m ON m.id = rs.message_id
         WHERE rs.record_type='invoice' AND rs.record_id=? ORDER BY m.date",
        [id],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, i64>(3)?)),
    )?;
    let back = format!("/invoices/{id}");
    Ok(page(
        &format!("Invoice: {}", i.vendor),
        html! {
            div.grid {
                div.card {
                    form method="post" action=(back) {
                        table {
                            tr { th { "Vendor" } td { input name="vendor_name" value=(i.vendor) size="40"; br; span.muted { "key: " (i.vendor_key) } } }
                            tr { th { "Invoice #" } td { input name="invoice_number" value=(i.invoice_number.clone().unwrap_or_default()); } }
                            tr { th { "Order #" } td { (i.order_number.clone().unwrap_or_default()) } }
                            tr { th { "Kind" } td { select name="kind" { @for k in ["invoice", "medical", "domain"] { option value=(k) selected[k == i.kind] { (k) } } } } }
                            tr { th { "Date" } td { input type="date" name="issue_date" value=(fmt_date(i.issue_date)); } }
                            tr { th { "Due" } td { input type="date" name="due_date" value=(fmt_date(i.due_date)); } }
                            tr { th { "Amount" } td { input name="amount" value=(i.amount.map(|a| format!("{a:.2}")).unwrap_or_default()) size="10"; " " input name="currency" value=(i.currency.clone().unwrap_or_default()) size="4"; } }
                            tr { th { "IBAN" } td { (i.iban.clone().unwrap_or_default()) @if i.iban_changed { " " span.bad { "⚠ changed" } } } }
                            tr { th { "Reference" } td { (i.payment_reference.clone().unwrap_or_default()) } }
                            tr { th { "Tax year" } td { input name="tax_year" value=(i.tax_year.map(|y| y.to_string()).unwrap_or_default()) size="5"; } }
                            tr { th { "Status" } td { (i.status) " " (fmt_date(i.paid_at)) " " span.muted { (i.paid_source.clone().unwrap_or_default()) } } }
                        }
                        button.primary { "save" }
                    }
                    p {
                        @if i.status == "open" { (post_button(&format!("/invoices/{id}/paid"), "mark paid", &back)) } @else { (post_button(&format!("/invoices/{id}/unpaid"), "mark unpaid", &back)) }
                    }
                    form method="post" action=(format!("/invoices/{id}/category")) {
                        input type="hidden" name="back" value=(back);
                        "Tax category: "
                        select name="category" { @for c in ["computer", "other"] { option value=(c) selected[c == i.tax_category] { (c) } } }
                        button { "set" }
                        br; span.muted { (i.tax_category_reason.clone().unwrap_or_default()) }
                    }
                }
                div.card {
                    h2 { "Sources" }
                    ul { @for s in &sources { li { a href=(format!("/mail/{}", s.0)) { (s.2.clone().unwrap_or_default()) } " " span.muted { (s.1) " · " (fmt_date(Some(s.3))) } } } }
                    @if let Some(a) = i.attachment_id { p { a href=(format!("/attachments/{a}")) target="_blank" { "open document" } } }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct InvoiceEditForm {
    vendor_name: String,
    invoice_number: String,
    kind: String,
    issue_date: String,
    due_date: String,
    amount: String,
    currency: String,
    tax_year: String,
}

async fn invoice_edit(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Form(f): Form<InvoiceEditForm>,
) -> WebResult<Redirect> {
    let kind = if ["invoice", "medical", "domain"].contains(&f.kind.as_str()) {
        f.kind.clone()
    } else {
        "invoice".into()
    };
    let amount: Option<f64> = f.amount.trim().replace(',', ".").parse().ok();
    let nonempty = |s: &str| {
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_string())
    };
    let conn = st.store.db.lock();
    conn.execute(
        "UPDATE invoices SET vendor_name=?, invoice_number=?, kind=?, issue_date=?, due_date=?, amount=?, currency=?, tax_year=?, updated_at=? WHERE id=?",
        params![
            nonempty(&f.vendor_name),
            nonempty(&f.invoice_number),
            kind,
            parse_form_date(&f.issue_date),
            parse_form_date(&f.due_date),
            amount,
            nonempty(&f.currency).map(|c| c.to_ascii_uppercase()),
            f.tax_year.trim().parse::<i64>().ok(),
            db::now(),
            id
        ],
    )?;
    if kind == "medical" {
        let (amount, currency, vendor): (Option<f64>, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT amount, currency, vendor_name FROM invoices WHERE id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        conn.execute(
            "INSERT OR IGNORE INTO medical_claims(invoice_id, provider, amount, currency, stage, created_at, updated_at)
             VALUES (?,?,?,?,(SELECT CASE status WHEN 'paid' THEN 'paid' ELSE 'unpaid' END FROM invoices WHERE id=?),?,?)",
            params![id, vendor, amount, currency, id, db::now(), db::now()],
        )?;
    }
    audit(&conn, "owner", "invoice_edit", Some(("invoice", id)), "")?;
    Ok(Redirect::to(&format!("/invoices/{id}")))
}

async fn invoice_paid(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Form(f): Form<BackForm>,
) -> WebResult<Redirect> {
    let conn = st.store.db.lock();
    apply::mark_paid(&conn, id, db::now(), "manual", "owner")?;
    conn.execute("UPDATE invoices SET status_locked=1 WHERE id=?", [id])?;
    Ok(Redirect::to(&safe_back(&f.back, "/invoices")))
}

async fn invoice_unpaid(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Form(f): Form<BackForm>,
) -> WebResult<Redirect> {
    let conn = st.store.db.lock();
    conn.execute(
        "UPDATE invoices SET status='open', paid_at=NULL, paid_source=NULL, status_locked=1, updated_at=? WHERE id=?",
        params![db::now(), id],
    )?;
    audit(&conn, "owner", "invoice_unpaid", Some(("invoice", id)), "")?;
    Ok(Redirect::to(&safe_back(&f.back, "/invoices")))
}

#[derive(Deserialize)]
struct CategoryForm {
    category: String,
    back: Option<String>,
}

async fn invoice_category(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Form(f): Form<CategoryForm>,
) -> WebResult<Redirect> {
    if f.category != "computer" && f.category != "other" {
        return Err(anyhow!("bad category").into());
    }
    let conn = st.store.db.lock();
    conn.execute(
        "UPDATE invoices SET tax_category=?, tax_category_locked=1, tax_category_reason='set by owner', updated_at=? WHERE id=?",
        params![f.category, db::now(), id],
    )?;
    audit(
        &conn,
        "owner",
        "invoice_category",
        Some(("invoice", id)),
        &f.category,
    )?;
    Ok(Redirect::to(&safe_back(&f.back, "/invoices")))
}

// ---------------------------------------------------------------------------
// Medical

const STAGES: &[(&str, &str)] = &[
    ("unpaid", "invoice not paid"),
    ("paid", "paid, submit to ÖGK"),
    ("ogk_submitted", "submitted to ÖGK"),
    ("ogk_refunded", "ÖGK refunded, submit to Generali"),
    ("generali_submitted", "submitted to Generali"),
    ("done", "done"),
    ("not_applicable", "not applicable"),
];

async fn medical(State(st): State<AppState>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    #[allow(clippy::type_complexity)]
    let rows: Vec<(i64, Option<i64>, Option<String>, Option<String>, Option<i64>, Option<f64>, Option<String>, String, Option<i64>, Option<f64>, Option<i64>, Option<i64>, Option<f64>, Option<i64>, Option<String>)> = query(
        &conn,
        "SELECT id, invoice_id, provider, patient, treatment_date, amount, currency, stage, ogk_submitted_at, ogk_refund_amount, ogk_refunded_at,
                generali_submitted_at, generali_refund_amount, generali_refunded_at, notes
         FROM medical_claims ORDER BY CASE WHEN stage IN ('done','not_applicable') THEN 1 ELSE 0 END, COALESCE(treatment_date, created_at) DESC",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?)),
    )?;
    Ok(page(
        "Medical reimbursements (Wahlarzt → ÖGK → Generali)",
        html! {
            p.muted { "ÖGK and Generali don't send mails: advance each claim here. Invoices for doctors/therapists are detected automatically; set an invoice's kind to “medical” to add one manually." }
            div.card {
                table {
                    tr { th { "Provider" } th { "Treatment" } th.num { "Amount" } th { "ÖGK" } th { "Generali" } th { "Stage / update" } }
                    @for c in &rows {
                        @let open = !matches!(c.7.as_str(), "done" | "not_applicable");
                        tr {
                            td { (c.2.clone().unwrap_or_default()) @if let Some(p) = &c.3 { br; span.muted { (p) } } @if let Some(inv) = c.1 { br; a href=(format!("/invoices/{inv}")) { "invoice" } } }
                            td { (fmt_date(c.4)) }
                            td.num { (fmt_money(c.5, &c.6)) }
                            td { @if c.8.is_some() { "submitted " (fmt_date(c.8)) br; } @if c.9.is_some() || c.10.is_some() { "refund " (fmt_money(c.9, &c.6)) " " (fmt_date(c.10)) } }
                            td { @if c.11.is_some() { "submitted " (fmt_date(c.11)) br; } @if c.12.is_some() || c.13.is_some() { "refund " (fmt_money(c.12, &c.6)) " " (fmt_date(c.13)) } }
                            td {
                                form method="post" action=(format!("/medical/{}", c.0)) {
                                    select name="stage" { @for (k, label) in STAGES { option value=(k) selected[*k == c.7] { (label) } } }
                                    " refund " input name="refund" size="7" placeholder="0.00";
                                    " " input name="notes" value=(c.14.clone().unwrap_or_default()) placeholder="notes" size="14";
                                    " " button.primary[open] { "save" }
                                }
                            }
                        }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct MedicalForm {
    stage: String,
    refund: Option<String>,
    notes: Option<String>,
}

async fn medical_update(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Form(f): Form<MedicalForm>,
) -> WebResult<Redirect> {
    if !STAGES.iter().any(|(k, _)| *k == f.stage) {
        return Err(anyhow!("bad stage").into());
    }
    let refund: Option<f64> = f
        .refund
        .as_deref()
        .and_then(|s| s.trim().replace(',', ".").parse().ok());
    let now = db::now();
    let conn = st.store.db.lock();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "UPDATE medical_claims SET stage=?, notes=?, updated_at=? WHERE id=?",
        params![f.stage, f.notes.as_deref().map(str::trim), now, id],
    )?;
    match f.stage.as_str() {
        "ogk_submitted" => {
            tx.execute("UPDATE medical_claims SET ogk_submitted_at=COALESCE(ogk_submitted_at, ?) WHERE id=?", params![now, id])?;
        }
        "ogk_refunded" => {
            tx.execute(
                "UPDATE medical_claims SET ogk_submitted_at=COALESCE(ogk_submitted_at, ?), ogk_refunded_at=COALESCE(ogk_refunded_at, ?), ogk_refund_amount=COALESCE(?, ogk_refund_amount) WHERE id=?",
                params![now, now, refund, id],
            )?;
        }
        "generali_submitted" => {
            tx.execute("UPDATE medical_claims SET generali_submitted_at=COALESCE(generali_submitted_at, ?) WHERE id=?", params![now, id])?;
        }
        "done" => {
            tx.execute(
                "UPDATE medical_claims SET generali_refunded_at=COALESCE(generali_refunded_at, ?), generali_refund_amount=COALESCE(?, generali_refund_amount) WHERE id=? AND generali_submitted_at IS NOT NULL",
                params![now, refund, id],
            )?;
        }
        _ => {}
    }
    audit(
        &tx,
        "owner",
        "medical_stage",
        Some(("medical_claim", id)),
        &f.stage,
    )?;
    tx.commit()?;
    Ok(Redirect::to("/medical"))
}

// ---------------------------------------------------------------------------
// Domains

async fn domains(State(st): State<AppState>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    let rows = query(
        &conn,
        "SELECT d.name, d.registrar, d.last_paid_at, d.last_amount, d.currency, d.paid_until, d.last_invoice_id, i.status
         FROM domains d LEFT JOIN invoices i ON i.id = d.last_invoice_id ORDER BY COALESCE(d.last_paid_at, 0) DESC, d.name",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<i64>>(2)?, r.get::<_, Option<f64>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<i64>>(5)?, r.get::<_, Option<i64>>(6)?, r.get::<_, Option<String>>(7)?)),
    )?;
    Ok(page(
        "Domains",
        html! {
            div.card {
                table {
                    tr { th { "Domain" } th { "Registrar" } th { "Last paid" } th.num { "Amount" } th { "Paid until" } th { "Latest invoice" } }
                    @for d in &rows {
                        tr {
                            td { (d.0) }
                            td { (d.1.clone().unwrap_or_default()) }
                            td { (fmt_date(d.2)) }
                            td.num { (fmt_money(d.3, &d.4)) }
                            td { @match days_until(d.5) { Some(x) if x < 30 => span.warn { (fmt_date(d.5)) }, _ => (fmt_date(d.5)) } }
                            td { @if let Some(i) = d.6 { a href=(format!("/invoices/{i}")) { (d.7.clone().unwrap_or_default()) } } }
                        }
                    }
                }
            }
        },
    ))
}

// ---------------------------------------------------------------------------
// Tax export

#[derive(Deserialize)]
struct TaxQuery {
    year: Option<i64>,
}

async fn tax(State(st): State<AppState>, Query(q): Query<TaxQuery>) -> WebResult<Markup> {
    let year = q
        .year
        .unwrap_or_else(|| chrono::Local::now().year() as i64 - 1);
    let conn = st.store.db.lock();
    let rows = query(
        &conn,
        &format!(
            "SELECT {INVOICE_COLS} FROM invoices WHERE tax_year=? ORDER BY tax_category, issue_date"
        ),
        [year],
        invoice_row,
    )?;
    let years = query(
        &conn,
        "SELECT DISTINCT tax_year FROM invoices WHERE tax_year IS NOT NULL ORDER BY 1 DESC",
        [],
        |r| r.get::<_, i64>(0),
    )?;
    let sum = |cat: &str| {
        rows.iter()
            .filter(|r| r.tax_category == cat)
            .map(|r| r.amount.unwrap_or(0.0))
            .sum::<f64>()
    };
    let back = format!("/tax?year={year}");
    Ok(page(
        &format!("Tax {year}"),
        html! {
            p.filters { "Year: " @for y in &years { a href=(format!("/tax?year={y}")) { (y) } } }
            div.card {
                p {
                    "Computer: " b { (format!("{:.2}", sum("computer"))) } " · Other: " b { (format!("{:.2}", sum("other"))) }
                    " (mixed currencies are summed naively) · "
                    a href=(format!("/tax/{year}")) { "download ZIP (PDFs + CSV)" }
                }
                table {
                    tr { th { "Vendor" } th { "Date" } th.num { "Amount" } th { "Status" } th { "Category" } th { "Reason" } th { "Doc" } }
                    @for i in &rows {
                        tr {
                            td { a href=(format!("/invoices/{}", i.id)) { (i.vendor) } }
                            td { (fmt_date(i.issue_date)) }
                            td.num { (fmt_money(i.amount, &i.currency)) }
                            td { (i.status) }
                            td {
                                form.inline method="post" action=(format!("/invoices/{}/category", i.id)) {
                                    input type="hidden" name="back" value=(back);
                                    select name="category" { @for c in ["computer", "other"] { option value=(c) selected[c == i.tax_category] { (c) } } }
                                    button { "set" }
                                }
                            }
                            td.muted { (i.tax_category_reason.clone().unwrap_or_default()) }
                            td { @if let Some(a) = i.attachment_id { a href=(format!("/attachments/{a}")) target="_blank" { "pdf" } } @else { span.warn { "no document" } } }
                        }
                    }
                }
            }
        },
    ))
}

fn file_safe(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    s.chars().take(60).collect()
}

async fn tax_zip(State(st): State<AppState>, Path(year): Path<i64>) -> WebResult<Response> {
    let store = st.store.clone();
    let bytes = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
        let conn = store.db.lock();
        let rows = query(
            &conn,
            &format!("SELECT {INVOICE_COLS} FROM invoices WHERE tax_year=? ORDER BY issue_date"),
            [year],
            invoice_row,
        )?;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let mut csv = String::from(
            "category;date;vendor;invoice_number;amount;currency;status;paid_at;kind;reason;file\n",
        );
        let mut used = std::collections::HashSet::new();
        for i in &rows {
            let base = format!(
                "{}/{}_{}_{}",
                i.tax_category,
                fmt_date(i.issue_date),
                file_safe(&i.vendor),
                i.amount
                    .map(|a| format!("{a:.2}"))
                    .unwrap_or_else(|| "x".into())
            );
            let mut file = String::new();
            let doc: Option<(String, String)> = match i.attachment_id {
                Some(a) => conn
                    .query_row(
                        "SELECT path, content_type FROM attachments WHERE id=?",
                        [a],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?,
                None => None,
            };
            let content = if let Some((path, ct)) = doc {
                let ext = match ct.as_str() {
                    "application/pdf" => "pdf",
                    "image/jpeg" => "jpg",
                    "image/png" => "png",
                    _ => "bin",
                };
                Some((std::fs::read(store.abs(&path))?, ext))
            } else if let Some(m) = i.message_id {
                let raw: Option<String> =
                    conn.query_row("SELECT raw_path FROM messages WHERE id=?", [m], |r| {
                        r.get(0)
                    })?;
                match raw {
                    Some(r) => Some((store.read_raw(&r)?, "eml")),
                    None => None,
                }
            } else {
                None
            };
            if let Some((data, ext)) = content {
                let mut name = format!("{base}.{ext}");
                let mut n = 2;
                while !used.insert(name.clone()) {
                    name = format!("{base}_{n}.{ext}");
                    n += 1;
                }
                zip.start_file(&name, opts)?;
                zip.write_all(&data)?;
                file = name;
            }
            let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
            csv.push_str(&format!(
                "{};{};{};{};{};{};{};{};{};{};{}\n",
                i.tax_category,
                fmt_date(i.issue_date),
                q(&i.vendor),
                q(i.invoice_number.as_deref().unwrap_or("")),
                i.amount
                    .map(|a| format!("{a:.2}").replace('.', ","))
                    .unwrap_or_default(),
                i.currency.clone().unwrap_or_default(),
                i.status,
                fmt_date(i.paid_at),
                i.kind,
                q(i.tax_category_reason.as_deref().unwrap_or("")),
                q(&file)
            ));
        }
        zip.start_file("invoices.csv", opts)?;
        zip.write_all("\u{feff}".as_bytes())?;
        zip.write_all(csv.as_bytes())?;
        Ok(zip.finish()?.into_inner())
    })
    .await??;
    Ok((
        [
            (header::CONTENT_TYPE, "application/zip".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"invoices-{year}.zip\""),
            ),
        ],
        bytes,
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Mail

#[derive(Deserialize)]
struct MailQuery {
    triage: Option<String>,
    extract: Option<String>,
    q: Option<String>,
    offset: Option<i64>,
}

async fn mail_list(State(st): State<AppState>, Query(q): Query<MailQuery>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    let mut where_ = vec!["1=1".to_string()];
    let mut args: Vec<rusqlite::types::Value> = vec![];
    if let Some(t) = &q.triage {
        where_.push("triage_status=?".into());
        args.push(t.clone().into());
    } else if q.extract.is_none() && q.q.is_none() {
        where_.push("triage_status IN ('relevant','pending','leased','error')".into());
    }
    if let Some(e) = &q.extract {
        where_.push("extract_status=?".into());
        args.push(e.clone().into());
    }
    if let Some(s) = q.q.as_ref().filter(|s| !s.is_empty()) {
        where_.push("(subject LIKE ? OR from_addr LIKE ? OR from_name LIKE ?)".into());
        let p = format!("%{s}%");
        args.extend([p.clone().into(), p.clone().into(), p.into()]);
    }
    let offset = q.offset.unwrap_or(0).max(0);
    let rows = query(
        &conn,
        &format!(
            "SELECT id, date, COALESCE(from_name, from_addr), subject, account, triage_status, extract_status, COALESCE(summary, triage_reason), triage_kinds
             FROM messages WHERE {} ORDER BY date DESC LIMIT 200 OFFSET {offset}",
            where_.join(" AND ")
        ),
        rusqlite::params_from_iter(args),
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, String>(5)?, r.get::<_, String>(6)?, r.get::<_, Option<String>>(7)?, r.get::<_, Option<String>>(8)?)),
    )?;
    Ok(page(
        "Mail",
        html! {
            form method="get" action="/mail" {
                input name="q" value=(q.q.clone().unwrap_or_default()) placeholder="search subject/sender";
                " " button { "search" }
                " " span.filters {
                    a href="/mail" { "relevant+pending" } a href="/mail?triage=irrelevant" { "irrelevant" } a href="/mail?triage=duplicate" { "duplicates" }
                    a href="/mail?triage=error" { "triage errors" } a href="/mail?extract=error" { "extraction errors" }
                }
            }
            div.card {
                table {
                    tr { th { "Date" } th { "From" } th { "Subject" } th { "AI" } th { "Summary" } }
                    @for m in &rows {
                        tr {
                            td { (fmt_datetime(Some(m.1))) }
                            td { (m.2.clone().unwrap_or_default()) br; span.muted { (m.4.clone().unwrap_or_default()) } }
                            td { a href=(format!("/mail/{}", m.0)) { (m.3.clone().unwrap_or_else(|| "(no subject)".into())) } }
                            td { span.pill { (m.5) } " " span.pill { (m.6) } @if let Some(k) = &m.8 { br; span.muted { (k) } } }
                            td.muted { (m.7.clone().unwrap_or_default()) }
                        }
                    }
                }
                @if rows.len() == 200 {
                    p { a href=(format!("/mail?offset={}{}{}{}", offset + 200,
                        q.triage.as_ref().map(|t| format!("&triage={t}")).unwrap_or_default(),
                        q.extract.as_ref().map(|t| format!("&extract={t}")).unwrap_or_default(),
                        q.q.as_ref().map(|t| format!("&q={}", url_escape(t))).unwrap_or_default())) { "next page →" } }
                }
            }
        },
    ))
}

fn url_escape(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

async fn mail_detail(State(st): State<AppState>, Path(id): Path<i64>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    let m = conn.query_row(
        "SELECT date, from_name, from_addr, to_addrs, subject, account, triage_status, triage_kinds, triage_reason, extract_status, summary, text_body, last_error, source
         FROM messages WHERE id=?",
        [id],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<String>>(5)?, r.get::<_, String>(6)?, r.get::<_, Option<String>>(7)?, r.get::<_, Option<String>>(8)?, r.get::<_, String>(9)?, r.get::<_, Option<String>>(10)?, r.get::<_, Option<String>>(11)?, r.get::<_, Option<String>>(12)?, r.get::<_, String>(13)?)),
    )?;
    let atts = query(
        &conn,
        "SELECT id, filename, content_type, size FROM attachments WHERE message_id=?",
        [id],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        },
    )?;
    let runs = query(
        &conn,
        "SELECT stage, model, result_json, error, cost_usd, created_at, batch FROM ai_runs WHERE message_id=? ORDER BY id DESC",
        [id],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, f64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, bool>(6)?,
            ))
        },
    )?;
    let records = query(
        &conn,
        "SELECT record_type, record_id, role FROM record_sources WHERE message_id=?",
        [id],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    )?;
    let back = format!("/mail/{id}");
    Ok(page(
        &m.4.clone().unwrap_or_else(|| "(no subject)".into()),
        html! {
            div.grid {
                div.card {
                    table {
                        tr { th { "From" } td { (m.1.clone().unwrap_or_default()) " <" (m.2.clone().unwrap_or_default()) ">" } }
                        tr { th { "To" } td { (m.3.clone().unwrap_or_default()) } }
                        tr { th { "Date" } td { (fmt_datetime(Some(m.0))) } }
                        tr { th { "Account" } td { (m.5.clone().unwrap_or_else(|| m.13.clone())) } }
                        tr { th { "Triage" } td { span.pill { (m.6) } " " (m.7.clone().unwrap_or_default()) br; span.muted { (m.8.clone().unwrap_or_default()) } } }
                        tr { th { "Extraction" } td { span.pill { (m.9) } " " (m.10.clone().unwrap_or_default()) } }
                        @if let Some(e) = &m.12 { tr { th { "Error" } td.bad { (e) } } }
                        tr { th { "Attachments" } td { @for a in &atts { a href=(format!("/attachments/{}", a.0)) target="_blank" { (a.1.clone().unwrap_or_else(|| a.2.clone())) } " " span.muted { (a.3 / 1024) " KiB" } br; } } }
                        tr { th { "Records" } td { @for r in &records {
                            @let href = match r.0.as_str() { "invoice" => format!("/invoices/{}", r.1), "order" => "/orders?status=all".into(), "domain" => "/domains".into(), _ => "/".into() };
                            a href=(href) { (r.0) " " (r.1) } " " span.muted { (r.2) } br;
                        } } }
                    }
                    p {
                        (post_button(&format!("/mail/{id}/rerun?stage=triage"), "re-run triage", &back)) " "
                        (post_button(&format!("/mail/{id}/rerun?stage=extract"), "force extraction", &back))
                    }
                    h2 { "Text" }
                    pre { (m.11.clone().unwrap_or_default()) }
                }
                div.card {
                    h2 { "AI runs" }
                    @for r in &runs {
                        p { b { (r.0) } " " span.muted { (r.1.clone().unwrap_or_default()) " · " (fmt_datetime(Some(r.5))) " · " (format!("${:.4}", r.4)) @if r.6 { " · batch" } } }
                        @if let Some(e) = &r.3 { p.bad { (e) } }
                        @if let Some(j) = &r.2 { pre { (serde_json::from_str::<Value>(j).ok().and_then(|v| serde_json::to_string_pretty(&v).ok()).unwrap_or_else(|| j.clone())) } }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
struct RerunQuery {
    stage: String,
}

async fn mail_rerun(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<RerunQuery>,
    Form(f): Form<BackForm>,
) -> WebResult<Redirect> {
    let conn = st.store.db.lock();
    match q.stage.as_str() {
        "triage" => conn.execute("UPDATE messages SET triage_status='pending', attempts=0, lease_until=NULL WHERE id=?", [id])?,
        _ => conn.execute(
            "UPDATE messages SET triage_status=CASE WHEN triage_status IN ('irrelevant','duplicate','error') THEN 'relevant' ELSE triage_status END,
               extract_status='pending', attempts=0, lease_until=NULL WHERE id=?",
            [id],
        )?,
    };
    audit(&conn, "owner", "rerun", Some(("message", id)), &q.stage)?;
    Ok(Redirect::to(&safe_back(&f.back, "/mail")))
}

async fn attachment(State(st): State<AppState>, Path(id): Path<i64>) -> WebResult<Response> {
    let (path, ct, name): (String, String, Option<String>) = {
        let conn = st.store.db.lock();
        conn.query_row(
            "SELECT path, content_type, filename FROM attachments WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?
    };
    let data = tokio::fs::read(st.store.abs(&path)).await?;
    let inline = ct == "application/pdf"
        || matches!(
            ct.as_str(),
            "image/png" | "image/jpeg" | "image/gif" | "image/webp"
        );
    let safe_ct = if inline {
        ct.clone()
    } else {
        "application/octet-stream".into()
    };
    let fname = file_safe(name.as_deref().unwrap_or("attachment"));
    let mut resp = Response::new(Body::from(data));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_str(&safe_ct)?);
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!(
            "{}; filename=\"{fname}\"",
            if inline { "inline" } else { "attachment" }
        ))?,
    );
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; object-src 'self'"));
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Upload

async fn upload_form() -> Markup {
    page(
        "Upload document",
        html! {
            div.card {
                p { "Upload a scanned/paper invoice (PDF or image). It is processed by the same AI extraction as mails." }
                form method="post" action="/upload" enctype="multipart/form-data" {
                    p { input type="file" name="file" accept="application/pdf,image/*" required; }
                    p { input name="note" size="60" placeholder="optional note, e.g. 'Osteopath, paid cash'"; }
                    button.primary { "upload" }
                }
            }
        },
    )
}

async fn upload(State(st): State<AppState>, mut mp: Multipart) -> WebResult<Redirect> {
    let mut file: Option<(String, String, Vec<u8>)> = None;
    let mut note = String::new();
    while let Some(field) = mp.next_field().await? {
        match field.name() {
            Some("file") => {
                let name = field.file_name().unwrap_or("upload").to_string();
                let ct = field
                    .content_type()
                    .unwrap_or("application/octet-stream")
                    .to_ascii_lowercase();
                let data = field.bytes().await?.to_vec();
                file = Some((name, ct, data));
            }
            Some("note") => note = field.text().await?,
            _ => {}
        }
    }
    let (name, mut ct, data) = file.ok_or_else(|| anyhow!("no file"))?;
    if data.starts_with(b"%PDF") {
        ct = "application/pdf".into();
    }
    if ct != "application/pdf" && !ct.starts_with("image/") {
        return Err(anyhow!("only PDF and images are supported").into());
    }
    let store = st.store.clone();
    let id =
        tokio::task::spawn_blocking(move || store.ingest_upload(&name, &ct, &data, note.trim()))
            .await??;
    {
        let conn = st.store.db.lock();
        audit(&conn, "owner", "upload", Some(("message", id)), "")?;
    }
    Ok(Redirect::to(&format!("/mail/{id}")))
}

async fn sync_now(State(st): State<AppState>, Form(f): Form<BackForm>) -> Redirect {
    st.sync_trigger.notify_one();
    Redirect::to(&safe_back(&f.back, "/"))
}

async fn audit_log(State(st): State<AppState>) -> WebResult<Markup> {
    let conn = st.store.db.lock();
    let rows = query(
        &conn,
        "SELECT at, actor, action, record_type, record_id, details FROM audit_log ORDER BY id DESC LIMIT 500",
        [],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        },
    )?;
    Ok(page(
        "Log",
        html! {
            div.card { table {
                tr { th { "When" } th { "Actor" } th { "Action" } th { "Record" } th { "Details" } }
                @for r in &rows { tr { td { (fmt_datetime(Some(r.0))) } td { (r.1) } td { (r.2) } td { (r.3.clone().unwrap_or_default()) " " (r.4.map(|i| i.to_string()).unwrap_or_default()) } td.muted { (r.5.clone().unwrap_or_default()) } } }
            } }
        },
    ))
}

// ---------------------------------------------------------------------------
// Projector

async fn projector(State(st): State<AppState>, _h: HeaderMap) -> WebResult<Json<Value>> {
    let conn = st.store.db.lock();
    let now = db::now();
    let open = query(
        &conn,
        &format!(
            "SELECT {INVOICE_COLS} FROM invoices WHERE status='open' ORDER BY COALESCE(due_date, issue_date + 14*86400)"
        ),
        [],
        invoice_row,
    )?;
    let orders = query(
        &conn,
        &format!(
            "SELECT {ORDER_COLS} FROM orders WHERE hidden=0 AND (status IN ('ordered','shipped') OR (status='delivered' AND delivered_at >= ?))
             ORDER BY CASE status WHEN 'shipped' THEN 0 WHEN 'ordered' THEN 1 ELSE 2 END, COALESCE(expected_at, ordered_at) DESC LIMIT 30"
        ),
        [now - st.cfg.delivered_visible_days * 86400],
        order_row,
    )?;
    let claims = query(
        &conn,
        "SELECT provider, amount, currency, stage, treatment_date, updated_at FROM medical_claims WHERE stage NOT IN ('done','not_applicable') ORDER BY created_at",
        [],
        |r| {
            Ok(json!({
                "provider": r.get::<_, Option<String>>(0)?, "amount": r.get::<_, Option<f64>>(1)?, "currency": r.get::<_, Option<String>>(2)?,
                "stage": r.get::<_, String>(3)?, "next_step": next_step(&r.get::<_, String>(3)?),
                "treatment_date": fmt_date(r.get::<_, Option<i64>>(4)?), "since": fmt_date(r.get::<_, Option<i64>>(5)?),
            }))
        },
    )?;
    let domains = query(
        &conn,
        "SELECT name, registrar, last_paid_at, last_amount, currency, paid_until FROM domains WHERE last_paid_at >= ? OR (paid_until IS NOT NULL AND paid_until <= ?)
         ORDER BY COALESCE(last_paid_at,0) DESC LIMIT 15",
        params![now - 60 * 86400, now + 45 * 86400],
        |r| Ok(json!({
            "name": r.get::<_, String>(0)?, "registrar": r.get::<_, Option<String>>(1)?, "last_paid": fmt_date(r.get::<_, Option<i64>>(2)?),
            "amount": r.get::<_, Option<f64>>(3)?, "currency": r.get::<_, Option<String>>(4)?, "paid_until": fmt_date(r.get::<_, Option<i64>>(5)?),
        })),
    )?;
    let last_sync: Option<i64> = conn
        .query_row("SELECT MIN(last_sync_at) FROM sync_state", [], |r| r.get(0))
        .optional()?
        .flatten();
    let mut totals: HashMap<String, f64> = HashMap::new();
    for i in &open {
        *totals
            .entry(i.currency.clone().unwrap_or_else(|| "EUR".into()))
            .or_default() += i.amount.unwrap_or(0.0);
    }
    Ok(Json(json!({
        "generated_at": chrono::Local::now().to_rfc3339(),
        "last_mail_sync": fmt_datetime(last_sync),
        "invoices_open": {
            "count": open.len(),
            "totals": totals,
            "overdue_count": open.iter().filter(|i| days_until(i.due_date).is_some_and(|d| d < 0)).count(),
            "items": open.iter().take(15).map(|i| json!({
                "vendor": i.vendor, "amount": i.amount, "currency": i.currency, "kind": i.kind,
                "issue_date": fmt_date(i.issue_date), "due_date": fmt_date(i.due_date),
                "days_until_due": days_until(i.due_date), "overdue": days_until(i.due_date).is_some_and(|d| d < 0),
                "iban_changed": i.iban_changed,
            })).collect::<Vec<_>>(),
        },
        "orders": orders.iter().map(|o| json!({
            "vendor": o.vendor, "items": o.items.iter().take(3).collect::<Vec<_>>(), "status": o.status,
            "ordered": fmt_date(o.ordered_at), "expected": fmt_date(o.expected_at), "delivered": fmt_date(o.delivered_at),
            "carrier": o.carrier, "overdue": o.status == "shipped" && o.expected_at.is_some_and(|e| e + 86400 < now),
        })).collect::<Vec<_>>(),
        "medical_claims": claims,
        "domains": domains,
    })))
}
