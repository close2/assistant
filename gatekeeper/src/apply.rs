//! Deterministic merging of AI extractions into records (orders, invoices,
//! payments, medical claims, domains). Order-tolerant: results may arrive in
//! any order (batch API), so states only move forward and payments that arrive
//! before their invoice are kept and matched later.

use crate::db::{self, audit, link_source};
use crate::extraction::*;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};

pub struct MsgInfo {
    pub id: i64,
    pub date: i64,
    pub from_addr: Option<String>,
}

pub struct AttInfo {
    pub id: i64,
    pub filename: Option<String>,
    pub content_type: String,
}

fn status_rank(s: &str) -> i32 {
    match s {
        "ordered" => 0,
        "shipped" => 1,
        "delivered" => 2,
        _ => 3,
    }
}

pub fn apply_extraction(
    conn: &Connection,
    msg: &MsgInfo,
    ext: &Extraction,
    atts: &[AttInfo],
) -> Result<()> {
    for doc in ext.documents.iter().take(10) {
        let vk = vendor_key(doc, msg.from_addr.as_deref());
        let att_id = pick_attachment(doc, atts);
        match doc.kind {
            DocKind::OrderConfirmation => {
                upsert_order(conn, msg, &vk, doc, "ordered")?;
                if doc.payment_status == PaymentStatus::Paid
                    && clean_amount(doc.amount_total).is_some()
                {
                    upsert_invoice(conn, msg, &vk, doc, "invoice", att_id)?;
                }
            }
            DocKind::ShippingNotice => {
                upsert_order(conn, msg, &vk, doc, "shipped")?;
            }
            DocKind::DeliveryNotice => {
                upsert_order(conn, msg, &vk, doc, "delivered")?;
            }
            DocKind::Invoice | DocKind::PaymentReminder => {
                let kind = if doc.medical.is_some() {
                    "medical"
                } else if doc.domains.is_empty() {
                    "invoice"
                } else {
                    "domain"
                };
                upsert_invoice(conn, msg, &vk, doc, kind, att_id)?;
            }
            DocKind::MedicalInvoice => {
                upsert_invoice(conn, msg, &vk, doc, "medical", att_id)?;
            }
            DocKind::DomainRenewal => {
                if clean_amount(doc.amount_total).is_some() || doc.invoice_number.is_some() {
                    upsert_invoice(conn, msg, &vk, doc, "domain", att_id)?;
                } else {
                    upsert_domains(conn, msg, doc, None)?;
                }
            }
            DocKind::PaymentConfirmation => {
                record_payment(conn, msg, &vk, doc)?;
            }
            DocKind::InsuranceCorrespondence | DocKind::Other => {}
        }
    }
    Ok(())
}

fn pick_attachment(doc: &Doc, atts: &[AttInfo]) -> Option<i64> {
    if let Some(name) = doc.attachment_filename.as_deref() {
        if let Some(a) = atts.iter().find(|a| a.filename.as_deref() == Some(name)) {
            return Some(a.id);
        }
    }
    let pdfs: Vec<&AttInfo> = atts
        .iter()
        .filter(|a| a.content_type == "application/pdf")
        .collect();
    match doc.kind {
        DocKind::Invoice
        | DocKind::MedicalInvoice
        | DocKind::DomainRenewal
        | DocKind::PaymentReminder
        | DocKind::OrderConfirmation
            if pdfs.len() == 1 =>
        {
            Some(pdfs[0].id)
        }
        _ => None,
    }
}

fn upsert_order(
    conn: &Connection,
    msg: &MsgInfo,
    vk: &str,
    doc: &Doc,
    target: &str,
) -> Result<i64> {
    let order_number = clean_opt(&doc.order_number, 100);
    let tracking = clean_opt(&doc.tracking_number, 100);
    let ts = parse_date(&doc.document_date).unwrap_or(msg.date);
    let mut id: Option<i64> = None;
    if let Some(on) = &order_number {
        id = conn
            .query_row(
                "SELECT id FROM orders WHERE vendor_key=? AND order_number=?",
                params![vk, on],
                |r| r.get(0),
            )
            .optional()?;
    }
    if id.is_none() {
        if let Some(t) = &tracking {
            id = conn
                .query_row(
                    "SELECT id FROM orders WHERE tracking_number=?",
                    params![t],
                    |r| r.get(0),
                )
                .optional()?;
        }
    }
    if id.is_none() && target != "ordered" && order_number.is_none() {
        // A shipping/delivery notice without order number: attach to the most
        // recent not-yet-advanced order of the same vendor within 60 days.
        id = conn
            .query_row(
                "SELECT id FROM orders WHERE vendor_key=? AND status IN ('ordered','shipped') AND status != ?
                   AND COALESCE(ordered_at, created_at) BETWEEN ? AND ? ORDER BY COALESCE(ordered_at, created_at) DESC LIMIT 1",
                params![vk, target, ts - 60 * 86400, ts + 86400],
                |r| r.get(0),
            )
            .optional()?;
    }
    let now = db::now();
    let items = if doc.items.is_empty() {
        None
    } else {
        Some(serde_json::to_string(
            &doc.items
                .iter()
                .take(15)
                .map(|i| clean(i, 200))
                .collect::<Vec<_>>(),
        )?)
    };
    let id = match id {
        Some(id) => id,
        None => {
            conn.execute(
                "INSERT INTO orders(vendor_key, status, created_at, updated_at) VALUES (?,?,?,?)",
                params![vk, target, now, now],
            )?;
            let id = conn.last_insert_rowid();
            audit(
                conn,
                "ai",
                "order_created",
                Some(("order", id)),
                &format!("from message {}", msg.id),
            )?;
            id
        }
    };
    let (cur_status, locked): (String, bool) = conn.query_row(
        "SELECT status, status_locked FROM orders WHERE id=?",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let new_status =
        if !locked && status_rank(target) > status_rank(&cur_status) && cur_status != "cancelled" {
            target.to_string()
        } else {
            cur_status.clone()
        };
    conn.execute(
        "UPDATE orders SET
           vendor_name = COALESCE(vendor_name, ?),
           order_number = COALESCE(order_number, ?),
           items = COALESCE(items, ?),
           amount = COALESCE(amount, ?),
           currency = COALESCE(currency, ?),
           carrier = COALESCE(?, carrier),
           tracking_number = COALESCE(?, tracking_number),
           tracking_url = COALESCE(?, tracking_url),
           expected_at = COALESCE(?, expected_at),
           status = ?,
           updated_at = ?
         WHERE id = ?",
        params![
            clean_opt(&doc.vendor_name, 120),
            order_number,
            items,
            clean_amount(doc.amount_total),
            clean_currency(&doc.currency),
            clean_opt(&doc.carrier, 60),
            tracking,
            clean_url(&doc.tracking_url),
            parse_date(&doc.expected_delivery),
            new_status,
            now,
            id
        ],
    )?;
    let col = match target {
        "ordered" => "ordered_at",
        "shipped" => "shipped_at",
        _ => "delivered_at",
    };
    conn.execute(
        &format!("UPDATE orders SET {col} = MIN(COALESCE({col}, ?1), ?1) WHERE id = ?2"),
        params![ts, id],
    )?;
    if new_status != cur_status {
        audit(
            conn,
            "ai",
            "order_status",
            Some(("order", id)),
            &format!("{cur_status} -> {new_status} (message {})", msg.id),
        )?;
    }
    link_source(conn, "order", id, msg.id, target)?;
    Ok(id)
}

fn upsert_invoice(
    conn: &Connection,
    msg: &MsgInfo,
    vk: &str,
    doc: &Doc,
    kind: &str,
    att_id: Option<i64>,
) -> Result<i64> {
    let inv_no = clean_opt(&doc.invoice_number, 100);
    let order_no = clean_opt(&doc.order_number, 100);
    let amount = clean_amount(doc.amount_total);
    let issue = parse_date(&doc.document_date).unwrap_or(msg.date);
    let mut id: Option<i64> = None;
    if let Some(n) = &inv_no {
        id = conn
            .query_row(
                "SELECT id FROM invoices WHERE vendor_key=? AND invoice_number=?",
                params![vk, n],
                |r| r.get(0),
            )
            .optional()?;
    }
    if id.is_none() {
        if let Some(n) = &order_no {
            id = conn
                .query_row(
                    "SELECT id FROM invoices WHERE vendor_key=? AND order_number=? AND (invoice_number IS NULL OR ? IS NULL)",
                    params![vk, n, inv_no],
                    |r| r.get(0),
                )
                .optional()?;
        }
    }
    if id.is_none() && inv_no.is_none() {
        if let Some(a) = amount {
            id = conn
                .query_row(
                    "SELECT id FROM invoices WHERE vendor_key=? AND ABS(amount - ?) < 0.005 AND ABS(COALESCE(issue_date,0) - ?) < 4*86400",
                    params![vk, a, issue],
                    |r| r.get(0),
                )
                .optional()?;
        }
    }
    let now = db::now();
    let tax_year =
        chrono::DateTime::from_timestamp(issue, 0).map(|d| chrono::Datelike::year(&d) as i64);
    let tax_cat = match doc.tax_category {
        TaxCategory::Computer => "computer",
        TaxCategory::Other => "other",
    };
    let is_new = id.is_none();
    let id = match id {
        Some(id) => id,
        None => {
            conn.execute(
                "INSERT INTO invoices(vendor_key, kind, status, issue_date, tax_year, tax_category, created_at, updated_at)
                 VALUES (?,?,?,?,?,?,?,?)",
                params![vk, kind, "open", issue, tax_year, tax_cat, now, now],
            )?;
            let id = conn.last_insert_rowid();
            audit(
                conn,
                "ai",
                "invoice_created",
                Some(("invoice", id)),
                &format!("from message {}", msg.id),
            )?;
            id
        }
    };
    let iban = clean_iban(&doc.iban);
    let iban_changed = match &iban {
        Some(i) => conn
            .query_row(
                "SELECT 1 FROM invoices WHERE vendor_key=? AND iban IS NOT NULL AND iban != ? AND id != ? LIMIT 1",
                params![vk, i, id],
                |_| Ok(()),
            )
            .optional()?
            .is_some(),
        None => false,
    };
    let items = if doc.items.is_empty() {
        None
    } else {
        Some(serde_json::to_string(
            &doc.items
                .iter()
                .take(15)
                .map(|i| clean(i, 200))
                .collect::<Vec<_>>(),
        )?)
    };
    conn.execute(
        "UPDATE invoices SET
           vendor_name = COALESCE(vendor_name, ?),
           invoice_number = COALESCE(invoice_number, ?),
           order_number = COALESCE(order_number, ?),
           kind = CASE WHEN kind = 'invoice' THEN ? ELSE kind END,
           due_date = COALESCE(due_date, ?),
           amount = COALESCE(amount, ?),
           currency = COALESCE(currency, ?),
           payment_method = COALESCE(payment_method, ?),
           iban = COALESCE(iban, ?),
           payment_reference = COALESCE(payment_reference, ?),
           iban_changed = MAX(iban_changed, ?),
           tax_category = CASE WHEN tax_category_locked = 1 THEN tax_category ELSE ? END,
           tax_category_reason = CASE WHEN tax_category_locked = 1 THEN tax_category_reason ELSE ? END,
           attachment_id = COALESCE(?, attachment_id),
           message_id = CASE WHEN ? IS NOT NULL OR message_id IS NULL THEN ? ELSE message_id END,
           items = COALESCE(items, ?),
           updated_at = ?
         WHERE id = ?",
        params![
            clean_opt(&doc.vendor_name, 120),
            inv_no,
            order_no,
            kind,
            parse_date(&doc.due_date),
            amount,
            clean_currency(&doc.currency),
            clean_opt(&doc.payment_method, 60),
            iban,
            clean_opt(&doc.payment_reference, 140),
            iban_changed as i64,
            tax_cat,
            clean(&doc.tax_category_reason, 300),
            att_id,
            att_id,
            msg.id,
            items,
            now,
            id
        ],
    )?;
    if iban_changed {
        audit(
            conn,
            "system",
            "iban_changed",
            Some(("invoice", id)),
            "IBAN differs from earlier invoices of this vendor",
        )?;
    }
    if doc.payment_status == PaymentStatus::Paid {
        mark_paid(conn, id, issue, "document", "ai")?;
    } else if doc.kind == DocKind::PaymentReminder {
        let status: String =
            conn.query_row("SELECT status FROM invoices WHERE id=?", [id], |r| r.get(0))?;
        if status == "paid" {
            audit(
                conn,
                "system",
                "reminder_for_paid_invoice",
                Some(("invoice", id)),
                &format!("message {}", msg.id),
            )?;
        }
    }
    link_source(conn, "invoice", id, msg.id, doc.kind.as_str())?;
    if kind == "medical" {
        ensure_claim(conn, id, doc)?;
    }
    if !doc.domains.is_empty() {
        upsert_domains(conn, msg, doc, Some(id))?;
    }
    if is_new {
        match_pending_payments(conn, id)?;
    }
    Ok(id)
}

pub fn mark_paid(
    conn: &Connection,
    invoice_id: i64,
    at: i64,
    source: &str,
    actor: &str,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE invoices SET status='paid', paid_at=?, paid_source=?, updated_at=? WHERE id=? AND status != 'paid' AND (status_locked = 0 OR ? = 'owner')",
        params![at, source, db::now(), invoice_id, actor],
    )?;
    if changed > 0 {
        audit(
            conn,
            actor,
            "invoice_paid",
            Some(("invoice", invoice_id)),
            source,
        )?;
        conn.execute(
            "UPDATE medical_claims SET stage='paid', updated_at=? WHERE invoice_id=? AND stage='unpaid'",
            params![db::now(), invoice_id],
        )?;
        refresh_domains_for_invoice(conn, invoice_id)?;
    }
    Ok(changed > 0)
}

fn ensure_claim(conn: &Connection, invoice_id: i64, doc: &Doc) -> Result<()> {
    let (status, amount, currency, vendor): (String, Option<f64>, Option<String>, Option<String>) =
        conn.query_row(
            "SELECT status, amount, currency, vendor_name FROM invoices WHERE id=?",
            [invoice_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let med = doc.medical.as_ref();
    let now = db::now();
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO medical_claims(invoice_id, provider, patient, treatment_date, amount, currency, stage, created_at, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?)",
        params![
            invoice_id,
            med.and_then(|m| clean_opt(&m.provider, 120)).or(vendor),
            med.and_then(|m| clean_opt(&m.patient, 120)),
            med.and_then(|m| parse_date(&m.treatment_date)),
            amount,
            currency,
            if status == "paid" { "paid" } else { "unpaid" },
            now,
            now
        ],
    )?;
    if inserted > 0 {
        audit(
            conn,
            "ai",
            "medical_claim_created",
            Some(("medical_claim", conn.last_insert_rowid())),
            "",
        )?;
    }
    Ok(())
}

fn upsert_domains(
    conn: &Connection,
    msg: &MsgInfo,
    doc: &Doc,
    invoice_id: Option<i64>,
) -> Result<()> {
    for d in doc.domains.iter().take(50) {
        let name = d.name.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.len() > 253
            || !name.contains('.')
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            continue;
        }
        conn.execute(
            "INSERT INTO domains(name, registrar, updated_at) VALUES (?,?,?) ON CONFLICT(name) DO NOTHING",
            params![name, clean_opt(&doc.vendor_name, 120), db::now()],
        )?;
        let id: i64 =
            conn.query_row("SELECT id FROM domains WHERE name=?", [&name], |r| r.get(0))?;
        if let Some(pu) = parse_date(&d.paid_until) {
            conn.execute(
                "UPDATE domains SET paid_until = MAX(COALESCE(paid_until, 0), ?) WHERE id=?",
                params![pu, id],
            )?;
        }
        if let Some(inv) = invoice_id {
            // Remember the most recent invoice for this domain.
            conn.execute(
                "UPDATE domains SET last_invoice_id = ?, registrar = COALESCE(?, registrar), updated_at = ?
                 WHERE id = ? AND (last_invoice_id IS NULL OR
                   (SELECT COALESCE(issue_date,0) FROM invoices WHERE id = ?) >= (SELECT COALESCE(issue_date,0) FROM invoices WHERE id = last_invoice_id))",
                params![inv, clean_opt(&doc.vendor_name, 120), db::now(), id, inv],
            )?;
        }
        link_source(conn, "domain", id, msg.id, doc.kind.as_str())?;
    }
    if let Some(inv) = invoice_id {
        refresh_domains_for_invoice(conn, inv)?;
    }
    Ok(())
}

/// Copies paid info of an invoice to the domains whose latest invoice it is.
fn refresh_domains_for_invoice(conn: &Connection, invoice_id: i64) -> Result<()> {
    conn.execute(
        "UPDATE domains SET
           last_paid_at = (SELECT paid_at FROM invoices WHERE id = ?1),
           last_amount = (SELECT amount FROM invoices WHERE id = ?1),
           currency = (SELECT currency FROM invoices WHERE id = ?1),
           updated_at = ?2
         WHERE last_invoice_id = ?1 AND (SELECT status FROM invoices WHERE id = ?1) = 'paid'",
        params![invoice_id, db::now()],
    )?;
    Ok(())
}

fn record_payment(conn: &Connection, msg: &MsgInfo, vk: &str, doc: &Doc) -> Result<()> {
    let paid_at = parse_date(&doc.document_date).unwrap_or(msg.date);
    let amount = clean_amount(doc.amount_total);
    let exists: Option<i64> = conn
        .query_row(
            "SELECT id FROM payments WHERE message_id=? AND vendor_key IS ? AND amount IS ?",
            params![msg.id, vk, amount],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO payments(message_id, vendor_key, vendor_name, amount, currency, paid_at, invoice_number, order_number, payment_reference, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?)",
        params![
            msg.id,
            vk,
            clean_opt(&doc.vendor_name, 120),
            amount,
            clean_currency(&doc.currency),
            paid_at,
            clean_opt(&doc.invoice_number, 100),
            clean_opt(&doc.order_number, 100),
            clean_opt(&doc.payment_reference, 140),
            db::now()
        ],
    )?;
    let pid = conn.last_insert_rowid();
    if let Some(inv) = find_invoice_for_payment(conn, pid)? {
        conn.execute(
            "UPDATE payments SET matched_invoice_id=? WHERE id=?",
            params![inv, pid],
        )?;
        mark_paid(conn, inv, paid_at, "payment_mail", "ai")?;
        link_source(conn, "invoice", inv, msg.id, "payment_confirmation")?;
    }
    Ok(())
}

fn find_invoice_for_payment(conn: &Connection, payment_id: i64) -> Result<Option<i64>> {
    let (vk, vname, amount, paid_at, inv_no, ord_no, reference): (
        Option<String>,
        Option<String>,
        Option<f64>,
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = conn.query_row(
        "SELECT vendor_key, vendor_name, amount, paid_at, invoice_number, order_number, payment_reference FROM payments WHERE id=?",
        [payment_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
    )?;
    // 1. Explicit identifiers.
    for (col, val) in [
        ("invoice_number", &inv_no),
        ("order_number", &ord_no),
        ("payment_reference", &reference),
        ("invoice_number", &reference),
    ] {
        if let Some(v) = val {
            let ids = query_ids(
                conn,
                &format!("SELECT id FROM invoices WHERE status='open' AND {col} = ?"),
                params![v],
            )?;
            if ids.len() == 1 {
                return Ok(Some(ids[0]));
            }
        }
    }
    let Some(amount) = amount else {
        return Ok(None);
    };
    // 2. Same vendor and amount.
    let ids = query_ids(
        conn,
        "SELECT id FROM invoices WHERE status='open' AND ABS(amount - ?) < 0.005 AND (vendor_key = ? OR lower(vendor_name) = lower(?))
           AND COALESCE(issue_date, 0) BETWEEN ? AND ?",
        params![amount, vk, vname, paid_at - 180 * 86400, paid_at + 7 * 86400],
    )?;
    if ids.len() == 1 {
        return Ok(Some(ids[0]));
    }
    // 3. Amount alone: only when the payment names no identifiable vendor
    //    (e.g. a bare bank notice) and the match is unambiguous within 90 days.
    //    Otherwise a donation/receipt could "pay" an unrelated invoice.
    if vk.as_deref().is_some_and(|v| v != "unknown") {
        return Ok(None);
    }
    let ids = query_ids(
        conn,
        "SELECT id FROM invoices WHERE status='open' AND ABS(amount - ?) < 0.005 AND COALESCE(issue_date, 0) BETWEEN ? AND ?",
        params![amount, paid_at - 90 * 86400, paid_at + 7 * 86400],
    )?;
    Ok(if ids.len() == 1 { Some(ids[0]) } else { None })
}

fn match_pending_payments(conn: &Connection, invoice_id: i64) -> Result<()> {
    let pending = query_ids(
        conn,
        "SELECT id FROM payments WHERE matched_invoice_id IS NULL ORDER BY paid_at",
        [],
    )?;
    for pid in pending {
        if find_invoice_for_payment(conn, pid)? == Some(invoice_id) {
            let (paid_at, mid): (i64, i64) = conn.query_row(
                "SELECT paid_at, message_id FROM payments WHERE id=?",
                [pid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            conn.execute(
                "UPDATE payments SET matched_invoice_id=? WHERE id=?",
                params![invoice_id, pid],
            )?;
            mark_paid(conn, invoice_id, paid_at, "payment_mail", "ai")?;
            link_source(conn, "invoice", invoice_id, mid, "payment_confirmation")?;
            break;
        }
    }
    Ok(())
}

fn query_ids<P: rusqlite::Params>(conn: &Connection, sql: &str, p: P) -> Result<Vec<i64>> {
    let mut stmt = conn.prepare(sql)?;
    let ids = stmt
        .query_map(p, |r| r.get(0))?
        .collect::<Result<Vec<i64>, _>>()?;
    Ok(ids)
}
