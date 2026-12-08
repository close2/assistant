//! SQLite state store. One connection behind a mutex: this is a single-owner
//! application with tiny write volume.

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE messages (
  id              INTEGER PRIMARY KEY,
  source          TEXT NOT NULL,              -- 'imap' | 'upload'
  account         TEXT,
  mailbox         TEXT,
  uidvalidity     INTEGER,
  uid             INTEGER,
  message_id      TEXT,
  date            INTEGER NOT NULL,           -- unix seconds
  from_addr       TEXT,
  from_name       TEXT,
  to_addrs        TEXT,
  subject         TEXT,
  list_id         TEXT,
  size            INTEGER NOT NULL DEFAULT 0,
  raw_path        TEXT,
  text_body       TEXT,
  ingested_at     INTEGER NOT NULL,
  triage_status   TEXT NOT NULL DEFAULT 'pending', -- pending|leased|relevant|irrelevant|duplicate|error
  triage_kinds    TEXT,
  triage_reason   TEXT,
  extract_status  TEXT NOT NULL DEFAULT 'none',    -- none|pending|leased|done|error
  summary         TEXT,
  lease_until     INTEGER,
  attempts        INTEGER NOT NULL DEFAULT 0,
  last_error      TEXT,
  UNIQUE(account, mailbox, uidvalidity, uid)
);
CREATE INDEX messages_msgid ON messages(message_id);
CREATE INDEX messages_date ON messages(date);
CREATE INDEX messages_triage ON messages(triage_status);
CREATE INDEX messages_extract ON messages(extract_status);

CREATE TABLE attachments (
  id            INTEGER PRIMARY KEY,
  message_id    INTEGER NOT NULL REFERENCES messages(id),
  filename      TEXT,
  content_type  TEXT NOT NULL,
  size          INTEGER NOT NULL,
  sha256        TEXT NOT NULL,
  path          TEXT NOT NULL
);
CREATE INDEX attachments_msg ON attachments(message_id);

CREATE TABLE sync_state (
  account      TEXT NOT NULL,
  mailbox      TEXT NOT NULL,
  uidvalidity  INTEGER NOT NULL,
  last_uid     INTEGER NOT NULL,
  last_sync_at INTEGER,
  last_error   TEXT,
  PRIMARY KEY(account, mailbox)
);

CREATE TABLE ai_runs (
  id                 INTEGER PRIMARY KEY,
  message_id         INTEGER NOT NULL REFERENCES messages(id),
  stage              TEXT NOT NULL,
  model              TEXT,
  prompt_version     TEXT,
  result_json        TEXT,
  error              TEXT,
  input_tokens       INTEGER NOT NULL DEFAULT 0,
  output_tokens      INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
  cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd           REAL NOT NULL DEFAULT 0,
  batch              INTEGER NOT NULL DEFAULT 0,
  created_at         INTEGER NOT NULL
);
CREATE INDEX ai_runs_msg ON ai_runs(message_id);
CREATE INDEX ai_runs_created ON ai_runs(created_at);

CREATE TABLE orders (
  id               INTEGER PRIMARY KEY,
  vendor_key       TEXT NOT NULL,
  vendor_name      TEXT,
  order_number     TEXT,
  items            TEXT,                -- JSON array of strings
  amount           REAL,
  currency         TEXT,
  status           TEXT NOT NULL,       -- ordered|shipped|delivered|cancelled
  ordered_at       INTEGER,
  shipped_at       INTEGER,
  expected_at      INTEGER,
  delivered_at     INTEGER,
  carrier          TEXT,
  tracking_number  TEXT,
  tracking_url     TEXT,
  hidden           INTEGER NOT NULL DEFAULT 0,
  status_locked    INTEGER NOT NULL DEFAULT 0,
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL
);
CREATE INDEX orders_vendor ON orders(vendor_key, order_number);

CREATE TABLE invoices (
  id                  INTEGER PRIMARY KEY,
  vendor_key          TEXT NOT NULL,
  vendor_name         TEXT,
  invoice_number      TEXT,
  order_number        TEXT,
  kind                TEXT NOT NULL,      -- invoice|medical|domain
  issue_date          INTEGER,
  due_date            INTEGER,
  amount              REAL,
  currency            TEXT,
  status              TEXT NOT NULL,      -- open|paid
  paid_at             INTEGER,
  paid_source         TEXT,               -- document|payment_mail|manual
  payment_method      TEXT,
  iban                TEXT,
  payment_reference   TEXT,
  iban_changed        INTEGER NOT NULL DEFAULT 0,
  tax_year            INTEGER,
  tax_category        TEXT NOT NULL DEFAULT 'other', -- computer|other
  tax_category_reason TEXT,
  tax_category_locked INTEGER NOT NULL DEFAULT 0,
  attachment_id       INTEGER REFERENCES attachments(id),
  message_id          INTEGER REFERENCES messages(id),
  items               TEXT,
  status_locked       INTEGER NOT NULL DEFAULT 0,
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL
);
CREATE INDEX invoices_vendor ON invoices(vendor_key, invoice_number);
CREATE INDEX invoices_status ON invoices(status);

CREATE TABLE payments (
  id                 INTEGER PRIMARY KEY,
  message_id         INTEGER NOT NULL REFERENCES messages(id),
  vendor_key         TEXT,
  vendor_name        TEXT,
  amount             REAL,
  currency           TEXT,
  paid_at            INTEGER,
  invoice_number     TEXT,
  order_number       TEXT,
  payment_reference  TEXT,
  matched_invoice_id INTEGER REFERENCES invoices(id),
  created_at         INTEGER NOT NULL
);

CREATE TABLE medical_claims (
  id                     INTEGER PRIMARY KEY,
  invoice_id             INTEGER UNIQUE REFERENCES invoices(id),
  provider               TEXT,
  patient                TEXT,
  treatment_date         INTEGER,
  amount                 REAL,
  currency               TEXT,
  stage                  TEXT NOT NULL,  -- unpaid|paid|ogk_submitted|ogk_refunded|generali_submitted|done|not_applicable
  ogk_submitted_at       INTEGER,
  ogk_refund_amount      REAL,
  ogk_refunded_at        INTEGER,
  generali_submitted_at  INTEGER,
  generali_refund_amount REAL,
  generali_refunded_at   INTEGER,
  notes                  TEXT,
  created_at             INTEGER NOT NULL,
  updated_at             INTEGER NOT NULL
);

CREATE TABLE domains (
  id              INTEGER PRIMARY KEY,
  name            TEXT NOT NULL UNIQUE,
  registrar       TEXT,
  last_paid_at    INTEGER,
  last_amount     REAL,
  currency        TEXT,
  paid_until      INTEGER,
  last_invoice_id INTEGER REFERENCES invoices(id),
  updated_at      INTEGER NOT NULL
);

CREATE TABLE record_sources (
  record_type TEXT NOT NULL,
  record_id   INTEGER NOT NULL,
  message_id  INTEGER NOT NULL REFERENCES messages(id),
  role        TEXT NOT NULL,
  PRIMARY KEY(record_type, record_id, message_id, role)
);
CREATE INDEX record_sources_msg ON record_sources(message_id);

CREATE TABLE audit_log (
  id          INTEGER PRIMARY KEY,
  at          INTEGER NOT NULL,
  actor       TEXT NOT NULL,       -- owner|ai|system
  action      TEXT NOT NULL,
  record_type TEXT,
  record_id   INTEGER,
  details     TEXT
);

-- Future: mail-mutating actions proposed by the AI or the owner. Executed by
-- the gatekeeper only after explicit owner confirmation in the dashboard.
CREATE TABLE action_requests (
  id           INTEGER PRIMARY KEY,
  created_at   INTEGER NOT NULL,
  requested_by TEXT NOT NULL,
  kind         TEXT NOT NULL,
  message_id   INTEGER REFERENCES messages(id),
  payload      TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'proposed', -- proposed|confirmed|rejected|executed|failed
  decided_at   INTEGER,
  executed_at  INTEGER,
  result       TEXT
);
"#];

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        for (i, m) in MIGRATIONS.iter().enumerate().skip(version as usize) {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(m)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
        }
        Ok(Db(Arc::new(Mutex::new(conn))))
    }

    pub fn lock(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn audit(
    conn: &Connection,
    actor: &str,
    action: &str,
    record: Option<(&str, i64)>,
    details: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO audit_log(at, actor, action, record_type, record_id, details) VALUES (?,?,?,?,?,?)",
        params![now(), actor, action, record.map(|r| r.0), record.map(|r| r.1), details],
    )?;
    Ok(())
}

pub fn link_source(
    conn: &Connection,
    record_type: &str,
    record_id: i64,
    message_id: i64,
    role: &str,
) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO record_sources(record_type, record_id, message_id, role) VALUES (?,?,?,?)",
        params![record_type, record_id, message_id, role],
    )?;
    Ok(())
}

pub fn get_sync_state(
    conn: &Connection,
    account: &str,
    mailbox: &str,
) -> Result<Option<(u32, u32)>> {
    Ok(conn
        .query_row(
            "SELECT uidvalidity, last_uid FROM sync_state WHERE account=? AND mailbox=?",
            params![account, mailbox],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, i64>(1)? as u32)),
        )
        .optional()?)
}

pub fn set_sync_state(
    conn: &Connection,
    account: &str,
    mailbox: &str,
    uidvalidity: u32,
    last_uid: u32,
) -> Result<()> {
    conn.execute(
        "INSERT INTO sync_state(account, mailbox, uidvalidity, last_uid, last_sync_at, last_error) VALUES (?,?,?,?,?,NULL)
         ON CONFLICT(account, mailbox) DO UPDATE SET uidvalidity=excluded.uidvalidity, last_uid=excluded.last_uid,
           last_sync_at=excluded.last_sync_at, last_error=NULL",
        params![account, mailbox, uidvalidity, last_uid, now()],
    )?;
    Ok(())
}

pub fn set_sync_error(conn: &Connection, account: &str, mailbox: &str, err: &str) -> Result<()> {
    conn.execute(
        "UPDATE sync_state SET last_error=?, last_sync_at=? WHERE account=? AND mailbox=?",
        params![err, now(), account, mailbox],
    )?;
    Ok(())
}
