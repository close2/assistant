//! Parsing and storing messages + attachments on disk.

use crate::db::{self, Db};
use anyhow::{Context, Result};
use mail_parser::{MessageParser, PartKind};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MAX_TEXT_CHARS: usize = 100_000;
/// Inline images below this size are logos/spacers; skip them.
const MIN_INLINE_IMAGE: usize = 30_000;

#[derive(Clone)]
pub struct Store {
    pub data_dir: PathBuf,
    pub db: Db,
}

pub struct MailOrigin<'a> {
    pub account: &'a str,
    pub mailbox: &'a str,
    pub uidvalidity: u32,
    pub uid: u32,
    pub internal_date: Option<i64>,
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '@' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => s[..i].to_string(),
        None => s.to_string(),
    }
}

impl Store {
    pub fn abs(&self, rel: &str) -> PathBuf {
        self.data_dir.join(rel)
    }

    fn write_document(&self, bytes: &[u8]) -> Result<(String, String)> {
        let hash = hex::encode(Sha256::digest(bytes));
        let rel = format!("documents/{}/{}", &hash[..2], hash);
        let abs = self.abs(&rel);
        if !abs.exists() {
            std::fs::create_dir_all(abs.parent().unwrap())?;
            let tmp = abs.with_extension("tmp");
            std::fs::write(&tmp, bytes)?;
            std::fs::rename(&tmp, &abs)?;
        }
        Ok((rel, hash))
    }

    pub fn read_raw(&self, rel: &str) -> Result<Vec<u8>> {
        let data = std::fs::read(self.abs(rel))?;
        if rel.ends_with(".zst") {
            Ok(zstd::decode_all(&data[..])?)
        } else {
            Ok(data)
        }
    }

    /// Stores an IMAP message. Returns the new row id, or None if it already existed.
    pub fn ingest_imap(&self, origin: &MailOrigin, raw: &[u8]) -> Result<Option<i64>> {
        {
            let conn = self.db.lock();
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT id FROM messages WHERE account=? AND mailbox=? AND uidvalidity=? AND uid=?",
                    params![origin.account, origin.mailbox, origin.uidvalidity, origin.uid],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Ok(None);
            }
        }
        let parsed = parse(raw, origin.internal_date);
        let year = chrono::DateTime::from_timestamp(parsed.date, 0)
            .map(|d| d.format("%Y").to_string())
            .unwrap_or_else(|| "unknown".into());
        let rel = format!(
            "mail/{}/{}/{}-{}.eml.zst",
            sanitize(origin.account),
            year,
            origin.uidvalidity,
            origin.uid
        );
        let abs = self.abs(&rel);
        std::fs::create_dir_all(abs.parent().unwrap())?;
        std::fs::write(&abs, zstd::encode_all(raw, 9)?)?;
        let mut stored_atts = Vec::new();
        for a in &parsed.attachments {
            let (path, hash) = self.write_document(&a.data)?;
            stored_atts.push((a, path, hash));
        }
        let conn = self.db.lock();
        let tx = conn.unchecked_transaction()?;
        let duplicate = match &parsed.message_id {
            Some(mid) => tx
                .query_row(
                    "SELECT 1 FROM messages WHERE message_id=? LIMIT 1",
                    [mid],
                    |_| Ok(()),
                )
                .optional()?
                .is_some(),
            None => false,
        };
        tx.execute(
            "INSERT INTO messages(source, account, mailbox, uidvalidity, uid, message_id, date, from_addr, from_name,
               to_addrs, subject, list_id, size, raw_path, text_body, ingested_at, triage_status)
             VALUES ('imap',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                origin.account,
                origin.mailbox,
                origin.uidvalidity,
                origin.uid,
                parsed.message_id,
                parsed.date,
                parsed.from_addr,
                parsed.from_name,
                parsed.to_addrs,
                parsed.subject,
                parsed.list_id,
                raw.len() as i64,
                rel,
                parsed.text,
                db::now(),
                if duplicate { "duplicate" } else { "pending" },
            ],
        )?;
        let id = tx.last_insert_rowid();
        for (a, path, hash) in stored_atts {
            tx.execute(
                "INSERT INTO attachments(message_id, filename, content_type, size, sha256, path) VALUES (?,?,?,?,?,?)",
                params![id, a.filename, a.content_type, a.data.len() as i64, hash, path],
            )?;
        }
        tx.commit()?;
        Ok(Some(id))
    }

    /// Stores a manually uploaded document (e.g. a scanned paper invoice) as a
    /// pseudo-message so that it flows through the same AI pipeline.
    pub fn ingest_upload(
        &self,
        filename: &str,
        content_type: &str,
        data: &[u8],
        note: &str,
    ) -> Result<i64> {
        let (path, hash) = self.write_document(data)?;
        let conn = self.db.lock();
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO messages(source, date, from_name, subject, size, text_body, ingested_at, triage_status, extract_status)
             VALUES ('upload',?,?,?,?,?,?,'relevant','pending')",
            params![db::now(), "Upload", filename, data.len() as i64, note, db::now()],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO attachments(message_id, filename, content_type, size, sha256, path) VALUES (?,?,?,?,?,?)",
            params![id, filename, content_type, data.len() as i64, hash, path],
        )?;
        tx.commit()?;
        Ok(id)
    }
}

pub struct ParsedAttachment {
    pub filename: Option<String>,
    pub content_type: String,
    pub data: Vec<u8>,
}

pub struct Parsed {
    pub message_id: Option<String>,
    pub date: i64,
    pub from_addr: Option<String>,
    pub from_name: Option<String>,
    pub to_addrs: Option<String>,
    pub subject: Option<String>,
    pub list_id: Option<String>,
    pub text: Option<String>,
    pub attachments: Vec<ParsedAttachment>,
}

pub fn parse(raw: &[u8], internal_date: Option<i64>) -> Parsed {
    let Some(msg) = MessageParser::default().parse(raw) else {
        return Parsed {
            message_id: None,
            date: internal_date.unwrap_or_else(db::now),
            from_addr: None,
            from_name: None,
            to_addrs: None,
            subject: Some("(unparseable message)".into()),
            list_id: None,
            text: Some(String::from_utf8_lossy(&raw[..raw.len().min(20_000)]).into_owned()),
            attachments: vec![],
        };
    };
    let from = msg.from().and_then(|f| f.first());
    let to_addrs = msg.to().map(|t| {
        t.mailboxes()
            .filter_map(|m| m.address().map(|s| s.to_string()))
            .collect::<Vec<_>>()
            .join(", ")
    });
    let text = msg
        .body_text(0)
        .map(|t| truncate_chars(t.trim(), MAX_TEXT_CHARS));
    let list_id = msg
        .headers()
        .get("List-Id")
        .map(|h| String::from_utf8_lossy(h.raw_value()).trim().to_string());
    let mut attachments = Vec::new();
    for part in msg.attachments() {
        if part.nested().is_some() {
            continue;
        }
        if !matches!(part.kind(), PartKind::Binary) && !part.is_attachment() {
            continue;
        }
        let ct = part
            .content_type()
            .map(|c| {
                format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream"))
                    .to_ascii_lowercase()
            })
            .unwrap_or_else(|| "application/octet-stream".into());
        let data = part.decoded().into_owned();
        if data.is_empty() {
            continue;
        }
        let name = part.attachment_name().map(|s| s.to_string());
        let ct = if ct == "application/octet-stream"
            && name
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().ends_with(".pdf"))
        {
            "application/pdf".to_string()
        } else {
            ct
        };
        if ct.starts_with("image/") && part.is_inline() && data.len() < MIN_INLINE_IMAGE {
            continue;
        }
        if ct.starts_with("image/") && name.is_none() && data.len() < MIN_INLINE_IMAGE {
            continue;
        }
        attachments.push(ParsedAttachment {
            filename: name,
            content_type: ct,
            data,
        });
    }
    Parsed {
        message_id: msg.message_id().map(|s| s.to_string()),
        date: msg
            .date()
            .map(|d| d.to_timestamp())
            .or(internal_date)
            .unwrap_or_else(db::now),
        from_addr: from
            .and_then(|f| f.address())
            .map(|s| s.to_ascii_lowercase()),
        from_name: from.and_then(|f| f.name()).map(|s| s.to_string()),
        to_addrs,
        subject: msg.subject().map(|s| s.to_string()),
        list_id,
        text,
        attachments,
    }
}

pub fn ensure_dirs(data_dir: &Path) -> Result<()> {
    for d in ["mail", "documents", "tls"] {
        std::fs::create_dir_all(data_dir.join(d)).with_context(|| format!("creating {d}"))?;
    }
    Ok(())
}
