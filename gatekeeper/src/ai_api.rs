//! The only interface the aiworker has: a Unix socket offering
//!   GET  /ai/v1/jobs?stage=triage|extract&limit=N&lease_secs=S
//!   POST /ai/v1/results
//!   GET  /ai/v1/spend?since=UNIX
//! Callers are authenticated by kernel peer credentials (SO_PEERCRED).
//! There is deliberately no endpoint that touches the mailbox.

use crate::apply::{self, AttInfo, MsgInfo};
use crate::db::{self, audit};
use crate::extraction::{Extraction, Triage, clean};
use crate::store::Store;
use anyhow::{Result, anyhow};
use axum::extract::connect_info::{self, ConnectInfo};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::serve::IncomingStream;
use axum::{Json, Router};
use base64::Engine;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use tokio::net::UnixListener;
use tracing::{info, warn};

const MAX_ATTEMPTS: i64 = 3;
const TRIAGE_TEXT_CHARS: usize = 3000;
const EXTRACT_TEXT_CHARS: usize = 40_000;
const MAX_DOC_BYTES: i64 = 10 * 1024 * 1024;
const MAX_DOCS_TOTAL: i64 = 24 * 1024 * 1024;
const MAX_DOCS: usize = 5;

#[derive(Clone)]
struct AiState {
    store: Store,
    allowed: Arc<Vec<u32>>,
}

#[derive(Clone, Debug)]
struct PeerInfo {
    uid: Option<u32>,
}

impl connect_info::Connected<IncomingStream<'_, UnixListener>> for PeerInfo {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        PeerInfo {
            uid: stream.io().peer_cred().ok().map(|c| c.uid()),
        }
    }
}

async fn check_peer(
    State(st): State<AiState>,
    ConnectInfo(peer): ConnectInfo<PeerInfo>,
    req: Request,
    next: Next,
) -> Response {
    match peer.uid {
        Some(uid) if st.allowed.contains(&uid) => next.run(req).await,
        other => {
            warn!(?other, "rejected AI socket peer");
            StatusCode::FORBIDDEN.into_response()
        }
    }
}

pub async fn serve(socket: &Path, allowed: Vec<u32>, store: Store) -> Result<()> {
    if socket.exists() {
        std::fs::remove_file(socket)?;
    }
    if let Some(parent) = socket.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket)?;
    // Access control is done via SO_PEERCRED; the file mode only needs to
    // allow connecting (the directory permissions limit who can reach it).
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666))?;
    }
    let st = AiState {
        store,
        allowed: Arc::new(allowed),
    };
    let app = Router::new()
        .route("/ai/v1/jobs", get(jobs))
        .route("/ai/v1/results", post(results))
        .route("/ai/v1/spend", get(spend))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(st.clone(), check_peer))
        .with_state(st);
    info!(socket = %socket.display(), "AI job socket listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<PeerInfo>(),
    )
    .await?;
    Ok(())
}

struct ApiErr(anyhow::Error);
impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        warn!(error = %format!("{:#}", self.0), "AI API error");
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("{:#}", self.0)})),
        )
            .into_response()
    }
}
impl<E: Into<anyhow::Error>> From<E> for ApiErr {
    fn from(e: E) -> Self {
        ApiErr(e.into())
    }
}

#[derive(Deserialize)]
struct JobsQuery {
    stage: String,
    limit: Option<i64>,
    lease_secs: Option<i64>,
}

fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}\n[... truncated ...]", &s[..i]),
        None => s.to_string(),
    }
}

async fn jobs(
    State(st): State<AiState>,
    Query(q): Query<JobsQuery>,
) -> Result<Json<Value>, ApiErr> {
    let limit = q.limit.unwrap_or(20).clamp(1, 1000);
    let lease = q.lease_secs.unwrap_or(3600).clamp(60, 30 * 3600);
    let store = st.store.clone();
    let stage = q.stage.clone();
    let jobs =
        tokio::task::spawn_blocking(move || lease_jobs(&store, &stage, limit, lease)).await??;
    Ok(Json(json!({ "jobs": jobs })))
}

fn lease_jobs(store: &Store, stage: &str, limit: i64, lease: i64) -> Result<Vec<Value>> {
    let col = match stage {
        "triage" => "triage_status",
        "extract" => "extract_status",
        _ => return Err(anyhow!("unknown stage")),
    };
    let now = db::now();
    let conn = store.db.lock();
    let ids: Vec<i64> = {
        let mut stmt = conn.prepare(&format!(
            "SELECT id FROM messages WHERE ({col}='pending' OR ({col}='leased' AND lease_until < ?)) ORDER BY date DESC LIMIT ?"
        ))?;
        stmt.query_map(params![now, limit], |r| r.get(0))?
            .collect::<Result<_, _>>()?
    };
    let mut out = Vec::new();
    for id in ids {
        let attempts: i64 =
            conn.query_row("SELECT attempts FROM messages WHERE id=?", [id], |r| {
                r.get(0)
            })?;
        if attempts >= MAX_ATTEMPTS {
            conn.execute(
                &format!("UPDATE messages SET {col}='error' WHERE id=?"),
                [id],
            )?;
            continue;
        }
        conn.execute(
            &format!(
                "UPDATE messages SET {col}='leased', lease_until=?, attempts=attempts+1 WHERE id=?"
            ),
            params![now + lease, id],
        )?;
        let row = conn.query_row(
            "SELECT source, account, date, from_addr, from_name, to_addrs, subject, list_id, text_body FROM messages WHERE id=?",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                ))
            },
        )?;
        let (source, account, date, from_addr, from_name, to_addrs, subject, list_id, text) = row;
        let atts: Vec<(i64, Option<String>, String, i64, String)> = {
            let mut stmt =
                conn.prepare("SELECT id, filename, content_type, size, path FROM attachments WHERE message_id=? ORDER BY id")?;
            stmt.query_map([id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<_, _>>()?
        };
        let text = text.unwrap_or_default();
        let mut email = json!({
            "source": source,
            "account": account,
            "date": chrono::DateTime::from_timestamp(date, 0).map(|d| d.to_rfc3339()),
            "from": from_addr,
            "from_name": from_name,
            "to": to_addrs,
            "subject": subject,
            "list_id": list_id,
            "attachments": atts.iter().map(|a| json!({"filename": a.1, "content_type": a.2, "size": a.3})).collect::<Vec<_>>(),
        });
        let mut documents = Vec::new();
        if stage == "triage" {
            email["text"] = json!(truncate(&text, TRIAGE_TEXT_CHARS));
        } else {
            email["text"] = json!(truncate(&text, EXTRACT_TEXT_CHARS));
            let mut total = 0;
            for (_aid, name, ct, size, path) in &atts {
                let supported = ct == "application/pdf"
                    || matches!(
                        ct.as_str(),
                        "image/jpeg" | "image/png" | "image/gif" | "image/webp"
                    );
                if !supported
                    || *size > MAX_DOC_BYTES
                    || total + size > MAX_DOCS_TOTAL
                    || documents.len() >= MAX_DOCS
                {
                    continue;
                }
                let Ok(bytes) = std::fs::read(store.abs(path)) else {
                    continue;
                };
                total += size;
                documents.push(json!({
                    "filename": name,
                    "content_type": ct,
                    "data_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
                }));
            }
        }
        out.push(json!({
            "job_id": format!("{stage}:{id}"),
            "stage": stage,
            "message_id": id,
            "email": email,
            "documents": documents,
        }));
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Usage {
    #[serde(default)]
    input_tokens: i64,
    #[serde(default)]
    output_tokens: i64,
    #[serde(default)]
    cache_read_input_tokens: i64,
    #[serde(default)]
    cache_creation_input_tokens: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultBody {
    job_id: String,
    model: Option<String>,
    prompt_version: Option<String>,
    usage: Option<Usage>,
    #[serde(default)]
    cost_usd: f64,
    #[serde(default)]
    batch: bool,
    result: Option<Value>,
    error: Option<String>,
}

async fn results(
    State(st): State<AiState>,
    Json(body): Json<ResultBody>,
) -> Result<Json<Value>, ApiErr> {
    let store = st.store.clone();
    let res = tokio::task::spawn_blocking(move || handle_result(&store, body)).await??;
    Ok(Json(res))
}

fn handle_result(store: &Store, body: ResultBody) -> Result<Value> {
    let (stage, id) = body
        .job_id
        .split_once(':')
        .ok_or_else(|| anyhow!("bad job_id"))?;
    let id: i64 = id.parse()?;
    let col = match stage {
        "triage" => "triage_status",
        "extract" => "extract_status",
        _ => return Err(anyhow!("unknown stage")),
    };
    let conn = store.db.lock();
    let status: String = conn.query_row(
        &format!("SELECT {col} FROM messages WHERE id=?"),
        [id],
        |r| r.get(0),
    )?;
    let u = body.usage.unwrap_or(Usage {
        input_tokens: 0,
        output_tokens: 0,
        cache_read_input_tokens: 0,
        cache_creation_input_tokens: 0,
    });
    let cost = if body.cost_usd.is_finite() && body.cost_usd >= 0.0 && body.cost_usd < 100.0 {
        body.cost_usd
    } else {
        0.0
    };
    conn.execute(
        "INSERT INTO ai_runs(message_id, stage, model, prompt_version, result_json, error, input_tokens, output_tokens,
           cache_read_tokens, cache_write_tokens, cost_usd, batch, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            id,
            stage,
            body.model.as_deref().map(|s| clean(s, 60)),
            body.prompt_version.as_deref().map(|s| clean(s, 30)),
            body.result.as_ref().map(|v| v.to_string()),
            body.error.as_deref().map(|s| clean(s, 2000)),
            u.input_tokens,
            u.output_tokens,
            u.cache_read_input_tokens,
            u.cache_creation_input_tokens,
            cost,
            body.batch as i64,
            db::now()
        ],
    )?;
    if status != "leased" && status != "pending" {
        // Late duplicate (e.g. lease expired and job re-ran). Cost is recorded, result ignored.
        return Ok(json!({"status": "ignored", "reason": format!("job is {status}")}));
    }
    let outcome: Result<()> = match (&body.error, body.result) {
        (Some(err), _) => Err(anyhow!("aiworker: {err}")),
        (None, None) => Err(anyhow!("neither result nor error")),
        (None, Some(result)) => (|| {
            let tx = conn.unchecked_transaction()?;
            apply_result(&tx, stage, id, result)?;
            tx.commit()?;
            Ok(())
        })(),
    };
    match outcome {
        Ok(()) => Ok(json!({"status": "ok"})),
        Err(e) => {
            let attempts: i64 =
                conn.query_row("SELECT attempts FROM messages WHERE id=?", [id], |r| {
                    r.get(0)
                })?;
            let next = if attempts >= MAX_ATTEMPTS {
                "error"
            } else {
                "pending"
            };
            let msg = clean(&format!("{e:#}"), 2000);
            warn!(id, stage, error = %msg, "AI result rejected");
            conn.execute(
                &format!("UPDATE messages SET {col}=?, last_error=?, lease_until=NULL WHERE id=?"),
                params![next, msg, id],
            )?;
            Ok(json!({"status": next, "error": msg}))
        }
    }
}

fn apply_result(tx: &rusqlite::Transaction, stage: &str, id: i64, result: Value) -> Result<()> {
    match stage {
        "triage" => {
            let t: Triage = serde_json::from_value(result)?;
            let kinds = t
                .kinds
                .iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(",");
            let relevant = t.relevant
                && !t
                    .kinds
                    .iter()
                    .all(|k| *k == crate::extraction::DocKind::Other);
            tx.execute(
                "UPDATE messages SET triage_status=?, triage_kinds=?, triage_reason=?, extract_status=?, attempts=0, lease_until=NULL, last_error=NULL WHERE id=?",
                params![
                    if relevant { "relevant" } else { "irrelevant" },
                    kinds,
                    clean(&t.reason, 300),
                    if relevant { "pending" } else { "none" },
                    id
                ],
            )?;
        }
        _ => {
            let e: Extraction = serde_json::from_value(result)?;
            let (date, from_addr): (i64, Option<String>) = tx.query_row(
                "SELECT date, from_addr FROM messages WHERE id=?",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let atts: Vec<AttInfo> = {
                let mut stmt = tx.prepare(
                    "SELECT id, filename, content_type FROM attachments WHERE message_id=?",
                )?;
                stmt.query_map([id], |r| {
                    Ok(AttInfo {
                        id: r.get(0)?,
                        filename: r.get(1)?,
                        content_type: r.get(2)?,
                    })
                })?
                .collect::<Result<_, _>>()?
            };
            apply::apply_extraction(
                tx,
                &MsgInfo {
                    id,
                    date,
                    from_addr,
                },
                &e,
                &atts,
            )?;
            tx.execute(
                "UPDATE messages SET extract_status='done', summary=?, attempts=0, lease_until=NULL, last_error=NULL WHERE id=?",
                params![clean(&e.summary, 300), id],
            )?;
            audit(
                tx,
                "ai",
                "extracted",
                Some(("message", id)),
                &format!("{} document(s)", e.documents.len()),
            )?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct SpendQuery {
    since: i64,
}

async fn spend(
    State(st): State<AiState>,
    Query(q): Query<SpendQuery>,
) -> Result<Json<Value>, ApiErr> {
    let conn = st.store.db.lock();
    let cost: f64 = conn.query_row(
        "SELECT COALESCE(SUM(cost_usd),0) FROM ai_runs WHERE created_at >= ?",
        [q.since],
        |r| r.get(0),
    )?;
    let backlog: (i64, i64) = conn.query_row(
        "SELECT (SELECT COUNT(*) FROM messages WHERE triage_status IN ('pending','leased')),
                (SELECT COUNT(*) FROM messages WHERE extract_status IN ('pending','leased'))",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(Json(
        json!({"cost_usd": cost, "triage_backlog": backlog.0, "extract_backlog": backlog.1}),
    ))
}
