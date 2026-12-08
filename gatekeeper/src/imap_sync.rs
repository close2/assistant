//! Read-only IMAP ingestion. Mailboxes are opened with EXAMINE and bodies are
//! fetched with BODY.PEEK, so the gatekeeper never changes server state
//! (not even the \Seen flag).

use crate::config::{AccountConfig, Config};
use crate::db;
use crate::store::{MailOrigin, Store};
use anyhow::{Context, Result, anyhow};
use futures::TryStreamExt;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tracing::{info, warn};

type Session = async_imap::Session<TlsStream<TcpStream>>;

/// Upper bound of message bytes requested in a single FETCH (memory budget on
/// a 1 GiB container).
const FETCH_BYTES_BUDGET: u64 = 48 * 1024 * 1024;
const FETCH_MAX_MESSAGES: usize = 50;

pub async fn run(cfg: Arc<Config>, store: Store, trigger: Arc<Notify>) {
    loop {
        for acct in &cfg.accounts {
            for mb in &acct.mailboxes {
                if let Err(e) = sync_mailbox(&cfg, &store, acct, mb).await {
                    let msg = format!("{e:#}");
                    warn!(account = %acct.name, mailbox = %mb, error = %msg, "sync failed");
                    {
                        let conn = store.db.lock();
                        let _ = db::set_sync_error(&conn, &acct.name, mb, &msg);
                    }
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(cfg.poll_interval_secs)) => {}
            _ = trigger.notified() => {}
        }
    }
}

async fn connect(acct: &AccountConfig) -> Result<Session> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        TcpStream::connect((acct.host.as_str(), acct.port)),
    )
    .await
    .context("connect timeout")??;
    let server_name = rustls::pki_types::ServerName::try_from(acct.host.clone())?;
    let tls = connector.connect(server_name, tcp).await?;
    let mut client = async_imap::Client::new(tls);
    client
        .read_response()
        .await?
        .ok_or_else(|| anyhow!("no IMAP greeting"))?;
    let session = client
        .login(&acct.username, acct.password()?)
        .await
        .map_err(|(e, _)| anyhow!("IMAP login failed: {e}"))?;
    Ok(session)
}

fn imap_date(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .unwrap()
        .format("%d-%b-%Y")
        .to_string()
}

async fn sync_mailbox(
    cfg: &Config,
    store: &Store,
    acct: &AccountConfig,
    mailbox: &str,
) -> Result<()> {
    let mut session = connect(acct).await?;
    let mb = session
        .examine(mailbox)
        .await
        .with_context(|| format!("EXAMINE {mailbox}"))?;
    let uidvalidity = mb
        .uid_validity
        .ok_or_else(|| anyhow!("server sent no UIDVALIDITY"))?;
    let prev = {
        let conn = store.db.lock();
        db::get_sync_state(&conn, &acct.name, mailbox)?
    };
    let mut uids: Vec<u32> = match prev {
        Some((v, last)) if v == uidvalidity => session
            .uid_search(format!("UID {}:*", last + 1))
            .await?
            .into_iter()
            .filter(|u| *u > last)
            .collect(),
        other => {
            if other.is_some() {
                warn!(account = %acct.name, mailbox, "UIDVALIDITY changed, resyncing (duplicates are detected by Message-ID)");
            }
            let since = db::now() - cfg.backfill_days * 86400;
            session
                .uid_search(format!("SINCE {}", imap_date(since)))
                .await?
                .into_iter()
                .collect()
        }
    };
    uids.sort_unstable();
    if uids.is_empty() {
        let last = prev
            .filter(|p| p.0 == uidvalidity)
            .map(|p| p.1)
            .unwrap_or(0);
        {
            let conn = store.db.lock();
            db::set_sync_state(&conn, &acct.name, mailbox, uidvalidity, last)?;
        }
        session.logout().await.ok();
        return Ok(());
    }
    info!(account = %acct.name, mailbox, count = uids.len(), "fetching new messages");

    // Sizes first, so each body FETCH stays within the memory budget.
    let mut sizes = Vec::with_capacity(uids.len());
    for chunk in uids.chunks(500) {
        let set = chunk
            .iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let fetches: Vec<_> = session
            .uid_fetch(&set, "(UID RFC822.SIZE)")
            .await?
            .try_collect()
            .await?;
        for f in fetches {
            if let Some(uid) = f.uid {
                sizes.push((uid, f.size.unwrap_or(0) as u64));
            }
        }
    }
    sizes.sort_unstable();

    let mut ingested = 0usize;
    let mut i = 0;
    while i < sizes.len() {
        let mut batch = Vec::new();
        let mut bytes = 0u64;
        while i < sizes.len()
            && batch.len() < FETCH_MAX_MESSAGES
            && (batch.is_empty() || bytes + sizes[i].1 <= FETCH_BYTES_BUDGET)
        {
            bytes += sizes[i].1;
            batch.push(sizes[i].0);
            i += 1;
        }
        let set = batch
            .iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let fetches: Vec<_> = session
            .uid_fetch(&set, "(UID INTERNALDATE BODY.PEEK[])")
            .await?
            .try_collect()
            .await?;
        let mut max_uid = 0;
        for f in &fetches {
            let (Some(uid), Some(body)) = (f.uid, f.body()) else {
                continue;
            };
            let origin = MailOrigin {
                account: &acct.name,
                mailbox,
                uidvalidity,
                uid,
                internal_date: f.internal_date().map(|d| d.timestamp()),
            };
            let store2 = store.clone();
            let body = body.to_vec();
            let account = origin.account.to_string();
            let mbox = origin.mailbox.to_string();
            let internal_date = origin.internal_date;
            let res = tokio::task::spawn_blocking(move || {
                let origin = MailOrigin {
                    account: &account,
                    mailbox: &mbox,
                    uidvalidity,
                    uid,
                    internal_date,
                };
                store2.ingest_imap(&origin, &body)
            })
            .await?;
            match res {
                Ok(Some(_)) => ingested += 1,
                Ok(None) => {}
                Err(e) => warn!(uid, error = %format!("{e:#}"), "failed to store message"),
            }
            max_uid = max_uid.max(uid);
        }
        // Checkpoint after every batch: progress survives restarts.
        let checkpoint = *batch.last().unwrap();
        {
            let conn = store.db.lock();
            db::set_sync_state(
                &conn,
                &acct.name,
                mailbox,
                uidvalidity,
                checkpoint.max(max_uid),
            )?;
        }
    }
    info!(account = %acct.name, mailbox, ingested, "sync done");
    session.logout().await.ok();
    Ok(())
}
