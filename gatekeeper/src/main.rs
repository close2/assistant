#![allow(clippy::collapsible_if, clippy::type_complexity)]

mod ai_api;
mod apply;
mod config;
mod db;
mod extraction;
mod imap_sync;
mod store;
mod tls;
mod web;

use anyhow::{Context, Result};
use config::{Config, TlsMode};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Notify;
use tracing::{error, info};

fn usage() -> ! {
    eprintln!("usage: gatekeeper --config <file> [--no-sync]");
    std::process::exit(2)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut args = std::env::args().skip(1);
    let mut config_path: Option<PathBuf> = None;
    let mut no_sync = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => config_path = Some(args.next().unwrap_or_else(|| usage()).into()),
            "--no-sync" => no_sync = true,
            _ => usage(),
        }
    }
    let cfg = Arc::new(Config::load(&config_path.unwrap_or_else(|| usage()))?);
    store::ensure_dirs(&cfg.data_dir)?;
    let db = db::Db::open(&cfg.data_dir.join("state.sqlite3")).context("opening database")?;
    let store = store::Store {
        data_dir: cfg.data_dir.clone(),
        db,
    };
    let trigger = Arc::new(Notify::new());

    if !no_sync {
        tokio::spawn(imap_sync::run(cfg.clone(), store.clone(), trigger.clone()));
    }
    {
        let (sock, uids, st) = (
            cfg.ai_socket.clone(),
            cfg.ai_allowed_uids.clone(),
            store.clone(),
        );
        tokio::spawn(async move {
            if let Err(e) = ai_api::serve(&sock, uids, st).await {
                error!(error = %format!("{e:#}"), "AI socket failed");
                std::process::exit(1);
            }
        });
    }

    let app = web::router(web::AppState::new(
        cfg.clone(),
        store.clone(),
        trigger.clone(),
    ));
    let addr: SocketAddr = cfg.listen.parse().context("parsing listen address")?;
    let tls_config = match cfg.tls.mode {
        TlsMode::None => None,
        TlsMode::Files => Some((
            axum_server::tls_rustls::RustlsConfig::from_pem_file(
                cfg.tls.cert_file.as_ref().unwrap(),
                cfg.tls.key_file.as_ref().unwrap(),
            )
            .await?,
            None,
        )),
        TlsMode::LanCert => {
            let (rc, host, lc) = tls::lan_cert_config(&cfg).await?;
            info!("dashboard: https://{host}:{}/", addr.port());
            tokio::spawn(tls::renew_loop(lc, rc.clone()));
            Some((rc, Some(host)))
        }
    };

    if let Some(redirect) = &cfg.redirect_listen {
        let host = tls_config.as_ref().and_then(|t| t.1.clone());
        let port = addr.port();
        let raddr: SocketAddr = redirect.parse()?;
        tokio::spawn(async move {
            let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
                let host = host.clone();
                async move {
                    let h = host.unwrap_or_else(|| {
                        req.headers()
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("localhost")
                            .split(':')
                            .next()
                            .unwrap_or("")
                            .to_string()
                    });
                    let pq = req
                        .uri()
                        .path_and_query()
                        .map(|p| p.as_str())
                        .unwrap_or("/");
                    axum::response::Redirect::permanent(&format!("https://{h}:{port}{pq}"))
                }
            });
            let l = tokio::net::TcpListener::bind(raddr)
                .await
                .expect("bind redirect listener");
            axum::serve(l, app).await.ok();
        });
    }

    match tls_config {
        Some((rc, _)) => {
            info!(%addr, "serving HTTPS");
            axum_server::bind_rustls(addr, rc)
                .serve(app.into_make_service())
                .await?;
        }
        None => {
            info!(%addr, "serving plain HTTP (tls.mode = none)");
            let l = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(l, app).await?;
        }
    }
    Ok(())
}
