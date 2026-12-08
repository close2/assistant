//! HTTPS certificates from close2/cert-provider-for-lan.
//!
//! First start: `POST /register` with the admin token (env
//! `LAN_CERT_ADMIN_TOKEN`) creates a device account; its credentials are
//! persisted in `<data_dir>/tls/account.json` (0600). Afterwards only the
//! device token is used (`GET /v1/cert`), checked daily; the server renews.

use crate::config::{Config, TlsConfig, env_secret};
use anyhow::{Context, Result, anyhow, bail};
use axum_server::tls_rustls::RustlsConfig;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

#[derive(Serialize, Deserialize)]
struct Account {
    hostname: String,
    username: String,
    password: String,
    ip: String,
}

#[derive(Deserialize)]
struct CertResponse {
    hostname: String,
    cert_pem: String,
    key_pem: String,
    expires_at: Option<serde_json::Value>,
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub struct LanCert {
    dir: PathBuf,
    base: String,
    ip: String,
    http: reqwest::Client,
}

impl LanCert {
    pub fn new(cfg: &Config) -> Result<Self> {
        let t: &TlsConfig = &cfg.tls;
        Ok(LanCert {
            dir: cfg.data_dir.join("tls"),
            base: t
                .lan_cert_url
                .clone()
                .unwrap()
                .trim_end_matches('/')
                .to_string(),
            ip: t.lan_cert_ip.clone().unwrap(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()?,
        })
    }

    fn account_path(&self) -> PathBuf {
        self.dir.join("account.json")
    }

    async fn account(&self) -> Result<Account> {
        if let Ok(s) = std::fs::read_to_string(self.account_path()) {
            let acc: Account = serde_json::from_str(&s)?;
            if acc.ip != self.ip {
                self.update_ip(&acc).await?;
                let acc = Account {
                    ip: self.ip.clone(),
                    ..acc
                };
                write_private(
                    &self.account_path(),
                    serde_json::to_string_pretty(&acc)?.as_bytes(),
                )?;
                return Ok(acc);
            }
            return Ok(acc);
        }
        let admin = env_secret("LAN_CERT_ADMIN_TOKEN")
            .ok_or_else(|| anyhow!("no TLS account yet and LAN_CERT_ADMIN_TOKEN not set"))?;
        let resp = self
            .http
            .post(format!("{}/register", self.base))
            .bearer_auth(admin)
            .json(&serde_json::json!({"ip": self.ip, "wildcard": false}))
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!(
                "lan-cert register failed: {} {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        #[derive(Deserialize)]
        struct Reg {
            hostname: String,
            username: String,
            password: String,
        }
        let r: Reg = resp.json().await?;
        let acc = Account {
            hostname: r.hostname,
            username: r.username,
            password: r.password,
            ip: self.ip.clone(),
        };
        std::fs::create_dir_all(&self.dir)?;
        write_private(
            &self.account_path(),
            serde_json::to_string_pretty(&acc)?.as_bytes(),
        )?;
        info!(hostname = %acc.hostname, "registered with lan-cert provider");
        Ok(acc)
    }

    async fn update_ip(&self, acc: &Account) -> Result<()> {
        let resp = self
            .http
            .put(format!("{}/v1/ip", self.base))
            .bearer_auth(&acc.password)
            .json(&serde_json::json!({"ip": self.ip, "wildcard": false}))
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("lan-cert ip update failed: {}", resp.status());
        }
        Ok(())
    }

    /// Fetches the current certificate (waits while the provider is issuing).
    pub async fn fetch(&self) -> Result<(String, Vec<u8>, Vec<u8>)> {
        let acc = self.account().await?;
        for _ in 0..60 {
            let resp = self
                .http
                .get(format!("{}/v1/cert", self.base))
                .bearer_auth(&acc.password)
                .send()
                .await?;
            match resp.status().as_u16() {
                200 => {
                    let c: CertResponse = resp.json().await?;
                    info!(hostname = %c.hostname, expires = ?c.expires_at, "obtained certificate");
                    write_private(&self.dir.join("cert.pem"), c.cert_pem.as_bytes())?;
                    write_private(&self.dir.join("key.pem"), c.key_pem.as_bytes())?;
                    return Ok((c.hostname, c.cert_pem.into_bytes(), c.key_pem.into_bytes()));
                }
                202 => tokio::time::sleep(Duration::from_secs(10)).await,
                s => bail!(
                    "lan-cert /v1/cert returned {s}: {}",
                    resp.text().await.unwrap_or_default()
                ),
            }
        }
        bail!("certificate issuance did not finish in time")
    }

    /// Cached files from a previous run (lets the service start while the provider is unreachable).
    pub fn cached(&self) -> Option<(String, Vec<u8>, Vec<u8>)> {
        let acc: Account =
            serde_json::from_str(&std::fs::read_to_string(self.account_path()).ok()?).ok()?;
        let cert = std::fs::read(self.dir.join("cert.pem")).ok()?;
        let key = std::fs::read(self.dir.join("key.pem")).ok()?;
        Some((acc.hostname, cert, key))
    }
}

/// Returns the TLS config and the public hostname.
pub async fn lan_cert_config(cfg: &Config) -> Result<(RustlsConfig, String, LanCert)> {
    let lc = LanCert::new(cfg)?;
    let (host, cert, key) = match lc.cached() {
        Some(c) => c,
        None => lc.fetch().await.context("obtaining initial certificate")?,
    };
    let rc = RustlsConfig::from_pem(cert, key).await?;
    Ok((rc, host, lc))
}

pub async fn renew_loop(lc: LanCert, rc: RustlsConfig) {
    loop {
        match lc.fetch().await {
            Ok((_, cert, key)) => {
                if let Err(e) = rc.reload_from_pem(cert, key).await {
                    warn!(error = %e, "reloading certificate failed");
                }
            }
            Err(e) => warn!(error = %format!("{e:#}"), "certificate refresh failed"),
        }
        tokio::time::sleep(Duration::from_secs(12 * 3600)).await;
    }
}
