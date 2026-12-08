//! Configuration: a TOML file for non-secret settings; secrets come from
//! environment variables (or files named by `*_FILE` variables / `*_file` keys)
//! so that deployment tooling can inject them without touching the config.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// State DB, raw mails, documents, TLS material.
    pub data_dir: PathBuf,
    /// HTTPS (or plain HTTP when `tls.mode = "none"`) listener for the dashboard
    /// and the projector endpoint.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Optional plain-HTTP listener that only redirects to HTTPS.
    #[serde(default)]
    pub redirect_listen: Option<String>,
    /// Unix socket where the aiworker fetches jobs and posts results.
    pub ai_socket: PathBuf,
    /// UIDs allowed to connect to `ai_socket` (checked with SO_PEERCRED).
    pub ai_allowed_uids: Vec<u32>,
    #[serde(default = "default_backfill_days")]
    pub backfill_days: i64,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    /// Hide delivered orders from the overview after this many days.
    #[serde(default = "default_delivered_visible_days")]
    pub delivered_visible_days: i64,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub accounts: Vec<AccountConfig>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub mode: TlsMode,
    /// Base URL of close2/cert-provider-for-lan.
    pub lan_cert_url: Option<String>,
    /// The private LAN IP the issued hostname should resolve to.
    pub lan_cert_ip: Option<String>,
    /// For `mode = "files"`.
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    #[default]
    None,
    LanCert,
    Files,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AccountConfig {
    /// Stable identifier, stored in the DB. Usually the mail address.
    pub name: String,
    #[serde(default = "default_imap_host")]
    pub host: String,
    #[serde(default = "default_imap_port")]
    pub port: u16,
    pub username: String,
    /// Name of the environment variable holding the password.
    pub password_env: Option<String>,
    /// Alternatively a file containing the password (e.g. systemd credential).
    pub password_file: Option<PathBuf>,
    #[serde(default = "default_mailboxes")]
    pub mailboxes: Vec<String>,
}

impl AccountConfig {
    pub fn password(&self) -> Result<String> {
        if let Some(var) = &self.password_env {
            if let Ok(v) = std::env::var(var) {
                return Ok(clean_secret(&v));
            }
        }
        if let Some(f) = &self.password_file {
            return read_secret_file(f);
        }
        bail!(
            "no password for account {} (set {} or password_file)",
            self.name,
            self.password_env.as_deref().unwrap_or("password_env")
        )
    }
}

fn default_listen() -> String {
    "0.0.0.0:8443".into()
}
fn default_backfill_days() -> i64 {
    365
}
fn default_poll_interval() -> u64 {
    300
}
fn default_delivered_visible_days() -> i64 {
    7
}
fn default_imap_host() -> String {
    "imap.gmail.com".into()
}
fn default_imap_port() -> u16 {
    993
}
fn default_mailboxes() -> Vec<String> {
    vec!["[Gmail]/All Mail".into()]
}

/// App passwords are often displayed with spaces; strip all whitespace.
fn clean_secret(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub fn read_secret_file(p: &Path) -> Result<String> {
    let s =
        std::fs::read_to_string(p).with_context(|| format!("reading secret {}", p.display()))?;
    Ok(clean_secret(&s))
}

/// Reads a secret from `NAME` or from the file named by `NAME_FILE`.
pub fn env_secret(name: &str) -> Option<String> {
    if let Ok(v) = std::env::var(name) {
        if !v.trim().is_empty() {
            return Some(clean_secret(&v));
        }
    }
    if let Ok(f) = std::env::var(format!("{name}_FILE")) {
        return read_secret_file(Path::new(&f)).ok();
    }
    None
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: Config = toml::from_str(&s).context("parsing config")?;
        if cfg.tls.mode == TlsMode::LanCert
            && (cfg.tls.lan_cert_url.is_none() || cfg.tls.lan_cert_ip.is_none())
        {
            bail!("tls.mode = lan-cert requires tls.lan_cert_url and tls.lan_cert_ip");
        }
        if cfg.tls.mode == TlsMode::Files
            && (cfg.tls.cert_file.is_none() || cfg.tls.key_file.is_none())
        {
            bail!("tls.mode = files requires tls.cert_file and tls.key_file");
        }
        let mut names = std::collections::HashSet::new();
        for a in &cfg.accounts {
            if !names.insert(&a.name) {
                bail!("duplicate account name {}", a.name);
            }
        }
        Ok(cfg)
    }
}
