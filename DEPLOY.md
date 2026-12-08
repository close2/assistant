# Deployment

This describes **what** the target host needs. Provisioning is done by the
infrastructure repository (Ansible); nothing here should be configured by hand.

Target: Debian 13 LXC, 2 vCPU, 1 GiB RAM. Measured on one year of mail from two
accounts (~2,800 mails): gatekeeper ≈ 50 MB RSS, aiworker ≈ 110 MB RSS, data ≈ 180 MB.

## 1. Artifacts

GitHub release `close2/assistant` → `assistant-vX.Y.Z-linux-x86_64.tar.gz` (+ `.sha256`):

```
bin/gatekeeper        static-ish Rust binary (glibc), no runtime deps
wheelhouse/*.whl      aiworker + all Python dependencies (offline install)
share/                example config, example systemd units, docs
```

Install:

```sh
install -m 0755 bin/gatekeeper /opt/assistant/bin/gatekeeper
python3 -m venv /opt/assistant/aiworker-venv          # Debian: python3-venv
/opt/assistant/aiworker-venv/bin/pip install --no-index --find-links wheelhouse aiworker
```

Both are owned by root and read-only for the service users.

## 2. Users and directories (already provisioned on `assistant`)

| Path | Owner | Mode | Content |
|---|---|---|---|
| `/etc/assistant/gatekeeper/` | `root:gatekeeper` | 0750 | `gatekeeper.toml`, `secrets.env` (0640) |
| `/var/lib/assistant/gatekeeper/` | `gatekeeper:gatekeeper` | 0750 | `state.sqlite3`, `mail/`, `documents/`, `tls/` |
| `/etc/assistant/aiworker/` | `root:aiworker` | 0750 | `anthropic-api-key` (0640) |
| `/var/lib/assistant/aiworker/` | `aiworker:aiworker` | 0750 | `batches.json` (in-flight Batch API jobs) |
| `/run/assistant/` | `gatekeeper` | 0755 | `ai.sock` (created by systemd `RuntimeDirectory=`) |
| `/var/backups/assistant/` | `root:root` | 0750 | SQLite backups (section 7) |

The gatekeeper creates `mail/`, `documents/` and `tls/` itself. The aiworker
must not be able to read anything under `/var/lib/assistant/gatekeeper` or
`/etc/assistant/gatekeeper`.

## 3. Configuration

`/etc/assistant/gatekeeper/gatekeeper.toml`: see
[`config/gatekeeper.example.toml`](config/gatekeeper.example.toml). For production:

```toml
data_dir = "/var/lib/assistant/gatekeeper"
listen = "0.0.0.0:443"
redirect_listen = "0.0.0.0:80"
ai_socket = "/run/assistant/ai.sock"
ai_allowed_uids = [1012]          # aiworker
backfill_days = 365

[tls]
mode = "lan-cert"
lan_cert_url = "https://lan-cert.hexe.monster"
lan_cert_ip = "<assistant-lan-ip>"

[[accounts]]                       # one block per mailbox
name = "<address>"                 # stable id, never rename
username = "<address>"
password_env = "IMAP_PASSWORD_1"
# host/port default to imap.gmail.com:993, mailboxes to ["[Gmail]/All Mail"]
```

Moving from Gmail to another IMAP provider is a config change (`host`,
`mailboxes`). Keep `name` stable: messages are keyed by account name, so
Message-ID based de-duplication prevents re-processing mails that exist in both.
Note: `backfill_days` only applies to the first sync of a mailbox.

## 4. Secrets (environment)

gatekeeper (`EnvironmentFile=/etc/assistant/gatekeeper/secrets.env`, 0640 root:gatekeeper):

| Variable | Required | Purpose |
|---|---|---|
| `IMAP_PASSWORD_<n>` | yes | One per account, name as in `password_env`. Gmail: app password (requires 2FA). Spaces are ignored. |
| `LAN_CERT_ADMIN_TOKEN` | first start | Registers the device at the cert provider. Not needed once `tls/account.json` exists (see below). |
| `DASHBOARD_PASSWORD` | recommended | Enables HTTP basic auth for the dashboard (any username). |
| `PROJECTOR_TOKEN` | optional | Requires `Bearer` token for `/api/projector/summary`. |

Each variable can also be given as a file via `<NAME>_FILE=/path`.

aiworker:

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY_FILE` / `ANTHROPIC_API_KEY` | – | Claude Platform API key (`/etc/assistant/aiworker/anthropic-api-key`). |
| `AIWORKER_SOCKET` | `/run/assistant/ai.sock` | |
| `AIWORKER_STATE_DIR` | `/var/lib/assistant/aiworker` | |
| `AIWORKER_MODEL` | `claude-opus-5-5` | |
| `AIWORKER_MONTHLY_BUDGET_USD` | `50` | Hard stop for new jobs once this month's recorded + in-flight spend reaches it. Set also a spend limit on platform.claude.com. |
| `AIWORKER_BATCH_MIN_JOBS` | `10` | Queues at least this long use the Batch API (50 % cheaper, minutes–hours latency). |
| `AIWORKER_POLL_SECS` | `60` | |

## 5. TLS (cert-provider-for-lan)

On first start the gatekeeper calls `POST /register` with `LAN_CERT_ADMIN_TOKEN`
and stores the device credentials in `/var/lib/assistant/gatekeeper/tls/account.json`
(0600). The generated hostname (random, e.g. `brave-otter-1a2b.iot.example.org`)
is logged at startup and resolves to `lan_cert_ip`. The certificate is refreshed
every 12 h and hot-reloaded; the last certificate is cached for offline restarts.

To keep the hostname fixed and known to the infrastructure repo (e.g. for
`satellite`), register once and deploy the account file yourself:

```sh
curl -sS -X POST https://lan-cert.hexe.monster/register \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
     -d '{"ip":"<assistant-lan-ip>","wildcard":false}'
# -> {"hostname": "...", "username": "...", "password": "...", ...}
```

Template it (git-crypt secret) to `/var/lib/assistant/gatekeeper/tls/account.json`,
mode 0600, owner gatekeeper:

```json
{"hostname": "<hostname>", "username": "<username>", "password": "<password>", "ip": "<assistant-lan-ip>"}
```

If `lan_cert_ip` later differs from `ip` in that file, the gatekeeper updates the
DNS record via `PUT /v1/ip`.

## 6. systemd

Reference units: [`contrib/systemd/`](contrib/systemd/). Important points:

- gatekeeper: `User=gatekeeper`, `RuntimeDirectory=assistant` (0755,
  `RuntimeDirectoryPreserve=yes`), `AmbientCapabilities=CAP_NET_BIND_SERVICE`
  for ports 80/443, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/assistant/gatekeeper`,
  `EnvironmentFile=/etc/assistant/gatekeeper/secrets.env`.
- aiworker: `User=aiworker`, `ProtectSystem=strict`,
  `ReadWritePaths=/var/lib/assistant/aiworker`,
  `InaccessiblePaths=/var/lib/assistant/gatekeeper /etc/assistant/gatekeeper`.
- The aiworker talks to the gatekeeper over the Unix socket only. The existing
  nftables rule for UID 1012 (DNS + TCP 443) is sufficient; it needs no TCP access
  to localhost.
- Upgrades: replace binary/venv, `systemctl restart` both. The database schema
  migrates automatically on start (`PRAGMA user_version`).

## 7. Network

| Port | Who | What |
|---|---|---|
| 443/tcp | admin networks, `satellite` | dashboard, `/api/projector/summary` |
| 80/tcp | same | redirect to HTTPS |
| outbound 993 | gatekeeper | IMAP |
| outbound 443 | gatekeeper | lan-cert.hexe.monster |
| outbound 443 | aiworker | api.anthropic.com |

The dashboard has no public exposure. Use `DASHBOARD_PASSWORD` anyway: everyone
on the admin networks could otherwise read every invoice. Mail-sending features
will require it.

## 8. Backups

`/var/lib/assistant/gatekeeper` is covered by the nightly vzdump of the rootfs
(ZFS snapshot; SQLite runs in WAL mode and is crash-consistent). For an
application-consistent copy, add a root timer:

```sh
sqlite3 /var/lib/assistant/gatekeeper/state.sqlite3 \
  ".backup /var/backups/assistant/state-$(date +%F).sqlite3"
find /var/backups/assistant -name 'state-*.sqlite3' -mtime +14 -delete
```

(`sqlite3` package required.) `mail/` and `documents/` are append-only files
named by content; the vzdump backup suffices.

## 9. First start / operations

1. Start the gatekeeper: it registers TLS (if needed), then imports
   `backfill_days` of mail from every account (about 1 minute per 1,000 mails).
2. Start the aiworker: the import queue is processed through the Batch API
   (usually < 1 h). Expect roughly $10–20 per 1,000 mails for the first import
   with `claude-opus-5-5`, later a few dollars per month.
3. Dashboard → System card shows sync status, AI backlog and spend.

Logs: `journalctl -u assistant-gatekeeper -u assistant-aiworker`. Set
`RUST_LOG=debug` / `AIWORKER_LOG_LEVEL=DEBUG` for more detail.
