# assistant

A private back-office for one person: it reads the owner's mailboxes and keeps track of

- **orders** (ordered → shipped → delivered; delivered orders stay visible for a week),
- **invoices** to pay vs. paid (payment confirmations mark invoices paid automatically),
- **tax-return exports** per year, split into *computer* and *other* (ZIP of PDFs + CSV),
- **medical reimbursements** (Wahlarzt bill → ÖGK → Generali),
- **domains** (which were paid when, paid-until dates),
- a **projector summary** (JSON) for the living-room dashboard.

Mail is untrusted input. The design keeps the AI away from the mailbox.

## Architecture

```
                IMAP :993, read-only (EXAMINE + BODY.PEEK)
 mailboxes ◄───────────────────────────── gatekeeper (Rust, UID gatekeeper)
                                            │  SQLite state, raw mails (zstd), documents
                                            │  HTTPS dashboard + /api/projector/summary
                                            │
                                            │ Unix socket /run/assistant/ai.sock
                                            │ (peer UID checked via SO_PEERCRED)
                                            ▼
                                          aiworker (Python, UID aiworker) ──► api.anthropic.com
```

- **gatekeeper** owns everything: mailbox credentials, state, documents. It parses
  mails, offers *jobs* to the aiworker, validates every returned result strictly
  and merges it deterministically into orders/invoices/payments/claims/domains.
  It never deletes, moves, flags or sends mail; later mail actions go through the
  `action_requests` table and require owner confirmation in the dashboard.
- **aiworker** holds only the Claude API key. It has no mail credentials, can only
  reach the gatekeeper socket and `:443` (kernel firewall on the target host),
  and can only *propose* structured data. The worst a prompt-injection mail can
  achieve is wrong data on the dashboard, and every record links to its source
  mail. Changed IBANs for known vendors are flagged.

### AI pipeline and costs

1. **Triage** (headers, attachment names, first 3000 characters) → relevant or not.
   About $0.004 per mail with the Batch API.
2. **Extraction** for relevant mails only (full text + PDFs/images as documents) →
   structured documents (order confirmation, shipping notice, invoice, payment
   confirmation, domain renewal, medical invoice, ...). Roughly $0.01–0.03 per mail.

Large queues (the initial import) use the Message Batches API (50 % cheaper),
small queues use direct calls. A monthly budget (`AIWORKER_MONTHLY_BUDGET_USD`)
is enforced against the costs recorded by the gatekeeper plus the estimate
of in-flight batches. Model: `claude-opus-5-5`. Structured outputs (JSON schema)
are used for all results.

## Dashboard

`/` overview · `/orders` · `/invoices` (mark paid, edit, tax category) ·
`/medical` (advance claims; ÖGK/Generali don't send mail) · `/domains` ·
`/tax?year=` + ZIP export · `/mail` (all ingested mails, AI results, re-run) ·
`/upload` (paper invoices) · `/audit` (log of every change).

Server-rendered HTML, no JavaScript, no external resources. Optional basic auth
(`DASHBOARD_PASSWORD`); cross-site POSTs are rejected.

## Projector

`GET /api/projector/summary` returns JSON (see [docs/projector.md](docs/projector.md)).
If `PROJECTOR_TOKEN` is set, pass it as `Authorization: Bearer …` or `?token=…`.

## Development

```sh
# gatekeeper
cargo build --release -p gatekeeper
gatekeeper --config my-dev.toml            # see config/gatekeeper.example.toml

# aiworker
python3 -m venv .venv && .venv/bin/pip install -e ./aiworker
AIWORKER_SOCKET=/path/to/ai.sock AIWORKER_STATE_DIR=/tmp/aiw \
  ANTHROPIC_API_KEY_FILE=~/key .venv/bin/aiworker            # daemon
.venv/bin/aiworker once triage 5                              # process 5 jobs directly and exit

cargo test && python -m unittest discover -s aiworker/tests
```

For development, `tls.mode = "none"` serves plain HTTP. Set `ai_allowed_uids` to
your own UID.

Deployment: see [DEPLOY.md](DEPLOY.md).
