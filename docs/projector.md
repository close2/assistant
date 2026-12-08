# Projector feed

`GET https://<gatekeeper-host>/api/projector/summary`

- No auth, unless `PROJECTOR_TOKEN` is set in the gatekeeper environment; then
  send `Authorization: Bearer <token>` (or `?token=<token>`).
- `Access-Control-Allow-Origin: *`, so a browser-based dashboard can fetch it directly.
- Dates are local `YYYY-MM-DD`; amounts are numbers; strings may be `null`.

```json
{
  "generated_at": "2026-12-08T23:40:00+01:00",
  "last_mail_sync": "2026-12-08 23:35",
  "invoices_open": {
    "count": 2,
    "totals": {"EUR": 137.5},
    "overdue_count": 1,
    "items": [
      {"vendor": "Hosting GmbH", "amount": 37.5, "currency": "EUR", "kind": "invoice",
       "issue_date": "2026-11-20", "due_date": "2026-12-04", "days_until_due": -4,
       "overdue": true, "iban_changed": false}
    ]
  },
  "orders": [
    {"vendor": "reichelt", "items": ["Raspberry Pi 5 8GB"], "status": "shipped",
     "ordered": "2026-12-05", "expected": "2026-12-09", "delivered": "",
     "carrier": "DHL", "overdue": false}
  ],
  "medical_claims": [
    {"provider": "Osteopathie X", "amount": 120.0, "currency": "EUR", "stage": "paid",
     "next_step": "submit to ÖGK", "treatment_date": "2026-11-28", "since": "2026-11-30"}
  ],
  "domains": [
    {"name": "example.com", "registrar": "INWX", "last_paid": "2026-11-02",
     "amount": 12.9, "currency": "EUR", "paid_until": "2027-11-02"}
  ]
}
```

`orders` contains orders that are ordered/shipped plus those delivered in the last
`delivered_visible_days` days (default 7). `domains` contains domains paid in the
last 60 days or expiring within 45 days. `medical_claims` contains all claims not
yet `done`.

## satellite integration

The projector dashboard on `satellite` (`/opt/projector-dashboard/`) can poll this
endpoint every few minutes, the same way it polls ÖBB and yr.no. The
gatekeeper's hostname comes from the lan-cert provider (see DEPLOY.md, "TLS").
It serves a publicly trusted Let's Encrypt certificate, so no extra CA is needed
on `satellite`. The host firewall must allow `satellite` to reach the gatekeeper on 443.
