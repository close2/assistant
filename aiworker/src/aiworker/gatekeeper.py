"""Client for the gatekeeper's Unix-socket job API (the aiworker's only way to
see mail data; it has no mailbox credentials)."""

from __future__ import annotations

import httpx


class Gatekeeper:
    def __init__(self, socket_path: str):
        self._client = httpx.Client(
            transport=httpx.HTTPTransport(uds=socket_path),
            base_url="http://gatekeeper",
            timeout=httpx.Timeout(120.0),
        )

    def lease(self, stage: str, limit: int, lease_secs: int) -> list[dict]:
        r = self._client.get("/ai/v1/jobs", params={"stage": stage, "limit": limit, "lease_secs": lease_secs})
        r.raise_for_status()
        return r.json()["jobs"]

    def post_result(self, payload: dict) -> dict:
        r = self._client.post("/ai/v1/results", json=payload)
        if r.status_code >= 400:
            raise RuntimeError(f"gatekeeper rejected result: {r.status_code} {r.text[:500]}")
        return r.json()

    def spend(self, since: int) -> dict:
        r = self._client.get("/ai/v1/spend", params={"since": since})
        r.raise_for_status()
        return r.json()
