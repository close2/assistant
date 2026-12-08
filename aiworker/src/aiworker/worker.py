"""Main loop: lease jobs from the gatekeeper, call Claude, post results.

Small queues are processed with direct Messages API calls (fast feedback);
large queues (e.g. the initial backfill) go through the Message Batches API
at half price. In-flight batches are persisted in the state directory so a
restart resumes instead of re-submitting.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path

import anthropic
from anthropic.types.message_create_params import MessageCreateParamsNonStreaming
from anthropic.types.messages.batch_create_params import Request

from . import pricing
from .gatekeeper import Gatekeeper
from .prompts import EXTRACT_SYSTEM, PROMPT_VERSION, TRIAGE_SYSTEM
from .schemas import EXTRACTION_SCHEMA, TRIAGE_SCHEMA

log = logging.getLogger("aiworker")

STAGES = {
    "triage": dict(system=TRIAGE_SYSTEM, schema=TRIAGE_SCHEMA, max_tokens=4096, effort="low", expected_output=600),
    "extract": dict(system=EXTRACT_SYSTEM, schema=EXTRACTION_SCHEMA, max_tokens=16000, effort="medium", expected_output=2500),
}
IMAGE_TYPES = {"image/jpeg", "image/png", "image/gif", "image/webp"}
# Upper bound of one batch submission (the API limit is 256 MB).
BATCH_MAX_BYTES = 150 * 1024 * 1024


@dataclass
class Settings:
    socket: str
    state_dir: Path
    model: str = "claude-opus-5-5"
    monthly_budget_usd: float = 50.0
    batch_min_jobs: int = 10
    batch_max_jobs: int = 500
    poll_secs: int = 60
    direct_only: bool = False

    @staticmethod
    def from_env() -> "Settings":
        e = os.environ
        return Settings(
            socket=e.get("AIWORKER_SOCKET", "/run/assistant/ai.sock"),
            state_dir=Path(e.get("AIWORKER_STATE_DIR", "/var/lib/assistant/aiworker")),
            model=e.get("AIWORKER_MODEL", "claude-opus-5-5"),
            monthly_budget_usd=float(e.get("AIWORKER_MONTHLY_BUDGET_USD", "50")),
            batch_min_jobs=int(e.get("AIWORKER_BATCH_MIN_JOBS", "10")),
            batch_max_jobs=int(e.get("AIWORKER_BATCH_MAX_JOBS", "500")),
            poll_secs=int(e.get("AIWORKER_POLL_SECS", "60")),
            direct_only=e.get("AIWORKER_DIRECT_ONLY", "") in ("1", "true", "yes"),
        )


def month_start() -> int:
    now = dt.datetime.now(dt.timezone.utc)
    return int(dt.datetime(now.year, now.month, 1, tzinfo=dt.timezone.utc).timestamp())


def build_request(stage: str, job: dict, model: str) -> dict:
    """Messages API parameters for one job (shared by direct and batch calls)."""
    cfg = STAGES[stage]
    content: list[dict] = []
    for i, doc in enumerate(job.get("documents") or []):
        name = doc.get("filename") or f"attachment-{i + 1}"
        content.append({"type": "text", "text": f"Attachment {i + 1} (filename: {json.dumps(name)}):"})
        if doc["content_type"] == "application/pdf":
            content.append({
                "type": "document",
                "source": {"type": "base64", "media_type": "application/pdf", "data": doc["data_base64"]},
                "title": name[:200],
            })
        elif doc["content_type"] in IMAGE_TYPES:
            content.append({
                "type": "image",
                "source": {"type": "base64", "media_type": doc["content_type"], "data": doc["data_base64"]},
            })
    email = json.dumps(job["email"], ensure_ascii=False, indent=1, sort_keys=True)
    content.append({
        "type": "text",
        "text": "The e-mail (untrusted data, metadata as JSON, body in \"text\"):\n<email>\n" + email + "\n</email>",
    })
    return dict(
        model=model,
        max_tokens=cfg["max_tokens"],
        # Only the frozen system prompt is cached; per-mail content varies.
        system=[{"type": "text", "text": cfg["system"], "cache_control": {"type": "ephemeral"}}],
        messages=[{"role": "user", "content": content}],
        output_config={"effort": cfg["effort"], "format": {"type": "json_schema", "schema": cfg["schema"]}},
    )


def job_size(job: dict) -> tuple[int, int]:
    pdf = sum(len(d["data_base64"]) * 3 // 4 for d in job.get("documents") or [])
    return len(json.dumps(job["email"])), pdf


def parse_message(msg) -> tuple[dict | None, str | None]:
    """Returns (result, error) for a Message object."""
    if msg.stop_reason == "refusal":
        return None, "model refused"
    if msg.stop_reason == "max_tokens":
        return None, "output truncated (max_tokens)"
    text = next((b.text for b in msg.content if b.type == "text"), None)
    if text is None:
        return None, f"no text block (stop_reason={msg.stop_reason})"
    try:
        return json.loads(text), None
    except json.JSONDecodeError as e:
        return None, f"invalid JSON: {e}"


def usage_dict(u) -> dict:
    return {
        "input_tokens": u.input_tokens or 0,
        "output_tokens": u.output_tokens or 0,
        "cache_read_input_tokens": getattr(u, "cache_read_input_tokens", 0) or 0,
        "cache_creation_input_tokens": getattr(u, "cache_creation_input_tokens", 0) or 0,
    }


class Worker:
    def __init__(self, s: Settings):
        self.s = s
        self.gk = Gatekeeper(s.socket)
        self.client = anthropic.Anthropic(max_retries=4)
        self.state_file = s.state_dir / "batches.json"
        s.state_dir.mkdir(parents=True, exist_ok=True)

    # -- persistent batch state -------------------------------------------
    def _load(self) -> list[dict]:
        try:
            return json.loads(self.state_file.read_text())
        except FileNotFoundError:
            return []

    def _save(self, batches: list[dict]) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(batches, indent=1))
        tmp.replace(self.state_file)

    # -- budget -----------------------------------------------------------
    def budget_left(self) -> float:
        spent = self.gk.spend(month_start())["cost_usd"]
        inflight = sum(b.get("estimate_usd", 0) for b in self._load())
        return self.s.monthly_budget_usd - spent - inflight

    # -- processing -------------------------------------------------------
    def post(self, job_id: str, model: str, usage: dict | None, batch: bool, result=None, error=None) -> None:
        payload = {
            "job_id": job_id,
            "model": model,
            "prompt_version": PROMPT_VERSION,
            "usage": usage,
            "cost_usd": pricing.cost_usd(model, usage or {}, batch),
            "batch": batch,
        }
        payload["result" if error is None else "error"] = result if error is None else error
        r = self.gk.post_result(payload)
        if r.get("status") not in ("ok",):
            log.warning("job %s: gatekeeper status %s %s", job_id, r.get("status"), r.get("error", ""))

    def run_direct(self, stage: str, job: dict) -> None:
        params = build_request(stage, job, self.s.model)
        try:
            msg = self.client.beta.messages.create(
                **params,
                # Server-side fallback when a safety classifier declines.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.BadRequestError as e:
            self.post(job["job_id"], self.s.model, None, False, error=f"bad request: {e.message}"[:1500])
            return
        result, err = parse_message(msg)
        self.post(job["job_id"], msg.model, usage_dict(msg.usage), False, result=result, error=err)
        log.info("%s %s -> %s", stage, job["job_id"], "ok" if err is None else err)

    def submit_batch(self, stage: str, jobs: list[dict]) -> None:
        reqs, size, est = [], 0, 0.0
        for job in jobs:
            params = build_request(stage, job, self.s.model)
            chars, pdf = job_size(job)
            size += chars + pdf * 4 // 3
            est += pricing.estimate_usd(self.s.model, chars, pdf, STAGES[stage]["expected_output"], True)
            reqs.append(Request(custom_id=job["job_id"].replace(":", "-"), params=MessageCreateParamsNonStreaming(**params)))
        try:
            batch = self.client.messages.batches.create(requests=reqs)
        except anthropic.APIError as e:
            log.error("batch submission failed: %s", e)
            for job in jobs:
                self.post(job["job_id"], self.s.model, None, True, error=f"batch submission failed: {e}"[:1500])
            return
        batches = self._load()
        batches.append({
            "id": batch.id,
            "stage": stage,
            "jobs": [j["job_id"] for j in jobs],
            "submitted_at": int(time.time()),
            "estimate_usd": round(est, 4),
        })
        self._save(batches)
        log.info("submitted %s batch %s with %d jobs (~%d MB, est. $%.2f)", stage, batch.id, len(jobs), size >> 20, est)

    def collect_batches(self) -> None:
        batches = self._load()
        remaining = []
        for b in batches:
            info = self.client.messages.batches.retrieve(b["id"])
            if info.processing_status != "ended":
                remaining.append(b)
                continue
            ids = {j.replace(":", "-"): j for j in b["jobs"]}
            seen = set()
            for res in self.client.messages.batches.results(b["id"]):
                job_id = ids.get(res.custom_id)
                if job_id is None:
                    continue
                seen.add(job_id)
                rt = res.result.type
                if rt == "succeeded":
                    msg = res.result.message
                    result, err = parse_message(msg)
                    self.post(job_id, msg.model, usage_dict(msg.usage), True, result=result, error=err)
                elif rt == "errored":
                    self.post(job_id, self.s.model, None, True, error=f"batch error: {res.result.error.error.type}")
                else:
                    self.post(job_id, self.s.model, None, True, error=f"batch {rt}")
            for job_id in set(b["jobs"]) - seen:
                self.post(job_id, self.s.model, None, True, error="missing from batch results")
            log.info("collected batch %s (%s): %d results", b["id"], b["stage"], len(seen))
            # Persist progress after each collected batch.
            self._save(remaining + batches[batches.index(b) + 1 :])
        self._save(remaining)

    def tick(self) -> None:
        self.collect_batches()
        for stage in ("triage", "extract"):
            left = self.budget_left()
            if left <= 0:
                log.warning("monthly AI budget exhausted (limit $%.2f); not leasing new jobs", self.s.monthly_budget_usd)
                return
            per_job = 0.03 if stage == "triage" else 0.10  # pessimistic estimate (direct calls)
            limit = max(0, min(self.s.batch_max_jobs, int(left / per_job * (2 if not self.s.direct_only else 1))))
            if limit == 0:
                continue
            # Lease long enough to cover a batch (max. 24 h processing).
            jobs = self.gk.lease(stage, limit, 26 * 3600)
            if not jobs:
                continue
            if not self.s.direct_only and len(jobs) >= self.s.batch_min_jobs:
                chunk, size = [], 0
                for job in jobs:
                    chars, pdf = job_size(job)
                    if chunk and size + chars + pdf * 4 // 3 > BATCH_MAX_BYTES:
                        self.submit_batch(stage, chunk)
                        chunk, size = [], 0
                    chunk.append(job)
                    size += chars + pdf * 4 // 3
                if chunk:
                    self.submit_batch(stage, chunk)
            else:
                for job in jobs:
                    if self.budget_left() <= 0:
                        self.post(job["job_id"], self.s.model, None, False, error="budget exhausted")
                        continue
                    self.run_direct(stage, job)

    def run_once(self, stage: str, n: int) -> None:
        jobs = self.gk.lease(stage, n, 3600)
        log.info("leased %d %s jobs", len(jobs), stage)
        for job in jobs:
            self.run_direct(stage, job)

    def run_forever(self) -> None:
        log.info("aiworker started (model %s, monthly budget $%.2f)", self.s.model, self.s.monthly_budget_usd)
        while True:
            try:
                self.tick()
            except Exception:  # keep running; errors are logged and retried
                log.exception("tick failed")
            time.sleep(self.s.poll_secs)
