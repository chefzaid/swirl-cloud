#!/usr/bin/env python3
"""Real outbound HMAC-SHA256 webhook delivery worker with SQLite delivery log (TODO §67 B).

Validates every destination URL against SSRF at delivery time, signs the canonical
JSON payload with `X-Swirl-Signature-256`, performs a real HTTP POST with bounded
timeouts, and records every attempt (status code, latency, error) into SQLite.
"""

from __future__ import annotations

import datetime as dt
import json
import threading
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
import uuid

import cloud_validation as cv
import deployment_webhooks


class _NoRedirectHandler(HTTPRedirectHandler):
    """Refuse HTTP 3xx redirects on outbound webhooks to block redirect-based SSRF."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = build_opener(_NoRedirectHandler())


WEBHOOK_WORKER_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    webhook_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    event TEXT NOT NULL,
    url TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    error TEXT NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_retry_queue (
    id TEXT PRIMARY KEY,
    webhook_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    event TEXT NOT NULL,
    url TEXT NOT NULL,
    signing_secret TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    actor TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 1,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT NOT NULL,
    last_error TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
);
"""


def ensure_delivery_schema(plane: Any) -> None:
    plane.conn.executescript(WEBHOOK_WORKER_SCHEMA_SQL)
    plane.conn.commit()


BACKOFF_SECONDS = (30, 120, 480, 1920, 3600)


def _read_webhook_http_error(exc: HTTPError) -> tuple[int, bool, str]:
    with exc:
        try:
            err_msg = exc.read(4096).decode("utf-8", errors="replace")[:240]
        except Exception:
            err_msg = str(exc.reason)[:240]
        return int(exc.code), False, err_msg


def _post_webhook_urllib(
    url: str,
    body_bytes: bytes,
    headers: dict[str, str],
    *,
    timeout: int,
    skip_ssrf_for_test: bool,
) -> tuple[int, bool, str]:
    if not skip_ssrf_for_test:
        cv.validate_resolved_ips_no_ssrf(url, label="Webhook URL", error_cls=deployment_webhooks.WebhookError)
    req = Request(url, data=body_bytes, headers=headers, method="POST")
    with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
        http_status = int(resp.status)
        return http_status, 200 <= http_status < 300, ""


def _send_webhook_http(
    url: str,
    body_bytes: bytes,
    headers: dict[str, str],
    *,
    timeout: int,
    transport: Callable[[str, bytes, dict[str, str]], tuple[int, str]] | None,
    skip_ssrf_for_test: bool,
) -> tuple[int, bool, str]:
    try:
        if transport is not None:
            http_status, resp_text = transport(url, body_bytes, headers)
            ok = 200 <= http_status < 300
            return http_status, ok, "" if ok else (resp_text or f"HTTP {http_status}")[:240]
        return _post_webhook_urllib(
            url, body_bytes, headers, timeout=timeout, skip_ssrf_for_test=skip_ssrf_for_test
        )
    except deployment_webhooks.WebhookError:
        raise
    except HTTPError as exc:
        return _read_webhook_http_error(exc)
    except URLError as exc:
        return 0, False, f"Network/DNS error: {exc.reason}"[:240]
    except Exception as exc:
        return 0, False, str(exc)[:240]


def _record_delivery_and_retry(
    plane: Any,
    *,
    delivery_id: str,
    webhook_id: str,
    org_id: str,
    project_id: str,
    event: str,
    url: str,
    signing_secret: str,
    payload: dict[str, Any],
    http_status: int,
    ok: bool,
    duration_ms: int,
    err_msg: str,
    actor: str,
    ts: str,
) -> str | None:
    plane.conn.execute(
        """
        INSERT INTO webhook_deliveries
          (id, webhook_id, org_id, project_id, event, url, http_status, ok, duration_ms, error, actor, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (delivery_id, webhook_id, org_id, project_id, event, url, http_status, 1 if ok else 0, duration_ms, err_msg, actor, ts),
    )
    queued_retry_id = None
    if not ok and (http_status == 0 or http_status >= 500):
        queued_retry_id = f"rtry-{uuid.uuid4().hex[:10]}"
        next_at = cv.utc_now_iso(dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=BACKOFF_SECONDS[0]))
        plane.conn.execute(
            """
            INSERT INTO webhook_retry_queue
              (id, webhook_id, org_id, project_id, event, url, signing_secret, payload_json, actor, attempts, max_attempts, next_attempt_at, last_error, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 'pending', ?)
            """,
            (queued_retry_id, webhook_id, org_id, project_id, event, url, signing_secret, json.dumps(payload, sort_keys=True), actor, len(BACKOFF_SECONDS), next_at, err_msg, ts),
        )
    plane.conn.commit()
    return queued_retry_id


def deliver_webhook_now(
    plane: Any,
    *,
    webhook_id: str,
    org_id: str,
    project_id: str,
    event: str,
    url: str,
    signing_secret: str,
    payload: dict[str, Any],
    actor: str,
    timeout: int = 8,
    transport: Callable[[str, bytes, dict[str, str]], tuple[int, str]] | None = None,
    skip_ssrf_for_test: bool = False,
) -> dict[str, Any]:
    """Dispatch a single signed outbound webhook HTTP POST and log the real attempt."""
    ensure_delivery_schema(plane)
    if (
        not isinstance(event, str)
        or not event.strip()
        or any(ch.isspace() or ord(ch) < 32 for ch in event)
    ):
        raise deployment_webhooks.WebhookError(f"Invalid webhook event name {event!r}")
    if not isinstance(skip_ssrf_for_test, bool):
        raise deployment_webhooks.WebhookError("skip_ssrf_for_test must be a boolean")
    if skip_ssrf_for_test is not True:
        cv.validate_https_url_no_ssrf(url, label="Webhook URL", error_cls=deployment_webhooks.WebhookError)

    delivery_id = f"dlv-{uuid.uuid4().hex[:12]}"
    ts = cv.utc_now_iso()
    body_obj = {**payload, "delivery_id": delivery_id, "event": event, "timestamp": ts}
    body_bytes = cv.canonical_json(body_obj).encode("utf-8")
    sig = deployment_webhooks.sign_payload(body_bytes, signing_secret)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "SwirlCloud-Webhook/1.0",
        "X-Swirl-Event": event,
        "X-Swirl-Delivery": delivery_id,
        "X-Swirl-Timestamp": ts,
        "X-Swirl-Signature-256": sig,
    }

    started = time.monotonic()
    http_status, ok, err_msg = _send_webhook_http(
        url, body_bytes, headers, timeout=timeout, transport=transport, skip_ssrf_for_test=skip_ssrf_for_test,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    queued_retry_id = _record_delivery_and_retry(
        plane,
        delivery_id=delivery_id, webhook_id=webhook_id, org_id=org_id, project_id=project_id,
        event=event, url=url, signing_secret=signing_secret, payload=payload,
        http_status=http_status, ok=ok, duration_ms=duration_ms, err_msg=err_msg, actor=actor, ts=ts,
    )
    return {
        "delivery_id": delivery_id,
        "webhook_id": webhook_id,
        "event": event,
        "url": url,
        "http_status": http_status,
        "ok": ok,
        "duration_ms": duration_ms,
        "error": err_msg,
        "signature_header": sig,
        "retry_queued_id": queued_retry_id,
        "created_at": ts,
    }


def list_retry_queue(plane: Any, *, org_id: str, project_id: str, webhook_id: str | None = None) -> list[dict[str, Any]]:
    ensure_delivery_schema(plane)
    if webhook_id:
        rows = plane.conn.execute(
            """
            SELECT id, webhook_id, event, url, attempts, max_attempts, next_attempt_at, last_error, status, created_at
            FROM webhook_retry_queue
            WHERE org_id = ? AND project_id = ? AND webhook_id = ?
            ORDER BY created_at DESC LIMIT 50
            """,
            (org_id, project_id, webhook_id),
        ).fetchall()
    else:
        rows = plane.conn.execute(
            """
            SELECT id, webhook_id, event, url, attempts, max_attempts, next_attempt_at, last_error, status, created_at
            FROM webhook_retry_queue
            WHERE org_id = ? AND project_id = ?
            ORDER BY created_at DESC LIMIT 50
            """,
            (org_id, project_id),
        ).fetchall()
    return [
        {
            "id": r[0], "webhook_id": r[1], "event": r[2], "url": r[3],
            "attempts": r[4], "max_attempts": r[5], "next_attempt_at": r[6],
            "last_error": r[7], "status": r[8], "created_at": r[9],
        }
        for r in rows
    ]


def _process_one_retry_row(
    plane: Any,
    row: tuple,
    now_dt: dt.datetime,
    transport: Callable[[str, bytes, dict[str, str]], tuple[int, str]] | None,
) -> str:
    rid, wh_id, row_org, proj_id, event, url, sec, pjson, actor, attempts, max_att = row
    try:
        payload = json.loads(pjson or "{}")
    except Exception:
        payload = {}
    try:
        res = deliver_webhook_now(
            plane, webhook_id=wh_id, org_id=row_org, project_id=proj_id,
            event=event, url=url, signing_secret=sec, payload=payload, actor=actor,
            transport=transport, skip_ssrf_for_test=bool(transport is not None),
        )
    except deployment_webhooks.WebhookError as exc:
        plane.conn.execute(
            "UPDATE webhook_retry_queue SET status = 'dead_letter', attempts = ?, last_error = ? WHERE id = ?",
            (attempts + 1, f"Policy/SSRF blocked: {exc}"[:240], rid),
        )
        plane.conn.commit()
        return "dead_lettered"
    if res.get("retry_queued_id"):
        plane.conn.execute("DELETE FROM webhook_retry_queue WHERE id = ?", (res["retry_queued_id"],))
    if res["ok"]:
        plane.conn.execute("UPDATE webhook_retry_queue SET status = 'delivered', attempts = ?, last_error = '' WHERE id = ?", (attempts + 1, rid))
        outcome = "succeeded"
    elif attempts + 1 >= max_att:
        plane.conn.execute("UPDATE webhook_retry_queue SET status = 'dead_letter', attempts = ?, last_error = ? WHERE id = ?", (attempts + 1, res["error"], rid))
        outcome = "dead_lettered"
    else:
        delay = BACKOFF_SECONDS[min(attempts, len(BACKOFF_SECONDS) - 1)]
        nxt = (now_dt + dt.timedelta(seconds=delay)).strftime("%Y-%m-%dT%H:%M:%SZ")
        plane.conn.execute(
            "UPDATE webhook_retry_queue SET attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?",
            (attempts + 1, nxt, res["error"], rid),
        )
        outcome = "rescheduled"
    plane.conn.commit()
    return outcome


def process_due_retries(
    plane: Any,
    *,
    now_iso: str | None = None,
    transport: Callable[[str, bytes, dict[str, str]], tuple[int, str]] | None = None,
    force_all: bool = False,
    org_id: str | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Process due exponential-backoff webhook retries from SQLite (optionally scoped to org/project)."""
    ensure_delivery_schema(plane)
    if not isinstance(force_all, bool):
        raise deployment_webhooks.WebhookError("force_all must be a boolean")
    now_dt = dt.datetime.now(dt.timezone.utc)
    cutoff = now_iso or now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    clauses = ["status = 'pending'"]
    params: list[Any] = []
    if not force_all:
        clauses.append("next_attempt_at <= ?")
        params.append(cutoff)
    if org_id is not None:
        clauses.append("org_id = ?")
        params.append(org_id)
    if project_id is not None:
        clauses.append("project_id = ?")
        params.append(project_id)
    rows = plane.conn.execute(
        "SELECT id, webhook_id, org_id, project_id, event, url, signing_secret, payload_json, actor, attempts, max_attempts "
        f"FROM webhook_retry_queue WHERE {' AND '.join(clauses)} LIMIT 25",
        tuple(params),
    ).fetchall()
    counts = {"succeeded": 0, "rescheduled": 0, "dead_lettered": 0}
    for r in rows:
        counts[_process_one_retry_row(plane, r, now_dt, transport)] += 1
    return {"processed": len(rows), **counts}


def start_retry_worker(plane: Any, *, interval_seconds: int = 30) -> threading.Event:
    """Start a lightweight background daemon thread processing due webhook retries."""
    stop_event = threading.Event()

    def _loop() -> None:
        while not stop_event.wait(interval_seconds):
            try:
                process_due_retries(plane)
            except Exception:
                pass

    threading.Thread(target=_loop, name="swirl-webhook-retry-worker", daemon=True).start()
    return stop_event


def list_webhook_deliveries(
    plane: Any,
    *,
    org_id: str,
    project_id: str,
    webhook_id: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    ensure_delivery_schema(plane)
    if isinstance(limit, bool):
        raise deployment_webhooks.WebhookError("limit must be an integer, not boolean")
    lim = max(1, min(int(limit), 200))
    if webhook_id:
        rows = plane.conn.execute(
            """
            SELECT id, webhook_id, event, url, http_status, ok, duration_ms, error, actor, created_at
            FROM webhook_deliveries
            WHERE org_id = ? AND project_id = ? AND webhook_id = ?
            ORDER BY created_at DESC LIMIT ?
            """,
            (org_id, project_id, webhook_id, lim),
        ).fetchall()
    else:
        rows = plane.conn.execute(
            """
            SELECT id, webhook_id, event, url, http_status, ok, duration_ms, error, actor, created_at
            FROM webhook_deliveries
            WHERE org_id = ? AND project_id = ?
            ORDER BY created_at DESC LIMIT ?
            """,
            (org_id, project_id, lim),
        ).fetchall()
    return [
        {
            "id": r[0],
            "webhook_id": r[1],
            "event": r[2],
            "url": r[3],
            "http_status": r[4],
            "ok": bool(r[5]),
            "duration_ms": r[6],
            "error": r[7],
            "actor": r[8],
            "created_at": r[9],
        }
        for r in rows
    ]


def _find_matching_webhooks(plane: Any, *, event: str, env: str) -> list[dict[str, Any]]:
    try:
        rows = plane.conn.execute(
            "SELECT id, org_id, project_id, url, events_json, environments_json, secret_sha256 FROM project_webhooks"
        ).fetchall()
    except Exception:
        return []
    targets: list[dict[str, Any]] = []
    for r in rows:
        try:
            evs = json.loads(r[4] or "[]")
            envs = json.loads(r[5] or "[]")
        except Exception:
            continue
        if (evs and event not in evs) or (envs and env not in envs):
            continue
        targets.append({"id": r[0], "org_id": r[1], "project_id": r[2], "url": r[3], "signing_key": r[6] or "swirl-event"})
    return targets


def _deliver_webhook_batch(
    plane: Any,
    targets: list[dict[str, Any]],
    *,
    event: str,
    env: str,
    app: str,
    actor: str,
    message: str,
    transport: Callable[[str, bytes, dict[str, str]], tuple[int, str]] | None,
) -> list[dict[str, Any]]:
    results = []
    for t in targets:
        try:
            results.append(
                deliver_webhook_now(
                    plane,
                    webhook_id=t["id"],
                    org_id=t["org_id"],
                    project_id=t["project_id"],
                    event=event,
                    url=t["url"],
                    signing_secret=t["signing_key"],
                    payload={"app": app, "env": env, "actor": actor, "message": message},
                    actor=actor,
                    timeout=5,
                    transport=transport,
                    skip_ssrf_for_test=bool(transport is not None),
                )
            )
        except Exception:
            pass
    return results


def dispatch_matching_webhooks(
    plane: Any,
    *,
    event: str,
    env: str,
    app: str,
    actor: str,
    message: str,
    transport: Callable[[str, bytes, dict[str, str]], tuple[int, str]] | None = None,
    async_mode: bool = True,
) -> list[dict[str, Any]]:
    """Best-effort dispatch to active deployment webhooks matching event & env."""
    ensure_delivery_schema(plane)
    targets = _find_matching_webhooks(plane, event=event, env=env)
    if not targets:
        return []
    kwargs = {"event": event, "env": env, "app": app, "actor": actor, "message": message, "transport": transport}
    if async_mode and transport is None:
        threading.Thread(target=_deliver_webhook_batch, args=(plane, targets), kwargs=kwargs, daemon=True).start()
        return []
    return _deliver_webhook_batch(plane, targets, **kwargs)
