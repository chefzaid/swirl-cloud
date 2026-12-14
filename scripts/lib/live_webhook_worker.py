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
from urllib.request import Request, urlopen
import uuid

import cloud_validation as cv
import deployment_webhooks


def ensure_delivery_schema(plane: Any) -> None:
    plane.conn.execute(
        """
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
        )
        """
    )
    plane.conn.commit()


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
    if not skip_ssrf_for_test:
        cv.validate_https_url_no_ssrf(url, label="Webhook URL", error_cls=deployment_webhooks.WebhookError)

    delivery_id = f"dlv-{uuid.uuid4().hex[:12]}"
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body_obj = {**payload, "delivery_id": delivery_id, "event": event, "timestamp": ts}
    body_bytes = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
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
    http_status = 0
    ok = False
    err_msg = ""
    try:
        if transport is not None:
            http_status, resp_text = transport(url, body_bytes, headers)
            ok = 200 <= http_status < 300
            if not ok:
                err_msg = (resp_text or f"HTTP {http_status}")[:240]
        else:
            req = Request(url, data=body_bytes, headers=headers, method="POST")
            with urlopen(req, timeout=timeout) as resp:
                http_status = int(resp.status)
                ok = 200 <= http_status < 300
    except HTTPError as exc:
        http_status = int(exc.code)
        ok = False
        try:
            err_msg = exc.read().decode("utf-8", errors="replace")[:240]
        except Exception:
            err_msg = str(exc.reason)[:240]
    except URLError as exc:
        http_status = 0
        ok = False
        err_msg = f"Network/DNS error: {exc.reason}"[:240]
    except Exception as exc:
        http_status = 0
        ok = False
        err_msg = str(exc)[:240]

    duration_ms = int((time.monotonic() - started) * 1000)
    plane.conn.execute(
        """
        INSERT INTO webhook_deliveries
          (id, webhook_id, org_id, project_id, event, url, http_status, ok, duration_ms, error, actor, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (delivery_id, webhook_id, org_id, project_id, event, url, http_status, 1 if ok else 0, duration_ms, err_msg, actor, ts),
    )
    plane.conn.commit()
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
        "created_at": ts,
    }


def list_webhook_deliveries(
    plane: Any,
    *,
    org_id: str,
    project_id: str,
    webhook_id: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    ensure_delivery_schema(plane)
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
    try:
        rows = plane.conn.execute(
            "SELECT id, org_id, project_id, url, events_json, environments_json, secret_sha256 FROM project_webhooks"
        ).fetchall()
    except Exception:
        return []
    targets = []
    for r in rows:
        try:
            evs = json.loads(r[4] or "[]")
            envs = json.loads(r[5] or "[]")
        except Exception:
            continue
        if evs and event not in evs:
            continue
        if envs and env not in envs:
            continue
        targets.append({"id": r[0], "org_id": r[1], "project_id": r[2], "url": r[3], "signing_key": r[6] or "swirl-event"})
    if not targets:
        return []

    def _run() -> list[dict[str, Any]]:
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

    if async_mode and transport is None:
        threading.Thread(target=_run, daemon=True).start()
        return []
    return _run()
