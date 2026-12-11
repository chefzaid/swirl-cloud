#!/usr/bin/env python3
"""Signed HMAC-SHA256 deployment event webhook & Grafana annotation dispatcher (TODO §52).

Dispatches filtered, deduplicated deployment/preview lifecycle events to HTTPS
webhooks and chat channels with constant-time verifiable `X-Swirl-Signature-256`
signatures, anti-SSRF URL validation, failure-to-recovery tracking, and Grafana
dashboard annotation payloads.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json

ALLOWED_EVENTS = frozenset(
    {
        "deployment.started",
        "deployment.succeeded",
        "deployment.failed",
        "deployment.cancelled",
        "preview.created",
        "preview.removed",
    }
)
BLOCKED_HOSTS = (".svc", ".cluster.local", "127.0.0.1", "localhost", "169.254.169.254", "[::1]")


class WebhookError(ValueError):
    pass


def validate_subscription(
    *,
    name: str,
    url: str,
    secret: str,
    projects: list[str] | None = None,
    environments: list[str] | None = None,
    events: list[str] | None = None,
) -> dict:
    """Validate a project-scoped HTTPS webhook subscription against SSRF and weak secrets."""
    if not name or not name.strip():
        raise WebhookError("Subscription name is required")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise WebhookError("Webhook URL must use https://")
    lower = url.lower()
    for bad in BLOCKED_HOSTS:
        if bad in lower:
            raise WebhookError(f"Webhook URL may not target internal host {bad!r}")
    if not isinstance(secret, str) or len(secret) < 16:
        raise WebhookError("Webhook signing secret must be at least 16 characters")

    ev_list = list(events or sorted(ALLOWED_EVENTS))
    unknown = [e for e in ev_list if e not in ALLOWED_EVENTS]
    if unknown:
        raise WebhookError(f"Unknown event type(s): {', '.join(unknown)}")

    return {
        "name": name.strip(),
        "url": url,
        "secret": secret,
        "projects": set(projects or []),
        "environments": set(environments or []),
        "events": set(ev_list),
    }


def sign_payload(body_bytes: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(body_bytes: bytes, secret: str, signature_header: str) -> bool:
    expected = sign_payload(body_bytes, secret)
    return hmac.compare_digest(expected, str(signature_header or ""))


def build_grafana_annotation(event: dict) -> dict:
    """Convert a deployment event into a Grafana dashboard annotation payload."""
    ts_str = event["timestamp"]
    dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    epoch_ms = int(dt.timestamp() * 1000)
    return {
        "time": epoch_ms,
        "tags": [
            "swirl-deployment",
            event["project"],
            event["env"],
            event["app"],
            event["event"],
        ],
        "text": (
            f"{event['event']} — {event['project']}/{event['app']} ({event['env']}) "
            f"rev={event.get('revision', 'n/a')} by {event.get('actor', 'system')}"
        ),
    }


class DeploymentEventDispatcher:
    """In-memory filter, failure-deduplicator, and signed webhook dispatcher."""

    def __init__(self, subscriptions: list[dict]):
        self.subscriptions = list(subscriptions)
        self._failing_keys: set[tuple[str, str, str]] = set()
        self.deliveries: list[dict] = []

    def emit(
        self,
        *,
        event_type: str,
        project: str,
        env: str,
        app: str,
        revision: str,
        actor: str,
        message: str = "",
        now: datetime | None = None,
    ) -> dict:
        if event_type not in ALLOWED_EVENTS:
            raise WebhookError(f"Unsupported event_type {event_type!r}")
        ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        key = (project, env, app)

        suppressed = False
        recovered = False
        if event_type == "deployment.failed":
            if key in self._failing_keys:
                suppressed = True
            else:
                self._failing_keys.add(key)
        elif event_type == "deployment.succeeded" and key in self._failing_keys:
            self._failing_keys.remove(key)
            recovered = True

        payload = {
            "event": event_type,
            "timestamp": ts,
            "project": project,
            "env": env,
            "app": app,
            "revision": revision,
            "actor": actor,
            "message": message,
            "recovered": recovered,
        }
        body_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        annotation = build_grafana_annotation(payload)

        dispatched = []
        if not suppressed:
            for sub in self.subscriptions:
                if sub["projects"] and project not in sub["projects"]:
                    continue
                if sub["environments"] and env not in sub["environments"]:
                    continue
                if event_type not in sub["events"]:
                    continue
                sig = sign_payload(body_bytes, sub["secret"])
                delivery = {
                    "subscription": sub["name"],
                    "url": sub["url"],
                    "headers": {
                        "Content-Type": "application/json",
                        "X-Swirl-Event": event_type,
                        "X-Swirl-Signature-256": sig,
                    },
                    "body": body_bytes.decode("utf-8"),
                }
                self.deliveries.append(delivery)
                dispatched.append(delivery)

        return {
            "suppressed_duplicate_failure": suppressed,
            "recovered": recovered,
            "dispatched": dispatched,
            "grafana_annotation": annotation,
        }
