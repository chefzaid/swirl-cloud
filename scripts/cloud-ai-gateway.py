#!/usr/bin/env python3
"""Standalone OpenAI-compatible Sovereign AI Inference Gateway server (Phase 0.5).

Exposes `/v1/models`, `/v1/chat/completions` (JSON + SSE streaming), `/v1/embeddings`,
`/v1/usage`, `/healthz`, and `/metrics` backed by Ollama or vLLM with sovereign
model licence enforcement and exact EUR token metering.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import signal
import sys
import threading
from pathlib import Path
from urllib.parse import urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
LIB_DIR = SCRIPT_DIR / "lib"
if LIB_DIR.is_dir() and str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_ai_gateway as aigw  # noqa: E402
import cloud_control_plane as cp  # noqa: E402

MAX_BODY_BYTES = 2 * 1024 * 1024


class _AiGatewayHandler(http.server.BaseHTTPRequestHandler):
    _plane: cp.CloudControlPlane = None  # type: ignore[assignment]
    _gateway: aigw.SovereignAiGateway = None  # type: ignore[assignment]
    _keys: dict[str, dict] = {}
    _trust_forward_auth: bool = False

    def log_message(self, _fmt, *_args):
        return

    def _send(self, code: int, body: dict):
        raw = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_sse_chat(self, resp: dict):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.end_headers()
        choices = resp.get("choices") or []
        content = ((choices[0].get("message") or {}).get("content") or "") if choices else ""
        chunk = {
            "id": resp.get("id", "chatcmpl-swirl"),
            "object": "chat.completion.chunk",
            "model": resp.get("model", ""),
            "choices": [{"index": 0, "delta": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
            "usage": resp.get("usage"),
            "swirl_metering": resp.get("swirl_metering"),
        }
        self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode("utf-8"))
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

    def _send_metrics(self):
        summary = aigw.summarize_usage(self._plane.conn)
        lines = [
            "# HELP swirl_ai_gateway_requests_total Total sovereign AI inference requests",
            "# TYPE swirl_ai_gateway_requests_total counter",
            f"swirl_ai_gateway_requests_total {summary['total_requests']}",
            "# HELP swirl_ai_gateway_tokens_total Total AI tokens processed",
            "# TYPE swirl_ai_gateway_tokens_total counter",
            f"swirl_ai_gateway_tokens_total {summary['total_tokens']}",
            "# HELP swirl_ai_gateway_cost_eur_total Total attributed AI cost in EUR",
            "# TYPE swirl_ai_gateway_cost_eur_total counter",
            f"swirl_ai_gateway_cost_eur_total {summary['total_cost_eur']}",
            "",
        ]
        raw = "\n".join(lines).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _auth(self) -> dict | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            tok = auth[7:].strip()
            if tok in self._keys:
                return self._keys[tok]
            # Also verify hashed Swirl Cloud API keys stored in plane DB.
            try:
                info = self._plane.authenticate_api_key(tok)
                if info:
                    return info
            except Exception:  # noqa: BLE001
                pass
        if self._trust_forward_auth:
            user = self.headers.get("X-Auth-Request-User", "").strip()
            if user:
                return {"actor": user, "org_id": "swirl", "project_id": "core", "role": "developer"}
        return None

    def _read_json(self) -> dict:
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            raise ValueError("Invalid Content-Length header") from None
        if length < 0:
            raise ValueError("Negative Content-Length header")
        if length > MAX_BODY_BYTES:
            raise ValueError("Request body exceeds 2 MiB limit")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Invalid JSON request body") from None
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        return body

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/healthz":
            return self._send(200, {"status": "ok", "backend": self._gateway.backend_kind})
        if path == "/metrics":
            return self._send_metrics()
        principal = self._auth()
        if not principal:
            return self._send(401, {"error": "Unauthorized"})
        if path == "/v1/models":
            return self._send(200, self._gateway.list_models())
        if path == "/v1/usage":
            return self._send(200, aigw.summarize_usage(
                self._plane.conn,
                org_id=principal.get("org_id"),
                project_id=principal.get("project_id"),
            ))
        return self._send(404, {"error": "Not found"})

    def do_POST(self):  # noqa: N802
        principal = self._auth()
        if not principal:
            return self._send(401, {"error": "Unauthorized"})
        path = urlparse(self.path).path
        try:
            body = self._read_json()
            org_id = str(principal.get("org_id") or body.get("org_id") or "swirl")
            project_id = str(principal.get("project_id") or body.get("project_id") or "core")
            actor = str(principal.get("actor") or "api-key")
            if path == "/v1/chat/completions":
                resp = self._gateway.chat_completions(self._plane.conn, body, org_id=org_id, project_id=project_id, actor=actor)
                if body.get("stream"):
                    return self._send_sse_chat(resp)
                return self._send(200, resp)
            if path == "/v1/embeddings":
                resp = self._gateway.embeddings(self._plane.conn, body, org_id=org_id, project_id=project_id, actor=actor)
                return self._send(200, resp)
            return self._send(404, {"error": "Not found"})
        except (aigw.AiGatewayPolicyError, aigw.AiBackendError, ValueError) as exc:
            status = next(
                (code for cls, code in ((aigw.AiGatewayPolicyError, 403), (aigw.AiBackendError, 502)) if isinstance(exc, cls)),
                400,
            )
            return self._send(status, {"error": str(exc)})


def make_ai_gateway_handler(
    plane: cp.CloudControlPlane,
    gateway: aigw.SovereignAiGateway,
    *,
    api_keys: dict[str, dict] | None = None,
    trust_forward_auth: bool = False,
):
    return type(
        "_Handler",
        (_AiGatewayHandler,),
        {
            "_plane": plane,
            "_gateway": gateway,
            "_keys": dict(api_keys or {}),
            "_trust_forward_auth": bool(trust_forward_auth),
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--backend-url", default=os.environ.get("SWIRL_AI_BACKEND_URL", "http://ollama.corp.svc.cluster.local:11434"))
    parser.add_argument("--backend-kind", default=os.environ.get("SWIRL_AI_BACKEND_KIND", "ollama"))
    parser.add_argument("--models-catalog", default=None)
    parser.add_argument(
        "--trust-forward-auth",
        action="store_true",
        default=os.environ.get("SWIRL_AI_TRUST_FORWARD_AUTH", "").lower() in ("1", "true", "yes"),
    )
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8096)
    args = parser.parse_args()

    plane = cp.CloudControlPlane(args.db)
    aigw.ensure_schema(plane.conn)
    gw = aigw.SovereignAiGateway(args.backend_url, catalogue_path=args.models_catalog, backend_kind=args.backend_kind)
    srv = http.server.ThreadingHTTPServer(
        (args.bind, args.port),
        make_ai_gateway_handler(plane, gw, trust_forward_auth=args.trust_forward_auth),
    )

    def _stop(_sig, _frame):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        plane.close()


if __name__ == "__main__":
    main()
