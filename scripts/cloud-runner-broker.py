#!/usr/bin/env python3
"""Ephemeral GitHub Actions KubeVirt Runner Broker & actions/cache HTTP server (Phase 1.4)."""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import signal
import sys
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

SCRIPT_DIR = Path(__file__).resolve().parent
LIB_DIR = SCRIPT_DIR / "lib"
if LIB_DIR.is_dir() and str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_runner_broker as rb  # noqa: E402

CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$")
MAX_CONTROL_PLANE_RESPONSE_BYTES = 4 * 1024 * 1024


def make_control_plane_callbacks(api_url: str, api_token: str):
    base = api_url.rstrip("/")

    def _call(method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Authorization": f"Bearer {api_token}", "Content-Type": "application/json"}
        req = Request(f"{base}{path}", data=data, method=method, headers=hdrs)
        with urlopen(req, timeout=30) as resp:
            raw = resp.read(MAX_CONTROL_PLANE_RESPONSE_BYTES + 1)
            if len(raw) > MAX_CONTROL_PLANE_RESPONSE_BYTES:
                raise ValueError(f"Control-plane response for {method} {path} exceeded {MAX_CONTROL_PLANE_RESPONSE_BYTES} bytes")
            return json.loads(raw.decode("utf-8"))

    def provision_fn(*, org_id: str, project_id: str, name: str, size: str, spec: dict) -> str:
        res = _call("POST", f"/v1/projects/{org_id}/{project_id}/resources", {
            "kind": "runner", "name": name, "size": size, "region": "eu-west-1", "spec": spec,
        })
        _call("POST", f"/v1/projects/{org_id}/{project_id}/reconcile", {})
        return str(res["resource"]["id"])

    def destroy_fn(*, org_id: str, project_id: str, resource_id: str) -> None:
        _call("DELETE", f"/v1/projects/{org_id}/{project_id}/resources/{resource_id}")
        _call("POST", f"/v1/projects/{org_id}/{project_id}/reconcile", {})

    return provision_fn, destroy_fn


MAX_JSON_BODY_BYTES = 1024 * 1024
MAX_CACHE_CHUNK_BYTES = 64 * 1024 * 1024


class _BrokerHandler(http.server.BaseHTTPRequestHandler):
    _store: rb.RunnerBrokerStore = None  # type: ignore[assignment]
    _webhook_secret: str = ""
    _org_id: str = ""
    _project_id: str = ""
    _provision_fn = None
    _destroy_fn = None
    _cache_base: str = ""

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

    def _parse_content_length(self, max_bytes: int) -> int | None:
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            self._send(400, {"error": "Invalid Content-Length header"})
            return None
        if length < 0:
            self._send(400, {"error": "Negative Content-Length header"})
            return None
        if length > max_bytes:
            self._send(413, {"error": f"Request body exceeds {max_bytes} byte limit"})
            return None
        return length

    def _parse_cache_id(self, path: str) -> int | None:
        tail = path.rsplit("/", 1)[-1]
        try:
            cid = int(tail)
        except ValueError:
            self._send(400, {"error": f"Invalid cache id {tail!r}"})
            return None
        if cid < 0:
            self._send(400, {"error": f"Invalid cache id {tail!r}"})
            return None
        return cid

    def _send_metrics(self):
        st = self._store.stats()
        lines = [
            "# HELP swirl_runner_broker_active_runners Currently active ephemeral CI runner VMs",
            "# TYPE swirl_runner_broker_active_runners gauge",
            f"swirl_runner_broker_active_runners {st['active_runners']}",
            "# HELP swirl_runner_broker_completed_total Completed ephemeral CI runner jobs",
            "# TYPE swirl_runner_broker_completed_total counter",
            f"swirl_runner_broker_completed_total {st['completed_runners']}",
            "# HELP swirl_actions_cache_hits_total GitHub actions/cache hit count",
            "# TYPE swirl_actions_cache_hits_total counter",
            f"swirl_actions_cache_hits_total {st['cache_hits']}",
            "# HELP swirl_actions_cache_bytes Stored actions/cache bytes",
            "# TYPE swirl_actions_cache_bytes gauge",
            f"swirl_actions_cache_bytes {st['cache_bytes']}",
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

    def _handle_cache_lookup(self, parsed):
        qs = parse_qs(parsed.query)
        keys = [k.strip() for k in (qs.get("keys", [""])[0]).split(",") if k.strip()]
        version = (qs.get("version", [""])[0]).strip()
        scope = self.headers.get("X-Swirl-Cache-Scope", f"{self._org_id}/{self._project_id}")
        hit = self._store.lookup_cache(scope, keys, version)
        if hit is None:
            self.send_response(204)
            self.end_headers()
            return
        return self._send(200, {
            "cacheKey": hit["cache_key"],
            "scope": hit["scope"],
            "archiveLocation": f"{self._cache_base}/_apis/artifactcache/download/{hit['id']}",
        })

    def _handle_cache_download(self, path: str):
        cid = self._parse_cache_id(path)
        if cid is None:
            return
        fpath = self._store.get_cache_file(cid)
        if fpath is None:
            return self._send(404, {"error": "Cache entry not found"})
        data = fpath.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            return self._send(200, {"status": "ok", **self._store.stats()})
        if parsed.path == "/metrics":
            return self._send_metrics()
        if parsed.path == "/v1/runners/leases":
            return self._send(200, {"items": self._store.list_leases()})
        if parsed.path == "/_apis/artifactcache/cache":
            return self._handle_cache_lookup(parsed)
        if parsed.path.startswith("/_apis/artifactcache/download/"):
            return self._handle_cache_download(parsed.path)
        return self._send(404, {"error": "Not found"})

    def _handle_github_webhook(self, raw: bytes):
        sig = self.headers.get("X-Hub-Signature-256", "")
        if not rb.verify_github_signature(self._webhook_secret, raw, sig):
            return self._send(401, {"error": "Invalid X-Hub-Signature-256"})
        event = self.headers.get("X-GitHub-Event", "")
        if event != "workflow_job":
            return self._send(200, {"handled": False, "reason": f"ignored event {event!r}"})
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._send(400, {"error": "Invalid JSON payload"})
        if not isinstance(payload, dict):
            return self._send(400, {"error": "Webhook payload must be a JSON object"})
        out = self._store.handle_workflow_job(
            payload, org_id=self._org_id, project_id=self._project_id,
            provision_fn=self._provision_fn, destroy_fn=self._destroy_fn,
        )
        return self._send(200, out)

    def _handle_cache_reserve(self, raw: bytes):
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._send(400, {"error": "Invalid JSON payload"})
        if not isinstance(body, dict) or "key" not in body or "version" not in body:
            return self._send(400, {"error": "Cache reservation requires 'key' and 'version'"})
        scope = self.headers.get("X-Swirl-Cache-Scope", f"{self._org_id}/{self._project_id}")
        cid = self._store.reserve_cache(scope, str(body["key"]), str(body["version"]))
        return self._send(201, {"cacheId": cid})

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        length = self._parse_content_length(MAX_JSON_BODY_BYTES)
        if length is None:
            return
        raw = self.rfile.read(length) if length > 0 else b"{}"
        if parsed.path == "/webhooks/github":
            return self._handle_github_webhook(raw)
        if parsed.path == "/_apis/artifactcache/caches":
            return self._handle_cache_reserve(raw)
        if parsed.path.startswith("/_apis/artifactcache/caches/"):
            cid = self._parse_cache_id(parsed.path)
            if cid is None:
                return
            res = self._store.commit_cache(cid)
            return self._send(200, res)
        return self._send(404, {"error": "Not found"})

    def do_PATCH(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.startswith("/_apis/artifactcache/caches/"):
            cid = self._parse_cache_id(parsed.path)
            if cid is None:
                return
            length = self._parse_content_length(MAX_CACHE_CHUNK_BYTES)
            if length is None:
                return
            chunk = self.rfile.read(length) if length > 0 else b""
            cr = self.headers.get("Content-Range", "")
            m = CONTENT_RANGE_RE.match(cr)
            offset = int(m.group(1)) if m else 0
            self._store.upload_cache_chunk(cid, offset, chunk)
            self.send_response(204)
            self.end_headers()
            return
        return self._send(404, {"error": "Not found"})


def make_broker_handler(
    store: rb.RunnerBrokerStore,
    *,
    webhook_secret: str,
    org_id: str,
    project_id: str,
    provision_fn,
    destroy_fn,
    public_cache_url: str = "http://127.0.0.1:8097",
):
    return type(
        "_Handler",
        (_BrokerHandler,),
        {
            "_store": store,
            "_webhook_secret": webhook_secret,
            "_org_id": org_id,
            "_project_id": project_id,
            "_provision_fn": staticmethod(provision_fn),
            "_destroy_fn": staticmethod(destroy_fn),
            "_cache_base": public_cache_url.rstrip("/"),
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--cache-dir", required=True)
    parser.add_argument("--api-url", default=os.environ.get("SWIRL_CLOUD_API_URL", "http://cloud-control-plane.infra.svc:8090"))
    parser.add_argument("--org", default=os.environ.get("SWIRL_RUNNER_ORG", "swirl"))
    parser.add_argument("--project", default=os.environ.get("SWIRL_RUNNER_PROJECT", "ci"))
    parser.add_argument("--public-cache-url", default=os.environ.get("SWIRL_PUBLIC_CACHE_URL", "http://127.0.0.1:8097"))
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8097)
    args = parser.parse_args()

    webhook_secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "").strip()
    api_token = os.environ.get("SWIRL_CLOUD_API_TOKEN", "").strip()
    if not webhook_secret:
        raise SystemExit("GITHUB_WEBHOOK_SECRET is required")

    store = rb.RunnerBrokerStore(args.db, args.cache_dir)
    prov, dest = make_control_plane_callbacks(args.api_url, api_token)
    srv = http.server.ThreadingHTTPServer(
        (args.bind, args.port),
        make_broker_handler(
            store, webhook_secret=webhook_secret, org_id=args.org, project_id=args.project,
            provision_fn=prov, destroy_fn=dest, public_cache_url=args.public_cache_url,
        ),
    )

    def _stop(_sig, _frame):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        store.close()


if __name__ == "__main__":
    main()
