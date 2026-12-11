#!/usr/bin/env python3
"""Versioned /v1 HTTP REST API for the Swirl Cloud control plane (ADR 0043).

Binds to 127.0.0.1 by default. Authenticates requests via bearer/header token
identities mapped into the single policy decision point (cloud_control_plane.authorize),
supports Idempotency-Key headers, and publishes its OpenAPI 3.1 document at /v1/openapi.json.
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_sizes  # noqa: E402
import cozystack_driver  # noqa: E402


def openapi_spec():
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Swirl Cloud Control Plane API",
            "version": "1.0.0",
            "description": "Ubicloud-inspired durable cloud resource API over Cozystack primitives (ADR 0043).",
        },
        "paths": {
            "/v1/health": {"get": {"summary": "Health check"}},
            "/v1/openapi.json": {"get": {"summary": "OpenAPI 3.1 specification"}},
            "/v1/sizes": {"get": {"summary": "List canonical fixed-price sizes"}},
            "/v1/projects/{org}/{project}/quotas": {
                "get": {"summary": "Read project quotas and current usage"},
                "put": {"summary": "Update project quotas and monthly EUR ceiling"},
            },
            "/v1/projects/{org}/{project}/resources": {
                "get": {"summary": "List project cloud resources"},
                "post": {"summary": "Create a cloud resource (supports Idempotency-Key)"},
            },
            "/v1/projects/{org}/{project}/resources/{id}": {
                "get": {"summary": "Get a cloud resource"},
                "delete": {"summary": "Soft-delete a cloud resource"},
            },
            "/v1/projects/{org}/{project}/manifests/{id}": {
                "get": {"summary": "Render Cozystack/Kubernetes manifests for a resource"},
            },
            "/v1/projects/{org}/{project}/metering": {
                "get": {"summary": "Exact relational resource-hour metering report"},
            },
            "/v1/projects/{org}/{project}/events": {
                "get": {"summary": "Append-only project audit events"},
            },
        },
    }


def make_handler(plane, tokens):
    """Build an HTTP handler bound to a CloudControlPlane and token map.

    tokens: {bearer_token: {"actor": str, "role": str, "allowed_actions": set|None, "tag_scope": dict|None}}
    """

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send(self, code, payload):
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get("Content-Length") or "0")
            if length > 1024 * 1024:
                raise cp.ControlPlaneError("Request body exceeds 1 MiB limit")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _auth(self):
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return None
            token = header[len("Bearer "):].strip()
            return tokens.get(token)

        def _dispatch(self, method):
            parsed = urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            if parsed.path == "/v1/health" and method == "GET":
                return self._send(200, {"status": "ok"})
            if parsed.path == "/v1/openapi.json" and method == "GET":
                return self._send(200, openapi_spec())
            if parsed.path == "/v1/sizes" and method == "GET":
                query = parse_qs(parsed.query)
                category = query.get("category", [None])[0]
                return self._send(200, {"sizes": cloud_sizes.list_sizes(category, path=plane.catalog_path)})

            principal = self._auth()
            if principal is None:
                return self._send(401, {"error": "Unauthorized"})
            actor = principal["actor"]
            role = principal["role"]
            allowed_actions = principal.get("allowed_actions")
            tag_scope = principal.get("tag_scope")

            try:
                if len(parts) >= 5 and parts[0] == "v1" and parts[1] == "projects":
                    org_id, project_id, section = parts[2], parts[3], parts[4]
                    if section == "quotas" and len(parts) == 5:
                        if method == "GET":
                            plane._enforce(actor, role, "quota.read", org_id, project_id, allowed_actions=allowed_actions)
                            return self._send(200, plane.get_quota(org_id, project_id))
                        if method == "PUT":
                            body = self._read_json()
                            return self._send(200, plane.set_quota(org_id, project_id, body, actor=actor, role=role))
                    if section == "resources" and len(parts) == 5:
                        if method == "GET":
                            query = parse_qs(parsed.query)
                            kind = query.get("kind", [None])[0]
                            return self._send(200, {"items": plane.list_resources(
                                org_id, project_id, kind=kind, actor=actor, role=role
                            )})
                        if method == "POST":
                            body = self._read_json()
                            idem = self.headers.get("Idempotency-Key") or body.get("idempotency_key")
                            resource, job = plane.create_resource(
                                org_id=org_id,
                                project_id=project_id,
                                kind=body["kind"],
                                name=body["name"],
                                size=body.get("size", "standard"),
                                region=body.get("region", "eu-west-1"),
                                spec=body.get("spec"),
                                tags=body.get("tags"),
                                idempotency_key=idem,
                                actor=actor,
                                role=role,
                                tag_scope=tag_scope,
                                allowed_actions=allowed_actions,
                            )
                            return self._send(202, {"resource": resource, "operation": job})
                    if section == "resources" and len(parts) == 6:
                        res_id = parts[5]
                        if method == "GET":
                            res = plane.get_resource(res_id, actor=actor, role=role)
                            if res["org_id"] != org_id or res["project_id"] != project_id:
                                raise cp.NotFoundError("Resource not in project")
                            return self._send(200, {"resource": res})
                        if method == "DELETE":
                            res = plane.get_resource(res_id, actor=actor, role=role)
                            if res["org_id"] != org_id or res["project_id"] != project_id:
                                raise cp.NotFoundError("Resource not in project")
                            after, job = plane.delete_resource(
                                res_id, actor=actor, role=role,
                                tag_scope=tag_scope, allowed_actions=allowed_actions,
                            )
                            return self._send(202, {"resource": after, "operation": job})
                    if section == "manifests" and len(parts) == 6 and method == "GET":
                        res = plane.get_resource(parts[5], actor=actor, role=role)
                        if res["org_id"] != org_id or res["project_id"] != project_id:
                            raise cp.NotFoundError("Resource not in project")
                        return self._send(200, {"manifests": plane.render_resource_manifests(parts[5])})
                    if section == "metering" and len(parts) == 5 and method == "GET":
                        return self._send(200, plane.metering_report(org_id, project_id, actor=actor, role=role))
                    if section == "events" and len(parts) == 5 and method == "GET":
                        return self._send(200, {"items": plane.list_audit_events(org_id, project_id, actor=actor, role=role)})
                return self._send(404, {"error": "Not found"})
            except cp.AuthorizationError as exc:
                return self._send(403, {"error": str(exc)})
            except cp.QuotaExceededError as exc:
                return self._send(409, {"error": str(exc)})
            except cp.NotFoundError as exc:
                return self._send(404, {"error": str(exc)})
            except (cp.ControlPlaneError, cloud_sizes.SizeCatalogueError, KeyError, ValueError) as exc:
                return self._send(400, {"error": str(exc)})

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def do_PUT(self):
            self._dispatch("PUT")

        def do_DELETE(self):
            self._dispatch("DELETE")

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="SQLite database path for durable state")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--driver", choices=("memory", "kubectl"), default="memory")
    parser.add_argument("--token-file", required=True, help="JSON file mapping bearer tokens to actor/role dicts")
    args = parser.parse_args()

    tokens = json.loads(Path(args.token_file).read_text())
    driver = cozystack_driver.KubectlCozystackDriver() if args.driver == "kubectl" else cozystack_driver.InMemoryCozystackDriver()
    plane = cp.CloudControlPlane(args.db, driver=driver)
    server = ThreadingHTTPServer((args.bind, args.port), make_handler(plane, tokens))
    try:
        server.serve_forever()
    finally:
        server.server_close()
        plane.close()


if __name__ == "__main__":
    main()
