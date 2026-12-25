#!/usr/bin/env python3
"""Read-only Operations MCP server for chat & agentic triage (TODO §28/§41/§52).

Exposes strictly read-only operational and CRM tools (Prometheus queries, Argo CD
application status, GitLab issues/merge requests, and Odoo leads) over JSON-RPC 2.0
stdio. Each tool requires explicit Keycloak group membership, filters `tools/list`
to what the caller may use, reads upstream tokens solely from environment variables
(never argv), and logs every allowed and denied invocation with the caller's username.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNBOOKS_PATH = ROOT / "docs/guides/alert-runbooks.md"
PROTOCOL_VERSION = "2024-11-05"

TOOL_SPECS = [
    {
        "name": "prom_query",
        "description": "Run a read-only instant PromQL query against Prometheus.",
        "allowed_groups": frozenset({"operations", "platform-admins"}),
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": 2000},
            },
        },
    },
    {
        "name": "kibana_log_search",
        "description": "Search recent read-only Kubernetes container logs in Elasticsearch/Kibana (kubernetes-logs-v2-*) by namespace, pod prefix, or keyword (strictly read-only).",
        "allowed_groups": frozenset({"operations", "platform-admins"}),
        "inputSchema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": 500},
                "namespace": {"type": "string", "maxLength": 63},
                "minutes": {"type": "integer", "minimum": 1, "maximum": 1440},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
        },
    },
    {
        "name": "argocd_app_status",
        "description": "Read Argo CD application sync status, health status, and recent conditions.",
        "allowed_groups": frozenset({"operations", "platform-admins"}),
        "inputSchema": {
            "type": "object",
            "required": ["app_name"],
            "properties": {
                "app_name": {"type": "string", "minLength": 1, "maxLength": 128},
            },
        },
    },
    {
        "name": "gitlab_issues",
        "description": "List read-only GitLab issues or merge requests for a project.",
        "allowed_groups": frozenset({"operations", "platform-admins", "engineering"}),
        "inputSchema": {
            "type": "object",
            "required": ["project"],
            "properties": {
                "project": {"type": "string", "minLength": 1, "maxLength": 200},
                "kind": {"type": "string", "enum": ["issues", "merge_requests"]},
                "state": {"type": "string", "enum": ["opened", "closed", "all"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
        },
    },
    {
        "name": "alert_runbook_lookup",
        "description": "Look up read-only alert explanations and proposed remediation runbook steps from docs/guides/alert-runbooks.md (advisory only; never mutates cluster state).",
        "allowed_groups": frozenset({"operations", "platform-admins", "engineering"}),
        "inputSchema": {
            "type": "object",
            "required": ["alert_name"],
            "properties": {
                "alert_name": {"type": "string", "minLength": 1, "maxLength": 128},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20},
            },
        },
    },
    {
        "name": "odoo_leads",
        "description": "List read-only Odoo CRM leads summary for sales triage.",
        "allowed_groups": frozenset({"sales", "platform-admins"}),
        "inputSchema": {
            "type": "object",
            "properties": {
                "stage": {"type": "string", "maxLength": 80},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
        },
    },
]

TOOLS_BY_NAME = {spec["name"]: spec for spec in TOOL_SPECS}


class OpsMcpError(Exception):
    pass


class OpsAuthorizationError(OpsMcpError):
    pass


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_http_url(url: str) -> str:
    if not isinstance(url, str) or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise OpsMcpError("Backend URL must use http:// or https://")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise OpsMcpError("Backend URL must use http:// or https:// with a host")
    return url


def _strict_int(value: object, default: int, name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, not boolean")
    return int(value)


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 10) -> dict | list:
    req = urllib.request.Request(_validate_http_url(url), headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            raw = resp.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise OpsMcpError("Backend response exceeded 16 MiB safety limit")
            return json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OpsMcpError(f"Backend HTTP GET failed: {exc}") from None


def _http_post_json(url: str, payload: dict, headers: dict[str, str] | None = None, timeout: int = 10) -> dict | list:
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(_validate_http_url(url), data=json.dumps(payload).encode("utf-8"), headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            raw = resp.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise OpsMcpError("Backend response exceeded 16 MiB safety limit")
            return json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OpsMcpError(f"Backend HTTP POST failed: {exc}") from None


class DefaultReadOnlyBackends:
    """HTTP GET read-only adapters reading credentials strictly from environment variables."""

    def __init__(self, env: dict[str, str] | None = None):
        self.env = env if env is not None else os.environ

    def prom_query(self, query: str) -> dict:
        base = self.env.get("PROMETHEUS_URL", "").rstrip("/")
        if not base:
            raise OpsMcpError("PROMETHEUS_URL is not configured")
        headers = {}
        token = self.env.get("PROMETHEUS_READONLY_TOKEN", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        qs = urllib.parse.urlencode({"query": query})
        return _http_get_json(f"{base}/api/v1/query?{qs}", headers=headers)

    def kibana_log_search(self, query: str, namespace: str | None = None, minutes: int = 60, limit: int = 20) -> dict:
        base = self.env.get("ELASTICSEARCH_URL", "").rstrip("/")
        if not base:
            raise OpsMcpError("ELASTICSEARCH_URL is not configured")
        headers = {}
        user = self.env.get("ELASTICSEARCH_READONLY_USER", "")
        pw = self.env.get("ELASTICSEARCH_READONLY_PASSWORD", "")
        if user and pw:
            tok = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {tok}"
        mins = min(max(int(minutes), 1), 1440)
        cap = min(max(int(limit), 1), 50)
        filters: list[dict] = [{"range": {"@timestamp": {"gte": f"now-{mins}m"}}}]
        if namespace:
            filters.append({"term": {"kubernetes.namespace_name": namespace.strip()}})
        body = {
            "size": cap,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": ["@timestamp", "kubernetes.namespace_name", "kubernetes.pod_name", "kubernetes.container_name", "log", "message"],
            "query": {
                "bool": {
                    "must": [{"simple_query_string": {"query": query, "fields": ["log", "message"], "default_operator": "and"}}],
                    "filter": filters,
                }
            },
        }
        raw = _http_post_json(f"{base}/kubernetes-logs-v2-*/_search", body, headers=headers)
        hits = ((raw.get("hits") or {}).get("hits") or []) if isinstance(raw, dict) else []
        return {
            "query": query,
            "namespace": namespace or "",
            "minutes": mins,
            "total": len(hits),
            "entries": [h.get("_source") or {} for h in hits],
        }

    def argocd_app_status(self, app_name: str) -> dict:
        base = self.env.get("ARGOCD_URL", "").rstrip("/")
        if not base:
            raise OpsMcpError("ARGOCD_URL is not configured")
        token = self.env.get("ARGOCD_READONLY_TOKEN", "")
        if not token:
            raise OpsMcpError("ARGOCD_READONLY_TOKEN is not configured")
        safe_name = urllib.parse.quote(app_name, safe="")
        data = _http_get_json(
            f"{base}/api/v1/applications/{safe_name}",
            headers={"Authorization": f"Bearer {token}"},
        )
        status = data.get("status", {}) if isinstance(data, dict) else {}
        return {
            "app_name": app_name,
            "sync_status": status.get("sync", {}).get("status", "Unknown"),
            "health_status": status.get("health", {}).get("status", "Unknown"),
            "health_message": status.get("health", {}).get("message", ""),
            "conditions": status.get("conditions", []),
        }

    def gitlab_issues(self, project: str, kind: str = "issues", state: str = "opened", limit: int = 20) -> list:
        base = self.env.get("GITLAB_URL", "").rstrip("/")
        if not base:
            raise OpsMcpError("GITLAB_URL is not configured")
        token = self.env.get("GITLAB_READONLY_TOKEN", "")
        if not token:
            raise OpsMcpError("GITLAB_READONLY_TOKEN is not configured")
        if kind not in ("issues", "merge_requests"):
            raise OpsMcpError(f"Unsupported GitLab kind {kind!r}")
        proj = urllib.parse.quote(project, safe="")
        qs = urllib.parse.urlencode({"state": state, "per_page": min(max(int(limit), 1), 50)})
        return _http_get_json(
            f"{base}/api/v4/projects/{proj}/{kind}?{qs}",
            headers={"PRIVATE-TOKEN": token},
        )

    def alert_runbook_lookup(self, alert_name: str, limit: int = 5) -> dict:
        runbook_path = Path(self.env.get("ALERT_RUNBOOKS_PATH", str(DEFAULT_RUNBOOKS_PATH)))
        if runbook_path.is_symlink() or not runbook_path.is_file():
            raise OpsMcpError(f"Alert runbooks file not found or symlinked: {runbook_path}")
        raw = runbook_path.read_text(encoding="utf-8")
        sections = re.split(r"(?m)^###\s+", raw)[1:]
        needle = alert_name.strip().lower()
        exact = []
        partial = []
        for sec in sections:
            lines = sec.splitlines()
            heading = lines[0].strip() if lines else ""
            if not heading:
                continue
            body = "\n".join(lines[1:]).strip()
            h_low = heading.lower()
            entry = {
                "alert": heading,
                "advisory_only": True,
                "content": body[:4000],
            }
            if h_low == needle:
                exact.append(entry)
            elif needle in h_low or needle in body.lower():
                partial.append(entry)
        cap = min(max(int(limit), 1), 20)
        matches = (exact + partial)[:cap]
        return {
            "query": alert_name.strip(),
            "found": bool(matches),
            "advisory_only": True,
            "matches": matches,
        }

    def odoo_leads(self, stage: str | None = None, limit: int = 20) -> list:
        base = self.env.get("ODOO_READONLY_URL", "").rstrip("/")
        if not base:
            raise OpsMcpError("ODOO_READONLY_URL is not configured")
        token = self.env.get("ODOO_READONLY_TOKEN", "")
        if not token:
            raise OpsMcpError("ODOO_READONLY_TOKEN is not configured")
        params = {"limit": min(max(int(limit), 1), 50)}
        if stage:
            params["stage"] = stage
        qs = urllib.parse.urlencode(params)
        return _http_get_json(
            f"{base}/api/readonly/leads?{qs}",
            headers={"Authorization": f"Bearer {token}"},
        )


class OpsMcpServer:
    """Group-gated, audited, strictly read-only MCP server."""

    def __init__(
        self,
        *,
        username: str,
        groups: list[str] | set[str],
        backends=None,
        audit_log_path: str | Path | None = None,
    ):
        if not username or not str(username).strip():
            raise OpsAuthorizationError("Authenticated username is required")
        if isinstance(groups, (str, bytes)):
            raise OpsAuthorizationError("groups must be a list or set of group names, not a string")
        self.username = str(username).strip()
        self.groups = frozenset(str(g).strip() for g in groups if str(g).strip())
        self.backends = backends if backends is not None else DefaultReadOnlyBackends()
        self.audit_log_path = Path(audit_log_path) if audit_log_path else None
        self.audit_events: list[dict] = []

    def permitted_tools(self) -> list[dict]:
        visible = []
        for spec in TOOL_SPECS:
            if self.groups & spec["allowed_groups"]:
                visible.append(
                    {
                        "name": spec["name"],
                        "description": spec["description"],
                        "inputSchema": spec["inputSchema"],
                    }
                )
        return visible

    def _record_audit(
        self,
        *,
        tool: str,
        allowed: bool,
        arguments: dict,
        reason: str = "",
    ) -> None:
        entry = {
            "timestamp": utc_now_iso(),
            "username": self.username,
            "groups": sorted(self.groups),
            "tool": tool,
            "allowed": allowed,
            "argument_keys": sorted(str(k) for k in (arguments or {}).keys()),
            "reason": reason,
        }
        self.audit_events.append(entry)
        if self.audit_log_path is not None:
            if self.audit_log_path.is_symlink() or any(parent.is_symlink() for parent in self.audit_log_path.parents):
                raise OpsMcpError(f"Refusing symlinked audit log path: {self.audit_log_path}")
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(
                self.audit_log_path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")

    def _call_tool(self, name: str, arguments: dict | None) -> dict | list:
        args = arguments if isinstance(arguments, dict) else {}
        spec = TOOLS_BY_NAME.get(name)
        if spec is None:
            self._record_audit(tool=name, allowed=False, arguments=args, reason="unknown_tool")
            raise OpsMcpError(f"Unknown or write-prohibited tool {name!r}")

        if not (self.groups & spec["allowed_groups"]):
            self._record_audit(tool=name, allowed=False, arguments=args, reason="group_denied")
            raise OpsAuthorizationError(
                f"User {self.username!r} lacks required group for {name!r} "
                f"(needs one of {sorted(spec['allowed_groups'])})"
            )

        if name == "prom_query":
            query = str(args.get("query", "")).strip()
            if not query or len(query) > 2000:
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_query")
                raise OpsMcpError("prom_query requires a non-empty query <= 2000 chars")
            result = self.backends.prom_query(query)
        elif name == "kibana_log_search":
            query = str(args.get("query", "")).strip()
            if not query or len(query) > 500:
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_query")
                raise OpsMcpError("kibana_log_search requires a non-empty query <= 500 chars")
            raw_ns = args.get("namespace")
            namespace = str(raw_ns).strip() if raw_ns is not None else ""
            namespace = namespace or None
            if raw_ns is not None and isinstance(raw_ns, str) and ("\n" in raw_ns or "\r" in raw_ns):
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_namespace")
                raise OpsMcpError("kibana_log_search namespace must be a valid DNS label")
            if namespace and not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", namespace):
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_namespace")
                raise OpsMcpError("kibana_log_search namespace must be a valid DNS label")
            minutes = _strict_int(args.get("minutes"), 60, "minutes")
            limit = _strict_int(args.get("limit"), 20, "limit")
            result = self.backends.kibana_log_search(query=query, namespace=namespace, minutes=minutes, limit=limit)
        elif name == "argocd_app_status":
            app_name = str(args.get("app_name", "")).strip()
            if not app_name or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", app_name) or ".." in app_name:
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_app_name")
                raise OpsMcpError("argocd_app_status requires a valid app_name")
            result = self.backends.argocd_app_status(app_name)
        elif name == "gitlab_issues":
            project = str(args.get("project", "")).strip()
            if not project or len(project) > 200 or ".." in project or any(c.isspace() or ord(c) < 32 for c in project):
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_project")
                raise OpsMcpError("gitlab_issues requires a valid project path")
            kind = str(args.get("kind", "issues"))
            state = str(args.get("state", "opened"))
            limit = _strict_int(args.get("limit"), 20, "limit")
            if kind not in ("issues", "merge_requests"):
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_kind")
                raise OpsMcpError(f"Unsupported kind {kind!r}")
            if state not in ("opened", "closed", "all"):
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_state")
                raise OpsMcpError(f"Unsupported state {state!r}")
            result = self.backends.gitlab_issues(project=project, kind=kind, state=state, limit=limit)
        elif name == "alert_runbook_lookup":
            alert_name = str(args.get("alert_name", "")).strip()
            if not alert_name or len(alert_name) > 128:
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_alert_name")
                raise OpsMcpError("alert_runbook_lookup requires a non-empty alert_name <= 128 chars")
            limit = _strict_int(args.get("limit"), 5, "limit")
            if hasattr(self.backends, "alert_runbook_lookup"):
                result = self.backends.alert_runbook_lookup(alert_name=alert_name, limit=limit)
            else:
                result = DefaultReadOnlyBackends().alert_runbook_lookup(alert_name=alert_name, limit=limit)
        elif name == "odoo_leads":
            stage = args.get("stage")
            if stage is not None and (not isinstance(stage, str) or len(stage.strip()) > 80):
                self._record_audit(tool=name, allowed=False, arguments=args, reason="invalid_stage")
                raise OpsMcpError("odoo_leads stage must be a string <= 80 chars")
            limit = _strict_int(args.get("limit"), 20, "limit")
            result = self.backends.odoo_leads(stage=stage, limit=limit)
        else:
            raise OpsMcpError(f"Unhandled tool {name!r}")

        self._record_audit(tool=name, allowed=True, arguments=args, reason="ok")
        return result

    def handle(self, request: dict) -> dict | None:
        req_id = request.get("id")
        method = request.get("method")
        raw_params = request.get("params")
        if raw_params is None:
            params = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "serverInfo": {"name": "swirl-ops-mcp", "version": "1.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.permitted_tools()},
            }
        if method == "tools/call":
            try:
                data = self._call_tool(params.get("name", ""), params.get("arguments"))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(data, sort_keys=True)}],
                        "isError": False,
                    },
                }
            except OpsAuthorizationError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32003, "message": str(exc)},
                }
            except (ValueError, TypeError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Invalid params: {exc}"},
                }
            except OpsMcpError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(exc)},
                }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Read-only Operations MCP server (JSON-RPC 2.0 over stdio)")
    parser.add_argument("--audit-log", help="Optional JSONL file path for per-user tool audit logs")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    username = os.environ.get("OPS_MCP_USERNAME", "")
    raw_groups = os.environ.get("OPS_MCP_GROUPS", "")
    groups = [g.strip() for g in raw_groups.split(",") if g.strip()]
    server = OpsMcpServer(username=username, groups=groups, audit_log_path=args.audit_log)
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
        else:
            if not isinstance(req, dict):
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON object"}}
            else:
                resp = server.handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, sort_keys=True) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
