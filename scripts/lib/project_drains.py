#!/usr/bin/env python3
"""Per-project telemetry drains (logs/metrics/traces) with TLS, allowlist & namespace isolation (TODO §56)."""

import json
import re
from urllib.parse import urlparse

import cloud_control_plane as cp
import cloud_validation as cv

DRAIN_TYPES = ("syslog-tls", "otlp-http", "loki", "http-json")
VALID_SIGNALS = ("logs", "metrics", "traces")
NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,38}[a-z0-9])?\Z")

DRAIN_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS project_drains (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    drain_type TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    endpoint_host TEXT NOT NULL,
    endpoint_port INTEGER NOT NULL,
    vault_secret_path TEXT NOT NULL,
    signals_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (org_id, project_id, name)
);
"""


class DrainPolicyError(cp.ControlPlaneError):
    """Raised when a telemetry drain violates TLS, allowlist, or credential hygiene rules."""


def ensure_drain_schema(plane):
    plane.conn.executescript(DRAIN_SCHEMA_SQL)


def _parse_drain_port(parsed, drain_type: str) -> int:
    default_port = 6514 if drain_type == "syslog-tls" else 443
    try:
        port = parsed.port if parsed.port is not None else default_port
    except ValueError as exc:
        raise DrainPolicyError(f"Invalid drain endpoint port: {exc}") from None
    if not (1 <= int(port) <= 65535):
        raise DrainPolicyError(f"Drain endpoint port {port} must be 1..65535")
    return int(port)


def _validate_endpoint(drain_type, endpoint_url, allowed_egress_hosts):
    raw_url = str(endpoint_url or "").strip()
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_url):
        raise DrainPolicyError("Drain endpoint_url must not contain whitespace or control characters")
    parsed = urlparse(raw_url)
    if parsed.username or parsed.password:
        raise DrainPolicyError("Embedded credentials in drain endpoint_url are forbidden; store tokens in Vault")
    allowed_schemes = ("tls",) if drain_type == "syslog-tls" else ("https",)
    if parsed.scheme not in allowed_schemes:
        raise DrainPolicyError(
            f"Drain type {drain_type!r} requires encrypted scheme {allowed_schemes}, got {parsed.scheme!r}"
        )
    host = cv.validate_public_host_no_ssrf(
        parsed.hostname or "", label="Drain endpoint_url", error_cls=DrainPolicyError
    )
    if allowed_egress_hosts is not None and (
        isinstance(allowed_egress_hosts, (str, bytes))
        or not isinstance(allowed_egress_hosts, (list, tuple, set))
    ):
        raise DrainPolicyError("allowed_egress_hosts must be a list of hostnames")
    allowset = {str(h).strip().lower().rstrip(".") for h in (allowed_egress_hosts or []) if str(h).strip()}
    if host not in allowset:
        raise DrainPolicyError(
            f"Drain destination {host!r} is not on the project's outbound egress allowlist"
        )
    return raw_url, host, _parse_drain_port(parsed, drain_type)


def create_project_drain(plane, *, org_id, project_id, name, drain_type, endpoint_url,
                         allowed_egress_hosts, signals=("logs",),
                         actor="developer", role="developer", allowed_actions=None, now=None):
    """Register an allowlisted, TLS-only, Vault-backed telemetry drain for one project."""
    ensure_drain_schema(plane)
    plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions, now=now)
    if not NAME_RE.fullmatch(str(name or "")):
        raise DrainPolicyError(f"Invalid drain name {name!r}")
    if drain_type not in DRAIN_TYPES:
        raise DrainPolicyError(f"Unsupported drain_type {drain_type!r}; choose from {', '.join(DRAIN_TYPES)}")
    if isinstance(signals, (str, bytes)) or not isinstance(signals, (list, tuple, set)):
        raise DrainPolicyError("signals must be a list/tuple of signal names")
    norm_signals = sorted(set(signals or ()))
    if not norm_signals or any(s not in VALID_SIGNALS for s in norm_signals):
        raise DrainPolicyError(f"Signals must be a non-empty subset of {VALID_SIGNALS}")

    clean_url, host, port = _validate_endpoint(drain_type, endpoint_url, allowed_egress_hosts)
    vault_path = f"apps/{org_id}/{project_id}/drains/{name}"
    did = cp.new_id("drn")
    ts = cp.iso(now)

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO project_drains
               (id, org_id, project_id, name, drain_type, endpoint_url, endpoint_host, endpoint_port,
                vault_secret_path, signals_json, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)""",
            (did, org_id, project_id, name, drain_type, clean_url, host, port,
             vault_path, json.dumps(norm_signals), ts),
        )
        row = dict(plane.conn.execute("SELECT * FROM project_drains WHERE id=?", (did,)).fetchone())
        row["signals"] = json.loads(row.pop("signals_json"))
        plane._record_audit(actor, role, "drain.create", org_id, project_id, did,
                            None, row, "allowed", "project telemetry drain created", now)
        plane.conn.execute("COMMIT")
        return row
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def list_project_drains(plane, org_id, project_id):
    """List active telemetry drains scoped strictly to one org/project."""
    ensure_drain_schema(plane)
    rows = plane.conn.execute(
        "SELECT * FROM project_drains WHERE org_id=? AND project_id=? ORDER BY name",
        (org_id, project_id),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["signals"] = json.loads(d.pop("signals_json"))
        out.append(d)
    return out


def _render_drain_netpol(cname, ns, labels, drain):
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": f"{cname}-egress",
            "namespace": ns,
            "labels": labels,
            "annotations": {"swirl.cloud/allowed-drain-host": drain["endpoint_host"]},
        },
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": cname}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [
                {
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                    }],
                    "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                },
                {
                    "to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": [
                        "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
                    ]}}],
                    "ports": [{"protocol": "TCP", "port": drain["endpoint_port"]}],
                },
            ],
        },
    }


def render_project_drain_manifests(drain):
    """Render namespace-isolated drain ConfigMap, Vault ExternalSecret and egress NetworkPolicy."""
    org_id = drain["org_id"]
    project_id = drain["project_id"]
    ns = f"tenant-{org_id}-{project_id}"
    cname = f"drain-{drain['name']}"
    labels = {
        "app.kubernetes.io/name": cname,
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl.cloud/org": org_id,
        "swirl.cloud/project": project_id,
        "swirl.cloud/drain-id": drain["id"],
    }

    collector_cfg = {
        "tenant_namespace_filter": ns,
        "strict_namespace_isolation": True,
        "signals": drain["signals"],
        "exporter": {
            "type": drain["drain_type"],
            "endpoint": drain["endpoint_url"],
            "tls_verify": True,
            "auth_secret_ref": f"{cname}-credentials",
        },
    }

    cm = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": cname, "namespace": ns, "labels": labels},
        "data": {"drain.json": json.dumps(collector_cfg, indent=2, sort_keys=True) + "\n"},
    }
    ext_secret = {
        "apiVersion": "external-secrets.io/v1",
        "kind": "ExternalSecret",
        "metadata": {"name": f"{cname}-credentials", "namespace": ns, "labels": labels},
        "spec": {
            "refreshInterval": "1h",
            "secretStoreRef": {"kind": "ClusterSecretStore", "name": "vault-backend"},
            "target": {"name": f"{cname}-credentials", "creationPolicy": "Owner"},
            "dataFrom": [{"extract": {"key": drain["vault_secret_path"]}}],
        },
    }
    return [cm, ext_secret, _render_drain_netpol(cname, ns, labels, drain)]


def export_drains_for_external_inventory(plane):
    """Export all active project drains for Swirl Cloud's external-services inventory (§33)."""
    ensure_drain_schema(plane)
    rows = plane.conn.execute(
        "SELECT * FROM project_drains WHERE status='active' ORDER BY org_id ASC, project_id ASC, name ASC"
    ).fetchall()
    return [
        {
            "service": f"Project drain {r['org_id']}/{r['project_id']}/{r['name']} ({r['drain_type']})",
            "provider": r["endpoint_host"],
            "used_for": f"Telemetry forwarding ({', '.join(json.loads(r['signals_json']))})",
            "data_received": f"Namespace tenant-{r['org_id']}-{r['project_id']} telemetry only",
        }
        for r in rows
    ]
