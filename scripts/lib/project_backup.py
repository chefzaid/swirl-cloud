#!/usr/bin/env python3
"""Per-project application backup, sandbox restore & cross-cluster migration (TODO §38).

Captures a project namespace's declarative manifests (scrubbing cluster-bound
metadata), Longhorn PVC snapshots, and claimed database logical dumps into a
SHA-256 verified archive manifest; plans safe self-service restores into an
isolated sandbox namespace (remapping hosts, Vault paths, and DB names so live
production is never touched) and cross-cluster project migrations.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import cloud_validation as cv

_DNS_LABEL_RE = cv.DNS_LABEL_RE
_DOMAIN_RE = cv.DOMAIN_RE
_SCRUB_META_KEYS = {"uid", "resourceVersion", "generation", "creationTimestamp", "managedFields"}


def scrub_manifest_for_export(doc: dict[str, Any]) -> dict[str, Any]:
    """Return a clean copy of a Kubernetes manifest safe for re-application."""
    cleaned = json.loads(json.dumps(doc))
    meta = cleaned.get("metadata") or {}
    for key in _SCRUB_META_KEYS:
        meta.pop(key, None)
    cleaned.pop("status", None)
    if cleaned.get("kind") == "Service" and isinstance(cleaned.get("spec"), dict):
        cleaned["spec"].pop("clusterIP", None)
        cleaned["spec"].pop("clusterIPs", None)
    return cleaned


def build_project_backup_manifest(
    *,
    project: str,
    source_namespace: str,
    source_cluster: str,
    manifests: list[dict[str, Any]],
    volumes: list[dict[str, Any]],
    databases: list[dict[str, Any]],
    created_at: str,
) -> dict[str, Any]:
    """Assemble a SHA-256 verified project backup manifest."""
    if not _DNS_LABEL_RE.fullmatch(project) or not _DNS_LABEL_RE.fullmatch(source_namespace):
        raise ValueError("project and source_namespace must be valid DNS labels")
    for m in manifests:
        if isinstance(m, dict) and str(m.get("kind") or "").strip().lower() == "secret":
            raise ValueError("Raw Kubernetes Secret manifests must not be exported; back up ExternalSecret references instead")
    scrubbed = [scrub_manifest_for_export(m) for m in manifests]
    canonical = json.dumps(
        {
            "project": project,
            "sourceNamespace": source_namespace,
            "sourceCluster": source_cluster,
            "manifests": scrubbed,
            "volumes": volumes,
            "databases": databases,
        },
        sort_keys=True,
    ).encode()
    return {
        "schemaVersion": 1,
        "project": project,
        "sourceNamespace": source_namespace,
        "sourceCluster": source_cluster,
        "createdAt": created_at,
        "manifests": scrubbed,
        "volumes": volumes,
        "databases": databases,
        "sha256": hashlib.sha256(canonical).hexdigest(),
    }


def _remap_ingress_doc(doc: dict[str, Any], new_host: str, target_ns: str, remapped_hosts: list[str]) -> None:
    for rule in doc.get("spec", {}).get("rules", []):
        if rule.get("host", ""):
            rule["host"] = new_host
            if new_host not in remapped_hosts:
                remapped_hosts.append(new_host)
    for tls in doc.get("spec", {}).get("tls", []):
        if tls.get("hosts"):
            tls["hosts"] = [new_host]
            if new_host not in remapped_hosts:
                remapped_hosts.append(new_host)
        if tls.get("secretName"):
            tls["secretName"] = f"{target_ns}-tls"


def _remap_externalsecret_doc(doc: dict[str, Any], sandbox_suffix: str) -> None:
    for item in doc.get("spec", {}).get("data", []):
        ref = item.get("remoteRef") or {}
        if ref.get("key"):
            ref["key"] = f"sandbox/{sandbox_suffix}/{ref['key']}"
    for item in doc.get("spec", {}).get("dataFrom", []):
        ext = item.get("extract") or {}
        if ext.get("key"):
            ext["key"] = f"sandbox/{sandbox_suffix}/{ext['key']}"
        find = item.get("find") or {}
        if find.get("path"):
            find["path"] = f"sandbox/{sandbox_suffix}/{find['path']}"


def _remap_sandbox_manifest(
    raw: Any,
    *,
    target_ns: str,
    sandbox_suffix: str,
    clean_domain: str,
    remapped_hosts: list[str],
) -> dict[str, Any]:
    if isinstance(raw, dict) and str(raw.get("kind") or "").strip().lower() == "secret":
        raise ValueError("Refusing to restore raw Kubernetes Secret manifest into sandbox")
    doc = json.loads(json.dumps(raw))
    doc.setdefault("metadata", {})["namespace"] = target_ns
    new_host = f"{target_ns}.{clean_domain}"
    kind = doc.get("kind")
    if kind == "Ingress":
        _remap_ingress_doc(doc, new_host, target_ns, remapped_hosts)
    elif kind == "HTTPRoute":
        if doc.get("spec", {}).get("hostnames"):
            doc["spec"]["hostnames"] = [new_host]
            if new_host not in remapped_hosts:
                remapped_hosts.append(new_host)
    elif kind == "ExternalSecret":
        _remap_externalsecret_doc(doc, sandbox_suffix)
    return doc


def plan_sandbox_restore(
    backup: dict[str, Any],
    *,
    sandbox_suffix: str,
    sandbox_domain: str,
) -> dict[str, Any]:
    """Plan a self-service restore into an isolated sandbox namespace.

    Remaps namespace, Ingress hostnames, Vault ExternalSecret paths, and
    database restore targets so a sandbox restore can NEVER hijack production
    traffic or overwrite production secrets/databases.
    """
    if not isinstance(sandbox_suffix, str) or not _DNS_LABEL_RE.fullmatch(sandbox_suffix):
        raise ValueError(f"Invalid sandbox_suffix: {sandbox_suffix!r}")
    project_name = str(backup.get("project") or "")
    if not _DNS_LABEL_RE.fullmatch(project_name):
        raise ValueError(f"Invalid backup project name: {project_name!r}")
    clean_domain = str(sandbox_domain or "").strip().lower()
    if not _DOMAIN_RE.fullmatch(clean_domain):
        raise ValueError(f"Invalid sandbox_domain: {sandbox_domain!r}")
    target_ns = f"{project_name}-sandbox-{sandbox_suffix}"[:63].rstrip("-")
    if target_ns == backup["sourceNamespace"]:
        raise ValueError("Sandbox namespace must differ from sourceNamespace")

    remapped_hosts: list[str] = []
    remapped_manifests = [
        _remap_sandbox_manifest(
            raw,
            target_ns=target_ns,
            sandbox_suffix=sandbox_suffix,
            clean_domain=clean_domain,
            remapped_hosts=remapped_hosts,
        )
        for raw in backup["manifests"]
    ]

    db_restores = [
        {
            "engine": db["engine"],
            "sourceDatabase": db["name"],
            "targetDatabase": f"{db['name']}_sandbox_{sandbox_suffix.replace('-', '_')}",
            "dumpSha256": db["sha256"],
        }
        for db in backup["databases"]
    ]
    volume_restores = [
        {
            "pvc": vol["pvc"],
            "snapshotId": vol["snapshotId"],
            "targetNamespace": target_ns,
        }
        for vol in backup["volumes"]
    ]
    return {
        "mode": "sandbox-restore",
        "sourceNamespace": backup["sourceNamespace"],
        "targetNamespace": target_ns,
        "backupSha256": backup["sha256"],
        "remappedHosts": remapped_hosts,
        "manifests": remapped_manifests,
        "databaseRestores": db_restores,
        "volumeRestores": volume_restores,
    }


def plan_cross_cluster_migration(
    backup: dict[str, Any],
    *,
    target_cluster: str,
    target_storage_class: str = "longhorn",
    target_domain: str = "",
) -> dict[str, Any]:
    """Plan moving a project cleanly from sourceCluster to targetCluster."""
    clean_cluster = str(target_cluster or "").strip()
    if not clean_cluster or any(c.isspace() or ord(c) < 32 for c in clean_cluster) or clean_cluster == backup["sourceCluster"]:
        raise ValueError("target_cluster must be a valid non-empty identifier distinct from sourceCluster")
    if not isinstance(target_storage_class, str) or not _DNS_LABEL_RE.fullmatch(target_storage_class):
        raise ValueError(f"Invalid target_storage_class: {target_storage_class!r}")
    steps = [
        f"1. Freeze writes and take final verified backup ({backup['sha256'][:12]}) on {backup['sourceCluster']}",
        f"2. Create isolated namespace {backup['sourceNamespace']} with PSS restricted + quotas on {clean_cluster}",
        f"3. Restore {len(backup['volumes'])} PVC(s) using StorageClass {target_storage_class} on {clean_cluster}",
        f"4. Restore {len(backup['databases'])} database dump(s) and verify SHA-256 digests on {clean_cluster}",
        f"5. Apply {len(backup['manifests'])} scrubbed manifest(s) on {clean_cluster}",
        f"6. Verify health probes, then cut over DNS to {target_domain or 'target ingress'} and retire source",
    ]
    return {
        "mode": "cross-cluster-migration",
        "project": backup["project"],
        "sourceCluster": backup["sourceCluster"],
        "targetCluster": clean_cluster,
        "targetStorageClass": target_storage_class,
        "backupSha256": backup["sha256"],
        "steps": steps,
    }
