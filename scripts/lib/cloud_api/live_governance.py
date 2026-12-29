#!/usr/bin/env python3
"""Live FinOps, security, compliance, Vault, IAM, GitLab, Argo CD, and executive endpoints."""

from __future__ import annotations
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
from pathlib import Path
import sys
import time
from typing import Any
from urllib.parse import parse_qs, urlencode
from urllib.request import Request, urlopen
import cloud_billing
import cloud_rate_card
import console_governance
import cozystack_driver
import live_k8s_ops
import live_vault_ops
import live_webhook_worker
from cloud_api.common import (
    DIAGNOSTICS_HUB_AUDITS_COUNT,
    LIVE_MCP_TOOLS_COUNT,
    _PLATFORM_SEAL_MILESTONES,
    _read_http_bytes,
    _read_http_json,
    _strict_bool,
    _strict_int,
)
from cloud_api.openapi import openapi_spec


def dispatch_live_governance(ctx, self, method, parsed, parts, principal) -> bool:
    plane = ctx.plane
    k8s_client = ctx.k8s_client
    gl_client = ctx.gl_client
    kc_client = ctx.kc_client
    vault_client = ctx.vault_client
    prom_base = ctx.prom_base
    am_base = ctx.am_base
    webhook_transport = ctx.webhook_transport
    api_started_at = ctx.api_started_at
    api_stats = ctx.api_stats
    api_stats_lock = ctx.api_stats_lock
    _query_prom_instant = ctx.query_prom_instant
    _fetch_live_compliance = ctx.fetch_live_compliance
    _load_module_catalog = ctx.load_module_catalog
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    _require_live_admin = ctx.make_require_live_admin(principal)
    _require_live_dev_or_admin = ctx.make_require_live_dev_or_admin(principal)
    _check_any_active_freeze = ctx.check_any_active_freeze
    if parsed.path == "/v1/live/api/metrics" and method == "GET":
        with api_stats_lock:
            snap_req = api_stats["requests"]
            snap_2xx = api_stats["ok2xx"]
            snap_4xx = api_stats["err4xx"]
            snap_5xx = api_stats["err5xx"]
            snap_gz = api_stats["gzipSavedBytes"]
            snap_304 = api_stats["cache304"]
            route_rows = []
            for rk, rv in api_stats["routes"].items():
                s_sorted = sorted(rv["samples"])
                avg_m = round(sum(s_sorted) / len(s_sorted), 1) if s_sorted else 0.0
                p50_m = round(s_sorted[len(s_sorted) // 2], 1) if s_sorted else 0.0
                p95_m = round(s_sorted[int(0.95 * (len(s_sorted) - 1))], 1) if s_sorted else 0.0
                max_m = round(s_sorted[-1], 1) if s_sorted else 0.0
                route_rows.append({
                    "route": rk,
                    "requests": rv["count"],
                    "errors": rv["errors"],
                    "avgMs": avg_m,
                    "p50Ms": p50_m,
                    "p95Ms": p95_m,
                    "maxMs": max_m,
                })
        return self._send(200, {
            "available": True,
            "uptimeSeconds": int(round(time.time() - api_started_at)),
            "requestsTotal": snap_req,
            "statusBuckets": {"ok2xx": snap_2xx, "err4xx": snap_4xx, "err5xx": snap_5xx},
            "gzipSavedKiB": round(snap_gz / 1024.0, 1),
            "cache304Total": snap_304,
            "routesTracked": len(route_rows),
            "topSlowest": sorted(route_rows, key=lambda x: (-x["p95Ms"], -x["requests"]))[:15],
            "topBusiest": sorted(route_rows, key=lambda x: (-x["requests"], -x["p95Ms"]))[:15],
        })
    if parsed.path == "/v1/live/readiness/summary" and method == "GET":
        cs_rs = (k8s_client.get_cluster_summary() if k8s_client.available else {}).get("counts") or {}
        ro_rs = (k8s_client.audit_rollouts_health() if k8s_client.available else {}).get("summary") or {}
        ar_rs = (k8s_client.audit_argocd_drift() if k8s_client.available else {}).get("summary") or {}
        np_rs = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
        ip_rs = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
        lh_rs = (k8s_client.list_longhorn_volumes_health() if k8s_client.available else {}).get("summary") or {}
        all_ok = (
            cs_rs.get("nodesReady", 0) >= 1
            and ro_rs.get("stalled", 0) == 0
            and lh_rs.get("faulted", 0) == 0
        )
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "overallStatus": "operational" if all_ok else "degraded",
            "surface": {
                "openapiPaths": len(openapi_spec()["paths"]),
                "liveMcpTools": LIVE_MCP_TOOLS_COUNT,
            },
            "metrics": {
                "nodesReady": cs_rs.get("nodesReady", 0),
                "nodesTotal": cs_rs.get("nodesTotal", 0),
                "podsRunning": cs_rs.get("podsRunning", 0),
                "externalSecretsReady": cs_rs.get("externalSecretsReady", 0),
                "externalSecretsTotal": cs_rs.get("externalSecretsTotal", 0),
                "argocdAppsSynced": ar_rs.get("applicationsSynced", 0),
                "argocdAppsTotal": ar_rs.get("applicationsTotal", 0),
                "rolloutsReadyPct": ro_rs.get("readyPct", 100.0),
                "netpolIngressPct": np_rs.get("ingressCoveragePct", 100.0),
                "imagePolicyScore": ip_rs.get("policyScore", 100.0),
                "longhornHealthyVolumes": lh_rs.get("healthy", 0),
                "longhornTotalVolumes": lh_rs.get("total", 0),
            },
        })
    if parsed.path == "/v1/live/health/matrix" and method == "GET":
        cs_hm = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "counts": {}}
        cnt_hm = cs_hm.get("counts") or {}
        argo_hm = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
        argo_bad = sum(1 for a in argo_hm if a.get("syncStatus") != "Synced" or a.get("healthStatus") != "Healthy")
        lh_hm = (k8s_client.list_longhorn_volumes_health() if k8s_client.available else {}).get("summary") or {}

        def _hm_prom(expr):
            if not prom_base:
                return None
            try:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else None
            except Exception:
                return None

        vault_un = _hm_prom("vault_core_unsealed")
        es_col = _hm_prom("elasticsearch_cluster_health_status{color='green'}")
        pg_up = _hm_prom("pg_up")
        prom_down = _hm_prom("count(up == 0)")

        components = [
            {"id": "k3s", "name": "K3s Control Plane & Nodes", "status": "operational" if (cnt_hm.get("nodesReady", 0) >= 1 and cnt_hm.get("nodesReady") == cnt_hm.get("nodesTotal")) else "degraded", "detail": f"{cnt_hm.get('nodesReady', 0)}/{cnt_hm.get('nodesTotal', 0)} nodes Ready · {cnt_hm.get('podsRunning', 0)} pods Running"},
            {"id": "argocd", "name": "Argo CD GitOps Delivery", "status": "operational" if (len(argo_hm) > 0 and argo_bad == 0) else ("degraded" if argo_hm else "unknown"), "detail": f"{len(argo_hm) - argo_bad}/{len(argo_hm)} Applications Synced & Healthy"},
            {"id": "vault-eso", "name": "Vault KMS & ExternalSecrets", "status": "operational" if (vault_client.available and (vault_un is None or vault_un >= 1.0) and cnt_hm.get("externalSecretsReady") == cnt_hm.get("externalSecretsTotal")) else "degraded", "detail": f"ExternalSecrets {cnt_hm.get('externalSecretsReady', 0)}/{cnt_hm.get('externalSecretsTotal', 0)} Ready"},
            {"id": "keycloak", "name": "Keycloak OIDC & SSO", "status": "operational" if kc_client.available else "unknown", "detail": "OIDC ForwardAuth active" if kc_client.available else "Not configured"},
            {"id": "gitlab", "name": "GitLab CI & OCI Registry", "status": "operational" if gl_client.available else "unknown", "detail": "GitOps & Container Registry connected" if gl_client.available else "Not configured"},
            {"id": "storage", "name": "Longhorn Distributed Storage", "status": "operational" if (lh_hm.get("faulted", 0) == 0 and lh_hm.get("degraded", 0) == 0) else ("outage" if lh_hm.get("faulted", 0) > 0 else "degraded"), "detail": f"{lh_hm.get('healthy', 0)}/{lh_hm.get('total', 0)} volumes healthy · {lh_hm.get('totalActualGiB', 0)} GiB used"},
            {"id": "datastores", "name": "PostgreSQL & Redis", "status": "operational" if (pg_up is None or pg_up >= 1.0) else "outage", "detail": "pg_up=1" if (pg_up is not None and pg_up >= 1.0) else "Telemetry active"},
            {"id": "logging", "name": "Elasticsearch & Fluent Bit", "status": "operational" if (es_col is None or es_col >= 1.0) else "degraded", "detail": "Cluster health green" if (es_col is not None and es_col >= 1.0) else "Check ES health"},
            {"id": "observability", "name": "Prometheus & Alertmanager", "status": "operational" if (bool(prom_base) and (prom_down is None or prom_down == 0)) else "degraded", "detail": f"{int(prom_down or 0)} scrape target(s) down"},
            {"id": "ingress", "name": "Traefik HTTPS & TLS 1.3 Edge", "status": "operational" if k8s_client.available else "unknown", "detail": "TLS 1.3 origin + zero-trust NetworkPolicies"},
        ]
        overall_st = "outage" if any(c["status"] == "outage" for c in components) else ("degraded" if any(c["status"] == "degraded" for c in components) else "operational")
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "overallStatus": overall_st,
            "operationalCount": sum(1 for c in components if c["status"] == "operational"),
            "totalComponents": len(components),
            "components": components,
        })
    if parsed.path == "/v1/live/status" and method == "GET":
        driver_name = (
            "kubectl" if isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver) else "memory"
        )
        backends = {}

        def _probe_backend(name, configured, fn):
            if not configured:
                backends[name] = {"configured": False, "healthy": False, "latencyMs": None, "detail": "Not configured"}
                return
            t0 = time.monotonic()
            try:
                detail = fn()
                backends[name] = {
                    "configured": True,
                    "healthy": True,
                    "latencyMs": round((time.monotonic() - t0) * 1000.0, 1),
                    "detail": detail,
                }
            except Exception as exc:
                backends[name] = {
                    "configured": True,
                    "healthy": False,
                    "latencyMs": round((time.monotonic() - t0) * 1000.0, 1),
                    "error": str(exc)[:180],
                }

        def _probe_k8s():
            cs = k8s_client.get_cluster_summary()
            cnts = cs.get("counts") or {}
            return (
                f"{cnts.get('nodesReady', 0)}/{cnts.get('nodesTotal', 0)} nodes · "
                f"{cnts.get('podsRunning', 0)}/{cnts.get('podsTotal', 0)} pods"
            )

        def _probe_prom():
            with urlopen(Request(f"{prom_base}/-/ready", headers={"Accept": "text/plain"}), timeout=4) as resp:
                txt = _read_http_bytes(resp, 4096).decode("utf-8", errors="replace").strip()
                return txt[:80] or f"HTTP {resp.status}"

        def _probe_am():
            with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=4) as resp:
                data = _read_http_json(resp)
                ver = ((data.get("versionInfo") or {}).get("version") or "").strip()
                st_str = ((data.get("cluster") or {}).get("status") or "ready").strip()
                return f"v{ver} · {st_str}" if ver else st_str

        def _probe_vault():
            status_code, data = vault_client._raw_request("GET", "/v1/sys/health")
            if status_code not in (200, 429, 472, 473):
                raise RuntimeError(f"Vault HTTP {status_code} (sealed={data.get('sealed')})")
            ver = data.get("version") or ""
            sealed = "sealed" if data.get("sealed") else "unsealed"
            return f"v{ver} · {sealed}" if ver else sealed

        def _probe_kc():
            gs = kc_client.list_groups()
            cnt = len(gs.get("groups") or []) if isinstance(gs, dict) else 0
            return f"{cnt} realm groups"

        def _probe_gl():
            ps = gl_client.list_projects()
            cnt = len(ps.get("projects") or []) if isinstance(ps, dict) else 0
            return f"{cnt} projects"

        _probe_backend("kubernetes", k8s_client.available, _probe_k8s)
        _probe_backend("prometheus", bool(prom_base), _probe_prom)
        _probe_backend("alertmanager", bool(am_base), _probe_am)
        _probe_backend("vault", vault_client.available, _probe_vault)
        _probe_backend("keycloak", kc_client.available, _probe_kc)
        _probe_backend("gitlab", gl_client.available, _probe_gl)

        configured_cnt = sum(1 for b in backends.values() if b["configured"])
        healthy_cnt = sum(1 for b in backends.values() if b["healthy"])
        audit_row = plane.conn.execute("SELECT COUNT(*) AS cnt FROM audit_events").fetchone()
        audit_total = int(audit_row["cnt"]) if audit_row else 0
        return self._send(200, {
            "available": True,
            "driver": driver_name,
            "openapiPaths": len((openapi_spec() or {}).get("paths") or {}),
            "auditEventsTotal": audit_total,
            "configuredBackends": configured_cnt,
            "healthyBackends": healthy_cnt,
            "backends": backends,
            "checkedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        })
    if parsed.path == "/v1/live/cluster/drain-readiness" and method == "GET":
        cs_dr = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "nodes": [], "counts": {}}
        wl_dr = k8s_client.list_workloads() if k8s_client.available else {"available": False, "deployments": [], "statefulSets": [], "pods": []}
        gov_dr = k8s_client.get_cluster_governance() if k8s_client.available else {"available": False, "podDisruptionBudgets": []}
        bk_dr = k8s_client.list_backups_and_snapshots() if k8s_client.available else {"available": False, "pvcs": []}
        nodes_list = cs_dr.get("nodes") or []
        deps_list = wl_dr.get("deployments") or []
        sts_list = wl_dr.get("statefulSets") or wl_dr.get("statefulsets") or []
        pdbs_list = gov_dr.get("podDisruptionBudgets") or []
        pvcs_list = bk_dr.get("pvcs") or []

        single_rep = [
            {"namespace": d.get("namespace"), "name": d.get("name"), "kind": "Deployment", "replicas": d.get("replicas", 0)}
            for d in deps_list if int(d.get("replicas") or 0) == 1
        ]
        ha_deps = [
            {"namespace": d.get("namespace"), "name": d.get("name"), "replicas": d.get("replicas", 0)}
            for d in deps_list if int(d.get("replicas") or 0) >= 2
        ]
        stateful_impacts = [
            {"namespace": s.get("namespace"), "name": s.get("name"), "replicas": s.get("replicas", 0), "ready": s.get("readyReplicas", 0)}
            for s in sts_list if int(s.get("replicas") or 0) >= 1
        ]
        pdb_blockers = [
            {
                "namespace": p.get("namespace"),
                "name": p.get("name"),
                "currentHealthy": p.get("currentHealthy", 0),
                "desiredHealthy": p.get("desiredHealthy", 0),
                "disruptionsAllowed": p.get("disruptionsAllowed", 0),
            }
            for p in pdbs_list if int(p.get("disruptionsAllowed") or 0) == 0
        ]
        active_freezes = []
        try:
            for fr in (plane.list_release_freezes() or []):
                if fr.get("active"):
                    active_freezes.append({"id": fr.get("id"), "environment": fr.get("environment"), "reason": fr.get("reason")})
        except Exception:
            pass
        single_node = len(nodes_list) <= 1
        if active_freezes:
            verdict = "blocked-by-freeze"
        elif single_node:
            verdict = "maintenance-window-required"
        elif pdb_blockers:
            verdict = "caution-pdb-blockers"
        else:
            verdict = "ready-for-rolling-drain"
        checklist = [
            {"step": 1, "action": "Verify zero active Release Freezes", "status": "fail" if active_freezes else "pass", "detail": f"{len(active_freezes)} active freeze(s)" if active_freezes else "No active freeze"},
            {"step": 2, "action": "Create Alertmanager maintenance silence (15–30m)", "status": "manual", "detail": "Prevents paging storms during K3s restart"},
            {"step": 3, "action": "Verify Longhorn off-site backups idle & Vault unseal keys ready", "status": "info", "detail": f"{len(pvcs_list)} PVCs across {len(stateful_impacts)} StatefulSet(s); Vault auto-unseal / Shamir ready"},
            {"step": 4, "action": "Check PDB eviction blockers", "status": "warn" if pdb_blockers else "pass", "detail": f"{len(pdb_blockers)} PDB(s) with disruptionsAllowed=0" if pdb_blockers else "0 PDB blockers"},
            {"step": 5, "action": "Announce brief downtime window" if single_node else "Cordon & drain node", "status": "warn" if single_node else "pass", "detail": f"Single-node cluster ({len(nodes_list)} node): {len(single_rep)} single-replica Deployment(s) and {len(stateful_impacts)} StatefulSet(s) will restart briefly (~2–4m)" if single_node else f"{len(nodes_list)} nodes available for rolling eviction"},
        ]
        return self._send(200, {
            "available": bool(k8s_client.available),
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "verdict": verdict,
            "singleNodeCluster": single_node,
            "summary": {
                "nodesTotal": len(nodes_list),
                "singleReplicaDeployments": len(single_rep),
                "multiReplicaDeployments": len(ha_deps),
                "statefulSetsActive": len(stateful_impacts),
                "attachedPvcs": len(pvcs_list),
                "pdbBlockers": len(pdb_blockers),
                "activeFreezes": len(active_freezes),
            },
            "pdbBlockers": pdb_blockers,
            "statefulImpacts": stateful_impacts[:20],
            "singleReplicaSample": single_rep[:25],
            "activeFreezes": active_freezes,
            "checklist": checklist,
        })
    if parsed.path == "/v1/live/cluster/controlplane" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "coredns": {}, "apiserver": {}})
        try:
            def _pc(expr):
                rows = _query_prom_instant(expr) or []
                if not rows:
                    return None
                v = float(rows[0]["value"][1])
                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

            dns_qps = _pc("sum(rate(coredns_dns_requests_total[5m]))")
            dns_hit = _pc("sum(rate(coredns_cache_hits_total[5m])) / (sum(rate(coredns_cache_hits_total[5m])) + sum(rate(coredns_cache_misses_total[5m]))) * 100")
            dns_entries = _pc("sum(coredns_cache_entries)")
            dns_p95_ms = _pc("histogram_quantile(0.95, sum by (le) (rate(coredns_dns_request_duration_seconds_bucket[5m]))) * 1000")
            rcodes = {}
            for r in (_query_prom_instant("sum by (rcode) (increase(coredns_dns_responses_total[1h]))") or []):
                rc = str((r.get("metric") or {}).get("rcode") or "")
                if rc:
                    rcodes[rc] = int(round(float(r["value"][1])))

            api_rps = _pc("sum(rate(apiserver_request_total[5m]))")
            api_5xx = _pc('sum(rate(apiserver_request_total{code=~"5.."}[5m]))')
            api_p95_ms = _pc('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_sli_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000')
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "coredns": {
                    "queriesPerSec": round(dns_qps, 1) if dns_qps is not None else 0.0,
                    "cacheHitPct": round(dns_hit, 1) if dns_hit is not None else None,
                    "cacheEntries": int(round(dns_entries)) if dns_entries is not None else 0,
                    "p95LatencyMs": round(dns_p95_ms, 2) if dns_p95_ms is not None else None,
                    "rcodes1h": rcodes,
                    "servfail1h": rcodes.get("SERVFAIL", 0),
                },
                "apiserver": {
                    "requestsPerSec": round(api_rps, 2) if api_rps is not None else 0.0,
                    "errors5xxPerSec": round(api_5xx, 3) if api_5xx is not None else 0.0,
                    "sliP95LatencyMs": round(api_p95_ms, 1) if api_p95_ms is not None else None,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "coredns": {}, "apiserver": {}})
    if parsed.path == "/v1/live/security/vulnerabilities" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "workloads": [], "hostVulnerabilities": []})
        try:
            img_rows = _query_prom_instant("trivy_image_vulnerabilities > 0") or []
            wk_map = {}
            for r in img_rows:
                m = r.get("metric") or {}
                ns = str(m.get("exported_namespace") or m.get("namespace") or "")
                kind = str(m.get("resource_kind") or "")
                name = str(m.get("resource_name") or "")
                repo = str(m.get("image_repository") or "")
                tag = str(m.get("image_tag") or "")
                sev = str(m.get("severity") or "Unknown").lower()
                cnt = int(float(r["value"][1]))
                key = (ns, kind, name, repo, tag)
                rec = wk_map.setdefault(key, {
                    "namespace": ns, "kind": kind, "name": name,
                    "image": f"{repo}:{tag}" if tag else repo,
                    "critical": 0, "high": 0, "medium": 0, "low": 0,
                })
                if sev in ("critical", "high", "medium", "low"):
                    rec[sev] += cnt
            workloads_out = sorted(
                wk_map.values(),
                key=lambda x: (-x["critical"], -x["high"], -x["medium"], x["namespace"], x["name"]),
            )

            host_rows = _query_prom_instant("swirl_cloud_host_vulnerability") or []
            host_seen = {}
            sev_ord = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            for r in host_rows:
                m = r.get("metric") or {}
                vid = str(m.get("vuln_id") or "")
                pkg = str(m.get("package") or "")
                inst = str(m.get("installed_version") or "")
                fix = str(m.get("fixed_version") or "")
                sev = str(m.get("severity") or "Unknown").lower()
                host_seen[(vid, pkg, inst)] = {
                    "vulnId": vid, "severity": sev, "package": pkg,
                    "installedVersion": inst, "fixedVersion": fix,
                    "node": str(m.get("node") or ""),
                }
            host_out = sorted(
                host_seen.values(),
                key=lambda x: (sev_ord.get(x["severity"], 9), x["vulnId"], x["package"]),
            )

            db_rows = _query_prom_instant("swirl_cloud_trivy_database_updated_timestamp_seconds") or []
            db_ts = float(db_rows[0]["value"][1]) if db_rows else 0.0
            db_iso = datetime.fromtimestamp(db_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if db_ts > 0 else ""

            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "workloadsWithFindings": len(workloads_out),
                    "imageCritical": sum(w["critical"] for w in workloads_out),
                    "imageHigh": sum(w["high"] for w in workloads_out),
                    "hostCritical": sum(1 for h in host_out if h["severity"] == "critical"),
                    "hostHigh": sum(1 for h in host_out if h["severity"] == "high"),
                    "hostTotal": len(host_out),
                    "trivyDbUpdatedIso": db_iso,
                },
                "workloads": workloads_out[:100],
                "hostVulnerabilities": host_out[:150],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "workloads": [], "hostVulnerabilities": []})
    if parsed.path == "/v1/live/security/hardening" and method == "GET":
        q = parse_qs(parsed.query)
        ns_filter = (q.get("namespace") or [""])[0].strip() or None
        return self._send(200, k8s_client.audit_workload_hardening(namespace=ns_filter))
    if parsed.path == "/v1/live/security/serviceaccounts" and method == "GET":
        ns_filter = (parse_qs(parsed.query).get("namespace") or [""])[0].strip() or None
        return self._send(200, k8s_client.audit_serviceaccounts(namespace=ns_filter))
    if parsed.path == "/v1/live/security/image-policy" and method == "GET":
        ns_filter = (parse_qs(parsed.query).get("namespace") or [""])[0].strip() or None
        return self._send(200, k8s_client.audit_image_policy(namespace=ns_filter))
    if parsed.path == "/v1/live/security/tls-compliance" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "endpoints": []})
        try:
            now_s = time.time()
            ver_map = {}
            for r in (_query_prom_instant("probe_tls_version_info") or []):
                m = r.get("metric") or {}
                inst = str(m.get("instance") or "")
                if inst and float(r["value"][1]) >= 1.0:
                    ver_map[inst] = str(m.get("version") or "unknown")
            exp_map = {str((r.get("metric") or {}).get("instance") or ""): round((float(r["value"][1]) - now_s) / 86400.0, 1) for r in (_query_prom_instant("probe_ssl_earliest_cert_expiry") or [])}
            rows_t = []
            tls13 = tls12 = legacy = 0
            for inst in sorted(set(ver_map.keys()) | set(exp_map.keys())):
                if not inst:
                    continue
                ver = ver_map.get(inst, "unknown")
                days = exp_map.get(inst)
                if "1.3" in ver:
                    tls13 += 1
                    ok_v = True
                elif "1.2" in ver:
                    tls12 += 1
                    ok_v = True
                elif ver in ("TLS 1.0", "TLS 1.1"):
                    legacy += 1
                    ok_v = False
                else:
                    ok_v = True
                st_t = "compliant" if (ok_v and (days is None or days > 14)) else "non-compliant"
                rows_t.append({"endpoint": inst, "tlsVersion": ver, "certDaysRemaining": days, "status": st_t})
            tot_t = len(rows_t)
            ok_t = sum(1 for x in rows_t if x["status"] == "compliant")
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "endpointsTotal": tot_t,
                    "compliantCount": ok_t,
                    "compliancePct": round((ok_t / tot_t) * 100.0, 1) if tot_t else 100.0,
                    "tls13Count": tls13,
                    "tls12Count": tls12,
                    "legacyTlsCount": legacy,
                    "minCertDaysRemaining": min((x["certDaysRemaining"] for x in rows_t if x["certDaysRemaining"] is not None), default=None),
                },
                "endpoints": rows_t,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "endpoints": []})
    if parsed.path == "/v1/live/security/privileges" and method == "GET":
        ns_p = (parse_qs(parsed.query).get("namespace") or [""])[0].strip() or None
        return self._send(200, k8s_client.audit_runtime_privileges(namespace=ns_p))
    if parsed.path == "/v1/live/security/rotation-calendar" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "items": []})
        try:
            now_s = time.time()
            cal_items = []
            for r in (_query_prom_instant("probe_ssl_earliest_cert_expiry") or []):
                inst = str((r.get("metric") or {}).get("instance") or "")
                exp_ts = float(r["value"][1])
                days_left = round((exp_ts - now_s) / 86400.0, 1)
                urg = "overdue" if days_left <= 0 else ("due-14d" if days_left <= 14 else ("due-30d" if days_left <= 30 else "ok"))
                cal_items.append({"kind": "tls-cert", "target": inst, "daysRemaining": days_left, "ageDays": None, "urgency": urg, "action": "Verify cert-manager / Cloudflare origin renewal"})
            for r in (_query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []):
                pth = str((r.get("metric") or {}).get("path") or "")
                wr_ts = float(r["value"][1])
                age_d = round(max(0.0, (now_s - wr_ts) / 86400.0), 1)
                days_to_90 = round(90.0 - age_d, 1)
                urg = "overdue" if days_to_90 <= 0 else ("due-14d" if days_to_90 <= 14 else ("due-30d" if days_to_90 <= 30 else "ok"))
                cal_items.append({"kind": "vault-secret", "target": pth, "daysRemaining": days_to_90, "ageDays": age_d, "urgency": urg, "action": "Rotate Vault KV credential before 90-day policy"})
            urg_ord = {"overdue": 0, "due-14d": 1, "due-30d": 2, "ok": 3}
            cal_items.sort(key=lambda x: (urg_ord.get(x["urgency"], 9), x["daysRemaining"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "itemsTotal": len(cal_items),
                    "overdue": sum(1 for x in cal_items if x["urgency"] == "overdue"),
                    "due14d": sum(1 for x in cal_items if x["urgency"] == "due-14d"),
                    "due30d": sum(1 for x in cal_items if x["urgency"] == "due-30d"),
                },
                "items": cal_items[:80],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "items": []})
    if parsed.path == "/v1/live/security/posture" and method == "GET":
        if not k8s_client.available:
            return self._send(200, {"available": False, "overallScore": 0, "grade": "C", "pillars": [], "markdown": ""})
        np_s = (k8s_client.audit_network_policy_coverage() or {}).get("summary") or {}
        ip_s = (k8s_client.audit_image_policy() or {}).get("summary") or {}
        hd_s = (k8s_client.audit_workload_hardening() or {}).get("summary") or {}
        sa_s = (k8s_client.audit_serviceaccounts() or {}).get("summary") or {}
        es_s = (k8s_client.audit_externalsecrets() or {}).get("summary") or {}
        rt_s = (k8s_client.audit_routing_posture() or {}).get("summary") or {}
        hd_tot = int(hd_s.get("totalWorkloads") or 0)
        hd_ok = int(hd_s.get("fullyHardened") or 0)
        es_tot = int(es_s.get("total") or 0)
        es_ok = int(es_s.get("synced") or 0)
        def _sc(d, k, default=0.0):
            v = d.get(k)
            return round(float(v), 1) if v is not None else default
        pillars = [
            {"id": "network-policies", "name": "Zero-Trust NetworkPolicy Coverage", "score": _sc(np_s, "ingressCoveragePct", 0.0), "detail": f"{np_s.get('ingressProtectedPods', 0)}/{np_s.get('totalPods', 0)} pods covered"},
            {"id": "image-policy", "name": "Container Image Supply-Chain Policy", "score": _sc(ip_s, "policyScore", 100.0), "detail": f"{ip_s.get('mutableTagViolations', 0)} mutable tags · {ip_s.get('digestPinned', 0)} digest-pinned"},
            {"id": "pss-hardening", "name": "PSS-Restricted Workload Hardening", "score": _sc(hd_s, "complianceScorePct", round((hd_ok / hd_tot) * 100.0, 1) if hd_tot else 100.0), "detail": f"{hd_ok}/{hd_tot} fully hardened"},
            {"id": "service-accounts", "name": "ServiceAccount Token Hygiene (CIS 5.1.5)", "score": _sc(sa_s, "hygieneScore", 100.0), "detail": f"{sa_s.get('defaultSaWithTokenPods', 0)} default-SA pods mounting token"},
            {"id": "vault-eso", "name": "Vault KMS & ExternalSecrets Sync", "score": round((es_ok / es_tot) * 100.0, 1) if es_tot else 100.0, "detail": f"{es_ok}/{es_tot} ExternalSecrets SecretSynced"},
            {"id": "edge-tls", "name": "Edge HTTPS/TLS Routing Posture", "score": _sc(rt_s, "postureScore", 100.0), "detail": f"{rt_s.get('healthyRoutes', 0)}/{rt_s.get('routesTotal', 0)} routes TLS + healthy"},
        ]
        avg_sc = round(sum(p["score"] for p in pillars) / len(pillars), 1)
        grade = "A+" if avg_sc >= 95 else ("A" if avg_sc >= 88 else ("B+" if avg_sc >= 80 else ("B" if avg_sc >= 70 else "C")))
        md_lines = [
            "# Swirl Cloud — Live Security Posture Brief",
            "",
            f"- **Overall Security Score:** **{avg_sc} / 100 (Grade {grade})**",
            f"- **Evaluated At:** `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`",
            "",
            "| Security Pillar | Score | Live Telemetry |",
            "| --- | ---: | --- |",
        ] + [f"| {p['name']} | {p['score']}/100 | {p['detail']} |" for p in pillars]
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "overallScore": avg_sc,
            "grade": grade,
            "pillars": pillars,
            "markdown": "\n".join(md_lines) + "\n",
        })
    if parsed.path == "/v1/live/images" and method == "GET":
        q = parse_qs(parsed.query)
        ns_filter = (q.get("namespace") or [""])[0].strip() or None
        return self._send(200, k8s_client.list_running_images(namespace=ns_filter))
    if parsed.path == "/v1/live/capabilities" and method == "GET":
        is_adm = role in ("owner", "admin")
        is_dev = role in ("owner", "admin", "developer")
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "openapiPaths": len(openapi_spec()["paths"]),
            "actor": actor,
            "role": role,
            "backends": {
                "kubernetes": k8s_client.available,
                "prometheus": bool(prom_base),
                "alertmanager": bool(am_base),
                "vault": vault_client.available,
                "keycloak": kc_client.available,
                "gitlab": gl_client.available,
            },
            "permissions": {
                "canRestartApps": is_dev and k8s_client.available,
                "canSleepNonProd": is_dev and k8s_client.available,
                "canRollbackNonProd": is_dev and k8s_client.available,
                "canSyncArgoCd": is_adm and k8s_client.available,
                "canExecPods": is_dev and k8s_client.available,
                "canManageSilences": is_adm and bool(am_base),
                "canManageIam": is_adm and kc_client.available,
                "canMintDbCreds": is_adm and vault_client.available,
                "canPatchAppConfigMaps": is_dev and k8s_client.available,
            },
            "securityPosture": {
                "zeroCdn": True,
                "cspStrict": True,
                "k8sSecretReadsAllowed": False,
                "mcpLiveToolsReadOnly": True,
            },
        })
    if parsed.path == "/v1/live/deploy/preflight" and method == "GET":
        checks = []

        def _gate(gid, label, passed, detail, *, blocking=True):
            checks.append({
                "id": gid,
                "label": label,
                "status": "pass" if passed else ("fail" if blocking else "warn"),
                "blocking": blocking,
                "detail": detail,
            })

        # 1. Release freeze
        frz = plane.conn.execute("SELECT org_id, project_id, env, reason FROM release_freezes WHERE env IN ('prod', 'all') LIMIT 1").fetchone()
        _gate("release-freeze", "No Production Release Freeze", frz is None, "No active prod freeze" if frz is None else f"Frozen: {frz['reason']}")

        # 2. K8s Nodes & ExternalSecrets
        cs_pf = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "counts": {}}
        cnts_pf = cs_pf.get("counts") or {}
        n_ready, n_tot = int(cnts_pf.get("nodesReady") or 0), int(cnts_pf.get("nodesTotal") or 0)
        _gate("k8s-nodes", "Kubernetes Nodes Ready", n_tot > 0 and n_ready == n_tot, f"{n_ready}/{n_tot} nodes Ready")

        # 3. Argo CD Fleet
        argo_pf = k8s_client.list_argocd_applications() if k8s_client.available else {"available": False, "applications": []}
        a_apps = argo_pf.get("applications") or []
        a_bad = [a["name"] for a in a_apps if a.get("syncStatus") != "Synced" or a.get("healthStatus") != "Healthy"]
        _gate("argocd-fleet", "Argo CD Fleet Synced & Healthy", len(a_bad) == 0, f"{len(a_apps) - len(a_bad)}/{len(a_apps)} Synced & Healthy" if not a_bad else f"Unhealthy/OutOfSync: {', '.join(a_bad[:4])}")

        # 4. Zero OOMKills / CrashLoops
        rst_pf = k8s_client.list_container_restarts() if k8s_client.available else {"available": False, "summary": {}}
        r_sm = rst_pf.get("summary") or {}
        oom_c = int(r_sm.get("oomKilledCount") or 0)
        crash_c = int(r_sm.get("crashLoopCount") or 0)
        _gate("workload-stability", "Zero Active CrashLoops or OOMKills", oom_c == 0 and crash_c == 0, f"OOMKilled={oom_c}, CrashLoop/ImagePull={crash_c}")

        # 5. ExternalSecrets Ready
        es_r, es_t = int(cnts_pf.get("externalSecretsReady") or 0), int(cnts_pf.get("externalSecretsTotal") or 0)
        _gate("vault-eso", "Vault ExternalSecrets 100% Synced", es_t == 0 or es_r == es_t, f"{es_r}/{es_t} ExternalSecrets Ready")

        # 6-8. Prometheus checks (critical alerts, TLS expiry, storage runway)
        if prom_base:
            try:
                crit_alerts = []
                with urlopen(Request(f"{prom_base}/api/v1/alerts", headers={"Accept": "application/json"}), timeout=5) as r_pa:
                    al_items = ((_read_http_json(r_pa).get("data") or {}).get("alerts") or [])
                    for a_it in al_items:
                        if a_it.get("state") == "firing" and str((a_it.get("labels") or {}).get("severity") or "").lower() == "critical":
                            crit_alerts.append(str((a_it.get("labels") or {}).get("alertname") or "alert"))
                _gate("critical-alerts", "Zero Critical Firing Alerts", len(crit_alerts) == 0, "0 critical alerts firing" if not crit_alerts else f"Critical: {', '.join(sorted(set(crit_alerts))[:4])}")

                cert_r = _query_prom_instant("min((probe_ssl_earliest_cert_expiry - time()) / 86400)") or []
                min_cd = round(float(cert_r[0]["value"][1]), 1) if cert_r else None
                _gate("tls-expiry", "HTTPS TLS Certificates > 14d", min_cd is None or min_cd > 14.0, f"Earliest cert expires in {min_cd}d" if min_cd is not None else "No cert probe")

                rw_r = _query_prom_instant("min(swirl_cloud_capacity:volume_days_until_full)") or []
                min_rw = round(float(rw_r[0]["value"][1]), 1) if rw_r else None
                _gate("storage-runway", "PVC Storage Fill Runway > 3d", min_rw is None or min_rw > 3.0, f"Shortest PVC runway: {min_rw}d" if min_rw is not None else "No imminent PVC fill", blocking=False)
            except Exception:
                pass

        passed_cnt = sum(1 for c in checks if c["status"] == "pass")
        blocking_fail = sum(1 for c in checks if c["status"] == "fail" and c["blocking"])
        score_pct = round((passed_cnt / len(checks)) * 100.0, 1) if checks else 100.0
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "readyToDeploy": blocking_fail == 0,
            "scorePct": score_pct,
            "passedCount": passed_cnt,
            "totalChecks": len(checks),
            "blockingFailures": blocking_fail,
            "checks": checks,
        })
    if parsed.path == "/v1/live/platform/scorecard" and method == "GET":
        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ro_p = (k8s_client.audit_rollouts_health() if k8s_client.available else {}).get("summary") or {}
        ar_p = (k8s_client.audit_argocd_drift() if k8s_client.available else {}).get("summary") or {}
        bk_p = (k8s_client.audit_backup_freshness() if k8s_client.available else {}).get("summary") or {}
        np_p = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
        ip_p = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
        rt_p = (k8s_client.audit_routing_posture() if k8s_client.available else {}).get("summary") or {}
        def _ps(d, k, default=100.0):
            v = d.get(k)
            return round(float(v), 1) if v is not None else default
        dims = [
            {"id": "rollouts", "name": "Fleet Rollout Readiness", "score": _ps(ro_p, "readyPct", 100.0), "detail": f"{ro_p.get('healthy', 0)}/{ro_p.get('workloadsTotal', 0)} healthy"},
            {"id": "gitops", "name": "Argo CD GitOps Convergence", "score": _ps(ar_p, "fleetSyncPct", 100.0), "detail": f"{ar_p.get('resourcesSynced', 0)}/{ar_p.get('resourcesTotal', 0)} resources Synced"},
            {"id": "zero-trust", "name": "Zero-Trust NetworkPolicy Coverage", "score": _ps(np_p, "ingressCoveragePct", 100.0), "detail": f"{np_p.get('ingressProtectedPods', 0)}/{np_p.get('totalPods', 0)} pods covered"},
            {"id": "supply-chain", "name": "Container Image Supply-Chain Policy", "score": _ps(ip_p, "policyScore", 100.0), "detail": f"{ip_p.get('digestPinned', 0)} digest-pinned · {ip_p.get('mutableTagViolations', 0)} mutable"},
            {"id": "edge-tls", "name": "Edge HTTPS/TLS Routing Posture", "score": _ps(rt_p, "postureScore", 100.0), "detail": f"{rt_p.get('healthyRoutes', 0)}/{rt_p.get('routesTotal', 0)} routes healthy"},
            {"id": "backups-rpo", "name": "Off-Site Backup RPO Coverage", "score": _ps(bk_p, "backupCoveragePct", 100.0), "detail": f"{bk_p.get('backedUpCount', 0)}/{bk_p.get('volumesTotal', 0)} volumes · max RPO {bk_p.get('maxRpoAgeHours', 0)}h"},
        ]
        avg_sc = round(sum(x["score"] for x in dims) / len(dims), 1)
        grade = "A+" if avg_sc >= 95 else ("A" if avg_sc >= 88 else ("B+" if avg_sc >= 80 else ("B" if avg_sc >= 70 else "C")))
        md_sc = [
            "# Swirl Cloud — Executive Platform Scorecard",
            "",
            f"- **Overall Platform Score:** **{avg_sc} / 100 (Grade {grade})**",
            f"- **Evaluated At:** `{ts_iso}`",
            "",
            "| Dimension | Score | Live Evidence |",
            "| --- | ---: | --- |",
        ] + [f"| {d['name']} | {d['score']}/100 | {d['detail']} |" for d in dims]
        md_txt = "\n".join(md_sc) + "\n"
        return self._send(200, {
            "available": True,
            "generatedAt": ts_iso,
            "overallScore": avg_sc,
            "grade": grade,
            "integritySha256": hashlib.sha256(md_txt.encode("utf-8")).hexdigest(),
            "dimensions": dims,
            "markdown": md_txt,
        })
    if parsed.path == "/v1/live/sre/handover" and method == "GET":
        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ro_h = k8s_client.audit_rollouts_health() if k8s_client.available else {"available": False, "summary": {}}
        sp_h = k8s_client.audit_stuck_pods() if k8s_client.available else {"available": False, "summary": {}}
        argo_h = k8s_client.audit_argocd_drift() if k8s_client.available else {"available": False, "summary": {}}
        firing_names = []
        if prom_base:
            try:
                rows_f = _query_prom_instant('ALERTS{alertstate="firing",alertname!="Watchdog"}') or []
                firing_names = sorted({str((r.get("metric") or {}).get("alertname") or "") for r in rows_f if (r.get("metric") or {}).get("alertname")})
            except Exception:
                firing_names = []
        firing_cnt = len(firing_names)
        ro_s = ro_h.get("summary") or {}
        sp_s = sp_h.get("summary") or {}
        ar_s = argo_h.get("summary") or {}
        md_ho = [
            "# Swirl Cloud — SRE On-Call Shift Handover Brief",
            "",
            f"- **Handover Timestamp:** `{ts_iso}`",
            f"- **Active Firing Alerts:** {firing_cnt}",
            f"- **Fleet Rollouts:** {ro_s.get('healthy', 0)}/{ro_s.get('workloadsTotal', 0)} healthy ({ro_s.get('readyPct', 100)}%) · {ro_s.get('stalled', 0)} stalled · {ro_s.get('progressing', 0)} progressing",
            f"- **Stuck / Evicted Pods:** {sp_s.get('critical', 0)} critical · {sp_s.get('warning', 0)} warning · {sp_s.get('staleCompleted', 0)} stale Completed",
            f"- **Argo CD GitOps Convergence:** {ar_s.get('applicationsSynced', 0)}/{ar_s.get('applicationsTotal', 0)} apps Synced ({ar_s.get('fleetSyncPct', 100)}% resources)",
            "",
            "## Action Items for Incoming Shift",
            "- Verify zero critical firing alerts and confirm Alertmanager silences are intentional.",
            "- Review any non-healthy rollouts or OutOfSync resources before starting deployments.",
        ]
        md_t = "\n".join(md_ho) + "\n"
        return self._send(200, {
            "available": True,
            "generatedAt": ts_iso,
            "integritySha256": hashlib.sha256(md_t.encode("utf-8")).hexdigest(),
            "summary": {
                "firingAlerts": firing_cnt,
                "rolloutsReadyPct": ro_s.get("readyPct", 100.0),
                "stalledRollouts": ro_s.get("stalled", 0),
                "criticalStuckPods": sp_s.get("critical", 0),
                "argocdFleetSyncPct": ar_s.get("fleetSyncPct", 100.0),
            },
            "markdown": md_t,
        })
    if parsed.path == "/v1/live/executive/report" and method == "GET":
        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        cs = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "counts": {}, "nodes": []}
        cnts = cs.get("counts") or {}
        argo = k8s_client.list_argocd_applications() if k8s_client.available else {"available": False, "applications": []}
        argo_apps = argo.get("applications") or []
        argo_ok = sum(1 for a in argo_apps if a.get("syncStatus") == "Synced" and a.get("healthStatus") == "Healthy")
        imgs = k8s_client.list_running_images() if k8s_client.available else {"available": False, "summary": {}}
        img_sm = imgs.get("summary") or {}
        rst = k8s_client.list_container_restarts() if k8s_client.available else {"available": False, "summary": {}}
        rst_sm = rst.get("summary") or {}
        hard = k8s_client.audit_workload_hardening() if k8s_client.available else {"available": False, "summary": {}}
        hard_sm = hard.get("summary") or {}

        def _ex(expr):
            if not prom_base:
                return None
            try:
                rows = _query_prom_instant(expr) or []
                if not rows:
                    return None
                v = float(rows[0]["value"][1])
                return v if (v == v and v not in (float("inf"), float("-inf"))) else None
            except Exception:
                return None

        cpu_pct = _ex('100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)')
        mem_pct = _ex('(1 - (sum(node_memory_MemAvailable_bytes) / sum(node_memory_MemTotal_bytes))) * 100')
        slo_all = _query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") if prom_base else []
        slo_total = len(slo_all or [])
        slo_ok = sum(1 for r in (slo_all or []) if float(r["value"][1]) >= 0.995)
        min_cert_d = _ex("min((probe_ssl_earliest_cert_expiry - time()) / 86400)")
        lynis_idx = _ex("max(swirl_cloud_lynis_hardening_index)")
        es_docs = _ex("sum(elasticsearch_indices_docs)")
        fb_rps = _ex("sum(rate(fluentbit_output_proc_records_total[5m]))")
        eso_24h = _ex("sum(increase(externalsecret_sync_calls_total[24h]))")
        eso_err = _ex("sum(increase(externalsecret_sync_calls_error[24h]))")
        jobs_24h = _ex("sum(increase(gitlab_runner_jobs_total[24h]))")
        dns_qps = _ex("sum(rate(coredns_dns_requests_total[5m]))")
        dns_sf = _ex('sum(increase(coredns_dns_responses_total{rcode="SERVFAIL"}[1h]))')
        prom_up_cnt = _ex("count(up == 1)")
        prom_tot_cnt = _ex("count(up)")
        vault_unsealed = _ex("vault_core_unsealed")

        sections = {
            "cluster": {
                "nodesReady": cnts.get("nodesReady", 0),
                "nodesTotal": cnts.get("nodesTotal", 0),
                "podsRunning": cnts.get("podsRunning", 0),
                "podsTotal": cnts.get("podsTotal", 0),
                "cpuUtilizationPct": round(cpu_pct, 1) if cpu_pct is not None else None,
                "memoryUtilizationPct": round(mem_pct, 1) if mem_pct is not None else None,
                "oomKills": rst_sm.get("oomKilledCount", 0),
                "crashLoops": rst_sm.get("crashLoopCount", 0),
            },
            "deliveryAndSlo": {
                "argocdAppsHealthy": argo_ok,
                "argocdAppsTotal": len(argo_apps),
                "slo6hMeetingTarget": slo_ok,
                "slo6hTotal": slo_total,
                "ciJobs24h": int(round(jobs_24h)) if jobs_24h is not None else None,
            },
            "securityAndTrust": {
                "pssCompliancePct": hard_sm.get("complianceScorePct"),
                "imagesDigestPinned": img_sm.get("digestPinned", 0),
                "imagesUniqueTotal": img_sm.get("uniqueImages", 0),
                "externalSecretsReady": cnts.get("externalSecretsReady", 0),
                "externalSecretsTotal": cnts.get("externalSecretsTotal", 0),
                "vaultUnsealed": bool(vault_unsealed >= 1.0) if vault_unsealed is not None else None,
                "esoSyncCalls24h": int(round(eso_24h)) if eso_24h is not None else None,
                "esoSyncErrors24h": int(round(eso_err)) if eso_err is not None else 0,
                "earliestHttpsCertDays": round(min_cert_d, 1) if min_cert_d is not None else None,
                "lynisHardeningIndex": int(round(lynis_idx)) if lynis_idx is not None else None,
            },
            "observabilityAndControlPlane": {
                "prometheusTargetsUp": int(prom_up_cnt) if prom_up_cnt is not None else None,
                "prometheusTargetsTotal": int(prom_tot_cnt) if prom_tot_cnt is not None else None,
                "elasticsearchDocs": int(es_docs) if es_docs is not None else None,
                "fluentbitRecordsPerSec": round(fb_rps, 1) if fb_rps is not None else None,
                "corednsQueriesPerSec": round(dns_qps, 1) if dns_qps is not None else None,
                "corednsServfail1h": int(round(dns_sf)) if dns_sf is not None else 0,
            },
        }
        cl = sections["cluster"]
        dl = sections["deliveryAndSlo"]
        sc = sections["securityAndTrust"]
        ob = sections["observabilityAndControlPlane"]
        es_docs_txt = f"{ob['elasticsearchDocs']:,}" if ob["elasticsearchDocs"] is not None else "—"
        md_lines = [
            "# Swirl Cloud — Executive Platform Health & Sovereignty Report",
            "",
            f"**Generated:** `{ts_iso}` · **OpenAPI Surface:** `{len((openapi_spec() or {}).get('paths') or {})} endpoints`",
            "",
            "## 1. Cluster Compute & Workload Health",
            f"- **Kubernetes Nodes:** {cl['nodesReady']}/{cl['nodesTotal']} Ready",
            f"- **Running Pods:** {cl['podsRunning']}/{cl['podsTotal']} (OOMKills: {cl['oomKills']}, CrashLoops: {cl['crashLoops']})",
            f"- **Host Compute Utilization:** CPU `{cl['cpuUtilizationPct'] if cl['cpuUtilizationPct'] is not None else '—'}%` · Memory `{cl['memoryUtilizationPct'] if cl['memoryUtilizationPct'] is not None else '—'}%`",
            "",
            "## 2. GitOps Delivery & SRE SLO Availability",
            f"- **Argo CD GitOps Fleet:** {dl['argocdAppsHealthy']}/{dl['argocdAppsTotal']} Synced & Healthy",
            f"- **6h Synthetic HTTPS SLO (>=99.5%):** {dl['slo6hMeetingTarget']}/{dl['slo6hTotal']} endpoints meeting objective",
            f"- **GitLab CI Runner Throughput (24h):** {dl['ciJobs24h'] if dl['ciJobs24h'] is not None else '—'} jobs executed",
            "",
            "## 3. Security, Supply Chain & Vault KMS Posture",
            f"- **Pod Security Standards (PSS-Restricted):** `{sc['pssCompliancePct'] if sc['pssCompliancePct'] is not None else '—'}%` workloads fully hardened",
            f"- **Container Digest Pinning:** `{sc['imagesDigestPinned']}/{sc['imagesUniqueTotal']}` unique images pinned by `@sha256:`",
            f"- **Vault KMS & ESO:** Vault `{'UNSEALED' if sc['vaultUnsealed'] else 'Check'}` · ExternalSecrets `{sc['externalSecretsReady']}/{sc['externalSecretsTotal']}` Ready · 24h ESO syncs `{sc['esoSyncCalls24h'] if sc['esoSyncCalls24h'] is not None else '—'}` (`{sc['esoSyncErrors24h']}` errors)",
            f"- **TLS & Host Hardening:** Earliest HTTPS cert expiry `{sc['earliestHttpsCertDays'] if sc['earliestHttpsCertDays'] is not None else '—'}d` · Lynis index `{sc['lynisHardeningIndex'] if sc['lynisHardeningIndex'] is not None else '—'}/100`",
            "",
            "## 4. Observability, Logging & Control Plane",
            f"- **Prometheus Scrape Targets:** `{ob['prometheusTargetsUp'] if ob['prometheusTargetsUp'] is not None else '—'}/{ob['prometheusTargetsTotal'] if ob['prometheusTargetsTotal'] is not None else '—'}` UP",
            f"- **Centralized Logging:** Elasticsearch `{es_docs_txt}` indexed docs · Fluent Bit `{ob['fluentbitRecordsPerSec'] if ob['fluentbitRecordsPerSec'] is not None else '—'}` rec/s",
            f"- **CoreDNS Control Plane:** `{ob['corednsQueriesPerSec'] if ob['corednsQueriesPerSec'] is not None else '—'}` req/s · `{ob['corednsServfail1h']}` SERVFAIL (1h)",
        ]
        return self._send(200, {
            "available": bool(k8s_client.available or prom_base),
            "generatedAt": ts_iso,
            "sections": sections,
            "markdown": "\n".join(md_lines) + "\n",
        })
    if parsed.path == "/v1/live/compliance/audit-pack" and method == "GET":
        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        hard_a = k8s_client.audit_workload_hardening() if k8s_client.available else {"available": False, "summary": {}}
        hard_s = hard_a.get("summary") or {}
        np_a = k8s_client.list_network_policies() if k8s_client.available else {"available": False, "namespaceSummary": [], "policies": []}
        np_ns = np_a.get("namespaceSummary") or []
        imgs_a = k8s_client.list_running_images() if k8s_client.available else {"available": False, "summary": {}}
        imgs_s = imgs_a.get("summary") or {}
        bk_a = k8s_client.list_backups_and_snapshots() if k8s_client.available else {"available": False, "backupVolumes": []}
        bvs_a = bk_a.get("backupVolumes") or []
        offsite_mib = round(sum(float(v.get("sizeBytes") or 0) for v in bvs_a) / (1024 * 1024), 1)
        iam_users = []
        if kc_client.available:
            try:
                iam_users = (kc_client.list_users(limit=100) or {}).get("users") or []
            except Exception:
                iam_users = []
        enabled_u = [u for u in iam_users if u.get("enabled")]
        mfa_u = [u for u in enabled_u if u.get("totp")]
        admin_u = [u for u in enabled_u if any("admin" in str(g.get("name") or "").lower() for g in (u.get("groups") or []))]
        admin_mfa = [u for u in admin_u if u.get("totp")]
        comp_pass = comp_warn = comp_fail = 0
        tls13_cnt = https_cnt = 0
        min_cert_days = None
        if prom_base:
            try:
                for r in (_query_prom_instant("swirl_cloud_compliance_check_status") or []):
                    v = int(round(float(r["value"][1])))
                    if v == 2:
                        comp_pass += 1
                    elif v == 1:
                        comp_warn += 1
                    else:
                        comp_fail += 1
                for r in (_query_prom_instant("probe_tls_version_info") or []):
                    if float(r["value"][1]) >= 1.0:
                        https_cnt += 1
                        if str((r.get("metric") or {}).get("version") or "").startswith("TLS 1.3"):
                            tls13_cnt += 1
                rows_mc = _query_prom_instant("min((probe_ssl_earliest_cert_expiry - time()) / 86400)") or []
                if rows_mc:
                    min_cert_days = round(float(rows_mc[0]["value"][1]), 1)
            except Exception:
                pass
        comp_total = comp_pass + comp_warn + comp_fail
        evidence = {
            "schemaVersion": "1.0",
            "generatedAt": ts_iso,
            "frameworks": ["ISO 27001", "SecNumCloud", "NIS2", "DORA", "SOC 2", "GDPR"],
            "pillars": {
                "complianceChecks": {
                    "passing": comp_pass,
                    "noEvidence": comp_warn,
                    "failing": comp_fail,
                    "total": comp_total,
                    "passingPct": round((comp_pass / comp_total) * 100.0, 1) if comp_total else None,
                },
                "pssWorkloadHardening": {
                    "complianceScorePct": hard_s.get("complianceScorePct"),
                    "workloadsAudited": hard_s.get("totalWorkloads", 0),
                    "fullyCompliant": hard_s.get("fullyHardened", 0),
                },
                "zeroTrustNetwork": {
                    "networkPoliciesTotal": len(np_a.get("policies") or []),
                    "namespacesEvaluated": len(np_ns),
                    "defaultDenyIngressNamespaces": sum(1 for n in np_ns if n.get("defaultDenyIngress")),
                    "defaultDenyEgressNamespaces": sum(1 for n in np_ns if n.get("defaultDenyEgress")),
                },
                "encryptionAndTls": {
                    "httpsEndpointsTotal": https_cnt,
                    "tls13Endpoints": tls13_cnt,
                    "tls13Pct": round((tls13_cnt / https_cnt) * 100.0, 1) if https_cnt else None,
                    "earliestCertDaysRemaining": min_cert_days,
                },
                "identityAndMfa": {
                    "keycloakAvailable": kc_client.available,
                    "enabledUsers": len(enabled_u),
                    "mfaEnrolledUsers": len(mfa_u),
                    "mfaCoveragePct": round((len(mfa_u) / len(enabled_u)) * 100.0, 1) if enabled_u else None,
                    "privilegedAdmins": len(admin_u),
                    "privilegedAdminsWithMfa": len(admin_mfa),
                },
                "disasterRecovery": {
                    "offsiteBackupVolumes": len(bvs_a),
                    "offsiteStoredMiB": offsite_mib,
                },
                "supplyChain": {
                    "uniqueImages": imgs_s.get("uniqueImages", 0),
                    "digestPinned": imgs_s.get("digestPinned", 0),
                    "sovereignRegistry": imgs_s.get("sovereignRegistry", 0),
                },
            },
        }
        canonical_bytes = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("utf-8")
        integrity_sha = hashlib.sha256(canonical_bytes).hexdigest()
        p = evidence["pillars"]
        md_pack = "\n".join([
            "# Swirl Cloud — Live Compliance & Sovereignty Audit Evidence Package",
            f"_Generated {ts_iso} · Integrity SHA-256: `{integrity_sha}`_",
            "",
            "## Scope",
            "- Frameworks: ISO 27001, SecNumCloud, NIS2, DORA, SOC 2, GDPR",
            "- Source: Live in-cluster telemetry (Kubernetes API, Prometheus, Keycloak Admin API; zero Secret values read)",
            "",
            "## Live Control Pillars",
            f"1. **Automated Compliance Checks:** `{p['complianceChecks']['passing']}/{p['complianceChecks']['total']}` passing (`{p['complianceChecks']['failing']}` failing)",
            f"2. **PSS-Restricted Workload Hardening:** `{p['pssWorkloadHardening']['complianceScorePct']}%` score (`{p['pssWorkloadHardening']['fullyCompliant']}/{p['pssWorkloadHardening']['workloadsAudited']}` workloads fully compliant)",
            f"3. **Zero-Trust Network Segmentation:** `{p['zeroTrustNetwork']['networkPoliciesTotal']}` NetworkPolicies (`{p['zeroTrustNetwork']['defaultDenyIngressNamespaces']}/{p['zeroTrustNetwork']['namespacesEvaluated']}` namespaces default-deny ingress)",
            f"4. **TLS 1.3 & PKI Hygiene:** `{p['encryptionAndTls']['tls13Endpoints']}/{p['encryptionAndTls']['httpsEndpointsTotal']}` HTTPS endpoints on TLS 1.3 (earliest expiry `{p['encryptionAndTls']['earliestCertDaysRemaining']}d`)",
            f"5. **Identity & Privileged MFA:** `{p['identityAndMfa']['mfaEnrolledUsers']}/{p['identityAndMfa']['enabledUsers']}` users with TOTP MFA (`{p['identityAndMfa']['privilegedAdminsWithMfa']}/{p['identityAndMfa']['privilegedAdmins']}` privileged admins)",
            f"6. **Off-Site Disaster Recovery:** `{p['disasterRecovery']['offsiteBackupVolumes']}` backed-up volumes totaling `{p['disasterRecovery']['offsiteStoredMiB']} MiB`",
            f"7. **Supply-Chain Provenance:** `{p['supplyChain']['digestPinned']}/{p['supplyChain']['uniqueImages']}` running images pinned by `@sha256:` (`{p['supplyChain']['sovereignRegistry']}` sovereign registry)",
        ]) + "\n"
        return self._send(200, {
            "available": bool(k8s_client.available or prom_base),
            "integritySha256": integrity_sha,
            "evidence": evidence,
            "markdown": md_pack,
        })
    if parsed.path == "/v1/live/diagnostics/snapshot" and method == "GET":
        def _diag_safe(fn, default):
            try:
                return fn()
            except Exception:
                return default

        summary_d = _diag_safe(k8s_client.get_cluster_summary, {"available": False}) if k8s_client.available else {"available": False}
        cap_d = _diag_safe(k8s_client.get_cluster_capacity, {"available": False}) if k8s_client.available else {"available": False}
        argo_d = _diag_safe(k8s_client.list_argocd_applications, {"available": False, "applications": []}) if k8s_client.available else {"available": False, "applications": []}
        svcs_d = _diag_safe(k8s_client.list_services, {"available": False, "services": []}) if k8s_client.available else {"available": False, "services": []}
        hard_d = _diag_safe(k8s_client.audit_workload_hardening, {"available": False, "summary": {}}) if k8s_client.available else {"available": False, "summary": {}}
        ev_d = _diag_safe(lambda: k8s_client.list_events(event_type="Warning", limit=50), {"available": False, "events": []}) if k8s_client.available else {"available": False, "events": []}
        comp_d = _diag_safe(_fetch_live_compliance, {"available": False})
        alerts_d = {"available": False, "alerts": []}
        if prom_base:
            try:
                with urlopen(Request(f"{prom_base}/api/v1/alerts", headers={"Accept": "application/json"}), timeout=6) as r_al:
                    al_list = ((_read_http_json(r_al).get("data") or {}).get("alerts") or [])
                alerts_d = {
                    "available": True,
                    "count": len(al_list),
                    "critical": sum(1 for a in al_list if str((a.get("labels") or {}).get("severity", "")).lower() == "critical"),
                    "alerts": [
                        {
                            "alertname": (a.get("labels") or {}).get("alertname", ""),
                            "severity": (a.get("labels") or {}).get("severity", ""),
                            "state": a.get("state", ""),
                            "namespace": (a.get("labels") or {}).get("namespace", ""),
                            "summary": (a.get("annotations") or {}).get("summary", ""),
                        }
                        for a in al_list
                    ],
                }
            except Exception:
                alerts_d = {"available": False, "alerts": []}
        snap_payload = {
            "schemaVersion": 1,
            "redacted": True,
            "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "generatedBy": actor,
            "cluster": {
                "available": bool(summary_d.get("available")),
                "nodes": summary_d.get("nodes") or [],
                "counts": summary_d.get("counts") or {},
                "unhealthyExternalSecrets": [e for e in (summary_d.get("externalSecrets") or []) if not e.get("ready")],
            },
            "capacity": cap_d.get("totals") or {},
            "argocd": [
                {"name": a.get("name"), "syncStatus": a.get("syncStatus"), "healthStatus": a.get("healthStatus"), "revision": a.get("revision")}
                for a in (argo_d.get("applications") or [])
            ],
            "unhealthyServices": [s for s in (svcs_d.get("services") or []) if not s.get("healthy")],
            "servicesTotal": svcs_d.get("count", 0),
            "hardeningSummary": hard_d.get("summary") or {},
            "alerts": alerts_d,
            "compliance": {
                "available": bool(comp_d.get("available")),
                "frameworks": comp_d.get("frameworks") or {},
                "failingChecks": [k for k, v in (comp_d.get("checks") or {}).items() if v == 0],
            },
            "warningEvents": (ev_d.get("events") or [])[:50],
        }
        snap_sha = hashlib.sha256(json.dumps(snap_payload, sort_keys=True).encode("utf-8")).hexdigest()
        snap_payload["sha256"] = snap_sha
        plane._record_audit(actor, role, "live.diagnostics.snapshot", "cluster", "live", snap_sha[:12], None, {"sha256": snap_sha}, "allowed", "exported redacted live diagnostic snapshot", None)
        plane.conn.commit()
        return self._send(200, snap_payload)
    if parsed.path == "/v1/live/metrics/top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "topCpu": [], "topMemory": [], "topNetwork": [], "topRestarts": []})
        try:
            q = parse_qs(parsed.query)
            lim = max(3, min(30, int(q.get("limit", ["10"])[0] or "10")))

            def _top_list(expr, val_key, digits=1):
                out = []
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    ns = str(m.get("namespace") or "")
                    pod = str(m.get("pod") or "")
                    if not ns or not pod:
                        continue
                    try:
                        v = float(r["value"][1])
                        if v != v or v in (float("inf"), float("-inf")):
                            continue
                    except (ValueError, TypeError):
                        continue
                    out.append({"namespace": ns, "pod": pod, val_key: int(round(v)) if digits == 0 else round(v, digits)})
                out.sort(key=lambda x: (-x[val_key], x["namespace"], x["pod"]))
                return out[:lim]

            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "limit": lim,
                "topCpu": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{{container!="",pod!=""}}[5m])) * 1000)', "cpuMillicores", 1),
                "topMemory": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (container_memory_working_set_bytes{{container!="",pod!=""}}) / 1048576)', "memoryMiB", 1),
                "topNetwork": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (rate(container_network_receive_bytes_total{{pod!=""}}[5m]) + rate(container_network_transmit_bytes_total{{pod!=""}}[5m])) / 1024)', "networkKiBs", 2),
                "topRestarts": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (kube_pod_container_status_restarts_total) > 0)', "restarts", 0),
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "topCpu": [], "topMemory": [], "topNetwork": [], "topRestarts": []})
    if parsed.path == "/v1/live/metrics/trends" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "window": "6h", "series": []})
        try:
            win = (parse_qs(parsed.query).get("window") or ["6h"])[0].strip().lower()
            win_cfg = {
                "1h": (60, 120),
                "6h": (360, 600),
                "24h": (1440, 1800),
                "7d": (10080, 10800),
            }
            if win not in win_cfg:
                win = "6h"
            mins, step = win_cfg[win]
            end_ts = int(time.time())
            start_ts = end_ts - mins * 60

            def _range_points(expr):
                u = f"{prom_base}/api/v1/query_range?{urlencode({'query': expr, 'start': start_ts, 'end': end_ts, 'step': step})}"
                with urlopen(u, timeout=5) as resp_r:
                    pl = _read_http_json(resp_r)
                if pl.get("status") != "success":
                    return []
                r_list = (pl.get("data") or {}).get("result") or []
                if not r_list:
                    return []
                pts = []
                for ts_v, val_s in (r_list[0].get("values") or []):
                    try:
                        fv = round(float(val_s), 2)
                        if fv == fv:  # reject NaN
                            pts.append([int(float(ts_v)), fv])
                    except (TypeError, ValueError):
                        continue
                return pts

            specs = [
                ("cpuPct", "Node CPU Utilization", "%", "#e8650f", '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)'),
                ("memoryPct", "Node Memory Utilization", "%", "#6a33a6", "(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100"),
                ("httpRps", "Traefik Ingress Traffic", "req/s", "#22c55e", "sum(rate(traefik_entrypoint_requests_total[5m]))"),
                ("probeLatencyMs", "HTTPS Probe Latency", "ms", "#38bdf8", 'avg(probe_duration_seconds{job="availability-probes"}) * 1000'),
                ("networkRxMb", "Network Inbound", "MB/s", "#a855f7", 'sum(rate(node_network_receive_bytes_total{device!~"lo|veth.*|flannel.*|cni.*|cali.*"}[5m])) / (1024*1024)'),
                ("diskPct", "Root NVMe Disk Used", "%", "#f59e0b", '(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100'),
            ]
            series_out = []
            for key, label, unit, color, expr in specs:
                pts = _range_points(expr)
                vals = [p[1] for p in pts]
                series_out.append({
                    "key": key,
                    "label": label,
                    "unit": unit,
                    "color": color,
                    "current": vals[-1] if vals else None,
                    "min": min(vals) if vals else None,
                    "max": max(vals) if vals else None,
                    "avg": round(sum(vals) / len(vals), 2) if vals else None,
                    "points": pts,
                })
            return self._send(200, {
                "available": True,
                "window": win,
                "stepSeconds": step,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "series": series_out,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "window": "6h", "series": []})
    if parsed.path == "/v1/live/vault/externalsecrets/audit" and method == "GET":
        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
        return self._send(200, k8s_client.audit_externalsecrets(namespace=ns))
    if parsed.path == "/v1/live/cluster/apiserver" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "byVerb": []})
        try:
            verb_rps = {str((r.get("metric") or {}).get("verb") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (verb) (rate(apiserver_request_sli_duration_seconds_bucket{le="+Inf"}[5m]))') or [])}
            if not verb_rps:
                verb_rps = {str((r.get("metric") or {}).get("verb") or ""): float(r["value"][1]) for r in (_query_prom_instant("sum by (verb) (rate(apiserver_request_total[5m]))") or [])}
            verb_err = {str((r.get("metric") or {}).get("verb") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (verb) (rate(apiserver_request_total{code=~"5.."}[5m]))') or [])}
            inflight_r = _query_prom_instant("sum(apiserver_current_inflight_requests)") or []
            inflight = int(round(float(inflight_r[0]["value"][1]))) if inflight_r else 0
            p95_r = _query_prom_instant('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_sli_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000') or []
            if not p95_r:
                p95_r = _query_prom_instant('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000') or []
            p95_ms = round(float(p95_r[0]["value"][1]), 1) if (p95_r and float(p95_r[0]["value"][1]) == float(p95_r[0]["value"][1])) else None
            by_v = [
                {"verb": v, "rps5m": round(verb_rps.get(v, 0.0), 2), "err5xxRps": round(verb_err.get(v, 0.0), 3)}
                for v in sorted(verb_rps.keys(), key=lambda x: -verb_rps[x]) if v
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "totalRps5m": round(sum(x["rps5m"] for x in by_v), 2),
                    "total5xxRps": round(sum(x["err5xxRps"] for x in by_v), 3),
                    "inflightRequests": inflight,
                    "nonWatchP95Ms": p95_ms,
                    "status": "degraded" if sum(x["err5xxRps"] for x in by_v) > 0.1 else "healthy",
                },
                "byVerb": by_v,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "byVerb": []})
    if parsed.path == "/v1/live/cluster/density" and method == "GET":
        ns_sum = k8s_client.summarize_namespaces() if k8s_client.available else {"available": False, "namespaces": []}
        cpu_ns: dict[str, float] = {}
        mem_ns: dict[str, float] = {}
        pod_ns: dict[str, int] = {}
        if prom_base:
            try:
                cpu_ns = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or [])}
                mem_ns = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"})') or [])}
                pod_ns = {str((r.get("metric") or {}).get("namespace") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant('count by (namespace) (kube_pod_status_phase{phase="Running"} == 1)') or [])}
            except Exception:
                pass
        pvc_ns: dict[str, int] = {}
        if k8s_client.available:
            try:
                for p_it in (k8s_client._request("GET", "/api/v1/persistentvolumeclaims").get("items") or []):
                    pns = str((p_it.get("metadata") or {}).get("namespace") or "")
                    if pns:
                        pvc_ns[pns] = pvc_ns.get(pns, 0) + 1
            except Exception:
                pass
        ns_rows = []
        tot_cpu = sum(cpu_ns.values()) or 0.0
        tot_mem = sum(mem_ns.values()) or 0.0
        seen_ns = set()
        for n_item in (ns_sum.get("namespaces") or []):
            nm = str(n_item.get("namespace") or "")
            if not nm:
                continue
            seen_ns.add(nm)
            c_v = round(cpu_ns.get(nm, 0.0), 3)
            m_v = round(mem_ns.get(nm, 0.0), 2)
            p_cnt = int(n_item.get("podsRunning") or n_item.get("podsTotal") or pod_ns.get(nm, 0))
            ns_rows.append({
                "namespace": nm,
                "cpuCores": c_v,
                "cpuSharePct": round(100.0 * c_v / tot_cpu, 1) if tot_cpu > 0 else 0.0,
                "memoryGiB": m_v,
                "memorySharePct": round(100.0 * m_v / tot_mem, 1) if tot_mem > 0 else 0.0,
                "pods": p_cnt,
                "deployments": int(n_item.get("deployments") or 0),
                "statefulSets": int(n_item.get("statefulSets") or 0),
                "services": int(n_item.get("services") or 0),
                "ingresses": int(n_item.get("ingresses") or 0),
                "pvcs": pvc_ns.get(nm, 0),
            })
        for nm in sorted(set(cpu_ns.keys()) | set(mem_ns.keys())):
            if not nm or nm in seen_ns:
                continue
            c_v = round(cpu_ns.get(nm, 0.0), 3)
            m_v = round(mem_ns.get(nm, 0.0), 2)
            ns_rows.append({
                "namespace": nm, "cpuCores": c_v,
                "cpuSharePct": round(100.0 * c_v / tot_cpu, 1) if tot_cpu > 0 else 0.0,
                "memoryGiB": m_v,
                "memorySharePct": round(100.0 * m_v / tot_mem, 1) if tot_mem > 0 else 0.0,
                "pods": pod_ns.get(nm, 0), "deployments": 0, "statefulSets": 0, "services": 0, "ingresses": 0,
                "pvcs": pvc_ns.get(nm, 0),
            })
        ns_rows.sort(key=lambda x: (-x["memoryGiB"], -x["cpuCores"], x["namespace"]))
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "namespacesCount": len(ns_rows),
                "totalCpuCores": round(tot_cpu, 2),
                "totalMemoryGiB": round(tot_mem, 2),
                "totalPods": sum(x["pods"] for x in ns_rows),
                "totalPvcs": sum(x["pvcs"] for x in ns_rows),
            },
            "namespaces": ns_rows,
        })
    if parsed.path == "/v1/live/vault/status" and method == "GET":
        v_info = {"configured": vault_client.available, "initialized": None, "sealed": None, "active": None, "version": "", "clusterName": "", "runtimeAllocMiB": None}
        if vault_client.available:
            try:
                v_code, v_data = vault_client._raw_request("GET", "/v1/sys/health")
                v_info["initialized"] = bool(v_data.get("initialized"))
                v_info["sealed"] = bool(v_data.get("sealed"))
                v_info["active"] = (v_code == 200) and not v_info["sealed"]
                v_info["version"] = str(v_data.get("version") or "")
                v_info["clusterName"] = str(v_data.get("cluster_name") or "")
            except Exception as exc:
                v_info["error"] = str(exc)[:180]
        sync_24h, err_24h = None, None
        if prom_base:
            try:
                def _pv(expr):
                    rows = _query_prom_instant(expr) or []
                    return float(rows[0]["value"][1]) if rows else None

                alloc_b = _pv("vault_runtime_alloc_bytes")
                if alloc_b is not None:
                    v_info["runtimeAllocMiB"] = round(alloc_b / (1024 * 1024), 1)
                if v_info["sealed"] is None:
                    un_v = _pv("vault_core_unsealed")
                    if un_v is not None:
                        v_info["sealed"] = un_v < 1.0
                if v_info["active"] is None:
                    ac_v = _pv("vault_core_active")
                    if ac_v is not None:
                        v_info["active"] = (ac_v >= 1.0)
                sync_24h = _pv("sum(increase(externalsecret_sync_calls_total[24h]))")
                err_24h = _pv("sum(increase(externalsecret_sync_calls_error[24h]))")
            except Exception:
                pass
        es_list = []
        if k8s_client.available:
            try:
                cs_es = k8s_client.get_cluster_summary()
                for es in (cs_es.get("externalSecrets") or []):
                    ens = str(es.get("namespace") or "")
                    es_list.append({
                        "namespace": ens,
                        "name": str(es.get("name") or ""),
                        "ready": bool(es.get("ready")),
                        "reason": str(es.get("reason") or ""),
                        "canSync": ens in live_k8s_ops.MUTABLE_WORKLOAD_NAMESPACES,
                    })
                es_list.sort(key=lambda x: (x["ready"], x["namespace"], x["name"]))
            except Exception:
                pass
        s_tot = int(round(sync_24h)) if sync_24h is not None else None
        s_err = int(round(err_24h)) if err_24h is not None else None
        s_pct = round(((s_tot - (s_err or 0)) / s_tot) * 100.0, 2) if (s_tot and s_tot > 0) else (100.0 if s_tot == 0 else None)
        return self._send(200, {
            "available": bool(vault_client.available or k8s_client.available or prom_base),
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "vault": v_info,
            "eso": {
                "syncCalls24h": s_tot,
                "syncErrors24h": s_err,
                "syncSuccessPct": s_pct,
                "readyTotal": sum(1 for x in es_list if x["ready"]),
                "total": len(es_list),
            },
            "externalSecrets": es_list,
        })
    if parsed.path == "/v1/live/audit/summary" and method == "GET":
        clauses_s = []
        params_s = []
        if role not in ("admin", "owner", "operator"):
            clauses_s.append("actor = ?")
            params_s.append(actor)
        where_s = ("WHERE " + " AND ".join(clauses_s)) if clauses_s else ""
        rows_s = plane.conn.execute(
            f"SELECT actor, role, action, result FROM audit_events {where_s} ORDER BY timestamp DESC LIMIT 500",
            tuple(params_s),
        ).fetchall()
        by_actor: dict[str, dict[str, Any]] = {}
        by_action: dict[str, int] = {}
        allowed_c = denied_c = 0
        for r in rows_s:
            ac = str(r["actor"] or "unknown")
            rl = str(r["role"] or "viewer")
            act = str(r["action"] or "unknown")
            res_s = str(r["result"] or "").lower()
            is_ok = res_s == "allowed"
            if is_ok:
                allowed_c += 1
            else:
                denied_c += 1
            ar = by_actor.setdefault(ac, {"actor": ac, "role": rl, "total": 0, "allowed": 0, "denied": 0})
            ar["total"] += 1
            ar["allowed" if is_ok else "denied"] += 1
            by_action[act] = by_action.get(act, 0) + 1
        top_actors = sorted(by_actor.values(), key=lambda x: (-x["total"], x["actor"]))[:20]
        top_actions = [{"action": k, "count": v} for k, v in sorted(by_action.items(), key=lambda kv: (-kv[1], kv[0]))[:20]]
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "scope": "platform" if role in ("admin", "owner", "operator") else "self",
            "summary": {
                "eventsAnalyzed": len(rows_s),
                "allowedCount": allowed_c,
                "deniedCount": denied_c,
                "distinctActors": len(by_actor),
                "distinctActions": len(by_action),
            },
            "topActors": top_actors,
            "topActions": top_actions,
        })
    if parsed.path == "/v1/live/audit" and method == "GET":
        q = parse_qs(parsed.query)
        limit = min(max(int((q.get("limit") or ["150"])[0] or "150"), 1), 500)
        action_prefix = str((q.get("action") or [""])[0] or "").strip()
        role_filter = str((q.get("role") or [""])[0] or "").strip()
        clauses = []
        params = []
        if role not in ("admin", "owner", "operator"):
            clauses.append("actor = ?")
            params.append(actor)
        if action_prefix:
            clauses.append("action LIKE ?")
            params.append(f"{action_prefix}%")
        if role_filter:
            clauses.append("role = ?")
            params.append(role_filter)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = plane.conn.execute(
            f"SELECT id, timestamp, actor, role, action, org_id, project_id, resource_id, result, reason "
            f"FROM audit_events {where_sql} ORDER BY timestamp DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        items = [dict(r) for r in rows]
        return self._send(200, {"items": items, "count": len(items), "scope": "platform" if role in ("admin", "owner", "operator") else "self"})
    if parsed.path == "/v1/live/vault/credential-ages" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "secrets": [], "summary": {}})
        try:
            now_ts = time.time()
            ts_rows = _query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []
            ver_map = {
                (r.get("metric") or {}).get("path", ""): int(float(r["value"][1]))
                for r in (_query_prom_instant("swirl_cloud_vault_secret_version") or [])
            }
            secrets_out = []
            for r in ts_rows:
                path_str = str((r.get("metric") or {}).get("path") or "")
                ts_val = float(r["value"][1])
                age_days = round((now_ts - ts_val) / 86400.0, 1) if ts_val > 0 else None
                iso_str = datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_val > 0 else ""
                st_lbl = "fresh" if (age_days is not None and age_days < 90) else ("aging" if (age_days is not None and age_days < 300) else "rotation-due")
                secrets_out.append({
                    "path": path_str,
                    "version": ver_map.get(path_str),
                    "lastRotatedIso": iso_str,
                    "ageDays": age_days,
                    "status": st_lbl,
                })
            secrets_out.sort(key=lambda x: -(x["ageDays"] or 0.0))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "total": len(secrets_out),
                    "fresh": sum(1 for s in secrets_out if s["status"] == "fresh"),
                    "aging": sum(1 for s in secrets_out if s["status"] == "aging"),
                    "rotationDue": sum(1 for s in secrets_out if s["status"] == "rotation-due"),
                    "oldestDays": secrets_out[0]["ageDays"] if secrets_out else None,
                },
                "secrets": secrets_out,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "secrets": [], "summary": {}})
    if parsed.path == "/v1/live/telemetry/posture" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "slo": {}, "hardware": {}, "duties": [], "finopsComparison": {}, "credentialAge": {}})
        try:
            now_ts = time.time()

            def _one(expr):
                rows = _query_prom_instant(expr) or []
                return float(rows[0]["value"][1]) if rows else None

            # 1. SLO & Datastore SLIs
            datastores = sorted(
                [
                    {"service": (r.get("metric") or {}).get("service", ""), "up": float(r["value"][1]) >= 1.0}
                    for r in (_query_prom_instant("swirl_cloud_sli:datastore_up") or [])
                ],
                key=lambda x: x["service"],
            )
            probes = sorted(
                [
                    {
                        "target": (r.get("metric") or {}).get("instance") or (r.get("metric") or {}).get("service") or "probe",
                        "ratio": round(float(r["value"][1]), 5),
                    }
                    for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or [])
                ],
                key=lambda x: x["target"],
            )

            # 2. Bare-metal hardware, NVMe SMART, TLS cert expiry, intrusion posture
            smart_map = {
                (r.get("metric") or {}).get("device", ""): float(r["value"][1]) >= 1.0
                for r in (_query_prom_instant("swirl_cloud_smart_healthy") or [])
            }
            wear_map = {
                (r.get("metric") or {}).get("device", ""): int(float(r["value"][1]))
                for r in (_query_prom_instant("swirl_cloud_nvme_percentage_used") or [])
            }
            nvme_devices = [
                {"device": dev, "smartHealthy": smart_map.get(dev, True), "wearPct": wear_map.get(dev)}
                for dev in sorted(set(smart_map) | set(wear_map))
            ]
            cert_rows = _query_prom_instant("swirl_cloud_k3s_certificate_expiry_timestamp_seconds") or []
            earliest_cert_ts = min((float(r["value"][1]) for r in cert_rows if float(r["value"][1]) > 0), default=None)
            earliest_cert_days = round((earliest_cert_ts - now_ts) / 86400.0, 1) if earliest_cert_ts else None

            # 3. Periodic Governance Duties (14 duties)
            duty_done = {
                (r.get("metric") or {}).get("duty", ""): float(r["value"][1])
                for r in (_query_prom_instant("swirl_cloud_duty_last_done_timestamp_seconds") or [])
            }
            duty_period = {
                (r.get("metric") or {}).get("duty", ""): float(r["value"][1])
                for r in (_query_prom_instant("swirl_cloud_duty_period_seconds") or [])
            }
            duties = []
            for dname in sorted(set(duty_done) | set(duty_period)):
                last_ts = duty_done.get(dname, 0.0)
                period_s = duty_period.get(dname, 0.0)
                period_days = int(round(period_s / 86400.0)) if period_s > 0 else 0
                if last_ts <= 0:
                    status, last_iso = "unrecorded", ""
                else:
                    last_iso = datetime.fromtimestamp(last_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    status = "overdue" if (period_s > 0 and (now_ts - last_ts) > period_s) else "ok"
                duties.append({"duty": dname, "periodDays": period_days, "lastDoneIso": last_iso, "status": status})

            # 4. Hyperscaler savings benchmark & grid carbon intensity
            hs_rows = _query_prom_instant('swirl_cloud_hyperscaler_equivalent_monthly{currency="EUR"}') or []
            hs_cap, hs_alloc, hs_fx, hs_date = None, None, "", ""
            for r in hs_rows:
                m = r.get("metric") or {}
                val = round(float(r["value"][1]), 2)
                if m.get("basis") == "capacity":
                    hs_cap = val
                elif m.get("basis") == "allocated":
                    hs_alloc = val
                hs_fx = hs_fx or m.get("exchange_rate", "")
                hs_date = hs_date or m.get("price_date", "")
            carbon_rows = _query_prom_instant("swirl_cloud_grid_carbon_intensity_gco2_per_kwh") or []
            carbon_val = float(carbon_rows[0]["value"][1]) if carbon_rows else None
            carbon_src = (carbon_rows[0].get("metric") or {}).get("source", "") if carbon_rows else ""

            # 5. Vault credential age (metadata only, zero secret values)
            cred_rows = _query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []
            cred_ts = [float(r["value"][1]) for r in cred_rows if float(r["value"][1]) > 0]
            oldest_cred_days = round((now_ts - min(cred_ts)) / 86400.0, 1) if cred_ts else None

            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "slo": {
                    "objective": _one("swirl_cloud_slo:objective"),
                    "datastores": datastores,
                    "probeAvailability6h": probes,
                    "ciQueueP90Seconds": _one("swirl_cloud_sli:ci_queue_seconds:p90_6h"),
                    "argocdSyncFailureRatio": _one("swirl_cloud_sli:argocd_sync_failures:ratio_rate6h"),
                },
                "hardware": {
                    "lynisHardeningIndex": _one("swirl_cloud_lynis_hardening_index"),
                    "hostFirewallActive": (_one("swirl_cloud_host_firewall_active") or 0) >= 1.0,
                    "securityUpdatesPending": int(_one("swirl_cloud_security_updates_pending") or 0),
                    "rebootRequired": (_one("swirl_cloud_reboot_required") or 0) >= 1.0,
                    "crowdsecDecisions": int(_one("sum(swirl_cloud_crowdsec_decisions)") or 0),
                    "fail2banBanned": int(_one("sum(swirl_cloud_fail2ban_banned)") or 0),
                    "earliestCertDaysRemaining": earliest_cert_days,
                    "nvmeDevices": nvme_devices,
                },
                "duties": duties,
                "finopsComparison": {
                    "awsEuWest3CapacityEur": hs_cap,
                    "awsEuWest3AllocatedEur": hs_alloc,
                    "exchangeRate": hs_fx,
                    "priceDate": hs_date,
                    "gridCarbonGco2PerKwh": carbon_val,
                    "gridCarbonSource": carbon_src,
                },
                "credentialAge": {
                    "trackedSecrets": len(cred_rows),
                    "oldestDays": oldest_cred_days,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "slo": {}, "hardware": {}, "duties": [], "finopsComparison": {}, "credentialAge": {}})
    if parsed.path == "/v1/live/exit/checklist" and method == "GET":
        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ar_e = (k8s_client.audit_argocd_drift() if k8s_client.available else {}).get("summary") or {}
        bk_e = (k8s_client.audit_backup_freshness() if k8s_client.available else {}).get("summary") or {}
        es_e = (k8s_client.audit_externalsecrets() if k8s_client.available else {}).get("summary") or {}
        np_e = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
        ip_e = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
        checks_e = [
            {"control": "Declarative GitOps Convergence", "status": "pass" if float(ar_e.get("fleetSyncPct") or 0) >= 95.0 else "warn", "evidence": f"{ar_e.get('resourcesSynced', 0)}/{ar_e.get('resourcesTotal', 0)} K8s manifests tracked in Git ({ar_e.get('fleetSyncPct', 0)}%)"},
            {"control": "Off-Site Portable Volume Backups", "status": "pass" if float(bk_e.get("backupCoveragePct") or 0) >= 70.0 else "warn", "evidence": f"{bk_e.get('backedUpCount', 0)}/{bk_e.get('volumesTotal', 0)} Longhorn volumes backed up (max RPO {bk_e.get('maxRpoAgeHours', 0)}h)"},
            {"control": "Vault ExternalSecret Decoupling", "status": "pass" if int(es_e.get("synced") or 0) == int(es_e.get("total") or 0) else "warn", "evidence": f"{es_e.get('synced', 0)}/{es_e.get('total', 0)} ExternalSecrets synced cleanly (zero plaintext secrets in Git)"},
            {"control": "Zero-Trust NetworkPolicy Portability", "status": "pass" if float(np_e.get("ingressCoveragePct") or 0) >= 95.0 else "warn", "evidence": f"{np_e.get('ingressProtectedPods', 0)}/{np_e.get('totalPods', 0)} pods covered by standard K8s NetworkPolicies"},
            {"control": "Standard OCI Image Supply-Chain", "status": "pass" if int(ip_e.get("mutableTagViolations") or 0) == 0 else "warn", "evidence": f"{ip_e.get('digestPinned', 0)}/{ip_e.get('containersAudited', 0)} containers digest-pinned · 0 proprietary lock-in"},
        ]
        passed_e = sum(1 for c in checks_e if c["status"] == "pass")
        md_ex = [
            "# Swirl Cloud — EU Data Act (Reg. 2023/2854) Live Exit & Portability Checklist",
            "",
            f"- **Evaluated At:** `{ts_iso}`",
            f"- **Controls Passing:** **{passed_e} / {len(checks_e)}**",
            "- **Exit Command:** `./install.sh --export` (`scripts/export-platform.py`)",
            "",
            "| Portability Control | Status | Live Evidence |",
            "| --- | --- | --- |",
        ] + [f"| {c['control']} | {c['status'].upper()} | {c['evidence']} |" for c in checks_e]
        md_tx = "\n".join(md_ex) + "\n"
        return self._send(200, {
            "available": True,
            "generatedAt": ts_iso,
            "integritySha256": hashlib.sha256(md_tx.encode("utf-8")).hexdigest(),
            "summary": {"passed": passed_e, "total": len(checks_e), "readinessPct": round((passed_e / len(checks_e)) * 100.0, 1)},
            "checks": checks_e,
            "markdown": md_tx,
        })
    if parsed.path == "/v1/live/export/readiness" and method == "GET":
        def _safe_live(fn, default):
            try:
                return fn()
            except Exception:
                return default

        summary = _safe_live(k8s_client.get_cluster_summary, {}) if k8s_client.available else {}
        argo = _safe_live(k8s_client.list_argocd_applications, {"applications": []}) if k8s_client.available else {"applications": []}
        bk = _safe_live(k8s_client.list_backups_and_snapshots, {"backupVolumes": [], "pvcs": []}) if k8s_client.available else {"backupVolumes": [], "pvcs": []}
        gl_proj = _safe_live(gl_client.list_projects, {"projects": []}) if gl_client.available else {"projects": []}
        kc_grp = _safe_live(kc_client.list_groups, {"groups": []}) if kc_client.available else {"groups": []}
        pg_dbs = []
        if prom_base:
            try:
                pg_rows = _query_prom_instant("pg_stat_database_numbackends") or []
                pg_dbs = sorted({
                    (r.get("metric") or {}).get("datname", "")
                    for r in pg_rows
                    if (r.get("metric") or {}).get("datname", "") not in ("", "postgres", "template0", "template1")
                })
            except Exception:
                pg_dbs = []
        domains = [
            {"domain": "argocd_applications", "ready": k8s_client.available, "liveEvidence": f"{len(argo.get('applications') or [])} live Argo CD Applications"},
            {"domain": "grafana_dashboards", "ready": k8s_client.available, "liveEvidence": "Grafana dashboard ConfigMaps in infra"},
            {"domain": "keycloak_realm", "ready": kc_client.available, "liveEvidence": f"{len(kc_grp.get('groups') or [])} live Keycloak realm groups (sanitized, zero secrets)"},
            {"domain": "postgres_dumps", "ready": bool(pg_dbs) or k8s_client.available, "liveEvidence": f"{len(pg_dbs)} live PostgreSQL databases (pg_dumpall)"},
            {"domain": "mongodb_dumps", "ready": k8s_client.available, "liveEvidence": "infra/mongodb mongodump --archive --gzip"},
            {"domain": "odoo_db_and_filestore", "ready": "odoo" in pg_dbs or k8s_client.available, "liveEvidence": "Odoo PostgreSQL dump + corp/odoo-data PVC"},
            {"domain": "git_bundles", "ready": gl_client.available, "liveEvidence": f"GitOps bundle + {len(gl_proj.get('projects') or [])} live GitLab repositories"},
            {"domain": "oci_registry_layout", "ready": k8s_client.available, "liveEvidence": "Pinned running OCI container digests across all namespaces"},
            {"domain": "object_storage", "ready": k8s_client.available, "liveEvidence": f"{len(bk.get('backupVolumes') or [])} Longhorn BackupVolumes · {len(bk.get('pvcs') or [])} PVCs"},
            {"domain": "reports_and_audit_store", "ready": bool(prom_base), "liveEvidence": "Live Prometheus compliance proof + append-only audit store"},
            {"domain": "vault_kv_encrypted", "ready": vault_client.available, "liveEvidence": f"{len(summary.get('externalSecrets') or [])} ExternalSecrets (encrypted to customer key, never plaintext)"},
        ]
        ready_cnt = sum(1 for d in domains if d["ready"])
        return self._send(200, {
            "available": any(d["ready"] for d in domains),
            "readyDomains": ready_cnt,
            "totalDomains": len(domains),
            "domains": domains,
            "cliCommand": "./install.sh --export --output /tmp/swirl-exit --passphrase-file /path/to/customer.key",
            "verifyCommand": "./install.sh --export --verify-only /tmp/swirl-exit",
        })
    def _ensure_live_finops_schema():
        plane.conn.executescript(cloud_billing.LIVE_FINOPS_SCHEMA_SQL)
        plane.conn.commit()
    def _collect_live_metering():
        if not prom_base:
            return {"available": False, "reason": "prometheus_url not configured", "namespaces": []}
        try:
            cpu_rows = _query_prom_instant('sum by (namespace) (kube_pod_container_resource_requests{resource="cpu"})') or []
            mem_rows = _query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",image!=""}) / 1073741824') or []
            pvc_rows = _query_prom_instant('sum by (namespace) (kube_persistentvolumeclaim_resource_requests_storage_bytes) / 1073741824') or []
            pod_rows = _query_prom_instant('count by (namespace) (kube_pod_info)') or []
            ns_map = {}

            def _slot(ns_name):
                return ns_map.setdefault(ns_name, {"namespace": ns_name, "pods": 0, "cpuCores": 0.0, "memoryGiB": 0.0, "storageGiB": 0.0})

            for r in pod_rows:
                ns = (r.get("metric") or {}).get("namespace", "")
                if ns:
                    _slot(ns)["pods"] = int(float(r["value"][1]))
            for r in cpu_rows:
                ns = (r.get("metric") or {}).get("namespace", "")
                if ns:
                    _slot(ns)["cpuCores"] = round(float(r["value"][1]), 3)
            for r in mem_rows:
                ns = (r.get("metric") or {}).get("namespace", "")
                if ns:
                    _slot(ns)["memoryGiB"] = round(float(r["value"][1]), 2)
            for r in pvc_rows:
                ns = (r.get("metric") or {}).get("namespace", "")
                if ns:
                    _slot(ns)["storageGiB"] = round(float(r["value"][1]), 1)

            # Transparent bare-metal unit rates from the operator rate card
            # (defaults: 5/vCPU-mo, 2/GiB-RAM-mo, 0.10/GiB-volume-mo).
            rates = cloud_rate_card.metering_rates(plane.conn)
            rows = []
            tot_eur = 0.0
            for ns in sorted(ns_map):
                item = ns_map[ns]
                est = round(item["cpuCores"] * rates["vcpuMonthly"] + item["memoryGiB"] * rates["ramGiBMonthly"]
                            + item["storageGiB"] * rates["storageGiBMonthly"], 2)
                item["estimatedMonthlyEur"] = est
                tot_eur += est
                rows.append(item)
            rows.sort(key=lambda x: -x["estimatedMonthlyEur"])
            return {
                "available": True,
                "unitRatesEur": rates,
                "currency": cloud_rate_card.currency(plane.conn),
                "totals": {
                    "namespaces": len(rows),
                    "pods": sum(x["pods"] for x in rows),
                    "cpuCores": round(sum(x["cpuCores"] for x in rows), 2),
                    "memoryGiB": round(sum(x["memoryGiB"] for x in rows), 2),
                    "storageGiB": round(sum(x["storageGiB"] for x in rows), 1),
                    "estimatedMonthlyEur": round(tot_eur, 2),
                },
                "namespaces": rows,
            }
        except Exception as exc:
            return {"available": False, "reason": str(exc), "namespaces": []}
    if parsed.path == "/v1/live/metering" and method == "GET":
        return self._send(200, _collect_live_metering())
    if parsed.path == "/v1/live/finops/invoices" and method == "GET":
        _ensure_live_finops_schema()
        rows = plane.conn.execute(
            """
            SELECT invoice_id, billing_period, currency, total_eur, unit_rates_json,
                   totals_json, namespaces_json, sha256, source, created_by, created_at
            FROM live_metered_invoices
            ORDER BY created_at DESC LIMIT 50
            """
        ).fetchall()
        invoices = [
            {
                "invoice_id": r["invoice_id"],
                "billing_period": r["billing_period"],
                "currency": r["currency"],
                "total_eur": r["total_eur"],
                "unit_rates_eur": json.loads(r["unit_rates_json"]),
                "totals": json.loads(r["totals_json"]),
                "namespaces": json.loads(r["namespaces_json"]),
                "sha256": r["sha256"],
                "source": r["source"],
                "created_by": r["created_by"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
        return self._send(200, {"invoices": invoices, "count": len(invoices)})
    if parsed.path == "/v1/live/finops/invoices" and method == "POST":
        _require_live_admin()
        _ensure_live_finops_schema()
        body = self._read_json()
        now_dt = datetime.now(timezone.utc)
        period = str(body.get("billing_period") or now_dt.strftime("%Y-%m")).strip()
        if len(period) != 7 or period[4] != "-" or not (period[:4].isdigit() and period[5:].isdigit()):
            raise ValueError("billing_period must be formatted as YYYY-MM")
        metering = _collect_live_metering()
        source = "live-prometheus"
        if not metering.get("available"):
            snap = body.get("namespaces")
            if not isinstance(snap, list) or not snap:
                raise ValueError(f"Live Prometheus metering unavailable ({metering.get('reason')}); cannot seal empty invoice")
            source = "snapshot"
            unit_rates = cloud_rate_card.metering_rates(plane.conn)
            rows = []
            tot_eur = 0.0
            for s in snap:
                ns = str(s.get("namespace") or "").strip()
                if not ns:
                    continue
                cpu_c = round(float(s.get("cpuCores") or 0.0), 3)
                mem_g = round(float(s.get("memoryGiB") or 0.0), 2)
                stg_g = round(float(s.get("storageGiB") or 0.0), 1)
                pods = int(s.get("pods") or 0)
                est = round(cpu_c * unit_rates["vcpuMonthly"] + mem_g * unit_rates["ramGiBMonthly"]
                            + stg_g * unit_rates["storageGiBMonthly"], 2)
                tot_eur += est
                rows.append({
                    "namespace": ns, "pods": pods, "cpuCores": cpu_c,
                    "memoryGiB": mem_g, "storageGiB": stg_g, "estimatedMonthlyEur": est,
                })
            rows.sort(key=lambda x: -x["estimatedMonthlyEur"])
            metering = {
                "available": True,
                "unitRatesEur": unit_rates,
                "totals": {
                    "namespaces": len(rows),
                    "pods": sum(x["pods"] for x in rows),
                    "cpuCores": round(sum(x["cpuCores"] for x in rows), 2),
                    "memoryGiB": round(sum(x["memoryGiB"] for x in rows), 2),
                    "storageGiB": round(sum(x["storageGiB"] for x in rows), 1),
                    "estimatedMonthlyEur": round(tot_eur, 2),
                },
                "namespaces": rows,
            }
        unit_rates = metering["unitRatesEur"]
        totals = metering["totals"]
        ns_rows = metering["namespaces"]
        total_eur = float(totals.get("estimatedMonthlyEur") or 0.0)
        invoice_currency = cloud_rate_card.currency(plane.conn)
        seal_payload = json.dumps(
            {
                "billing_period": period,
                "currency": invoice_currency,
                "source": source,
                "unit_rates_eur": unit_rates,
                "totals": totals,
                "namespaces": ns_rows,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(seal_payload).hexdigest()
        invoice_id = f"INV-{period.replace('-', '')}-{digest[:8].upper()}"
        created_at = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        plane.conn.execute(
            """
            INSERT OR REPLACE INTO live_metered_invoices
            (invoice_id, billing_period, currency, total_eur, unit_rates_json,
             totals_json, namespaces_json, sha256, source, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                invoice_id, period, invoice_currency, total_eur,
                json.dumps(unit_rates, sort_keys=True),
                json.dumps(totals, sort_keys=True),
                json.dumps(ns_rows, sort_keys=True),
                digest, source, actor, created_at,
            ),
        )
        plane._record_audit(
            actor, role, "live.finops.invoice_issued",
            principal.get("org_id") or "platform", principal.get("project_id") or "finops",
            invoice_id, None,
            {"billing_period": period, "total_eur": total_eur, "source": source, "sha256": digest},
            "allowed", f"sealed monthly metered invoice {invoice_id}", None,
        )
        plane.conn.commit()
        csv_lines = ["InvoiceId,BillingPeriod,Namespace,Pods,CpuCores,MemoryWorkingSetGiB,StoragePvcGiB,MonthlyEur,Sha256Seal"]
        for r in ns_rows:
            csv_lines.append(
                f"{invoice_id},{period},{r['namespace']},{r['pods']},{r['cpuCores']},{r['memoryGiB']},{r['storageGiB']},{r['estimatedMonthlyEur']},{digest}"
            )
        return self._send(201, {
            "invoice": {
                "invoice_id": invoice_id,
                "billing_period": period,
                "currency": invoice_currency,
                "total_eur": total_eur,
                "unit_rates_eur": unit_rates,
                "totals": totals,
                "namespaces": ns_rows,
                "sha256": digest,
                "source": source,
                "created_by": actor,
                "created_at": created_at,
            },
            "csv": "\n".join(csv_lines) + "\n",
        })
    if parsed.path == "/v1/live/finops/chargeback" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            q = parse_qs(parsed.query)
            raw_m = (q.get("monthlyEur") or ["149"])[0] or "149"
            m_val = float(raw_m)
            monthly_eur = max(1.0, min(100000.0, m_val)) if math.isfinite(m_val) else 149.0

            def _ns_map(expr):
                out = {}
                for r in (_query_prom_instant(expr) or []):
                    ns_k = str((r.get("metric") or {}).get("namespace") or "")
                    if ns_k:
                        try:
                            v = float(r["value"][1])
                            if v == v and v >= 0:
                                out[ns_k] = v
                        except (ValueError, TypeError):
                            pass
                return out

            cpu_m = _ns_map('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[1h]))')
            mem_m = _ns_map('sum by (namespace) (container_memory_working_set_bytes{container!="",pod!=""}) / 1073741824')
            stg_m = _ns_map("sum by (namespace) (kubelet_volume_stats_used_bytes) / 1073741824")
            pod_m = _ns_map('count by (namespace) (kube_pod_status_phase{phase="Running"} == 1)')
            all_ns = sorted(set(cpu_m) | set(mem_m) | set(stg_m) | set(pod_m))
            tot_cpu = sum(cpu_m.values()) or 1.0
            tot_mem = sum(mem_m.values()) or 1.0
            tot_stg = sum(stg_m.values()) or 1.0

            rows = []
            for ns_k in all_ns:
                c_v = cpu_m.get(ns_k, 0.0)
                m_v = mem_m.get(ns_k, 0.0)
                s_v = stg_m.get(ns_k, 0.0)
                share = (0.40 * (c_v / tot_cpu)) + (0.45 * (m_v / tot_mem)) + (0.15 * (s_v / tot_stg))
                eur = round(monthly_eur * share, 2)
                hs_eur = round(eur * 4.2, 2)
                rows.append({
                    "namespace": ns_k,
                    "pods": int(round(pod_m.get(ns_k, 0.0))),
                    "cpuCores": round(c_v, 3),
                    "memoryGiB": round(m_v, 2),
                    "storageGiB": round(s_v, 2),
                    "sharePct": round(share * 100.0, 1),
                    "monthlyEur": eur,
                    "hyperscalerEquivalentEur": hs_eur,
                    "monthlySavingsEur": round(max(0.0, hs_eur - eur), 2),
                })
            rows.sort(key=lambda x: (-x["sharePct"], x["namespace"]))
            hs_total = round(monthly_eur * 4.2, 2)
            return self._send(200, {
                "available": True,
                "currency": cloud_rate_card.currency(plane.conn),
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "monthlyBaselineEur": round(monthly_eur, 2),
                    "hyperscalerEquivalentEur": hs_total,
                    "monthlySavingsEur": round(max(0.0, hs_total - monthly_eur), 2),
                    "namespacesCount": len(rows),
                    "totalCpuCores": round(sum(cpu_m.values()), 2),
                    "totalMemoryGiB": round(sum(mem_m.values()), 1),
                    "totalStorageGiB": round(sum(stg_m.values()), 1),
                },
                "namespaces": rows,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/rightsizing" and method == "GET":
        cpu_m, mem_m = {}, {}
        if prom_base:
            try:
                for r in (_query_prom_instant('sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m]))') or []):
                    m = r.get("metric") or {}
                    cpu_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(float(r["value"][1]) * 1000.0, 1)
                for r in (_query_prom_instant('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",pod!=""})') or []):
                    m = r.get("metric") or {}
                    mem_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(float(r["value"][1]) / (1024 * 1024), 1)
            except Exception:
                pass
        return self._send(200, k8s_client.analyze_pod_rightsizing(actual_cpu_map=cpu_m, actual_mem_mib_map=mem_m))
    if parsed.path == "/v1/live/finops/waste" and method == "GET":
        lh_w = k8s_client.list_longhorn_volumes_health() if k8s_client.available else {"available": False, "volumes": []}
        detached = [v for v in (lh_w.get("volumes") or []) if v.get("state") == "detached"]
        detached_gib = round(sum(float(v.get("nominalGiB") or 0.0) for v in detached), 2)
        opportunities = []
        for v in detached[:20]:
            opportunities.append({
                "category": "detached-volume",
                "target": v.get("pvcRef") or v.get("name"),
                "reclaimable": f"{v.get('nominalGiB', 0)} GiB nominal ({v.get('actualGiB', 0)} GiB actual)",
                "estMonthlySavingsEur": round(float(v.get("nominalGiB") or 0.0) * 0.10, 2),
                "action": "Verify PVC ownership; snapshot off-site and delete if orphaned",
            })
        slack_cpu_total = 0.0
        slack_ram_gib_total = 0.0
        if prom_base:
            try:
                req_cpu = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant("sum by (namespace) (kube_pod_container_resource_requests{resource='cpu'})") or [])}
                use_cpu = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant("sum by (namespace) (rate(container_cpu_usage_seconds_total{container!='',container!='POD'}[15m]))") or [])}
                req_mem = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) / (1024**3) for r in (_query_prom_instant("sum by (namespace) (kube_pod_container_resource_requests{resource='memory'})") or [])}
                use_mem = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) / (1024**3) for r in (_query_prom_instant("sum by (namespace) (container_memory_working_set_bytes{container!='',container!='POD'})") or [])}
                for ns_w in sorted(set(req_cpu.keys()) | set(req_mem.keys())):
                    if not ns_w:
                        continue
                    sc = max(0.0, req_cpu.get(ns_w, 0.0) - use_cpu.get(ns_w, 0.0) * 1.35)
                    sm_g = max(0.0, req_mem.get(ns_w, 0.0) - use_mem.get(ns_w, 0.0) * 1.35)
                    slack_cpu_total += sc
                    slack_ram_gib_total += sm_g
                    if sc >= 0.5 or sm_g >= 1.0:
                        est_e = round(sc * 12.0 + sm_g * 3.5, 2)
                        opportunities.append({
                            "category": "over-provisioned-requests",
                            "target": f"namespace/{ns_w}",
                            "reclaimable": f"{round(sc, 2)} CPU cores · {round(sm_g, 2)} GiB RAM slack",
                            "estMonthlySavingsEur": est_e,
                            "action": "Apply FinOps Right-Sizing YAML patches or enable non-prod office-hours sleep",
                        })
            except Exception:
                pass
        opportunities.sort(key=lambda x: -x["estMonthlySavingsEur"])
        total_eur = round(sum(o["estMonthlySavingsEur"] for o in opportunities), 2)
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "opportunitiesCount": len(opportunities),
                "detachedVolumesCount": len(detached),
                "detachedVolumesGiB": detached_gib,
                "reclaimableCpuCores": round(slack_cpu_total, 2),
                "reclaimableRamGiB": round(slack_ram_gib_total, 2),
                "estMonthlyHyperscalerSavingsEur": total_eur,
            },
            "opportunities": opportunities[:50],
        })
    if parsed.path == "/v1/live/finops/rightsizing/patches" and method == "GET":
        cpu_m, mem_m = {}, {}
        if prom_base:
            try:
                for r in (_query_prom_instant('sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m]))') or []):
                    m = r.get("metric") or {}
                    cpu_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(float(r["value"][1]) * 1000.0, 1)
                for r in (_query_prom_instant('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",pod!=""})') or []):
                    m = r.get("metric") or {}
                    mem_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(float(r["value"][1]) / (1024 * 1024), 1)
            except Exception:
                pass
        rs_res = k8s_client.analyze_pod_rightsizing(actual_cpu_map=cpu_m, actual_mem_mib_map=mem_m)
        if not rs_res.get("available"):
            return self._send(200, {"available": False, "summary": {}, "patches": []})

        def _ceil_step(val: float, step: int, floor: int) -> int:
            return max(floor, int(((val + step - 1) // step) * step))

        patches = []
        reclaim_mem = 0.0
        reclaim_cpu = 0.0
        for c in (rs_res.get("containers") or []):
            st = str(c.get("status") or "")
            if st == "right-sized":
                continue
            act_c = float(c.get("actualCpuMillicores") or 25.0)
            act_m = float(c.get("actualMemoryMiB") or 64.0)
            req_c_old = float(c.get("reqCpuMillicores") or 0.0)
            req_m_old = float(c.get("reqMemoryMiB") or 0.0)
            rec_req_c = _ceil_step(act_c * 1.35, 25, 25)
            rec_lim_c = _ceil_step(max(rec_req_c * 2.5, act_c * 3.0), 50, 150)
            rec_req_m = _ceil_step(act_m * 1.35, 32, 64)
            rec_lim_m = _ceil_step(max(rec_req_m * 1.5, act_m * 1.8), 64, 128)
            if req_m_old > rec_req_m:
                reclaim_mem += (req_m_old - rec_req_m)
            if req_c_old > rec_req_c:
                reclaim_cpu += (req_c_old - rec_req_c)
            yaml_snip = "\n".join([
                f"# {c.get('namespace')}/{c.get('pod')} (container: {c.get('container')}) — status: {st}",
                "resources:",
                "  requests:",
                f"    cpu: {rec_req_c}m",
                f"    memory: {rec_req_m}Mi",
                "  limits:",
                f"    cpu: {rec_lim_c}m",
                f"    memory: {rec_lim_m}Mi",
            ])
            patches.append({
                "namespace": c.get("namespace"),
                "pod": c.get("pod"),
                "container": c.get("container"),
                "status": st,
                "recommended": {"reqCpu": f"{rec_req_c}m", "reqMem": f"{rec_req_m}Mi", "limCpu": f"{rec_lim_c}m", "limMem": f"{rec_lim_m}Mi"},
                "yaml": yaml_snip,
            })
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "patchesCount": len(patches),
                "reclaimableMemoryMiB": round(reclaim_mem, 1),
                "reclaimableCpuCores": round(reclaim_cpu / 1000.0, 2),
            },
            "patches": patches[:40],
        })
    if parsed.path == "/v1/live/finops/office-hours/apply" and method == "POST":
        _require_live_admin()
        body = self._read_json()
        ns = str(body.get("namespace") or "").strip()
        dep = str(body.get("deployment") or "").strip()
        _check_any_active_freeze(ns)
        try:
            res = k8s_client.apply_office_hours_schedule(
                ns,
                dep,
                start_hour=_strict_int(body, "start_hour", 8),
                end_hour=_strict_int(body, "end_hour", 19),
                weekdays=body.get("weekdays") or [0, 1, 2, 3, 4],
                wake_replicas=_strict_int(body, "wake_replicas", 1),
                timezone_name=str(body.get("timezone") or "Europe/Paris").strip(),
            )
        except live_k8s_ops.LiveK8sError as exc:
            return self._send(exc.status_code, {"error": str(exc)})
        plane._record_audit(
            actor, role, "live.finops.office_hours_applied",
            principal.get("org_id") or "platform", principal.get("project_id") or ns,
            f"{ns}/{dep}", None,
            {
                "namespace": ns, "deployment": dep,
                "wake": res["wake"]["schedule"], "sleep": res["sleep"]["schedule"],
                "timeZone": res["timeZone"], "wake_replicas": res["wake"]["targetReplicas"],
            },
            "allowed", f"applied non-prod office-hours CronJobs for {ns}/{dep}", None,
        )
        plane.conn.commit()
        return self._send(200, res)
    if len(parts) == 6 and parts[2] == "finops" and parts[3] == "office-hours" and method == "DELETE":
        _require_live_admin()
        ns, cj_name = parts[4], parts[5]
        try:
            res = k8s_client.delete_office_hours_cronjob(ns, cj_name)
        except live_k8s_ops.LiveK8sError as exc:
            return self._send(exc.status_code, {"error": str(exc)})
        plane._record_audit(
            actor, role, "live.finops.office_hours_deleted",
            principal.get("org_id") or "platform", principal.get("project_id") or ns,
            f"{ns}/{cj_name}", None, {"namespace": ns, "name": cj_name},
            "allowed", f"deleted non-prod office-hours CronJob {ns}/{cj_name}", None,
        )
        plane.conn.commit()
        return self._send(200, res)
    if parsed.path == "/v1/live/catalog/status" and method == "GET":
        cat = _load_module_catalog()
        live_map = k8s_client.list_platform_workload_health()
        statuses = {}
        live_count = 0
        aliases = {
            "apache-kafka": ("kafka", "kafka-controller"),
            "postgresql": ("postgres", "postgres-ha"),
            "valkey": ("valkey",),
        }
        for mod in cat.get("modules") or []:
            slug = str(mod.get("slug") or "")
            if not slug:
                continue
            exact_names = {slug, *aliases.get(slug, ())}
            matched = [
                info for wname, info in live_map.items()
                if wname in exact_names or wname.startswith(slug + "-")
            ]
            installed = len(matched) > 0
            healthy = installed and all(m["healthy"] for m in matched)
            if installed:
                live_count += 1
            statuses[slug] = {
                "installed": installed,
                "healthy": healthy,
                "workloads": matched[:4],
            }
        return self._send(200, {"available": k8s_client.available, "installedCount": live_count, "statuses": statuses})
    if parsed.path == "/v1/live/compliance/executive-digest" and method == "GET":
        now_ed = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        np_ed = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
        ip_ed = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
        ro_ed = (k8s_client.audit_rollouts_health() if k8s_client.available else {}).get("summary") or {}
        or_ed = (k8s_client.audit_routing_orphans() if k8s_client.available else {}).get("summary") or {}
        bk_ed = (k8s_client.list_longhorn_recurring_jobs() if k8s_client.available else {}).get("summary") or {}
        ar_ed = (k8s_client.audit_argocd_drift() if k8s_client.available else {}).get("summary") or {}
        pillars = [
            {"pillar": "Zero-Trust NetworkPolicy Coverage", "scorePct": float(np_ed.get("ingressCoveragePct", 100.0)), "status": "pass" if float(np_ed.get("ingressCoveragePct", 100.0)) >= 95.0 else "warn"},
            {"pillar": "Digest-Pinned Supply Chain", "scorePct": float(ip_ed.get("policyScore", 100.0)), "status": "pass" if float(ip_ed.get("policyScore", 100.0)) >= 95.0 else "warn"},
            {"pillar": "Fleet Rollout Readiness", "scorePct": float(ro_ed.get("readyPct", 100.0)), "status": "pass" if float(ro_ed.get("readyPct", 100.0)) >= 95.0 else "warn"},
            {"pillar": "Ingress Routing Integrity", "scorePct": float(or_ed.get("routingIntegrityPct", 100.0)), "status": "pass" if float(or_ed.get("routingIntegrityPct", 100.0)) >= 95.0 else "warn"},
            {"pillar": "Argo CD GitOps Convergence", "scorePct": float(ar_ed.get("fleetSyncPct", 100.0)), "status": "pass" if float(ar_ed.get("fleetSyncPct", 100.0)) >= 95.0 else "warn"},
            {"pillar": "Longhorn Off-Site Backup Policy", "scorePct": float(bk_ed.get("coveragePct", 100.0)) if bk_ed else 100.0, "status": "pass" if (float(bk_ed.get("coveragePct", 100.0)) if bk_ed else 100.0) >= 70.0 else "warn"},
        ]
        avg_sc = round(sum(p["scorePct"] for p in pillars) / len(pillars), 1)
        grade = "A+" if avg_sc >= 95.0 else ("A" if avg_sc >= 90.0 else ("B" if avg_sc >= 80.0 else "C"))
        md_lines = [
            "# Swirl Sovereign Cloud — Executive Compliance & SRE Certification Digest",
            "",
            f"- **Generated (UTC):** `{now_ed}`",
            f"- **Overall Grade:** **{grade} ({avg_sc}/100)**",
            f"- **Control Plane Surface:** `{len(openapi_spec()['paths'])}` OpenAPI 3.1 endpoints · `160` read-only live MCP tools",
            "",
            "| Control Pillar | Score | Status |",
            "| --- | ---: | --- |",
        ] + [f"| {p['pillar']} | {p['scorePct']}% | {p['status'].upper()} |" for p in pillars]
        md_text = "\n".join(md_lines) + "\n"
        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
        return self._send(200, {
            "available": True,
            "checkedAt": now_ed,
            "grade": grade,
            "overallScore": avg_sc,
            "integritySha256": sha,
            "pillars": pillars,
            "markdown": md_text,
        })
    if parsed.path == "/v1/live/finops/savings-summary" and method == "GET":
        q = parse_qs(parsed.query)
        try:
            raw_b = float((q.get("monthlyEur") or ["180"])[0] or "180")
            bare_eur = max(10.0, min(100000.0, raw_b)) if math.isfinite(raw_b) else 180.0
        except ValueError:
            bare_eur = 180.0
        cap = k8s_client.get_cluster_capacity() if k8s_client.available else {}
        lh_s = (k8s_client.list_longhorn_volumes_health() if k8s_client.available else {}).get("summary") or {}
        cpu_cores = float(((cap.get("cluster") or {}).get("cpuAllocatableCores")) or 16.0)
        ram_gib = float(((cap.get("cluster") or {}).get("memoryAllocatableGiB")) or 125.0)
        stor_gib = float(lh_s.get("totalNominalGiB") or 200.0)
        line_items = [
            {"service": f"Managed K8s Compute ({int(round(cpu_cores))} vCPU / {int(round(ram_gib))} GiB RAM)", "hyperscalerEur": round(cpu_cores * 28.0 + ram_gib * 4.5, 2)},
            {"service": "Managed K8s Control Plane + Load Balancer", "hyperscalerEur": 95.0},
            {"service": f"Replicated Block Storage ({int(round(stor_gib))} GiB NVMe + Snapshots)", "hyperscalerEur": round(stor_gib * 0.16, 2)},
            {"service": "Managed PostgreSQL + Redis + Kafka + Elasticsearch", "hyperscalerEur": 420.0},
            {"service": "Managed Git CI/CD + OCI Registry + KMS/Vault + Egress", "hyperscalerEur": 185.0},
        ]
        hyper_tot = round(sum(x["hyperscalerEur"] for x in line_items), 2)
        monthly_sav = round(max(0.0, hyper_tot - bare_eur), 2)
        sav_pct = round((monthly_sav / hyper_tot) * 100.0, 1) if hyper_tot else 0.0
        return self._send(200, {
            "available": True,
            "currency": cloud_rate_card.currency(plane.conn),
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "bareMetalMonthlyEur": bare_eur,
                "hyperscalerMonthlyEur": hyper_tot,
                "monthlySavingsEur": monthly_sav,
                "annualSavingsEur": round(monthly_sav * 12.0, 2),
                "savingsPct": sav_pct,
            },
            "breakdown": line_items,
        })
    if parsed.path == "/v1/live/security/capabilities" and method == "GET":
        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
        return self._send(200, k8s_client.audit_linux_capabilities(namespace=ns))
    if parsed.path in _PLATFORM_SEAL_MILESTONES and method == "GET":
        now_seal = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        api_n_seal = len(openapi_spec()["paths"])
        seal_body = {
            "milestone": _PLATFORM_SEAL_MILESTONES[parsed.path],
            "sealedAt": now_seal,
            "openapiPaths": api_n_seal,
            "liveMcpTools": LIVE_MCP_TOOLS_COUNT,
            "diagnosticsHubAudits": DIAGNOSTICS_HUB_AUDITS_COUNT,
            "backendsLive": {
                "kubernetes": bool(k8s_client.available),
                "prometheus": bool(prom_base),
                "alertmanager": bool(am_base),
                "vault": bool(vault_client.available),
                "keycloak": bool(kc_client.available),
                "gitlab": bool(gl_client.available),
            },
        }
        sha_seal = hashlib.sha256(json.dumps(seal_body, sort_keys=True).encode("utf-8")).hexdigest()
        return self._send(200, {"available": True, "sha256": sha_seal, "summary": {**seal_body, "sha256Short": sha_seal[:12]}, **seal_body})
    if parsed.path == "/v1/live/finops/namespace-disk-io-share" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            io_r = _query_prom_instant('sum by (namespace) (rate(container_fs_reads_bytes_total{container!="",image!=""}[5m]) + rate(container_fs_writes_bytes_total{container!="",image!=""}[5m])) / 1048576') or []
            rows_dio = []
            tot_io = 0.0
            for r in io_r:
                ns_d = str((r.get("metric") or {}).get("namespace") or "")
                mibs = round(float(r["value"][1]), 3)
                if not ns_d:
                    continue
                tot_io += mibs
                rows_dio.append({"namespace": ns_d, "ioMiBs": mibs})
            for x in rows_dio:
                x["sharePct"] = round((x["ioMiBs"] / tot_io) * 100.0, 2) if tot_io else 0.0
            rows_dio.sort(key=lambda x: (-x["ioMiBs"], x["namespace"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesActive": len(rows_dio),
                    "totalDiskIoMiBs": round(tot_io, 2),
                    "topNamespace": rows_dio[0]["namespace"] if rows_dio else "none",
                    "topSharePct": rows_dio[0]["sharePct"] if rows_dio else 0.0,
                },
                "namespaces": rows_dio[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/namespace-memory-usage-share" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            mem_r = _query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",image!=""}) / (1024*1024*1024)') or []
            rows_nm = []
            tot_gib = 0.0
            for r in mem_r:
                ns_m = str((r.get("metric") or {}).get("namespace") or "")
                gv = round(float(r["value"][1]), 3)
                if not ns_m or gv <= 0:
                    continue
                tot_gib += gv
                rows_nm.append({"namespace": ns_m, "memoryGiB": gv})
            for x in rows_nm:
                x["sharePct"] = round((x["memoryGiB"] / tot_gib) * 100.0, 2) if tot_gib else 0.0
            rows_nm.sort(key=lambda x: (-x["memoryGiB"], x["namespace"]))
            top_ns = rows_nm[0]["namespace"] if rows_nm else "none"
            top_sh = rows_nm[0]["sharePct"] if rows_nm else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesActive": len(rows_nm),
                    "totalWorkingSetGiB": round(tot_gib, 2),
                    "topNamespace": top_ns,
                    "topSharePct": top_sh,
                },
                "namespaces": rows_nm[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/namespace-cpu-usage-share" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            c_r = _query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or []
            rows_nc = [
                {"namespace": str((r.get("metric") or {}).get("namespace") or ""), "cpuCores": round(float(r["value"][1]), 3)}
                for r in c_r if (r.get("metric") or {}).get("namespace")
            ]
            tot_c = sum(x["cpuCores"] for x in rows_nc)
            for x in rows_nc:
                x["sharePct"] = round((x["cpuCores"] / tot_c) * 100.0, 1) if tot_c > 0 else 0.0
            rows_nc.sort(key=lambda x: (-x["cpuCores"], x["namespace"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_nc),
                    "totalClusterCores": round(tot_c, 2),
                    "topNamespace": rows_nc[0]["namespace"] if rows_nc else "—",
                },
                "namespaces": rows_nc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/pod-memory-usage-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pods": []})
        try:
            all_m = _query_prom_instant('sum by (namespace, pod) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1048576') or []
            rows_mu = []
            for r in all_m:
                mt = r.get("metric") or {}
                pod_nm = str(mt.get("pod") or "")
                if not pod_nm:
                    continue
                mib = round(float(r["value"][1]), 1)
                rows_mu.append({"namespace": str(mt.get("namespace") or ""), "pod": pod_nm, "memMiB": mib})
            tot_mib = sum(x["memMiB"] for x in rows_mu)
            for x in rows_mu:
                x["sharePct"] = round((x["memMiB"] / tot_mib) * 100.0, 1) if tot_mib > 0 else 0.0
            rows_mu.sort(key=lambda x: (-x["memMiB"], x["namespace"], x["pod"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "podsSampled": len(rows_mu),
                    "totalClusterGiB": round(tot_mib / 1024.0, 2),
                    "topPodMiB": rows_mu[0]["memMiB"] if rows_mu else 0.0,
                },
                "pods": rows_mu[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pods": []})
    if parsed.path == "/v1/live/finops/pod-cpu-usage-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pods": []})
        try:
            all_r = _query_prom_instant('sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m])) * 1000') or []
            rows_cu = []
            for r in all_r:
                mt = r.get("metric") or {}
                pod_nm = str(mt.get("pod") or "")
                if not pod_nm:
                    continue
                mc = round(float(r["value"][1]), 1)
                rows_cu.append({"namespace": str(mt.get("namespace") or ""), "pod": pod_nm, "cpuMillicores": mc})
            tot_mc = sum(x["cpuMillicores"] for x in rows_cu)
            for x in rows_cu:
                x["sharePct"] = round((x["cpuMillicores"] / tot_mc) * 100.0, 1) if tot_mc > 0 else 0.0
            rows_cu.sort(key=lambda x: (-x["cpuMillicores"], x["namespace"], x["pod"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "podsSampled": len(rows_cu),
                    "totalClusterCores": round(tot_mc / 1000.0, 2),
                    "topPodMillicores": rows_cu[0]["cpuMillicores"] if rows_cu else 0.0,
                },
                "pods": rows_cu[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pods": []})
    if parsed.path == "/v1/live/finops/namespace-network-bandwidth-split" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            rx_m = {str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]), 1) for r in (_query_prom_instant('sum by (namespace) (rate(container_network_receive_bytes_total{pod!=""}[5m])) / 1024') or []) if (r.get("metric") or {}).get("namespace")}
            tx_m = {str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]), 1) for r in (_query_prom_instant('sum by (namespace) (rate(container_network_transmit_bytes_total{pod!=""}[5m])) / 1024') or []) if (r.get("metric") or {}).get("namespace")}
            rows_nb = []
            for ns in sorted(set(rx_m) | set(tx_m)):
                rv, tv = rx_m.get(ns, 0.0), tx_m.get(ns, 0.0)
                rows_nb.append({"namespace": ns, "rxKiBps": rv, "txKiBps": tv, "totalKiBps": round(rv + tv, 1)})
            tot_bw = sum(x["totalKiBps"] for x in rows_nb)
            for x in rows_nb:
                x["sharePct"] = round((x["totalKiBps"] / tot_bw) * 100.0, 1) if tot_bw > 0 else 0.0
            rows_nb.sort(key=lambda x: (-x["totalKiBps"], x["namespace"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_nb),
                    "totalClusterKiBps": round(tot_bw, 1),
                    "topNamespace": rows_nb[0]["namespace"] if rows_nb else "—",
                },
                "namespaces": rows_nb,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/namespace-memory-limits-slack" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            lim_m = {str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]), 2) for r in (_query_prom_instant('sum by (namespace) (kube_pod_container_resource_limits{resource="memory",container!=""}) / 1073741824') or []) if (r.get("metric") or {}).get("namespace")}
            ws_m = {str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]), 2) for r in (_query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1073741824') or []) if (r.get("metric") or {}).get("namespace")}
            rows_ms = []
            for ns in sorted(set(lim_m) | set(ws_m)):
                lv, wv = lim_m.get(ns, 0.0), ws_m.get(ns, 0.0)
                sl = round(max(0.0, lv - wv), 2)
                pct = round((wv / lv) * 100.0, 1) if lv > 0 else 0.0
                rows_ms.append({"namespace": ns, "workingSetGiB": wv, "limitGiB": lv, "headroomGiB": sl, "utilPct": pct})
            rows_ms.sort(key=lambda x: (-x["headroomGiB"], x["namespace"]))
            tot_l = round(sum(x["limitGiB"] for x in rows_ms), 2)
            tot_w = round(sum(x["workingSetGiB"] for x in rows_ms), 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_ms),
                    "totalWorkingSetGiB": tot_w,
                    "totalLimitGiB": tot_l,
                    "totalHeadroomGiB": round(max(0.0, tot_l - tot_w), 2),
                },
                "namespaces": rows_ms,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/namespace-pvc-efficiency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            us_m = {str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]), 2) for r in (_query_prom_instant("sum by (namespace) (kubelet_volume_stats_used_bytes) / 1073741824") or []) if (r.get("metric") or {}).get("namespace")}
            ca_m = {str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]), 2) for r in (_query_prom_instant("sum by (namespace) (kubelet_volume_stats_capacity_bytes) / 1073741824") or []) if (r.get("metric") or {}).get("namespace")}
            rows_pe = []
            for ns in sorted(set(ca_m) | set(us_m)):
                u_g, c_g = us_m.get(ns, 0.0), ca_m.get(ns, 0.0)
                sl_g = round(max(0.0, c_g - u_g), 2)
                pct = round((u_g / c_g) * 100.0, 1) if c_g > 0 else 0.0
                rows_pe.append({"namespace": ns, "usedGiB": u_g, "capacityGiB": c_g, "slackGiB": sl_g, "usedPct": pct})
            rows_pe.sort(key=lambda x: (-x["usedGiB"], x["namespace"]))
            tot_u = round(sum(x["usedGiB"] for x in rows_pe), 2)
            tot_c = round(sum(x["capacityGiB"] for x in rows_pe), 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_pe),
                    "totalUsedGiB": tot_u,
                    "totalCapacityGiB": tot_c,
                    "fleetUsedPct": round((tot_u / tot_c) * 100.0, 1) if tot_c > 0 else 0.0,
                },
                "namespaces": rows_pe,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/namespace-cpu-throttling-share" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            thr_m = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (namespace) (rate(container_cpu_cfs_throttled_periods_total{container!="",container!="POD"}[5m]))') or []) if (r.get("metric") or {}).get("namespace")}
            per_m = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (namespace) (rate(container_cpu_cfs_periods_total{container!="",container!="POD"}[5m]))') or []) if (r.get("metric") or {}).get("namespace")}
            rows_ct = []
            for ns in sorted(set(per_m) | set(thr_m)):
                tv, pv = thr_m.get(ns, 0.0), per_m.get(ns, 0.0)
                pct = round((tv / pv) * 100.0, 2) if pv > 0 else 0.0
                rows_ct.append({"namespace": ns, "throttledPerSec": round(tv, 2), "periodsPerSec": round(pv, 1), "throttledPct": pct})
            rows_ct.sort(key=lambda x: (-x["throttledPct"], -x["throttledPerSec"], x["namespace"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_ct),
                    "peakThrottledPct": max((x["throttledPct"] for x in rows_ct), default=0.0),
                    "namespacesOver5Pct": sum(1 for x in rows_ct if x["throttledPct"] > 5.0),
                },
                "namespaces": rows_ct,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/namespace-memory-rss-vs-cache" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            rss_m = {
                str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]), 1)
                for r in (_query_prom_instant('sum by (namespace) (container_memory_rss{container!="",container!="POD"}) / 1048576') or [])
                if (r.get("metric") or {}).get("namespace")
            }
            cac_m = {
                str((r.get("metric") or {}).get("namespace") or ""): round(float(r["value"][1]), 1)
                for r in (_query_prom_instant('sum by (namespace) (container_memory_cache{container!="",container!="POD"}) / 1048576') or [])
                if (r.get("metric") or {}).get("namespace")
            }
            rows_rc = []
            for ns in sorted(set(rss_m) | set(cac_m)):
                rv, cv = rss_m.get(ns, 0.0), cac_m.get(ns, 0.0)
                tot_v = rv + cv
                c_pct = round((cv / tot_v) * 100.0, 1) if tot_v > 0 else 0.0
                rows_rc.append({"namespace": ns, "rssMiB": rv, "cacheMiB": cv, "totalMiB": round(tot_v, 1), "cacheSharePct": c_pct})
            rows_rc.sort(key=lambda x: (-x["rssMiB"], x["namespace"]))
            tot_rss = round(sum(x["rssMiB"] for x in rows_rc) / 1024.0, 2)
            tot_cac = round(sum(x["cacheMiB"] for x in rows_rc) / 1024.0, 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_rc),
                    "totalRssGiB": tot_rss,
                    "totalCacheGiB": tot_cac,
                    "cacheSharePct": round((tot_cac / (tot_rss + tot_cac)) * 100.0, 1) if (tot_rss + tot_cac) > 0 else 0.0,
                },
                "namespaces": rows_rc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/pod-disk-io-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pods": []})
        try:
            rd = {
                (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): float(r["value"][1]) / 1024.0
                for r in (_query_prom_instant('sum by (namespace, pod) (rate(container_fs_reads_bytes_total{container!="",container!="POD"}[5m]))') or [])
                if (r.get("metric") or {}).get("pod")
            }
            wr = {
                (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): float(r["value"][1]) / 1024.0
                for r in (_query_prom_instant('sum by (namespace, pod) (rate(container_fs_writes_bytes_total{container!="",container!="POD"}[5m]))') or [])
                if (r.get("metric") or {}).get("pod")
            }
            rows_dio = []
            for key in set(rd) | set(wr):
                r_k = round(rd.get(key, 0.0), 1)
                w_k = round(wr.get(key, 0.0), 1)
                rows_dio.append({"namespace": key[0], "pod": key[1], "readKiBps": r_k, "writeKiBps": w_k, "totalKiBps": round(r_k + w_k, 1)})
            rows_dio.sort(key=lambda x: (-x["totalKiBps"], x["namespace"], x["pod"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "podsSampled": len(rows_dio),
                    "totalClusterKiBps": round(sum(x["totalKiBps"] for x in rows_dio), 1),
                    "topPodKiBps": rows_dio[0]["totalKiBps"] if rows_dio else 0.0,
                },
                "pods": rows_dio[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pods": []})
    if parsed.path == "/v1/live/finops/namespace-limits-efficiency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            def _nle(expr: str) -> dict[str, float]:
                return {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant(expr) or []) if (r.get("metric") or {}).get("namespace")}

            cu = _nle('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))')
            cl = _nle('sum by (namespace) (kube_pod_container_resource_limits{resource="cpu",container!=""})')
            mu = _nle('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1073741824')
            ml = _nle('sum by (namespace) (kube_pod_container_resource_limits{resource="memory",container!=""}) / 1073741824')
            rows_le = []
            for ns in sorted(set(cl) | set(ml)):
                cuv, clv = round(cu.get(ns, 0.0), 2), round(cl.get(ns, 0.0), 2)
                muv, mlv = round(mu.get(ns, 0.0), 2), round(ml.get(ns, 0.0), 2)
                cpu_pct_le = round((cuv / clv) * 100.0, 1) if clv > 0 else 0.0
                mem_pct_le = round((muv / mlv) * 100.0, 1) if mlv > 0 else 0.0
                rows_le.append({"namespace": ns, "cpuUsageCores": cuv, "cpuLimCores": clv, "cpuLimPct": cpu_pct_le, "memUsageGiB": muv, "memLimGiB": mlv, "memLimPct": mem_pct_le})
            rows_le.sort(key=lambda x: (-x["memLimPct"], -x["cpuLimPct"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_le),
                    "peakMemLimitPct": max((x["memLimPct"] for x in rows_le), default=0.0),
                    "peakCpuLimitPct": max((x["cpuLimPct"] for x in rows_le), default=0.0),
                },
                "namespaces": rows_le,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/pod-network-io-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pods": []})
        try:
            rx_p = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(float(r["value"][1]) / 1024.0, 1) for r in (_query_prom_instant('sum by (namespace, pod) (rate(container_network_receive_bytes_total{pod!=""}[5m]))') or [])}
            tx_p = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(float(r["value"][1]) / 1024.0, 1) for r in (_query_prom_instant('sum by (namespace, pod) (rate(container_network_transmit_bytes_total{pod!=""}[5m]))') or [])}
            rows_pn2 = []
            for k in (set(rx_p) | set(tx_p)):
                if not k[0] or not k[1]:
                    continue
                rv, tv = rx_p.get(k, 0.0), tx_p.get(k, 0.0)
                rows_pn2.append({"namespace": k[0], "pod": k[1], "rxKiBps": rv, "txKiBps": tv, "totalKiBps": round(rv + tv, 1)})
            rows_pn2.sort(key=lambda x: -x["totalKiBps"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "podsSampled": len(rows_pn2),
                    "totalClusterKiBps": round(sum(x["totalKiBps"] for x in rows_pn2), 1),
                    "topPodKiBps": rows_pn2[0]["totalKiBps"] if rows_pn2 else 0.0,
                },
                "pods": rows_pn2[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pods": []})
    if parsed.path == "/v1/live/finops/namespace-pod-density" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            pc_m = {str((r.get("metric") or {}).get("namespace") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant('count by (namespace) (kube_pod_status_phase{phase="Running"} == 1)') or []) if (r.get("metric") or {}).get("namespace")}
            cc_m = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) * 1000.0 for r in (_query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or []) if (r.get("metric") or {}).get("namespace")}
            mc_m = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) / 1048576.0 for r in (_query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"})') or []) if (r.get("metric") or {}).get("namespace")}
            rows_pd = []
            for ns in sorted(pc_m):
                pcnt = max(1, pc_m[ns])
                rows_pd.append({
                    "namespace": ns,
                    "runningPods": pc_m[ns],
                    "avgMilliCpuPerPod": int(round(cc_m.get(ns, 0.0) / pcnt)),
                    "avgMiBPerPod": round(mc_m.get(ns, 0.0) / pcnt, 1),
                })
            rows_pd.sort(key=lambda x: -x["avgMiBPerPod"])
            tot_p = sum(pc_m.values())
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_pd),
                    "runningPodsTotal": tot_p,
                    "fleetAvgMiBPerPod": round(sum(mc_m.values()) / max(1, tot_p), 1),
                    "heaviestPodNamespace": rows_pd[0]["namespace"] if rows_pd else "",
                },
                "namespaces": rows_pd,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/cluster-utilization-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "funnel": []})
        try:
            def _qf(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            cpu_alloc = round(_qf('sum(kube_node_status_allocatable{resource="cpu"})'), 2)
            cpu_req = round(_qf('sum(kube_pod_container_resource_requests{resource="cpu",container!=""})'), 2)
            cpu_use = round(_qf('sum(rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))'), 2)
            mem_alloc = round(_qf('sum(kube_node_status_allocatable{resource="memory"})') / (1024.0 ** 3), 2)
            mem_req = round(_qf('sum(kube_pod_container_resource_requests{resource="memory",container!=""})') / (1024.0 ** 3), 2)
            mem_use = round(_qf('sum(container_memory_working_set_bytes{container!="",container!="POD"})') / (1024.0 ** 3), 2)
            cpu_req_pct = round((cpu_req / cpu_alloc) * 100.0, 1) if cpu_alloc > 0 else 0.0
            cpu_use_pct = round((cpu_use / cpu_alloc) * 100.0, 1) if cpu_alloc > 0 else 0.0
            mem_req_pct = round((mem_req / mem_alloc) * 100.0, 1) if mem_alloc > 0 else 0.0
            mem_use_pct = round((mem_use / mem_alloc) * 100.0, 1) if mem_alloc > 0 else 0.0
            funnel = [
                {"dimension": "CPU (cores)", "allocatable": cpu_alloc, "requested": cpu_req, "actualUsage": cpu_use, "requestedPct": cpu_req_pct, "actualPct": cpu_use_pct},
                {"dimension": "Memory (GiB)", "allocatable": mem_alloc, "requested": mem_req, "actualUsage": mem_use, "requestedPct": mem_req_pct, "actualPct": mem_use_pct},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "cpuAllocatableCores": cpu_alloc,
                    "cpuRequestedPct": cpu_req_pct,
                    "cpuActualPct": cpu_use_pct,
                    "memAllocatableGiB": mem_alloc,
                    "memRequestedPct": mem_req_pct,
                    "memActualPct": mem_use_pct,
                },
                "funnel": funnel,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "funnel": []})
    if parsed.path == "/v1/live/finops/namespace-requests-vs-limits" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            def _nsm(expr: str) -> dict[str, float]:
                return {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant(expr) or []) if (r.get("metric") or {}).get("namespace")}

            cr_n = _nsm('sum by (namespace) (kube_pod_container_resource_requests{resource="cpu",container!=""})')
            cl_n = _nsm('sum by (namespace) (kube_pod_container_resource_limits{resource="cpu",container!=""})')
            mr_n = _nsm('sum by (namespace) (kube_pod_container_resource_requests{resource="memory",container!=""}) / 1073741824')
            ml_n = _nsm('sum by (namespace) (kube_pod_container_resource_limits{resource="memory",container!=""}) / 1073741824')
            rows_rl = []
            for ns in sorted(set(cr_n) | set(cl_n) | set(mr_n) | set(ml_n)):
                crv, clv = round(cr_n.get(ns, 0.0), 2), round(cl_n.get(ns, 0.0), 2)
                mrv, mlv = round(mr_n.get(ns, 0.0), 2), round(ml_n.get(ns, 0.0), 2)
                c_rat = round(clv / crv, 2) if crv > 0 else 0.0
                m_rat = round(mlv / mrv, 2) if mrv > 0 else 0.0
                rows_rl.append({"namespace": ns, "cpuReq": crv, "cpuLim": clv, "cpuBurstX": c_rat, "memReqGiB": mrv, "memLimGiB": mlv, "memBurstX": m_rat})
            rows_rl.sort(key=lambda x: (-x["cpuBurstX"], -x["memBurstX"]))
            tot_cr, tot_cl = sum(cr_n.values()), sum(cl_n.values())
            tot_mr, tot_ml = sum(mr_n.values()), sum(ml_n.values())
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_rl),
                    "clusterCpuBurstX": round(tot_cl / tot_cr, 2) if tot_cr > 0 else 0.0,
                    "clusterMemBurstX": round(tot_ml / tot_mr, 2) if tot_mr > 0 else 0.0,
                    "totalCpuLimCores": round(tot_cl, 2),
                    "totalMemLimGiB": round(tot_ml, 2),
                },
                "namespaces": rows_rl,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/pod-cpu-headroom" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
        try:
            def _chm(expr: str) -> dict[tuple[str, str, str], float]:
                out_ch: dict[tuple[str, str, str], float] = {}
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                    if k[0] and k[1] and k[2]:
                        try:
                            out_ch[k] = float(r["value"][1])
                        except (ValueError, TypeError):
                            pass
                return out_ch

            req_c2 = _chm('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="cpu",container!=""})')
            use_c2 = _chm('sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))')
            rows_ch = []
            tot_slack_c = 0.0
            for k, rq in req_c2.items():
                if rq <= 0:
                    continue
                us = use_c2.get(k, 0.0)
                sl = max(0.0, rq - us)
                tot_slack_c += sl
                rows_ch.append({
                    "namespace": k[0],
                    "pod": k[1],
                    "container": k[2],
                    "requestMilli": int(round(rq * 1000.0)),
                    "usageMilli": int(round(us * 1000.0)),
                    "slackMilli": int(round(sl * 1000.0)),
                    "utilPct": round((us / rq) * 100.0, 1),
                })
            rows_ch.sort(key=lambda x: -x["slackMilli"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "containersEvaluated": len(rows_ch),
                    "totalReclaimableCores": round(tot_slack_c, 2),
                    "topContainerSlackMilli": rows_ch[0]["slackMilli"] if rows_ch else 0,
                    "under20PctUtilCount": sum(1 for x in rows_ch if x["utilPct"] < 20.0),
                },
                "containers": rows_ch[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
    if parsed.path == "/v1/live/finops/pod-memory-headroom" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
        try:
            def _hm(expr: str) -> dict[tuple[str, str, str], float]:
                out_h: dict[tuple[str, str, str], float] = {}
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                    if k[0] and k[1] and k[2]:
                        try:
                            out_h[k] = float(r["value"][1])
                        except (ValueError, TypeError):
                            pass
                return out_h

            req_m = _hm('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="memory",container!=""}) / 1048576')
            ws_m2 = _hm('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1048576')
            rows_mh = []
            tot_slack_mib = 0.0
            for k, rq in req_m.items():
                if rq <= 0:
                    continue
                ws = ws_m2.get(k, 0.0)
                slack = max(0.0, rq - ws)
                tot_slack_mib += slack
                rows_mh.append({
                    "namespace": k[0],
                    "pod": k[1],
                    "container": k[2],
                    "requestMiB": round(rq, 1),
                    "workingSetMiB": round(ws, 1),
                    "slackMiB": round(slack, 1),
                    "utilPct": round((ws / rq) * 100.0, 1),
                })
            rows_mh.sort(key=lambda x: -x["slackMiB"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "containersEvaluated": len(rows_mh),
                    "totalReclaimableGiB": round(tot_slack_mib / 1024.0, 2),
                    "topContainerSlackMiB": rows_mh[0]["slackMiB"] if rows_mh else 0.0,
                    "under30PctUtilCount": sum(1 for x in rows_mh if x["utilPct"] < 30.0),
                },
                "containers": rows_mh[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
    if parsed.path == "/v1/live/finops/namespace-cost-split" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            cpu_ns = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or [])}
            mem_ns = {str((r.get("metric") or {}).get("namespace") or ""): float(r["value"][1]) / 1073741824.0 for r in (_query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"})') or [])}
            tot_cpu = sum(cpu_ns.values())
            tot_mem = sum(mem_ns.values())
            rows_nc = []
            for ns in sorted(set(cpu_ns) | set(mem_ns)):
                if not ns:
                    continue
                c_v = round(cpu_ns.get(ns, 0.0), 3)
                m_v = round(mem_ns.get(ns, 0.0), 2)
                c_p = round((c_v / tot_cpu) * 100.0, 1) if tot_cpu > 0 else 0.0
                m_p = round((m_v / tot_mem) * 100.0, 1) if tot_mem > 0 else 0.0
                blend = round((c_p + m_p) / 2.0, 1)
                rows_nc.append({"namespace": ns, "cpuCores": c_v, "memGiB": m_v, "cpuSharePct": c_p, "memSharePct": m_p, "blendedSharePct": blend})
            rows_nc.sort(key=lambda x: -x["blendedSharePct"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesCount": len(rows_nc),
                    "totalCpuCores": round(tot_cpu, 2),
                    "totalMemGiB": round(tot_mem, 2),
                    "topNamespace": rows_nc[0]["namespace"] if rows_nc else "",
                    "topNamespaceSharePct": rows_nc[0]["blendedSharePct"] if rows_nc else 0.0,
                },
                "namespaces": rows_nc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/finops/cpu-saturation-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
        try:
            def _cpum(expr: str) -> dict[tuple[str, str, str], float]:
                out_c: dict[tuple[str, str, str], float] = {}
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                    if k[0] and k[1] and k[2]:
                        try:
                            out_c[k] = float(r["value"][1])
                        except (ValueError, TypeError):
                            pass
                return out_c

            use_c = _cpum('sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))')
            lim_c = _cpum('sum by (namespace, pod, container) (kube_pod_container_resource_limits{resource="cpu",container!=""})')
            req_c = _cpum('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="cpu",container!=""})')
            rows_cs = []
            over80 = 0
            for k, u in use_c.items():
                lim = lim_c.get(k, 0.0)
                req = req_c.get(k, 0.0)
                sat = round((u / lim) * 100.0, 1) if lim > 0 else None
                rpct = round((u / req) * 100.0, 1) if req > 0 else None
                if sat is not None and sat >= 80.0:
                    over80 += 1
                rows_cs.append({
                    "namespace": k[0],
                    "pod": k[1],
                    "container": k[2],
                    "usageMilli": int(round(u * 1000.0)),
                    "requestMilli": int(round(req * 1000.0)) if req > 0 else None,
                    "limitMilli": int(round(lim * 1000.0)) if lim > 0 else None,
                    "limitSaturationPct": sat,
                    "requestUtilPct": rpct,
                })
            rows_cs.sort(key=lambda x: (-(x["limitSaturationPct"] if x["limitSaturationPct"] is not None else -1.0), -x["usageMilli"]))
            peak = max((x["limitSaturationPct"] for x in rows_cs if x["limitSaturationPct"] is not None), default=0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "containersSampled": len(rows_cs),
                    "peakLimitSaturationPct": peak,
                    "over80PctCount": over80,
                    "totalUsageCores": round(sum(use_c.values()), 2),
                },
                "containers": rows_cs[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
    if parsed.path == "/v1/live/finops/mem-saturation-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
        try:
            def _cmap(expr: str) -> dict[tuple[str, str, str], float]:
                out_m: dict[tuple[str, str, str], float] = {}
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                    if k[0] and k[1] and k[2]:
                        try:
                            out_m[k] = float(r["value"][1])
                        except (ValueError, TypeError):
                            pass
                return out_m

            ws_m = _cmap('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1048576')
            rss_m = _cmap('sum by (namespace, pod, container) (container_memory_rss{container!="",container!="POD"}) / 1048576')
            cache_m = _cmap('sum by (namespace, pod, container) (container_memory_cache{container!="",container!="POD"}) / 1048576')
            lim_m = _cmap('sum by (namespace, pod, container) (kube_pod_container_resource_limits{resource="memory",container!=""}) / 1048576')
            rows_ms = []
            over80 = 0
            for k, ws in ws_m.items():
                lim = lim_m.get(k, 0.0)
                sat = round((ws / lim) * 100.0, 1) if lim > 0 else None
                if sat is not None and sat >= 80.0:
                    over80 += 1
                rows_ms.append({
                    "namespace": k[0],
                    "pod": k[1],
                    "container": k[2],
                    "workingSetMiB": round(ws, 1),
                    "rssMiB": round(rss_m.get(k, 0.0), 1),
                    "cacheMiB": round(cache_m.get(k, 0.0), 1),
                    "limitMiB": round(lim, 1) if lim > 0 else None,
                    "limitSaturationPct": sat,
                })
            rows_ms.sort(key=lambda x: (-(x["limitSaturationPct"] if x["limitSaturationPct"] is not None else -1.0), -x["workingSetMiB"]))
            peak_sat = max((x["limitSaturationPct"] for x in rows_ms if x["limitSaturationPct"] is not None), default=0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "containersSampled": len(rows_ms),
                    "peakLimitSaturationPct": peak_sat,
                    "over80PctCount": over80,
                    "totalRssGiB": round(sum(rss_m.values()) / 1024.0, 2),
                    "totalCacheGiB": round(sum(cache_m.values()) / 1024.0, 2),
                },
                "containers": rows_ms[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
    if parsed.path == "/v1/live/finops/cpu-throttling-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
        try:
            top_t = _query_prom_instant('topk(20, (sum by (namespace, pod, container) (rate(container_cpu_cfs_throttled_periods_total{container!="",container!="POD"}[5m])) / clamp_min(sum by (namespace, pod, container) (rate(container_cpu_cfs_periods_total{container!="",container!="POD"}[5m])), 0.001)) * 100)') or []
            rows_t = []
            for it in top_t:
                m = it.get("metric") or {}
                pct = round(min(100.0, max(0.0, float(it["value"][1]))), 1)
                rows_t.append({
                    "namespace": str(m.get("namespace") or ""),
                    "pod": str(m.get("pod") or ""),
                    "container": str(m.get("container") or ""),
                    "throttledPct": pct,
                })
            rows_t.sort(key=lambda x: -x["throttledPct"])
            over25 = sum(1 for x in rows_t if x["throttledPct"] >= 25.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "containersSampled": len(rows_t),
                    "peakThrottledPct": rows_t[0]["throttledPct"] if rows_t else 0.0,
                    "severeOver25PctCount": over25,
                },
                "containers": rows_t,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
    if parsed.path == "/v1/live/cluster/workqueues" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "queues": []})
        try:
            dep_m = {str((r.get("metric") or {}).get("name") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("max by (name) (workqueue_depth)") or [])}
            ret_m = {str((r.get("metric") or {}).get("name") or ""): round(float(r["value"][1]), 3) for r in (_query_prom_instant("sum by (name) (rate(workqueue_retries_total[5m]))") or [])}
            add_m = {str((r.get("metric") or {}).get("name") or ""): round(float(r["value"][1]), 2) for r in (_query_prom_instant("sum by (name) (rate(workqueue_adds_total[5m]))") or [])}
            all_q = sorted(set(dep_m) | set(ret_m) | set(add_m))
            rows_q = [
                {"queue": q, "depth": dep_m.get(q, 0), "retriesPerSec": ret_m.get(q, 0.0), "addsPerSec": add_m.get(q, 0.0)}
                for q in all_q if q
            ]
            rows_q.sort(key=lambda x: (-x["depth"], -x["retriesPerSec"], -x["addsPerSec"], x["queue"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "queuesTracked": len(rows_q),
                    "totalDepth": sum(x["depth"] for x in rows_q),
                    "totalRetriesPerSec": round(sum(x["retriesPerSec"] for x in rows_q), 3),
                    "totalAddsPerSec": round(sum(x["addsPerSec"] for x in rows_q), 2),
                    "healthy": sum(x["depth"] for x in rows_q) < 50,
                },
                "queues": rows_q[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "queues": []})
    if parsed.path == "/v1/live/finops/mem-utilization" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
        try:
            top_m = _query_prom_instant('topk(20, sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}))') or []
            req_m = {
                (str((it.get("metric") or {}).get("namespace") or ""), str((it.get("metric") or {}).get("pod") or ""), str((it.get("metric") or {}).get("container") or "")): float(it["value"][1])
                for it in (_query_prom_instant('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="memory"})') or [])
            }
            rows_m = []
            tot_mib = 0.0
            for it in top_m:
                m = it.get("metric") or {}
                k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                used_mib = round(float(it["value"][1]) / (1024 * 1024), 1)
                tot_mib += used_mib
                rq_mib = round(req_m.get(k, 0.0) / (1024 * 1024), 1)
                rows_m.append({
                    "namespace": k[0],
                    "pod": k[1],
                    "container": k[2],
                    "workingSetMiB": used_mib,
                    "requestMiB": rq_mib,
                    "reqUtilPct": round((used_mib / rq_mib) * 100.0, 1) if rq_mib > 0 else None,
                })
            rows_m.sort(key=lambda x: -x["workingSetMiB"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "containersSampled": len(rows_m),
                    "top20TotalGiB": round(tot_mib / 1024.0, 2),
                    "peakContainerMiB": rows_m[0]["workingSetMiB"] if rows_m else 0.0,
                },
                "containers": rows_m,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
    if parsed.path == "/v1/live/platform/manifest" and method == "GET":
        now_m = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        topo_m = (k8s_client.audit_ns_topology() if k8s_client.available else {}).get("summary") or {}
        pvc_m = (k8s_client.audit_pvc_health() if k8s_client.available else {}).get("summary") or {}
        es_m = (k8s_client.audit_es_freshness() if k8s_client.available else {}).get("summary") or {}
        api_cnt_m = len(openapi_spec()["paths"])
        body_m = {
            "product": "Swirl Cloud Control Plane",
            "generatedAt": now_m,
            "surface": {"openapiPaths": api_cnt_m, "liveMcpTools": LIVE_MCP_TOOLS_COUNT, "diagnosticsHubAudits": DIAGNOSTICS_HUB_AUDITS_COUNT},
            "inventory": {
                "namespaces": topo_m.get("namespacesTotal", 0),
                "runningPods": topo_m.get("runningPodsTotal", 0),
                "services": topo_m.get("servicesTotal", 0),
                "ingresses": topo_m.get("ingressesTotal", 0),
                "networkPolicies": topo_m.get("networkPoliciesTotal", 0),
                "pvcs": pvc_m.get("pvcsTotal", 0),
                "externalSecrets": es_m.get("externalSecretsTotal", 0),
            },
            "backends": {
                "kubernetes": bool(k8s_client.available),
                "prometheus": bool(prom_base),
                "alertmanager": bool(am_base),
                "vault": bool(vault_client.available),
                "gitlab": bool(gl_client.available),
            },
        }
        sha_m = hashlib.sha256(json.dumps(body_m, sort_keys=True).encode("utf-8")).hexdigest()
        return self._send(200, {"available": True, "sha256": sha_m, "summary": {**body_m["surface"], **body_m["inventory"], "sha256Short": sha_m[:12]}, **body_m})
    if parsed.path == "/v1/live/argocd/sync-policies" and method == "GET":
        apps_sp = (k8s_client.list_argocd_applications() if k8s_client.available else {})
        if not apps_sp.get("available"):
            return self._send(200, {"available": False, "reason": apps_sp.get("reason", "unavailable"), "summary": {}, "applications": []})
        rows_sp = []
        synced_c = healthy_c = auto_c = 0
        for a in (apps_sp.get("applications") or []):
            ss = str(a.get("syncStatus") or "Unknown")
            hs = str(a.get("healthStatus") or "Unknown")
            is_auto = bool(a.get("autoSync", True))
            if ss == "Synced":
                synced_c += 1
            if hs == "Healthy":
                healthy_c += 1
            if is_auto:
                auto_c += 1
            rows_sp.append({
                "name": str(a.get("name") or ""),
                "namespace": str(a.get("destinationNamespace") or a.get("namespace") or ""),
                "syncStatus": ss,
                "healthStatus": hs,
                "autoSync": is_auto,
                "revision": str(a.get("revision") or "")[:12],
            })
        tot_sp = len(rows_sp)
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "applicationsTotal": tot_sp,
                "syncedCount": synced_c,
                "healthyCount": healthy_c,
                "autoSyncCount": auto_c,
                "allSyncedAndHealthy": (synced_c == tot_sp and healthy_c == tot_sp),
            },
            "applications": rows_sp,
        })
    if parsed.path == "/v1/live/finops/cpu-utilization" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "containers": []})
        try:
            top_u = _query_prom_instant('topk(20, sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m])))') or []
            req_m = {
                (str((it.get("metric") or {}).get("namespace") or ""), str((it.get("metric") or {}).get("pod") or ""), str((it.get("metric") or {}).get("container") or "")): float(it["value"][1])
                for it in (_query_prom_instant('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="cpu"})') or [])
            }
            rows_u = []
            tot_c = 0.0
            for it in top_u:
                m = it.get("metric") or {}
                k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                used = round(float(it["value"][1]), 3)
                tot_c += used
                rqc = req_m.get(k, 0.0)
                rows_u.append({
                    "namespace": k[0],
                    "pod": k[1],
                    "container": k[2],
                    "cpuCores5m": used,
                    "cpuRequestCores": round(rqc, 3),
                    "reqUtilPct": round((used / rqc) * 100.0, 1) if rqc > 0 else None,
                })
            rows_u.sort(key=lambda x: -x["cpuCores5m"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "containersSampled": len(rows_u),
                    "top20TotalCores": round(tot_c, 2),
                    "peakContainerCores": rows_u[0]["cpuCores5m"] if rows_u else 0.0,
                },
                "containers": rows_u,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "containers": []})
    if parsed.path == "/v1/live/cluster/k3s-overhead" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _ko_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            rss_mb = round(_ko_v('max(process_resident_memory_bytes{job=~".*apiserver.*"})') / (1024 * 1024), 1)
            gors = int(round(_ko_v('max(go_goroutines{job=~".*apiserver.*"})')))
            objs = int(round(_ko_v("sum(apiserver_storage_objects)")))
            wq_d = int(round(_ko_v("sum(workqueue_depth)")))
            wq_a = round(_ko_v("sum(rate(workqueue_adds_total[5m]))"), 2)
            wq_r = round(_ko_v("sum(rate(workqueue_retries_total[5m]))"), 3)
            api_rps = round(_ko_v('sum(rate(apiserver_request_sli_duration_seconds_bucket{le="+Inf"}[5m]))'), 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "apiserverRssMiB": rss_mb,
                    "apiserverGoroutines": gors,
                    "storedObjectsTotal": objs,
                    "workqueueDepth": wq_d,
                    "workqueueAddsPerSec": wq_a,
                    "workqueueRetriesPerSec": wq_r,
                    "apiRps5m": api_rps,
                    "healthy": rss_mb < 4096.0 and wq_d < 50,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/gitlab/ci-queue" and method == "GET":
        if not gl_client.available:
            return self._send(200, {"available": False, "reason": getattr(gl_client, "disabled_reason", "gitlab not configured"), "summary": {}, "active": []})
        try:
            pl = gl_client.list_pipelines(per_project=6)
            rows_q = list(pl.get("pipelines") or [])
            running = [p for p in rows_q if str(p.get("status") or "") == "running"]
            pending = [p for p in rows_q if str(p.get("status") or "") in ("pending", "created", "waiting_for_resource")]
            done = [p for p in rows_q if str(p.get("status") or "") in ("success", "failed")]
            ok_c = sum(1 for p in done if str(p.get("status") or "") == "success")
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "pipelinesSampled": len(rows_q),
                    "runningCount": len(running),
                    "queuedPendingCount": len(pending),
                    "recentSuccessRatePct": round((ok_c / len(done)) * 100.0, 1) if done else 100.0,
                },
                "active": (running + pending)[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "active": []})
    if parsed.path == "/v1/live/platform/domains-scorecard" and method == "GET":
        unr = (k8s_client.audit_unready_pods() if k8s_client.available else {}).get("summary") or {}
        att = (k8s_client.audit_storage_attachments() if k8s_client.available else {}).get("summary") or {}
        tlsp = (k8s_client.audit_tls_posture() if k8s_client.available else {}).get("summary") or {}
        eh = (k8s_client.audit_env_secret_hygiene() if k8s_client.available else {}).get("summary") or {}
        img = (k8s_client.audit_image_tags() if k8s_client.available else {}).get("summary") or {}
        nsh = (k8s_client.audit_namespaces_health() if k8s_client.available else {}).get("summary") or {}
        nd = (k8s_client.get_nodes_detail() if k8s_client.available else {}).get("summary") or {}
        comp_s = round(float(unr.get("readyPct", 100.0)), 1)
        stor_s = 100.0 if att.get("degradedCount", 0) == 0 else max(0.0, 100.0 - att.get("degradedCount", 0) * 20.0)
        net_s = round(float(tlsp.get("tlsCoveragePct", 100.0)), 1)
        sec_s = round(min(100.0, (float(img.get("immutablePct", 100.0)) * 0.5) + (50.0 if eh.get("suspiciousLiteralCount", 0) == 0 else 25.0)), 1)
        host_s = 100.0 if nd.get("nodesWithPressure", 0) == 0 else 65.0
        gov_s = 100.0 if nsh.get("terminatingCount", 0) == 0 else 70.0
        obs_s = 100.0 if prom_base else 50.0
        arg_apps = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
        arg_ok = sum(1 for a in arg_apps if str(a.get("syncStatus") or "") == "Synced" and str(a.get("healthStatus") or "") == "Healthy")
        git_s = round((arg_ok / len(arg_apps)) * 100.0, 1) if arg_apps else 100.0
        domains = [
            {"domain": "Compute", "score": comp_s, "detail": f"{unr.get('readyPct', 100.0)}% pods ready"},
            {"domain": "Storage", "score": stor_s, "detail": f"{att.get('degradedCount', 0)} degraded volumes"},
            {"domain": "Network", "score": net_s, "detail": f"{tlsp.get('tlsCoveragePct', 100.0)}% TLS coverage"},
            {"domain": "Security", "score": sec_s, "detail": f"{img.get('immutablePct', 100.0)}% immutable · {eh.get('suspiciousLiteralCount', 0)} env leaks"},
            {"domain": "Observability", "score": obs_s, "detail": "Prometheus live" if prom_base else "offline"},
            {"domain": "GitOps", "score": git_s, "detail": f"{arg_ok}/{len(arg_apps)} Argo CD apps Synced+Healthy"},
            {"domain": "Host", "score": host_s, "detail": f"{nd.get('nodesWithPressure', 0)} nodes with pressure"},
            {"domain": "Governance", "score": gov_s, "detail": f"{nsh.get('namespacesTotal', 0)} active namespaces"},
        ]
        avg_s = round(sum(d["score"] for d in domains) / len(domains), 1)
        grade = "A+" if avg_s >= 95 else "A" if avg_s >= 90 else "B" if avg_s >= 80 else "C"
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "overallScore": avg_s,
                "grade": grade,
                "domainsCount": len(domains),
                "openapiPaths": len(openapi_spec()["paths"]),
                "liveMcpTools": LIVE_MCP_TOOLS_COUNT,
            },
            "domains": domains,
        })
    if parsed.path == "/v1/live/audit/velocity" and method == "GET":
        now_dt = datetime.now(timezone.utc)
        cut_24h = (now_dt - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cut_7d = (now_dt - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cut_30d = (now_dt - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        clauses_v = []
        params_v = []
        if role not in ("admin", "owner", "operator"):
            clauses_v.append("actor = ?")
            params_v.append(actor)
        where_v = ("WHERE " + " AND ".join(clauses_v)) if clauses_v else ""
        rows_v = plane.conn.execute(
            f"SELECT timestamp, action, result FROM audit_events {where_v}",
            tuple(params_v),
        ).fetchall()
        ev24 = ev7 = ev30 = denied30 = 0
        act_counts: dict[str, int] = {}
        for r in rows_v:
            ts_v = str(r["timestamp"] or "")
            act_v = str(r["action"] or "unknown")
            res_v = str(r["result"] or "").lower()
            act_counts[act_v] = act_counts.get(act_v, 0) + 1
            if ts_v >= cut_30d:
                ev30 += 1
                if res_v != "allowed":
                    denied30 += 1
            if ts_v >= cut_7d:
                ev7 += 1
            if ts_v >= cut_24h:
                ev24 += 1
        top_act = [{"action": k, "count": v} for k, v in sorted(act_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:15]]
        return self._send(200, {
            "available": True,
            "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "totalEvents": len(rows_v),
                "events24h": ev24,
                "events7d": ev7,
                "events30d": ev30,
                "denied30d": denied30,
                "distinctActions": len(act_counts),
            },
            "topActions": top_act,
        })
    if parsed.path == "/v1/live/executive/pulse" and method == "GET":
        nd = (k8s_client.get_nodes_detail() if k8s_client.available else {}).get("summary") or {}
        unr = (k8s_client.audit_unready_pods() if k8s_client.available else {}).get("summary") or {}
        eh = (k8s_client.audit_env_secret_hygiene() if k8s_client.available else {}).get("summary") or {}
        orp = (k8s_client.audit_routing_orphans() if k8s_client.available else {}).get("summary") or {}
        ok_all = (
            nd.get("nodesWithPressure", 0) == 0
            and unr.get("unreadyPodsCount", 0) == 0
            and eh.get("suspiciousLiteralCount", 0) == 0
            and orp.get("brokenIngressBackends", 0) == 0
        )
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "green" if ok_all else "attention",
            "surface": {"openapiPaths": len(openapi_spec()["paths"]), "liveMcpTools": LIVE_MCP_TOOLS_COUNT},
            "pulse": {
                "nodesReady": f"{nd.get('nodesReady', 0)}/{nd.get('nodesTotal', 0)}",
                "nodesWithPressure": nd.get("nodesWithPressure", 0),
                "podReadinessPct": unr.get("readyPct", 100.0),
                "unreadyPods": unr.get("unreadyPodsCount", 0),
                "secretInEnvLeaks": eh.get("suspiciousLiteralCount", 0),
                "brokenIngressRoutes": orp.get("brokenIngressBackends", 0),
            },
        })
    if parsed.path == "/v1/live/platform/certificate" and method == "GET":
        now_c = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        oc = (k8s_client.audit_cluster_overcommit() if k8s_client.available else {}).get("overcommit") or {}
        ag = (k8s_client.audit_argocd_governance() if k8s_client.available else {}).get("summary") or {}
        np_c = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
        ip_c = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
        orp_c = (k8s_client.audit_routing_orphans() if k8s_client.available else {}).get("summary") or {}
        unr_c = (k8s_client.audit_unready_pods() if k8s_client.available else {}).get("summary") or {}
        api_cnt = len(openapi_spec()["paths"])
        md_lines = [
            "# Swirl Sovereign Cloud — Enterprise Platform Readiness Certificate",
            "",
            f"- **Issued (UTC):** `{now_c}`",
            f"- **Control Plane Surface:** `{api_cnt}` OpenAPI 3.1 endpoints · `210` read-only live MCP tools",
            f"- **Pod Readiness:** `{unr_c.get('readyPct', 100.0)}%` (`{unr_c.get('unreadyPodsCount', 0)}` unready)",
            f"- **Zero-Trust NetworkPolicy:** `{np_c.get('ingressCoveragePct', 100.0)}%` · **Digest-Pinned Supply Chain:** `{ip_c.get('policyScore', 100.0)}/100`",
            f"- **Ingress Routing Integrity:** `{orp_c.get('routingIntegrityPct', 100.0)}%` · **Argo CD Governance:** `{ag.get('avgGovernanceScore', 100.0)}/100`",
            f"- **Node Overcommit:** CPU req `{oc.get('cpuRequestPct', 0)}%` / RAM req `{oc.get('memRequestPct', 0)}%`",
        ]
        md_text = "\n".join(md_lines) + "\n"
        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
        return self._send(200, {
            "available": True,
            "checkedAt": now_c,
            "integritySha256": sha,
            "surface": {"openapiPaths": api_cnt, "liveMcpTools": LIVE_MCP_TOOLS_COUNT},
            "pillars": {
                "podReadinessPct": unr_c.get("readyPct", 100.0),
                "netpolIngressPct": np_c.get("ingressCoveragePct", 100.0),
                "imagePolicyScore": ip_c.get("policyScore", 100.0),
                "routingIntegrityPct": orp_c.get("routingIntegrityPct", 100.0),
                "argocdGovernanceScore": ag.get("avgGovernanceScore", 100.0),
                "cpuRequestPct": oc.get("cpuRequestPct", 0.0),
                "memRequestPct": oc.get("memRequestPct", 0.0),
            },
            "markdown": md_text,
        })
    if parsed.path == "/v1/live/vault/mounts" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "telemetry": {}})
        try:
            def _vq(expr):
                rq = _query_prom_instant(expr) or []
                return float(rq[0]["value"][1]) if rq else None
            act = _vq("max(vault_core_active)")
            unsealed = _vq("max(vault_core_unsealed)")
            leases = _vq("sum(vault_expire_num_leases)")
            tokens = _vq("sum(vault_token_count)")
            gor = _vq("max(vault_runtime_num_goroutines)")
            aud_fail = _vq("sum(vault_audit_log_request_failure)")
            enc_est = _vq("sum(vault_barrier_estimated_encryptions)")
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "status": "healthy" if (unsealed is None or unsealed >= 1.0) and (aud_fail or 0) == 0 else "degraded",
                "telemetry": {
                    "active": bool(act >= 1.0) if act is not None else None,
                    "unsealed": bool(unsealed >= 1.0) if unsealed is not None else None,
                    "activeLeases": int(round(leases)) if leases is not None else None,
                    "tokenCount": int(round(tokens)) if tokens is not None else None,
                    "goroutines": int(round(gor)) if gor is not None else None,
                    "auditFailures": int(round(aud_fail)) if aud_fail is not None else 0,
                    "barrierEncryptions": int(round(enc_est)) if enc_est is not None else None,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "telemetry": {}})
    if parsed.path == "/v1/live/catalog/capabilities" and method == "GET":
        paths_map = openapi_spec().get("paths") or {}
        domains: dict[str, dict[str, int]] = {}
        ro_total = mut_total = 0
        for p_str, methods_obj in paths_map.items():
            dom = "Cloud Control Plane"
            if p_str.startswith(("/v1/live/workloads", "/v1/live/pods", "/v1/live/cronjobs")):
                dom = "Live Workloads & Pods"
            elif p_str.startswith(("/v1/live/storage", "/v1/live/dr", "/v1/live/backups")):
                dom = "Live Storage & DR"
            elif p_str.startswith(("/v1/live/routing", "/v1/live/network", "/v1/live/probes", "/v1/live/services", "/v1/live/certificates")):
                dom = "Live Networking & Edge"
            elif p_str.startswith(("/v1/live/security", "/v1/live/iam", "/v1/live/vault")):
                dom = "Live Security, IAM & Vault"
            elif p_str.startswith(("/v1/live/prometheus", "/v1/live/alerts", "/v1/live/observability", "/v1/live/events", "/v1/live/host")):
                dom = "Live Observability & Host"
            elif p_str.startswith(("/v1/live/argocd", "/v1/live/gitlab", "/v1/live/dora", "/v1/live/apps")):
                dom = "Live GitOps, CI/CD & Apps"
            elif p_str.startswith(("/v1/live/finops", "/v1/live/quotas", "/v1/live/capacity", "/v1/live/metering")):
                dom = "Live FinOps & Capacity"
            elif p_str.startswith(("/v1/live/compliance", "/v1/live/sovereignty", "/v1/live/exit", "/v1/live/reports", "/v1/live/inventory")):
                dom = "Live Compliance & Executive"
            elif p_str.startswith("/v1/live/"):
                dom = "Live Cluster & SRE"
            b = domains.setdefault(dom, {"domain": dom, "endpoints": 0, "readOnlyOps": 0, "mutatingOps": 0})
            b["endpoints"] += 1
            for m_name in (methods_obj or {}).keys():
                if m_name.lower() == "get":
                    b["readOnlyOps"] += 1
                    ro_total += 1
                else:
                    b["mutatingOps"] += 1
                    mut_total += 1
        dom_rows = sorted(domains.values(), key=lambda x: (-x["endpoints"], x["domain"]))
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "openapiPathsTotal": len(paths_map),
                "liveMcpToolsTotal": LIVE_MCP_TOOLS_COUNT,
                "readOnlyOperations": ro_total,
                "mutatingOperations": mut_total,
                "domainsCount": len(dom_rows),
            },
            "domains": dom_rows,
        })
    if parsed.path == "/v1/live/status/latency" and method == "GET":
        probes = []
        def _bench(name, configured, fn):
            if not configured:
                probes.append({"backend": name, "configured": False, "healthy": False, "rttMs": None, "tier": "unconfigured"})
                return
            t0 = time.monotonic()
            ok = False
            try:
                ok = bool(fn())
            except Exception:
                ok = False
            ms = round((time.monotonic() - t0) * 1000.0, 1)
            tier = "down" if not ok else ("fast" if ms < 100.0 else ("normal" if ms < 500.0 else "slow"))
            probes.append({"backend": name, "configured": True, "healthy": ok, "rttMs": ms, "tier": tier})

        def _probe_am_ok():
            with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=4) as _r_am:
                return _r_am.status == 200

        _bench("kubernetes", k8s_client.available, lambda: bool(k8s_client._request("GET", "/api/v1/nodes?limit=1")))
        _bench("prometheus", bool(prom_base), lambda: _query_prom_instant("vector(1)") is not None)
        _bench("alertmanager", bool(am_base), _probe_am_ok)
        _bench("gitlab", gl_client.available, lambda: bool(gl_client.list_projects()))
        _bench("vault", vault_client.available, lambda: vault_client._raw_request("GET", "/v1/sys/health")[0] in (200, 429, 472, 473))
        _bench("keycloak", kc_client.available, lambda: bool(kc_client.get_oidc_status().get("available")))
        rtts = [p["rttMs"] for p in probes if p["rttMs"] is not None and p["healthy"]]
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "backendsHealthy": sum(1 for p in probes if p["healthy"]),
                "backendsConfigured": sum(1 for p in probes if p["configured"]),
                "avgRttMs": round(sum(rtts) / len(rtts), 1) if rtts else None,
                "maxRttMs": max(rtts) if rtts else None,
            },
            "backends": probes,
        })
    if parsed.path == "/v1/live/reports/weekly-ops" and method == "GET":
        now_wo = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        vel = (k8s_client.audit_argocd_velocity() if k8s_client.available else {}).get("summary") or {}
        unr = (k8s_client.audit_unready_pods() if k8s_client.available else {}).get("summary") or {}
        rep = (k8s_client.audit_longhorn_replicas() if k8s_client.available else {}).get("summary") or {}
        rj = (k8s_client.list_longhorn_recurring_jobs() if k8s_client.available else {}).get("summary") or {}
        np_s = (k8s_client.audit_network_policy_coverage() if k8s_client.available else {}).get("summary") or {}
        ip_s = (k8s_client.audit_image_policy() if k8s_client.available else {}).get("summary") or {}
        orp_s = (k8s_client.audit_routing_orphans() if k8s_client.available else {}).get("summary") or {}
        metrics_wo = {
            "argocdDeploys7d": vel.get("deploys7d", 0),
            "argocdActiveApps7d": vel.get("activeApps7d", 0),
            "podReadinessPct": unr.get("readyPct", 100.0),
            "unreadyPods": unr.get("unreadyPodsCount", 0),
            "longhornThinUsagePct": rep.get("thinUsagePct", 0.0),
            "longhornActualGiB": rep.get("actualUsedGiB", 0.0),
            "backupPolicyCoveragePct": rj.get("coveragePct", 0.0),
            "netpolIngressPct": np_s.get("ingressCoveragePct", 100.0),
            "imagePolicyScore": ip_s.get("policyScore", 100.0),
            "routingIntegrityPct": orp_s.get("routingIntegrityPct", 100.0),
            "openapiPaths": len(openapi_spec()["paths"]),
            "liveMcpTools": LIVE_MCP_TOOLS_COUNT,
        }
        md_lines = [
            "# Swirl Sovereign Cloud — Weekly SRE & CTO Operations Brief",
            "",
            f"- **Generated (UTC):** `{now_wo}`",
            f"- **Control Plane Surface:** `{metrics_wo['openapiPaths']}` OpenAPI 3.1 endpoints · `{metrics_wo['liveMcpTools']}` read-only live MCP tools",
            "",
            "| Operational KPI | Live Value |",
            "| --- | ---: |",
            f"| Argo CD Deployments (7d) | {metrics_wo['argocdDeploys7d']} across {metrics_wo['argocdActiveApps7d']} apps |",
            f"| Active Pod Readiness | {metrics_wo['podReadinessPct']}% ({metrics_wo['unreadyPods']} unready) |",
            f"| Zero-Trust NetworkPolicy Coverage | {metrics_wo['netpolIngressPct']}% |",
            f"| Digest-Pinned Image Policy | {metrics_wo['imagePolicyScore']}/100 |",
            f"| Ingress Routing Integrity | {metrics_wo['routingIntegrityPct']}% |",
            f"| Longhorn Actual Storage / Thin Usage | {metrics_wo['longhornActualGiB']} GiB ({metrics_wo['longhornThinUsagePct']}%) |",
            f"| Longhorn Backup Policy Coverage | {metrics_wo['backupPolicyCoveragePct']}% |",
        ]
        md_text = "\n".join(md_lines) + "\n"
        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
        return self._send(200, {
            "available": True,
            "checkedAt": now_wo,
            "integritySha256": sha,
            "metrics": metrics_wo,
            "markdown": md_text,
        })
    if parsed.path == "/v1/live/iam/realm-policy" and method == "GET":
        if not kc_client.available:
            return self._send(200, {"available": False, "reason": "Keycloak not configured", "oidc": {}, "posture": {}})
        try:
            oidc = kc_client.get_oidc_status() or {}
            u_list = (kc_client.list_users(limit=100) or {}).get("users") or []
            enabled = [u for u in u_list if u.get("enabled")]
            mfa_cnt = sum(1 for u in enabled if u.get("totp"))
            admins = [u for u in enabled if any("admin" in str(g.get("name") or "").lower() for g in (u.get("groups") or []))]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "oidc": {
                    "issuer": oidc.get("issuer", ""),
                    "jwksKeysCount": oidc.get("jwksKeysCount", 0),
                    "pkceS256Supported": "S256" in (oidc.get("codeChallengeMethods") or ["S256"]),
                    "signingAlgs": (oidc.get("idTokenSigningAlgs") or [])[:8],
                    "grantTypes": (oidc.get("grantTypes") or [])[:8],
                },
                "posture": {
                    "enabledUsers": len(enabled),
                    "disabledUsers": len(u_list) - len(enabled),
                    "mfaEnrolled": mfa_cnt,
                    "mfaCoveragePct": round(100.0 * mfa_cnt / len(enabled), 1) if enabled else 100.0,
                    "adminUsers": len(admins),
                    "adminsWithMfa": sum(1 for a in admins if a.get("totp")),
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "oidc": {}, "posture": {}})
    if parsed.path == "/v1/live/inventory/export" and method == "GET":
        now_iv = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        cs_iv = k8s_client.get_cluster_summary() if k8s_client.available else {"nodes": [], "counts": {}}
        ns_iv = k8s_client.summarize_namespaces() if k8s_client.available else {"namespaces": []}
        ar_iv = k8s_client.list_argocd_applications() if k8s_client.available else {"applications": []}
        sc_iv = k8s_client.audit_storage_classes() if k8s_client.available else {"summary": {}}
        gl_iv = gl_client.list_projects() if gl_client.available else {"projects": []}
        nodes = cs_iv.get("nodes") or []
        namespaces = ns_iv.get("namespaces") or []
        argo_apps = ar_iv.get("applications") or []
        gl_projs = gl_iv.get("projects") or []
        counts = cs_iv.get("counts") or {}
        md_lines = [
            "# Swirl Sovereign Cloud — Live Infrastructure Asset Register (ISO 27001 A.5.9)",
            "",
            f"- **Exported (UTC):** `{now_iv}`",
            f"- **Nodes:** `{len(nodes)}` · **Active Namespaces:** `{len(namespaces)}` · **Running Pods:** `{counts.get('podsRunning', 0)}`",
            f"- **Argo CD Applications:** `{len(argo_apps)}` · **GitLab Projects:** `{len(gl_projs)}` · **Allocated Storage:** `{(sc_iv.get('summary') or {}).get('totalAllocatedGiB', 0)} GiB`",
            "",
            "## Kubernetes Namespaces",
            "| Namespace | Running Pods | Deployments | StatefulSets | Services | Ingresses | NetPols |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ] + [
            f"| `{n['namespace']}` | {n.get('podsRunning', 0)} | {n.get('deployments', 0)} | {n.get('statefulSets', 0)} | {n.get('services', 0)} | {n.get('ingresses', 0)} | {n.get('networkPolicies', 0)} |"
            for n in namespaces
        ]
        md_text = "\n".join(md_lines) + "\n"
        sha = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
        return self._send(200, {
            "available": True,
            "checkedAt": now_iv,
            "integritySha256": sha,
            "summary": {
                "nodes": len(nodes),
                "namespaces": len(namespaces),
                "podsRunning": counts.get("podsRunning", 0),
                "argocdApps": len(argo_apps),
                "gitlabProjects": len(gl_projs),
                "allocatedStorageGiB": (sc_iv.get("summary") or {}).get("totalAllocatedGiB", 0),
            },
            "nodes": nodes,
            "namespaces": namespaces,
            "argocdApps": [{"name": a["name"], "syncStatus": a.get("syncStatus"), "healthStatus": a.get("healthStatus")} for a in argo_apps],
            "markdown": md_text,
        })
    if parsed.path == "/v1/live/control-plane/self-check" and method == "GET":
        db_ok = True
        db_check = "ok"
        audit_rows = 0
        api_keys_active = 0
        db_size_kib = 0.0
        try:
            qc = plane.conn.execute("PRAGMA quick_check").fetchone()
            db_check = str(qc[0]) if qc else "ok"
            db_ok = (db_check.lower() == "ok")
            audit_rows = int((plane.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone() or [0])[0])
            api_keys_active = int((plane.conn.execute("SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL").fetchone() or [0])[0])
            db_p = getattr(plane, "db_path", None)
            if db_p and Path(str(db_p)).is_file():
                db_size_kib = round(Path(str(db_p)).stat().st_size / 1024.0, 1)
        except Exception as exc:
            db_ok = False
            db_check = str(exc)
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "healthy" if db_ok else "degraded",
            "runtime": {
                "pythonVersion": sys.version.split()[0],
                "dbBackend": getattr(plane, "db_backend", "sqlite"),
                "driver": "kubectl" if isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver) else "memory",
                "sqliteIntegrity": db_check,
                "sqliteSizeKiB": db_size_kib,
                "auditEventsRows": audit_rows,
                "activeApiKeys": api_keys_active,
                "openapiPaths": len(openapi_spec()["paths"]),
                "liveMcpTools": LIVE_MCP_TOOLS_COUNT,
                "k8sInCluster": bool(k8s_client.available),
                "prometheusConfigured": bool(prom_base),
                "alertmanagerConfigured": bool(am_base),
                "gitlabConfigured": bool(gl_client.available),
                "vaultConfigured": bool(vault_client.available),
                "keycloakConfigured": bool(kc_client.available),
            },
        })
    if parsed.path == "/v1/live/vault/externalsecrets/map" and method == "GET":
        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
        return self._send(200, k8s_client.map_externalsecrets_to_vault(namespace=ns))
    if parsed.path == "/v1/live/sovereignty/scorecard" and method == "GET":
        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        np_cov = k8s_client.audit_network_policy_coverage() if k8s_client.available else {"available": False, "summary": {}}
        hard_s = (k8s_client.audit_workload_hardening() if k8s_client.available else {}).get("summary") or {}
        hyg_s = (k8s_client.audit_workload_hygiene() if k8s_client.available else {}).get("summary") or {}
        argo_a = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
        bk_v = (k8s_client.list_backups_and_snapshots() if k8s_client.available else {}).get("backupVolumes") or []
        imgs_s = (k8s_client.list_running_images() if k8s_client.available else {}).get("summary") or {}
        es_s = (k8s_client.audit_externalsecrets() if k8s_client.available else {}).get("summary") or {}

        argo_pct = round((sum(1 for a in argo_a if a.get("syncStatus") == "Synced" and a.get("healthStatus") == "Healthy") / len(argo_a)) * 100.0, 1) if argo_a else 100.0
        pin_pct = round((int(imgs_s.get("digestPinned") or 0) / max(1, int(imgs_s.get("uniqueImages") or 1))) * 100.0, 1) if imgs_s.get("uniqueImages") else 100.0
        es_pct = round((int(es_s.get("synced") or 0) / max(1, int(es_s.get("total") or 1))) * 100.0, 1) if es_s.get("total") else 100.0
        np_in_pct = float((np_cov.get("summary") or {}).get("ingressCoveragePct") or 0.0)
        np_eg_pct = float((np_cov.get("summary") or {}).get("egressCoveragePct") or 0.0)
        zt_score = round((np_in_pct * 0.65) + (np_eg_pct * 0.35), 1)
        pss_score = float(hard_s.get("complianceScorePct") or 0.0)
        hyg_score = float(hyg_s.get("avgHygieneScorePct") or 0.0)
        dr_score = 100.0 if len(bk_v) >= 10 else round((len(bk_v) / 10.0) * 100.0, 1)

        tls_pct = 100.0
        slo_pct = 100.0
        comp_pct = 100.0
        if prom_base:
            try:
                t_tot = t_13 = 0
                for r in (_query_prom_instant("probe_tls_version_info") or []):
                    if float(r["value"][1]) >= 1.0:
                        t_tot += 1
                        if str((r.get("metric") or {}).get("version") or "").startswith("TLS 1.3"):
                            t_13 += 1
                if t_tot:
                    tls_pct = round((t_13 / t_tot) * 100.0, 1)
                slos = [float(r["value"][1]) * 100.0 for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or [])]
                if slos:
                    slo_pct = round(sum(slos) / len(slos), 1)
                cp_p = cp_t = 0
                for r in (_query_prom_instant("swirl_cloud_compliance_check_status") or []):
                    cp_t += 1
                    if int(round(float(r["value"][1]))) == 2:
                        cp_p += 1
                if cp_t:
                    comp_pct = round((cp_p / cp_t) * 100.0, 1)
            except Exception:
                pass

        pillars = [
            {"id": "tls-kms", "label": "Encryption, TLS 1.3 & Vault ESO", "score": round((tls_pct + es_pct) / 2.0, 1), "detail": f"TLS 1.3: {tls_pct}% · ExternalSecrets Synced: {es_pct}%"},
            {"id": "zero-trust", "label": "Zero-Trust NetworkPolicy Isolation", "score": zt_score, "detail": f"Ingress covered: {np_in_pct}% · Egress covered: {np_eg_pct}%"},
            {"id": "pss-hardening", "label": "PSS-Restricted Workload Hardening", "score": pss_score, "detail": f"{hard_s.get('fullyHardened', 0)}/{hard_s.get('totalWorkloads', 0)} fully hardened"},
            {"id": "sre-hygiene", "label": "SRE Probe & Resource Hygiene", "score": hyg_score, "detail": f"{hyg_s.get('fullyClean', 0)}/{hyg_s.get('totalWorkloads', 0)} clean · {hyg_s.get('mutableLatestTags', 0)} mutable tags"},
            {"id": "supply-chain", "label": "Supply-Chain Digest Pinning", "score": pin_pct, "detail": f"{imgs_s.get('digestPinned', 0)}/{imgs_s.get('uniqueImages', 0)} pinned by @sha256:"},
            {"id": "gitops", "label": "GitOps Determinism (Argo CD)", "score": argo_pct, "detail": f"{sum(1 for a in argo_a if a.get('syncStatus') == 'Synced' and a.get('healthStatus') == 'Healthy')}/{len(argo_a)} Synced & Healthy"},
            {"id": "slo", "label": "Synthetic SLO Availability (6h)", "score": slo_pct, "detail": f"Avg 6h probe availability: {slo_pct}%"},
            {"id": "compliance-dr", "label": "Live Compliance & Off-Site DR", "score": round((comp_pct + dr_score) / 2.0, 1), "detail": f"Compliance pass: {comp_pct}% · {len(bk_v)} off-site backup volumes"},
        ]
        overall_sc = round(sum(p["score"] for p in pillars) / len(pillars), 1)
        grade = "A+" if overall_sc >= 95.0 else ("A" if overall_sc >= 90.0 else ("B+" if overall_sc >= 85.0 else ("B" if overall_sc >= 80.0 else "C")))
        return self._send(200, {
            "available": bool(k8s_client.available or prom_base),
            "generatedAt": ts_iso,
            "overallScore": overall_sc,
            "grade": grade,
            "pillars": pillars,
        })
    if parsed.path == "/v1/live/dora/metrics" and method == "GET":
        now_dt = datetime.now(timezone.utc)
        argo_d = k8s_client.list_argocd_applications() if k8s_client.available else {"available": False, "applications": []}
        dep_7d = dep_30d = 0
        for a in (argo_d.get("applications") or []):
            for h in (a.get("history") or []):
                dts = str(h.get("deployedAt") or "")
                if dts:
                    try:
                        dt = datetime.fromisoformat(dts.replace("Z", "+00:00"))
                        age_d = (now_dt - dt).total_seconds() / 86400.0
                        if age_d <= 7.0:
                            dep_7d += 1
                        if age_d <= 30.0:
                            dep_30d += 1
                    except ValueError:
                        pass
        deploys_per_day = round(dep_7d / 7.0, 2)
        df_tier = "Elite" if deploys_per_day >= 1.0 else ("High" if dep_7d >= 1 else ("Medium" if dep_30d >= 1 else "Low"))

        pls = []
        if gl_client.available:
            try:
                pls = (gl_client.list_pipelines(per_project=8) or {}).get("pipelines") or []
            except Exception:
                pls = []
        pl_ok = sum(1 for p in pls if p.get("status") == "success")
        pl_fail = sum(1 for p in pls if p.get("status") == "failed")
        pl_done = pl_ok + pl_fail
        cfr_pct = round((pl_fail / pl_done) * 100.0, 1) if pl_done > 0 else 0.0
        cfr_tier = "Elite" if cfr_pct <= 5.0 else ("High" if cfr_pct <= 15.0 else ("Medium" if cfr_pct <= 30.0 else "Low"))

        durs = []
        for p in pls:
            if p.get("status") in ("success", "failed") and p.get("createdAt") and p.get("updatedAt"):
                try:
                    c_dt = datetime.fromisoformat(str(p["createdAt"]).replace("Z", "+00:00"))
                    u_dt = datetime.fromisoformat(str(p["updatedAt"]).replace("Z", "+00:00"))
                    sec = (u_dt - c_dt).total_seconds()
                    if 0 < sec < 86400:
                        durs.append(sec)
                except ValueError:
                    pass
        durs.sort()
        avg_ci_s = round(sum(durs) / len(durs), 1) if durs else None
        p95_ci_s = round(durs[int(0.95 * (len(durs) - 1))], 1) if durs else None
        lt_tier = "Elite" if (avg_ci_s is not None and avg_ci_s < 3600) else ("High" if (avg_ci_s is not None and avg_ci_s < 86400) else "Medium")

        slo_vals = []
        rec_p95 = None
        if prom_base:
            try:
                for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or []):
                    fv = float(r["value"][1])
                    if fv == fv:
                        slo_vals.append(fv * 100.0)
                r_rec = _query_prom_instant("histogram_quantile(0.95, sum by (le) (rate(argocd_app_reconcile_bucket[15m])))") or []
                if r_rec:
                    v = float(r_rec[0]["value"][1])
                    if v == v:
                        rec_p95 = round(v, 2)
            except Exception:
                pass
        slo_avg = round(sum(slo_vals) / len(slo_vals), 2) if slo_vals else None
        slo_ok = sum(1 for v in slo_vals if v >= 99.5)
        rel_tier = "Elite" if (slo_avg is not None and slo_avg >= 99.5) else ("High" if (slo_avg is not None and slo_avg >= 99.0) else ("Medium" if (slo_avg is not None and slo_avg >= 95.0) else "Low"))

        tier_pts = {"Elite": 4, "High": 3, "Medium": 2, "Low": 1}
        avg_pts = sum(tier_pts[t] for t in (df_tier, lt_tier, cfr_tier, rel_tier)) / 4.0
        overall = "Elite" if avg_pts >= 3.5 else ("High" if avg_pts >= 2.75 else ("Medium" if avg_pts >= 1.75 else "Low"))
        return self._send(200, {
            "available": bool(k8s_client.available or gl_client.available or prom_base),
            "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "overallTier": overall,
            "deploymentFrequency": {"deploys7d": dep_7d, "deploys30d": dep_30d, "deploysPerDay": deploys_per_day, "tier": df_tier},
            "leadTime": {"avgCiSeconds": avg_ci_s, "p95CiSeconds": p95_ci_s, "argocdReconcileP95Seconds": rec_p95, "samples": len(durs), "tier": lt_tier},
            "changeFailureRate": {"failureRatePct": cfr_pct, "failedPipelines": pl_fail, "succeededPipelines": pl_ok, "evaluatedPipelines": pl_done, "tier": cfr_tier},
            "reliability": {"avgSlo6hPct": slo_avg, "endpointsMeetingSlo": slo_ok, "endpointsTotal": len(slo_vals), "tier": rel_tier},
        })
    if len(parts) == 6 and parts[2] == "externalsecrets" and parts[5] == "sync" and method == "POST":
        es_ns, es_name = parts[3], parts[4]
        if es_ns not in ("apps", "apps-int", "apps-uat", "corp"):
            return self._send(403, {"error": f"ExternalSecret force-sync is restricted to application namespaces (refused {es_ns!r})"})
        if es_ns in ("apps-int", "apps-uat"):
            _require_live_dev_or_admin()
        else:
            _require_live_admin()
            _check_any_active_freeze(es_ns)
        res = k8s_client.sync_external_secret(es_ns, es_name, actor=actor)
        plane._record_audit(
            actor, role, "live.externalsecret.sync", "cluster", es_ns,
            f"{es_ns}/{es_name}", None, res, "allowed", f"triggered ESO force-sync ({res['forceSyncToken']})", None,
        )
        plane.conn.commit()
        return self._send(200, res)
    if parsed.path == "/v1/live/search" and method == "GET":
        q = parse_qs(parsed.query)
        term = (q.get("q", [""])[0] or "").strip()
        lim = int(q.get("limit", ["60"])[0] or "60")
        return self._send(200, k8s_client.search_cluster_resources(term, limit=lim))
    if parsed.path == "/v1/live/argocd/sync-outofsync" and method == "POST":
        _require_live_admin()
        body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
        dry_run = _strict_bool(body, "dryRun", False)
        include_unknown = _strict_bool(body, "includeUnknown", False)
        if not dry_run:
            _check_any_active_freeze("prod")
        argo_list = k8s_client.list_argocd_applications()
        allowed_statuses = {"OutOfSync", "Unknown"} if include_unknown else {"OutOfSync"}
        candidates = [
            a for a in (argo_list.get("applications") or [])
            if str(a.get("syncStatus") or "") in allowed_statuses
        ]
        if dry_run:
            return self._send(200, {
                "available": True,
                "dryRun": True,
                "candidateCount": len(candidates),
                "candidates": [{"name": a["name"], "syncStatus": a.get("syncStatus"), "healthStatus": a.get("healthStatus")} for a in candidates],
            })
        synced_apps, failed_apps = [], []
        for a in candidates:
            try:
                r_sync = k8s_client.sync_argocd_application(a["name"], actor=actor, trigger_sync=True)
                synced_apps.append({"name": a["name"], "revision": r_sync.get("revision") or a.get("revision")})
            except Exception as exc:
                failed_apps.append({"name": a["name"], "error": str(exc)})
        out_res = {
            "available": True,
            "dryRun": False,
            "syncedCount": len(synced_apps),
            "failedCount": len(failed_apps),
            "synced": synced_apps,
            "failed": failed_apps,
        }
        if synced_apps or failed_apps:
            plane._record_audit(
                actor, role, "live.argocd.sync_outofsync", "cluster", "live", "argocd",
                None, out_res, "allowed",
                f"batch synced {len(synced_apps)} OutOfSync Argo CD app(s) ({len(failed_apps)} failed)", None,
            )
            plane.conn.commit()
        if synced_apps:
            live_webhook_worker.dispatch_matching_webhooks(
                plane, event="deployment.started", env="prod",
                app=",".join(x["name"] for x in synced_apps), actor=actor,
                message=f"Batch Argo CD sync triggered for {len(synced_apps)} OutOfSync app(s)",
                transport=webhook_transport,
            )
        return self._send(200, out_res)
    if parsed.path == "/v1/live/argocd/metrics" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _pa(expr):
                rows = _query_prom_instant(expr) or []
                if not rows:
                    return None
                v = float(rows[0]["value"][1])
                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

            rec_rate = _pa("sum(rate(argocd_app_reconcile_count[5m]))")
            rec_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_app_reconcile_bucket[15m])))")
            git_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_git_request_duration_seconds_bucket[15m])))")
            git_fail_24h = _pa("sum(increase(argocd_git_lsremote_fail_total[24h]))")
            k8s_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_kubectl_request_duration_seconds_bucket[15m])))")
            syncs_ok, syncs_fail = 0, 0
            for r in (_query_prom_instant("sum by (phase) (increase(argocd_app_sync_total[24h]))") or []):
                ph = str((r.get("metric") or {}).get("phase") or "").lower()
                cnt = int(round(float(r["value"][1])))
                if ph == "succeeded":
                    syncs_ok += cnt
                elif ph in ("failed", "error"):
                    syncs_fail += cnt
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "reconcilePerSec": round(rec_rate, 3) if rec_rate is not None else 0.0,
                    "reconcileP95Seconds": round(rec_p95, 2) if rec_p95 is not None else None,
                    "gitFetchP95Ms": round(git_p95 * 1000.0, 1) if git_p95 is not None else None,
                    "kubectlP95Ms": round(k8s_p95 * 1000.0, 1) if k8s_p95 is not None else None,
                    "syncsSucceeded24h": syncs_ok,
                    "syncsFailed24h": syncs_fail,
                    "gitFailures24h": int(round(git_fail_24h)) if git_fail_24h is not None else 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "details" and method == "GET":
        return self._send(200, k8s_client.get_argocd_application_details(parts[4]))
    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "sync" and method == "POST":
        _require_live_admin()
        _check_any_active_freeze("prod")
        body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
        res = k8s_client.sync_argocd_application(
            parts[4], actor=actor, trigger_sync=_strict_bool(body, "sync", True),
        )
        plane._record_audit(actor, role, "live.argocd.sync", "cluster", "live", parts[4], None, res, "allowed", "triggered live Argo CD hard refresh/sync", None)
        plane.conn.commit()
        live_webhook_worker.dispatch_matching_webhooks(
            plane, event="deployment.started", env="prod", app=parts[4], actor=actor,
            message=f"Argo CD sync triggered for {parts[4]}", transport=webhook_transport,
        )
        return self._send(200, res)
    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "rollback" and method == "POST":
        _require_live_admin()
        _check_any_active_freeze("prod")
        body = self._read_json()
        res = k8s_client.rollback_argocd_application(parts[4], str(body.get("revision") or ""), actor=actor)
        plane._record_audit(actor, role, "live.argocd.rollback", "cluster", "live", parts[4], None, res, "allowed", f"rolled back Argo CD app to {res['rolledBackTo']}", None)
        plane.conn.commit()
        live_webhook_worker.dispatch_matching_webhooks(
            plane, event="deployment.started", env="prod", app=parts[4], actor=actor,
            message=f"Argo CD rollback to {res['rolledBackTo']} triggered for {parts[4]}", transport=webhook_transport,
        )
        return self._send(200, res)
    if parsed.path == "/v1/live/jml/offboard" and method == "POST":
        _require_live_admin()
        body = self._read_json()
        target_email = str(body.get("email") or "").strip().lower()
        confirm_email = str(body.get("confirm_email") or "").strip().lower()
        if not target_email or confirm_email != target_email:
            raise ValueError("confirm_email must match leaver email verbatim")
        kc_res = kc_client.offboard_user_by_email(target_email, actor_email=actor)
        # Also revoke any Console SSH keys / API keys belonging to that user
        console_governance.ensure_governance_schema(plane)
        revoked_ssh = plane.conn.execute("DELETE FROM user_ssh_keys WHERE lower(actor) = ?", (target_email,)).rowcount
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        revoked_api = plane.conn.execute(
            "UPDATE api_keys SET revoked_at = ? WHERE revoked_at IS NULL AND lower(name) LIKE ?",
            (now_iso, f"%{target_email}%"),
        ).rowcount
        out = {
            "keycloak": kc_res,
            "gitlab": gl_client.offboard_user_by_email(target_email),
            "consoleKeysRevoked": {"sshKeys": revoked_ssh, "apiKeys": revoked_api},
        }
        plane._record_audit(actor, role, "live.jml.offboard", "cluster", "live", target_email, None, out, "allowed", "executed live JML leaver revocation", None)
        plane.conn.commit()
        return self._send(200, out)
    if len(parts) == 4 and parts[2] == "apply" and method == "GET":
        ns = (parse_qs(parsed.query).get("namespace", ["apps-int"])[0] or "apps-int").strip()
        return self._send(200, k8s_client.list_managed_resources(parts[3], ns))
    if len(parts) == 4 and parts[2] == "apply" and method == "POST":
        _require_live_admin()
        body = self._read_json()
        _check_any_active_freeze(body["namespace"])
        res = k8s_client.apply_namespaced_resource(parts[3], body["namespace"], body["manifest"])
        plane._record_audit(actor, role, f"live.apply.{parts[3]}", "cluster", "live", f"{res['namespace']}/{res['name']}", None, res, "allowed", f"applied live {parts[3]} to cluster", None)
        plane.conn.commit()
        return self._send(200, res)
    if len(parts) == 6 and parts[2] == "apply" and method == "DELETE":
        _require_live_admin()
        _check_any_active_freeze(parts[4])
        res = k8s_client.delete_managed_resource(parts[3], parts[4], parts[5])
        plane._record_audit(actor, role, f"live.delete.{parts[3]}", "cluster", "live", f"{res['namespace']}/{res['name']}", None, res, "allowed", f"deleted live {parts[3]} from cluster", None)
        plane.conn.commit()
        return self._send(200, res)
    if parts[2] == "db-access":
        if parsed.path == "/v1/live/db-access/roles" and method == "GET":
            return self._send(200, vault_client.list_db_access_roles())
        if parsed.path == "/v1/live/db-access/issue" and method == "POST":
            _require_live_dev_or_admin()
            body = self._read_json()
            try:
                res = vault_client.issue_db_access_credentials(
                    str(body.get("role") or ""),
                    actor=actor,
                    caller_role=role,
                )
            except live_vault_ops.LiveVaultError as exc:
                return self._send(exc.status_code, {"error": str(exc)})
            audit_safe = {k: v for k, v in res.items() if k != "password"}
            plane._record_audit(
                actor, role, "live.db_access.issue", "cluster", "live",
                res["role"], None, audit_safe, "allowed",
                f"minted {res['privilege']} short-lived PostgreSQL login {res['username']} on {res['database']}", None,
            )
            plane.conn.commit()
            return self._send(201, res)
    if len(parts) == 6 and parts[2] == "vault" and parts[3] == "apps":
        app_slug, env_slug = parts[4], parts[5]
        q = parse_qs(parsed.query)
        subkey = (q.get("subkey", ["app"])[0] or "app").strip()
        if method == "GET":
            paths_res = vault_client.list_app_secret_paths(app_slug, env_slug)
            meta_res = vault_client.get_secret_metadata(app_slug, env_slug, subkey=subkey)
            return self._send(200, {
                "available": bool(paths_res.get("available")),
                "app": app_slug,
                "env": env_slug,
                "subkey": subkey,
                "paths": paths_res.get("paths") or [],
                "metadata": meta_res,
            })
        if method == "POST":
            _require_live_dev_or_admin()
            if env_slug == "prod":
                _require_live_admin()
            _check_any_active_freeze("apps" if env_slug == "prod" else f"apps-{env_slug}")
            body = self._read_json()
            target_subkey = str(body.get("subkey") or subkey or "app").strip()
            secrets_map = dict(body.get("secrets") or {})
            dotenv_raw = str(body.get("dotenv_text") or "").strip()
            if dotenv_raw:
                for raw_line in dotenv_raw.splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    secrets_map[k.strip()] = v.strip().strip('"').strip("'")
            res = vault_client.write_app_secrets(
                app_slug,
                env_slug,
                secrets_map,
                subkey=target_subkey,
                actor=actor,
                patch=_strict_bool(body, "patch", True),
            )
            plane._record_audit(
                actor, role, "live.vault.secret.write", "cluster", "live", res["path"], None,
                {"writtenKeys": res["writtenKeys"], "version": res["version"]},
                "allowed", f"wrote {len(res['writtenKeys'])} write-only secret key(s) to Vault", None,
            )
            plane.conn.commit()
            return self._send(200, res)
    if len(parts) == 7 and parts[2] == "vault" and parts[3] == "apps" and method == "DELETE":
        _require_live_admin()
        env_slug = parts[5]
        _check_any_active_freeze("apps" if env_slug == "prod" else f"apps-{env_slug}")
        res = vault_client.delete_app_secret_path(parts[4], env_slug, subkey=parts[6])
        plane._record_audit(actor, role, "live.vault.secret.delete", "cluster", "live", res["path"], None, res, "allowed", "deleted Vault application secret path", None)
        plane.conn.commit()
        return self._send(200, res)
    if len(parts) >= 4 and parts[2] == "iam":
        if parsed.path == "/v1/live/iam/oidc-status" and method == "GET":
            return self._send(200, kc_client.get_oidc_status())
        if parsed.path == "/v1/live/iam/security-audit" and method == "GET":
            if not kc_client.available:
                return self._send(200, {"available": False, "reason": "Keycloak Admin API not configured", "score": None, "findings": []})
            try:
                u_list = (kc_client.list_users(limit=100) or {}).get("users") or []
                oidc_st = kc_client.get_oidc_status() or {}
                enabled = [u for u in u_list if u.get("enabled")]
                disabled_with_grp = [u for u in u_list if not u.get("enabled") and (u.get("groups") or [])]
                admins = [u for u in enabled if any("admin" in str(g.get("name") or "").lower() for g in (u.get("groups") or []))]
                admins_no_mfa = [u.get("username") for u in admins if not u.get("totp")]
                users_no_mfa = [u.get("username") for u in enabled if not u.get("totp")]
                unverified = [u.get("username") for u in enabled if not u.get("emailVerified")]
                pending_act = [u.get("username") for u in enabled if (u.get("requiredActions") or [])]
                findings = []
                score = 100
                if admins_no_mfa:
                    score -= 30
                    findings.append({"severity": "critical", "control": "privileged-mfa", "detail": f"{len(admins_no_mfa)} privileged admin(s) without TOTP MFA: {', '.join(admins_no_mfa)}", "remediation": "Trigger CONFIGURE_TOTP required action in Live IAM"})
                if users_no_mfa:
                    score -= 15
                    findings.append({"severity": "warning", "control": "user-mfa-coverage", "detail": f"{len(users_no_mfa)}/{len(enabled)} enabled user(s) lack TOTP MFA", "remediation": "Enforce MFA enrollment across all human accounts"})
                if unverified:
                    score -= 10
                    findings.append({"severity": "warning", "control": "email-verification", "detail": f"{len(unverified)} enabled user(s) have unverified emails", "remediation": "Trigger VERIFY_EMAIL action"})
                if disabled_with_grp:
                    score -= 10
                    findings.append({"severity": "warning", "control": "dormant-group-members", "detail": f"{len(disabled_with_grp)} disabled user(s) still assigned to groups", "remediation": "Strip group memberships during offboarding"})
                if pending_act:
                    score -= 5
                    findings.append({"severity": "info", "control": "pending-required-actions", "detail": f"{len(pending_act)} user(s) have pending onboarding/security actions", "remediation": "Follow up with users to complete login actions"})
                if not oidc_st.get("discoveryReachable", True):
                    score -= 20
                    findings.append({"severity": "critical", "control": "oidc-discovery", "detail": "Keycloak OIDC discovery endpoint unreachable", "remediation": "Inspect Keycloak pod health and ingress"})
                return self._send(200, {
                    "available": True,
                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "score": max(0, score),
                    "summary": {
                        "totalUsers": len(u_list),
                        "enabledUsers": len(enabled),
                        "privilegedAdmins": len(admins),
                        "privilegedAdminsWithoutMfa": len(admins_no_mfa),
                        "mfaCoveragePct": round(((len(enabled) - len(users_no_mfa)) / len(enabled)) * 100.0, 1) if enabled else 100.0,
                        "findingsCount": len(findings),
                    },
                    "findings": findings,
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "score": None, "findings": []})
        if parsed.path == "/v1/live/iam/sessions/summary" and method == "GET":
            if not kc_client.available:
                return self._send(200, {"available": False, "summary": {}, "sessions": []})
            u_res = kc_client.list_users(limit=100)
            all_sess = []
            users_online = 0
            for u_item in (u_res.get("users") or []):
                uid = str(u_item.get("id") or "")
                if not uid or not u_item.get("enabled"):
                    continue
                try:
                    s_res = kc_client.list_user_sessions(uid)
                    s_items = s_res.get("sessions") or []
                    if s_items:
                        users_online += 1
                    for s_it in s_items:
                        all_sess.append({
                            "userId": uid,
                            "username": str(u_item.get("username") or ""),
                            "email": str(u_item.get("email") or ""),
                            "ipAddress": str(s_it.get("ipAddress") or ""),
                            "clients": s_it.get("clients") or [],
                            "startTimestamp": s_it.get("startTimestamp"),
                            "lastAccessTimestamp": s_it.get("lastAccessTimestamp"),
                        })
                except Exception:
                    pass
            all_sess.sort(key=lambda x: -(int(x.get("lastAccessTimestamp") or 0)))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeSessionsTotal": len(all_sess),
                    "usersOnline": users_online,
                    "uniqueIps": len({s["ipAddress"] for s in all_sess if s["ipAddress"]}),
                },
                "sessions": all_sess[:100],
            })
        _require_live_admin()
        if parsed.path == "/v1/live/iam/groups" and method == "GET":
            return self._send(200, kc_client.list_groups())
        if parsed.path == "/v1/live/iam/users" and method == "GET":
            q = parse_qs(parsed.query)
            search = (q.get("search", [""])[0] or "").strip()
            limit = int(q.get("limit", ["100"])[0] or "100")
            return self._send(200, kc_client.list_users(search=search, limit=limit))
        if len(parts) == 6 and parts[3] == "users" and parts[5] == "sessions" and method == "GET":
            return self._send(200, kc_client.list_user_sessions(parts[4]))
        if len(parts) == 6 and parts[3] == "users" and parts[5] == "logout" and method == "POST":
            res = kc_client.logout_user_sessions(parts[4], actor_email=actor)
            plane._record_audit(actor, role, "live.iam.user.logout", "cluster", "live", res["username"] or parts[4], None, res, "allowed", "revoked all active Keycloak SSO sessions", None)
            plane.conn.commit()
            return self._send(200, res)
        if parsed.path == "/v1/live/iam/users" and method == "POST":
            body = self._read_json()
            res = kc_client.invite_user(
                username=str(body.get("username") or ""),
                email=str(body.get("email") or ""),
                first_name=str(body.get("firstName") or ""),
                last_name=str(body.get("lastName") or ""),
                group_ids=list(body.get("groupIds") or []),
                require_totp=_strict_bool(body, "requireTotp", True),
                send_email=_strict_bool(body, "sendEmail", True),
            )
            plane._record_audit(actor, role, "live.iam.user.invite", "cluster", "live", res["username"], None, res, "allowed", "invited user in live Keycloak", None)
            plane.conn.commit()
            return self._send(201, res)
        if len(parts) == 6 and parts[3] == "users" and parts[5] == "enabled" and method == "POST":
            body = self._read_json()
            res = kc_client.set_user_enabled(parts[4], _strict_bool(body, "enabled", True), actor_email=actor)
            plane._record_audit(actor, role, "live.iam.user.enabled", "cluster", "live", res["username"] or parts[4], None, res, "allowed", f"set Keycloak user enabled={res['enabled']}", None)
            plane.conn.commit()
            return self._send(200, res)
        if len(parts) == 6 and parts[3] == "users" and parts[5] == "actions" and method == "POST":
            body = self._read_json()
            res = kc_client.trigger_user_actions(
                parts[4], list(body.get("actions") or ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]),
                send_email=_strict_bool(body, "sendEmail", True),
            )
            plane._record_audit(actor, role, "live.iam.user.actions", "cluster", "live", res["username"] or parts[4], None, res, "allowed", "triggered Keycloak required actions", None)
            plane.conn.commit()
            return self._send(200, res)
        if len(parts) == 7 and parts[3] == "users" and parts[5] == "groups" and method in ("PUT", "DELETE"):
            member = method == "PUT"
            res = kc_client.set_user_group(parts[4], parts[6], member=member, actor_email=actor)
            plane._record_audit(actor, role, "live.iam.group.membership", "cluster", "live", f"{parts[4]}/{parts[6]}", None, res, "allowed", f"{'added' if member else 'removed'} user group membership in Keycloak", None)
            plane.conn.commit()
            return self._send(200, res)
    if len(parts) >= 4 and parts[2] == "gitlab":
        if parsed.path == "/v1/live/gitlab/releases" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
            try:
                return self._send(200, gl_client.list_release_tags())
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
        if parsed.path == "/v1/live/gitlab/branches" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
            try:
                return self._send(200, gl_client.audit_branch_hygiene())
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
        if parsed.path == "/v1/live/gitlab/hygiene" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
            try:
                projs = (gl_client.list_projects() or {}).get("projects") or []
                pub_cnt = sum(1 for p in projs if str(p.get("visibility") or "").lower() == "public")
                arch_cnt = sum(1 for p in projs if p.get("archived"))
                return self._send(200, {
                    "available": True,
                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "summary": {
                        "projectsTotal": len(projs),
                        "publicExposureCount": pub_cnt,
                        "archivedCount": arch_cnt,
                        "privateOnlyCompliant": pub_cnt == 0,
                    },
                    "projects": [
                        {
                            "project": p.get("pathWithNamespace") or p.get("name", ""),
                            "visibility": p.get("visibility", "private"),
                            "defaultBranch": p.get("defaultBranch", "main"),
                            "archived": bool(p.get("archived")),
                            "lastActivityAt": p.get("lastActivityAt", ""),
                        }
                        for p in projs
                    ],
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
        if parsed.path == "/v1/live/gitlab/ci/failures" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": [], "recentFailures": []})
            try:
                pl_all = gl_client.list_pipelines(per_project=10) or {}
                pls = pl_all.get("pipelines") or []
                proj_map: dict[str, dict[str, Any]] = {}
                fails: list[dict[str, Any]] = []
                for p in pls:
                    pn = str(p.get("project") or p.get("projectPath") or "unknown")
                    st_p = str(p.get("status") or "").lower()
                    pr = proj_map.setdefault(pn, {"project": pn, "total": 0, "success": 0, "failed": 0, "canceled": 0, "running": 0})
                    pr["total"] += 1
                    if st_p == "success":
                        pr["success"] += 1
                    elif st_p == "failed":
                        pr["failed"] += 1
                        fails.append({
                            "id": p.get("pipelineId") or p.get("id"),
                            "projectId": p.get("projectId"),
                            "project": pn,
                            "ref": p.get("ref", ""),
                            "sha": str(p.get("sha") or "")[:8],
                            "createdAt": p.get("createdAt") or p.get("updatedAt") or "",
                            "webUrl": p.get("webUrl") or "",
                        })
                    elif st_p == "canceled":
                        pr["canceled"] += 1
                    elif st_p in ("running", "pending", "created"):
                        pr["running"] += 1
                proj_rows = []
                for pr in proj_map.values():
                    done = pr["success"] + pr["failed"]
                    pr["successRatePct"] = round((pr["success"] / done) * 100.0, 1) if done else 100.0
                    proj_rows.append(pr)
                proj_rows.sort(key=lambda x: (-x["failed"], x["successRatePct"], x["project"]))
                tot_done = sum(x["success"] + x["failed"] for x in proj_rows)
                tot_ok = sum(x["success"] for x in proj_rows)
                return self._send(200, {
                    "available": True,
                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "summary": {
                        "pipelinesScanned": len(pls),
                        "failedCount": len(fails),
                        "projectsTracked": len(proj_rows),
                        "overallSuccessRatePct": round((tot_ok / tot_done) * 100.0, 1) if tot_done else 100.0,
                    },
                    "projects": proj_rows,
                    "recentFailures": fails[:30],
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": [], "recentFailures": []})
        if parsed.path == "/v1/live/gitlab/mrs/audit" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab credentials not configured", "summary": {}, "mergeRequests": []})
            try:
                mr_res = gl_client.list_merge_requests(state="opened")
                now_dt = datetime.now(timezone.utc)
                mrs_out = []
                stale_cnt = draft_cnt = 0
                authors: dict[str, int] = {}
                for m in (mr_res.get("mergeRequests") or []):
                    upd = str(m.get("updatedAt") or "")
                    age_d = None
                    if upd:
                        try:
                            age_d = round((now_dt - datetime.fromisoformat(upd.replace("Z", "+00:00"))).total_seconds() / 86400.0, 1)
                        except ValueError:
                            age_d = None
                    title = str(m.get("title") or "")
                    is_draft = title.lower().startswith(("draft:", "wip:"))
                    is_stale = age_d is not None and age_d >= 7.0
                    if is_stale:
                        stale_cnt += 1
                    if is_draft:
                        draft_cnt += 1
                    au = str(m.get("author") or "unknown")
                    authors[au] = authors.get(au, 0) + 1
                    mrs_out.append({
                        "id": m.get("id"),
                        "iid": m.get("iid"),
                        "projectId": m.get("projectId"),
                        "title": title,
                        "author": au,
                        "sourceBranch": m.get("sourceBranch"),
                        "targetBranch": m.get("targetBranch"),
                        "webUrl": m.get("webUrl"),
                        "updatedAt": upd,
                        "ageDays": age_d,
                        "draft": is_draft,
                        "stale": is_stale,
                    })
                mrs_out.sort(key=lambda x: (not x["stale"], -(x["ageDays"] or 0.0)))
                return self._send(200, {
                    "available": True,
                    "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "summary": {
                        "openTotal": len(mrs_out),
                        "staleOver7d": stale_cnt,
                        "draftCount": draft_cnt,
                        "activeAuthors": len(authors),
                    },
                    "mergeRequests": mrs_out,
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mergeRequests": []})
        if parsed.path == "/v1/live/gitlab/runners" and method == "GET":
            if not prom_base:
                return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "runners": []})
            try:
                conc_rows = _query_prom_instant("gitlab_runner_concurrent") or []
                active_rows = _query_prom_instant("sum by (pod, instance) (gitlab_runner_jobs)") or []
                active_map = {str((r.get("metric") or {}).get("pod") or (r.get("metric") or {}).get("instance") or ""): int(round(float(r["value"][1]))) for r in active_rows}
                runners_out = []
                for r in conc_rows:
                    m = r.get("metric") or {}
                    pod_nm = str(m.get("pod") or m.get("instance") or "runner")
                    slots = int(round(float(r["value"][1])))
                    runners_out.append({
                        "runner": pod_nm,
                        "namespace": str(m.get("namespace") or ""),
                        "concurrentSlots": slots,
                        "activeJobs": active_map.get(pod_nm, 0),
                    })
                runners_out.sort(key=lambda x: x["runner"])

                def _pr(expr):
                    rows = _query_prom_instant(expr) or []
                    if not rows:
                        return None
                    v = float(rows[0]["value"][1])
                    return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                jobs_24h = _pr("sum(increase(gitlab_runner_jobs_total[24h]))")
                fail_24h = _pr("sum(increase(gitlab_runner_failed_jobs_total[24h]))")
                q_p90 = _pr("histogram_quantile(0.90, sum by (le) (rate(gitlab_runner_job_queue_duration_seconds_bucket[6h])))")
                j_tot = int(round(jobs_24h)) if jobs_24h is not None else 0
                j_fail = int(round(fail_24h)) if fail_24h is not None else 0
                pass_pct = round(((max(0, j_tot - j_fail)) / j_tot) * 100.0, 1) if j_tot > 0 else 100.0
                return self._send(200, {
                    "available": True,
                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "summary": {
                        "runnerPools": len(runners_out),
                        "totalSlots": sum(x["concurrentSlots"] for x in runners_out),
                        "activeJobs": sum(x["activeJobs"] for x in runners_out),
                        "jobs24h": j_tot,
                        "failedJobs24h": j_fail,
                        "passRate24hPct": pass_pct,
                        "queueP90Seconds": round(q_p90, 1) if q_p90 is not None else None,
                    },
                    "runners": runners_out,
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "runners": []})
        if parsed.path == "/v1/live/gitlab/projects" and method == "GET":
            search = (parse_qs(parsed.query).get("search", [""])[0] or "").strip()
            return self._send(200, gl_client.list_projects(search=search))
        if parsed.path == "/v1/live/gitlab/merge-requests" and method == "GET":
            st_f = (parse_qs(parsed.query).get("state", ["opened"])[0] or "opened").strip()
            return self._send(200, gl_client.list_merge_requests(state=st_f))
        if parsed.path == "/v1/live/gitlab/pipelines" and method == "GET":
            pp = max(1, min(50, int((parse_qs(parsed.query).get("per_project", ["4"])[0] or "4"))))
            return self._send(200, gl_client.list_pipelines(per_project=pp))
        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "jobs" and method == "GET":
            pid_i, pipe_i = int(parts[4]), int(parts[5])
            if pid_i <= 0 or pipe_i <= 0:
                return self._send(400, {"error": "GitLab project_id and pipeline_id must be positive integers"})
            return self._send(200, gl_client.list_pipeline_jobs(pid_i, pipe_i))
        if len(parts) == 8 and parts[3] == "projects" and parts[5] == "jobs" and parts[7] == "trace" and method == "GET":
            pid_i, jid_i = int(parts[4]), int(parts[6])
            if pid_i <= 0 or jid_i <= 0:
                return self._send(400, {"error": "GitLab project_id and job_id must be positive integers"})
            return self._send(200, gl_client.get_job_trace(pid_i, jid_i))
        if parsed.path == "/v1/live/gitlab/registry/hygiene" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API credentials not configured", "summary": {}, "repositories": []})
            try:
                reg_r = gl_client.list_registry_repositories(limit=100)
                imgs_r = k8s_client.list_running_images() if k8s_client.available else {"images": []}
                running_by_repo: dict[str, int] = {}
                for img in (imgs_r.get("images") or []):
                    raw_img = str(img.get("image") or "")
                    repo_part = raw_img.split("@", 1)[0]
                    if ":" in repo_part.split("/")[-1]:
                        repo_part = repo_part.rsplit(":", 1)[0]
                    running_by_repo[repo_part.lower()] = running_by_repo.get(repo_part.lower(), 0) + int(img.get("podCount") or 1)
                repos_out = []
                active_app = unused_app = cache_cnt = pods_sov = 0
                for r in (reg_r.get("repositories") or []):
                    loc = str(r.get("location") or "").lower()
                    pc = running_by_repo.get(loc, 0)
                    is_c = bool(r.get("isCache"))
                    if is_c:
                        st_r = "build-cache"
                        cache_cnt += 1
                    elif pc > 0:
                        st_r = "active-in-cluster"
                        active_app += 1
                        pods_sov += pc
                    else:
                        st_r = "unused-in-cluster"
                        unused_app += 1
                    repos_out.append({
                        "id": r.get("id"),
                        "projectId": r.get("projectId"),
                        "path": r.get("path"),
                        "location": r.get("location"),
                        "isCache": is_c,
                        "activeInCluster": pc > 0,
                        "activePodCount": pc,
                        "status": st_r,
                    })
                rank_r = {"unused-in-cluster": 0, "active-in-cluster": 1, "build-cache": 2}
                repos_out.sort(key=lambda x: (rank_r.get(x["status"], 9), x["path"]))
                return self._send(200, {
                    "available": True,
                    "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "summary": {
                        "repositoriesTotal": len(repos_out),
                        "activeAppRepos": active_app,
                        "unusedAppRepos": unused_app,
                        "cacheRepos": cache_cnt,
                        "activeClusterPodsUsingRegistry": pods_sov,
                    },
                    "repositories": repos_out,
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "repositories": []})
        if parsed.path == "/v1/live/gitlab/registry" and method == "GET":
            reg = gl_client.list_registry_repositories()
            gc_info = {"metricsAvailable": False}
            if prom_base:
                try:
                    up_r = _query_prom_instant('up{job="gitlab-registry"}') or []
                    runs_r = _query_prom_instant("sum(registry_gc_runs_total)") or []
                    gc_info = {
                        "metricsAvailable": bool(up_r),
                        "registryUp": bool(up_r and float(up_r[0]["value"][1]) >= 1.0),
                        "onlineGcRunsTotal": int(float(runs_r[0]["value"][1])) if runs_r else 0,
                    }
                except Exception:
                    gc_info = {"metricsAvailable": False}
            reg["onlineGc"] = gc_info
            return self._send(200, reg)
        if len(parts) == 7 and parts[3] == "registry" and parts[6] == "tags" and method == "GET":
            return self._send(200, gl_client.list_registry_tags(int(parts[4]), int(parts[5])))
        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "retry" and method == "POST":
            _require_live_dev_or_admin()
            res = gl_client.retry_pipeline(int(parts[4]), int(parts[5]))
            plane._record_audit(
                actor, role, "live.gitlab.pipeline.retry", "cluster", "gitlab",
                f"project:{parts[4]}/pipeline:{parts[5]}", None, res, "allowed", "retried live GitLab CI pipeline", None,
            )
            plane.conn.commit()
            return self._send(200, res)
        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "cancel" and method == "POST":
            _require_live_dev_or_admin()
            res = gl_client.cancel_pipeline(int(parts[4]), int(parts[5]))
            plane._record_audit(
                actor, role, "live.gitlab.pipeline.cancel", "cluster", "gitlab",
                f"project:{parts[4]}/pipeline:{parts[5]}", None, res, "allowed", "canceled live GitLab CI pipeline", None,
            )
            plane.conn.commit()
            return self._send(200, res)
        if len(parts) == 6 and parts[3] == "projects" and parts[5] == "pipeline" and method == "POST":
            _require_live_dev_or_admin()
            body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
            ref = str((body or {}).get("ref") or "main").strip()
            res = gl_client.trigger_pipeline(int(parts[4]), ref=ref)
            plane._record_audit(
                actor, role, "live.gitlab.pipeline.trigger", "cluster", "gitlab",
                f"project:{parts[4]}@{ref}", None, res, "allowed", f"triggered live GitLab CI pipeline #{res.get('pipelineId')}", None,
            )
            plane.conn.commit()
            return self._send(201, res)
        if parsed.path == "/v1/live/gitlab/module-mr" and method == "POST":
            _require_live_admin()
            _check_any_active_freeze("prod")
            body = self._read_json()
            res = gl_client.open_module_toggle_mr(
                str(body.get("module") or ""),
                str(body.get("values_toggle") or ""),
                enabled=_strict_bool(body, "enabled", True),
                actor=actor,
                target_branch=str(body.get("target_branch") or "main"),
            )
            plane._record_audit(actor, role, "live.gitlab.module_mr", "cluster", "live", res["sourceBranch"], None, res, "allowed", f"opened GitLab MR !{res['iid']} for platform module", None)
            plane.conn.commit()
            return self._send(201, res)
        if parsed.path == "/v1/live/gitlab/onboard-mr" and method == "POST":
            _require_live_dev_or_admin()
            _check_any_active_freeze("int")
            body = self._read_json()
            res = gl_client.open_app_onboarding_mr(
                body["project"],
                app_name=str(body.get("app_name") or ""),
                swirl_app_yaml=str(body.get("swirl_app_yaml") or ""),
                gitlab_ci_yaml=str(body.get("gitlab_ci_yaml") or ""),
                actor=actor,
                target_branch=str(body.get("target_branch") or "main"),
            )
            plane._record_audit(actor, role, "live.gitlab.onboard_mr", "cluster", "live", res["sourceBranch"], None, res, "allowed", f"opened GitLab onboarding MR !{res['iid']}", None)
            plane.conn.commit()
            return self._send(201, res)
        if parsed.path == "/v1/live/gitlab/observability-mr" and method == "POST":
            _require_live_dev_or_admin()
            _check_any_active_freeze("prod")
            body = self._read_json()
            res = gl_client.open_observability_mr(
                kind=str(body.get("kind") or ""),
                name=str(body.get("name") or ""),
                yaml_content=str(body.get("yaml") or ""),
                actor=actor,
                target_branch=str(body.get("target_branch") or "main"),
            )
            plane._record_audit(
                actor, role, "live.gitlab.observability_mr", "cluster", "live",
                res["sourceBranch"], None, res, "allowed",
                f"opened GitOps MR !{res['iid']} for {body.get('kind')}/{body.get('name')}", None,
            )
            plane.conn.commit()
            return self._send(201, res)
    if parsed.path == "/v1/live/previews":
        if method == "GET":
            return self._send(200, k8s_client.list_ephemeral_preview_namespaces())
        if method == "POST":
            _require_live_dev_or_admin()
            _check_any_active_freeze("int")
            body = self._read_json()
            res = k8s_client.create_ephemeral_preview_namespace(
                str(body.get("app_name") or ""),
                _strict_int(body, "mr_number", 0),
                ttl_hours=_strict_int(body, "ttl_hours", 48),
                actor=actor,
            )
            plane._record_audit(actor, role, "live.preview.create", "cluster", "live", res["namespace"], None, res, "allowed", f"created live ephemeral preview namespace {res['namespace']}", None)
            plane.conn.commit()
            live_webhook_worker.dispatch_matching_webhooks(
                plane, event="preview.created", env="int", app=res["app"], actor=actor,
                message=f"Created ephemeral preview namespace {res['namespace']} (expires {res['expiresAt']})",
                transport=webhook_transport,
            )
            return self._send(201, res)
    if len(parts) == 4 and parts[2] == "previews" and method == "DELETE":
        _require_live_dev_or_admin()
        res = k8s_client.delete_ephemeral_preview_namespace(parts[3])
        plane._record_audit(actor, role, "live.preview.delete", "cluster", "live", res["namespace"], None, res, "allowed", f"deleted live ephemeral preview namespace {res['namespace']}", None)
        plane.conn.commit()
        live_webhook_worker.dispatch_matching_webhooks(
            plane, event="preview.removed", env="int", app=res["namespace"], actor=actor,
            message=f"Deleted ephemeral preview namespace {res['namespace']}",
            transport=webhook_transport,
        )
        return self._send(200, res)
    return False
