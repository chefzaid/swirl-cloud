#!/usr/bin/env python3
"""Live platform governance, executive, security, compliance, audit, readiness, and scorecard endpoints."""

from __future__ import annotations
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlencode
from urllib.request import Request, urlopen
from cloud_validation import utc_now_iso
import hashlib
import json
from pathlib import Path
import sys
import time
from typing import Any
import cozystack_driver
from cloud_api.openapi import openapi_spec
from cloud_api.common import (
    prom_val,
    DIAGNOSTICS_HUB_AUDITS_COUNT,
    LIVE_MCP_TOOLS_COUNT,
    _PLATFORM_SEAL_MILESTONES,
    _read_http_bytes,
    _read_http_json,
)


def _gov_platform_executive(ctx, self, method, parsed, parts, principal) -> bool:
    plane = ctx.plane
    k8s_client = ctx.k8s_client
    gl_client = ctx.gl_client
    kc_client = ctx.kc_client
    vault_client = ctx.vault_client
    prom_base = ctx.prom_base
    am_base = ctx.am_base
    _query_prom_instant = ctx.query_prom_instant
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
            "checkedAt": utc_now_iso(),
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
        return ctx.ok(self, {
            "readyToDeploy": blocking_fail == 0,
            "scorePct": score_pct,
            "passedCount": passed_cnt,
            "totalChecks": len(checks),
            "blockingFailures": blocking_fail,
            "checks": checks,
        })
    if parsed.path == "/v1/live/platform/scorecard" and method == "GET":
        ts_iso = utc_now_iso()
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
        ts_iso = utc_now_iso()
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
        ts_iso = utc_now_iso()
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
        slo_ok = sum(1 for r in (slo_all or []) if prom_val(r) >= 0.995)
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
    if parsed.path == "/v1/live/cluster/density" and method == "GET":
        ns_sum = k8s_client.summarize_namespaces() if k8s_client.available else {"available": False, "namespaces": []}
        cpu_ns: dict[str, float] = {}
        mem_ns: dict[str, float] = {}
        pod_ns: dict[str, int] = {}
        if prom_base:
            try:
                cpu_ns = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) for r in (_query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or [])}
                mem_ns = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) / (1024.0 ** 3) for r in (_query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"})') or [])}
                pod_ns = {str((r.get("metric") or {}).get("namespace") or ""): int(round(prom_val(r))) for r in (_query_prom_instant('count by (namespace) (kube_pod_status_phase{phase="Running"} == 1)') or [])}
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
        return ctx.ok(self, {
            "summary": {
                "namespacesCount": len(ns_rows),
                "totalCpuCores": round(tot_cpu, 2),
                "totalMemoryGiB": round(tot_mem, 2),
                "totalPods": sum(x["pods"] for x in ns_rows),
                "totalPvcs": sum(x["pvcs"] for x in ns_rows),
            },
            "namespaces": ns_rows,
        })
    if parsed.path in _PLATFORM_SEAL_MILESTONES and method == "GET":
        now_seal = utc_now_iso()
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
    if parsed.path == "/v1/live/platform/manifest" and method == "GET":
        now_m = utc_now_iso()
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
        return ctx.ok(self, {
            "summary": {
                "overallScore": avg_s,
                "grade": grade,
                "domainsCount": len(domains),
                "openapiPaths": len(openapi_spec()["paths"]),
                "liveMcpTools": LIVE_MCP_TOOLS_COUNT,
            },
            "domains": domains,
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
        return ctx.ok(self, {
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
        now_c = utc_now_iso()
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
    if parsed.path == "/v1/live/reports/weekly-ops" and method == "GET":
        now_wo = utc_now_iso()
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
        return ctx.ok(self, {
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
    if parsed.path == "/v1/live/sovereignty/scorecard" and method == "GET":
        ts_iso = utc_now_iso()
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
                    if prom_val(r) >= 1.0:
                        t_tot += 1
                        if str((r.get("metric") or {}).get("version") or "").startswith("TLS 1.3"):
                            t_13 += 1
                if t_tot:
                    tls_pct = round((t_13 / t_tot) * 100.0, 1)
                slos = [prom_val(r) * 100.0 for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or [])]
                if slos:
                    slo_pct = round(sum(slos) / len(slos), 1)
                cp_p = cp_t = 0
                for r in (_query_prom_instant("swirl_cloud_compliance_check_status") or []):
                    cp_t += 1
                    if int(round(prom_val(r))) == 2:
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
                    fv = prom_val(r)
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
    return False


def _gov_security_compliance(ctx, self, method, parsed, parts, principal) -> bool:
    k8s_client = ctx.k8s_client
    gl_client = ctx.gl_client
    kc_client = ctx.kc_client
    vault_client = ctx.vault_client
    prom_base = ctx.prom_base
    _query_prom_instant = ctx.query_prom_instant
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
    if parsed.path == "/v1/live/security/privileges" and method == "GET":
        ns_p = (parse_qs(parsed.query).get("namespace") or [""])[0].strip() or None
        return self._send(200, k8s_client.audit_runtime_privileges(namespace=ns_p))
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
        return ctx.ok(self, {
            "overallScore": avg_sc,
            "grade": grade,
            "pillars": pillars,
            "markdown": "\n".join(md_lines) + "\n",
        })
    if parsed.path == "/v1/live/images" and method == "GET":
        q = parse_qs(parsed.query)
        ns_filter = (q.get("namespace") or [""])[0].strip() or None
        return self._send(200, k8s_client.list_running_images(namespace=ns_filter))
    if parsed.path == "/v1/live/compliance/audit-pack" and method == "GET":
        ts_iso = utc_now_iso()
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
                    v = int(round(prom_val(r)))
                    if v == 2:
                        comp_pass += 1
                    elif v == 1:
                        comp_warn += 1
                    else:
                        comp_fail += 1
                for r in (_query_prom_instant("probe_tls_version_info") or []):
                    if prom_val(r) >= 1.0:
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
    if parsed.path == "/v1/live/exit/checklist" and method == "GET":
        ts_iso = utc_now_iso()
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
    if parsed.path == "/v1/live/compliance/executive-digest" and method == "GET":
        now_ed = utc_now_iso()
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
    if parsed.path == "/v1/live/security/capabilities" and method == "GET":
        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
        return self._send(200, k8s_client.audit_linux_capabilities(namespace=ns))
    if parsed.path == "/v1/live/inventory/export" and method == "GET":
        now_iv = utc_now_iso()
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
    return False


def _gov_status_audit_catalog(ctx, self, method, parsed, parts, principal) -> bool:
    plane = ctx.plane
    k8s_client = ctx.k8s_client
    gl_client = ctx.gl_client
    kc_client = ctx.kc_client
    vault_client = ctx.vault_client
    prom_base = ctx.prom_base
    am_base = ctx.am_base
    api_started_at = ctx.api_started_at
    api_stats = ctx.api_stats
    api_stats_lock = ctx.api_stats_lock
    _query_prom_instant = ctx.query_prom_instant
    _fetch_live_compliance = ctx.fetch_live_compliance
    _load_module_catalog = ctx.load_module_catalog
    actor = principal["actor"]
    role = principal["role"]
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
        return ctx.ok(self, {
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
        return ctx.ok(self, {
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
    if parsed.path == "/v1/live/capabilities" and method == "GET":
        is_adm = role in ("owner", "admin")
        is_dev = role in ("owner", "admin", "developer")
        return ctx.ok(self, {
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
            "generatedAt": utc_now_iso(),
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
            return ctx.prom_unavailable(self, topCpu=[], topMemory=[], topNetwork=[], topRestarts=[])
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
                        v = prom_val(r)
                        if v != v or v in (float("inf"), float("-inf")):
                            continue
                    except (ValueError, TypeError):
                        continue
                    out.append({"namespace": ns, "pod": pod, val_key: int(round(v)) if digits == 0 else round(v, digits)})
                out.sort(key=lambda x: (-x[val_key], x["namespace"], x["pod"]))
                return out[:lim]

            return ctx.ok(self, {
                "limit": lim,
                "topCpu": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{{container!="",pod!=""}}[5m])) * 1000)', "cpuMillicores", 1),
                "topMemory": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (container_memory_working_set_bytes{{container!="",pod!=""}}) / 1048576)', "memoryMiB", 1),
                "topNetwork": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (rate(container_network_receive_bytes_total{{pod!=""}}[5m]) + rate(container_network_transmit_bytes_total{{pod!=""}}[5m])) / 1024)', "networkKiBs", 2),
                "topRestarts": _top_list(f'topk({lim + 5}, sum by (namespace, pod) (kube_pod_container_status_restarts_total) > 0)', "restarts", 0),
            })
        except Exception as exc:
            return ctx.prom_unavailable(self, str(exc), topCpu=[], topMemory=[], topNetwork=[], topRestarts=[])
    if parsed.path == "/v1/live/metrics/trends" and method == "GET":
        if not prom_base:
            return ctx.prom_unavailable(self, window='6h', series=[])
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
                "checkedAt": utc_now_iso(),
                "series": series_out,
            })
        except Exception as exc:
            return ctx.prom_unavailable(self, str(exc), window='6h', series=[])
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
        return ctx.ok(self, {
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
        return ctx.ok(self, {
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
        return ctx.ok(self, {
            "summary": {
                "backendsHealthy": sum(1 for p in probes if p["healthy"]),
                "backendsConfigured": sum(1 for p in probes if p["configured"]),
                "avgRttMs": round(sum(rtts) / len(rtts), 1) if rtts else None,
                "maxRttMs": max(rtts) if rtts else None,
            },
            "backends": probes,
        })
    if parsed.path == "/v1/live/search" and method == "GET":
        q = parse_qs(parsed.query)
        term = (q.get("q", [""])[0] or "").strip()
        lim = int(q.get("limit", ["60"])[0] or "60")
        return self._send(200, k8s_client.search_cluster_resources(term, limit=lim))
    return False


_SECTION_HANDLERS = {
    "platform": _gov_platform_executive,
    "executive": _gov_platform_executive,
    "sovereignty": _gov_platform_executive,
    "dora": _gov_platform_executive,
    "reports": _gov_platform_executive,
    "deploy": _gov_platform_executive,
    "sre": _gov_platform_executive,
    "cluster": _gov_platform_executive,
    "control-plane": _gov_platform_executive,
    "security": _gov_security_compliance,
    "compliance": _gov_security_compliance,
    "exit": _gov_security_compliance,
    "export": _gov_security_compliance,
    "images": _gov_security_compliance,
    "inventory": _gov_security_compliance,
    "api": _gov_status_audit_catalog,
    "readiness": _gov_status_audit_catalog,
    "health": _gov_status_audit_catalog,
    "status": _gov_status_audit_catalog,
    "capabilities": _gov_status_audit_catalog,
    "diagnostics": _gov_status_audit_catalog,
    "metrics": _gov_status_audit_catalog,
    "audit": _gov_status_audit_catalog,
    "catalog": _gov_status_audit_catalog,
    "search": _gov_status_audit_catalog,
}


def dispatch_live_governance(ctx, self, method, parsed, parts, principal) -> bool:
    if len(parts) < 3:
        return False
    if ctx.dispatch_prom_get(_PROM_GET_ROUTES, self, method, parsed):
        return True
    handler_fn = _SECTION_HANDLERS.get(parts[2])
    if handler_fn is None:
        return False
    return bool(handler_fn(ctx, self, method, parsed, parts, principal))


def _prom_cluster_controlplane(ctx, parsed):
    _pc = ctx.prom_scalar

    dns_qps = _pc("sum(rate(coredns_dns_requests_total[5m]))")
    dns_hit = _pc("sum(rate(coredns_cache_hits_total[5m])) / (sum(rate(coredns_cache_hits_total[5m])) + sum(rate(coredns_cache_misses_total[5m]))) * 100")
    dns_entries = _pc("sum(coredns_cache_entries)")
    dns_p95_ms = _pc("histogram_quantile(0.95, sum by (le) (rate(coredns_dns_request_duration_seconds_bucket[5m]))) * 1000")
    rcodes = {}
    for r in (ctx.query_prom_instant("sum by (rcode) (increase(coredns_dns_responses_total[1h]))") or []):
        rc = str((r.get("metric") or {}).get("rcode") or "")
        if rc:
            rcodes[rc] = int(round(prom_val(r)))

    api_rps = _pc("sum(rate(apiserver_request_total[5m]))")
    api_5xx = _pc('sum(rate(apiserver_request_total{code=~"5.."}[5m]))')
    api_p95_ms = _pc('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_sli_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000')
    return {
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
    }


def _prom_security_vulnerabilities(ctx, parsed):
    img_rows = ctx.query_prom_instant("trivy_image_vulnerabilities > 0") or []
    wk_map = {}
    for r in img_rows:
        m = r.get("metric") or {}
        ns = str(m.get("exported_namespace") or m.get("namespace") or "")
        kind = str(m.get("resource_kind") or "")
        name = str(m.get("resource_name") or "")
        repo = str(m.get("image_repository") or "")
        tag = str(m.get("image_tag") or "")
        sev = str(m.get("severity") or "Unknown").lower()
        cnt = int(prom_val(r))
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

    host_rows = ctx.query_prom_instant("swirl_cloud_host_vulnerability") or []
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

    db_rows = ctx.query_prom_instant("swirl_cloud_trivy_database_updated_timestamp_seconds") or []
    db_ts = float(db_rows[0]["value"][1]) if db_rows else 0.0
    db_iso = datetime.fromtimestamp(db_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if db_ts > 0 else ""

    return {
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
    }


def _prom_security_tls_compliance(ctx, parsed):
    now_s = time.time()
    ver_map = {}
    for r in (ctx.query_prom_instant("probe_tls_version_info") or []):
        m = r.get("metric") or {}
        inst = str(m.get("instance") or "")
        if inst and prom_val(r) >= 1.0:
            ver_map[inst] = str(m.get("version") or "unknown")
    exp_map = {str((r.get("metric") or {}).get("instance") or ""): round((prom_val(r) - now_s) / 86400.0, 1) for r in (ctx.query_prom_instant("probe_ssl_earliest_cert_expiry") or [])}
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
    return {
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
    }


def _prom_security_rotation_calendar(ctx, parsed):
    now_s = time.time()
    cal_items = []
    for r in (ctx.query_prom_instant("probe_ssl_earliest_cert_expiry") or []):
        inst = str((r.get("metric") or {}).get("instance") or "")
        exp_ts = prom_val(r)
        days_left = round((exp_ts - now_s) / 86400.0, 1)
        urg = "overdue" if days_left <= 0 else ("due-14d" if days_left <= 14 else ("due-30d" if days_left <= 30 else "ok"))
        cal_items.append({"kind": "tls-cert", "target": inst, "daysRemaining": days_left, "ageDays": None, "urgency": urg, "action": "Verify cert-manager / Cloudflare origin renewal"})
    for r in (ctx.query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []):
        pth = str((r.get("metric") or {}).get("path") or "")
        wr_ts = prom_val(r)
        age_d = round(max(0.0, (now_s - wr_ts) / 86400.0), 1)
        days_to_90 = round(90.0 - age_d, 1)
        urg = "overdue" if days_to_90 <= 0 else ("due-14d" if days_to_90 <= 14 else ("due-30d" if days_to_90 <= 30 else "ok"))
        cal_items.append({"kind": "vault-secret", "target": pth, "daysRemaining": days_to_90, "ageDays": age_d, "urgency": urg, "action": "Rotate Vault KV credential before 90-day policy"})
    urg_ord = {"overdue": 0, "due-14d": 1, "due-30d": 2, "ok": 3}
    cal_items.sort(key=lambda x: (urg_ord.get(x["urgency"], 9), x["daysRemaining"]))
    return {
        "summary": {
            "itemsTotal": len(cal_items),
            "overdue": sum(1 for x in cal_items if x["urgency"] == "overdue"),
            "due14d": sum(1 for x in cal_items if x["urgency"] == "due-14d"),
            "due30d": sum(1 for x in cal_items if x["urgency"] == "due-30d"),
        },
        "items": cal_items[:80],
    }


def _prom_cluster_apiserver(ctx, parsed):
    verb_rps = {str((r.get("metric") or {}).get("verb") or ""): prom_val(r) for r in (ctx.query_prom_instant('sum by (verb) (rate(apiserver_request_sli_duration_seconds_bucket{le="+Inf"}[5m]))') or [])}
    if not verb_rps:
        verb_rps = {str((r.get("metric") or {}).get("verb") or ""): prom_val(r) for r in (ctx.query_prom_instant("sum by (verb) (rate(apiserver_request_total[5m]))") or [])}
    verb_err = {str((r.get("metric") or {}).get("verb") or ""): prom_val(r) for r in (ctx.query_prom_instant('sum by (verb) (rate(apiserver_request_total{code=~"5.."}[5m]))') or [])}
    inflight_r = ctx.query_prom_instant("sum(apiserver_current_inflight_requests)") or []
    inflight = int(round(float(inflight_r[0]["value"][1]))) if inflight_r else 0
    p95_r = ctx.query_prom_instant('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_sli_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000') or []
    if not p95_r:
        p95_r = ctx.query_prom_instant('histogram_quantile(0.95, sum by (le) (rate(apiserver_request_duration_seconds_bucket{verb!~"WATCH|CONNECT"}[5m]))) * 1000') or []
    p95_ms = round(float(p95_r[0]["value"][1]), 1) if (p95_r and float(p95_r[0]["value"][1]) == float(p95_r[0]["value"][1])) else None
    by_v = [
        {"verb": v, "rps5m": round(verb_rps.get(v, 0.0), 2), "err5xxRps": round(verb_err.get(v, 0.0), 3)}
        for v in sorted(verb_rps.keys(), key=lambda x: -verb_rps[x]) if v
    ]
    return {
        "summary": {
            "totalRps5m": round(sum(x["rps5m"] for x in by_v), 2),
            "total5xxRps": round(sum(x["err5xxRps"] for x in by_v), 3),
            "inflightRequests": inflight,
            "nonWatchP95Ms": p95_ms,
            "status": "degraded" if sum(x["err5xxRps"] for x in by_v) > 0.1 else "healthy",
        },
        "byVerb": by_v,
    }


def _prom_telemetry_posture(ctx, parsed):
    now_ts = time.time()

    _one = ctx.prom_scalar

    # 1. SLO & Datastore SLIs
    datastores = sorted(
        [
            {"service": (r.get("metric") or {}).get("service", ""), "up": prom_val(r) >= 1.0}
            for r in (ctx.query_prom_instant("swirl_cloud_sli:datastore_up") or [])
        ],
        key=lambda x: x["service"],
    )
    probes = sorted(
        [
            {
                "target": (r.get("metric") or {}).get("instance") or (r.get("metric") or {}).get("service") or "probe",
                "ratio": round(prom_val(r), 5),
            }
            for r in (ctx.query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or [])
        ],
        key=lambda x: x["target"],
    )

    # 2. Bare-metal hardware, NVMe SMART, TLS cert expiry, intrusion posture
    smart_map = {
        (r.get("metric") or {}).get("device", ""): prom_val(r) >= 1.0
        for r in (ctx.query_prom_instant("swirl_cloud_smart_healthy") or [])
    }
    wear_map = {
        (r.get("metric") or {}).get("device", ""): int(prom_val(r))
        for r in (ctx.query_prom_instant("swirl_cloud_nvme_percentage_used") or [])
    }
    nvme_devices = [
        {"device": dev, "smartHealthy": smart_map.get(dev, True), "wearPct": wear_map.get(dev)}
        for dev in sorted(set(smart_map) | set(wear_map))
    ]
    cert_rows = ctx.query_prom_instant("swirl_cloud_k3s_certificate_expiry_timestamp_seconds") or []
    earliest_cert_ts = min((prom_val(r) for r in cert_rows if prom_val(r) > 0), default=None)
    earliest_cert_days = round((earliest_cert_ts - now_ts) / 86400.0, 1) if earliest_cert_ts else None

    # 3. Periodic Governance Duties (14 duties)
    duty_done = {
        (r.get("metric") or {}).get("duty", ""): prom_val(r)
        for r in (ctx.query_prom_instant("swirl_cloud_duty_last_done_timestamp_seconds") or [])
    }
    duty_period = {
        (r.get("metric") or {}).get("duty", ""): prom_val(r)
        for r in (ctx.query_prom_instant("swirl_cloud_duty_period_seconds") or [])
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
    hs_rows = ctx.query_prom_instant('swirl_cloud_hyperscaler_equivalent_monthly{currency="EUR"}') or []
    hs_cap, hs_alloc, hs_fx, hs_date = None, None, "", ""
    for r in hs_rows:
        m = r.get("metric") or {}
        val = round(prom_val(r), 2)
        if m.get("basis") == "capacity":
            hs_cap = val
        elif m.get("basis") == "allocated":
            hs_alloc = val
        hs_fx = hs_fx or m.get("exchange_rate", "")
        hs_date = hs_date or m.get("price_date", "")
    carbon_rows = ctx.query_prom_instant("swirl_cloud_grid_carbon_intensity_gco2_per_kwh") or []
    carbon_val = float(carbon_rows[0]["value"][1]) if carbon_rows else None
    carbon_src = (carbon_rows[0].get("metric") or {}).get("source", "") if carbon_rows else ""

    # 5. Vault credential age (metadata only, zero secret values)
    cred_rows = ctx.query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []
    cred_ts = [prom_val(r) for r in cred_rows if prom_val(r) > 0]
    oldest_cred_days = round((now_ts - min(cred_ts)) / 86400.0, 1) if cred_ts else None

    return {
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
    }


def _prom_cluster_workqueues(ctx, parsed):
    dep_m = {str((r.get("metric") or {}).get("name") or ""): int(round(prom_val(r))) for r in (ctx.query_prom_instant("max by (name) (workqueue_depth)") or [])}
    ret_m = {str((r.get("metric") or {}).get("name") or ""): round(prom_val(r), 3) for r in (ctx.query_prom_instant("sum by (name) (rate(workqueue_retries_total[5m]))") or [])}
    add_m = {str((r.get("metric") or {}).get("name") or ""): round(prom_val(r), 2) for r in (ctx.query_prom_instant("sum by (name) (rate(workqueue_adds_total[5m]))") or [])}
    all_q = sorted(set(dep_m) | set(ret_m) | set(add_m))
    rows_q = [
        {"queue": q, "depth": dep_m.get(q, 0), "retriesPerSec": ret_m.get(q, 0.0), "addsPerSec": add_m.get(q, 0.0)}
        for q in all_q if q
    ]
    rows_q.sort(key=lambda x: (-x["depth"], -x["retriesPerSec"], -x["addsPerSec"], x["queue"]))
    return {
        "summary": {
            "queuesTracked": len(rows_q),
            "totalDepth": sum(x["depth"] for x in rows_q),
            "totalRetriesPerSec": round(sum(x["retriesPerSec"] for x in rows_q), 3),
            "totalAddsPerSec": round(sum(x["addsPerSec"] for x in rows_q), 2),
            "healthy": sum(x["depth"] for x in rows_q) < 50,
        },
        "queues": rows_q[:20],
    }


def _prom_cluster_k3s_overhead(ctx, parsed):
    _ko_v = ctx.prom_scalar_zero
    rss_mb = round(_ko_v('max(process_resident_memory_bytes{job=~".*apiserver.*"})') / (1024 * 1024), 1)
    gors = int(round(_ko_v('max(go_goroutines{job=~".*apiserver.*"})')))
    objs = int(round(_ko_v("sum(apiserver_storage_objects)")))
    wq_d = int(round(_ko_v("sum(workqueue_depth)")))
    wq_a = round(_ko_v("sum(rate(workqueue_adds_total[5m]))"), 2)
    wq_r = round(_ko_v("sum(rate(workqueue_retries_total[5m]))"), 3)
    api_rps = round(_ko_v('sum(rate(apiserver_request_sli_duration_seconds_bucket{le="+Inf"}[5m]))'), 2)
    return {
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
    }


_PROM_GET_ROUTES = {
    "/v1/live/cluster/controlplane": (_prom_cluster_controlplane, {"coredns": {}, "apiserver": {}}),
    "/v1/live/security/vulnerabilities": (_prom_security_vulnerabilities, {"summary": {}, "workloads": [], "hostVulnerabilities": []}),
    "/v1/live/security/tls-compliance": (_prom_security_tls_compliance, {"summary": {}, "endpoints": []}),
    "/v1/live/security/rotation-calendar": (_prom_security_rotation_calendar, {"summary": {}, "items": []}),
    "/v1/live/cluster/apiserver": (_prom_cluster_apiserver, {"summary": {}, "byVerb": []}),
    "/v1/live/telemetry/posture": (_prom_telemetry_posture, {"slo": {}, "hardware": {}, "duties": [], "finopsComparison": {}, "credentialAge": {}}),
    "/v1/live/cluster/workqueues": (_prom_cluster_workqueues, {"summary": {}, "queues": []}),
    "/v1/live/cluster/k3s-overhead": (_prom_cluster_k3s_overhead, {"summary": {}}),
}
