#!/usr/bin/env python3
"""Live observability, Prometheus, alerts, SLO, incidents, and probe endpoints."""

from __future__ import annotations
from datetime import datetime, timedelta, timezone
import json
import math
import re
import time
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlencode
from urllib.request import Request, urlopen
from cloud_api.common import MAX_UPSTREAM_ERR_BYTES, _read_http_json, _strict_int
from cloud_api.openapi import openapi_spec


def dispatch_live_observability(ctx, self, method, parsed, parts, principal) -> bool:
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
    if parsed.path == "/v1/live/events/warnings" and method == "GET":
        ev_w = k8s_client.list_events(limit=300) if k8s_client.available else {"available": False, "events": []}
        if not ev_w.get("available"):
            return self._send(200, {"available": False, "summary": {}, "byCategory": {}, "warnings": []})
        dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
        cats_w: dict[str, int] = {}

        def _ev_cat(reason_s: str, msg_s: str) -> str:
            s = f"{reason_s} {msg_s}".lower()
            if "oom" in s or "evict" in s:
                return "oom-eviction"
            if "image" in s or "pull" in s:
                return "image"
            if "unhealthy" in s or "probe" in s or "backoff" in s:
                return "probe-crash"
            if "mount" in s or "volume" in s or "pvc" in s or "storage" in s:
                return "storage"
            if "schedul" in s or "quota" in s:
                return "scheduling"
            if "dns" in s or "network" in s or "tls" in s:
                return "network"
            return "other"

        for e in (ev_w.get("events") or []):
            if str(e.get("type") or "") != "Warning":
                continue
            ns_w = str(e.get("namespace") or "default")
            obj_w = str(e.get("object") or "")
            rsn_w = str(e.get("reason") or "Warning")
            msg_w = str(e.get("message") or "")[:200]
            cnt_w = max(1, int(e.get("count") or 1))
            cat = _ev_cat(rsn_w, msg_w)
            cats_w[cat] = cats_w.get(cat, 0) + cnt_w
            key = (ns_w, obj_w, rsn_w)
            rec = dedup.get(key)
            if rec is None:
                dedup[key] = {
                    "namespace": ns_w,
                    "object": obj_w,
                    "reason": rsn_w,
                    "category": cat,
                    "occurrences": cnt_w,
                    "lastSeen": str(e.get("lastTimestamp") or e.get("timestamp") or ""),
                    "message": msg_w,
                }
            else:
                rec["occurrences"] += cnt_w
        warns = sorted(dedup.values(), key=lambda x: (-x["occurrences"], x["namespace"], x["object"]))
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "uniqueWarnings": len(warns),
                "totalOccurrences": sum(x["occurrences"] for x in warns),
                "affectedNamespaces": len({x["namespace"] for x in warns}),
            },
            "byCategory": cats_w,
            "warnings": warns[:100],
        })
    if parsed.path == "/v1/live/events/summary" and method == "GET":
        ev_all = k8s_client.list_events(limit=250) if k8s_client.available else {"available": False, "events": []}
        if not ev_all.get("available"):
            return self._send(200, {"available": False, "summary": {}, "topReasons": [], "topObjects": [], "byNamespace": []})
        evs = ev_all.get("events") or []
        reasons_map: dict[tuple[str, str], int] = {}
        objs_map: dict[tuple[str, str], dict[str, Any]] = {}
        ns_map: dict[str, dict[str, int]] = {}
        warn_tot = norm_tot = 0
        for e in evs:
            et = str(e.get("type") or "Normal")
            cnt = max(1, int(e.get("count") or 1))
            ns_e = str(e.get("namespace") or "default")
            rsn = str(e.get("reason") or "Unknown")
            obj = str(e.get("object") or "")
            if et == "Warning":
                warn_tot += cnt
            else:
                norm_tot += cnt
            reasons_map[(et, rsn)] = reasons_map.get((et, rsn), 0) + cnt
            nr = ns_map.setdefault(ns_e, {"normal": 0, "warning": 0})
            nr["warning" if et == "Warning" else "normal"] += cnt
            if et == "Warning" and obj:
                orec = objs_map.setdefault((ns_e, obj), {"namespace": ns_e, "object": obj, "warnings": 0, "lastReason": rsn, "lastMessage": str(e.get("message") or "")[:160]})
                orec["warnings"] += cnt
        top_reasons = [
            {"type": k[0], "reason": k[1], "count": v}
            for k, v in sorted(reasons_map.items(), key=lambda kv: (0 if kv[0][0] == "Warning" else 1, -kv[1]))[:20]
        ]
        top_objs = sorted(objs_map.values(), key=lambda x: -x["warnings"])[:15]
        by_ns = [
            {"namespace": k, "warningCount": v["warning"], "normalCount": v["normal"]}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["warning"], kv[0]))
        ]
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "eventsScanned": len(evs),
                "warningOccurrences": warn_tot,
                "normalOccurrences": norm_tot,
                "distinctReasons": len(reasons_map),
                "noisyWarningObjects": len(objs_map),
            },
            "topReasons": top_reasons,
            "topObjects": top_objs,
            "byNamespace": by_ns,
        })
    if parsed.path == "/v1/live/events" and method == "GET":
        q = parse_qs(parsed.query)
        ns_filter = (q.get("namespace") or [""])[0].strip() or None
        ev_type = (q.get("type") or [""])[0].strip() or None
        lim = int((q.get("limit") or ["100"])[0] or "100")
        return self._send(200, k8s_client.list_events(namespace=ns_filter, event_type=ev_type, limit=lim))
    if parsed.path == "/v1/live/slo/weekly-digest" and method == "GET":
        now_dt = datetime.now(timezone.utc)
        ts_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        argo_w = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
        dep_7d = 0
        for a in argo_w:
            for h in (a.get("history") or []):
                dts = str(h.get("deployedAt") or "")
                if dts:
                    try:
                        if (now_dt - datetime.fromisoformat(dts.replace("Z", "+00:00"))).total_seconds() <= 7 * 86400:
                            dep_7d += 1
                    except ValueError:
                        pass
        rst_w = (k8s_client.list_container_restarts() if k8s_client.available else {}).get("summary") or {}
        bk_w = (k8s_client.list_backups_and_snapshots() if k8s_client.available else {}).get("backupVolumes") or []
        slo_vals = []
        comp_p = comp_t = 0
        if prom_base:
            try:
                for r in (_query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or []):
                    fv = float(r["value"][1])
                    if fv == fv:
                        slo_vals.append(fv * 100.0)
                for r in (_query_prom_instant("swirl_cloud_compliance_check_status") or []):
                    comp_t += 1
                    if int(round(float(r["value"][1]))) == 2:
                        comp_p += 1
            except Exception:
                pass
        avg_slo = round(sum(slo_vals) / len(slo_vals), 2) if slo_vals else None
        min_slo = round(min(slo_vals), 2) if slo_vals else None
        slo_ok = sum(1 for v in slo_vals if v >= 99.5)
        comp_pct = round((comp_p / comp_t) * 100.0, 1) if comp_t else None
        metrics = {
            "sloAvgPct": avg_slo,
            "sloMinPct": min_slo,
            "sloMeetingTarget": slo_ok,
            "sloTotalEndpoints": len(slo_vals),
            "deployments7d": dep_7d,
            "argocdHealthy": sum(1 for a in argo_w if a.get("syncStatus") == "Synced" and a.get("healthStatus") == "Healthy"),
            "argocdTotal": len(argo_w),
            "oomKills": rst_w.get("oomKilledCount", 0),
            "crashLoops": rst_w.get("crashLoopCount", 0),
            "offsiteBackupVolumes": len(bk_w),
            "compliancePassPct": comp_pct,
        }
        md_dig = "\n".join([
            f"# Swirl Cloud — Weekly SLA & Operations Digest ({now_dt.strftime('%Y-%m-%d')})",
            f"_Generated {ts_iso} from live cluster telemetry_",
            "",
            "## Highlights",
            f"- **Synthetic HTTPS Availability:** `{avg_slo if avg_slo is not None else '—'}%` average (`{min_slo if min_slo is not None else '—'}%` worst) · `{slo_ok}/{len(slo_vals)}` endpoints meeting `>=99.5%` SLO",
            f"- **GitOps Delivery Velocity (7d):** `{dep_7d}` Argo CD deployments · `{metrics['argocdHealthy']}/{metrics['argocdTotal']}` Applications Synced & Healthy",
            f"- **Runtime Stability:** `{metrics['oomKills']}` OOMKills · `{metrics['crashLoops']}` CrashLoops",
            f"- **Compliance & Backup Proof:** `{comp_pct if comp_pct is not None else '—'}%` automated compliance checks passing · `{len(bk_w)}` volumes backed up off-site",
        ]) + "\n"
        return self._send(200, {"available": True, "generatedAt": ts_iso, "metrics": metrics, "markdown": md_dig})
    if parsed.path == "/v1/live/slo/budgets" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "services": []})
        try:
            obj_rows = _query_prom_instant("swirl_cloud_slo:objective") or []
            objective = float(obj_rows[0]["value"][1]) if obj_rows else 0.995
            if not (0.5 < objective < 1.0):
                objective = 0.995
            err_budget = max(1e-6, 1.0 - objective)

            def _rate_map(expr):
                out = {}
                for r in (_query_prom_instant(expr) or []):
                    inst = str((r.get("metric") or {}).get("instance") or "").strip()
                    if inst:
                        try:
                            v = float(r["value"][1])
                            if v == v:
                                out[inst] = max(0.0, min(1.0, v))
                        except (ValueError, TypeError):
                            pass
                return out

            m5 = _rate_map("swirl_cloud_slo:probe_success:ratio_rate5m")
            m30 = _rate_map("swirl_cloud_slo:probe_success:ratio_rate30m")
            m1h = _rate_map("swirl_cloud_slo:probe_success:ratio_rate1h")
            m6h = _rate_map("swirl_cloud_slo:probe_success:ratio_rate6h")
            all_urls = sorted(set(m5) | set(m30) | set(m1h) | set(m6h))
            svcs = []
            for u_key in all_urls:
                r5 = m5.get(u_key)
                r30 = m30.get(u_key)
                r1 = m1h.get(u_key)
                r6 = m6h.get(u_key)
                burn1h = round((1.0 - r1) / err_budget, 2) if r1 is not None else 0.0
                burn6h = round((1.0 - r6) / err_budget, 2) if r6 is not None else 0.0
                status = "fast-burn" if (burn1h >= 6.0 or burn6h >= 6.0) else ("slow-burn" if (burn1h >= 2.0 or burn6h >= 2.0) else "healthy")
                svcs.append({
                    "url": u_key,
                    "rate5mPct": round(r5 * 100.0, 2) if r5 is not None else None,
                    "rate30mPct": round(r30 * 100.0, 2) if r30 is not None else None,
                    "rate1hPct": round(r1 * 100.0, 2) if r1 is not None else None,
                    "rate6hPct": round(r6 * 100.0, 2) if r6 is not None else None,
                    "burnRate1h": burn1h,
                    "burnRate6h": burn6h,
                    "status": status,
                })
            svcs.sort(key=lambda x: (-max(x["burnRate1h"], x["burnRate6h"]), x["url"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "objectivePct": round(objective * 100.0, 2),
                    "servicesTotal": len(svcs),
                    "healthyCount": sum(1 for x in svcs if x["status"] == "healthy"),
                    "slowBurnCount": sum(1 for x in svcs if x["status"] == "slow-burn"),
                    "fastBurnCount": sum(1 for x in svcs if x["status"] == "fast-burn"),
                },
                "services": svcs,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "services": []})
    if parsed.path == "/v1/live/incidents/postmortem" and method == "GET":
        q = parse_qs(parsed.query)
        hours = max(1, min(168, int(q.get("hours", ["24"])[0] or "24")))
        now_dt = datetime.now(timezone.utc)
        cutoff_ts = now_dt.timestamp() - (hours * 3600)
        timeline = []

        def _in_win(iso_s: str) -> bool:
            if not iso_s:
                return False
            try:
                dt = datetime.fromisoformat(str(iso_s).replace("Z", "+00:00"))
                return dt.timestamp() >= cutoff_ts
            except ValueError:
                return False

        # 1. K8s Warning Events
        ev_res = k8s_client.list_events(event_type="Warning", limit=150) if k8s_client.available else {"events": []}
        warn_cnt = 0
        for ev in (ev_res.get("events") or []):
            ts_e = str(ev.get("lastSeen") or ev.get("firstSeen") or "")
            if ts_e and not _in_win(ts_e):
                continue
            warn_cnt += 1
            timeline.append({
                "timestamp": ts_e or now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": "k8s-warning",
                "severity": "warn",
                "subject": f"{ev.get('namespace')}/{ev.get('object')}",
                "summary": f"[{ev.get('reason')}] {str(ev.get('message') or '')[:160]}",
            })

        # 2. Container Restarts / OOMKills
        rst_pm = k8s_client.list_container_restarts() if k8s_client.available else {"items": []}
        oom_cnt = 0
        for r in (rst_pm.get("items") or []):
            ts_r = str(r.get("lastFinishedAt") or "")
            if ts_r and not _in_win(ts_r):
                continue
            if r.get("oomKilled"):
                oom_cnt += 1
            timeline.append({
                "timestamp": ts_r or now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": "pod-restart",
                "severity": "critical" if (r.get("oomKilled") or r.get("crashLoop")) else "warn",
                "subject": f"{r.get('namespace')}/{r.get('pod')}",
                "summary": f"Container {r.get('container')} restarted ({r.get('restarts')}x · {r.get('lastTerminatedReason') or r.get('waitingReason') or 'restart'})",
            })

        # 3. Argo CD Deployments
        argo_pm = k8s_client.list_argocd_applications() if k8s_client.available else {"applications": []}
        dep_cnt = 0
        for a in (argo_pm.get("applications") or []):
            for h in (a.get("history") or []):
                ts_d = str(h.get("deployedAt") or "")
                if _in_win(ts_d):
                    dep_cnt += 1
                    timeline.append({
                        "timestamp": ts_d,
                        "source": "argocd-deploy",
                        "severity": "info",
                        "subject": str(a.get("name") or ""),
                        "summary": f"Synced revision {str(h.get('revision') or '')[:12]}",
                    })

        # 4. Operator Audit Mutations (SQLite)
        aud_cnt = 0
        try:
            rows_a = plane.conn.execute(
                "SELECT timestamp, actor, role, action, resource_id, result, reason FROM audit_events ORDER BY timestamp DESC LIMIT 120"
            ).fetchall()
            for ts_a, act_a, role_a, action_a, res_a, result_a, reason_a in rows_a:
                if not _in_win(str(ts_a or "")):
                    continue
                if not str(action_a or "").startswith("live.") or str(action_a or "").endswith(".logs"):
                    continue
                aud_cnt += 1
                timeline.append({
                    "timestamp": str(ts_a),
                    "source": "operator-audit",
                    "severity": "warn" if str(result_a) != "allowed" else "info",
                    "subject": str(res_a or action_a),
                    "summary": f"{act_a} ({role_a}): {action_a} -> {result_a} ({str(reason_a or '')[:100]})",
                })
        except Exception:
            pass

        timeline.sort(key=lambda x: x["timestamp"], reverse=True)
        timeline = timeline[:120]
        md_rows = [
            f"# Swirl Cloud — {hours}h Incident Post-Mortem & Operations Timeline",
            f"_Generated {now_dt.strftime('%Y-%m-%dT%H:%M:%SZ')} · Window: last {hours} hour(s)_",
            "",
            "## Window Summary",
            f"- **K8s Warning Events:** `{warn_cnt}`",
            f"- **Container Restarts / OOMKills:** `{sum(1 for x in timeline if x['source'] == 'pod-restart')}` (`{oom_cnt}` OOMKills)",
            f"- **Argo CD GitOps Deployments:** `{dep_cnt}`",
            f"- **Audited Operator Mutations:** `{aud_cnt}`",
            "",
            "## Chronological Timeline (Newest First)",
            "| Timestamp (UTC) | Source | Severity | Subject | Detail |",
            "|---|---|---|---|---|",
        ]
        for item in timeline[:40]:
            safe_sum = item["summary"].replace("|", "/").replace("\n", " ")
            md_rows.append(f"| `{item['timestamp']}` | `{item['source']}` | **{item['severity']}** | `{item['subject']}` | {safe_sum} |")
        md_rows += [
            "",
            "## Post-Mortem Follow-Up Checklist",
            "- [ ] Root cause identified and verified against telemetry",
            "- [ ] Mitigating alert rule / SLO threshold reviewed",
            "- [ ] Corrective GitOps PR merged and synced across environments",
        ]
        return self._send(200, {
            "available": True,
            "generatedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "windowHours": hours,
            "summary": {
                "eventsTotal": len(timeline),
                "k8sWarnings": warn_cnt,
                "oomKills": oom_cnt,
                "argocdDeployments": dep_cnt,
                "operatorMutations": aud_cnt,
            },
            "timeline": timeline,
            "markdown": "\n".join(md_rows) + "\n",
        })
    if parsed.path == "/v1/live/incidents/runbooks" and method == "GET":
        playbooks = []
        argo_rb = (k8s_client.list_argocd_applications() if k8s_client.available else {}).get("applications") or []
        oos_apps = [a["name"] for a in argo_rb if a.get("syncStatus") != "Synced"]
        if oos_apps:
            playbooks.append({
                "id": "argocd-outofsync",
                "severity": "warning",
                "title": f"Reconcile {len(oos_apps)} OutOfSync Argo CD Application(s)",
                "targets": oos_apps,
                "consoleHash": "#live-cluster/argocd",
                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live argocd-sync-outofsync --dry-run",
                "steps": ["Inspect diff via Argo CD Resource Tree", "Verify 8/8 Release Pre-Flight gates pass", "Trigger audited Batch OutOfSync Reconcile (no pruning)"],
            })
        rst_rb = (k8s_client.list_container_restarts() if k8s_client.available else {}).get("items") or []
        oom_pods = [f"{x['namespace']}/{x['pod']}" for x in rst_rb if x.get("oomKilled") or x.get("crashLoop")]
        if oom_pods:
            playbooks.append({
                "id": "oom-crashloop",
                "severity": "critical",
                "title": f"Investigate {len(oom_pods)} OOMKilled / CrashLooping Pod(s)",
                "targets": oom_pods[:10],
                "consoleHash": "#live-cluster/workloads",
                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live rightsizing-patches",
                "steps": ["Open previous container logs (--previous) and Error Pattern Analyzer", "Inspect 24h Pod Memory Working Set sparkline", "Apply FinOps YAML right-sizing patch to raise memory limit via GitOps"],
            })
        es_rb = (k8s_client.audit_externalsecrets() if k8s_client.available else {}).get("externalSecrets") or []
        bad_es = [f"{x['namespace']}/{x['name']}" for x in es_rb if not x.get("ready")]
        if bad_es:
            playbooks.append({
                "id": "externalsecret-sync",
                "severity": "critical",
                "title": f"Repair {len(bad_es)} Failing ExternalSecret(s)",
                "targets": bad_es[:10],
                "consoleHash": "#live-cluster/nodes",
                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live es-audit",
                "steps": ["Confirm Vault KMS unsealed and active in Vault Operations Center", "Verify Vault KV path exists and ESO Kubernetes auth role permits read", "Trigger 1-click Force Sync for application ExternalSecrets"],
            })
        sa_rb = (k8s_client.list_services() if k8s_client.available else {}).get("services") or []
        bad_svc = [f"{s['namespace']}/{s['name']}" for s in sa_rb if not s.get("healthy")]
        if bad_svc:
            playbooks.append({
                "id": "service-zero-endpoints",
                "severity": "warning",
                "title": f"Restore {len(bad_svc)} Service(s) with Zero Ready Endpoints",
                "targets": bad_svc[:10],
                "consoleHash": "#live-cluster/routing",
                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live services-audit",
                "steps": ["Run Route Trace on the affected service", "Inspect backing Pod readinessProbe failures and Events", "Check if non-prod environment is intentionally sleeping (replicas=0)"],
            })
        if not playbooks:
            playbooks.append({
                "id": "all-clear-preventive",
                "severity": "ok",
                "title": "All Primary Subsystems Healthy — Preventive Ops Checklist",
                "targets": ["swirl-node-01"],
                "consoleHash": "#overview",
                "cliCommand": "python3 scripts/swirl-cli.py --api-url $SWIRL_API live sovereignty",
                "steps": ["Review 30d/90d Capacity Runway Forecast for root disk & PVC growth", "Export monthly SHA-256 Compliance Audit Evidence Pack", "Review unused sovereign Container Registry repositories"],
            })
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "activeAnomalyPlaybooks": sum(1 for p in playbooks if p["severity"] != "ok"),
            "playbooks": playbooks,
        })
    if parsed.path == "/v1/live/incidents/triage" and method == "GET":
        findings = []
        score = 100

        def _add_finding(sev, cat, target, title, detail, *, action_kind="", namespace="", name=""):
            nonlocal score
            penalty = 20 if sev == "critical" else (8 if sev == "warning" else 2)
            score = max(0, score - penalty)
            findings.append({
                "severity": sev,
                "category": cat,
                "target": target,
                "title": title,
                "detail": detail,
                "actionKind": action_kind,
                "namespace": namespace,
                "name": name,
            })

        if k8s_client.available:
            try:
                wl = k8s_client.list_workloads()
                for p in wl.get("pods") or []:
                    pns, pname = str(p.get("namespace") or ""), str(p.get("name") or "")
                    phase = str(p.get("phase") or "")
                    restarts = int(p.get("restarts") or 0)
                    if phase not in ("Running", "Succeeded") or (phase == "Running" and not p.get("ready")):
                        _add_finding("critical", "pod", f"{pns}/{pname}", f"Pod not ready ({phase})", f"Ready={p.get('ready')} · restarts={restarts}", action_kind="pod", namespace=pns, name=pname)
                    elif restarts >= 5:
                        _add_finding("warning", "pod", f"{pns}/{pname}", f"High container restarts ({restarts})", "Inspect --previous logs to diagnose crash loop", action_kind="pod", namespace=pns, name=pname)
            except Exception:
                pass
            try:
                argo = k8s_client.list_argocd_applications()
                for a in argo.get("applications") or []:
                    aname = str(a.get("name") or "")
                    if a.get("healthStatus") not in ("Healthy", "Progressing"):
                        _add_finding("critical", "argocd", aname, f"Argo CD app {a.get('healthStatus')}", f"Sync={a.get('syncStatus')} · rev={a.get('revision')}", action_kind="argocd", name=aname)
                    elif a.get("syncStatus") != "Synced":
                        _add_finding("warning", "argocd", aname, f"Argo CD app {a.get('syncStatus')}", f"Health={a.get('healthStatus')} · rev={a.get('revision')}", action_kind="argocd", name=aname)
            except Exception:
                pass
            try:
                csum = k8s_client.get_cluster_summary()
                for e in csum.get("externalSecrets") or []:
                    if not e.get("ready"):
                        _add_finding("critical", "externalsecret", f"{e.get('namespace')}/{e.get('name')}", "ExternalSecret sync failed", str(e.get("reason") or "SecretSyncError"), action_kind="externalsecret", namespace=str(e.get("namespace") or ""), name=str(e.get("name") or ""))
            except Exception:
                pass
            try:
                svcs = k8s_client.list_services()
                for s in svcs.get("services") or []:
                    if not s.get("healthy"):
                        _add_finding("warning", "service", f"{s.get('namespace')}/{s.get('name')}", "Service has 0 ready endpoints", f"NotReady={s.get('notReadyEndpoints', 0)}", action_kind="routing", namespace=str(s.get("namespace") or ""), name=str(s.get("name") or ""))
            except Exception:
                pass

        if prom_base:
            try:
                alert_groups = {}
                for r in (_query_prom_instant('ALERTS{alertstate="firing"}') or []):
                    m = r.get("metric") or {}
                    an = str(m.get("alertname") or "Alert")
                    raw_sev = str(m.get("severity") or "warning").lower()
                    if an == "ControlCalendarDutyOverdue":
                        sev = "info"
                    else:
                        sev = "critical" if raw_sev == "critical" else "warning"
                    gk = (an, sev)
                    grp = alert_groups.setdefault(gk, {"count": 0, "targets": set()})
                    grp["count"] += 1
                    lbl = str(m.get("duty") or m.get("namespace") or m.get("instance") or m.get("check") or "").strip()
                    if lbl:
                        grp["targets"].add(lbl)
                for (an, sev), grp in sorted(alert_groups.items()):
                    t_sample = sorted(grp["targets"])
                    cnt = grp["count"]
                    suffix = f" ({cnt} active)" if cnt > 1 else ""
                    det_str = f"severity={sev}" + (f" · {', '.join(t_sample[:5])}" + (f" +{len(t_sample) - 5} more" if len(t_sample) > 5 else "") if t_sample else "")
                    _add_finding(sev, "alert", f"alert/{an}", f"Firing Prometheus alert: {an}{suffix}", det_str, action_kind="alerts")
            except Exception:
                pass
            try:
                for r in (_query_prom_instant("swirl_cloud_systemd_unit_last_run_success") or []):
                    if float(r["value"][1]) < 1.0:
                        m = r.get("metric") or {}
                        unit = str(m.get("unit") or "systemd-unit")
                        _add_finding("warning", "host-maintenance", f"{m.get('node') or 'node'}/{unit}", f"Host systemd maintenance unit failed: {unit}", "Last execution returned non-zero exit code", action_kind="nodes")
            except Exception:
                pass
            try:
                for r in (_query_prom_instant("swirl_cloud_capacity:volume_days_until_full") or []):
                    days = round(float(r["value"][1]), 1)
                    if days <= 14.0:
                        m = r.get("metric") or {}
                        pvc = f"{m.get('namespace') or ''}/{m.get('persistentvolumeclaim') or ''}"
                        _add_finding("critical" if days <= 3.0 else "warning", "storage", pvc, f"PVC projected full in {days}d", "Expand PVC or verify log/index retention policy", action_kind="datastores")
            except Exception:
                pass
            try:
                now_ts = time.time()
                for r in (_query_prom_instant("probe_ssl_earliest_cert_expiry") or []):
                    days = round((float(r["value"][1]) - now_ts) / 86400.0, 1)
                    if days <= 30.0:
                        inst = str((r.get("metric") or {}).get("instance") or "")
                        _add_finding("critical" if days <= 14.0 else "warning", "certificate", inst, f"TLS cert expiring in {days}d", "Renew or verify origin certificate rotation", action_kind="routing")
            except Exception:
                pass
            try:
                if k8s_client.available:
                    mem_m = {
                        (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): round(float(r["value"][1]) / (1024 * 1024), 1)
                        for r in (_query_prom_instant('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",pod!=""})') or [])
                    }
                    rs = k8s_client.analyze_pod_rightsizing(actual_mem_mib_map=mem_m)
                    for c in rs.get("containers") or []:
                        if c["status"] == "oom-risk":
                            _add_finding("warning", "oom-risk", f"{c['namespace']}/{c['pod']} ({c['container']})", f"Container near OOM limit ({c['memLimitPct']}%)", c["advice"], action_kind="rightsizing", namespace=c["namespace"], name=c["pod"])
            except Exception:
                pass

        sev_rank = {"critical": 0, "warning": 1, "info": 2}
        findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["category"], x["target"]))
        crit_c = sum(1 for f in findings if f["severity"] == "critical")
        warn_c = sum(1 for f in findings if f["severity"] == "warning")
        overall = "critical" if crit_c > 0 else ("watch" if warn_c > 0 else "healthy")
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "healthScore": score,
            "status": overall,
            "summary": {
                "totalFindings": len(findings),
                "critical": crit_c,
                "warning": warn_c,
            },
            "findings": findings,
        })
    if parsed.path == "/v1/live/probes" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "availabilityProbes": [], "pageProbes": [], "signinProbes": []})
        try:
            av_up_r = _query_prom_instant("probe_success") or []
            av_code_r = _query_prom_instant("probe_http_status_code") or []
            av_dur_r = _query_prom_instant("probe_duration_seconds") or []
            av_slo_r = _query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or []
            pg_up_r = _query_prom_instant("swirl_page_probe_success") or []
            pg_code_r = _query_prom_instant("swirl_page_probe_status_code") or []
            pg_dur_r = _query_prom_instant("swirl_page_probe_duration_seconds") or []
            pg_bytes_r = _query_prom_instant("swirl_page_probe_body_bytes") or []
            si_up_r = _query_prom_instant("swirl_signin_probe_success") or []
            si_dur_r = _query_prom_instant("swirl_signin_probe_duration_seconds") or []
            si_unexp_r = _query_prom_instant("swirl_signin_probe_unexpected_access") or []
            ci_q_r = _query_prom_instant("swirl_cloud_sli:ci_queue_seconds:p90_6h") or []

            code_map = {str((r.get("metric") or {}).get("instance") or ""): int(float(r["value"][1])) for r in av_code_r}
            dur_map = {str((r.get("metric") or {}).get("instance") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in av_dur_r}
            slo_map = {str((r.get("metric") or {}).get("instance") or ""): round(float(r["value"][1]) * 100.0, 2) for r in av_slo_r}
            av_list = []
            for r in av_up_r:
                m = r.get("metric") or {}
                inst = str(m.get("instance") or "")
                if not inst:
                    continue
                av_list.append({
                    "url": inst,
                    "namespace": str(m.get("namespace") or ""),
                    "job": str(m.get("job") or ""),
                    "up": float(r["value"][1]) >= 1.0,
                    "statusCode": code_map.get(inst, 0),
                    "latencyMs": dur_map.get(inst, 0.0),
                    "slo6hPct": slo_map.get(inst),
                })
            av_list.sort(key=lambda x: (x["up"], -x["latencyMs"], x["url"]))

            pg_code_m = {str((r.get("metric") or {}).get("instance") or ""): int(float(r["value"][1])) for r in pg_code_r}
            pg_dur_m = {str((r.get("metric") or {}).get("instance") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in pg_dur_r}
            pg_bytes_m = {str((r.get("metric") or {}).get("instance") or ""): int(float(r["value"][1])) for r in pg_bytes_r}
            pg_list = []
            for r in pg_up_r:
                m = r.get("metric") or {}
                inst = str(m.get("instance") or "")
                pg_list.append({
                    "instance": inst,
                    "host": str(m.get("host") or ""),
                    "path": str(m.get("path") or "/"),
                    "namespace": str(m.get("namespace") or ""),
                    "up": float(r["value"][1]) >= 1.0,
                    "statusCode": pg_code_m.get(inst, 0),
                    "latencyMs": pg_dur_m.get(inst, 0.0),
                    "bodyBytes": pg_bytes_m.get(inst, 0),
                })
            pg_list.sort(key=lambda x: (x["up"], -x["latencyMs"], x["host"], x["path"]))

            si_dur_m = {str((r.get("metric") or {}).get("target") or ""): round(float(r["value"][1]), 2) for r in si_dur_r}
            si_un_m = {str((r.get("metric") or {}).get("target") or ""): int(float(r["value"][1])) for r in si_unexp_r}
            si_list = sorted(
                [
                    {
                        "target": str((r.get("metric") or {}).get("target") or ""),
                        "up": float(r["value"][1]) >= 1.0,
                        "durationSeconds": si_dur_m.get(str((r.get("metric") or {}).get("target") or ""), 0.0),
                        "unexpectedAccess": si_un_m.get(str((r.get("metric") or {}).get("target") or ""), 0),
                    }
                    for r in si_up_r
                ],
                key=lambda x: x["target"],
            )
            avg_lat = round(sum(x["latencyMs"] for x in av_list) / len(av_list), 1) if av_list else 0.0
            ci_p90 = round(float(ci_q_r[0]["value"][1]), 2) if ci_q_r else None
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "availabilityUp": sum(1 for x in av_list if x["up"]),
                    "availabilityTotal": len(av_list),
                    "avgLatencyMs": avg_lat,
                    "pageProbesUp": sum(1 for x in pg_list if x["up"]),
                    "pageProbesTotal": len(pg_list),
                    "signinProbesUp": sum(1 for x in si_list if x["up"]),
                    "signinProbesTotal": len(si_list),
                    "signinUnexpectedAccess": sum(x["unexpectedAccess"] for x in si_list),
                    "ciQueueP90Seconds": ci_p90,
                },
                "availabilityProbes": av_list,
                "pageProbes": pg_list,
                "signinProbes": si_list,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "availabilityProbes": [], "pageProbes": [], "signinProbes": []})
    if parsed.path == "/v1/live/probes/history" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "points": []})
        qs_p = parse_qs(parsed.query)
        target = (qs_p.get("target", [""])[0] or "").strip()
        win_raw = (qs_p.get("window", ["24h"])[0] or "24h").strip()
        win_cfg = {"6h": (360, 300), "24h": (1440, 900), "7d": (10080, 3600)}
        if win_raw not in win_cfg:
            win_raw = "24h"
        mins_p, step_p = win_cfg[win_raw]
        try:
            if not target:
                first_p = _query_prom_instant('probe_success{job=~".*blackbox.*"}') or _query_prom_instant("probe_success") or []
                if first_p:
                    target = str((first_p[0].get("metric") or {}).get("instance") or "")
            if not target or not re.fullmatch(r"[a-zA-Z0-9._:/?=&%-]{1,256}", target):
                return self._send(400, {"error": "Invalid or missing probe target URL"})
            end_ts = int(time.time())
            start_ts = end_ts - mins_p * 60
            lat_url = f"{prom_base}/api/v1/query_range?{urlencode({'query': f'probe_duration_seconds{{instance=\"{target}\"}} * 1000', 'start': start_ts, 'end': end_ts, 'step': step_p})}"
            up_url = f"{prom_base}/api/v1/query_range?{urlencode({'query': f'probe_success{{instance=\"{target}\"}}', 'start': start_ts, 'end': end_ts, 'step': step_p})}"
            with urlopen(lat_url, timeout=5) as r1:
                lat_res = ((_read_http_json(r1).get("data") or {}).get("result") or [])
            with urlopen(up_url, timeout=5) as r2:
                up_res = ((_read_http_json(r2).get("data") or {}).get("result") or [])
            lat_map = {}
            if lat_res:
                for v in (lat_res[0].get("values") or []):
                    try:
                        fv = float(v[1])
                        if math.isfinite(fv):
                            lat_map[int(float(v[0]))] = round(fv, 1)
                    except (TypeError, ValueError, IndexError):
                        continue
            up_map = {}
            if up_res:
                for v in (up_res[0].get("values") or []):
                    try:
                        fv = float(v[1])
                        if math.isfinite(fv):
                            up_map[int(float(v[0]))] = int(round(fv))
                    except (TypeError, ValueError, IndexError):
                        continue
            all_ts = sorted(set(lat_map.keys()) | set(up_map.keys()))
            pts = [{"ts": t, "latencyMs": lat_map.get(t), "up": up_map.get(t, 1)} for t in all_ts]
            lats = sorted(p["latencyMs"] for p in pts if p["latencyMs"] is not None)
            up_cnt = sum(1 for p in pts if p["up"] == 1)
            p95_l = lats[min(len(lats) - 1, int(len(lats) * 0.95))] if lats else None
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "target": target,
                "window": win_raw,
                "summary": {
                    "samples": len(pts),
                    "uptimePct": round(100.0 * up_cnt / len(pts), 2) if pts else 100.0,
                    "outagesCount": sum(1 for p in pts if p["up"] == 0),
                    "avgLatencyMs": round(sum(lats) / len(lats), 1) if lats else None,
                    "p95LatencyMs": p95_l,
                    "maxLatencyMs": max(lats) if lats else None,
                },
                "points": pts[-200:],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "target": target, "window": win_raw, "reason": str(exc), "summary": {}, "points": []})
    if parsed.path == "/v1/live/observability/golden-signals" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "signals": {}})
        try:
            def _gs_q(expr):
                rq = _query_prom_instant(expr) or []
                if not rq:
                    return None
                v = float(rq[0]["value"][1])
                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

            p50 = _gs_q("histogram_quantile(0.50, sum by (le) (rate(traefik_service_request_duration_seconds_bucket[5m]))) * 1000")
            p95 = _gs_q("histogram_quantile(0.95, sum by (le) (rate(traefik_service_request_duration_seconds_bucket[5m]))) * 1000")
            p99 = _gs_q("histogram_quantile(0.99, sum by (le) (rate(traefik_service_request_duration_seconds_bucket[5m]))) * 1000")
            rps = _gs_q("sum(rate(traefik_service_requests_total[5m]))")
            e5xx = _gs_q('sum(rate(traefik_service_requests_total{code=~"5.."}[5m]))')
            e4xx = _gs_q('sum(rate(traefik_service_requests_total{code=~"4.."}[5m]))')
            err5_pct = round((e5xx / rps) * 100.0, 2) if (e5xx is not None and rps and rps > 0) else 0.0
            cpu_pct = _gs_q("100 - (avg(rate(node_cpu_seconds_total{mode='idle'}[5m])) * 100)")
            ram_pct = _gs_q("(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100")
            disk_pct = _gs_q("(1 - (node_filesystem_avail_bytes{mountpoint='/'} / node_filesystem_size_bytes{mountpoint='/'})) * 100")
            pg_pool = _gs_q("100 * sum(pg_stat_database_numbackends) / clamp_min(max(pg_settings_max_connections), 1)")
            firing_rows = _query_prom_instant('ALERTS{alertstate="firing",alertname!="Watchdog"}') or []
            firing_g = len({str((r.get("metric") or {}).get("alertname") or "") for r in firing_rows if (r.get("metric") or {}).get("alertname")})
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "signals": {
                    "latency": {
                        "traefikP50Ms": round(p50, 1) if p50 is not None else None,
                        "traefikP95Ms": round(p95, 1) if p95 is not None else None,
                        "traefikP99Ms": round(p99, 1) if p99 is not None else None,
                        "status": "watch" if (p95 is not None and p95 >= 500.0) else "healthy",
                    },
                    "traffic": {
                        "traefikRps5m": round(rps, 2) if rps is not None else 0.0,
                        "status": "healthy",
                    },
                    "errors": {
                        "error5xxPct": err5_pct,
                        "error4xxRps": round(e4xx, 3) if e4xx is not None else 0.0,
                        "firingAlerts": firing_g,
                        "status": "critical" if err5_pct >= 1.0 else ("watch" if firing_g > 0 else "healthy"),
                    },
                    "saturation": {
                        "hostCpuPct": round(cpu_pct, 1) if cpu_pct is not None else None,
                        "hostRamPct": round(ram_pct, 1) if ram_pct is not None else None,
                        "rootDiskPct": round(disk_pct, 1) if disk_pct is not None else None,
                        "postgresPoolPct": round(pg_pool, 1) if pg_pool is not None else None,
                        "status": "critical" if any((x is not None and x >= 85.0) for x in (cpu_pct, ram_pct, disk_pct, pg_pool)) else ("watch" if any((x is not None and x >= 75.0) for x in (cpu_pct, ram_pct, disk_pct, pg_pool)) else "healthy"),
                    },
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "signals": {}})
    if parsed.path == "/v1/live/observability/capacity-forecast" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "dimensions": []})
        try:
            def _pf(expr):
                rows = _query_prom_instant(expr) or []
                if not rows:
                    return None
                v = float(rows[0]["value"][1])
                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

            specs = [
                (
                    "host-cpu", "Host CPU Utilization", "%",
                    '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)',
                    '100 - (avg(predict_linear(node_cpu_seconds_total{mode="idle"}[7d], 30*86400)) * 0)',
                    None,
                ),
                (
                    "host-ram", "Host RAM Utilization", "%",
                    '(1 - (sum(node_memory_MemAvailable_bytes) / sum(node_memory_MemTotal_bytes))) * 100',
                    '(1 - (sum(predict_linear(node_memory_MemAvailable_bytes[7d], 30*86400)) / sum(node_memory_MemTotal_bytes))) * 100',
                    '(1 - (sum(predict_linear(node_memory_MemAvailable_bytes[7d], 90*86400)) / sum(node_memory_MemTotal_bytes))) * 100',
                ),
                (
                    "root-disk", "Root Filesystem (/) Fill", "%",
                    '(1 - (min(node_filesystem_avail_bytes{mountpoint="/"}) / min(node_filesystem_size_bytes{mountpoint="/"}))) * 100',
                    '(1 - (min(predict_linear(node_filesystem_avail_bytes{mountpoint="/"}[7d], 30*86400)) / min(node_filesystem_size_bytes{mountpoint="/"}))) * 100',
                    '(1 - (min(predict_linear(node_filesystem_avail_bytes{mountpoint="/"}[7d], 90*86400)) / min(node_filesystem_size_bytes{mountpoint="/"}))) * 100',
                ),
                (
                    "pvc-pool", "Cluster PVC Storage Fill", "%",
                    '(sum(kubelet_volume_stats_used_bytes) / clamp_min(sum(kubelet_volume_stats_capacity_bytes), 1)) * 100',
                    '(sum(predict_linear(kubelet_volume_stats_used_bytes[7d], 30*86400)) / clamp_min(sum(kubelet_volume_stats_capacity_bytes), 1)) * 100',
                    '(sum(predict_linear(kubelet_volume_stats_used_bytes[7d], 90*86400)) / clamp_min(sum(kubelet_volume_stats_capacity_bytes), 1)) * 100',
                ),
                (
                    "prom-tsdb", "Prometheus Active Series", "series",
                    "sum(prometheus_tsdb_head_series)",
                    "sum(predict_linear(prometheus_tsdb_head_series[7d], 30*86400))",
                    "sum(predict_linear(prometheus_tsdb_head_series[7d], 90*86400))",
                ),
            ]
            dims = []
            at_risk = 0
            for did, label, unit, cur_e, p30_e, p90_e in specs:
                cur = _pf(cur_e)
                p30 = _pf(p30_e) if (did != "host-cpu" and p30_e) else cur
                p90 = _pf(p90_e) if p90_e else p30
                if unit == "%":
                    cur = round(max(0.0, min(100.0, cur)), 1) if cur is not None else None
                    p30 = round(max(0.0, min(100.0, p30)), 1) if p30 is not None else None
                    p90 = round(max(0.0, min(100.0, p90)), 1) if p90 is not None else None
                    days_to_85 = None
                    if cur is not None and p30 is not None and p30 > cur + 0.1 and cur < 85.0:
                        daily_rate = (p30 - cur) / 30.0
                        days_to_85 = round((85.0 - cur) / daily_rate, 1)
                    status = "critical" if (cur is not None and cur >= 85.0) or (p30 is not None and p30 >= 85.0) else ("warning" if (p90 is not None and p90 >= 85.0) else "healthy")
                else:
                    cur = int(round(cur)) if cur is not None else None
                    p30 = int(round(max(0.0, p30))) if p30 is not None else None
                    p90 = int(round(max(0.0, p90))) if p90 is not None else None
                    days_to_85 = None
                    status = "warning" if (p90 is not None and p90 > 500000) else "healthy"
                if status != "healthy":
                    at_risk += 1
                dims.append({
                    "id": did,
                    "label": label,
                    "unit": unit,
                    "current": cur,
                    "forecast30d": p30,
                    "forecast90d": p90,
                    "daysTo85Pct": days_to_85,
                    "status": status,
                })
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {"dimensionsTotal": len(dims), "atRiskCount": at_risk, "status": "at-risk" if at_risk else "healthy"},
                "dimensions": dims,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "dimensions": []})
    if parsed.path == "/v1/live/observability/logging" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "elasticsearch": {}, "fluentbit": {}})
        try:
            def _prom_f(expr):
                rows = _query_prom_instant(expr) or []
                return float(rows[0]["value"][1]) if rows else None

            es_color = "unknown"
            for r in (_query_prom_instant("elasticsearch_cluster_health_status") or []):
                if float(r["value"][1]) >= 1.0:
                    es_color = str((r.get("metric") or {}).get("color") or "unknown")
                    break
            es_docs = _prom_f("sum(elasticsearch_indices_docs)")
            es_idx_rate = _prom_f("sum(rate(elasticsearch_indices_indexing_index_total[5m]))")
            es_heap_used = _prom_f('sum(elasticsearch_jvm_memory_used_bytes{area="heap"})')
            es_heap_max = _prom_f('sum(elasticsearch_jvm_memory_max_bytes{area="heap"})')
            es_fs_size = _prom_f("sum(elasticsearch_filesystem_data_size_bytes)")
            es_fs_avail = _prom_f("sum(elasticsearch_filesystem_data_available_bytes)")
            es_act_sh = _prom_f("sum(elasticsearch_cluster_health_active_shards)")
            es_un_sh = _prom_f("sum(elasticsearch_cluster_health_unassigned_shards)")

            es_heap_pct = round((es_heap_used / es_heap_max) * 100.0, 1) if (es_heap_used is not None and es_heap_max and es_heap_max > 0) else None
            es_used_b = max(0.0, (es_fs_size or 0.0) - (es_fs_avail or 0.0)) if (es_fs_size and es_fs_avail is not None) else None
            es_disk_pct = round((es_used_b / es_fs_size) * 100.0, 1) if (es_used_b is not None and es_fs_size and es_fs_size > 0) else None

            fb_rps = _prom_f("sum(rate(fluentbit_output_proc_records_total[5m]))")
            fb_kibs = _prom_f("sum(rate(fluentbit_output_proc_bytes_total[5m])) / 1024")
            fb_err = _prom_f("sum(increase(fluentbit_output_errors_total[1h]))")
            fb_drop = _prom_f("sum(increase(fluentbit_output_dropped_records_total[1h]))")
            fb_outputs = []
            for r in (_query_prom_instant("sum by (name) (rate(fluentbit_output_proc_records_total[5m]))") or []):
                nm = str((r.get("metric") or {}).get("name") or "")
                if nm:
                    fb_outputs.append({"output": nm, "recordsPerSec": round(float(r["value"][1]), 2)})
            fb_outputs.sort(key=lambda x: (-x["recordsPerSec"], x["output"]))

            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "elasticsearch": {
                    "color": es_color,
                    "totalDocs": int(es_docs) if es_docs is not None else 0,
                    "indexingDocsPerSec": round(es_idx_rate, 1) if es_idx_rate is not None else 0.0,
                    "activeShards": int(es_act_sh) if es_act_sh is not None else 0,
                    "unassignedShards": int(es_un_sh) if es_un_sh is not None else 0,
                    "jvmHeapUsedMiB": round(es_heap_used / (1024 * 1024), 1) if es_heap_used is not None else None,
                    "jvmHeapMaxMiB": round(es_heap_max / (1024 * 1024), 1) if es_heap_max is not None else None,
                    "jvmHeapPct": es_heap_pct,
                    "dataSizeGiB": round(es_fs_size / (1024 ** 3), 2) if es_fs_size is not None else None,
                    "dataUsedGiB": round(es_used_b / (1024 ** 3), 2) if es_used_b is not None else None,
                    "dataAvailGiB": round(es_fs_avail / (1024 ** 3), 2) if es_fs_avail is not None else None,
                    "dataUsedPct": es_disk_pct,
                },
                "fluentbit": {
                    "recordsPerSec": round(fb_rps, 1) if fb_rps is not None else 0.0,
                    "throughputKiBs": round(fb_kibs, 1) if fb_kibs is not None else 0.0,
                    "outputErrors1h": int(round(fb_err)) if fb_err is not None else 0,
                    "droppedRecords1h": int(round(fb_drop)) if fb_drop is not None else 0,
                    "outputs": fb_outputs,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "elasticsearch": {}, "fluentbit": {}})
    if parsed.path == "/v1/live/alerts/rules" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": [], "rules": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/rules?type=alert", headers={"Accept": "application/json"}), timeout=10) as r_rl:
                rl_payload = _read_http_json(r_rl)
            groups_raw = ((rl_payload.get("data") or {}).get("groups") or [])
            rules_out = []
            groups_out = []
            firing_cnt = pending_cnt = inactive_cnt = err_cnt = 0
            for g in groups_raw:
                gname = str(g.get("name") or "default")
                g_rules = g.get("rules") or []
                g_firing = g_pending = 0
                for rl in g_rules:
                    if str(rl.get("type") or "alerting") != "alerting":
                        continue
                    st_s = str(rl.get("state") or "inactive").lower()
                    if st_s == "firing":
                        firing_cnt += 1
                        g_firing += 1
                    elif st_s == "pending":
                        pending_cnt += 1
                        g_pending += 1
                    else:
                        inactive_cnt += 1
                    hlth = str(rl.get("health") or "ok").lower()
                    if hlth != "ok":
                        err_cnt += 1
                    lbls = rl.get("labels") or {}
                    ann = rl.get("annotations") or {}
                    rules_out.append({
                        "group": gname,
                        "name": str(rl.get("name") or ""),
                        "state": st_s,
                        "severity": str(lbls.get("severity") or "info").lower(),
                        "durationSeconds": int(round(float(rl.get("duration") or 0))),
                        "query": str(rl.get("query") or ""),
                        "summary": str(ann.get("summary") or ann.get("description") or "")[:220],
                        "health": hlth,
                        "lastError": str(rl.get("lastError") or "")[:180],
                        "evalMs": round(float(rl.get("evaluationTime") or 0.0) * 1000.0, 2),
                        "activeAlerts": len(rl.get("alerts") or []),
                    })
                groups_out.append({"group": gname, "rules": len(g_rules), "firing": g_firing, "pending": g_pending})
            st_rank = {"firing": 0, "pending": 1, "inactive": 2}
            rules_out.sort(key=lambda x: (st_rank.get(x["state"], 9), x["group"], x["name"]))
            groups_out.sort(key=lambda x: (-x["firing"], -x["pending"], x["group"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "groupsTotal": len(groups_out),
                    "rulesTotal": len(rules_out),
                    "firingCount": firing_cnt,
                    "pendingCount": pending_cnt,
                    "inactiveCount": inactive_cnt,
                    "unhealthyRules": err_cnt,
                },
                "groups": groups_out,
                "rules": rules_out,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": [], "rules": []})
    if parsed.path == "/v1/live/notifications/health" and method == "GET":
        channels = []
        am_ok = False
        am_ver = ""
        am_silences = 0
        if am_base:
            try:
                with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=5) as r_am:
                    am_st = _read_http_json(r_am)
                am_ver = str((am_st.get("versionInfo") or {}).get("version") or "")
                am_ok = True
            except Exception:
                am_ok = False
            try:
                with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=5) as r_si:
                    s_list = _read_http_json(r_si)
                am_silences = sum(1 for s in (s_list or []) if (s.get("status") or {}).get("state") == "active")
            except Exception:
                am_silences = 0
        channels.append({"channel": "Alertmanager", "status": "operational" if am_ok else ("unconfigured" if not am_base else "degraded"), "detail": f"v{am_ver} · {am_silences} active silence(s)" if am_ok else "Not reachable"})
        mail_up = None
        if prom_base:
            try:
                r_m = _query_prom_instant("swirl_cloud_mail_relay_up") or []
                mail_up = float(r_m[0]["value"][1]) if r_m else None
            except Exception:
                mail_up = None
        channels.append({"channel": "Postfix SMTP Relay", "status": "operational" if (mail_up is not None and mail_up >= 1.0) else ("unknown" if mail_up is None else "degraded"), "detail": "swirl_cloud_mail_relay_up=1" if (mail_up is not None and mail_up >= 1.0) else "Check host postfix timer"})
        wh_cnt = 0
        try:
            wh_cnt = int(plane.conn.execute("SELECT COUNT(*) FROM webhooks").fetchone()[0])
        except Exception:
            wh_cnt = 0
        channels.append({"channel": "Console Webhooks", "status": "operational", "detail": f"{wh_cnt} registered webhook subscription(s)"})
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "channelsTotal": len(channels),
                "operationalCount": sum(1 for c in channels if c["status"] == "operational"),
                "activeSilences": am_silences,
                "webhooksRegistered": wh_cnt,
            },
            "channels": channels,
        })
    if parsed.path == "/v1/live/alerts/noise" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "alerts": []})
        try:
            flaps_map: dict[tuple[str, str], float] = {}
            for r in (_query_prom_instant('sum by (alertname) (changes(ALERTS_FOR_STATE[7d]))') or []):
                m = r.get("metric") or {}
                an_k = str(m.get("alertname") or "unknown")
                flaps_map[(an_k, "")] = float(r["value"][1])
            samples_map: dict[tuple[str, str], float] = {}
            for r in (_query_prom_instant('sum by (alertname, severity) (count_over_time(ALERTS{alertstate="firing"}[7d]))') or []):
                m = r.get("metric") or {}
                k = (str(m.get("alertname") or "unknown"), str(m.get("severity") or "warning"))
                samples_map[k] = float(r["value"][1])
            items_n = []
            seen_an = set()
            for an, sev in samples_map.keys():
                seen_an.add(an)
                fl = int(round(flaps_map.get((an, ""), 0.0)))
                sm_c = int(round(samples_map.get((an, sev), 0.0)))
                st_n = "flapping" if fl >= 6 else ("noisy" if (fl >= 3 or sm_c >= 500) else "occasional")
                items_n.append({
                    "alertname": an,
                    "severity": sev,
                    "flaps7d": fl,
                    "firingSamples7d": sm_c,
                    "status": st_n,
                })
            for (an, _), fv in flaps_map.items():
                if an not in seen_an and fv > 0:
                    fl = int(round(fv))
                    items_n.append({
                        "alertname": an,
                        "severity": "warning",
                        "flaps7d": fl,
                        "firingSamples7d": 0,
                        "status": "flapping" if fl >= 6 else ("noisy" if fl >= 3 else "occasional"),
                    })
            items_n.sort(key=lambda x: (-x["flaps7d"], -x["firingSamples7d"], x["alertname"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "window": "7d",
                "summary": {
                    "distinctAlerts7d": len(items_n),
                    "flappingCount": sum(1 for x in items_n if x["status"] == "flapping"),
                    "noisyCount": sum(1 for x in items_n if x["status"] == "noisy"),
                    "totalTransitions7d": sum(x["flaps7d"] for x in items_n),
                },
                "alerts": items_n[:50],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "alerts": []})
    if parsed.path == "/v1/live/prometheus/jobs" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            up_cnt = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (up)") or [])}
            tot_cnt = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (job) (up)") or [])}
            samples = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_samples_scraped)") or [])}
            dur_ms = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in (_query_prom_instant("avg by (job) (scrape_duration_seconds)") or [])}
            rows_j = []
            for j in sorted(set(tot_cnt.keys()) | set(samples.keys())):
                if not j:
                    continue
                u = up_cnt.get(j, 0)
                t = tot_cnt.get(j, 0)
                rows_j.append({
                    "job": j,
                    "targetsUp": u,
                    "targetsTotal": t,
                    "samplesScraped": samples.get(j, 0),
                    "avgScrapeMs": dur_ms.get(j, 0.0),
                    "status": "degraded" if u < t else "healthy",
                })
            rows_j.sort(key=lambda x: (-x["samplesScraped"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsTotal": len(rows_j),
                    "totalSamplesPerScrape": sum(x["samplesScraped"] for x in rows_j),
                    "degradedJobs": sum(1 for x in rows_j if x["status"] != "healthy"),
                    "topSampleJob": rows_j[0]["job"] if rows_j else "",
                },
                "jobs": rows_j[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/prometheus/rules-perf" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/rules", headers={"Accept": "application/json"}), timeout=8) as r_rp:
                rp_p = _read_http_json(r_rp)
            groups_out = []
            for g in ((rp_p.get("data") or {}).get("groups") or []):
                ev_ms = round(float(g.get("evaluationTime") or 0.0) * 1000.0, 2)
                iv_s = float(g.get("interval") or 60.0)
                pct_iv = round((ev_ms / (iv_s * 1000.0)) * 100.0, 2) if iv_s > 0 else 0.0
                rules_g = g.get("rules") or []
                err_c = sum(1 for rl in rules_g if rl.get("health") not in ("ok", "unknown", ""))
                st_g = "critical" if (err_c > 0 or pct_iv >= 25.0) else ("watch" if (ev_ms >= 500.0 or pct_iv >= 10.0) else "ok")
                groups_out.append({
                    "name": str(g.get("name") or ""),
                    "rulesCount": len(rules_g),
                    "intervalSeconds": iv_s,
                    "evaluationMs": ev_ms,
                    "intervalBudgetPct": pct_iv,
                    "errorRules": err_c,
                    "status": st_g,
                })
            groups_out.sort(key=lambda x: (-x["evaluationMs"], x["name"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "groupsTotal": len(groups_out),
                    "rulesTotal": sum(x["rulesCount"] for x in groups_out),
                    "slowGroupsOver500Ms": sum(1 for x in groups_out if x["evaluationMs"] >= 500.0),
                    "errorGroups": sum(1 for x in groups_out if x["errorRules"] > 0),
                    "maxEvalMs": groups_out[0]["evaluationMs"] if groups_out else 0.0,
                },
                "groups": groups_out[:50],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
    if parsed.path == "/v1/live/prometheus/cardinality" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "headStats": {}, "topMetricsBySeries": [], "topLabelsByValues": [], "topLabelsByMemoryBytes": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/status/tsdb", headers={"Accept": "application/json"}), timeout=8) as r_tsdb:
                tsdb_p = _read_http_json(r_tsdb)
            td = tsdb_p.get("data") or {}
            hs = td.get("headStats") or {}
            num_series = int(hs.get("numSeries") or 0)
            health_lbl = "high" if num_series >= 500000 else ("watch" if num_series >= 150000 else "healthy")
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "health": health_lbl,
                "headStats": {
                    "numSeries": num_series,
                    "numLabelPairs": int(hs.get("numLabelPairs") or 0),
                    "chunkCount": int(hs.get("chunkCount") or 0),
                    "minTime": hs.get("minTime"),
                    "maxTime": hs.get("maxTime"),
                },
                "topMetricsBySeries": (td.get("seriesCountByMetricName") or [])[:15],
                "topLabelsByValues": (td.get("labelValueCountByLabelName") or [])[:10],
                "topLabelsByMemoryBytes": (td.get("memoryInBytesByLabelName") or [])[:10],
                "topLabelPairs": (td.get("seriesCountByLabelValuePair") or [])[:10],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "headStats": {}, "topMetricsBySeries": [], "topLabelsByValues": [], "topLabelsByMemoryBytes": []})
    if parsed.path == "/v1/live/prometheus/targets" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": [], "targets": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/targets?state=active", headers={"Accept": "application/json"}), timeout=8) as r_tg:
                tg_payload = _read_http_json(r_tg)
            active = ((tg_payload.get("data") or {}).get("activeTargets") or [])
            job_map = {}
            targets_out = []
            for t_item in active:
                lbls = t_item.get("labels") or {}
                job = str(lbls.get("job") or "unknown")
                inst = str(lbls.get("instance") or t_item.get("scrapeUrl") or "")
                health = str(t_item.get("health") or "unknown").lower()
                dur_ms = round(float(t_item.get("lastScrapeDuration") or 0.0) * 1000.0, 1)
                err_s = str(t_item.get("lastError") or "")[:180]
                last_sc = str(t_item.get("lastScrape") or "")
                jrec = job_map.setdefault(job, {"job": job, "total": 0, "up": 0, "down": 0, "durSum": 0.0, "maxScrapeMs": 0.0})
                jrec["total"] += 1
                if health == "up":
                    jrec["up"] += 1
                else:
                    jrec["down"] += 1
                jrec["durSum"] += dur_ms
                if dur_ms > jrec["maxScrapeMs"]:
                    jrec["maxScrapeMs"] = dur_ms
                targets_out.append({
                    "job": job,
                    "instance": inst,
                    "namespace": str(lbls.get("namespace") or lbls.get("kubernetes_namespace") or ""),
                    "health": health,
                    "scrapeDurationMs": dur_ms,
                    "lastScrape": last_sc,
                    "lastError": err_s,
                })
            targets_out.sort(key=lambda x: (x["health"] == "up", -x["scrapeDurationMs"], x["job"], x["instance"]))
            jobs_out = [
                {
                    "job": j["job"],
                    "total": j["total"],
                    "up": j["up"],
                    "down": j["down"],
                    "avgScrapeMs": round(j["durSum"] / j["total"], 1) if j["total"] else 0.0,
                    "maxScrapeMs": j["maxScrapeMs"],
                }
                for j in sorted(job_map.values(), key=lambda x: (-x["down"], -x["total"], x["job"]))
            ]

            def _one_num(expr):
                rows = _query_prom_instant(expr) or []
                return float(rows[0]["value"][1]) if rows else None

            head_series = _one_num("prometheus_tsdb_head_series")
            stor_bytes = _one_num("prometheus_tsdb_storage_blocks_bytes")
            rule_fail = _one_num("sum(increase(prometheus_rule_evaluation_failures_total[1h]))")
            up_cnt = sum(1 for x in targets_out if x["health"] == "up")
            down_cnt = len(targets_out) - up_cnt
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "targetsTotal": len(targets_out),
                    "targetsUp": up_cnt,
                    "targetsDown": down_cnt,
                    "jobsTotal": len(jobs_out),
                    "headSeries": int(head_series) if head_series is not None else None,
                    "storageMiB": round(stor_bytes / (1024 * 1024), 1) if stor_bytes is not None else None,
                    "ruleEvalFailures1h": int(round(rule_fail)) if rule_fail is not None else 0,
                },
                "jobs": jobs_out,
                "targets": targets_out[:250],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": [], "targets": []})
    if parsed.path == "/v1/live/prometheus/query" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "resultType": "vector", "results": []})
        q_params = parse_qs(parsed.query)
        expr = (q_params.get("query") or [""])[0].strip()
        if not expr or len(expr) > 600:
            return self._send(400, {"error": "query parameter is required and must be <= 600 characters"})
        mode = (q_params.get("mode") or ["instant"])[0].strip().lower()
        if mode not in ("instant", "range"):
            mode = "instant"
        try:
            if mode == "range":
                win = (q_params.get("window") or ["6h"])[0].strip().lower()
                win_cfg = {"1h": (60, 120), "6h": (360, 600), "24h": (1440, 1800), "7d": (10080, 10800)}
                mins, step = win_cfg.get(win, (360, 600))
                end_ts = int(time.time())
                start_ts = end_ts - mins * 60
                u = f"{prom_base}/api/v1/query_range?{urlencode({'query': expr, 'start': start_ts, 'end': end_ts, 'step': step})}"
                with urlopen(u, timeout=8) as r_pr:
                    pl = _read_http_json(r_pr)
                if pl.get("status") != "success":
                    return self._send(400, {"error": pl.get("error") or "Prometheus query_range failed"})
                rows_out = []
                for item in ((pl.get("data") or {}).get("result") or [])[:12]:
                    pts = []
                    for ts_v, vs in (item.get("values") or []):
                        try:
                            fv = float(vs)
                            if math.isfinite(fv):
                                pts.append([int(float(ts_v)), round(fv, 4)])
                        except (TypeError, ValueError):
                            continue
                    vals = [p[1] for p in pts]
                    rows_out.append({
                        "metric": item.get("metric") or {},
                        "current": vals[-1] if vals else None,
                        "min": min(vals) if vals else None,
                        "max": max(vals) if vals else None,
                        "avg": round(sum(vals) / len(vals), 4) if vals else None,
                        "points": pts,
                    })
                return self._send(200, {
                    "available": True,
                    "mode": "range",
                    "window": win,
                    "query": expr,
                    "resultType": "matrix",
                    "count": len(rows_out),
                    "results": rows_out,
                })
            u = f"{prom_base}/api/v1/query?{urlencode({'query': expr})}"
            with urlopen(u, timeout=8) as r_pr:
                pl = _read_http_json(r_pr)
            if pl.get("status") != "success":
                return self._send(400, {"error": pl.get("error") or "Prometheus query failed"})
            data_obj = pl.get("data") or {}
            rtype = str(data_obj.get("resultType") or "vector")
            raw_res = data_obj.get("result") or []
            rows_out = []
            if rtype == "scalar" and isinstance(raw_res, list) and len(raw_res) == 2:
                try:
                    sv = float(raw_res[1])
                    fv = round(sv, 4) if math.isfinite(sv) else str(raw_res[1])
                except (TypeError, ValueError):
                    fv = str(raw_res[1])
                rows_out.append({"metric": {}, "timestamp": int(float(raw_res[0])), "value": fv})
            elif isinstance(raw_res, list):
                for item in raw_res[:100]:
                    v = item.get("value") or [0, "0"]
                    try:
                        sv = float(v[1])
                        fv = round(sv, 4) if math.isfinite(sv) else str(v[1])
                    except (TypeError, ValueError):
                        fv = str(v[1])
                    rows_out.append({
                        "metric": item.get("metric") or {},
                        "timestamp": int(float(v[0])) if v else 0,
                        "value": fv,
                    })
            return self._send(200, {
                "available": True,
                "mode": "instant",
                "query": expr,
                "resultType": rtype,
                "count": len(rows_out),
                "results": rows_out,
            })
        except HTTPError as err:
            with err:
                try:
                    detail = json.loads(err.read(MAX_UPSTREAM_ERR_BYTES).decode("utf-8", errors="replace")).get("error", str(err))
                except Exception:
                    detail = str(err)
            return self._send(400, {"error": f"PromQL error: {detail}"})
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "results": []})
    if parsed.path == "/v1/live/alerts/silences/audit" and method == "GET":
        if not am_base:
            return self._send(200, {"available": False, "reason": "ALERTMANAGER_URL not configured", "summary": {}, "longLivedSilences": [], "suppressedAlerts": []})
        try:
            with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=8) as r_s:
                raw_sil = _read_http_json(r_s)
            with urlopen(Request(f"{am_base}/api/v2/alerts?silenced=true&active=false&inhibited=false", headers={"Accept": "application/json"}), timeout=8) as r_a:
                raw_sup = _read_http_json(r_a)
            now_dt = datetime.now(timezone.utc)
            active_s = pending_s = expired_s = 0
            long_lived = []
            for s in (raw_sil or []):
                st = str((s.get("status") or {}).get("state") or "")
                if st == "active":
                    active_s += 1
                elif st == "pending":
                    pending_s += 1
                else:
                    expired_s += 1
                    continue
                ends = str(s.get("endsAt") or "")
                rem_d = None
                if ends:
                    try:
                        rem_d = round((datetime.fromisoformat(ends.replace("Z", "+00:00")) - now_dt).total_seconds() / 86400.0, 1)
                    except ValueError:
                        rem_d = None
                if rem_d is not None and rem_d >= 7.0:
                    long_lived.append({
                        "id": s.get("id"),
                        "state": st,
                        "createdBy": s.get("createdBy"),
                        "comment": str(s.get("comment") or "")[:160],
                        "remainingDays": rem_d,
                        "endsAt": ends,
                        "matchers": [f"{m.get('name')}={m.get('value')}" for m in (s.get("matchers") or [])],
                    })
            sup_out = []
            for al in (raw_sup or []):
                lbls = al.get("labels") or {}
                sup_out.append({
                    "alertname": str(lbls.get("alertname") or "Alert"),
                    "severity": str(lbls.get("severity") or "info"),
                    "namespace": str(lbls.get("namespace") or ""),
                    "silencedBy": list((al.get("status") or {}).get("silencedBy") or []),
                    "startsAt": str(al.get("startsAt") or ""),
                })
            return self._send(200, {
                "available": True,
                "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeSilences": active_s,
                    "pendingSilences": pending_s,
                    "expiredSilences": expired_s,
                    "longLivedOver7d": len(long_lived),
                    "suppressedAlertsCount": len(sup_out),
                },
                "longLivedSilences": long_lived,
                "suppressedAlerts": sup_out[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "longLivedSilences": [], "suppressedAlerts": []})
    if parsed.path == "/v1/live/alerts/silences" and method == "GET":
        if not am_base:
            return self._send(200, {"available": False, "reason": "ALERTMANAGER_URL not configured", "silences": []})
        try:
            with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=8) as r_am:
                raw_s = _read_http_json(r_am)
            silences = []
            for s in (raw_s if isinstance(raw_s, list) else []):
                st_val = str((s.get("status") or {}).get("state") or "")
                if st_val == "expired":
                    continue
                silences.append({
                    "id": str(s.get("id") or ""),
                    "state": st_val,
                    "matchers": [
                        {"name": str(m.get("name") or ""), "value": str(m.get("value") or ""), "isRegex": bool(m.get("isRegex"))}
                        for m in (s.get("matchers") or [])
                    ],
                    "startsAt": str(s.get("startsAt") or ""),
                    "endsAt": str(s.get("endsAt") or ""),
                    "createdBy": str(s.get("createdBy") or ""),
                    "comment": str(s.get("comment") or ""),
                })
            silences.sort(key=lambda x: x["endsAt"])
            return self._send(200, {"available": True, "count": len(silences), "silences": silences})
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "silences": []})
    if parsed.path == "/v1/live/alerts/silences" and method == "POST":
        _require_live_admin()
        if not am_base:
            return self._send(503, {"error": "ALERTMANAGER_URL is not configured"})
        body = self._read_json()
        matchers_in = body.get("matchers")
        if not matchers_in and body.get("alertname"):
            matchers_in = [{"name": "alertname", "value": str(body["alertname"]).strip(), "isRegex": False}]
            if body.get("namespace"):
                matchers_in.append({"name": "namespace", "value": str(body["namespace"]).strip(), "isRegex": False})
        clean_matchers = []
        for m in (matchers_in or []):
            mn = str(m.get("name") or "").strip()
            mv = str(m.get("value") or "").strip()
            if not mn or not mv or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", mn):
                raise ValueError(f"Invalid Alertmanager matcher: {m!r}")
            clean_matchers.append({"name": mn, "value": mv, "isRegex": bool(m.get("isRegex", False)), "isEqual": True})
        if not clean_matchers:
            raise ValueError("At least one valid matcher (e.g. alertname) is required")
        dur_min = _strict_int(body, "durationMinutes", 60)
        if not (5 <= dur_min <= 10080):
            raise ValueError("durationMinutes must be between 5 and 10080 (7 days)")
        comment = str(body.get("comment") or "").strip()
        if len(comment) < 3:
            raise ValueError("A brief audit comment (>= 3 chars) is required when creating a silence")
        now_utc = datetime.now(timezone.utc)
        starts_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        ends_iso = (now_utc + timedelta(minutes=dur_min)).strftime("%Y-%m-%dT%H:%M:%SZ")
        am_payload = json.dumps({
            "matchers": clean_matchers,
            "startsAt": starts_iso,
            "endsAt": ends_iso,
            "createdBy": actor,
            "comment": comment[:300],
        }).encode("utf-8")
        req_am = Request(f"{am_base}/api/v2/silences", data=am_payload, headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST")
        with urlopen(req_am, timeout=8) as r_am:
            created_s = _read_http_json(r_am)
        sid = str(created_s.get("silenceID") or "")
        out_s = {"silenceId": sid, "startsAt": starts_iso, "endsAt": ends_iso, "matchers": clean_matchers, "comment": comment[:300], "createdBy": actor}
        plane._record_audit(actor, role, "live.alert.silence.create", "cluster", "live", sid or "silence", None, out_s, "allowed", f"created Alertmanager silence ({dur_min}m): {comment[:120]}", None)
        plane.conn.commit()
        return self._send(201, out_s)
    if len(parts) == 5 and parts[2] == "alerts" and parts[3] == "silences" and method == "DELETE":
        _require_live_admin()
        if not am_base:
            return self._send(503, {"error": "ALERTMANAGER_URL is not configured"})
        sid = parts[4].strip()
        if not re.fullmatch(r"[a-fA-F0-9-]{8,64}", sid):
            raise ValueError(f"Invalid silence ID: {sid!r}")
        req_am = Request(f"{am_base}/api/v2/silence/{quote(sid, safe='')}", headers={"Accept": "application/json"}, method="DELETE")
        with urlopen(req_am, timeout=8) as _r_am:
            pass
        res_s = {"silenceId": sid, "expired": True}
        plane._record_audit(actor, role, "live.alert.silence.expire", "cluster", "live", sid, None, res_s, "allowed", f"expired Alertmanager silence {sid}", None)
        plane.conn.commit()
        return self._send(200, res_s)
    if parsed.path == "/v1/live/alerts" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "alerts": [], "ruleGroups": []})
        try:
            with urlopen(f"{prom_base}/api/v1/alerts", timeout=8) as r_al:
                raw_alerts = (_read_http_json(r_al).get("data") or {}).get("alerts") or []
            with urlopen(f"{prom_base}/api/v1/rules?type=alert", timeout=8) as r_rl:
                raw_groups = (_read_http_json(r_rl).get("data") or {}).get("groups") or []

            sev_rank = {"critical": 0, "error": 1, "warning": 2, "info": 3}
            state_rank = {"firing": 0, "pending": 1}
            alerts = []
            for a in raw_alerts:
                lbl = a.get("labels") or {}
                ann = a.get("annotations") or {}
                st = str(a.get("state") or "firing").lower()
                sev = str(lbl.get("severity") or "warning").lower()
                alerts.append({
                    "alertname": str(lbl.get("alertname") or ""),
                    "state": st,
                    "severity": sev,
                    "owner": str(lbl.get("owner") or ""),
                    "namespace": str(lbl.get("namespace") or ""),
                    "target": str(lbl.get("duty") or lbl.get("check") or lbl.get("instance") or lbl.get("pod") or lbl.get("job") or ""),
                    "summary": str(ann.get("summary") or ""),
                    "description": str(ann.get("description") or "")[:300],
                    "runbookUrl": str(ann.get("runbook_url") or ""),
                    "activeAt": str(a.get("activeAt") or ""),
                })
            alerts.sort(key=lambda x: (state_rank.get(x["state"], 9), sev_rank.get(x["severity"], 9), x["alertname"], x["target"]))

            rule_groups = []
            total_rules = 0
            unhealthy_rules = 0
            for g in raw_groups:
                rules = g.get("rules") or []
                bad = sum(1 for rl in rules if rl.get("health") not in ("ok", "unknown", None))
                total_rules += len(rules)
                unhealthy_rules += bad
                rule_groups.append({
                    "name": str(g.get("name") or ""),
                    "ruleCount": len(rules),
                    "evaluationTime": round(float(g.get("evaluationTime") or 0.0), 4),
                    "healthy": bad == 0,
                })
            rule_groups.sort(key=lambda x: x["name"])

            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "firing": sum(1 for a in alerts if a["state"] == "firing"),
                    "pending": sum(1 for a in alerts if a["state"] == "pending"),
                    "critical": sum(1 for a in alerts if a["severity"] == "critical"),
                    "warning": sum(1 for a in alerts if a["severity"] == "warning"),
                    "info": sum(1 for a in alerts if a["severity"] == "info"),
                    "ruleGroups": len(rule_groups),
                    "totalRules": total_rules,
                    "unhealthyRules": unhealthy_rules,
                },
                "alerts": alerts,
                "ruleGroups": rule_groups,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "alerts": [], "ruleGroups": []})
    if parsed.path == "/v1/live/events/timeline" and method == "GET":
        qs_e = parse_qs(parsed.query)
        ns_e = (qs_e.get("namespace", [""])[0] or "").strip() or None
        kd_e = (qs_e.get("kind", [""])[0] or "").strip() or None
        tp_e = (qs_e.get("type", [""])[0] or "").strip() or None
        lm_e = max(1, min(500, int((qs_e.get("limit", ["80"])[0] or "80").strip() or 80)))
        return self._send(200, k8s_client.get_events_timeline(namespace=ns_e, kind=kd_e, event_type=tp_e, limit=lm_e))
    if parsed.path == "/v1/live/observability/prom-targets-scrape-relabel-drops" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            raw_r = _query_prom_instant("sum by (job) (scrape_samples_scraped)") or []
            kept_r = _query_prom_instant("sum by (job) (scrape_samples_post_metric_relabeling)") or []
            kept_m = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in kept_r}
            rows_rd = []
            tot_raw = tot_kept = 0
            for r in raw_r:
                jb = str((r.get("metric") or {}).get("job") or "")
                if not jb:
                    continue
                rv = int(round(float(r["value"][1])))
                kv = kept_m.get(jb, rv)
                dr = max(0, rv - kv)
                tot_raw += rv
                tot_kept += kv
                rows_rd.append({
                    "job": jb,
                    "rawSamples": rv,
                    "keptSamples": kv,
                    "droppedSamples": dr,
                    "dropPct": round((dr / rv) * 100.0, 1) if rv else 0.0,
                })
            rows_rd.sort(key=lambda x: (-x["droppedSamples"], -x["rawSamples"], x["job"]))
            tot_dr = max(0, tot_raw - tot_kept)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_rd),
                    "rawSamplesTotal": tot_raw,
                    "keptSamplesTotal": tot_kept,
                    "relabelDropSavingsPct": round((tot_dr / tot_raw) * 100.0, 1) if tot_raw else 0.0,
                },
                "jobs": rows_rd[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-duration-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "targets": []})
        try:
            sd_r = _query_prom_instant("topk(25, scrape_duration_seconds)") or []
            rows_sd = []
            for r in sd_r:
                m = r.get("metric") or {}
                ms = round(float(r["value"][1]) * 1000.0, 2)
                rows_sd.append({
                    "job": str(m.get("job") or ""),
                    "instance": str(m.get("instance") or ""),
                    "namespace": str(m.get("namespace") or ""),
                    "durationMs": ms,
                })
            rows_sd.sort(key=lambda x: (-x["durationMs"], x["job"], x["instance"]))
            max_ms = rows_sd[0]["durationMs"] if rows_sd else 0.0
            avg_ms = round(sum(x["durationMs"] for x in rows_sd) / len(rows_sd), 2) if rows_sd else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "targetsReturned": len(rows_sd),
                    "slowestDurationMs": max_ms,
                    "top25AvgMs": avg_ms,
                    "slowestJob": rows_sd[0]["job"] if rows_sd else "none",
                },
                "targets": rows_sd,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "targets": []})
    if parsed.path == "/v1/live/observability/prom-targets-up-ratio-by-job" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            up_r = _query_prom_instant("sum by (job) (up)") or []
            tot_r = _query_prom_instant("count by (job) (up)") or []
            up_m = {str((r.get("metric") or {}).get("job") or ""): int(float(r["value"][1])) for r in up_r}
            tot_m = {str((r.get("metric") or {}).get("job") or ""): int(float(r["value"][1])) for r in tot_r}
            jobs_up = []
            sum_up = sum_tot = degraded_j = 0
            for j in sorted(set(up_m) | set(tot_m)):
                if not j:
                    continue
                u = up_m.get(j, 0)
                t = tot_m.get(j, 0)
                pct = round((u / t) * 100.0, 1) if t else 0.0
                sum_up += u
                sum_tot += t
                if u < t:
                    degraded_j += 1
                jobs_up.append({"job": j, "up": u, "total": t, "down": max(0, t - u), "upPct": pct})
            jobs_up.sort(key=lambda x: (x["upPct"], -x["total"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsTotal": len(jobs_up),
                    "targetsUp": sum_up,
                    "targetsTotal": sum_tot,
                    "degradedJobs": degraded_j,
                    "fleetUpPct": round((sum_up / sum_tot) * 100.0, 1) if sum_tot else 100.0,
                },
                "jobs": jobs_up,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-pool-targets" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pools": []})
        try:
            sd_r = _query_prom_instant("prometheus_sd_discovered_targets") or []
            rows_sd = []
            tot_disc = 0
            for r in sd_r:
                m = r.get("metric") or {}
                cnt = int(float(r["value"][1]))
                tot_disc += cnt
                rows_sd.append({
                    "config": str(m.get("config") or ""),
                    "name": str(m.get("name") or ""),
                    "discoveredTargets": cnt,
                })
            rows_sd.sort(key=lambda x: (-x["discoveredTargets"], x["config"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "sdPools": len(rows_sd),
                    "discoveredTargetsTotal": tot_disc,
                    "largestPool": rows_sd[0]["config"] if rows_sd else "none",
                },
                "pools": rows_sd,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pools": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-interval-audit" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            samp_r = _query_prom_instant("sum by (job) (scrape_samples_scraped)") or []
            dur_r = _query_prom_instant("avg by (job) (scrape_duration_seconds)") or []
            samp_m = {str((r.get("metric") or {}).get("job") or ""): int(float(r["value"][1])) for r in samp_r}
            dur_m = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]) * 1000.0, 2) for r in dur_r}
            rows_si = []
            tot_s = 0
            for j in sorted(set(samp_m) | set(dur_m)):
                if not j:
                    continue
                sc = samp_m.get(j, 0)
                dm = dur_m.get(j, 0.0)
                tot_s += sc
                rows_si.append({"job": j, "samplesScraped": sc, "avgDurationMs": dm})
            rows_si.sort(key=lambda x: (-x["avgDurationMs"], -x["samplesScraped"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_si),
                    "totalSamplesScraped": tot_s,
                    "slowestAvgMs": rows_si[0]["avgDurationMs"] if rows_si else 0.0,
                    "slowestJob": rows_si[0]["job"] if rows_si else "none",
                },
                "jobs": rows_si,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-head-series-and-chunks" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _pv(expr):
                res = _query_prom_instant(expr) or []
                return int(float(res[0]["value"][1])) if res else 0
            hs = _pv("prometheus_tsdb_head_series")
            hc = _pv("prometheus_tsdb_head_chunks")
            ct = _pv("prometheus_tsdb_compactions_total")
            cf = _pv("prometheus_tsdb_compactions_failed_total")
            rows_th = [
                {"metric": "prometheus_tsdb_head_series", "value": hs},
                {"metric": "prometheus_tsdb_head_chunks", "value": hc},
                {"metric": "prometheus_tsdb_compactions_total", "value": ct},
                {"metric": "prometheus_tsdb_compactions_failed_total", "value": cf},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "headSeries": hs,
                    "headChunks": hc,
                    "compactionsTotal": ct,
                    "compactionsFailed": cf,
                    "healthy": cf == 0,
                },
                "metrics": rows_th,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-timeout-pct" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            mx_r = _query_prom_instant("max by (job) (scrape_duration_seconds)") or []
            rows_tp = []
            for r in mx_r:
                j = str((r.get("metric") or {}).get("job") or "")
                if not j:
                    continue
                sec = round(float(r["value"][1]), 3)
                pct_15 = round((sec / 15.0) * 100.0, 2)
                rows_tp.append({"job": j, "maxDurationSec": sec, "budget15sUsedPct": pct_15})
            rows_tp.sort(key=lambda x: (-x["maxDurationSec"], x["job"]))
            peak_pct = rows_tp[0]["budget15sUsedPct"] if rows_tp else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_tp),
                    "peakBudget15sPct": peak_pct,
                    "slowestJob": rows_tp[0]["job"] if rows_tp else "none",
                    "healthy": peak_pct < 50.0,
                },
                "jobs": rows_tp,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-errors-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            tot_r = _query_prom_instant("count by (job) (up)") or []
            dn_r = _query_prom_instant("count by (job) (up == 0)") or []
            tot_m = {str((r.get("metric") or {}).get("job") or ""): int(float(r["value"][1])) for r in tot_r}
            dn_m = {str((r.get("metric") or {}).get("job") or ""): int(float(r["value"][1])) for r in dn_r}
            rows_er = []
            sum_t = sum_d = 0
            for j in sorted(set(tot_m) | set(dn_m)):
                if not j:
                    continue
                t = tot_m.get(j, 0)
                d = dn_m.get(j, 0)
                sum_t += t
                sum_d += d
                rows_er.append({"job": j, "totalTargets": t, "downTargets": d, "errorPct": round((d / t) * 100.0, 2) if t else 0.0})
            rows_er.sort(key=lambda x: (-x["downTargets"], -x["totalTargets"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_er),
                    "targetsTotal": sum_t,
                    "downTargetsTotal": sum_d,
                    "fleetErrorPct": round((sum_d / sum_t) * 100.0, 2) if sum_t else 0.0,
                    "zeroScrapeErrors": sum_d == 0,
                },
                "jobs": rows_er,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-staleness-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            st_r = _query_prom_instant("time() - max by (job) (timestamp(up))") or []
            rows_st = []
            for r in st_r:
                j = str((r.get("metric") or {}).get("job") or "")
                if not j:
                    continue
                lag = round(max(0.0, float(r["value"][1])), 2)
                rows_st.append({"job": j, "lagSec": lag, "staleOver120s": lag > 120.0})
            rows_st.sort(key=lambda x: (-x["lagSec"], x["job"]))
            max_l = rows_st[0]["lagSec"] if rows_st else 0.0
            stale_n = sum(1 for x in rows_st if x["staleOver120s"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_st),
                    "maxLagSec": max_l,
                    "staleJobsOver120s": stale_n,
                    "allFresh": stale_n == 0,
                },
                "jobs": rows_st,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-series-per-job" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            sr_r = _query_prom_instant("sum by (job) (scrape_samples_post_metric_relabeling)") or []
            raw_j = []
            tot_s = 0
            for r in sr_r:
                j = str((r.get("metric") or {}).get("job") or "")
                if not j:
                    continue
                cnt = int(float(r["value"][1]))
                tot_s += cnt
                raw_j.append((j, cnt))
            rows_sj = [
                {"job": j, "keptSamples": cnt, "sharePct": round((cnt / tot_s) * 100.0, 2) if tot_s else 0.0}
                for j, cnt in sorted(raw_j, key=lambda kv: (-kv[1], kv[0]))
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_sj),
                    "totalKeptSamples": tot_s,
                    "topJob": rows_sj[0]["job"] if rows_sj else "none",
                    "topJobSharePct": rows_sj[0]["sharePct"] if rows_sj else 0.0,
                },
                "jobs": rows_sj,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-sample-limit-headroom" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            mx_r = _query_prom_instant("max by (job) (scrape_samples_scraped)") or []
            rows_sl = []
            for r in mx_r:
                j = str((r.get("metric") or {}).get("job") or "")
                if not j:
                    continue
                cnt = int(float(r["value"][1]))
                rows_sl.append({"job": j, "maxTargetSamples": cnt, "over50kSpike": cnt >= 50000})
            rows_sl.sort(key=lambda x: (-x["maxTargetSamples"], x["job"]))
            peak = rows_sl[0]["maxTargetSamples"] if rows_sl else 0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_sl),
                    "peakSingleTargetSamples": peak,
                    "topJob": rows_sl[0]["job"] if rows_sl else "none",
                    "healthy": peak < 100000,
                },
                "jobs": rows_sl,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-by-scrape-job-health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            cnt_r = _query_prom_instant("count by (job) (up)") or []
            avg_r = _query_prom_instant("avg by (job) (scrape_samples_post_metric_relabeling)") or []
            dur_r = _query_prom_instant("avg by (job) (scrape_duration_seconds)") or []
            cnt_m = {str((r.get("metric") or {}).get("job") or ""): int(float(r["value"][1])) for r in cnt_r}
            avg_m = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]), 1) for r in avg_r}
            dur_m = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]) * 1000.0, 2) for r in dur_r}
            rows_jh = []
            for j in sorted(set(cnt_m) | set(avg_m)):
                if not j:
                    continue
                rows_jh.append({
                    "job": j,
                    "targets": cnt_m.get(j, 0),
                    "avgSamplesPerTarget": avg_m.get(j, 0.0),
                    "avgDurationMs": dur_m.get(j, 0.0),
                })
            rows_jh.sort(key=lambda x: (-x["avgSamplesPerTarget"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_jh),
                    "targetsTotal": sum(x["targets"] for x in rows_jh),
                    "heaviestAvgJob": rows_jh[0]["job"] if rows_jh else "none",
                    "heaviestAvgSamples": rows_jh[0]["avgSamplesPerTarget"] if rows_jh else 0.0,
                },
                "jobs": rows_jh,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-body-and-meta" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            add_r = _query_prom_instant("sum by (job) (scrape_series_added)") or []
            scr_r = _query_prom_instant("sum by (job) (scrape_samples_scraped)") or []
            add_m = {str((r.get("metric") or {}).get("job") or ""): int(float(r["value"][1])) for r in add_r}
            scr_m = {str((r.get("metric") or {}).get("job") or ""): int(float(r["value"][1])) for r in scr_r}
            rows_bm = []
            tot_a = tot_s = 0
            for j in sorted(set(add_m) | set(scr_m)):
                if not j:
                    continue
                a, s = add_m.get(j, 0), scr_m.get(j, 0)
                tot_a += a
                tot_s += s
                rows_bm.append({"job": j, "seriesAdded": a, "samplesScraped": s, "churnPct": round((a / s) * 100.0, 3) if s else 0.0})
            rows_bm.sort(key=lambda x: (-x["churnPct"], -x["seriesAdded"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_bm),
                    "totalSeriesAdded": tot_a,
                    "totalSamplesScraped": tot_s,
                    "fleetChurnPct": round((tot_a / tot_s) * 100.0, 3) if tot_s else 0.0,
                },
                "jobs": rows_bm,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-rule-eval-failures-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
        try:
            ef_r = _query_prom_instant("sum by (rule_group) (prometheus_rule_evaluation_failures_total)") or []
            ms_r = _query_prom_instant("sum by (rule_group) (prometheus_rule_group_iterations_missed_total)") or []
            ef_m = {str((r.get("metric") or {}).get("rule_group") or ""): int(float(r["value"][1])) for r in ef_r}
            ms_m = {str((r.get("metric") or {}).get("rule_group") or ""): int(float(r["value"][1])) for r in ms_r}
            rows_rf = []
            tot_f = tot_m = 0
            for g in sorted(set(ef_m) | set(ms_m)):
                if not g:
                    continue
                f_c, m_c = ef_m.get(g, 0), ms_m.get(g, 0)
                tot_f += f_c
                tot_m += m_c
                rows_rf.append({"ruleGroup": g.split(";")[-1], "evalFailures": f_c, "missedIterations": m_c})
            rows_rf.sort(key=lambda x: (-(x["evalFailures"] + x["missedIterations"]), x["ruleGroup"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "ruleGroups": len(rows_rf),
                    "evalFailuresTotal": tot_f,
                    "missedIterationsTotal": tot_m,
                    "allHealthy": tot_f == 0 and tot_m == 0,
                },
                "groups": rows_rf,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-up-by-namespace" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            up_r = _query_prom_instant("sum by (namespace) (up)") or []
            tot_r = _query_prom_instant("count by (namespace) (up)") or []
            up_m = {str((r.get("metric") or {}).get("namespace") or "(cluster)"): int(float(r["value"][1])) for r in up_r}
            tot_m = {str((r.get("metric") or {}).get("namespace") or "(cluster)"): int(float(r["value"][1])) for r in tot_r}
            rows_ns = []
            sum_u = sum_t = 0
            for ns in sorted(set(up_m) | set(tot_m)):
                u, t = up_m.get(ns, 0), tot_m.get(ns, 0)
                sum_u += u
                sum_t += t
                rows_ns.append({"namespace": ns, "up": u, "total": t, "down": max(0, t - u), "upPct": round((u / t) * 100.0, 1) if t else 100.0})
            rows_ns.sort(key=lambda x: (x["upPct"], -x["total"], x["namespace"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesMonitored": len(rows_ns),
                    "targetsUp": sum_u,
                    "targetsTotal": sum_t,
                    "fleetUpPct": round((sum_u / sum_t) * 100.0, 1) if sum_t else 100.0,
                },
                "namespaces": rows_ns,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-up-by-job-down-list" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "downTargets": []})
        try:
            dn_r = _query_prom_instant("up == 0") or []
            tot_r = _query_prom_instant("count(up)") or []
            tot_t = int(float(tot_r[0]["value"][1])) if tot_r else 0
            rows_dn = []
            for r in dn_r:
                m = r.get("metric") or {}
                rows_dn.append({
                    "job": str(m.get("job") or ""),
                    "instance": str(m.get("instance") or ""),
                    "namespace": str(m.get("namespace") or ""),
                })
            rows_dn.sort(key=lambda x: (x["job"], x["instance"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "targetsTotal": tot_t,
                    "downTargetsCount": len(rows_dn),
                    "allTargetsUp": len(rows_dn) == 0,
                },
                "downTargets": rows_dn,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "downTargets": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-wal-corruptions-and-truncations" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _wv(expr):
                res = _query_prom_instant(expr) or []
                return int(float(res[0]["value"][1])) if res else 0
            cor = _wv("prometheus_tsdb_wal_corruptions_total")
            tr_t = _wv("prometheus_tsdb_wal_truncations_total")
            tr_f = _wv("prometheus_tsdb_wal_truncations_failed_total")
            fs_c = _wv("prometheus_tsdb_wal_fsync_duration_seconds_count")
            rows_wl = [
                {"metric": "wal_corruptions_total", "value": cor},
                {"metric": "wal_truncations_total", "value": tr_t},
                {"metric": "wal_truncations_failed_total", "value": tr_f},
                {"metric": "wal_fsync_count", "value": fs_c},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "walCorruptions": cor,
                    "walTruncations": tr_t,
                    "walTruncationsFailed": tr_f,
                    "walFsyncCount": fs_c,
                    "healthy": cor == 0 and tr_f == 0,
                },
                "metrics": rows_wl,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-alertmanager-silences-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "states": []})
        try:
            am_r = _query_prom_instant("alertmanager_silences") or []
            by_st: dict[str, int] = {}
            for r in am_r:
                st = str((r.get("metric") or {}).get("state") or "unknown")
                by_st[st] = by_st.get(st, 0) + int(float(r["value"][1]))
            rows_am = [{"state": k, "count": v} for k, v in sorted(by_st.items())]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeSilences": by_st.get("active", 0),
                    "pendingSilences": by_st.get("pending", 0),
                    "expiredSilences": by_st.get("expired", 0),
                    "statesObserved": len(rows_am),
                },
                "states": rows_am,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "states": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-compactions-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _cv(expr):
                res = _query_prom_instant(expr) or []
                return int(float(res[0]["value"][1])) if res else 0
            ctot = _cv("prometheus_tsdb_compactions_total")
            cfail = _cv("prometheus_tsdb_compactions_failed_total")
            cdur = _cv("prometheus_tsdb_compaction_duration_seconds_count")
            rows_cm = [
                {"metric": "tsdb_compactions_total", "value": ctot},
                {"metric": "tsdb_compactions_failed_total", "value": cfail},
                {"metric": "tsdb_compaction_duration_count", "value": cdur},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "compactionsTotal": ctot,
                    "compactionsFailed": cfail,
                    "durationObservations": cdur,
                    "healthy": cfail == 0,
                },
                "metrics": rows_cm,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-rule-group-missed-iterations" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "ruleGroups": []})
        try:
            rg_r = _query_prom_instant("prometheus_rule_group_iterations_missed_total") or []
            rows_rg = []
            tot_m = grp_m = 0
            for r in rg_r:
                gname = str((r.get("metric") or {}).get("rule_group") or "unknown")
                short_g = gname.split(";")[-1] if ";" in gname else gname
                val = int(float(r["value"][1]))
                tot_m += val
                if val > 0:
                    grp_m += 1
                rows_rg.append({"ruleGroup": short_g, "missedIterations": val})
            rows_rg.sort(key=lambda x: (-x["missedIterations"], x["ruleGroup"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "ruleGroupsTotal": len(rows_rg),
                    "totalMissedIterations": tot_m,
                    "groupsWithMisses": grp_m,
                    "zeroMissed": tot_m == 0,
                },
                "ruleGroups": rows_rg,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "ruleGroups": []})
    if parsed.path == "/v1/live/observability/prom-http-requests-handler-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "handlers": []})
        try:
            hr = _query_prom_instant("topk(10, sum by (handler) (prometheus_http_requests_total))") or []
            rows_h = []
            tot_req = 0
            for r in hr:
                hname = str((r.get("metric") or {}).get("handler") or "unknown")
                val = int(float(r["value"][1]))
                tot_req += val
                rows_h.append({"handler": hname, "requestsTotal": val})
            rows_h.sort(key=lambda x: (-x["requestsTotal"], x["handler"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "handlersReturned": len(rows_h),
                    "top10RequestsTotal": tot_req,
                    "busiestHandler": rows_h[0]["handler"] if rows_h else "none",
                },
                "handlers": rows_h,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "handlers": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-head-series-growth-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _hv(expr):
                res = _query_prom_instant(expr) or []
                return int(float(res[0]["value"][1])) if res else 0
            ser = _hv("prometheus_tsdb_head_series")
            chk = _hv("prometheus_tsdb_head_chunks")
            gc = _hv("prometheus_tsdb_head_gc_duration_seconds_count")
            ratio = round(chk / ser, 2) if ser else 0.0
            rows_hs = [
                {"metric": "head_series_active", "value": ser},
                {"metric": "head_chunks_active", "value": chk},
                {"metric": "chunks_per_series_ratio", "value": ratio},
                {"metric": "head_gc_cycles_total", "value": gc},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "headSeries": ser,
                    "headChunks": chk,
                    "chunksPerSeries": ratio,
                    "headGcCycles": gc,
                    "healthy": ser < 500000,
                },
                "metrics": rows_hs,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-alertmanager-notifications-total" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "integrations": []})
        try:
            nt_r = _query_prom_instant("sum by (integration) (alertmanager_notifications_total)") or []
            fl_r = _query_prom_instant("sum by (integration) (alertmanager_notifications_failed_total)") or []
            imap2: dict[str, dict[str, int]] = {}
            for r in nt_r:
                ig = str((r.get("metric") or {}).get("integration") or "unknown")
                imap2.setdefault(ig, {"sent": 0, "failed": 0})["sent"] = int(float(r["value"][1]))
            for r in fl_r:
                ig = str((r.get("metric") or {}).get("integration") or "unknown")
                imap2.setdefault(ig, {"sent": 0, "failed": 0})["failed"] = int(float(r["value"][1]))
            rows_ig = [{"integration": k, **v} for k, v in sorted(imap2.items(), key=lambda kv: (-kv[1]["failed"], -kv[1]["sent"], kv[0]))]
            tot_s = sum(x["sent"] for x in rows_ig)
            tot_f = sum(x["failed"] for x in rows_ig)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "integrationsCount": len(rows_ig),
                    "notificationsTotal": tot_s,
                    "notificationsFailed": tot_f,
                    "zeroFailures": tot_f == 0,
                },
                "integrations": rows_ig,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "integrations": []})
    if parsed.path == "/v1/live/observability/prom-scrape-duration-p95-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _sv_ms(expr):
                res = _query_prom_instant(expr) or []
                return round(float(res[0]["value"][1]) * 1000.0, 2) if res else 0.0
            p95 = _sv_ms("quantile(0.95, scrape_duration_seconds)")
            mx = _sv_ms("max(scrape_duration_seconds)")
            av = _sv_ms("avg(scrape_duration_seconds)")
            rows_sd = [
                {"metric": "scrape_p95_ms", "value": p95},
                {"metric": "scrape_max_ms", "value": mx},
                {"metric": "scrape_avg_ms", "value": av},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "p95ScrapeMs": p95,
                    "maxScrapeMs": mx,
                    "avgScrapeMs": av,
                    "healthy": p95 < 1000.0,
                },
                "metrics": rows_sd,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-head-chunks-ratio" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _hc(expr):
                res = _query_prom_instant(expr) or []
                return int(float(res[0]["value"][1])) if res else 0
            act_c = _hc("prometheus_tsdb_head_chunks")
            act_s = _hc("prometheus_tsdb_head_series")
            cre_c = _hc("prometheus_tsdb_head_chunks_created_total")
            rem_c = _hc("prometheus_tsdb_head_chunks_removed_total")
            rat = round(act_c / act_s, 2) if act_s else 0.0
            rows_hc = [
                {"metric": "head_chunks_active", "value": act_c},
                {"metric": "head_series_active", "value": act_s},
                {"metric": "chunks_per_series_ratio", "value": rat},
                {"metric": "head_chunks_created_total", "value": cre_c},
                {"metric": "head_chunks_removed_total", "value": rem_c},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeChunks": act_c,
                    "activeSeries": act_s,
                    "chunksPerSeries": rat,
                    "createdTotal": cre_c,
                    "removedTotal": rem_c,
                    "healthy": rat < 10.0,
                },
                "metrics": rows_hc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-sd-discovered-targets-by-config" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "configs": []})
        try:
            sd_r = _query_prom_instant('sum by (config) (prometheus_sd_discovered_targets{name="scrape"})') or []
            rows_sd2 = [
                {"config": str((r.get("metric") or {}).get("config") or "unknown"), "discoveredTargets": int(float(r["value"][1]))}
                for r in sd_r
            ]
            rows_sd2.sort(key=lambda x: (-x["discoveredTargets"], x["config"]))
            tot_dt = sum(x["discoveredTargets"] for x in rows_sd2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "scrapeConfigsCount": len(rows_sd2),
                    "totalDiscoveredTargets": tot_dt,
                    "largestConfig": rows_sd2[0]["config"] if rows_sd2 else "none",
                },
                "configs": rows_sd2,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "configs": []})
    if parsed.path == "/v1/live/observability/prom-engine-queries-concurrency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _eq(expr):
                res = _query_prom_instant(expr) or []
                return int(float(res[0]["value"][1])) if res else 0
            act_q = _eq("prometheus_engine_queries")
            max_q = _eq("prometheus_engine_queries_concurrent_max")
            samp_t = _eq("prometheus_engine_query_samples_total")
            util_p = round((act_q / max_q) * 100.0, 1) if max_q else 0.0
            rows_eq = [
                {"metric": "active_queries", "value": act_q},
                {"metric": "concurrent_queries_max", "value": max_q},
                {"metric": "concurrency_util_pct", "value": util_p},
                {"metric": "query_samples_total", "value": samp_t},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeQueries": act_q,
                    "maxConcurrentQueries": max_q,
                    "concurrencyUtilPct": util_p,
                    "querySamplesTotal": samp_t,
                    "healthy": util_p < 80.0,
                },
                "metrics": rows_eq,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-engine-query-log-status" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "slices": []})
        try:
            ql_r = _query_prom_instant("prometheus_engine_query_log_enabled") or []
            sl_r = _query_prom_instant("prometheus_engine_query_duration_seconds_count") or []
            qlog_en = bool(int(float(ql_r[0]["value"][1]))) if ql_r else False
            rows_sl = [
                {"slice": str((r.get("metric") or {}).get("slice") or "unknown"), "evaluations": int(float(r["value"][1]))}
                for r in sl_r
            ]
            rows_sl.sort(key=lambda x: (-x["evaluations"], x["slice"]))
            inner_ev = next((x["evaluations"] for x in rows_sl if x["slice"] == "inner_eval"), 0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "queryLogEnabled": qlog_en,
                    "slicesTracked": len(rows_sl),
                    "innerEvalCount": inner_ev,
                },
                "slices": rows_sl,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "slices": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-blocks-loaded-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _bv(expr):
                res = _query_prom_instant(expr) or []
                return float(res[0]["value"][1]) if res else 0.0
            blk = int(_bv("prometheus_tsdb_blocks_loaded"))
            low = _bv("prometheus_tsdb_lowest_timestamp_seconds")
            hi = _bv("prometheus_tsdb_head_max_time_seconds")
            span_d = round(max(hi - low, 0.0) / 86400.0, 2) if (low and hi) else 0.0
            rows_bl = [
                {"metric": "tsdb_blocks_loaded", "value": blk},
                {"metric": "retention_span_days", "value": span_d},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "blocksLoaded": blk,
                    "retentionSpanDays": span_d,
                    "healthy": blk > 0,
                },
                "metrics": rows_bl,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-symbol-table-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _stv(expr):
                res = _query_prom_instant(expr) or []
                return float(res[0]["value"][1]) if res else 0.0
            sym_kb = round(_stv("prometheus_tsdb_symbol_table_size_bytes") / 1024.0, 1)
            ser_cr = int(_stv("prometheus_tsdb_head_series_created_total"))
            ser_rm = int(_stv("prometheus_tsdb_head_series_removed_total"))
            rows_st = [
                {"metric": "symbol_table_size_kib", "value": sym_kb},
                {"metric": "head_series_created_total", "value": ser_cr},
                {"metric": "head_series_removed_total", "value": ser_rm},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "symbolTableKiB": sym_kb,
                    "seriesCreatedTotal": ser_cr,
                    "seriesRemovedTotal": ser_rm,
                    "healthy": sym_kb < 65536.0,
                },
                "metrics": rows_st,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-targets-post-relabel-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "targets": []})
        try:
            pr = _query_prom_instant("topk(25, scrape_samples_post_metric_relabeling)") or []
            rows_pr = []
            for r in pr:
                m = r.get("metric") or {}
                rows_pr.append({
                    "job": str(m.get("job") or ""),
                    "namespace": str(m.get("namespace") or "—"),
                    "instance": str(m.get("instance") or ""),
                    "keptSamples": int(round(float(r["value"][1]))),
                })
            rows_pr.sort(key=lambda x: (-x["keptSamples"], x["job"], x["instance"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "targetsReturned": len(rows_pr),
                    "maxKeptSamples": rows_pr[0]["keptSamples"] if rows_pr else 0,
                    "top25KeptSum": sum(x["keptSamples"] for x in rows_pr),
                    "topJob": rows_pr[0]["job"] if rows_pr else "none",
                },
                "targets": rows_pr,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "targets": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-series-added" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            sa_r = _query_prom_instant("sum by (job) (scrape_series_added)") or []
            rows_sa = []
            tot_add = 0
            for r in sa_r:
                jb = str((r.get("metric") or {}).get("job") or "")
                cnt = int(round(float(r["value"][1])))
                if not jb:
                    continue
                tot_add += cnt
                rows_sa.append({"job": jb, "seriesAdded": cnt})
            rows_sa.sort(key=lambda x: (-x["seriesAdded"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_sa),
                    "totalSeriesAdded": tot_add,
                    "topChurnJob": rows_sa[0]["job"] if rows_sa and rows_sa[0]["seriesAdded"] > 0 else "none",
                    "healthy": tot_add < 10000,
                },
                "jobs": rows_sa[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-alertmanager-notifications-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "integrations": []})
        try:
            nt_r = _query_prom_instant("sum by (integration) (alertmanager_notifications_total)") or []
            nf_r = _query_prom_instant("sum by (integration) (alertmanager_notifications_failed_total)") or []
            nf_m = {str((r.get("metric") or {}).get("integration") or ""): int(round(float(r["value"][1]))) for r in nf_r}
            rows_am = []
            tot_n = tot_f = 0
            for r in nt_r:
                intg = str((r.get("metric") or {}).get("integration") or "")
                if not intg:
                    continue
                sc = int(round(float(r["value"][1])))
                fc = nf_m.get(intg, 0)
                tot_n += sc
                tot_f += fc
                rows_am.append({
                    "integration": intg,
                    "sentTotal": sc,
                    "failedTotal": fc,
                    "successPct": round(((sc - fc) / sc) * 100.0, 1) if sc else 100.0,
                })
            rows_am.sort(key=lambda x: (-x["failedTotal"], -x["sentTotal"], x["integration"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "integrationsConfigured": len(rows_am),
                    "notificationsSentTotal": tot_n,
                    "notificationsFailedTotal": tot_f,
                    "healthy": tot_f == 0,
                },
                "integrations": rows_am,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "integrations": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-samples-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "targets": []})
        try:
            sr = _query_prom_instant("topk(25, scrape_samples_scraped)") or []
            rows_st = []
            for r in sr:
                m = r.get("metric") or {}
                rows_st.append({
                    "job": str(m.get("job") or ""),
                    "namespace": str(m.get("namespace") or "—"),
                    "instance": str(m.get("instance") or ""),
                    "samplesScraped": int(round(float(r["value"][1]))),
                })
            rows_st.sort(key=lambda x: (-x["samplesScraped"], x["job"], x["instance"]))
            top_s = rows_st[0]["samplesScraped"] if rows_st else 0
            tot_top = sum(x["samplesScraped"] for x in rows_st)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "topTargetsReturned": len(rows_st),
                    "maxTargetSamples": top_s,
                    "top25SamplesSum": tot_top,
                    "topJob": rows_st[0]["job"] if rows_st else "none",
                },
                "targets": rows_st,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "targets": []})
    if parsed.path == "/v1/live/observability/prom-targets-by-namespace" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            t_r = _query_prom_instant("count by (namespace) (up)") or []
            u_r = _query_prom_instant("sum by (namespace) (up == 1)") or []
            u_m = {str((r.get("metric") or {}).get("namespace") or "(cluster/host)"): int(round(float(r["value"][1]))) for r in u_r}
            rows_tn = []
            tot_t = tot_u = 0
            for r in t_r:
                ns_t = str((r.get("metric") or {}).get("namespace") or "(cluster/host)")
                cnt_t = int(round(float(r["value"][1])))
                up_t = u_m.get(ns_t, 0)
                tot_t += cnt_t
                tot_u += up_t
                rows_tn.append({
                    "namespace": ns_t,
                    "targetsTotal": cnt_t,
                    "targetsUp": up_t,
                    "availabilityPct": round((up_t / cnt_t) * 100.0, 1) if cnt_t else 100.0,
                })
            rows_tn.sort(key=lambda x: (x["availabilityPct"], -x["targetsTotal"], x["namespace"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesScraped": len(rows_tn),
                    "targetsTotal": tot_t,
                    "targetsUp": tot_u,
                    "availabilityPct": round((tot_u / tot_t) * 100.0, 2) if tot_t else 100.0,
                },
                "namespaces": rows_tn,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-timeout-headroom" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            mx_r = _query_prom_instant("max by (job) (scrape_duration_seconds)") or []
            av_r = _query_prom_instant("avg by (job) (scrape_duration_seconds)") or []
            av_m = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in av_r}
            rows_th = []
            for r in mx_r:
                jb = str((r.get("metric") or {}).get("job") or "")
                if not jb:
                    continue
                mx_ms = round(float(r["value"][1]) * 1000.0, 1)
                av_ms = av_m.get(jb, mx_ms)
                j_rat = round(mx_ms / av_ms, 2) if av_ms > 0 else 1.0
                rows_th.append({"job": jb, "avgMs": av_ms, "maxMs": mx_ms, "jitterRatio": j_rat})
            rows_th.sort(key=lambda x: (-x["maxMs"], -x["jitterRatio"], x["job"]))
            peak_ms = rows_th[0]["maxMs"] if rows_th else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsProfiled": len(rows_th),
                    "peakScrapeMs": peak_ms,
                    "slowestJob": rows_th[0]["job"] if rows_th else "none",
                    "healthy": peak_ms < 5000.0,
                },
                "jobs": rows_th[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-wal-size-and-samples" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _ws(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            samp_s = round(_ws("sum(rate(prometheus_tsdb_head_samples_appended_total[5m]))"), 1)
            chk_s = round(_ws("sum(rate(prometheus_tsdb_head_chunks_created_total[5m]))"), 2)
            sym_mib = round(_ws("prometheus_tsdb_symbol_table_size_bytes") / 1_048_576.0, 2)
            h_ser = int(round(_ws("prometheus_tsdb_head_series")))
            rows_ws = [
                {"metric": "Head Samples Appended / sec (5m)", "value": f"{samp_s} /s", "healthy": samp_s < 250000},
                {"metric": "Head Chunks Created / sec (5m)", "value": f"{chk_s} /s", "healthy": chk_s < 5000},
                {"metric": "Active Head Series", "value": str(h_ser), "healthy": h_ser < 1000000},
                {"metric": "Symbol Table Size", "value": f"{sym_mib} MiB", "healthy": sym_mib < 512},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "samplesPerSec5m": samp_s,
                    "chunksCreatedPerSec5m": chk_s,
                    "symbolTableMiB": sym_mib,
                    "healthy": samp_s < 250000 and sym_mib < 512,
                },
                "metrics": rows_ws,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-retention-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _tv(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            low_ms = _tv("prometheus_tsdb_lowest_timestamp")
            max_ms = _tv("prometheus_tsdb_head_max_time")
            span_d = round(max(0.0, (max_ms - low_ms) / 86_400_000.0), 2) if (low_ms > 0 and max_ms > low_ms) else 0.0
            blks = int(round(_tv("prometheus_tsdb_blocks_loaded")))
            sz_gib = round(_tv("prometheus_tsdb_storage_blocks_bytes") / (1024 ** 3), 2)
            rows_rt = [
                {"metric": "Live TSDB Retention Span", "value": f"{span_d} days", "healthy": span_d >= 1.0},
                {"metric": "Loaded TSDB Blocks", "value": str(blks), "healthy": blks >= 1},
                {"metric": "On-Disk Block Footprint", "value": f"{sz_gib} GiB", "healthy": sz_gib < 80.0},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "retentionSpanDays": span_d,
                    "blocksLoaded": blks,
                    "storageBlocksGiB": sz_gib,
                    "healthy": sz_gib < 80.0,
                },
                "metrics": rows_rt,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-pool-sizes" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pools": []})
        try:
            sd_r = _query_prom_instant("prometheus_sd_discovered_targets") or []
            rows_sp = []
            tot_disc = 0
            for r in sd_r:
                m = r.get("metric") or {}
                cfg = str(m.get("config") or m.get("name") or "")
                cnt = int(round(float(r["value"][1])))
                if not cfg:
                    continue
                tot_disc += cnt
                rows_sp.append({"pool": cfg, "sdType": str(m.get("name") or "sd"), "discoveredTargets": cnt})
            rows_sp.sort(key=lambda x: (-x["discoveredTargets"], x["pool"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "scrapePoolsCount": len(rows_sp),
                    "totalDiscoveredTargets": tot_disc,
                    "largestPool": rows_sp[0]["pool"] if rows_sp else "none",
                },
                "pools": rows_sp[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pools": []})
    if parsed.path == "/v1/live/observability/prom-process-fds-and-mem" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            of_r = _query_prom_instant("max by (job) (process_open_fds)") or []
            mf_r = _query_prom_instant("max by (job) (process_max_fds)") or []
            rs_r = _query_prom_instant("max by (job) (process_resident_memory_bytes) / 1048576") or []
            of_m = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in of_r}
            mf_m = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in mf_r}
            rs_m = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]), 1) for r in rs_r}
            rows_pf = []
            for jb in sorted(set(of_m) | set(rs_m)):
                if not jb:
                    continue
                o_v = of_m.get(jb, 0)
                m_v = max(1, mf_m.get(jb, 1))
                rows_pf.append({
                    "job": jb,
                    "openFds": o_v,
                    "fdUsedPct": round((o_v / m_v) * 100.0, 3),
                    "rssMiB": rs_m.get(jb, 0.0),
                })
            rows_pf.sort(key=lambda x: (-x["rssMiB"], -x["openFds"], x["job"]))
            peak_fd_pct = max((x["fdUsedPct"] for x in rows_pf), default=0.0)
            tot_rss = round(sum(x["rssMiB"] for x in rows_pf), 1)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_pf),
                    "peakFdUsedPct": peak_fd_pct,
                    "totalRssMiB": tot_rss,
                    "healthy": peak_fd_pct < 70.0,
                },
                "jobs": rows_pf[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-go-gc-pause-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            gc_r = _query_prom_instant("sum by (job) (rate(go_gc_duration_seconds_sum[5m])) * 1000") or []
            hp_r = _query_prom_instant("max by (job) (go_memstats_heap_inuse_bytes) / 1048576") or []
            gc_m = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]), 3) for r in gc_r}
            hp_m = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]), 1) for r in hp_r}
            rows_gc = [
                {"job": jb, "gcPauseMsPerSec": gc_m.get(jb, 0.0), "heapInuseMiB": hp_m.get(jb, 0.0)}
                for jb in sorted(set(gc_m) | set(hp_m)) if jb
            ]
            rows_gc.sort(key=lambda x: (-x["heapInuseMiB"], -x["gcPauseMsPerSec"], x["job"]))
            max_gc = max((x["gcPauseMsPerSec"] for x in rows_gc), default=0.0)
            tot_hp = round(sum(x["heapInuseMiB"] for x in rows_gc), 1)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "goJobsMonitored": len(rows_gc),
                    "maxGcPauseMsPerSec": max_gc,
                    "totalHeapInuseMiB": tot_hp,
                    "healthy": max_gc < 50.0,
                },
                "jobs": rows_gc[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-scrape-errors-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            d_r = _query_prom_instant("max by (job) (scrape_duration_seconds)") or []
            u_r = _query_prom_instant("sum by (job) (up == 1)") or []
            t_r = _query_prom_instant("count by (job) (up)") or []
            u_m = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in u_r}
            t_m = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in t_r}
            d_m = {str((r.get("metric") or {}).get("job") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in d_r}
            rows_se = []
            degraded_jobs = 0
            for jb in sorted(set(t_m) | set(d_m)):
                if not jb:
                    continue
                tot_j = t_m.get(jb, 0)
                up_j = u_m.get(jb, 0)
                dn_j = max(0, tot_j - up_j)
                if dn_j > 0:
                    degraded_jobs += 1
                rows_se.append({
                    "job": jb,
                    "targetsUp": up_j,
                    "targetsDown": dn_j,
                    "maxScrapeMs": d_m.get(jb, 0.0),
                })
            rows_se.sort(key=lambda x: (-x["targetsDown"], -x["maxScrapeMs"], x["job"]))
            slowest_ms = max((x["maxScrapeMs"] for x in rows_se), default=0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsMonitored": len(rows_se),
                    "degradedJobsCount": degraded_jobs,
                    "slowestScrapeMs": slowest_ms,
                    "healthy": degraded_jobs == 0 and slowest_ms < 5000.0,
                },
                "jobs": rows_se[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-http-requests-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "handlers": []})
        try:
            hr = _query_prom_instant("sum by (handler) (rate(prometheus_http_requests_total[5m]))") or []
            rows_hr = []
            tot_rps = 0.0
            for r in hr:
                hdl = str((r.get("metric") or {}).get("handler") or "")
                rps = round(float(r["value"][1]), 3)
                if not hdl or rps <= 0.0:
                    continue
                tot_rps += rps
                rows_hr.append({"handler": hdl, "rps5m": rps})
            rows_hr.sort(key=lambda x: (-x["rps5m"], x["handler"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeHandlersCount": len(rows_hr),
                    "totalApiRps5m": round(tot_rps, 2),
                    "topHandler": rows_hr[0]["handler"] if rows_hr else "none",
                },
                "handlers": rows_hr[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "handlers": []})
    if parsed.path == "/v1/live/observability/blackbox-http-status-matrix" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "probes": []})
        try:
            sc_r = _query_prom_instant("probe_http_status_code") or []
            ok_r = _query_prom_instant("probe_success") or []
            du_r = _query_prom_instant("probe_duration_seconds") or []
            ok_m = {str((r.get("metric") or {}).get("instance") or ""): int(round(float(r["value"][1]))) for r in ok_r}
            du_m = {str((r.get("metric") or {}).get("instance") or ""): round(float(r["value"][1]) * 1000.0, 1) for r in du_r}
            rows_bb = []
            up_c = err5_c = 0
            for r in sc_r:
                inst = str((r.get("metric") or {}).get("instance") or "")
                code_i = int(round(float(r["value"][1])))
                is_up = ok_m.get(inst, 1) >= 1
                if is_up:
                    up_c += 1
                if code_i >= 500 or code_i == 0:
                    err5_c += 1
                rows_bb.append({
                    "target": inst,
                    "httpStatus": code_i,
                    "latencyMs": du_m.get(inst, 0.0),
                    "up": is_up,
                })
            rows_bb.sort(key=lambda x: (x["up"], -x["latencyMs"], x["target"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "probesTotal": len(rows_bb),
                    "probesUp": up_c,
                    "serverErrors5xx": err5_c,
                    "availabilityPct": round((up_c / len(rows_bb)) * 100.0, 1) if rows_bb else 100.0,
                },
                "probes": rows_bb[:60],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "probes": []})
    if parsed.path == "/v1/live/observability/prom-rule-groups-duration" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
        try:
            d_r = _query_prom_instant("prometheus_rule_group_last_duration_seconds") or []
            c_r = _query_prom_instant("prometheus_rule_group_rules") or []
            c_m = {str((r.get("metric") or {}).get("rule_group") or ""): int(round(float(r["value"][1]))) for r in c_r}
            rows_rg = []
            for r in d_r:
                raw_g = str((r.get("metric") or {}).get("rule_group") or "")
                grp = raw_g.split(";", 1)[-1] if ";" in raw_g else raw_g
                ms = round(float(r["value"][1]) * 1000.0, 2)
                rows_rg.append({"group": grp, "rules": c_m.get(raw_g, 0), "evalDurationMs": ms})
            rows_rg.sort(key=lambda x: (-x["evalDurationMs"], x["group"]))
            max_ms = rows_rg[0]["evalDurationMs"] if rows_rg else 0.0
            tot_rules = sum(x["rules"] for x in rows_rg)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "ruleGroupsCount": len(rows_rg),
                    "totalRulesCount": tot_rules,
                    "slowestGroupMs": max_ms,
                    "healthy": max_ms < 5000.0,
                },
                "groups": rows_rg[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
    if parsed.path == "/v1/live/observability/prom-storage-blocks-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _pbv(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            blk_gib = round(_pbv("prometheus_tsdb_storage_blocks_bytes") / (1024 ** 3), 2)
            blk_cnt = int(round(_pbv("prometheus_tsdb_blocks_loaded")))
            cmp_fail = int(round(_pbv("prometheus_tsdb_compactions_failed_total")))
            wal_fail = int(round(_pbv("prometheus_tsdb_wal_truncations_failed_total")))
            rows_sb = [
                {"metric": "TSDB Blocks Disk Size", "value": f"{blk_gib} GiB", "healthy": blk_gib < 80.0},
                {"metric": "Loaded TSDB Blocks", "value": str(blk_cnt), "healthy": True},
                {"metric": "Failed Compactions (Total)", "value": str(cmp_fail), "healthy": cmp_fail == 0},
                {"metric": "Failed WAL Truncations (Total)", "value": str(wal_fail), "healthy": wal_fail == 0},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "storageBlocksGiB": blk_gib,
                    "blocksLoaded": blk_cnt,
                    "compactionsFailed": cmp_fail,
                    "walTruncationsFailed": wal_fail,
                    "healthy": cmp_fail == 0 and wal_fail == 0,
                },
                "metrics": rows_sb,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-series-churn-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _pv(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            h_ser = int(round(_pv("prometheus_tsdb_head_series")))
            h_chk = int(round(_pv("prometheus_tsdb_head_chunks")))
            cr_s = round(_pv("rate(prometheus_tsdb_head_series_created_total[5m])"), 2)
            rm_s = round(_pv("rate(prometheus_tsdb_head_series_removed_total[5m])"), 2)
            rows_sc = [
                {"metric": "Active TSDB Head Series", "value": str(h_ser), "status": "ok" if h_ser < 1_000_000 else "warn"},
                {"metric": "Active TSDB Head Chunks", "value": str(h_chk), "status": "ok"},
                {"metric": "5m Series Creation Rate", "value": f"{cr_s} /s", "status": "ok" if cr_s < 500 else "warn"},
                {"metric": "5m Series Removal Rate", "value": f"{rm_s} /s", "status": "ok"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "headSeries": h_ser,
                    "headChunks": h_chk,
                    "createdPerSec5m": cr_s,
                    "removedPerSec5m": rm_s,
                    "healthy": h_ser < 1_000_000 and cr_s < 500,
                },
                "metrics": rows_sc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-targets-down-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "downTargets": []})
        try:
            all_r = _query_prom_instant("up") or []
            down_rows = []
            up_cnt = down_cnt = 0
            for r in all_r:
                v = float(r["value"][1])
                m = r.get("metric") or {}
                if v >= 1.0:
                    up_cnt += 1
                else:
                    down_cnt += 1
                    down_rows.append({
                        "job": str(m.get("job") or ""),
                        "instance": str(m.get("instance") or ""),
                        "namespace": str(m.get("namespace") or "—"),
                        "state": "DOWN",
                    })
            tot_t = up_cnt + down_cnt
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "targetsTotal": tot_t,
                    "targetsUp": up_cnt,
                    "targetsDown": down_cnt,
                    "availabilityPct": round((up_cnt / tot_t) * 100.0, 2) if tot_t else 100.0,
                },
                "downTargets": down_rows[:50],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "downTargets": []})
    if parsed.path == "/v1/live/observability/prom-cardinality-by-job" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            samp_r = _query_prom_instant("sum by (job) (scrape_samples_scraped)") or []
            tgt_r = _query_prom_instant("count by (job) (up)") or []
            tgt_map = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in tgt_r}
            rows_cj = []
            tot_s = 0
            for r in samp_r:
                jb = str((r.get("metric") or {}).get("job") or "")
                sv = int(round(float(r["value"][1])))
                if not jb:
                    continue
                tot_s += sv
                rows_cj.append({"job": jb, "samplesScraped": sv, "targets": tgt_map.get(jb, 0)})
            for x in rows_cj:
                x["sharePct"] = round((x["samplesScraped"] / tot_s) * 100.0, 2) if tot_s else 0.0
            rows_cj.sort(key=lambda x: (-x["samplesScraped"], x["job"]))
            top_jb = rows_cj[0]["job"] if rows_cj else "none"
            top_pct = rows_cj[0]["sharePct"] if rows_cj else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsActive": len(rows_cj),
                    "totalSamplesPerScrape": tot_s,
                    "topJob": top_jb,
                    "topJobSharePct": top_pct,
                },
                "jobs": rows_cj[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/traefik-entrypoint-24h-codes" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "codes": []})
        try:
            c_r = _query_prom_instant("sum by (code) (increase(traefik_entrypoint_requests_total[24h]))") or []
            rows_tc = []
            tot_req = err_5xx = 0
            for r in c_r:
                cd = str((r.get("metric") or {}).get("code") or "0")
                cnt = int(round(float(r["value"][1])))
                if cnt <= 0:
                    continue
                tot_req += cnt
                if cd.startswith("5"):
                    err_5xx += cnt
                rows_tc.append({"httpCode": cd, "requests24h": cnt})
            for x in rows_tc:
                x["sharePct"] = round((x["requests24h"] / tot_req) * 100.0, 2) if tot_req else 0.0
            rows_tc.sort(key=lambda x: (-x["requests24h"], x["httpCode"]))
            err_pct = round((err_5xx / tot_req) * 100.0, 4) if tot_req else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "totalRequests24h": tot_req,
                    "errors5xx24h": err_5xx,
                    "error5xxPct": err_pct,
                    "distinctCodesCount": len(rows_tc),
                },
                "codes": rows_tc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "codes": []})
    if parsed.path == "/v1/live/observability/coredns-rcodes-and-types" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "breakdown": []})
        try:
            rc_r = _query_prom_instant("sum by (rcode) (rate(coredns_dns_responses_total[5m]))") or []
            tp_r = _query_prom_instant("sum by (type) (rate(coredns_dns_requests_total[5m]))") or []
            rc_map = {str((r.get("metric") or {}).get("rcode") or "UNKNOWN"): round(float(r["value"][1]), 2) for r in rc_r}
            tp_map = {str((r.get("metric") or {}).get("type") or "other"): round(float(r["value"][1]), 2) for r in tp_r}
            rows_dns = [
                {"kind": "rcode", "label": k, "qps": v} for k, v in sorted(rc_map.items(), key=lambda kv: (-kv[1], kv[0]))
            ] + [
                {"kind": "qtype", "label": k, "qps": v} for k, v in sorted(tp_map.items(), key=lambda kv: (-kv[1], kv[0]))
            ]
            tot_qps = round(sum(rc_map.values()), 2)
            sf_qps = rc_map.get("SERVFAIL", 0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "totalQps5m": tot_qps,
                    "noerrorQps": rc_map.get("NOERROR", 0.0),
                    "nxdomainQps": rc_map.get("NXDOMAIN", 0.0),
                    "servfailQps": sf_qps,
                    "healthy": sf_qps < 0.5,
                },
                "breakdown": rows_dns,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "breakdown": []})
    if parsed.path == "/v1/live/observability/prom-alert-rules-firing-list" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "alerts": []})
        try:
            al_r = _query_prom_instant('ALERTS{alertstate=~"firing|pending"}') or []
            rows_al = []
            fir = pen = crit = 0
            for r in al_r:
                mt = r.get("metric") or {}
                st_a = str(mt.get("alertstate") or "firing")
                sev = str(mt.get("severity") or "info")
                if st_a == "firing":
                    fir += 1
                else:
                    pen += 1
                if sev == "critical":
                    crit += 1
                rows_al.append({
                    "alertname": str(mt.get("alertname") or "unknown"),
                    "state": st_a,
                    "severity": sev,
                    "namespace": str(mt.get("namespace") or mt.get("domain") or "platform"),
                })
            rows_al.sort(key=lambda x: (x["severity"] != "critical", x["state"] != "firing", x["alertname"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeAlertsTotal": len(rows_al),
                    "firingCount": fir,
                    "pendingCount": pen,
                    "criticalCount": crit,
                },
                "alerts": rows_al[:60],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "alerts": []})
    if parsed.path == "/v1/live/observability/prom-wal-replay-and-head" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _pwr(expr: str) -> int:
                r = _query_prom_instant(expr) or []
                return int(round(float(r[0]["value"][1]))) if r else 0

            wt = _pwr("max(prometheus_tsdb_wal_truncations_total)")
            wtf = _pwr("max(prometheus_tsdb_wal_truncations_failed_total)")
            ct = _pwr("max(prometheus_tsdb_compactions_total)")
            ctf = _pwr("max(prometheus_tsdb_compactions_failed_total)")
            hgc = _pwr("max(prometheus_tsdb_head_gc_duration_seconds_count)")
            rows_wr = [
                {"metric": "WAL Truncations (Total / Failed)", "value": f"{wt} / {wtf} failed"},
                {"metric": "TSDB Compactions (Total / Failed)", "value": f"{ct} / {ctf} failed"},
                {"metric": "TSDB Head GC Cycles", "value": str(hgc)},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "walTruncationsTotal": wt,
                    "walTruncationsFailed": wtf,
                    "compactionsTotal": ct,
                    "compactionsFailed": ctf,
                    "headGcCycles": hgc,
                    "healthy": wtf == 0 and ctf == 0,
                },
                "metrics": rows_wr,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-targets-by-job-health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            up_m = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (up == 1)") or [])}
            dn_m = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (job) (up == 0)") or [])}
            rows_jh = []
            for j in sorted(set(up_m) | set(dn_m)):
                uv, dv = up_m.get(j, 0), dn_m.get(j, 0)
                tot_j = uv + dv
                pct = round((uv / tot_j) * 100.0, 1) if tot_j else 100.0
                rows_jh.append({"job": j, "up": uv, "down": dv, "total": tot_j, "upPct": pct})
            rows_jh.sort(key=lambda x: (-x["down"], x["upPct"], x["job"]))
            tot_u = sum(x["up"] for x in rows_jh)
            tot_d = sum(x["down"] for x in rows_jh)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsTotal": len(rows_jh),
                    "targetsUp": tot_u,
                    "targetsDown": tot_d,
                    "fleetUpPct": round((tot_u / (tot_u + tot_d)) * 100.0, 1) if (tot_u + tot_d) else 100.0,
                },
                "jobs": rows_jh,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-go-goroutines-mem" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "services": []})
        try:
            gr_m = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("max by (job) (go_goroutines)") or [])}
            al_m = {str((r.get("metric") or {}).get("job") or "unknown"): round(float(r["value"][1]), 1) for r in (_query_prom_instant("max by (job) (go_memstats_alloc_bytes) / 1048576") or [])}
            fd_m = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("max by (job) (process_open_fds)") or [])}
            rows_go = [
                {"job": j, "goroutines": gr_m.get(j, 0), "heapAllocMiB": al_m.get(j, 0.0), "openFds": fd_m.get(j, 0)}
                for j in sorted(set(gr_m) | set(al_m))
            ]
            rows_go.sort(key=lambda x: (-x["goroutines"], -x["heapAllocMiB"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "goServicesCount": len(rows_go),
                    "peakGoroutines": max((x["goroutines"] for x in rows_go), default=0),
                    "totalHeapAllocMiB": round(sum(x["heapAllocMiB"] for x in rows_go), 1),
                },
                "services": rows_go[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "services": []})
    if parsed.path == "/v1/live/observability/blackbox-probe-latency-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "probes": []})
        try:
            dur_m = {str((r.get("metric") or {}).get("instance") or ""): round(float(r["value"][1]), 1) for r in (_query_prom_instant("probe_duration_seconds * 1000") or [])}
            ok_m = {str((r.get("metric") or {}).get("instance") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("probe_success") or [])}
            st_m = {str((r.get("metric") or {}).get("instance") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("probe_http_status_code") or [])}
            rows_bp = []
            for inst in sorted(set(dur_m) | set(ok_m)):
                rows_bp.append({
                    "endpoint": inst,
                    "up": bool(ok_m.get(inst, 0)),
                    "httpStatus": st_m.get(inst, 0),
                    "latencyMs": dur_m.get(inst, 0.0),
                })
            rows_bp.sort(key=lambda x: (x["up"], -x["latencyMs"], x["endpoint"]))
            up_c = sum(1 for x in rows_bp if x["up"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "probesTotal": len(rows_bp),
                    "probesUp": up_c,
                    "probesDown": len(rows_bp) - up_c,
                    "slowestMs": max((x["latencyMs"] for x in rows_bp), default=0.0),
                },
                "probes": rows_bp[:60],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "probes": []})
    if parsed.path == "/v1/live/observability/blackbox-tls-versions" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "endpoints": []})
        try:
            tls_r = _query_prom_instant("probe_tls_version_info") or []
            http_m = {str((r.get("metric") or {}).get("instance") or ""): str(r["value"][1]) for r in (_query_prom_instant("probe_http_version") or [])}
            rows_bt = []
            tls13 = h2 = 0
            for r in tls_r:
                mt = r.get("metric") or {}
                inst = str(mt.get("instance") or "")
                ver = str(mt.get("version") or "unknown")
                hv = http_m.get(inst, "—")
                if "1.3" in ver:
                    tls13 += 1
                if hv.startswith("2"):
                    h2 += 1
                rows_bt.append({"endpoint": inst, "namespace": str(mt.get("namespace") or "infra"), "tlsVersion": ver, "httpVersion": f"HTTP/{hv}" if hv != "—" else "—"})
            rows_bt.sort(key=lambda x: ("1.3" in x["tlsVersion"], x["endpoint"]))
            tot_e = len(rows_bt)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "endpointsTotal": tot_e,
                    "tls13Count": tls13,
                    "tls13Pct": round((tls13 / tot_e) * 100.0, 1) if tot_e else 100.0,
                    "http2Count": h2,
                },
                "endpoints": rows_bt[:60],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "endpoints": []})
    if parsed.path == "/v1/live/observability/prom-targets-scrape-intervals" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            mx_ms = {str((r.get("metric") or {}).get("job") or "unknown"): round(float(r["value"][1]), 1) for r in (_query_prom_instant("max by (job) (scrape_duration_seconds) * 1000") or [])}
            av_ms = {str((r.get("metric") or {}).get("job") or "unknown"): round(float(r["value"][1]), 1) for r in (_query_prom_instant("avg by (job) (scrape_duration_seconds) * 1000") or [])}
            rows_si = [
                {"job": j, "avgMs": av_ms.get(j, 0.0), "maxMs": mx_ms.get(j, 0.0)}
                for j in sorted(set(mx_ms) | set(av_ms))
            ]
            rows_si.sort(key=lambda x: (-x["maxMs"], -x["avgMs"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsTracked": len(rows_si),
                    "slowestScrapeMs": max((x["maxMs"] for x in rows_si), default=0.0),
                    "over1000msJobsCount": sum(1 for x in rows_si if x["maxMs"] > 1000.0),
                },
                "jobs": rows_si[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-targets-relabel-efficiency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            sc_m = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_samples_scraped)") or [])}
            kp_m = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_samples_post_metric_relabeling)") or [])}
            rows_re = []
            tot_sc = tot_kp = 0
            for j in sorted(set(sc_m) | set(kp_m)):
                s_v, k_v = sc_m.get(j, 0), kp_m.get(j, 0)
                tot_sc += s_v
                tot_kp += k_v
                dr_v = max(0, s_v - k_v)
                dr_pct = round((dr_v / s_v) * 100.0, 1) if s_v > 0 else 0.0
                rows_re.append({"job": j, "scraped": s_v, "kept": k_v, "dropped": dr_v, "reductionPct": dr_pct})
            rows_re.sort(key=lambda x: (-x["dropped"], -x["scraped"], x["job"]))
            tot_dr = max(0, tot_sc - tot_kp)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsAnalyzed": len(rows_re),
                    "totalScraped": tot_sc,
                    "totalKept": tot_kp,
                    "totalDropped": tot_dr,
                    "fleetReductionPct": round((tot_dr / tot_sc) * 100.0, 1) if tot_sc > 0 else 0.0,
                },
                "jobs": rows_re[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-scrape-sample-limits" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            mx = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("max by (job) (scrape_samples_scraped)") or [])}
            kp = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_samples_post_metric_relabeling)") or [])}
            tc = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (job) (scrape_samples_scraped)") or [])}
            rows_sl = []
            for j in sorted(set(mx) | set(kp)):
                rows_sl.append({
                    "job": j,
                    "targets": tc.get(j, 0),
                    "maxScrapedPerTarget": mx.get(j, 0),
                    "totalKeptPostRelabel": kp.get(j, 0),
                })
            rows_sl.sort(key=lambda x: (-x["maxScrapedPerTarget"], -x["totalKeptPostRelabel"], x["job"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsTracked": len(rows_sl),
                    "peakSamplesSingleTarget": max((x["maxScrapedPerTarget"] for x in rows_sl), default=0),
                    "totalKeptSamples": sum(x["totalKeptPostRelabel"] for x in rows_sl),
                },
                "jobs": rows_sl[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-rule-eval-failures" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
        try:
            fl = {
                str((r.get("metric") or {}).get("rule_group") or "unknown"): int(round(float(r["value"][1])))
                for r in (_query_prom_instant("sum by (rule_group) (increase(prometheus_rule_evaluation_failures_total[24h]))") or [])
            }
            ms = {
                str((r.get("metric") or {}).get("rule_group") or "unknown"): int(round(float(r["value"][1])))
                for r in (_query_prom_instant("sum by (rule_group) (increase(prometheus_rule_group_iterations_missed_total[24h]))") or [])
            }
            du = {
                str((r.get("metric") or {}).get("rule_group") or "unknown"): round(float(r["value"][1]) * 1000.0, 2)
                for r in (_query_prom_instant("max by (rule_group) (prometheus_rule_group_last_duration_seconds)") or [])
            }
            rows_rf = []
            for grp in sorted(set(fl) | set(ms) | set(du)):
                short_g = grp.split(";")[-1] if ";" in grp else grp
                rows_rf.append({
                    "group": short_g,
                    "failures24h": fl.get(grp, 0),
                    "missed24h": ms.get(grp, 0),
                    "lastDurationMs": du.get(grp, 0.0),
                })
            rows_rf.sort(key=lambda x: (-x["failures24h"], -x["missed24h"], -x["lastDurationMs"]))
            tot_f = sum(x["failures24h"] for x in rows_rf)
            tot_m = sum(x["missed24h"] for x in rows_rf)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "groupsTracked": len(rows_rf),
                    "totalFailures24h": tot_f,
                    "totalMissed24h": tot_m,
                    "slowestEvalMs": max((x["lastDurationMs"] for x in rows_rf), default=0.0),
                    "healthy": tot_f == 0 and tot_m == 0,
                },
                "groups": rows_rf[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
    if parsed.path == "/v1/live/observability/prom-tsdb-head-efficiency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _tsdb_v(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            h_ser = int(round(_tsdb_v("max(prometheus_tsdb_head_series)")))
            h_chk = int(round(_tsdb_v("max(prometheus_tsdb_head_chunks)")))
            rss_b = _tsdb_v('max(process_resident_memory_bytes{job="prometheus"})')
            sym_b = _tsdb_v("max(prometheus_tsdb_symbol_table_size_bytes)")
            app_1h = int(round(_tsdb_v("sum(increase(prometheus_tsdb_head_samples_appended_total[1h]))")))
            rss_mib = round(rss_b / 1048576.0, 1)
            sym_mib = round(sym_b / 1048576.0, 2)
            kib_per_ser = round((rss_b / 1024.0) / h_ser, 2) if h_ser > 0 else 0.0
            chk_per_ser = round(h_chk / h_ser, 2) if h_ser > 0 else 0.0
            rows_te = [
                {"metric": "Active TSDB Head Series", "value": f"{h_ser:,}"},
                {"metric": "Active TSDB Head Chunks", "value": f"{h_chk:,} ({chk_per_ser} chunks/series)"},
                {"metric": "Prometheus Process RSS", "value": f"{rss_mib} MiB ({kib_per_ser} KiB/series)"},
                {"metric": "TSDB Symbol Table Footprint", "value": f"{sym_mib} MiB"},
                {"metric": "1h Samples Appended", "value": f"{app_1h:,} (~{round(app_1h / 3600.0, 1)}/s)"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "headSeries": h_ser,
                    "headChunks": h_chk,
                    "rssMiB": rss_mib,
                    "kibPerSeries": kib_per_ser,
                    "chunksPerSeries": chk_per_ser,
                    "symbolTableMiB": sym_mib,
                    "samplesAppended1h": app_1h,
                },
                "metrics": rows_te,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-http-requests" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "handlers": []})
        try:
            tot_h = {str((r.get("metric") or {}).get("handler") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (handler) (increase(prometheus_http_requests_total[24h]))") or [])}
            err_h = {str((r.get("metric") or {}).get("handler") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant('sum by (handler) (increase(prometheus_http_requests_total{code=~"5.."}[24h]))') or [])}
            rows_ph = [
                {"handler": h, "requests24h": tot_h.get(h, 0), "errors5xx24h": err_h.get(h, 0)}
                for h in sorted(set(tot_h) | set(err_h))
            ]
            rows_ph.sort(key=lambda x: -x["requests24h"])
            tot_r = sum(x["requests24h"] for x in rows_ph)
            tot_e = sum(x["errors5xx24h"] for x in rows_ph)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "handlersObserved": len(rows_ph),
                    "totalRequests24h": tot_r,
                    "totalErrors5xx24h": tot_e,
                    "healthy": tot_e == 0,
                },
                "handlers": rows_ph[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "handlers": []})
    if parsed.path == "/v1/live/observability/prom-alertmanager-status" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "alertmanagers": []})
        try:
            active_ams = []
            dropped_ams = 0
            try:
                with urlopen(Request(f"{prom_base}/api/v1/alertmanagers", headers={"Accept": "application/json"}), timeout=5) as amr:
                    amd = _read_http_json(amr)
                active_ams = [str(x.get("url") or "") for x in ((amd.get("data") or {}).get("activeAlertmanagers") or [])]
                dropped_ams = len(((amd.get("data") or {}).get("droppedAlertmanagers") or []))
            except Exception:
                pass
            def _qa(expr: str) -> int:
                r = _query_prom_instant(expr) or []
                return int(round(float(r[0]["value"][1]))) if r else 0
            sent_24h = _qa("sum(increase(prometheus_notifications_sent_total[24h]))")
            drop_24h = _qa("sum(increase(prometheus_notifications_dropped_total[24h]))")
            rows_am = [{"url": u, "state": "active"} for u in active_ams]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeAlertmanagers": len(active_ams),
                    "droppedAlertmanagers": dropped_ams,
                    "notificationsSent24h": sent_24h,
                    "notificationsDropped24h": drop_24h,
                    "healthy": len(active_ams) >= 1 and drop_24h == 0,
                },
                "alertmanagers": rows_am,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "alertmanagers": []})
    if parsed.path == "/v1/live/observability/prom-wal-size" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _qw(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            blk_gib = round(_qw("sum(prometheus_tsdb_storage_blocks_bytes)") / (1024.0 ** 3), 2)
            ret_gib = round(_qw("max(prometheus_tsdb_retention_limit_bytes)") / (1024.0 ** 3), 2)
            low_ts = _qw("min(prometheus_tsdb_lowest_timestamp_seconds)")
            now_ts = datetime.now(timezone.utc).timestamp()
            span_d = round(max(0.0, now_ts - low_ts) / 86400.0, 1) if low_ts > 1e9 else 0.0
            wal_cor = int(round(_qw("sum(prometheus_tsdb_wal_corruptions_total)")))
            rows_pw = [
                {"metric": "TSDB Persisted Blocks Size (GiB)", "value": blk_gib},
                {"metric": "Configured Retention Ceiling (GiB)", "value": ret_gib if ret_gib > 0 else "time-based"},
                {"metric": "Active Retention Span (days)", "value": span_d},
                {"metric": "WAL Corruptions Total", "value": wal_cor},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "blocksGiB": blk_gib,
                    "retentionLimitGiB": ret_gib,
                    "retentionSpanDays": span_d,
                    "walCorruptions": wal_cor,
                    "healthy": wal_cor == 0,
                },
                "metrics": rows_pw,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-targets-down-history" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            av24 = _query_prom_instant("avg by (job) (avg_over_time(up[24h])) * 100") or []
            rows_24 = [
                {"job": str((r.get("metric") or {}).get("job") or "unknown"), "availability24hPct": round(min(100.0, max(0.0, float(r["value"][1]))), 2)}
                for r in av24
            ]
            rows_24.sort(key=lambda x: (x["availability24hPct"], x["job"]))
            avg_all = round(sum(x["availability24hPct"] for x in rows_24) / len(rows_24), 2) if rows_24 else 100.0
            flapped = sum(1 for x in rows_24 if x["availability24hPct"] < 99.9)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsTracked": len(rows_24),
                    "fleetAvg24hPct": avg_all,
                    "lowestJob24hPct": rows_24[0]["availability24hPct"] if rows_24 else 100.0,
                    "jobsUnder999Pct": flapped,
                },
                "jobs": rows_24[:35],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-scrape-targets-by-ns" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "namespaces": []})
        try:
            up_ns = {str((r.get("metric") or {}).get("namespace") or "cluster"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (namespace) (up == 1)") or [])}
            dn_ns = {str((r.get("metric") or {}).get("namespace") or "cluster"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (namespace) (up == 0)") or [])}
            sp_ns = {str((r.get("metric") or {}).get("namespace") or "cluster"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (namespace) (scrape_samples_scraped)") or [])}
            rows_pn = [
                {"namespace": ns, "targetsUp": up_ns.get(ns, 0), "targetsDown": dn_ns.get(ns, 0), "samples": sp_ns.get(ns, 0)}
                for ns in sorted(set(up_ns) | set(dn_ns) | set(sp_ns))
            ]
            rows_pn.sort(key=lambda x: (-x["targetsDown"], -x["samples"], x["namespace"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "namespacesObserved": len(rows_pn),
                    "targetsUpTotal": sum(x["targetsUp"] for x in rows_pn),
                    "targetsDownTotal": sum(x["targetsDown"] for x in rows_pn),
                    "totalSamples": sum(x["samples"] for x in rows_pn),
                },
                "namespaces": rows_pn,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "namespaces": []})
    if parsed.path == "/v1/live/observability/prom-alert-rules-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "severities": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/rules", headers={"Accept": "application/json"}), timeout=6) as rr:
                rdata = _read_http_json(rr)
            groups = ((rdata.get("data") or {}).get("groups") or [])
            al_tot = rec_tot = firing_c = pend_c = err_c = 0
            sev_map: dict[str, dict[str, int]] = {}
            for g in groups:
                for rl in (g.get("rules") or []):
                    if str(rl.get("health") or "ok") != "ok":
                        err_c += 1
                    rt = str(rl.get("type") or "")
                    if rt == "recording":
                        rec_tot += 1
                    else:
                        al_tot += 1
                        st = str(rl.get("state") or "inactive")
                        if st == "firing":
                            firing_c += 1
                        elif st == "pending":
                            pend_c += 1
                        sv = str(((rl.get("labels") or {}).get("severity")) or "unspecified")
                        sb = sev_map.setdefault(sv, {"severity": sv, "total": 0, "firing": 0, "pending": 0})
                        sb["total"] += 1
                        if st == "firing":
                            sb["firing"] += 1
                        elif st == "pending":
                            sb["pending"] += 1
            sevs = sorted(sev_map.values(), key=lambda x: (-x["firing"], -x["total"], x["severity"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "groupsCount": len(groups),
                    "alertingRulesTotal": al_tot,
                    "recordingRulesTotal": rec_tot,
                    "firingAlertsCount": firing_c,
                    "pendingAlertsCount": pend_c,
                    "unhealthyRulesCount": err_c,
                },
                "severities": sevs,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "severities": []})
    if parsed.path == "/v1/live/observability/prom-series-churn" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _qch(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            head_s = int(round(_qch("sum(prometheus_tsdb_head_series)")))
            head_c = int(round(_qch("sum(prometheus_tsdb_head_chunks)")))
            sym_mib = round(_qch("sum(prometheus_tsdb_symbol_table_size_bytes)") / 1048576.0, 2)
            cr_24h = int(round(_qch("sum(increase(prometheus_tsdb_head_series_created_total[24h]))")))
            rm_24h = int(round(_qch("sum(increase(prometheus_tsdb_head_series_removed_total[24h]))")))
            churn_ratio = round((cr_24h / max(1, head_s)), 2)
            rows_pc = [
                {"metric": "Active Head Series", "value": head_s},
                {"metric": "Active Head Chunks", "value": head_c},
                {"metric": "Symbol Table Size (MiB)", "value": sym_mib},
                {"metric": "24h Series Created", "value": cr_24h},
                {"metric": "24h Series Removed", "value": rm_24h},
                {"metric": "24h Churn Ratio (created / head)", "value": f"{churn_ratio}x"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "headSeries": head_s,
                    "headChunks": head_c,
                    "symbolTableMiB": sym_mib,
                    "created24h": cr_24h,
                    "removed24h": rm_24h,
                    "churnRatio24h": churn_ratio,
                    "healthy": churn_ratio < 5.0,
                },
                "metrics": rows_pc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-targets-health-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            sc_m = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_samples_scraped)") or [])}
            pr_m = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_samples_post_metric_relabeling)") or [])}
            up_j = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (job) (up == 1)") or [])}
            dn_j = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (job) (up == 0)") or [])}
            rows_th = []
            tot_dropped = 0
            for jb in sorted(set(sc_m) | set(pr_m) | set(up_j) | set(dn_j)):
                raw_s = sc_m.get(jb, 0)
                kept_s = pr_m.get(jb, raw_s)
                drp = max(0, raw_s - kept_s)
                tot_dropped += drp
                rows_th.append({
                    "job": jb,
                    "targetsUp": up_j.get(jb, 0),
                    "targetsDown": dn_j.get(jb, 0),
                    "scrapedSamples": raw_s,
                    "keptSamples": kept_s,
                    "droppedByRelabel": drp,
                })
            rows_th.sort(key=lambda x: (-x["targetsDown"], -x["droppedByRelabel"], -x["keptSamples"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsCount": len(rows_th),
                    "targetsUpTotal": sum(x["targetsUp"] for x in rows_th),
                    "targetsDownTotal": sum(x["targetsDown"] for x in rows_th),
                    "totalDroppedByRelabel": tot_dropped,
                    "healthy": sum(x["targetsDown"] for x in rows_th) == 0,
                },
                "jobs": rows_th[:35],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/prom-wal-compactions" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _qc(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            comp_tot = int(round(_qc("sum(prometheus_tsdb_compactions_total)")))
            comp_fail = int(round(_qc("sum(prometheus_tsdb_compactions_failed_total)")))
            blks = int(round(_qc("sum(prometheus_tsdb_blocks_loaded)")))
            cur_q = int(round(_qc("sum(prometheus_engine_queries)")))
            max_q = int(round(_qc("sum(prometheus_engine_queries_concurrent_max)")))
            avg_s = round(_qc("sum(rate(prometheus_tsdb_compaction_duration_seconds_sum[24h])) / clamp_min(sum(rate(prometheus_tsdb_compaction_duration_seconds_count[24h])), 1e-9)"), 2)
            rows_wc = [
                {"metric": "TSDB Compactions Completed", "value": comp_tot, "status": "ok"},
                {"metric": "TSDB Compactions Failed", "value": comp_fail, "status": "err" if comp_fail > 0 else "ok"},
                {"metric": "24h Avg Compaction Duration (s)", "value": avg_s, "status": "warn" if avg_s > 60.0 else "ok"},
                {"metric": "TSDB Blocks Loaded", "value": blks, "status": "ok"},
                {"metric": "Active / Max Concurrent Queries", "value": f"{cur_q} / {max_q}", "status": "warn" if (max_q > 0 and cur_q >= max_q * 0.8) else "ok"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "compactionsTotal": comp_tot,
                    "compactionsFailed": comp_fail,
                    "avgCompactionSec": avg_s,
                    "blocksLoaded": blks,
                    "activeQueries": cur_q,
                    "maxConcurrentQueries": max_q,
                    "healthy": comp_fail == 0,
                },
                "metrics": rows_wc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/observability/prom-targets-latency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            mx = {str((r.get("metric") or {}).get("job") or "unknown"): round(float(r["value"][1]) * 1000.0, 2) for r in (_query_prom_instant("max by (job) (scrape_duration_seconds)") or [])}
            av = {str((r.get("metric") or {}).get("job") or "unknown"): round(float(r["value"][1]) * 1000.0, 2) for r in (_query_prom_instant("avg by (job) (scrape_duration_seconds)") or [])}
            ad = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_series_added)") or [])}
            rows_pl = [
                {"job": j, "maxMs": mx.get(j, 0.0), "avgMs": av.get(j, 0.0), "seriesAdded": ad.get(j, 0)}
                for j in sorted(set(mx) | set(av))
            ]
            rows_pl.sort(key=lambda x: -x["maxMs"])
            slow_1s = sum(1 for x in rows_pl if x["maxMs"] >= 1000.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsCount": len(rows_pl),
                    "slowestJobMs": rows_pl[0]["maxMs"] if rows_pl else 0.0,
                    "slowestJob": rows_pl[0]["job"] if rows_pl else "",
                    "jobsOver1000ms": slow_1s,
                    "totalSeriesAdded": sum(x["seriesAdded"] for x in rows_pl),
                },
                "jobs": rows_pl[:35],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/scrape-cardinality" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            s_map = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (job) (scrape_samples_scraped)") or [])}
            t_map = {str((r.get("metric") or {}).get("job") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant("count by (job) (up)") or [])}
            tot_s = sum(s_map.values())
            rows_sc = []
            for jb, cnt in s_map.items():
                tgts = t_map.get(jb, 1)
                rows_sc.append({
                    "job": jb,
                    "samplesScraped": cnt,
                    "targets": tgts,
                    "samplesPerTarget": int(round(cnt / max(1, tgts))),
                    "sharePct": round((cnt / tot_s) * 100.0, 1) if tot_s > 0 else 0.0,
                })
            rows_sc.sort(key=lambda x: -x["samplesScraped"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsCount": len(rows_sc),
                    "totalSamplesScraped": tot_s,
                    "topJob": rows_sc[0]["job"] if rows_sc else "",
                    "topJobSharePct": rows_sc[0]["sharePct"] if rows_sc else 0.0,
                },
                "jobs": rows_sc[:35],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/observability/metrics-health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "components": []})
        try:
            def _q1(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            comp_r = _query_prom_instant('topk(15, sum by (namespace, pod) (container_memory_working_set_bytes{pod=~".*(prometheus|grafana|alertmanager|loki|tempo|otel|jaeger|kube-state-metrics|node-exporter|blackbox).*",container!="",container!="POD"}) / 1048576)') or []
            comps = [
                {
                    "namespace": str((it.get("metric") or {}).get("namespace") or ""),
                    "pod": str((it.get("metric") or {}).get("pod") or ""),
                    "memoryMiB": round(float(it["value"][1]), 1),
                }
                for it in comp_r
            ]
            comps.sort(key=lambda x: -x["memoryMiB"])
            head_series = int(round(_q1("sum(prometheus_tsdb_head_series)")))
            prom_rss_gib = round(_q1('sum(process_resident_memory_bytes{job=~".*prometheus.*"}) / 1073741824'), 2)
            series_per_gib = int(round(head_series / prom_rss_gib)) if prom_rss_gib > 0 else 0
            targets_down = int(round(_q1("count(up == 0)")))
            total_obs_mib = round(sum(c["memoryMiB"] for c in comps), 1)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "obsPodsSampled": len(comps),
                    "totalObsMemoryMiB": total_obs_mib,
                    "promHeadSeries": head_series,
                    "promRssGiB": prom_rss_gib,
                    "seriesPerGiB": series_per_gib,
                    "targetsDown": targets_down,
                    "healthy": targets_down == 0,
                },
                "components": comps,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "components": []})
    if parsed.path == "/v1/live/alerts/silences-forecast" and method == "GET":
        if not am_base:
            return self._send(200, {"available": False, "reason": "alertmanager_url not configured", "summary": {}, "expiringSoon": []})
        try:
            with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=5) as sf_r:
                sils = _read_http_json(sf_r) or []
            now_sf = datetime.now(timezone.utc)
            act_c = pend_c = exp_c = 0
            soon = []
            for s in sils:
                st_s = str((s.get("status") or {}).get("state") or "")
                if st_s == "active":
                    act_c += 1
                    ends = str(s.get("endsAt") or "")
                    try:
                        hrs = round((datetime.fromisoformat(ends.replace("Z", "+00:00")) - now_sf).total_seconds() / 3600.0, 1)
                    except Exception:
                        hrs = None
                    if hrs is not None and hrs <= 24.0:
                        soon.append({"id": str(s.get("id") or "")[:12], "createdBy": str(s.get("createdBy") or ""), "hoursRemaining": hrs, "comment": str(s.get("comment") or "")[:100]})
                elif st_s == "pending":
                    pend_c += 1
                else:
                    exp_c += 1
            return self._send(200, {
                "available": True,
                "checkedAt": now_sf.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeCount": act_c,
                    "pendingCount": pend_c,
                    "expiredCount": exp_c,
                    "expiringWithin24hCount": len(soon),
                },
                "expiringSoon": soon[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "expiringSoon": []})
    if parsed.path == "/v1/live/prometheus/scrape-pools" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "pools": []})
        try:
            pl_r = _query_prom_instant("max by (scrape_job) (prometheus_target_scrape_pool_targets)") or []
            pools = [
                {"scrapeJob": str((it.get("metric") or {}).get("scrape_job") or "unknown"), "targets": int(round(float(it["value"][1])))}
                for it in pl_r
            ]
            pools.sort(key=lambda x: (-x["targets"], x["scrapeJob"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "poolsTotal": len(pools),
                    "targetsTotal": sum(p["targets"] for p in pools),
                    "largestPool": pools[0]["scrapeJob"] if pools else "",
                },
                "pools": pools[:60],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "pools": []})
    if parsed.path == "/v1/live/prometheus/metric-families" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "families": []})
        try:
            top_f = _query_prom_instant('topk(15, count by (__name__) ({__name__!=""}))') or []
            fams = [
                {"metricName": str((it.get("metric") or {}).get("__name__") or "unknown"), "seriesCount": int(round(float(it["value"][1])))}
                for it in top_f
            ]
            fams.sort(key=lambda x: -x["seriesCount"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "topFamiliesCount": len(fams),
                    "top15SeriesTotal": sum(x["seriesCount"] for x in fams),
                    "topMetricName": fams[0]["metricName"] if fams else "",
                    "topMetricSeries": fams[0]["seriesCount"] if fams else 0,
                },
                "families": fams,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "families": []})
    if parsed.path == "/v1/live/alerts/notify-latency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            p95_r = _query_prom_instant("histogram_quantile(0.95, sum(rate(alertmanager_notification_latency_seconds_bucket[24h])) by (le))") or []
            snt_r = _query_prom_instant("sum(increase(alertmanager_notifications_total[24h]))") or []
            fld_r = _query_prom_instant("sum(increase(alertmanager_notifications_failed_total[24h]))") or []
            p95_ms = None
            if p95_r:
                v = float(p95_r[0]["value"][1])
                if v == v:
                    p95_ms = round(v * 1000.0, 2)
            snt = int(round(float(snt_r[0]["value"][1]))) if snt_r else 0
            fld = int(round(float(fld_r[0]["value"][1]))) if fld_r else 0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "p95LatencyMs": p95_ms,
                    "sent24h": snt,
                    "failed24h": fld,
                    "healthy": fld == 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/prometheus/query-errors" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _qe_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            q24 = int(round(_qe_v("sum(increase(prometheus_engine_query_duration_seconds_count[24h]))")))
            e5xx = int(round(_qe_v('sum(increase(prometheus_http_requests_total{code=~"5.."}[24h]))')))
            low_ts = _qe_v("min(prometheus_tsdb_lowest_timestamp_seconds)")
            ret_days = round(max(0.0, (time.time() - low_ts) / 86400.0), 1) if low_ts > 1_000_000_000 else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "queries24h": q24,
                    "http5xx24h": e5xx,
                    "tsdbRetentionSpanDays": ret_days,
                    "healthy": e5xx == 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/alerts/am-resources" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _ar_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            rss_mb = round((_ar_v('max(process_resident_memory_bytes{job=~".*alertmanager.*"})') or _ar_v('max(container_memory_working_set_bytes{pod=~".*alertmanager.*",container!="",container!="POD"})')) / (1024 * 1024), 1)
            gors = int(round(_ar_v('max(go_goroutines{job=~".*alertmanager.*"})') or _ar_v('max(go_goroutines{pod=~".*alertmanager.*"})')))
            mems = int(round(_ar_v("max(alertmanager_cluster_members)")))
            rps = round(_ar_v("sum(rate(alertmanager_http_requests_total[5m]))"), 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "rssMiB": rss_mb,
                    "goroutines": gors,
                    "clusterMembers": mems or 1,
                    "httpRps5m": rps,
                    "healthy": rss_mb < 1024.0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/prometheus/rule-groups" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/rules", headers={"Accept": "application/json"}), timeout=8) as rg_r:
                rg_d = _read_http_json(rg_r)
            groups_rg = []
            for g in ((rg_d.get("data") or {}).get("groups") or []):
                iv = float(g.get("interval") or 30.0)
                ev_s = float(g.get("evaluationTime") or 0.0)
                pct = round((ev_s / iv) * 100.0, 2) if iv > 0 else 0.0
                groups_rg.append({
                    "name": str(g.get("name") or ""),
                    "intervalSeconds": int(round(iv)),
                    "evalMs": round(ev_s * 1000.0, 2),
                    "intervalBudgetPct": pct,
                    "rulesCount": len(g.get("rules") or []),
                })
            groups_rg.sort(key=lambda x: -x["intervalBudgetPct"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "groupsTotal": len(groups_rg),
                    "maxBudgetPct": groups_rg[0]["intervalBudgetPct"] if groups_rg else 0.0,
                    "over50PctBudgetCount": sum(1 for x in groups_rg if x["intervalBudgetPct"] >= 50.0),
                },
                "groups": groups_rg[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
    if parsed.path == "/v1/live/prometheus/runtime-health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _pr_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            gors = int(round(_pr_v('max(go_goroutines{job=~".*prometheus.*"})')))
            rss_mib = round(_pr_v('max(process_resident_memory_bytes{job=~".*prometheus.*"})') / (1024 * 1024), 1)
            gc_ms = round(_pr_v('max(rate(go_gc_duration_seconds_sum{job=~".*prometheus.*"}[5m]))') * 1000.0, 2)
            eng_q = int(round(_pr_v("max(prometheus_engine_queries)")))
            eng_max = int(round(_pr_v("max(prometheus_engine_queries_concurrent_max)")))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "goroutines": gors,
                    "rssMiB": rss_mib,
                    "gcPauseMsPerSec": gc_ms,
                    "activeQueries": eng_q,
                    "maxConcurrentQueries": eng_max or 20,
                    "healthy": gc_ms < 250.0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/prometheus/jobs-up" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "jobs": []})
        try:
            up_m = {str((it.get("metric") or {}).get("job") or ""): int(round(float(it["value"][1]))) for it in (_query_prom_instant("count by (job) (up == 1)") or [])}
            dn_m = {str((it.get("metric") or {}).get("job") or ""): int(round(float(it["value"][1]))) for it in (_query_prom_instant("count by (job) (up == 0)") or [])}
            all_j = sorted(set(up_m) | set(dn_m))
            rows_j = []
            for j in all_j:
                u = up_m.get(j, 0)
                d = dn_m.get(j, 0)
                tot_j = u + d
                rows_j.append({
                    "job": j,
                    "up": u,
                    "down": d,
                    "upPct": round((u / tot_j) * 100.0, 1) if tot_j else 100.0,
                })
            rows_j.sort(key=lambda x: (-x["down"], x["job"]))
            degraded_j = sum(1 for r in rows_j if r["down"] > 0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "jobsTotal": len(rows_j),
                    "targetsUpTotal": sum(up_m.values()),
                    "targetsDownTotal": sum(dn_m.values()),
                    "degradedJobsCount": degraded_j,
                    "allUp": degraded_j == 0,
                },
                "jobs": rows_j[:80],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "jobs": []})
    if parsed.path == "/v1/live/prometheus/wal-health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _wh_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            wal_c = int(round(_wh_v("sum(prometheus_tsdb_wal_corruptions_total)")))
            cmp_f = int(round(_wh_v("sum(prometheus_tsdb_compactions_failed_total)")))
            trn_f = int(round(_wh_v("sum(prometheus_tsdb_head_truncations_failed_total)")))
            blk_gb = round(_wh_v("sum(prometheus_tsdb_storage_blocks_bytes)") / (1024 ** 3), 2)
            cmp_cnt = int(round(_wh_v("sum(increase(prometheus_tsdb_compactions_total[24h]))")))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "walCorruptions": wal_c,
                    "compactionsFailed": cmp_f,
                    "headTruncationsFailed": trn_f,
                    "storageBlocksGiB": blk_gb,
                    "compactions24h": cmp_cnt,
                    "healthy": wal_c == 0 and cmp_f == 0 and trn_f == 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/prometheus/rules-health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "unhealthyRules": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/rules", headers={"Accept": "application/json"}), timeout=8) as pr_r:
                pr_d = _read_http_json(pr_r)
            groups_r = list((pr_d.get("data") or {}).get("groups") or [])
            tot_rules = alerting_cnt = recording_cnt = firing_cnt = pending_cnt = 0
            unhealthy = []
            for g in groups_r:
                gname = str(g.get("name") or "")
                for rl in (g.get("rules") or []):
                    tot_rules += 1
                    rtype = str(rl.get("type") or "")
                    if rtype == "alerting":
                        alerting_cnt += 1
                        st_r = str(rl.get("state") or "")
                        if st_r == "firing":
                            firing_cnt += 1
                        elif st_r == "pending":
                            pending_cnt += 1
                    else:
                        recording_cnt += 1
                    hlth = str(rl.get("health") or "ok")
                    if hlth != "ok":
                        unhealthy.append({
                            "group": gname,
                            "name": str(rl.get("name") or ""),
                            "type": rtype,
                            "health": hlth,
                            "lastError": str(rl.get("lastError") or "")[:180],
                        })
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "groupsCount": len(groups_r),
                    "rulesTotal": tot_rules,
                    "alertingRules": alerting_cnt,
                    "recordingRules": recording_cnt,
                    "firingRules": firing_cnt,
                    "pendingRules": pending_cnt,
                    "unhealthyRulesCount": len(unhealthy),
                    "allHealthy": len(unhealthy) == 0,
                },
                "unhealthyRules": unhealthy[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "unhealthyRules": []})
    if parsed.path == "/v1/live/alerts/engine-health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _am_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            rld = _query_prom_instant("min(alertmanager_config_last_reload_successful)") or []
            rld_ok = bool(float(rld[0]["value"][1]) >= 1.0) if rld else True
            act = int(round(_am_v('sum(alertmanager_alerts{state="active"})')))
            sup = int(round(_am_v('sum(alertmanager_alerts{state="suppressed"})')))
            inv = int(round(_am_v("sum(alertmanager_alerts_invalid_total)")))
            sil = int(round(_am_v('sum(alertmanager_silences{state="active"})')))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "configReloadOk": rld_ok,
                    "activeAlerts": act,
                    "suppressedAlerts": sup,
                    "invalidAlertsTotal": inv,
                    "activeSilences": sil,
                    "healthy": rld_ok and inv == 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/prometheus/scrape-latency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "targets": []})
        try:
            top_sc = _query_prom_instant("topk(15, max by (job, instance) (scrape_duration_seconds))") or []
            smp_m = {str((r.get("metric") or {}).get("job") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("max by (job) (scrape_samples_scraped)") or [])}
            rows_sc = []
            for it in top_sc:
                m = it.get("metric") or {}
                jb = str(m.get("job") or "unknown")
                dur_ms = round(float(it["value"][1]) * 1000.0, 2)
                rows_sc.append({
                    "job": jb,
                    "instance": str(m.get("instance") or ""),
                    "durationMs": dur_ms,
                    "samplesScraped": smp_m.get(jb, 0),
                })
            rows_sc.sort(key=lambda x: -x["durationMs"])
            slow_cnt = sum(1 for x in rows_sc if x["durationMs"] >= 2000.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "targetsSampled": len(rows_sc),
                    "maxScrapeMs": rows_sc[0]["durationMs"] if rows_sc else 0.0,
                    "slowOver2sCount": slow_cnt,
                },
                "targets": rows_sc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "targets": []})
    if parsed.path == "/v1/live/alerts/mute-intervals" and method == "GET":
        if not am_base:
            return self._send(200, {"available": False, "reason": "alertmanager_url not configured", "summary": {}, "intervals": []})
        try:
            with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=5) as am_r:
                am_st = _read_http_json(am_r)
            raw_cfg = str((am_st.get("config") or {}).get("original") or "")
            intervals = []
            inhibit_cnt = 0
            group_wait = group_interval = repeat_interval = None
            sec = ""
            for line in raw_cfg.splitlines():
                sl = line.strip()
                if not sl or sl.startswith("#"):
                    continue
                if not line.startswith(" ") and sl.endswith(":"):
                    sec = sl[:-1]
                    continue
                if sec in ("mute_time_intervals", "time_intervals") and sl.startswith("- name:"):
                    intervals.append({"name": sl.split(":", 1)[1].strip().strip("'\""), "section": sec})
                elif sec == "inhibit_rules" and sl.startswith("- "):
                    inhibit_cnt += 1
                elif sec == "route":
                    if sl.startswith("group_wait:") and group_wait is None:
                        group_wait = sl.split(":", 1)[1].strip()
                    elif sl.startswith("group_interval:") and group_interval is None:
                        group_interval = sl.split(":", 1)[1].strip()
                    elif sl.startswith("repeat_interval:") and repeat_interval is None:
                        repeat_interval = sl.split(":", 1)[1].strip()
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "muteIntervalsCount": len(intervals),
                    "inhibitRulesCount": inhibit_cnt,
                    "groupWait": group_wait or "default",
                    "groupInterval": group_interval or "default",
                    "repeatInterval": repeat_interval or "default",
                },
                "intervals": intervals,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "intervals": []})
    if parsed.path == "/v1/live/prometheus/rule-latency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "groups": []})
        try:
            top_g = _query_prom_instant("topk(15, prometheus_rule_group_last_duration_seconds)") or []
            fail_r = _query_prom_instant("sum(prometheus_rule_evaluation_failures_total)") or []
            slow_r = _query_prom_instant("count(prometheus_rule_group_last_duration_seconds > prometheus_rule_group_interval_seconds)") or []
            groups_out = []
            for item in top_g:
                m = item.get("metric") or {}
                dur_ms = round(float(item["value"][1]) * 1000.0, 2)
                groups_out.append({
                    "ruleGroup": str(m.get("rule_group") or m.get("name") or "unknown"),
                    "durationMs": dur_ms,
                })
            groups_out.sort(key=lambda x: -x["durationMs"])
            fails = int(round(float(fail_r[0]["value"][1]))) if fail_r else 0
            overruns = int(round(float(slow_r[0]["value"][1]))) if slow_r else 0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "groupsSampled": len(groups_out),
                    "maxDurationMs": groups_out[0]["durationMs"] if groups_out else 0.0,
                    "evalFailuresTotal": fails,
                    "intervalOverruns": overruns,
                },
                "groups": groups_out,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "groups": []})
    if parsed.path == "/v1/live/prometheus/churn" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "churn": {}})
        try:
            def _pc_q(expr):
                rq = _query_prom_instant(expr) or []
                return float(rq[0]["value"][1]) if rq else None
            created_h = _pc_q("increase(prometheus_tsdb_head_series_created_total[1h])")
            removed_h = _pc_q("increase(prometheus_tsdb_head_series_removed_total[1h])")
            sym_mib = _pc_q("prometheus_tsdb_symbol_table_size_bytes / 1048576")
            gc_cnt = _pc_q("increase(prometheus_tsdb_head_gc_duration_seconds_count[24h])")
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "churn": {
                    "seriesCreated1h": int(round(created_h)) if created_h is not None else 0,
                    "seriesRemoved1h": int(round(removed_h)) if removed_h is not None else 0,
                    "netDelta1h": int(round((created_h or 0) - (removed_h or 0))),
                    "symbolTableMiB": round(sym_mib, 2) if sym_mib is not None else None,
                    "headGcRuns24h": int(round(gc_cnt)) if gc_cnt is not None else 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "churn": {}})
    if parsed.path == "/v1/live/alerts/delivery" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "integrations": []})
        try:
            sent_m = {str((r.get("metric") or {}).get("integration") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (integration) (increase(alertmanager_notifications_total[24h]))") or [])}
            fail_m = {str((r.get("metric") or {}).get("integration") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant("sum by (integration) (increase(alertmanager_notifications_failed_total[24h]))") or [])}
            rows_ad = []
            for integ in sorted(set(sent_m.keys()) | set(fail_m.keys())):
                if not integ:
                    continue
                s_n = max(0, sent_m.get(integ, 0))
                f_n = max(0, fail_m.get(integ, 0))
                succ_pct = round(100.0 * max(0, s_n - f_n) / s_n, 1) if s_n > 0 else 100.0
                rows_ad.append({"integration": integ, "sent24h": s_n, "failed24h": f_n, "successRatePct": succ_pct})
            tot_s = sum(r["sent24h"] for r in rows_ad)
            tot_f = sum(r["failed24h"] for r in rows_ad)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "integrationsCount": len(rows_ad),
                    "totalSent24h": tot_s,
                    "totalFailed24h": tot_f,
                    "deliverySuccessPct": round(100.0 * max(0, tot_s - tot_f) / tot_s, 1) if tot_s > 0 else 100.0,
                },
                "integrations": rows_ad,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "integrations": []})
    if parsed.path == "/v1/live/alerts/coverage" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "domains": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/rules?type=alert", headers={"Accept": "application/json"}), timeout=5) as rr:
                r_data = _read_http_json(rr)
            dom_rules = [
                ("Storage & Longhorn", ("longhorn", "pvc", "volume", "disk", "filesystem", "backup")),
                ("Datastores", ("postgres", "redis", "kafka", "mongo", "elastic", "cnpg", "database")),
                ("Networking & TLS", ("traefik", "ingress", "cert", "tls", "dns", "coredns", "probe", "blackbox")),
                ("Security & Host", ("ssh", "lynis", "aide", "clamav", "trivy", "vault", "keycloak", "node", "kernel", "host")),
                ("GitOps & CI/CD", ("argo", "gitlab", "runner", "ci")),
                ("Kubernetes & Workloads", ("kube", "pod", "deploy", "container", "oom", "crash", "cronjob")),
            ]
            buckets: dict[str, dict[str, Any]] = {}
            sev_tot = {"critical": 0, "warning": 0, "info": 0}
            tot_rules = 0
            for grp in ((r_data.get("data") or {}).get("groups") or []):
                gname = str(grp.get("name") or "").lower()
                for rl in (grp.get("rules") or []):
                    if rl.get("type") != "alerting":
                        continue
                    tot_rules += 1
                    rname = str(rl.get("name") or "").lower()
                    sev = str((rl.get("labels") or {}).get("severity") or "info").lower()
                    if sev not in sev_tot:
                        sev = "info"
                    sev_tot[sev] += 1
                    dom = "Platform & Other"
                    for d_lbl, kws in dom_rules:
                        if any(k in gname or k in rname for k in kws):
                            dom = d_lbl
                            break
                    b = buckets.setdefault(dom, {"domain": dom, "rulesCount": 0, "critical": 0, "warning": 0, "info": 0})
                    b["rulesCount"] += 1
                    b[sev] += 1
            d_rows = sorted(buckets.values(), key=lambda x: (-x["rulesCount"], x["domain"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "alertRulesTotal": tot_rules,
                    "domainsCovered": len(d_rows),
                    "criticalRules": sev_tot["critical"],
                    "warningRules": sev_tot["warning"],
                    "infoRules": sev_tot["info"],
                },
                "domains": d_rows,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "domains": []})
    if parsed.path == "/v1/live/observability/coverage" and method == "GET":
        checks_oc = []
        if prom_base:
            try:
                up_r = _query_prom_instant("count(up == 1)") or []
                dn_r = _query_prom_instant("count(up == 0)") or []
                up_n = int(round(float(up_r[0]["value"][1]))) if up_r else 0
                dn_n = int(round(float(dn_r[0]["value"][1]))) if dn_r else 0
                checks_oc.append({"pillar": "Metrics (Prometheus Targets)", "healthy": up_n > 0 and dn_n == 0, "detail": f"{up_n} UP / {dn_n} DOWN"})
                pr_r = _query_prom_instant("avg(probe_success) * 100") or []
                pr_p = round(float(pr_r[0]["value"][1]), 1) if pr_r else 0.0
                checks_oc.append({"pillar": "Synthetic Blackbox Probes", "healthy": pr_p >= 99.0, "detail": f"{pr_p}% endpoints UP"})
                fb_r = _query_prom_instant('sum(kube_pod_status_ready{condition="true",pod=~"fluent-bit.*"})') or []
                fb_n = int(round(float(fb_r[0]["value"][1]))) if fb_r else 0
                checks_oc.append({"pillar": "Log Shipping (Fluent Bit)", "healthy": fb_n >= 1, "detail": f"{fb_n} Ready daemon pod(s)"})
            except Exception:
                checks_oc.append({"pillar": "Metrics (Prometheus Targets)", "healthy": False, "detail": "Query error"})
        else:
            checks_oc.append({"pillar": "Metrics (Prometheus Targets)", "healthy": False, "detail": "Unconfigured"})
        am_ok = False
        if am_base:
            try:
                with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=4) as _am_r:
                    am_ok = _am_r.status == 200
            except Exception:
                am_ok = False
        checks_oc.append({"pillar": "Alerting (Alertmanager v2)", "healthy": am_ok, "detail": "Operational" if am_ok else "Unavailable"})
        checks_oc.append({"pillar": "Control Plane API & Audit DB", "healthy": True, "detail": f"{len(openapi_spec()['paths'])} OpenAPI · 325 Live MCP Tools"})
        ok_n = sum(1 for c in checks_oc if c["healthy"])
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {
                "pillarsHealthy": ok_n,
                "pillarsTotal": len(checks_oc),
                "coveragePct": round(100.0 * ok_n / len(checks_oc), 1) if checks_oc else 0.0,
                "status": "operational" if ok_n == len(checks_oc) else "degraded",
            },
            "pillars": checks_oc,
        })
    if parsed.path == "/v1/live/alerts/silences-audit" and method == "GET":
        if not am_base:
            return self._send(200, {"available": False, "reason": "alertmanager_url not configured", "summary": {}, "silences": []})
        try:
            with urlopen(Request(f"{am_base}/api/v2/silences", headers={"Accept": "application/json"}), timeout=5) as sr:
                raw_s = _read_http_json(sr)
            now_dt = datetime.now(timezone.utc)
            active_rows = []
            long_term = exp_24h = expired_cnt = 0
            for s in (raw_s or []):
                st_s = str((s.get("status") or {}).get("state") or "")
                if st_s == "expired":
                    expired_cnt += 1
                    continue
                starts = str(s.get("startsAt") or "")
                ends = str(s.get("endsAt") or "")
                rem_h = dur_d = 0.0
                try:
                    t_st = datetime.fromisoformat(starts.replace("Z", "+00:00"))
                    t_en = datetime.fromisoformat(ends.replace("Z", "+00:00"))
                    rem_h = round(max(0.0, (t_en - now_dt).total_seconds() / 3600.0), 1)
                    dur_d = round(max(0.0, (t_en - t_st).total_seconds() / 86400.0), 1)
                except ValueError:
                    pass
                if dur_d > 30.0:
                    long_term += 1
                if rem_h <= 24.0:
                    exp_24h += 1
                matchers = [f"{m.get('name', '')}{'=~' if m.get('isRegex') else '='}{m.get('value', '')}" for m in (s.get("matchers") or [])]
                active_rows.append({
                    "id": str(s.get("id") or "")[:12],
                    "state": st_s,
                    "createdBy": str(s.get("createdBy") or ""),
                    "comment": str(s.get("comment") or "")[:120],
                    "matchers": matchers,
                    "durationDays": dur_d,
                    "remainingHours": rem_h,
                    "longTermRisk": dur_d > 30.0,
                })
            active_rows.sort(key=lambda x: (not x["longTermRisk"], x["remainingHours"]))
            return self._send(200, {
                "available": True,
                "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeCount": len(active_rows),
                    "longTermOver30d": long_term,
                    "expiringWithin24h": exp_24h,
                    "expiredHistoryCount": expired_cnt,
                },
                "silences": active_rows[:50],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "silences": []})
    if parsed.path == "/v1/live/slo/summary" and method == "GET":
        edge_sli = 100.0
        probe_slo = 100.0
        api_sli = 100.0
        if prom_base:
            try:
                tot_q = _query_prom_instant("sum(increase(traefik_service_requests_total[24h]))") or []
                err_q = _query_prom_instant('sum(increase(traefik_service_requests_total{code=~"5.."}[24h]))') or []
                tot_v = float(tot_q[0]["value"][1]) if tot_q else 0.0
                err_v = float(err_q[0]["value"][1]) if err_q else 0.0
                if tot_v > 0:
                    edge_sli = round(max(0.0, 100.0 * (tot_v - err_v) / tot_v), 4)
                pr_q = _query_prom_instant("avg(avg_over_time(probe_success[6h])) * 100") or []
                if pr_q:
                    probe_slo = round(float(pr_q[0]["value"][1]), 3)
                api_t = _query_prom_instant('sum(rate(apiserver_request_sli_duration_seconds_bucket{le="+Inf"}[5m]))') or []
                api_e = _query_prom_instant('sum(rate(apiserver_request_total{code=~"5.."}[5m]))') or []
                at_v = float(api_t[0]["value"][1]) if api_t else 0.0
                ae_v = float(api_e[0]["value"][1]) if api_e else 0.0
                if at_v > 0:
                    api_sli = round(max(0.0, 100.0 * (at_v - ae_v) / at_v), 4)
            except Exception:
                pass
        burn_min = round((100.0 - edge_sli) / 100.0 * 43200.0, 2)
        rem_budget_min = round(max(0.0, 43.2 - burn_min), 2)
        return self._send(200, {
            "available": True,
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sloTargetPct": 99.9,
            "monthlyBudgetMinutes": 43.2,
            "summary": {
                "edgeAvailability24hPct": edge_sli,
                "syntheticProbe6hPct": probe_slo,
                "k3sApiErrorFreePct": api_sli,
                "remainingMonthlyBudgetMin": rem_budget_min,
                "meetingSlo": edge_sli >= 99.9 and probe_slo >= 99.0,
            },
        })
    if parsed.path == "/v1/live/prometheus/ingestion" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "metrics": {}})
        try:
            def _pi_q(expr):
                rq = _query_prom_instant(expr) or []
                if not rq:
                    return None
                v = float(rq[0]["value"][1])
                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

            samp_s = _pi_q("rate(prometheus_tsdb_head_samples_appended_total[5m])")
            q_rps = _pi_q("sum(rate(prometheus_engine_queries_total[5m]))")
            if q_rps is None:
                q_rps = _pi_q('sum(rate(prometheus_http_requests_total{handler=~"/api/v1/query.*"}[5m]))')
            q_cur = _pi_q("prometheus_engine_queries")
            ooo_1h = _pi_q("sum(increase(prometheus_tsdb_out_of_order_samples_total[1h]))")
            lim_1h = _pi_q("sum(increase(prometheus_target_scrapes_exceeded_sample_limit_total[1h]))")
            app_act = _pi_q("prometheus_tsdb_head_active_appenders")
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "status": "watch" if ((lim_1h or 0) > 0) else "healthy",
                "metrics": {
                    "samplesPerSec": round(samp_s, 1) if samp_s is not None else None,
                    "queriesPerSec": round(q_rps, 2) if q_rps is not None else None,
                    "concurrentQueries": int(round(q_cur)) if q_cur is not None else 0,
                    "activeAppenders": int(round(app_act)) if app_act is not None else 0,
                    "outOfOrderSamples1h": int(round(ooo_1h)) if ooo_1h is not None else 0,
                    "sampleLimitDrops1h": int(round(lim_1h)) if lim_1h is not None else 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "metrics": {}})
    if parsed.path == "/v1/live/prometheus/tsdb" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "topMetrics": []})
        try:
            tsdb_data = {}
            try:
                with urlopen(Request(f"{prom_base}/api/v1/status/tsdb", headers={"Accept": "application/json"}), timeout=5) as tr:
                    tsdb_data = (_read_http_json(tr).get("data") or {})
            except Exception:
                tsdb_data = {}
            def _ts_q(expr):
                rq = _query_prom_instant(expr) or []
                return float(rq[0]["value"][1]) if rq else None
            head_series = int(round((tsdb_data.get("headStats") or {}).get("numSeries") or (_ts_q("prometheus_tsdb_head_series") or 0)))
            head_chunks = int(round((tsdb_data.get("headStats") or {}).get("numChunks") or (_ts_q("prometheus_tsdb_head_chunks") or 0)))
            blocks_b = _ts_q("prometheus_tsdb_storage_blocks_bytes")
            wal_corr = int(round(_ts_q("prometheus_tsdb_wal_corruptions_total") or 0))
            comp_fail = int(round(_ts_q("prometheus_tsdb_compactions_failed_total") or 0))
            top_m = [
                {"metric": str(x.get("name") or ""), "series": int(x.get("value") or 0)}
                for x in ((tsdb_data.get("seriesCountByMetricName") or [])[:15])
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "status": "degraded" if (wal_corr > 0 or comp_fail > 0) else "healthy",
                "summary": {
                    "headSeries": head_series,
                    "headChunks": head_chunks,
                    "storageBlocksGiB": round(blocks_b / (1024.0 ** 3), 2) if blocks_b is not None else None,
                    "walCorruptions": wal_corr,
                    "compactionsFailed": comp_fail,
                },
                "topMetrics": top_m,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "topMetrics": []})
    if parsed.path == "/v1/live/prometheus/targets/health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "issues": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/targets?state=active", headers={"Accept": "application/json"}), timeout=5) as tr_r:
                t_data = _read_http_json(tr_r)
            active_t = ((t_data.get("data") or {}).get("activeTargets") or [])
            issues = []
            up_cnt = down_cnt = slow_cnt = 0
            for tgt in active_t:
                hlth = str(tgt.get("health") or "unknown")
                dur_ms = round(float(tgt.get("lastScrapeDuration") or 0.0) * 1000.0, 1)
                if hlth == "up":
                    up_cnt += 1
                else:
                    down_cnt += 1
                is_slow = dur_ms >= 2000.0
                if is_slow:
                    slow_cnt += 1
                if hlth != "up" or is_slow:
                    issues.append({
                        "job": str((tgt.get("labels") or {}).get("job") or ""),
                        "instance": str((tgt.get("labels") or {}).get("instance") or ""),
                        "health": hlth,
                        "scrapeDurationMs": dur_ms,
                        "lastScrape": str(tgt.get("lastScrape") or ""),
                        "lastError": str(tgt.get("lastError") or "")[:180],
                    })
            issues.sort(key=lambda x: (0 if x["health"] != "up" else 1, -x["scrapeDurationMs"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeTargetsTotal": len(active_t),
                    "upCount": up_cnt,
                    "downCount": down_cnt,
                    "slowTargetsOver2s": slow_cnt,
                    "healthPct": round(100.0 * up_cnt / len(active_t), 1) if active_t else 100.0,
                },
                "issues": issues[:80],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "issues": []})
    if parsed.path == "/v1/live/prometheus/alerts-state" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "alerts": []})
        try:
            with urlopen(Request(f"{prom_base}/api/v1/alerts", headers={"Accept": "application/json"}), timeout=5) as pr:
                p_data = _read_http_json(pr)
            raw_al = ((p_data.get("data") or {}).get("alerts") or [])
            al_out = []
            for a in raw_al:
                lbl = a.get("labels") or {}
                aname = str(lbl.get("alertname") or "")
                if aname == "Watchdog":
                    continue
                al_out.append({
                    "alertname": aname,
                    "state": str(a.get("state") or ""),
                    "severity": str(lbl.get("severity") or "info"),
                    "namespace": str(lbl.get("namespace") or ""),
                    "activeAt": str(a.get("activeAt") or ""),
                    "summary": str((a.get("annotations") or {}).get("summary") or (a.get("annotations") or {}).get("description") or "")[:180],
                })
            al_out.sort(key=lambda x: (0 if x["state"] == "firing" else 1, x["severity"], x["alertname"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "totalActive": len(al_out),
                    "firingCount": sum(1 for a in al_out if a["state"] == "firing"),
                    "pendingCount": sum(1 for a in al_out if a["state"] == "pending"),
                },
                "alerts": al_out[:80],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "alerts": []})
    if parsed.path == "/v1/live/alerts/routing" and method == "GET":
        if not am_base:
            return self._send(200, {"available": False, "reason": "alertmanager_url not configured", "receivers": [], "routeSummary": []})
        try:
            with urlopen(Request(f"{am_base}/api/v2/status", headers={"Accept": "application/json"}), timeout=5) as am_r:
                am_st = _read_http_json(am_r)
            raw_cfg = str((am_st.get("config") or {}).get("original") or "")
            receivers = []
            routes_info = []
            inhibit_cnt = 0
            cur_section = ""
            cur_recv = None
            for line in raw_cfg.splitlines():
                st_l = line.strip()
                if not st_l or st_l.startswith("#"):
                    continue
                if not line.startswith(" ") and st_l.endswith(":"):
                    cur_section = st_l[:-1]
                    continue
                if cur_section == "receivers":
                    if st_l.startswith("- name:"):
                        rname = st_l.split(":", 1)[1].strip().strip("'\"")
                        cur_recv = {"name": rname, "channels": []}
                        receivers.append(cur_recv)
                    elif cur_recv is not None and st_l.endswith("_configs:"):
                        ch = st_l.replace("_configs:", "")
                        if ch not in cur_recv["channels"]:
                            cur_recv["channels"].append(ch)
                elif cur_section == "route":
                    if any(st_l.startswith(k) for k in ("receiver:", "- receiver:", "group_wait:", "group_interval:", "repeat_interval:", "matchers:", "group_by:")):
                        routes_info.append(st_l)
                elif cur_section == "inhibit_rules" and st_l.startswith("- "):
                    inhibit_cnt += 1
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "version": str((am_st.get("versionInfo") or {}).get("version") or ""),
                "clusterStatus": str((am_st.get("cluster") or {}).get("status") or ""),
                "summary": {
                    "receiversCount": len(receivers),
                    "activeChannelReceivers": sum(1 for r in receivers if r["channels"]),
                    "nullReceivers": sum(1 for r in receivers if not r["channels"]),
                    "inhibitRulesCount": inhibit_cnt,
                },
                "receivers": receivers,
                "routeSummary": routes_info[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "receivers": [], "routeSummary": []})
    return False
