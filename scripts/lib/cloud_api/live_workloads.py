#!/usr/bin/env python3
"""Live workloads, pods, apps, storage, backups, DR, networking, and routing endpoints."""

from __future__ import annotations
from cloud_validation import utc_now_iso
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import parse_qs, urlencode
from urllib.request import Request, urlopen
import cloud_control_plane as cp
import live_k8s_ops
import live_webhook_worker
from cloud_api.common import _read_http_json, _strict_int, prom_val


def _pod_prom_usage_maps(ctx):
    if not ctx.prom_base:
        return {}, {}
    try:
        q_prom = ctx.query_prom_instant
        mem_map = {
            (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(prom_val(r) / (1024 * 1024), 1)
            for r in (q_prom('sum by (namespace, pod) (container_memory_working_set_bytes{container!="",pod!=""})') or [])
        }
        cpu_map = {
            (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(prom_val(r) * 1000.0, 1)
            for r in (q_prom('sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m]))') or [])
        }
        return cpu_map, mem_map
    except Exception:
        return {}, {}


def _wl_handle_deployment_get(ctx, self, parsed, target_ns, target_dep, sub, actor, role) -> bool:
    plane, k8s_client = ctx.plane, ctx.k8s_client
    if target_dep.lower() in ("deployment", "deployments", "statefulset", "statefulsets", "daemonset", "daemonsets"):
        return self._send(200, k8s_client.inspect_workload(target_ns, target_dep, sub))
    if sub == "rollout":
        return self._send(200, k8s_client.get_deployment_rollout_status(target_ns, target_dep))
    if sub == "history":
        return self._send(200, k8s_client.get_deployment_history(target_ns, target_dep))
    if sub == "env-keys":
        cns = (parse_qs(parsed.query).get("compareNamespace", [""])[0] or "").strip() or None
        return self._send(200, k8s_client.inspect_deployment_env_keys(target_ns, target_dep, compare_namespace=cns))
    if sub == "errors":
        q = parse_qs(parsed.query)
        tail = int(q.get("tail", ["250"])[0] or "250")
        previous = (q.get("previous", [""])[0] or "").strip().lower() in ("1", "true", "yes")
        return self._send(200, k8s_client.analyze_deployment_log_errors(target_ns, target_dep, tail_lines=tail, previous=previous))
    if sub == "logs":
        q = parse_qs(parsed.query)
        tail = int(q.get("tail", ["100"])[0] or "100")
        previous = (q.get("previous", [""])[0] or "").strip().lower() in ("1", "true", "yes")
        res = k8s_client.get_deployment_logs(target_ns, target_dep, tail_lines=tail, previous=previous)
        plane._record_audit(actor, role, "live.deployment.logs", "cluster", target_ns, f"{target_ns}/{target_dep}", None, {"tail": tail, "previous": previous, "podsScanned": len(res["podsScanned"])}, "allowed", "fetched aggregated deployment logs", None)
        plane.conn.commit()
        return self._send(200, res)
    return False


def _wl_handle_deployment_post(ctx, self, target_ns, target_dep, sub, principal) -> bool:
    plane, k8s_client, webhook_transport = ctx.plane, ctx.k8s_client, ctx.webhook_transport
    actor, role = principal["actor"], principal["role"]
    _require_live_admin = ctx.make_require_live_admin(principal)
    _require_live_dev_or_admin = ctx.make_require_live_dev_or_admin(principal)
    _check_any_active_freeze = ctx.check_any_active_freeze
    if sub == "rollback":
        _require_live_dev_or_admin()
        _check_any_active_freeze(target_ns)
        rev_num = _strict_int(self._read_json(), "revision", 0)
        res = k8s_client.rollback_nonprod_deployment(target_ns, target_dep, rev_num, actor=actor)
        plane._record_audit(actor, role, "live.deployment.rollback", "cluster", target_ns, f"{target_ns}/{target_dep}", None, res, "allowed", f"rolled back non-prod deployment to ReplicaSet revision #{rev_num}", None)
        plane.conn.commit()
        live_webhook_worker.dispatch_matching_webhooks(
            plane, event="deployment.started", env=target_ns, app=target_dep, actor=actor,
            message=f"Rolled back {target_ns}/{target_dep} to revision #{rev_num}", transport=webhook_transport,
        )
        return self._send(200, res)
    if sub == "restart":
        _require_live_dev_or_admin()
        if target_ns in ("apps", "corp"):
            _require_live_admin()
        _check_any_active_freeze(target_ns)
        res = k8s_client.restart_deployment(target_ns, target_dep, actor=actor)
        plane._record_audit(actor, role, "live.deployment.restart", "cluster", "live", f"{target_ns}/{target_dep}", None, res, "allowed", "triggered live rollout restart", None)
        plane.conn.commit()
        live_webhook_worker.dispatch_matching_webhooks(
            plane, event="deployment.started", env="int" if target_ns == "apps-int" else ("uat" if target_ns == "apps-uat" else "prod"),
            app=target_dep, actor=actor, message=f"Rollout restart triggered on {target_ns}/{target_dep}", transport=webhook_transport,
        )
        return self._send(200, res)
    if sub == "scale":
        _require_live_dev_or_admin()
        if target_ns in ("apps", "corp"):
            _require_live_admin()
        _check_any_active_freeze(target_ns)
        res = k8s_client.scale_deployment(target_ns, target_dep, _strict_int(self._read_json(), "replicas", required=True))
        plane._record_audit(actor, role, "live.deployment.scale", "cluster", "live", f"{target_ns}/{target_dep}", None, res, "allowed", f"scaled live deployment to {res['replicas']}", None)
        plane.conn.commit()
        return self._send(200, res)
    return False


def _wl_section_workloads(ctx, self, method, parsed, parts, principal) -> bool:
    k8s_client = ctx.k8s_client
    actor, role = principal["actor"], principal["role"]
    if parsed.path == "/v1/live/workloads/changes" and method == "GET":
        hrs = max(1, min(720, int((parse_qs(parsed.query).get("hours", ["24"])[0] or "24").strip() or 24)))
        return self._send(200, k8s_client.get_recent_cluster_changes(hours=hrs))
    if parsed.path == "/v1/live/workloads" and method == "GET":
        ns = (parse_qs(parsed.query).get("namespace", [""])[0] or "").strip() or None
        wl_res = k8s_client.list_workloads(namespace=ns)
        if wl_res.get("available") and wl_res.get("pods"):
            cpu_map, mem_map = _pod_prom_usage_maps(ctx)
            for p in wl_res["pods"]:
                k_np = (str(p.get("namespace") or ""), str(p.get("name") or ""))
                if k_np in mem_map:
                    p["memoryMiB"] = mem_map[k_np]
                if k_np in cpu_map:
                    p["cpuMillicores"] = cpu_map[k_np]
        return self._send(200, wl_res)
    if len(parts) != 6:
        return False
    target_ns, target_dep, sub = parts[3], parts[4], parts[5]
    if method == "GET":
        return _wl_handle_deployment_get(ctx, self, parsed, target_ns, target_dep, sub, actor, role)
    if method == "POST":
        return _wl_handle_deployment_post(ctx, self, target_ns, target_dep, sub, principal)
    return False


def _wl_section_cronjobs_cm(ctx, self, method, parsed, parts, principal) -> bool:
    plane, k8s_client = ctx.plane, ctx.k8s_client
    actor, role = principal["actor"], principal["role"]
    _require_live_admin = ctx.make_require_live_admin(principal)
    _require_live_dev_or_admin = ctx.make_require_live_dev_or_admin(principal)
    _check_any_active_freeze = ctx.check_any_active_freeze
    if parsed.path == "/v1/live/cronjobs/health" and method == "GET":
        cj_res = k8s_client.list_cronjobs()
        if not cj_res.get("available"):
            return self._send(200, {"available": False, "summary": {}, "items": []})
        now_dt = datetime.now(timezone.utc)
        items_cj = []
        ok_c = fail_c = susp_c = stale_c = never_c = active_c = 0
        for cj in (cj_res.get("cronJobs") or []):
            lj = cj.get("lastJob") or {}
            lj_st = str(lj.get("status") or "").lower()
            last_sched = str(cj.get("lastScheduleTime") or "")
            hours_since = None
            if last_sched:
                try:
                    hours_since = round((now_dt - datetime.fromisoformat(last_sched.replace("Z", "+00:00"))).total_seconds() / 3600.0, 1)
                except ValueError:
                    hours_since = None
            if cj.get("active", 0) > 0:
                active_c += 1
            if cj.get("suspend"):
                sla_st, susp_c = "suspended", susp_c + 1
            elif lj_st == "failed":
                sla_st, fail_c = "failed", fail_c + 1
            elif not last_sched:
                sla_st, never_c = "never-ran", never_c + 1
            elif hours_since is not None and hours_since > 192.0:
                sla_st, stale_c = "stale", stale_c + 1
            else:
                sla_st, ok_c = "healthy", ok_c + 1
            items_cj.append({
                "namespace": cj.get("namespace"),
                "name": cj.get("name"),
                "schedule": cj.get("schedule"),
                "slaStatus": sla_st,
                "lastJobStatus": lj_st or "none",
                "hoursSinceSchedule": hours_since,
                "lastSuccessfulTime": cj.get("lastSuccessfulTime") or "",
                "active": cj.get("active", 0),
            })
        rank_cj = {"failed": 0, "stale": 1, "never-ran": 2, "suspended": 3, "healthy": 4}
        items_cj.sort(key=lambda x: (rank_cj.get(x["slaStatus"], 9), x["namespace"], x["name"]))
        return self._send(200, {
            "available": True,
            "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "summary": {"total": len(items_cj), "healthy": ok_c, "failed": fail_c, "stale": stale_c, "neverRan": never_c, "suspended": susp_c, "activeRunning": active_c},
            "items": items_cj,
        })
    if len(parts) == 6 and parts[2] == "cronjobs" and parts[5] == "trigger" and method == "POST":
        cj_ns, cj_name = parts[3], parts[4]
        (_require_live_dev_or_admin if cj_ns in ("apps-int", "apps-uat") else _require_live_admin)()
        _check_any_active_freeze(cj_ns)
        res = k8s_client.trigger_cronjob(cj_ns, cj_name, actor=actor)
        plane._record_audit(actor, role, "live.cronjob.trigger", "cluster", cj_ns, f"{cj_ns}/{cj_name}", None, res, "allowed", f"triggered manual Job {res['jobName']}", None)
        plane.conn.commit()
        return self._send(200, res)
    if len(parts) == 5 and parts[2] == "configmaps" and method == "PATCH":
        cm_ns, cm_name = parts[3], parts[4]
        if cm_ns not in ("apps", "apps-int", "apps-uat", "corp"):
            return self._send(403, {"error": f"ConfigMap editing is restricted to application namespaces (refused {cm_ns!r})"})
        if cm_ns in ("apps-int", "apps-uat"):
            _require_live_dev_or_admin()
        else:
            _require_live_admin()
            _check_any_active_freeze(cm_ns)
        body = self._read_json()
        updates = body.get("data") if isinstance(body, dict) else None
        res = k8s_client.patch_app_configmap(cm_ns, cm_name, updates, actor=actor)
        plane._record_audit(actor, role, "live.configmap.patch", "cluster", cm_ns, f"{cm_ns}/{cm_name}", None, {"updatedKeys": res["updatedKeys"]}, "allowed", f"patched {len(res['updatedKeys'])} non-secret ConfigMap key(s)", None)
        plane.conn.commit()
        return self._send(200, res)
    return False


def _wl_pod_metrics(prom_base, parsed, raw_ns: str, raw_pod: str) -> dict:
    p_ns = live_k8s_ops._valid_name(raw_ns, "namespace")
    p_name = live_k8s_ops._valid_name(raw_pod, "pod")
    if p_ns not in live_k8s_ops.READABLE_NAMESPACES:
        raise live_k8s_ops.LiveK8sError(f"Namespace {p_ns!r} is outside allowed readable namespaces", status_code=403)
    if not prom_base:
        return {"available": False, "namespace": p_ns, "pod": p_name, "window": "1h", "series": [], "reason": "prometheus_url not configured"}
    win = (parse_qs(parsed.query).get("window", ["1h"])[0] or "1h").strip().lower()
    win_cfg = {"1h": (3600, 120), "6h": (21600, 600), "24h": (86400, 2400)}
    if win not in win_cfg:
        win = "1h"
    span_s, step_s = win_cfg[win]
    now_ts = int(time.time())
    start_ts = now_ts - span_s
    pod_specs = [
        ("cpu", "CPU Usage", "m", "#6a33a6", f'sum(rate(container_cpu_usage_seconds_total{{namespace="{p_ns}",pod="{p_name}",container!=""}}[5m])) * 1000'),
        ("memory", "Memory Working Set", "MiB", "#e8650f", f'sum(container_memory_working_set_bytes{{namespace="{p_ns}",pod="{p_name}",container!=""}}) / 1048576'),
        ("network", "Network I/O", "KiB/s", "#16a34a", f'sum(rate(container_network_receive_bytes_total{{namespace="{p_ns}",pod="{p_name}"}}[5m]) + rate(container_network_transmit_bytes_total{{namespace="{p_ns}",pod="{p_name}"}}[5m])) / 1024'),
    ]
    pod_series = []
    for key, label, unit, color, expr in pod_specs:
        pts = []
        try:
            u = f"{prom_base}/api/v1/query_range?{urlencode({'query': expr, 'start': start_ts, 'end': now_ts, 'step': step_s})}"
            with urlopen(Request(u, headers={"Accept": "application/json"}), timeout=6) as resp_p:
                res_p = (_read_http_json(resp_p).get("data") or {}).get("result") or []
            if res_p:
                for ts_v, val_v in res_p[0].get("values") or []:
                    try:
                        fv = float(val_v)
                        if fv == fv and fv not in (float("inf"), float("-inf")):
                            pts.append([int(float(ts_v)), round(fv, 2)])
                    except (ValueError, TypeError):
                        pass
        except Exception:
            pass
        vals = [p[1] for p in pts]
        pod_series.append({
            "key": key, "label": label, "unit": unit, "color": color,
            "current": vals[-1] if vals else None, "min": min(vals) if vals else None,
            "max": max(vals) if vals else None, "avg": round(sum(vals) / len(vals), 2) if vals else None,
            "points": pts,
        })
    return {"available": True, "namespace": p_ns, "pod": p_name, "window": win, "stepSeconds": step_s, "series": pod_series}


def _wl_pod_exec(ctx, self, target_ns: str, target_pod: str, principal) -> bool:
    plane, k8s_client = ctx.plane, ctx.k8s_client
    actor, role = principal["actor"], principal["role"]
    ctx.make_require_live_dev_or_admin(principal)()
    ctx.check_any_active_freeze(target_ns)
    body = self._read_json()
    jit_grant_id = str(body.get("jit_grant_id") or "").strip()
    if target_ns in ("apps", "corp"):
        if not jit_grant_id:
            raise cp.AuthorizationError(f"Production namespace {target_ns!r} requires an active dual-person JIT grant (jit_grant_id)")
        row = plane.conn.execute(
            "SELECT after_json FROM audit_events WHERE action = 'exec.jit_grant' AND resource_id = ? ORDER BY timestamp DESC LIMIT 1",
            (jit_grant_id,),
        ).fetchone()
        if not row:
            raise cp.AuthorizationError(f"Unknown production JIT grant {jit_grant_id!r}")
        gdata = json.loads(row[0] or "{}")
        if (gdata.get("grantee") or "").lower() != actor.lower():
            raise cp.AuthorizationError(f"JIT grant {jit_grant_id!r} belongs to another engineer")
        if (gdata.get("approver") or "").lower() == actor.lower():
            raise cp.AuthorizationError("Self-approved JIT grants are forbidden")
        if str(gdata.get("expires_at") or "") < utc_now_iso():
            raise cp.AuthorizationError(f"JIT grant {jit_grant_id!r} expired at {gdata.get('expires_at')}")
    cmd = body.get("command")
    if isinstance(cmd, str):
        cmd = ["/bin/sh", "-c", cmd]
    res = k8s_client.exec_in_pod(
        target_ns, target_pod, cmd,
        container=(str(body.get("container") or "").strip() or None),
        timeout=_strict_int(body, "timeout", 15),
    )
    plane._record_audit(
        actor, role, "live.pod.exec", "cluster", "live", f"{target_ns}/{target_pod}", None,
        {"command": res["command"], "exitCode": res["exitCode"], "jit_grant_id": jit_grant_id or None, "outputSha256": res.get("outputSha256")},
        "allowed", "executed audited command in live container", None,
    )
    plane.conn.commit()
    return self._send(200, res)


def _wl_section_pods(ctx, self, method, parsed, parts, principal) -> bool:
    plane, k8s_client, prom_base = ctx.plane, ctx.k8s_client, ctx.prom_base
    actor, role = principal["actor"], principal["role"]
    if len(parts) == 5 and method == "DELETE":
        target_ns, target_pod = parts[3], parts[4]
        if target_ns in ("apps", "corp"):
            ctx.make_require_live_admin(principal)()
            ctx.check_any_active_freeze("prod")
        else:
            ctx.make_require_live_dev_or_admin(principal)()
        res = k8s_client.delete_pod(target_ns, target_pod, actor=actor)
        plane._record_audit(actor, role, "live.pod.delete", "cluster", target_ns, target_pod, None, res, "allowed", f"deleted controller-owned pod {target_ns}/{target_pod} for recreation", None)
        plane.conn.commit()
        return self._send(200, res)
    if len(parts) != 6:
        return False
    sub = parts[5]
    if sub == "detail" and method == "GET":
        return self._send(200, k8s_client.get_pod_detail(parts[3], parts[4]))
    if sub == "metrics" and method == "GET":
        return self._send(200, _wl_pod_metrics(prom_base, parsed, parts[3], parts[4]))
    if sub == "logs" and method == "GET":
        q = parse_qs(parsed.query)
        tail = int(q.get("tail", ["200"])[0] or "200")
        container = (q.get("container", [""])[0] or "").strip() or None
        previous = (q.get("previous", [""])[0] or "").strip().lower() in ("1", "true", "yes")
        res = k8s_client.get_pod_logs(parts[3], parts[4], container=container, tail_lines=tail, previous=previous)
        plane._record_audit(actor, role, "live.pod.logs", "cluster", "live", f"{parts[3]}/{parts[4]}", None, {"tail": tail, "container": container, "previous": previous}, "allowed", "fetched live pod logs", None)
        plane.conn.commit()
        return self._send(200, res)
    if sub == "exec" and method == "POST":
        return _wl_pod_exec(ctx, self, parts[3], parts[4], principal)
    return False


def _wl_apps_enrich_metrics(ctx, apps_res):
    if not (apps_res.get("available") and ctx.prom_base and apps_res.get("applications")):
        return
    try:
        cpu_map, mem_map = _pod_prom_usage_maps(ctx)
        slo_map = {
            str((r.get("metric") or {}).get("instance") or "").rstrip("/"): round(prom_val(r) * 100.0, 2)
            for r in (ctx.query_prom_instant("swirl_cloud_slo:probe_success:ratio_rate6h") or [])
        }
        total_cpu, total_mem = 0.0, 0.0
        for app in apps_res["applications"]:
            a_cpu, a_mem = 0.0, 0.0
            for p in app.get("pods") or []:
                k_np = (str(p.get("namespace") or ""), str(p.get("name") or ""))
                if k_np in mem_map:
                    p["memoryMiB"] = mem_map[k_np]
                    a_mem += mem_map[k_np]
                if k_np in cpu_map:
                    p["cpuMillicores"] = cpu_map[k_np]
                    a_cpu += cpu_map[k_np]
            app["cpuMillicores"], app["memoryMiB"] = round(a_cpu, 1), round(a_mem, 1)
            total_cpu += a_cpu
            total_mem += a_mem
            slos = [slo_map[u.rstrip("/")] for u in (app.get("urls") or []) if u.rstrip("/") in slo_map]
            app["slo6hPct"] = min(slos) if slos else None
        apps_res["summary"]["totalCpuMillicores"] = round(total_cpu, 1)
        apps_res["summary"]["totalMemoryMiB"] = round(total_mem, 1)
    except Exception:
        pass


def _wl_apps_sleep_env(ctx, self, principal) -> bool:
    plane, k8s_client = ctx.plane, ctx.k8s_client
    actor, role = principal["actor"], principal["role"]
    ctx.make_require_live_dev_or_admin(principal)()
    body = self._read_json()
    target_ns = live_k8s_ops._valid_name(str(body.get("namespace") or ""), "namespace")
    action_str = str(body.get("action") or "").strip().lower()
    if target_ns not in live_k8s_ops.SLEEPABLE_NAMESPACES:
        raise live_k8s_ops.LiveK8sError(
            f"Batch sleep/wake is restricted to non-production namespaces ({sorted(live_k8s_ops.SLEEPABLE_NAMESPACES)}), refused {target_ns!r}",
            status_code=403,
        )
    if action_str not in ("sleep", "wake"):
        raise live_k8s_ops.LiveK8sError("action must be 'sleep' or 'wake'", status_code=400)
    ctx.check_any_active_freeze(target_ns)
    target_rep = 0 if action_str == "sleep" else max(1, min(3, _strict_int(body, "replicas", 1)))
    scaled = []
    for d in (k8s_client.list_workloads(namespace=target_ns).get("deployments") or []):
        dname = str(d.get("name") or "")
        if dname and str(d.get("namespace") or "") == target_ns:
            sc_res = k8s_client.scale_deployment(target_ns, dname, target_rep)
            scaled.append({"deployment": dname, "replicas": sc_res.get("replicas", target_rep)})
    out_res = {
        "namespace": target_ns, "action": action_str, "targetReplicas": target_rep,
        "scaledCount": len(scaled), "deployments": scaled, "actor": actor, "executedAt": utc_now_iso(),
    }
    plane._record_audit(actor, role, f"live.env.{action_str}", "cluster", target_ns, target_ns, None, out_res, "allowed", f"batch {action_str} ({target_rep} replicas) across {len(scaled)} deployment(s) in {target_ns}", None)
    plane.conn.commit()
    return self._send(200, out_res)


def _wl_apps_timeline(ctx, self, app_name: str, principal) -> bool:
    plane, k8s_client = ctx.plane, ctx.k8s_client
    actor, role = principal["actor"], principal["role"]
    det = k8s_client.get_argocd_application_details(app_name)
    if not det.get("available"):
        return self._send(200, {"available": False, "application": app_name, "items": []})
    res_names = {str(r["name"]) for r in (det.get("resources") or []) if r.get("name")}
    app_ns_set = {str(r["namespace"]) for r in (det.get("resources") or []) if r.get("namespace")}
    timeline = [
        {
            "timestamp": str(h.get("deployedAt") or ""), "category": "gitops", "severity": "ok",
            "title": f"Argo CD deployed revision {h.get('revision', '?')}",
            "detail": f"History #{h.get('id')} · {det.get('repoURL', '')} ({det.get('targetRevision', 'HEAD')})",
            "actor": "argocd",
        }
        for h in (det.get("history") or [])
    ]
    for ns_ev in sorted(app_ns_set):
        if ns_ev not in live_k8s_ops.READABLE_NAMESPACES:
            continue
        try:
            for ev in (k8s_client.list_events(namespace=ns_ev, limit=80).get("events") or []):
                obj_name = str(ev.get("object") or "").split("/", 1)[-1]
                if res_names and not any(obj_name == rn or obj_name.startswith(f"{rn}-") for rn in res_names):
                    continue
                timeline.append({
                    "timestamp": str(ev.get("lastTimestamp") or ""), "category": "k8s-event",
                    "severity": "warn" if ev.get("type") == "Warning" else "info",
                    "title": f"[{ev.get('type')}] {ev.get('reason')} on {ev.get('object')}",
                    "detail": f"{ev.get('message')} (count={ev.get('count', 1)})",
                    "actor": f"k8s:{ns_ev}",
                })
        except Exception:
            pass
    try:
        a_where, a_params = ("", []) if role in ("admin", "owner", "operator") else ("WHERE actor = ?", [actor])
        a_rows = plane.conn.execute(
            f"SELECT timestamp, actor, role, action, resource_id, result, reason FROM audit_events {a_where} ORDER BY id DESC LIMIT 200",
            a_params,
        ).fetchall()
        for ar in a_rows:
            rid, rsn = str(ar["resource_id"] or ""), str(ar["reason"] or "")
            if (app_name in rid) or (app_name in rsn) or any(rn in rid for rn in res_names if len(rn) >= 4):
                timeline.append({
                    "timestamp": str(ar["timestamp"] or ""), "category": "audit",
                    "severity": "ok" if ar["result"] == "allowed" else "warn",
                    "title": f"{ar['action']} ({ar['result']})", "detail": f"{rid} — {rsn}",
                    "actor": f"{ar['actor']} ({ar['role']})",
                })
    except Exception:
        pass
    timeline.sort(key=lambda x: x["timestamp"], reverse=True)
    return self._send(200, {
        "available": True, "application": app_name, "namespaces": sorted(app_ns_set),
        "summary": {
            "total": len(timeline),
            "gitops": sum(1 for x in timeline if x["category"] == "gitops"),
            "k8sEvents": sum(1 for x in timeline if x["category"] == "k8s-event"),
            "audit": sum(1 for x in timeline if x["category"] == "audit"),
            "warnings": sum(1 for x in timeline if x["severity"] == "warn"),
        },
        "items": timeline[:100],
    })


def _wl_section_apps(ctx, self, method, parsed, parts, principal) -> bool:
    if parsed.path == "/v1/live/apps" and method == "GET":
        apps_res = ctx.k8s_client.list_live_applications_360()
        _wl_apps_enrich_metrics(ctx, apps_res)
        return self._send(200, apps_res)
    if parsed.path == "/v1/live/apps/sleep-env" and method == "POST":
        return _wl_apps_sleep_env(ctx, self, principal)
    if len(parts) == 5 and parts[4] == "timeline" and method == "GET":
        return _wl_apps_timeline(ctx, self, parts[3], principal)
    return False


_WL_POD_SECTION_HANDLERS = {
    "workloads": _wl_section_workloads,
    "cronjobs": _wl_section_cronjobs_cm,
    "configmaps": _wl_section_cronjobs_cm,
    "pods": _wl_section_pods,
    "apps": _wl_section_apps,
}


def _wl_workloads_pods(ctx, self, method, parsed, parts, principal) -> bool:
    handler = _WL_POD_SECTION_HANDLERS.get(parts[2] if len(parts) > 2 else "")
    return handler(ctx, self, method, parsed, parts, principal) if handler else False


def _wl_storage_pvcs(ctx, self, method, parsed, parts, principal) -> bool:
    if not (parsed.path == "/v1/live/storage/pvcs" and method == "GET"):
        return False
    k8s_client, prom_base = ctx.k8s_client, ctx.prom_base
    bk = k8s_client.list_backups_and_snapshots() if k8s_client.available else {"available": False, "pvcs": []}
    pvcs_raw = bk.get("pvcs") or []
    used_b_map, cap_b_map, ino_u_map, ino_t_map, days_map = {}, {}, {}, {}, {}
    if prom_base:
        try:
            def _pvc_map(expr):
                out = {}
                for r in (ctx.query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    ns_k, nm_k = str(m.get("namespace") or ""), str(m.get("persistentvolumeclaim") or "")
                    if ns_k and nm_k:
                        try:
                            v = prom_val(r)
                            if v == v:
                                out[(ns_k, nm_k)] = v
                        except (ValueError, TypeError):
                            pass
                return out

            used_b_map = _pvc_map("kubelet_volume_stats_used_bytes")
            cap_b_map = _pvc_map("kubelet_volume_stats_capacity_bytes")
            ino_u_map = _pvc_map("kubelet_volume_stats_inodes_used")
            ino_t_map = _pvc_map("kubelet_volume_stats_inodes")
            days_map = _pvc_map("swirl_cloud_capacity:volume_days_until_full")
        except Exception:
            pass

    def _build_pvc_row(pns, pnm, *, storage_class="", capacity="", can_snapshot=False):
        ub, cb = used_b_map.get((pns, pnm)), cap_b_map.get((pns, pnm))
        iu, it = ino_u_map.get((pns, pnm)), ino_t_map.get((pns, pnm))
        df = days_map.get((pns, pnm))
        return {
            "namespace": pns, "name": pnm, "storageClass": storage_class,
            "capacity": capacity or (f"{round(cb / (1024 ** 3), 1)}Gi" if cb is not None else ""),
            "usedGiB": round(ub / (1024 ** 3), 2) if ub is not None else None,
            "capacityGiB": round(cb / (1024 ** 3), 2) if cb is not None else None,
            "usedPct": round((ub / cb) * 100.0, 1) if (ub is not None and cb and cb > 0) else None,
            "inodeUsedPct": round((iu / it) * 100.0, 1) if (iu is not None and it and it > 0) else None,
            "daysUntilFull": round(df, 1) if df is not None else None,
            "canSnapshot": can_snapshot,
        }

    pvc_rows, seen = [], set()
    for p in pvcs_raw:
        pns, pnm = str(p.get("namespace") or ""), str(p.get("name") or "")
        seen.add((pns, pnm))
        pvc_rows.append(_build_pvc_row(
            pns, pnm, storage_class=str(p.get("storageClass") or ""),
            capacity=str(p.get("capacity") or ""), can_snapshot=bool(p.get("canSnapshot")),
        ))
    for pns, pnm in cap_b_map:
        if (pns, pnm) not in seen:
            pvc_rows.append(_build_pvc_row(pns, pnm))
    pvc_rows.sort(key=lambda x: (-(x["usedPct"] if x["usedPct"] is not None else -1.0), x["namespace"], x["name"]))
    return self._send(200, {
        "available": bool(bk.get("available") or prom_base),
        "checkedAt": utc_now_iso(),
        "summary": {
            "pvcsTotal": len(pvc_rows),
            "highFillCount": sum(1 for x in pvc_rows if (x["usedPct"] or 0) >= 75.0),
            "highInodeCount": sum(1 for x in pvc_rows if (x["inodeUsedPct"] or 0) >= 75.0),
            "shortRunwayCount": sum(1 for x in pvc_rows if x["daysUntilFull"] is not None and x["daysUntilFull"] <= 14.0),
            "totalUsedGiB": round(sum(x["usedGiB"] or 0.0 for x in pvc_rows), 1),
            "totalCapacityGiB": round(sum(x["capacityGiB"] or 0.0 for x in pvc_rows), 1),
        },
        "pvcs": pvc_rows,
    })


def _prom_first(rows, default=0.0):
    if not rows:
        return default
    try:
        return prom_val(rows[0])
    except Exception:
        return default


def _prom_ds_longhorn(q):
    lh_vols = {}
    for r in (q("longhorn_volume_capacity_bytes") or []):
        m = r.get("metric") or {}
        vname = str(m.get("volume") or "")
        if vname:
            lh_vols[vname] = {
                "volume": vname, "namespace": str(m.get("pvc_namespace") or ""),
                "pvc": str(m.get("pvc") or ""), "node": str(m.get("exported_node") or m.get("node") or ""),
                "robustness": "unknown", "capacityGiB": round(prom_val(r) / (1024 ** 3), 2), "actualGiB": 0.0, "usedPct": 0.0,
            }
    for r in (q("longhorn_volume_actual_size_bytes") or []):
        vname = str((r.get("metric") or {}).get("volume") or "")
        if vname in lh_vols:
            act = round(prom_val(r) / (1024 ** 3), 2)
            cap = lh_vols[vname]["capacityGiB"]
            lh_vols[vname]["actualGiB"], lh_vols[vname]["usedPct"] = act, round((act / cap) * 100.0, 1) if cap > 0 else 0.0
    for r in (q("longhorn_volume_robustness == 1") or []):
        m = r.get("metric") or {}
        vname = str(m.get("volume") or "")
        if vname in lh_vols:
            lh_vols[vname]["robustness"] = str(m.get("state") or "unknown")

    def _pvc_kv(expr, ndigits=None):
        return {
            (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): (round(prom_val(r), ndigits) if ndigits is not None else prom_val(r))
            for r in (q(expr) or [])
        }

    pvc_used_map = _pvc_kv("kubelet_volume_stats_used_bytes")
    pvc_cap_map = _pvc_kv("kubelet_volume_stats_capacity_bytes")
    pvc_days_map = _pvc_kv("swirl_cloud_capacity:volume_days_until_full", 1)
    for v in lh_vols.values():
        k_pvc = (v["namespace"], v["pvc"])
        if k_pvc in pvc_used_map and k_pvc in pvc_cap_map and pvc_cap_map[k_pvc] > 0:
            v["fsUsedGiB"] = round(pvc_used_map[k_pvc] / (1024 ** 3), 2)
            v["fsUsedPct"] = round((pvc_used_map[k_pvc] / pvc_cap_map[k_pvc]) * 100.0, 1)
        if k_pvc in pvc_days_map:
            v["daysUntilFull"] = pvc_days_map[k_pvc]
    lh_list = sorted(lh_vols.values(), key=lambda x: (x.get("daysUntilFull") if x.get("daysUntilFull") is not None else 999999, -x["actualGiB"], x["namespace"], x["pvc"]))
    disk_used = round(sum(prom_val(r) for r in (q("longhorn_disk_usage_bytes") or [])) / (1024 ** 3), 1)
    disk_cap = round(sum(prom_val(r) for r in (q("longhorn_disk_capacity_bytes") or [])) / (1024 ** 3), 1)
    min_days = min((v["daysUntilFull"] for v in lh_list if v.get("daysUntilFull") is not None), default=None)
    return lh_list, disk_used, disk_cap, min_days


def _prom_ds_postgres_and_redis(q):
    pg_map = {}
    for r in (q("pg_database_size_bytes") or []):
        db = str((r.get("metric") or {}).get("datname") or "")
        if db and db not in ("template0", "template1"):
            pg_map.setdefault(db, {"database": db, "sizeMiB": 0.0, "activeConnections": 0})["sizeMiB"] = round(prom_val(r) / (1024 * 1024), 2)
    for r in (q("pg_stat_database_numbackends") or []):
        db = str((r.get("metric") or {}).get("datname") or "")
        if db and db not in ("template0", "template1"):
            pg_map.setdefault(db, {"database": db, "sizeMiB": 0.0, "activeConnections": 0})["activeConnections"] = int(prom_val(r))
    pg_dbs = sorted(pg_map.values(), key=lambda x: (-x["sizeMiB"], x["database"]))
    pg_up = _prom_first(q("pg_up") or []) >= 1.0
    pg_max = int(_prom_first(q("pg_settings_max_connections") or []))
    pg_hit_r = q("sum(pg_stat_database_blks_hit) / (sum(pg_stat_database_blks_hit) + sum(pg_stat_database_blks_read)) * 100") or []
    pg_tx_r = q("sum(rate(pg_stat_database_xact_commit[5m]))") or []
    pg_dl_r = q("sum(pg_stat_database_deadlocks)") or []
    pg_conns = sum(d["activeConnections"] for d in pg_dbs)
    pg_info = {
        "up": pg_up, "maxConnections": pg_max, "activeConnections": pg_conns,
        "connectionPct": round((pg_conns / pg_max) * 100.0, 1) if pg_max > 0 else None,
        "cacheHitPct": round(prom_val(pg_hit_r[0]), 2) if pg_hit_r else None,
        "txPerSec": round(prom_val(pg_tx_r[0]), 1) if pg_tx_r else None,
        "deadlocks": int(prom_val(pg_dl_r[0])) if pg_dl_r else 0,
        "totalMiB": round(sum(d["sizeMiB"] for d in pg_dbs), 1), "databases": pg_dbs,
    }
    r_hits, r_miss = _prom_first(q("redis_keyspace_hits_total") or []), _prom_first(q("redis_keyspace_misses_total") or [])
    redis_info = {
        "up": _prom_first(q("redis_up") or []) >= 1.0,
        "clients": int(_prom_first(q("redis_connected_clients") or [])),
        "memoryMiB": round(_prom_first(q("redis_memory_used_bytes") or []) / (1024 * 1024), 2),
        "hitRatePct": round((r_hits / (r_hits + r_miss)) * 100.0, 2) if (r_hits + r_miss) > 0 else None,
        "cmdsPerSec": round(_prom_first(q("sum(rate(redis_commands_processed_total[5m]))") or []), 2),
        "keys": int(_prom_first(q("sum(redis_db_keys)") or [])),
        "evictedKeys": int(_prom_first(q("redis_evicted_keys_total") or [])),
    }
    return pg_info, redis_info


def _prom_datastores(ctx, parsed):
    q = ctx.query_prom_instant
    pg, rd = _prom_ds_postgres_and_redis(q)
    lh_list, lh_disk_used, lh_disk_cap, min_vol_days = _prom_ds_longhorn(q)
    kafka_brokers = int(_prom_first(q("kafka_brokers") or []))
    kafka_topics = sorted(
        [{"topic": str((r.get("metric") or {}).get("topic") or ""), "partitions": int(prom_val(r))} for r in (q("kafka_topic_partitions") or []) if (r.get("metric") or {}).get("topic")],
        key=lambda x: (x["topic"].startswith("__"), x["topic"]),
    )
    kafka_groups = sorted(
        [{"group": str((r.get("metric") or {}).get("consumergroup") or ""), "lag": max(0, int(prom_val(r)))} for r in (q("sum by (consumergroup) (kafka_consumergroup_lag)") or []) if (r.get("metric") or {}).get("consumergroup")],
        key=lambda x: (-x["lag"], x["group"]),
    )
    mongo_up = _prom_first(q("mongodb_up") or []) >= 1.0
    es_health_r = q("elasticsearch_cluster_health_status == 1") or []
    es_color = str((es_health_r[0].get("metric") or {}).get("color") or "unknown") if es_health_r else "unknown"
    es_up = es_color in ("green", "yellow")

    pg_det = f"{len(pg['databases'])} DBs · {pg['activeConnections']}/{pg['maxConnections'] or '?'} conns · {pg['totalMiB']} MiB" + (f" · {pg['cacheHitPct']}% cache hit" if pg["cacheHitPct"] is not None else "") + (f" · {pg['txPerSec']} tx/s" if pg["txPerSec"] is not None else "")
    rd_det = f"{rd['clients']} clients · {rd['memoryMiB']} MiB · {rd['keys']} keys · {rd['cmdsPerSec']} cmd/s" + (f" · {rd['hitRatePct']}% hit" if rd["hitRatePct"] is not None else "")
    services = [
        {"name": "PostgreSQL", "up": pg["up"], "detail": pg_det},
        {"name": "Redis", "up": rd["up"], "detail": rd_det},
        {"name": "Kafka (KRaft)", "up": kafka_brokers >= 1, "detail": f"{kafka_brokers} broker(s) · {len(kafka_topics)} topics · {len(kafka_groups)} consumer groups"},
        {"name": "MongoDB", "up": mongo_up, "detail": "Healthy" if mongo_up else "Down"},
        {"name": "Elasticsearch", "up": es_up, "detail": f"Cluster health: {es_color}"},
    ]
    return {
        "summary": {
            "servicesHealthy": sum(1 for s in services if s["up"]), "servicesTotal": len(services),
            "postgresDatabases": len(pg["databases"]), "postgresTotalMiB": pg["totalMiB"],
            "postgresConnections": pg["activeConnections"], "postgresMaxConnections": pg["maxConnections"],
            "postgresConnPct": pg["connectionPct"], "postgresCacheHitPct": pg["cacheHitPct"],
            "postgresTxPerSec": pg["txPerSec"], "postgresDeadlocks": pg["deadlocks"],
            "redisClients": rd["clients"], "redisMemoryMiB": rd["memoryMiB"], "redisKeys": rd["keys"],
            "redisHitRatePct": rd["hitRatePct"], "redisCmdsPerSec": rd["cmdsPerSec"], "redisEvictedKeys": rd["evictedKeys"],
            "kafkaBrokers": kafka_brokers, "kafkaTopics": len(kafka_topics),
            "longhornVolumes": len(lh_list),
            "longhornHealthy": sum(1 for v in lh_list if v["robustness"] == "healthy"),
            "longhornDegraded": sum(1 for v in lh_list if v["robustness"] in ("degraded", "faulted")),
            "longhornDiskUsedGiB": lh_disk_used, "longhornDiskCapacityGiB": lh_disk_cap,
            "minVolumeDaysUntilFull": min_vol_days,
        },
        "services": services,
        "postgres": {k: pg[k] for k in ("up", "maxConnections", "connectionPct", "cacheHitPct", "txPerSec", "deadlocks", "databases")},
        "redis": {"up": rd["up"], "clients": rd["clients"], "memoryMiB": rd["memoryMiB"]},
        "kafka": {"brokers": kafka_brokers, "topics": len(kafka_topics), "topicList": kafka_topics, "consumerGroups": kafka_groups},
        "mongodb": {"up": mongo_up}, "elasticsearch": {"up": es_up, "color": es_color},
        "longhorn": {"diskUsedGiB": lh_disk_used, "diskCapacityGiB": lh_disk_cap, "volumes": lh_list},
    }


def _wl_dr_report(ctx, self):
    k8s_client = ctx.k8s_client
    lh_r = k8s_client.list_longhorn_volumes_health() if k8s_client.available else {"available": False, "summary": {}}
    bk_r = k8s_client.audit_backup_freshness() if k8s_client.available else {"available": False, "summary": {}, "volumes": []}
    ls, bs, ts_iso = lh_r.get("summary") or {}, bk_r.get("summary") or {}, utc_now_iso()
    md_dr = [
        "# Swirl Cloud — Live Disaster Recovery & Continuity Evidence Report", "",
        f"- **Generated At:** `{ts_iso}`",
        f"- **Longhorn Volumes:** {ls.get('healthy', 0)}/{ls.get('total', 0)} healthy ({ls.get('totalActualGiB', 0)} GiB actual / {ls.get('totalNominalGiB', 0)} GiB nominal)",
        f"- **Off-Site Backup Coverage:** **{bs.get('backupCoveragePct', 0)}%** ({bs.get('backedUpCount', 0)}/{bs.get('volumesTotal', 0)} volumes · {bs.get('freshUnder26h', 0)} fresh <=26h · max RPO {bs.get('maxRpoAgeHours', 0)}h)",
        f"- **VolumeSnapshots Present:** {bs.get('snapshotsTotal', 0)}", "",
        "| PVC / Volume | Actual GiB | RPO Age (h) | Status | Last Backup |",
        "| --- | ---: | ---: | --- | --- |",
    ] + [
        f"| {v.get('pvcRef') or v.get('volume')} | {v.get('actualGiB', 0)} | {v.get('rpoAgeHours') if v.get('rpoAgeHours') is not None else 'never'} | {v.get('status')} | {v.get('lastBackupAt') or '—'} |"
        for v in (bk_r.get("volumes") or [])[:40]
    ]
    md_text = "\n".join(md_dr) + "\n"
    return self._send(200, {
        "available": True, "generatedAt": ts_iso,
        "integritySha256": hashlib.sha256(md_text.encode("utf-8")).hexdigest(),
        "storageSummary": ls, "backupSummary": bs, "markdown": md_text,
    })


def _score_dr_backup_volumes(bvs: list[dict], now_ts: float) -> tuple[list[dict], int, int, int, int]:
    vol_rows, fresh_24h, stale_24h, excluded_empty, total_bytes = [], 0, 0, 0, 0
    for b in bvs:
        ts_s, last_bk_name = str(b.get("lastBackupAt") or "").strip(), str(b.get("lastBackupName") or "").strip()
        raw_sz = b.get("sizeBytes") if b.get("sizeBytes") is not None else b.get("dataStored")
        try:
            sz = int(raw_sz or 0)
        except (ValueError, TypeError):
            sz = 0
        if not ts_s and not last_bk_name and sz == 0:
            excluded_empty += 1
            continue
        age_h = None
        if ts_s:
            try:
                age_h = round(max(0.0, (now_ts - datetime.fromisoformat(ts_s.replace("Z", "+00:00")).timestamp()) / 3600.0), 1)
            except Exception:
                age_h = None
        is_fresh = bool(age_h is not None and age_h <= 26.0)
        fresh_24h += int(is_fresh)
        stale_24h += int(not is_fresh)
        total_bytes += sz
        vol_rows.append({
            "name": b.get("name") or "", "pvcRef": b.get("pvcRef") or "", "lastBackupName": last_bk_name,
            "lastBackupAt": ts_s, "ageHours": age_h, "fresh": is_fresh, "dataStoredBytes": sz,
        })
    vol_rows.sort(key=lambda x: (x["fresh"], -(x["ageHours"] or 9999.0), x["name"]))
    return vol_rows, fresh_24h, stale_24h, excluded_empty, total_bytes


def _evaluate_dr_prom_controls(ctx, now_ts: float) -> list[dict]:
    controls: list[dict] = []
    try:
        rc_rows = ctx.query_prom_instant("swirl_cloud_restore_check_last_success_timestamp_seconds") or []
        rc_ts = prom_val(rc_rows[0]) if rc_rows else None
        rc_db = str((rc_rows[0].get("metric") or {}).get("database") or "") if rc_rows else ""
        rc_dur = ctx.prom_scalar("swirl_cloud_restore_check_duration_seconds")
        if rc_ts and rc_ts > 0:
            rc_age_d = round((now_ts - rc_ts) / 86400.0, 1)
            controls.append({"id": "weekly-restore-drill", "label": "Automated DB Restore Drill Proof", "target": "Verified restore <= 7.5d",
                             "observed": f"{rc_age_d}d ago ({rc_db or 'db'}, {round(rc_dur or 0, 1)}s)", "status": "pass" if rc_age_d <= 7.5 else "warn",
                             "detail": "Sandboxed restore drill verified schema & integrity"})
        else:
            controls.append({"id": "weekly-restore-drill", "label": "Automated DB Restore Drill Proof", "target": "Verified restore <= 7.5d",
                             "observed": "No proof recorded", "status": "warn", "detail": "Run weekly restore drill timer"})
        seal_ts = ctx.prom_scalar("swirl_cloud_audit_seal_last_success_timestamp_seconds")
        if seal_ts and seal_ts > 0:
            seal_h = round((now_ts - seal_ts) / 3600.0, 1)
            controls.append({"id": "audit-log-seal", "label": "Daily Cryptographic Audit Seal", "target": "Sealed <= 36h",
                             "observed": f"{seal_h}h ago", "status": "pass" if seal_h <= 36.0 else "warn", "detail": "SHA-256 hash-chained daily audit log seal"})
        ev_ts = ctx.prom_scalar("swirl_cloud_evidence_pack_last_success_timestamp_seconds")
        if ev_ts and ev_ts > 0:
            ev_d = round((now_ts - ev_ts) / 86400.0, 1)
            controls.append({"id": "evidence-pack", "label": "Monthly Compliance Evidence Pack", "target": "Generated <= 35d",
                             "observed": f"{ev_d}d ago", "status": "pass" if ev_d <= 35.0 else "warn", "detail": "Signed monthly compliance & DR evidence bundle"})
        bk_units = [
            (str((r.get("metric") or {}).get("unit") or ""), prom_val(r) >= 1.0)
            for r in (ctx.query_prom_instant("swirl_cloud_systemd_unit_last_run_success") or [])
            if any(tok in str((r.get("metric") or {}).get("unit") or "").lower() for tok in ("backup", "dump", "restore", "seal", "evidence"))
        ]
        if bk_units:
            failed_bk = [u for u, ok in bk_units if not ok]
            controls.append({"id": "host-backup-timers", "label": "Host Systemd Backup & Dump Timers", "target": "100% backup timers healthy",
                             "observed": f"{len(bk_units) - len(failed_bk)}/{len(bk_units)} healthy", "status": "pass" if not failed_bk else "fail",
                             "detail": f"Failed unit(s): {', '.join(failed_bk)}" if failed_bk else "All host backup/dump/seal systemd timers green"})
    except Exception:
        pass
    return controls


def _wl_dr_readiness(ctx, self):
    k8s_client, prom_base = ctx.k8s_client, ctx.prom_base
    now_ts = time.time()
    bk = k8s_client.list_backups_and_snapshots() if k8s_client.available else {"available": False, "backupVolumes": [], "snapshots": [], "pvcs": []}
    bvs, snaps, pvcs = bk.get("backupVolumes") or [], bk.get("snapshots") or [], bk.get("pvcs") or []
    vol_rows, fresh_24h, stale_24h, excluded_empty, total_bytes = _score_dr_backup_volumes(bvs, now_ts)
    active_bvs_count = len(vol_rows)
    controls: list[dict] = []
    if active_bvs_count:
        st_lh = "pass" if stale_24h == 0 else ("warn" if fresh_24h > 0 else "fail")
        controls.append({"id": "longhorn-offsite-rpo", "label": "Longhorn Off-Site Volume Backups", "target": "All backup volumes <= 24h old",
                         "observed": f"{fresh_24h}/{active_bvs_count} fresh ({round(total_bytes / (1024 * 1024), 1)} MiB)", "status": st_lh,
                         "detail": f"{stale_24h} stale volume(s) >26h" if stale_24h else "All volumes backed up within RPO window"})
    else:
        controls.append({"id": "longhorn-offsite-rpo", "label": "Longhorn Off-Site Volume Backups", "target": "Off-site backup target populated",
                         "observed": "0 backup volumes", "status": "warn", "detail": "No Longhorn off-site backup volumes discovered"})
    controls.append({"id": "csi-snapshots", "label": "Local CSI VolumeSnapshots", "target": "Snapshot capability active",
                     "observed": f"{len(snaps)} snapshot(s) across {len(pvcs)} PVC(s)", "status": "pass" if pvcs else "warn",
                     "detail": "Instant point-in-time CSI VolumeSnapshot & sandbox restore available"})
    if prom_base:
        controls.extend(_evaluate_dr_prom_controls(ctx, now_ts))

    score = 100
    for c in controls:
        score = max(0, score - (25 if c["status"] == "fail" else (12 if c["status"] == "warn" else 0)))
    return self._send(200, {
        "available": bool(bk.get("available") or prom_base), "checkedAt": utc_now_iso(), "drScore": score,
        "status": "ready" if score >= 85 else ("degraded" if score >= 60 else "at-risk"),
        "summary": {
            "backupVolumesTotal": active_bvs_count, "backupVolumesExcludedEmpty": excluded_empty,
            "backupVolumesFresh24h": fresh_24h, "backupVolumesStale": stale_24h,
            "csiSnapshotsTotal": len(snaps), "pvcsTotal": len(pvcs),
            "offsiteStoredMiB": round(total_bytes / (1024 * 1024), 1),
            "controlsPassed": sum(1 for c in controls if c["status"] == "pass"), "controlsTotal": len(controls),
        },
        "controls": controls, "volumes": vol_rows,
    })


def _wl_backups_db_jobs(ctx, self):
    res = ctx.k8s_client.list_database_restore_jobs()
    pg_dbs = []
    if ctx.prom_base:
        try:
            pg_dbs = sorted({
                (r.get("metric") or {}).get("datname", "")
                for r in (ctx.query_prom_instant("pg_stat_database_numbackends") or [])
                if (r.get("metric") or {}).get("datname", "") not in ("", "postgres", "template0", "template1")
            })
        except Exception:
            pg_dbs = []
    res["discoveredPostgresDatabases"] = pg_dbs
    return self._send(200, res)


def _audit_backup_action(ctx, principal, action, target, res, reason):
    ctx.plane._record_audit(principal["actor"], principal["role"], action, "cluster", "live", target, None, res, "allowed", reason, None)
    ctx.plane.conn.commit()


def _wl_backups_dr(ctx, self, method, parsed, parts, principal) -> bool:
    k8s_client = ctx.k8s_client
    actor = principal["actor"]
    if method == "GET":
        if parsed.path == "/v1/live/dr/report":
            return _wl_dr_report(ctx, self)
        if parsed.path == "/v1/live/dr/readiness":
            return _wl_dr_readiness(ctx, self)
        if parsed.path == "/v1/live/backups/history":
            return self._send(200, k8s_client.list_backup_history((parse_qs(parsed.query).get("volume", [""])[0] or "").strip()))
        if parsed.path == "/v1/live/backups/database-jobs":
            return _wl_backups_db_jobs(ctx, self)
        return False
    _require_live_admin = ctx.make_require_live_admin(principal)
    if parsed.path == "/v1/live/backups/snapshot" and method == "POST":
        _require_live_admin()
        body = self._read_json()
        res = k8s_client.create_volume_snapshot(
            body["namespace"], body["pvc"], snapshot_name=body.get("snapshot_name"),
            snapshot_class=body.get("snapshot_class", "longhorn-snapshot"), actor=actor,
        )
        _audit_backup_action(ctx, principal, "live.backup.snapshot", f"{res['namespace']}/{res['name']}", res, "created live CSI VolumeSnapshot")
        return self._send(201, res)
    if parsed.path == "/v1/live/backups/restore" and method == "POST":
        _require_live_admin()
        body = self._read_json()
        res = k8s_client.restore_backup_to_sandbox_pvc(body["namespace"], body["pvc"], body["backupName"], actor=actor)
        _audit_backup_action(ctx, principal, "live.backup.restore_sandbox", f"{res['namespace']}/{res['restoredPvc']}", res, f"restored backup {res['backupName']} into sandbox PVC")
        return self._send(201, res)
    if len(parts) == 6 and parts[2] == "backups" and parts[3] == "sandbox" and method == "DELETE":
        _require_live_admin()
        res = k8s_client.delete_sandbox_pvc(parts[4], parts[5])
        _audit_backup_action(ctx, principal, "live.backup.sandbox_delete", f"{res['namespace']}/{res['pvc']}", res, "deleted restore sandbox PVC")
        return self._send(200, res)
    if parsed.path == "/v1/live/backups/database-restore" and method == "POST":
        _require_live_admin()
        ctx.check_any_active_freeze("prod")
        body = self._read_json()
        try:
            res = k8s_client.create_database_restore_job(str(body.get("engine") or "postgresql"), str(body.get("database") or ""), mode=str(body.get("mode") or "verify"), actor=actor)
        except live_k8s_ops.LiveK8sError as exc:
            return self._send(exc.status_code, {"error": str(exc)})
        _audit_backup_action(ctx, principal, "live.backup.db_restore_job", f"{res['engine']}/{res['database']}", res, f"launched sandboxed {res['engine']} {res['mode']} restore job {res['name']}")
        return self._send(201, res)
    if len(parts) == 5 and parts[2] == "backups" and parts[3] == "database-jobs" and method == "DELETE":
        _require_live_admin()
        try:
            res = k8s_client.delete_database_restore_job(parts[4])
        except live_k8s_ops.LiveK8sError as exc:
            return self._send(exc.status_code, {"error": str(exc)})
        _audit_backup_action(ctx, principal, "live.backup.db_restore_job_delete", res["name"], res, "deleted database restore job")
        return self._send(200, res)
    return False


def _net_services_audit(ctx, self, parsed):
    k8s_client = ctx.k8s_client
    svc_r = k8s_client.list_services() if k8s_client.available else {"available": False, "services": []}
    if not svc_r.get("available"):
        return self._send(200, {"available": False, "summary": {}, "deadIngressBackends": [], "unhealthyServices": [], "exposedServices": []})
    rt_r = k8s_client.list_ingresses_and_certs()
    svcs_all = svc_r.get("services") or []
    svc_idx = {(s["namespace"], s["name"]): s for s in svcs_all}
    dead_backends = []
    for ing in (rt_r.get("ingresses") or []):
        i_ns = str(ing.get("namespace") or "")
        for r in (ing.get("routes") or []):
            b_svc = str(r.get("service") or "")
            if not b_svc:
                continue
            s_obj = svc_idx.get((i_ns, b_svc))
            if s_obj is None:
                dead_backends.append({"namespace": i_ns, "host": r.get("host"), "path": r.get("path") or "/", "service": b_svc, "reason": "service-not-found"})
            elif not s_obj.get("healthy"):
                dead_backends.append({"namespace": i_ns, "host": r.get("host"), "path": r.get("path") or "/", "service": b_svc, "reason": f"zero-ready-endpoints (notReady={s_obj.get('notReadyEndpoints', 0)})"})
    unhealthy_svcs = [s for s in svcs_all if not s.get("healthy")]
    not_ready_svcs = [s for s in svcs_all if int(s.get("notReadyEndpoints") or 0) > 0]
    exposed_svcs = [s for s in svcs_all if s.get("type") in ("NodePort", "LoadBalancer")]
    tot_s = len(svcs_all)
    return ctx.ok(self, {
        "summary": {
            "servicesTotal": tot_s, "healthyServices": tot_s - len(unhealthy_svcs), "unhealthyServices": len(unhealthy_svcs),
            "servicesWithNotReadyPods": len(not_ready_svcs), "deadIngressBackends": len(dead_backends),
            "exposedNodePortOrLb": len(exposed_svcs), "meshHealthScorePct": round(((tot_s - len(unhealthy_svcs)) / tot_s) * 100.0, 1) if tot_s else 100.0,
        },
        "deadIngressBackends": dead_backends, "unhealthyServices": unhealthy_svcs[:30], "exposedServices": exposed_svcs[:20],
    })


_ROUTING_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{0,120}\Z")
_ROUTING_HOST_RE = re.compile(r"^[a-z0-9.-]{1,253}\Z")


def _probe_sni_https(connect_host: str, target_host: str, target_path: str, *, cafile: str | None = None):
    class _SniHTTPSConnection(http.client.HTTPSConnection):
        def __init__(self, c_host, port, *, sni_host, **kw):
            super().__init__(c_host, port, **kw)
            self._sni_host = sni_host

        def connect(self):
            raw = socket.create_connection((self.host, self.port), self.timeout)
            self.sock = self._context.wrap_socket(raw, server_hostname=self._sni_host)

    c = _SniHTTPSConnection(connect_host, 443, sni_host=target_host, timeout=5, context=ssl.create_default_context(cafile=cafile))
    try:
        c.request("GET", target_path, headers={"User-Agent": "SwirlCloudConsole-HealthCheck/1.0", "Host": target_host})
        r_h = c.getresponse()
        r_h.read(512)
        s = c.sock
        return r_h.status, list(r_h.getheaders()), (s.version() if s else ""), ((s.cipher() or ("",))[0] if s else ""), (s.getpeercert() if s else {})
    finally:
        try:
            c.close()
        except Exception:
            pass


def _grade_security_headers(hdr_list: list[tuple[str, str]], tls_ver: str) -> tuple[str, float, int, list[dict]]:
    hdr_map = {k.lower(): v for k, v in hdr_list}
    sec_checks = [
        ("Strict-Transport-Security", "strict-transport-security" in hdr_map, hdr_map.get("strict-transport-security", "")),
        ("Content-Security-Policy", "content-security-policy" in hdr_map, hdr_map.get("content-security-policy", "")[:120]),
        ("X-Content-Type-Options", "x-content-type-options" in hdr_map, hdr_map.get("x-content-type-options", "")),
        ("X-Frame-Options", "x-frame-options" in hdr_map or "frame-ancestors" in hdr_map.get("content-security-policy", "").lower(), hdr_map.get("x-frame-options", "")),
        ("Referrer-Policy", "referrer-policy" in hdr_map, hdr_map.get("referrer-policy", "")),
    ]
    present_cnt = sum(1 for _, ok_h, _ in sec_checks if ok_h)
    score_pct = round((present_cnt / len(sec_checks)) * 100.0, 1) if sec_checks else 0.0
    grade = "A+" if (present_cnt == 5 and tls_ver == "TLSv1.3") else ("A" if present_cnt >= 4 else ("B" if present_cnt >= 3 else ("C" if present_cnt >= 2 else "D")))
    return grade, score_pct, present_cnt, [{"header": h, "present": ok_h, "value": val} for h, ok_h, val in sec_checks]


def _net_routing_check(ctx, self, parsed):
    k8s_client, prom_base = ctx.k8s_client, ctx.prom_base
    q = parse_qs(parsed.query)
    target_host = (q.get("host", [""])[0] or "").strip().lower().removeprefix("https://").removeprefix("http://").split("/", 1)[0]
    target_path = (q.get("path", ["/"])[0] or "/").strip() or "/"
    if not target_path.startswith("/") or not _ROUTING_PATH_RE.match(target_path):
        target_path = "/"
    if not target_host or not _ROUTING_HOST_RE.match(target_host):
        raise live_k8s_ops.LiveK8sError("Valid published Ingress hostname is required", status_code=400)
    rt_chk = k8s_client.list_ingresses_and_certs()
    allowed_hosts = {str(route.get("host") or "").strip().lower() for ing in (rt_chk.get("ingresses") or []) for route in (ing.get("routes") or []) if route.get("host")}
    if target_host not in allowed_hosts:
        raise live_k8s_ops.LiveK8sError(f"Refused live HTTPS check for {target_host!r}: only published Kubernetes Ingress hosts are allowed (SSRF guard)", status_code=403)
    t0 = time.monotonic()
    traefik_addr = os.environ.get("SWIRL_TRAEFIK_HTTPS_ADDR", "traefik.infra.svc.cluster.local").strip()
    use_incluster = False
    if traefik_addr:
        try:
            socket.getaddrinfo(traefik_addr, 443, type=socket.SOCK_STREAM)
            use_incluster = True
        except OSError:
            use_incluster = False
    connect_host = traefik_addr if use_incluster else target_host

    try:
        tls_verified = "ca-verified"
        try:
            http_st, hdr_list, tls_ver, tls_ciph, cert = _probe_sni_https(connect_host, target_host, target_path)
        except ssl.SSLCertVerificationError:
            origin_ca = next(
                (str(p) for p in (Path(os.environ.get("SWIRL_ORIGIN_CA_FILE") or ""), Path("/app-docs/cloudflare-origin-ca.pem"), ctx.root_dir / "config/cloudflare-origin-ca.pem") if str(p) and p.is_file()),
                None,
            )
            if not use_incluster or not origin_ca:
                raise
            tls_verified = "origin-ca-verified"
            http_st, hdr_list, tls_ver, tls_ciph, cert = _probe_sni_https(connect_host, target_host, target_path, cafile=origin_ca)
        lat_ms = round((time.monotonic() - t0) * 1000.0, 1)
        not_after = str((cert or {}).get("notAfter") or "")
        days_left = None
        if not_after:
            try:
                exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = round((exp_dt - datetime.now(timezone.utc)).total_seconds() / 86400.0, 1)
            except Exception:
                days_left = None
        if days_left is None and prom_base:
            try:
                esc_host = target_host.replace(".", "\\\\.")
                rows_ssl = ctx.query_prom_instant(f'probe_ssl_earliest_cert_expiry{{instance=~"https://{esc_host}(?:/.*|$)"}}') or []
                if rows_ssl:
                    days_left = round((prom_val(rows_ssl[0]) - time.time()) / 86400.0, 1)
            except Exception:
                pass
        grade, score_pct, present_cnt, headers_out = _grade_security_headers(hdr_list, tls_ver)
        return self._send(200, {
            "available": True, "host": target_host, "path": target_path,
            "via": "traefik-in-cluster" if use_incluster else "direct", "tlsVerified": tls_verified,
            "checkedAt": utc_now_iso(), "httpStatus": http_st, "latencyMs": lat_ms, "tlsVersion": tls_ver,
            "tlsCipher": tls_ciph, "certDaysRemaining": days_left, "grade": grade, "scorePct": score_pct,
            "headersPresent": present_cnt, "headersTotal": len(headers_out), "headers": headers_out,
        })
    except Exception as exc:
        return self._send(200, {
            "available": False, "host": target_host, "via": "traefik-in-cluster" if use_incluster else "direct",
            "error": str(exc)[:200], "latencyMs": round((time.monotonic() - t0) * 1000.0, 1),
        })


def _net_routing_trace(ctx, self, parsed):
    k8s_client, prom_base = ctx.k8s_client, ctx.prom_base
    q = parse_qs(parsed.query)
    ns = (q.get("namespace") or [""])[0].strip()
    host = (q.get("host") or [""])[0].strip()
    svc_name = (q.get("service") or [""])[0].strip()
    if not ns or ns not in live_k8s_ops.READABLE_NAMESPACES:
        return self._send(403, {"error": f"Route trace denied for namespace {ns!r}"})
    if not host and not svc_name:
        return self._send(400, {"error": "Provide host and/or service query parameter"})
    matched_ing = []
    for ing in (k8s_client.list_ingresses_and_certs().get("ingresses") or []):
        if ing.get("namespace") != ns:
            continue
        for r in ing.get("routes") or []:
            if (host and r.get("host") == host) or (svc_name and r.get("service") == svc_name):
                matched_ing.append({
                    "ingress": ing.get("name"), "ingressClass": ing.get("ingressClass") or "traefik",
                    "host": r.get("host") or "", "path": r.get("path") or "/", "service": r.get("service") or "",
                    "port": r.get("port"), "tls": bool(r.get("tls")),
                })
                if not svc_name and r.get("service"):
                    svc_name = str(r["service"])
                if not host and r.get("host"):
                    host = str(r["host"])
    svc_obj = next((s for s in (k8s_client.list_services(namespace=ns).get("services") or []) if s.get("name") == svc_name), None)
    base_pref = svc_name.rstrip("-")
    backing_pods = [p for p in (k8s_client.list_workloads(namespace=ns).get("pods") or []) if base_pref and (p["name"].startswith(f"{base_pref}-") or base_pref in p["name"])][:10]
    np_sum = next((x for x in (k8s_client.list_network_policies(namespace=ns).get("namespaceSummary") or []) if x.get("namespace") == ns), {})
    probe_info = {}
    if prom_base and host:
        target_prefix = f"https://{host}"
        now_ts = time.time()

        def _first_match(expr):
            for r in (ctx.query_prom_instant(expr) or []):
                inst = str((r.get("metric") or {}).get("instance") or "")
                if inst.rstrip("/") == target_prefix or inst.startswith(target_prefix + "/"):
                    return inst, r
            return None, None

        try:
            inst, r = _first_match("probe_success")
            if r is not None:
                probe_info["url"], probe_info["up"] = inst, prom_val(r) >= 1.0
            for expr, key, conv in (
                ("probe_http_status_code", "statusCode", lambda row: int(prom_val(row))),
                ("probe_duration_seconds", "latencyMs", lambda row: round(prom_val(row) * 1000.0, 1)),
                ("probe_tls_version_info", "tlsVersion", lambda row: str((row.get("metric") or {}).get("version") or "")),
                ("probe_ssl_earliest_cert_expiry", "certDaysRemaining", lambda row: round((prom_val(row) - now_ts) / 86400.0, 1)),
                ("swirl_cloud_slo:probe_success:ratio_rate6h", "slo6hPct", lambda row: round(prom_val(row) * 100.0, 2)),
            ):
                _, mr = _first_match(expr)
                if mr is not None:
                    probe_info[key] = conv(mr)
        except Exception:
            pass
    return self._send(200, {
        "available": True, "namespace": ns, "host": host, "serviceName": svc_name,
        "probe": probe_info, "ingresses": matched_ing, "service": svc_obj, "backingPods": backing_pods,
        "networkPolicy": {
            "policyCount": np_sum.get("policyCount", 0),
            "defaultDenyIngress": bool(np_sum.get("defaultDenyIngress")),
            "defaultDenyEgress": bool(np_sum.get("defaultDenyEgress")),
        },
    })


def _net_ingress_tls_expiry_map(ctx, self, parsed):
    cm_res = ctx.k8s_client.audit_ingress_tls_cert_expiry_map()
    if cm_res.get("available"):
        return self._send(200, cm_res)
    if ctx.prom_base:
        try:
            now_ts = time.time()
            rows_ce, exp_14 = [], 0
            for r in (ctx.query_prom_instant("probe_ssl_earliest_cert_expiry") or []):
                mt = r.get("metric") or {}
                exp_ts = prom_val(r)
                if exp_ts <= 0:
                    continue
                d_left = round((exp_ts - now_ts) / 86400.0, 1)
                exp_14 += int(d_left < 14.0)
                rows_ce.append({
                    "namespace": str(mt.get("namespace") or "edge"), "certificate": str(mt.get("instance") or "https"),
                    "ready": d_left > 0, "daysLeft": d_left,
                    "notAfter": datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                })
            rows_ce.sort(key=lambda x: (x["daysLeft"], x["certificate"]))
            return self._send(200, {
                "available": True, "source": "prometheus-blackbox-ssl", "checkedAt": utc_now_iso(),
                "summary": {
                    "certificatesTotal": len(rows_ce), "notReadyCount": sum(1 for x in rows_ce if not x["ready"]),
                    "expiringUnder14dCount": exp_14, "soonestExpiryDays": rows_ce[0]["daysLeft"] if rows_ce else 0.0,
                },
                "certificates": rows_ce[:60],
            })
        except Exception:
            pass
    return self._send(200, cm_res)


def _net_dns_audit(ctx, self, parsed):
    pod_dns = ctx.k8s_client.audit_pod_dns_policies() if ctx.k8s_client.available else {"available": False, "summary": {}, "byPolicy": [], "customNdots": []}
    coredns = {}
    if ctx.prom_base:
        try:
            def _dn_q(expr):
                rq = ctx.query_prom_instant(expr) or []
                return round(prom_val(rq[0]), 2) if rq else None

            qps = _dn_q("sum(rate(coredns_dns_requests_total[5m]))")
            hits = _dn_q("sum(rate(coredns_cache_hits_total[5m]))")
            misses = _dn_q("sum(rate(coredns_cache_misses_total[5m]))")
            servfail = _dn_q('sum(rate(coredns_dns_responses_total{rcode="SERVFAIL"}[5m]))')
            nxdom = _dn_q('sum(rate(coredns_dns_responses_total{rcode="NXDOMAIN"}[5m]))')
            hit_pct = round(100.0 * hits / (hits + misses), 1) if (hits is not None and misses is not None and (hits + misses) > 0) else None
            coredns = {"qps5m": qps, "cacheHitPct": hit_pct, "servfailRps": servfail or 0.0, "nxdomainRps": nxdom or 0.0}
        except Exception:
            coredns = {}
    return ctx.ok(self, {"summary": pod_dns.get("summary") or {}, "coredns": coredns, "byPolicy": pod_dns.get("byPolicy") or [], "customNdots": pod_dns.get("customNdots") or []})


_NET_ROUTING_GET_HANDLERS = {
    "/v1/live/services/audit": _net_services_audit,
    "/v1/live/services": lambda ctx, self, p: self._send(200, ctx.k8s_client.list_services(namespace=(parse_qs(p.query).get("namespace") or [""])[0].strip() or None)),
    "/v1/live/topology/blast-radius": lambda ctx, self, p: self._send(200, ctx.k8s_client.analyze_blast_radius((parse_qs(p.query).get("namespace") or ["apps"])[0].strip() or "apps", (parse_qs(p.query).get("service") or [""])[0].strip())),
    "/v1/live/topology/graph": lambda ctx, self, p: self._send(200, ctx.k8s_client.get_topology_graph(namespace=(parse_qs(p.query).get("namespace", [""])[0] or "").strip() or None)),
    "/v1/live/routing/check": _net_routing_check,
    "/v1/live/routing/trace": _net_routing_trace,
    "/v1/live/network/ingress-tls-cert-expiry-map": _net_ingress_tls_expiry_map,
    "/v1/live/network/dns-audit": _net_dns_audit,
}


def _wl_network_routing(ctx, self, method, parsed, parts, principal) -> bool:
    if method != "GET":
        return False
    handler = _NET_ROUTING_GET_HANDLERS.get(parsed.path)
    return handler(ctx, self, parsed) if handler else False


_SECTION_HANDLERS = {
    "workloads": _wl_workloads_pods,
    "pods": _wl_workloads_pods,
    "apps": _wl_workloads_pods,
    "cronjobs": _wl_workloads_pods,
    "configmaps": _wl_workloads_pods,
    "storage": _wl_storage_pvcs,
    "backups": _wl_backups_dr,
    "dr": _wl_backups_dr,
    "routing": _wl_network_routing,
    "network": _wl_network_routing,
    "services": _wl_network_routing,
    "topology": _wl_network_routing,
    "certificates": _wl_network_routing,
    "networkpolicies": _wl_network_routing,
}


def dispatch_live_workloads(ctx, self, method, parsed, parts, principal) -> bool:
    if len(parts) < 3:
        return False
    if ctx.dispatch_prom_get(_PROM_GET_ROUTES, self, method, parsed):
        return True
    handler_fn = _SECTION_HANDLERS.get(parts[2])
    if handler_fn is None:
        return False
    return bool(handler_fn(ctx, self, method, parsed, parts, principal))


def _prom_network_drops(ctx, parsed):
    drops_m: dict[tuple[str, str], dict[str, Any]] = {}
    for field, expr in (
        ("rxDropped24h", "sum by (namespace, pod) (increase(container_network_receive_packets_dropped_total{pod!=''}[24h]))"),
        ("txDropped24h", "sum by (namespace, pod) (increase(container_network_transmit_packets_dropped_total{pod!=''}[24h]))"),
        ("rxErrors24h", "sum by (namespace, pod) (increase(container_network_receive_errors_total{pod!=''}[24h]))"),
        ("txErrors24h", "sum by (namespace, pod) (increase(container_network_transmit_errors_total{pod!=''}[24h]))"),
    ):
        for r in (ctx.query_prom_instant(expr) or []):
            m = r.get("metric") or {}
            ns_d, pod_d = str(m.get("namespace") or ""), str(m.get("pod") or "")
            val_d = int(round(prom_val(r)))
            if pod_d and val_d > 0:
                rec = drops_m.setdefault((ns_d, pod_d), {"namespace": ns_d, "pod": pod_d, "rxDropped24h": 0, "txDropped24h": 0, "rxErrors24h": 0, "txErrors24h": 0})
                rec[field] += val_d
    retrans_r = ctx.query_prom_instant("rate(node_netstat_Tcp_RetransSegs[5m])") or []
    tcp_retrans = round(prom_val(retrans_r[0]), 2) if retrans_r else 0.0
    rows_d = sorted(drops_m.values(), key=lambda x: -(x["rxDropped24h"] + x["txDropped24h"] + x["rxErrors24h"] + x["txErrors24h"]))
    return {
        "summary": {
            "podsWithDropsOrErrors24h": len(rows_d),
            "totalDrops24h": sum(x["rxDropped24h"] + x["txDropped24h"] for x in rows_d),
            "totalErrors24h": sum(x["rxErrors24h"] + x["txErrors24h"] for x in rows_d),
            "hostTcpRetransPerSec": tcp_retrans,
            "status": "watch" if (len(rows_d) > 0 or tcp_retrans >= 5.0) else "healthy",
        },
        "pods": rows_d[:30],
    }


def _prom_network_telemetry(ctx, parsed):
    nic_filter = 'device!~"lo|veth.*|flannel.*|cni.*|cali.*|docker.*|br-.*"'
    rx_map = {str((r.get("metric") or {}).get("device") or ""): round(prom_val(r) * 8.0 / 1_000_000.0, 3) for r in (ctx.query_prom_instant(f"sum by (device) (rate(node_network_receive_bytes_total{{{nic_filter}}}[5m]))") or [])}
    tx_map = {str((r.get("metric") or {}).get("device") or ""): round(prom_val(r) * 8.0 / 1_000_000.0, 3) for r in (ctx.query_prom_instant(f"sum by (device) (rate(node_network_transmit_bytes_total{{{nic_filter}}}[5m]))") or [])}
    drop_map = {str((r.get("metric") or {}).get("device") or ""): int(round(prom_val(r))) for r in (ctx.query_prom_instant(f"sum by (device) (increase(node_network_receive_drop_total{{{nic_filter}}}[1h]) + increase(node_network_transmit_drop_total{{{nic_filter}}}[1h]))") or [])}
    ifaces = []
    for dev in sorted(set(rx_map) | set(tx_map)):
        if not dev:
            continue
        ifaces.append({
            "device": dev,
            "rxMbps": rx_map.get(dev, 0.0),
            "txMbps": tx_map.get(dev, 0.0),
            "drops1h": drop_map.get(dev, 0),
        })
    ifaces.sort(key=lambda x: (-(x["rxMbps"] + x["txMbps"]), x["device"]))

    ns_rx = {str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r) / 1024.0, 1) for r in (ctx.query_prom_instant('sum by (namespace) (rate(container_network_receive_bytes_total{pod!=""}[5m]))') or [])}
    ns_tx = {str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r) / 1024.0, 1) for r in (ctx.query_prom_instant('sum by (namespace) (rate(container_network_transmit_bytes_total{pod!=""}[5m]))') or [])}
    ns_list = [
        {"namespace": ns_k, "rxKiBs": ns_rx.get(ns_k, 0.0), "txKiBs": ns_tx.get(ns_k, 0.0), "totalKiBs": round(ns_rx.get(ns_k, 0.0) + ns_tx.get(ns_k, 0.0), 1)}
        for ns_k in sorted(set(ns_rx) | set(ns_tx)) if ns_k
    ]
    ns_list.sort(key=lambda x: (-x["totalKiBs"], x["namespace"]))

    estab_r = ctx.query_prom_instant("sum(node_netstat_Tcp_CurrEstab)") or []
    tw_r = ctx.query_prom_instant("sum(node_sockstat_TCP_tw)") or []
    return {
        "summary": {
            "tcpEstablished": int(round(prom_val(estab_r[0]))) if estab_r else 0,
            "tcpTimeWait": int(round(prom_val(tw_r[0]))) if tw_r else 0,
            "totalRxMbps": round(sum(x["rxMbps"] for x in ifaces), 2),
            "totalTxMbps": round(sum(x["txMbps"] for x in ifaces), 2),
            "totalDrops1h": sum(x["drops1h"] for x in ifaces),
        },
        "interfaces": ifaces,
        "namespaces": ns_list,
    }


def _prom_routing_sli(ctx, parsed):
    tot_m = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) for r in (ctx.query_prom_instant("sum by (service) (increase(traefik_service_requests_total[24h]))") or [])}
    e5_m = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) for r in (ctx.query_prom_instant('sum by (service) (increase(traefik_service_requests_total{code=~"5.."}[24h]))') or [])}
    e4_m = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) for r in (ctx.query_prom_instant('sum by (service) (increase(traefik_service_requests_total{code=~"4.."}[24h]))') or [])}
    rows_s = []
    sum_req = sum_5 = 0.0
    for s_k, req_v in tot_m.items():
        if not s_k or req_v < 1.0:
            continue
        v5 = e5_m.get(s_k, 0.0)
        v4 = e4_m.get(s_k, 0.0)
        sum_req += req_v
        sum_5 += v5
        sli = round(((req_v - v5) / req_v) * 100.0, 3)
        rows_s.append({"service": s_k, "requests24h": int(round(req_v)), "errors5xx": int(round(v5)), "errors4xx": int(round(v4)), "sliPct": sli, "meets999": sli >= 99.9})
    rows_s.sort(key=lambda x: (x["sliPct"], -x["requests24h"]))
    global_sli = round(((sum_req - sum_5) / sum_req) * 100.0, 3) if sum_req > 0 else 100.0
    return {
        "window": "24h",
        "summary": {
            "globalSliPct": global_sli,
            "totalRequests24h": int(round(sum_req)),
            "total5xx24h": int(round(sum_5)),
            "servicesObserved": len(rows_s),
            "servicesMeeting999": sum(1 for x in rows_s if x["meets999"]),
        },
        "services": rows_s[:40],
    }


def _prom_datastores_saturation(ctx, parsed):
    _ds_q = ctx.prom_scalar

    pg_hit = _ds_q("100 * sum(pg_stat_database_blks_hit) / clamp_min(sum(pg_stat_database_blks_hit + pg_stat_database_blks_read), 1)")
    pg_conns = _ds_q("sum(pg_stat_database_numbackends)")
    pg_max = _ds_q("max(pg_settings_max_connections)")
    pg_conn_pct = round((pg_conns / pg_max) * 100.0, 1) if (pg_conns is not None and pg_max and pg_max > 0) else None
    pg_deadlocks = _ds_q("sum(increase(pg_stat_database_deadlocks[24h]))")
    rd_mem_used = _ds_q("sum(redis_memory_used_bytes)")
    rd_mem_max = _ds_q("sum(redis_memory_max_bytes)")
    rd_mem_pct = round((rd_mem_used / rd_mem_max) * 100.0, 1) if (rd_mem_used is not None and rd_mem_max and rd_mem_max > 0) else None
    rd_hit = _ds_q("100 * sum(redis_keyspace_hits_total) / clamp_min(sum(redis_keyspace_hits_total + redis_keyspace_misses_total), 1)")
    rd_evict = _ds_q("sum(increase(redis_evicted_keys_total[24h]))")
    es_heap = _ds_q("max(100 * elasticsearch_jvm_memory_used_bytes{area='heap'} / clamp_min(elasticsearch_jvm_memory_max_bytes{area='heap'}, 1))")
    es_disk = _ds_q("max(100 * (elasticsearch_filesystem_data_size_bytes - elasticsearch_filesystem_data_available_bytes) / clamp_min(elasticsearch_filesystem_data_size_bytes, 1))")

    signals = [
        {
            "engine": "PostgreSQL", "metric": "Shared Buffer Cache Hit Ratio",
            "value": f"{round(pg_hit, 2)}%" if pg_hit is not None else "n/a",
            "status": "healthy" if (pg_hit is None or pg_hit >= 95.0) else ("watch" if pg_hit >= 90.0 else "critical"),
            "recommendation": "Increase shared_buffers if sustained below 95%" if (pg_hit is not None and pg_hit < 95.0) else "Optimal buffer cache hit ratio",
        },
        {
            "engine": "PostgreSQL", "metric": "Connection Pool Utilization",
            "value": f"{pg_conn_pct}% ({int(pg_conns or 0)}/{int(pg_max or 0)})" if pg_conn_pct is not None else "n/a",
            "status": "critical" if (pg_conn_pct is not None and pg_conn_pct >= 85.0) else ("watch" if (pg_conn_pct is not None and pg_conn_pct >= 70.0) else "healthy"),
            "recommendation": "Enable PgBouncer transaction pooling or raise max_connections" if (pg_conn_pct is not None and pg_conn_pct >= 70.0) else "Healthy connection headroom",
        },
        {
            "engine": "PostgreSQL", "metric": "24h Deadlocks",
            "value": str(int(round(pg_deadlocks))) if pg_deadlocks is not None else "0",
            "status": "watch" if (pg_deadlocks is not None and pg_deadlocks >= 1) else "healthy",
            "recommendation": "Review transaction lock ordering" if (pg_deadlocks is not None and pg_deadlocks >= 1) else "Zero deadlocks in 24h",
        },
        {
            "engine": "Redis", "metric": "Memory Saturation",
            "value": f"{rd_mem_pct}%" if rd_mem_pct is not None else f"{round((rd_mem_used or 0)/(1024*1024), 1)} MiB (no maxmemory)",
            "status": "critical" if (rd_mem_pct is not None and rd_mem_pct >= 85.0) else ("watch" if (rd_mem_pct is not None and rd_mem_pct >= 70.0) else "healthy"),
            "recommendation": "Raise Redis maxmemory or audit TTL expiration" if (rd_mem_pct is not None and rd_mem_pct >= 70.0) else "Healthy memory footprint",
        },
        {
            "engine": "Redis", "metric": "Keyspace Hit Rate / 24h Evictions",
            "value": f"{round(rd_hit, 1)}% hit · {int(round(rd_evict or 0))} evictions" if rd_hit is not None else "n/a",
            "status": "watch" if ((rd_evict is not None and rd_evict > 0) or (rd_hit is not None and rd_hit < 80.0)) else "healthy",
            "recommendation": "Investigate cache evictions or cold keys" if ((rd_evict is not None and rd_evict > 0) or (rd_hit is not None and rd_hit < 80.0)) else "Zero evictions & healthy hit ratio",
        },
        {
            "engine": "Elasticsearch", "metric": "JVM Heap Pressure",
            "value": f"{round(es_heap, 1)}%" if es_heap is not None else "n/a",
            "status": "critical" if (es_heap is not None and es_heap >= 85.0) else ("watch" if (es_heap is not None and es_heap >= 75.0) else "healthy"),
            "recommendation": "Reduce shard count or increase ES JVM heap limit" if (es_heap is not None and es_heap >= 75.0) else "Healthy JVM heap headroom",
        },
        {
            "engine": "Elasticsearch", "metric": "Data Disk Watermark",
            "value": f"{round(es_disk, 1)}%" if es_disk is not None else "n/a",
            "status": "critical" if (es_disk is not None and es_disk >= 85.0) else ("watch" if (es_disk is not None and es_disk >= 75.0) else "healthy"),
            "recommendation": "Tighten ILM retention policy or expand PVC" if (es_disk is not None and es_disk >= 75.0) else "Well below 85% low watermark",
        },
    ]
    ov = "critical" if any(s["status"] == "critical" for s in signals) else ("watch" if any(s["status"] == "watch" for s in signals) else "healthy")
    return {
        "overallStatus": ov,
        "summary": {
            "signalsTotal": len(signals),
            "healthyCount": sum(1 for s in signals if s["status"] == "healthy"),
            "watchCount": sum(1 for s in signals if s["status"] == "watch"),
            "criticalCount": sum(1 for s in signals if s["status"] == "critical"),
        },
        "signals": signals,
    }


def _prom_workloads_hotspots(ctx, parsed):
    mem_rows = ctx.query_prom_instant('topk(15, sum by (namespace, pod) (container_memory_working_set_bytes{container!="",pod!=""}))') or []
    cpu_rows = ctx.query_prom_instant('topk(15, sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m])))') or []
    top_mem = sorted(
        [
            {
                "namespace": str((r.get("metric") or {}).get("namespace") or ""),
                "pod": str((r.get("metric") or {}).get("pod") or ""),
                "memoryMiB": round(prom_val(r) / (1024 * 1024), 1),
            }
            for r in mem_rows
        ],
        key=lambda x: -x["memoryMiB"],
    )
    top_cpu = sorted(
        [
            {
                "namespace": str((r.get("metric") or {}).get("namespace") or ""),
                "pod": str((r.get("metric") or {}).get("pod") or ""),
                "cpuMillicores": round(prom_val(r) * 1000.0, 1),
            }
            for r in cpu_rows
        ],
        key=lambda x: -x["cpuMillicores"],
    )
    return {
        "topMemory": top_mem,
        "topCpu": top_cpu,
    }


def _prom_workloads_memory_leaks(ctx, parsed):
    cur_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): prom_val(r) / (1024.0 * 1024.0) for r in (ctx.query_prom_instant("container_memory_working_set_bytes{container!='',container!='POD'}") or [])}
    lim_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): prom_val(r) / (1024.0 * 1024.0) for r in (ctx.query_prom_instant("kube_pod_container_resource_limits{resource='memory'}") or [])}
    cnt_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): int(round(prom_val(r))) for r in (ctx.query_prom_instant("count_over_time(container_memory_working_set_bytes{container!='',container!='POD'}[6h])") or [])}
    slopes = ctx.query_prom_instant("deriv(container_memory_working_set_bytes{container!='',container!='POD'}[6h]) * 3600 / 1048576") or []
    suspects = []
    for r in slopes:
        m = r.get("metric") or {}
        k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
        slope_mib_h = prom_val(r)
        if not k[1] or k[0] == "gitlab-runners" or k[2] == "build" or k not in cur_m or cur_m[k] < 10.0 or slope_mib_h != slope_mib_h or slope_mib_h < 2.0:
            continue
        if cnt_m and cnt_m.get(k, 0) < 60:
            continue
        cur_v = round(cur_m.get(k, 0.0), 1)
        lim_v = round(lim_m.get(k, 0.0), 1)
        hrs_oom = round(max(0.0, (lim_v - cur_v) / slope_mib_h), 1) if (lim_v > cur_v and slope_mib_h > 0) else None
        sev = "critical" if (slope_mib_h >= 25.0 or (hrs_oom is not None and hrs_oom <= 12.0)) else ("warning" if slope_mib_h >= 8.0 else "watch")
        suspects.append({
            "namespace": k[0], "pod": k[1], "container": k[2],
            "slopeMiBPerHour": round(slope_mib_h, 2),
            "currentMiB": cur_v, "limitMiB": lim_v or None,
            "estHoursToOom": hrs_oom, "severity": sev,
        })
    suspects.sort(key=lambda x: -x["slopeMiBPerHour"])
    return {
        "window": "6h",
        "summary": {
            "suspectsCount": len(suspects),
            "criticalCount": sum(1 for x in suspects if x["severity"] == "critical"),
            "warningCount": sum(1 for x in suspects if x["severity"] == "warning"),
            "maxSlopeMiBPerHour": suspects[0]["slopeMiBPerHour"] if suspects else 0.0,
        },
        "suspects": suspects[:30],
    }


def _prom_workloads_crash_rate(ctx, parsed):
    r24 = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): int(round(prom_val(r))) for r in (ctx.query_prom_instant("increase(kube_pod_container_status_restarts_total[24h])") or [])}
    r1 = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): int(round(prom_val(r))) for r in (ctx.query_prom_instant("increase(kube_pod_container_status_restarts_total[1h])") or [])}
    rows_cr = []
    for k, v24 in r24.items():
        v1 = r1.get(k, 0)
        if not k[1] or (v24 <= 0 and v1 <= 0):
            continue
        sev = "critical" if (v1 >= 3 or v24 >= 10) else ("warning" if (v1 >= 1 or v24 >= 3) else "info")
        rows_cr.append({"namespace": k[0], "pod": k[1], "container": k[2], "restarts1h": v1, "restarts24h": v24, "severity": sev})
    rows_cr.sort(key=lambda x: (-x["restarts1h"], -x["restarts24h"], x["namespace"], x["pod"]))
    return {
        "summary": {
            "activeCrashing1h": sum(1 for x in rows_cr if x["restarts1h"] > 0),
            "restarted24h": len(rows_cr),
            "totalRestarts24h": sum(x["restarts24h"] for x in rows_cr),
        },
        "containers": rows_cr[:50],
    }


def _prom_workloads_cpu_limits(ctx, parsed):
    c_use = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): prom_val(r) for r in (ctx.query_prom_instant("rate(container_cpu_usage_seconds_total{container!='',container!='POD'}[15m])") or [])}
    c_req = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): prom_val(r) for r in (ctx.query_prom_instant("kube_pod_container_resource_requests{resource='cpu'}") or [])}
    c_lim = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): prom_val(r) for r in (ctx.query_prom_instant("kube_pod_container_resource_limits{resource='cpu'}") or [])}
    rows_c = []
    at_risk = 0
    for k, u_v in c_use.items():
        if not k[1]:
            continue
        r_v = c_req.get(k, 0.0)
        l_v = c_lim.get(k, 0.0)
        lim_pct = round((u_v / l_v) * 100.0, 1) if l_v > 0 else None
        st_c = "throttling-risk" if (lim_pct is not None and lim_pct >= 75.0) else ("over-requested" if (r_v >= 0.5 and u_v < r_v * 0.2) else "ok")
        if st_c == "throttling-risk":
            at_risk += 1
        rows_c.append({
            "namespace": k[0], "pod": k[1], "container": k[2],
            "usedCores": round(u_v, 3), "reqCores": round(r_v, 3), "limCores": round(l_v, 3),
            "limitPct": lim_pct, "status": st_c,
        })
    rows_c.sort(key=lambda x: (-(x["limitPct"] or 0.0), -x["usedCores"]))
    return {
        "summary": {
            "containersEvaluated": len(rows_c),
            "throttlingRiskCount": at_risk,
            "overRequestedCount": sum(1 for x in rows_c if x["status"] == "over-requested"),
            "maxLimitPct": max((x["limitPct"] for x in rows_c if x["limitPct"] is not None), default=0.0),
        },
        "containers": rows_c[:50],
    }


def _prom_workloads_headroom(ctx, parsed):
    mem_u = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): prom_val(r) / (1024.0 * 1024.0) for r in (ctx.query_prom_instant("container_memory_working_set_bytes{container!='',container!='POD'}") or [])}
    mem_l = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or ""), str((r.get("metric") or {}).get("container") or "")): prom_val(r) / (1024.0 * 1024.0) for r in (ctx.query_prom_instant("kube_pod_container_resource_limits{resource='memory'}") or [])}
    rows_h = []
    tight = healthy_h = under = 0
    for k, lim_v in mem_l.items():
        if not k[1] or lim_v <= 0 or k not in mem_u:
            continue
        u_v = mem_u[k]
        pct = round((u_v / lim_v) * 100.0, 1)
        band = "tight" if pct >= 80.0 else ("underutilized" if pct < 15.0 else "healthy")
        if band == "tight":
            tight += 1
        elif band == "underutilized":
            under += 1
        else:
            healthy_h += 1
        rows_h.append({"namespace": k[0], "pod": k[1], "container": k[2], "usedMiB": round(u_v, 1), "limitMiB": round(lim_v, 1), "memLimitPct": pct, "band": band})
    rows_h.sort(key=lambda x: -x["memLimitPct"])
    return {
        "summary": {
            "containersEvaluated": len(rows_h),
            "tightOver80Pct": tight,
            "healthyBand": healthy_h,
            "underutilizedUnder15Pct": under,
        },
        "containers": rows_h[:60],
    }


def _prom_storage_longhorn_volume_actual_vs_provisioned(ctx, parsed):
    cap_r = ctx.query_prom_instant("longhorn_volume_capacity_bytes") or []
    act_r = ctx.query_prom_instant("longhorn_volume_actual_size_bytes") or []
    cap_m = {str((r.get("metric") or {}).get("volume") or ""): round(prom_val(r) / (1024.0 ** 3), 2) for r in cap_r}
    act_m = {str((r.get("metric") or {}).get("volume") or ""): round(prom_val(r) / (1024.0 ** 3), 2) for r in act_r}
    pvc_m = {str((r.get("metric") or {}).get("volume") or ""): f"{(r.get('metric') or {}).get('pvc_namespace', '')}/{(r.get('metric') or {}).get('pvc', '')}".strip("/") for r in cap_r}
    rows_lv = []
    tot_c = tot_a = 0.0
    for v in sorted(set(cap_m) | set(act_m)):
        if not v:
            continue
        cg, ag = cap_m.get(v, 0.0), act_m.get(v, 0.0)
        tot_c += cg
        tot_a += ag
        rows_lv.append({
            "volume": v,
            "pvc": pvc_m.get(v, "") or v,
            "provisionedGiB": cg,
            "actualGiB": ag,
            "actualPct": round((ag / cg) * 100.0, 1) if cg else 0.0,
        })
    rows_lv.sort(key=lambda x: (-x["actualGiB"], -x["provisionedGiB"], x["volume"]))
    return {
        "summary": {
            "volumesTotal": len(rows_lv),
            "provisionedTotalGiB": round(tot_c, 2),
            "actualTotalGiB": round(tot_a, 2),
            "thinEfficiencyPct": round((tot_a / tot_c) * 100.0, 1) if tot_c else 0.0,
        },
        "volumes": rows_lv[:25],
    }


def _prom_storage_longhorn_volume_robustness_matrix(ctx, parsed):
    rob_r = ctx.query_prom_instant("longhorn_volume_robustness == 1") or []
    st_r = ctx.query_prom_instant("longhorn_volume_state == 1") or []
    st_m = {str((r.get("metric") or {}).get("volume") or ""): str((r.get("metric") or {}).get("state") or "unknown") for r in st_r}
    rows_lr = []
    hlth_c = deg_c = flt_c = att_c = 0
    for r in rob_r:
        m = r.get("metric") or {}
        vol = str(m.get("volume") or "")
        if not vol:
            continue
        rob = str(m.get("state") or "unknown").lower()
        vst = st_m.get(vol, "unknown").lower()
        if rob == "healthy":
            hlth_c += 1
        elif rob == "degraded":
            deg_c += 1
        elif rob == "faulted":
            flt_c += 1
        if vst == "attached":
            att_c += 1
        rows_lr.append({
            "namespace": str(m.get("pvc_namespace") or "—"),
            "pvc": str(m.get("pvc") or vol),
            "robustness": rob,
            "state": vst,
            "node": str(m.get("exported_node") or m.get("node") or "—"),
        })
    rows_lr.sort(key=lambda x: (x["robustness"] == "healthy", x["namespace"], x["pvc"]))
    tot_v = len(rows_lr)
    return {
        "summary": {
            "volumesTotal": tot_v,
            "healthyVolumes": hlth_c,
            "degradedVolumes": deg_c,
            "faultedVolumes": flt_c,
            "attachedVolumes": att_c,
            "healthyPct": round((hlth_c / tot_v) * 100.0, 1) if tot_v else 100.0,
        },
        "volumes": rows_lr[:50],
    }


def _prom_storage_longhorn_volume_size_and_actual(ctx, parsed):
    cap_r = ctx.query_prom_instant("longhorn_volume_capacity_bytes") or []
    act_r = ctx.query_prom_instant("longhorn_volume_actual_size_bytes") or []
    act_m = {str((r.get("metric") or {}).get("volume") or ""): prom_val(r) for r in act_r}
    rows_lh = []
    tot_cap = tot_act = 0.0
    for r in cap_r:
        m = r.get("metric") or {}
        vol = str(m.get("volume") or "")
        if not vol:
            continue
        cap_g = round(prom_val(r) / (1024 ** 3), 2)
        act_g = round(act_m.get(vol, 0.0) / (1024 ** 3), 2)
        tot_cap += cap_g
        tot_act += act_g
        rows_lh.append({
            "volume": vol,
            "pvc": str(m.get("pvc") or "—"),
            "namespace": str(m.get("pvc_namespace") or "—"),
            "capacityGiB": cap_g,
            "actualGiB": act_g,
            "thinUsedPct": round((act_g / cap_g) * 100.0, 1) if cap_g else 0.0,
        })
    rows_lh.sort(key=lambda x: (-x["actualGiB"], -x["capacityGiB"], x["volume"]))
    sav_pct = round(((tot_cap - tot_act) / tot_cap) * 100.0, 1) if tot_cap else 0.0
    return {
        "summary": {
            "volumesTotal": len(rows_lh),
            "allocatedGiB": round(tot_cap, 2),
            "actualUsedGiB": round(tot_act, 2),
            "thinProvisionSavingsPct": sav_pct,
        },
        "volumes": rows_lh[:50],
    }


def _prom_storage_pvc_inode_utilization_top(ctx, parsed):
    iu_r = ctx.query_prom_instant("max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_inodes_used)") or []
    it_r = ctx.query_prom_instant("max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_inodes)") or []
    iu_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): prom_val(r) for r in iu_r}
    it_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): prom_val(r) for r in it_r}
    rows_in = []
    over70 = 0
    for k, tot_i in it_m.items():
        if not k[1] or tot_i <= 0:
            continue
        used_i = iu_m.get(k, 0.0)
        pct = round((used_i / tot_i) * 100.0, 2)
        if pct >= 70.0:
            over70 += 1
        rows_in.append({
            "namespace": k[0],
            "pvc": k[1],
            "inodesUsed": int(round(used_i)),
            "inodesTotal": int(round(tot_i)),
            "usedPct": pct,
        })
    rows_in.sort(key=lambda x: (-x["usedPct"], -x["inodesUsed"], x["namespace"], x["pvc"]))
    peak_i = rows_in[0]["usedPct"] if rows_in else 0.0
    return {
        "summary": {
            "pvcsMonitored": len(rows_in),
            "peakInodeUsedPct": peak_i,
            "over70PctCount": over70,
            "healthy": over70 == 0 and peak_i < 80.0,
        },
        "pvcs": rows_in[:40],
    }


def _prom_storage_pvc_capacity_utilization_top(ctx, parsed):
    u_r = ctx.query_prom_instant("max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_used_bytes)") or []
    c_r = ctx.query_prom_instant("max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_capacity_bytes)") or []
    u_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): prom_val(r) for r in u_r}
    c_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): prom_val(r) for r in c_r}
    rows_pu = []
    over75 = 0
    for k, cap_b in c_m.items():
        if not k[1] or cap_b <= 0:
            continue
        used_b = u_m.get(k, 0.0)
        pct = round((used_b / cap_b) * 100.0, 1)
        if pct >= 75.0:
            over75 += 1
        rows_pu.append({
            "namespace": k[0],
            "pvc": k[1],
            "usedGiB": round(used_b / (1024 ** 3), 2),
            "capacityGiB": round(cap_b / (1024 ** 3), 2),
            "usedPct": pct,
        })
    rows_pu.sort(key=lambda x: (-x["usedPct"], -x["usedGiB"], x["namespace"], x["pvc"]))
    peak_pct = rows_pu[0]["usedPct"] if rows_pu else 0.0
    return {
        "summary": {
            "pvcsMonitored": len(rows_pu),
            "over75PctCount": over75,
            "peakUsedPct": peak_pct,
            "healthy": over75 == 0 and peak_pct < 85.0,
        },
        "pvcs": rows_pu[:40],
    }


def _prom_routing_status_mix(ctx, parsed):
    rows_sm = ctx.query_prom_instant("sum by (code) (increase(traefik_service_requests_total[24h]))") or ctx.query_prom_instant("sum by (code) (increase(traefik_entrypoint_requests_total[24h]))") or []
    b2 = b3 = b4 = b5 = 0
    for it in rows_sm:
        c = str((it.get("metric") or {}).get("code") or "")
        cnt = int(round(prom_val(it)))
        if c.startswith("2"):
            b2 += cnt
        elif c.startswith("3"):
            b3 += cnt
        elif c.startswith("4"):
            b4 += cnt
        elif c.startswith("5"):
            b5 += cnt
    tot_req = b2 + b3 + b4 + b5
    non5xx = round(((tot_req - b5) / tot_req) * 100.0, 3) if tot_req > 0 else 100.0
    return {
        "summary": {
            "totalRequests24h": tot_req,
            "status2xx": b2,
            "status3xx": b3,
            "status4xx": b4,
            "status5xx": b5,
            "non5xxAvailabilityPct": non5xx,
        },
    }


def _prom_routing_entrypoints(ctx, parsed):
    rps_r = ctx.query_prom_instant("sum by (entrypoint, protocol) (rate(traefik_entrypoint_requests_total[5m]))") or []
    con_r = {str((it.get("metric") or {}).get("entrypoint") or ""): int(round(prom_val(it))) for it in (ctx.query_prom_instant("sum by (entrypoint) (traefik_entrypoint_open_connections)") or [])}
    eps = []
    tot_rps = 0.0
    for it in rps_r:
        m = it.get("metric") or {}
        ep = str(m.get("entrypoint") or "unknown")
        rps = round(prom_val(it), 2)
        tot_rps += rps
        eps.append({
            "entrypoint": ep,
            "protocol": str(m.get("protocol") or "http"),
            "rps5m": rps,
            "openConnections": con_r.get(ep, 0),
        })
    eps.sort(key=lambda x: -x["rps5m"])
    return {
        "summary": {
            "entrypointsCount": len(eps),
            "totalRps5m": round(tot_rps, 2),
            "totalOpenConnections": sum(con_r.values()),
        },
        "entrypoints": eps,
    }


def _prom_network_pod_errors(ctx, parsed):
    er_r = ctx.query_prom_instant('topk(20, sum by (namespace, pod) (increase(container_network_receive_errors_total{pod!=""}[24h]) + increase(container_network_transmit_errors_total{pod!=""}[24h]) + increase(container_network_receive_packets_dropped_total{pod!=""}[24h]) + increase(container_network_transmit_packets_dropped_total{pod!=""}[24h])) > 0)') or []
    rows_pe = [
        {"namespace": str((it.get("metric") or {}).get("namespace") or ""), "pod": str((it.get("metric") or {}).get("pod") or ""), "errorsAndDrops24h": int(round(prom_val(it)))}
        for it in er_r
    ]
    rows_pe.sort(key=lambda x: -x["errorsAndDrops24h"])
    return {
        "summary": {
            "affectedPodsCount": len(rows_pe),
            "totalErrors24h": sum(x["errorsAndDrops24h"] for x in rows_pe),
            "clean": len(rows_pe) == 0,
        },
        "pods": rows_pe,
    }


def _prom_workloads_oom_radar(ctx, parsed):
    top_r = ctx.query_prom_instant('topk(20, (sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}) / sum by (namespace, pod, container) (kube_pod_container_resource_limits{resource="memory"})) * 100)') or []
    oom_r = ctx.query_prom_instant('sum(kube_pod_container_status_last_terminated_reason{reason="OOMKilled"})') or []
    rows_o = []
    over85 = 0
    for it in top_r:
        m = it.get("metric") or {}
        pct = round(prom_val(it), 1)
        if pct >= 85.0:
            over85 += 1
        rows_o.append({
            "namespace": str(m.get("namespace") or ""),
            "pod": str(m.get("pod") or ""),
            "container": str(m.get("container") or ""),
            "memLimitPct": pct,
        })
    rows_o.sort(key=lambda x: -x["memLimitPct"])
    oom_cnt = int(round(prom_val(oom_r[0]))) if oom_r else 0
    return {
        "summary": {
            "containersSampled": len(rows_o),
            "over85PctCount": over85,
            "peakMemLimitPct": rows_o[0]["memLimitPct"] if rows_o else 0.0,
            "recentOomKilledCount": oom_cnt,
        },
        "containers": rows_o,
    }


def _prom_network_coredns_health(ctx, parsed):
    qps_r = ctx.query_prom_instant("sum(rate(coredns_dns_requests_total[5m]))") or []
    rc_r = ctx.query_prom_instant("sum by (rcode) (rate(coredns_dns_responses_total[5m]))") or []
    p99_r = ctx.query_prom_instant("histogram_quantile(0.99, sum(rate(coredns_dns_request_duration_seconds_bucket[5m])) by (le))") or []
    rcodes: dict[str, float] = {}
    for it in rc_r:
        rc = str((it.get("metric") or {}).get("rcode") or "OTHER")
        rcodes[rc] = round(prom_val(it), 3)
    qps = round(prom_val(qps_r[0]), 2) if qps_r else round(sum(rcodes.values()), 2)
    p99_ms = None
    if p99_r:
        v99 = prom_val(p99_r[0])
        if v99 == v99:
            p99_ms = round(v99 * 1000.0, 2)
    servfail = rcodes.get("SERVFAIL", 0.0)
    return {
        "summary": {
            "qps": qps,
            "p99LatencyMs": p99_ms,
            "servfailPerSec": servfail,
            "nxdomainPerSec": rcodes.get("NXDOMAIN", 0.0),
            "healthy": servfail < 1.0,
        },
        "rcodes": rcodes,
    }


def _prom_workloads_restart_velocity(ctx, parsed):
    r24 = ctx.query_prom_instant("topk(20, sum by (namespace, pod, container) (increase(kube_pod_container_status_restarts_total[24h])) > 0)") or []
    r1 = ctx.query_prom_instant("sum by (namespace, pod, container) (increase(kube_pod_container_status_restarts_total[1h])) > 0") or []
    m1 = {
        (str((it.get("metric") or {}).get("namespace") or ""), str((it.get("metric") or {}).get("pod") or ""), str((it.get("metric") or {}).get("container") or "")): int(round(prom_val(it)))
        for it in r1
    }
    rows_rv = []
    tot24 = tot1 = 0
    for it in r24:
        m = it.get("metric") or {}
        key = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
        c24 = int(round(prom_val(it)))
        c1 = m1.get(key, 0)
        tot24 += c24
        tot1 += c1
        rows_rv.append({
            "namespace": key[0],
            "pod": key[1],
            "container": key[2],
            "restarts24h": c24,
            "restarts1h": c1,
        })
    rows_rv.sort(key=lambda x: (-x["restarts1h"], -x["restarts24h"], x["namespace"], x["pod"]))
    return {
        "summary": {
            "restartingContainers24h": len(rows_rv),
            "totalRestarts24h": tot24,
            "totalRestarts1h": tot1,
            "activeCrashVelocity": tot1 > 0,
        },
        "containers": rows_rv,
    }


def _prom_routing_rate_limits(ctx, parsed):
    raw_rl = ctx.query_prom_instant('sum by (service, code) (increase(traefik_service_requests_total{code=~"401|403|429"}[24h]))') or []
    svc_b: dict[str, dict[str, Any]] = {}
    for r in raw_rl:
        m = r.get("metric") or {}
        svc = str(m.get("service") or "")
        cd = str(m.get("code") or "")
        cnt = int(round(prom_val(r)))
        if not svc or cnt <= 0:
            continue
        b = svc_b.setdefault(svc, {"service": svc, "code401": 0, "code403": 0, "code429": 0, "total": 0})
        b[f"code{cd}"] = b.get(f"code{cd}", 0) + cnt
        b["total"] += cnt
    rows_rl = sorted(svc_b.values(), key=lambda x: (-x["code429"], -x["total"], x["service"]))
    return {
        "summary": {
            "servicesAffected": len(rows_rl),
            "total401_24h": sum(x["code401"] for x in rows_rl),
            "total403_24h": sum(x["code403"] for x in rows_rl),
            "total429_24h": sum(x["code429"] for x in rows_rl),
        },
        "services": rows_rl[:50],
    }


def _prom_network_top_talkers(ctx, parsed):
    rx_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): prom_val(r) / 1024.0 for r in (ctx.query_prom_instant('sum by (namespace, pod) (rate(container_network_receive_bytes_total{pod!=""}[5m]))') or [])}
    tx_m = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): prom_val(r) / 1024.0 for r in (ctx.query_prom_instant('sum by (namespace, pod) (rate(container_network_transmit_bytes_total{pod!=""}[5m]))') or [])}
    rows_nt = []
    all_k = set(rx_m.keys()) | set(tx_m.keys())
    tot_kib = 0.0
    for ns_k, pod_k in all_k:
        if not pod_k:
            continue
        rx = max(0.0, rx_m.get((ns_k, pod_k), 0.0))
        tx = max(0.0, tx_m.get((ns_k, pod_k), 0.0))
        comb = rx + tx
        tot_kib += comb
        rows_nt.append({"namespace": ns_k, "pod": pod_k, "rxKiBs": round(rx, 1), "txKiBs": round(tx, 1), "totalKiBs": round(comb, 1)})
    for r in rows_nt:
        r["sharePct"] = round(100.0 * r["totalKiBs"] / tot_kib, 1) if tot_kib > 0 else 0.0
    rows_nt.sort(key=lambda x: (-x["totalKiBs"], x["namespace"], x["pod"]))
    return {
        "summary": {
            "podsObserved": len(rows_nt),
            "totalClusterKiBs": round(tot_kib, 1),
            "totalClusterMiBs": round(tot_kib / 1024.0, 2),
            "topTalker": f"{rows_nt[0]['namespace']}/{rows_nt[0]['pod']}" if rows_nt else "",
        },
        "pods": rows_nt[:25],
    }


def _prom_routing_errors(ctx, parsed):
    err_r = ctx.query_prom_instant('sum by (service, code) (increase(traefik_service_requests_total{code=~"[45].."}[6h]))') or []
    tot_r = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) for r in (ctx.query_prom_instant("sum by (service) (increase(traefik_service_requests_total[6h]))") or [])}
    rows_e = []
    tot_4xx = 0
    tot_5xx = 0
    for r in err_r:
        m = r.get("metric") or {}
        svc = str(m.get("service") or "")
        code_s = str(m.get("code") or "")
        cnt = int(round(prom_val(r)))
        if not svc or cnt <= 0:
            continue
        if code_s.startswith("5"):
            tot_5xx += cnt
        else:
            tot_4xx += cnt
        svc_tot = tot_r.get(svc, 0.0)
        rows_e.append({
            "service": svc,
            "code": code_s,
            "count6h": cnt,
            "errorSharePct": round(100.0 * cnt / svc_tot, 2) if svc_tot > 0 else 0.0,
            "severity": "critical" if code_s.startswith("5") else "warning",
        })
    rows_e.sort(key=lambda x: (0 if x["severity"] == "critical" else 1, -x["count6h"], x["service"]))
    return {
        "window": "6h",
        "summary": {
            "bucketsCount": len(rows_e),
            "total4xx6h": tot_4xx,
            "total5xx6h": tot_5xx,
            "servicesWith5xx": len({x["service"] for x in rows_e if x["severity"] == "critical"}),
        },
        "errors": rows_e[:80],
    }


def _prom_storage_forecast(ctx, parsed):
    used_b = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): prom_val(r) / (1024.0**3) for r in (ctx.query_prom_instant("kubelet_volume_stats_used_bytes") or [])}
    cap_b = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): prom_val(r) / (1024.0**3) for r in (ctx.query_prom_instant("kubelet_volume_stats_capacity_bytes") or [])}
    slope_d = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("persistentvolumeclaim") or "")): prom_val(r) * 86400.0 / (1024.0**3) for r in (ctx.query_prom_instant("deriv(kubelet_volume_stats_used_bytes[7d])") or [])}
    rows_f = []
    for k, c_g in cap_b.items():
        if not k[1] or c_g <= 0:
            continue
        u_g = used_b.get(k, 0.0)
        g_d = slope_d.get(k, 0.0)
        if g_d != g_d:
            g_d = 0.0
        pct = round((u_g / c_g) * 100.0, 1)
        target_85 = c_g * 0.85
        days_85 = round(max(0.0, (target_85 - u_g) / g_d), 1) if (g_d > 0.005 and u_g < target_85) else (0.0 if u_g >= target_85 else None)
        st_f = "critical" if (pct >= 85.0 or (days_85 is not None and days_85 <= 14.0)) else ("watch" if (pct >= 70.0 or (days_85 is not None and days_85 <= 45.0)) else "healthy")
        rows_f.append({"namespace": k[0], "pvc": k[1], "usedGiB": round(u_g, 2), "capacityGiB": round(c_g, 2), "usedPct": pct, "growthGiBPerDay": round(g_d, 4), "daysTo85Pct": days_85, "status": st_f})
    rows_f.sort(key=lambda x: (x["daysTo85Pct"] if x["daysTo85Pct"] is not None else 99999.0, -x["usedPct"]))
    return {
        "summary": {
            "pvcsAnalyzed": len(rows_f),
            "criticalCount": sum(1 for x in rows_f if x["status"] == "critical"),
            "watchCount": sum(1 for x in rows_f if x["status"] == "watch"),
            "growingPvcs": sum(1 for x in rows_f if x["growthGiBPerDay"] > 0.01),
        },
        "pvcs": rows_f[:50],
    }


def _prom_storage_iops(ctx, parsed):
    r_iops = {str((r.get("metric") or {}).get("device") or ""): prom_val(r) for r in (ctx.query_prom_instant("rate(node_disk_reads_completed_total{device=~'nvme.*|sd.*|vd.*'}[5m])") or [])}
    w_iops = {str((r.get("metric") or {}).get("device") or ""): prom_val(r) for r in (ctx.query_prom_instant("rate(node_disk_writes_completed_total{device=~'nvme.*|sd.*|vd.*'}[5m])") or [])}
    r_lat = {str((r.get("metric") or {}).get("device") or ""): prom_val(r) * 1000.0 for r in (ctx.query_prom_instant("rate(node_disk_read_time_seconds_total{device=~'nvme.*|sd.*|vd.*'}[5m]) / clamp_min(rate(node_disk_reads_completed_total{device=~'nvme.*|sd.*|vd.*'}[5m]), 0.001)") or [])}
    w_lat = {str((r.get("metric") or {}).get("device") or ""): prom_val(r) * 1000.0 for r in (ctx.query_prom_instant("rate(node_disk_write_time_seconds_total{device=~'nvme.*|sd.*|vd.*'}[5m]) / clamp_min(rate(node_disk_writes_completed_total{device=~'nvme.*|sd.*|vd.*'}[5m]), 0.001)") or [])}
    util = {str((r.get("metric") or {}).get("device") or ""): prom_val(r) * 100.0 for r in (ctx.query_prom_instant("rate(node_disk_io_time_seconds_total{device=~'nvme.*|sd.*|vd.*'}[5m])") or [])}
    devs = []
    for d in sorted(set(r_iops.keys()) | set(w_iops.keys())):
        if not d or "p" in d.split("n", 1)[-1]:
            continue
        ri = round(r_iops.get(d, 0.0), 1)
        wi = round(w_iops.get(d, 0.0), 1)
        rl = round(r_lat.get(d, 0.0), 2) if r_iops.get(d, 0.0) > 0.1 else 0.0
        wl_v = round(w_lat.get(d, 0.0), 2) if w_iops.get(d, 0.0) > 0.1 else 0.0
        ut = round(min(100.0, util.get(d, 0.0)), 1)
        st_d = "critical" if (ut >= 85.0 or wl_v >= 25.0) else ("watch" if (ut >= 60.0 or wl_v >= 10.0) else "healthy")
        devs.append({"device": d, "readIops": ri, "writeIops": wi, "readLatencyMs": rl, "writeLatencyMs": wl_v, "ioUtilPct": ut, "status": st_d})
    return {
        "summary": {
            "devicesCount": len(devs),
            "totalIops": round(sum(x["readIops"] + x["writeIops"] for x in devs), 1),
            "maxIoUtilPct": max((x["ioUtilPct"] for x in devs), default=0.0),
            "maxWriteLatencyMs": max((x["writeLatencyMs"] for x in devs), default=0.0),
        },
        "devices": devs,
    }


def _prom_storage_ephemeral(ctx, parsed):
    metric_mode = "fs-usage"
    rows_e = ctx.query_prom_instant("topk(25, sum by (namespace, pod) (container_fs_usage_bytes{pod!='',container!=''}))") or []
    if not rows_e:
        metric_mode = "cumulative-writes"
        rows_e = ctx.query_prom_instant("topk(25, sum by (namespace, pod) (container_fs_writes_bytes_total{pod!=''}))") or []
    pods_e = []
    tot_mib = 0.0
    for r in rows_e:
        m = r.get("metric") or {}
        ns_e = str(m.get("namespace") or "")
        pod_e = str(m.get("pod") or "")
        if not pod_e:
            continue
        mib = round(prom_val(r) / (1024.0 * 1024.0), 1)
        tot_mib += mib
        st_e = "info" if metric_mode == "cumulative-writes" else ("critical" if mib >= 5120.0 else ("watch" if mib >= 1024.0 else "ok"))
        pods_e.append({"namespace": ns_e, "pod": pod_e, "usedMiB": mib, "status": st_e})
    pods_e.sort(key=lambda x: -x["usedMiB"])
    return {
        "metricMode": metric_mode,
        "summary": {
            "podsObserved": len(pods_e),
            "totalTopEphemeralMiB": round(tot_mib, 1),
            "over1GiB": sum(1 for x in pods_e if x["usedMiB"] >= 1024.0),
            "over5GiB": sum(1 for x in pods_e if x["usedMiB"] >= 5120.0),
            "topPodMiB": pods_e[0]["usedMiB"] if pods_e else 0.0,
        },
        "pods": pods_e[:20],
    }


def _prom_workloads_efficiency(ctx, parsed):
    def _nsm(expr):
        return {
            str((r.get("metric") or {}).get("namespace") or ""): prom_val(r)
            for r in (ctx.query_prom_instant(expr) or [])
            if (r.get("metric") or {}).get("namespace")
        }

    act_cpu = _nsm('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))')
    req_cpu = _nsm('sum by (namespace) (kube_pod_container_resource_requests{resource="cpu"})')
    act_mem = _nsm('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1073741824')
    req_mem = _nsm('sum by (namespace) (kube_pod_container_resource_requests{resource="memory"}) / 1073741824')
    all_ns = sorted(set(act_cpu) | set(req_cpu) | set(act_mem) | set(req_mem))
    rows_e = []
    tot_ac = tot_rc = tot_am = tot_rm = 0.0
    for n in all_ns:
        ac, rc = round(act_cpu.get(n, 0.0), 3), round(req_cpu.get(n, 0.0), 3)
        am, rm = round(act_mem.get(n, 0.0), 2), round(req_mem.get(n, 0.0), 2)
        tot_ac += ac
        tot_rc += rc
        tot_am += am
        tot_rm += rm
        rows_e.append({
            "namespace": n,
            "actualCpuCores": ac,
            "requestedCpuCores": rc,
            "slackCpuCores": round(max(0.0, rc - ac), 3),
            "cpuEfficiencyPct": round((ac / rc) * 100.0, 1) if rc > 0 else None,
            "actualMemGiB": am,
            "requestedMemGiB": rm,
            "slackMemGiB": round(max(0.0, rm - am), 2),
            "memEfficiencyPct": round((am / rm) * 100.0, 1) if rm > 0 else None,
        })
    rows_e.sort(key=lambda x: (-x["slackMemGiB"], -x["slackCpuCores"], x["namespace"]))
    return {
        "summary": {
            "namespacesCount": len(rows_e),
            "clusterCpuEfficiencyPct": round((tot_ac / tot_rc) * 100.0, 1) if tot_rc > 0 else None,
            "clusterMemEfficiencyPct": round((tot_am / tot_rm) * 100.0, 1) if tot_rm > 0 else None,
            "totalSlackCpuCores": round(max(0.0, tot_rc - tot_ac), 2),
            "totalSlackMemGiB": round(max(0.0, tot_rm - tot_am), 2),
        },
        "namespaces": rows_e,
    }


def _prom_workloads_throttling(ctx, parsed):
    def _qmap(expr):
        out = {}
        for r in (ctx.query_prom_instant(expr) or []):
            m = r.get("metric") or {}
            k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
            if k[0] and k[1] and k[2] and k[2] != "POD":
                out[k] = prom_val(r)
        return out

    thr_pct = _qmap('sum by (namespace, pod, container) (rate(container_cpu_cfs_throttled_periods_total{container!="",container!="POD"}[5m])) / clamp_min(sum by (namespace, pod, container) (rate(container_cpu_cfs_periods_total{container!="",container!="POD"}[5m])), 1e-9) * 100')
    thr_sec = _qmap('sum by (namespace, pod, container) (rate(container_cpu_cfs_throttled_seconds_total{container!="",container!="POD"}[5m])) * 60')
    mem_mib = _qmap('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1048576')
    mem_lim = _qmap('sum by (namespace, pod, container) (kube_pod_container_resource_limits{resource="memory",container!=""}) / 1048576')
    items_t = []
    over10 = over25 = mem75 = mem85 = 0
    max_thr = max_mem = 0.0
    for ns_k, pod_k, ctr_k in set(thr_pct) | set(mem_mib):
        if ns_k not in live_k8s_ops.READABLE_NAMESPACES:
            continue
        tp = round(max(0.0, min(100.0, thr_pct.get((ns_k, pod_k, ctr_k), 0.0))), 1)
        ts = round(max(0.0, thr_sec.get((ns_k, pod_k, ctr_k), 0.0)), 2)
        mm = round(mem_mib.get((ns_k, pod_k, ctr_k), 0.0), 1)
        ml = round(mem_lim.get((ns_k, pod_k, ctr_k), 0.0), 1)
        mp = round((mm / ml) * 100.0, 1) if ml > 0 else None
        if tp >= 10.0:
            over10 += 1
        if tp >= 25.0:
            over25 += 1
        if mp is not None and mp >= 75.0:
            mem75 += 1
        if mp is not None and mp >= 85.0:
            mem85 += 1
        if tp > max_thr:
            max_thr = tp
        if mp is not None and mp > max_mem:
            max_mem = mp
        sev = "critical" if (tp >= 25.0 or (mp is not None and mp >= 85.0)) else ("warning" if (tp >= 10.0 or (mp is not None and mp >= 75.0)) else "ok")
        items_t.append({
            "namespace": ns_k,
            "pod": pod_k,
            "container": ctr_k,
            "cpuThrottlePct": tp,
            "throttledSecPerMin": ts,
            "memoryMiB": mm,
            "memoryLimitMiB": ml if ml > 0 else None,
            "memoryPressurePct": mp,
            "severity": sev,
        })
    items_t.sort(key=lambda x: (0 if x["severity"] == "critical" else (1 if x["severity"] == "warning" else 2), -(x["cpuThrottlePct"] + (x["memoryPressurePct"] or 0.0) * 0.5)))
    return {
        "summary": {
            "containersObserved": len(items_t),
            "throttledOver10Pct": over10,
            "throttledOver25Pct": over25,
            "memPressureOver75Pct": mem75,
            "memPressureOver85Pct": mem85,
            "maxThrottlePct": round(max_thr, 1),
            "maxMemPressurePct": round(max_mem, 1),
        },
        "items": items_t[:40],
    }


def _prom_storage_longhorn_replica_health_ratio(ctx, parsed):
    def _lm(expr):
        return {
            str((r.get("metric") or {}).get("exported_node") or (r.get("metric") or {}).get("node") or "node"): round(prom_val(r) / (1024.0 ** 3), 2)
            for r in (ctx.query_prom_instant(expr) or [])
        }

    cap_m = _lm("longhorn_node_storage_capacity_bytes")
    use_m = _lm("longhorn_node_storage_usage_bytes")
    res_m = _lm("longhorn_node_storage_reservation_bytes")
    rows_lh = []
    tot_cap = tot_use = tot_res = 0.0
    for nd in sorted(set(cap_m) | set(use_m) | set(res_m)):
        c_g, u_g, r_g = cap_m.get(nd, 0.0), use_m.get(nd, 0.0), res_m.get(nd, 0.0)
        tot_cap += c_g
        tot_use += u_g
        tot_res += r_g
        pct = round((u_g / c_g) * 100.0, 1) if c_g else 0.0
        rows_lh.append({"node": nd, "capacityGiB": c_g, "usedGiB": u_g, "reservedGiB": r_g, "freeGiB": round(max(0.0, c_g - u_g), 2), "usedPct": pct})
    tot_pct = round((tot_use / tot_cap) * 100.0, 1) if tot_cap else 0.0
    return {
        "summary": {
            "storageNodes": len(rows_lh),
            "totalCapacityGiB": round(tot_cap, 2),
            "totalUsedGiB": round(tot_use, 2),
            "totalReservedGiB": round(tot_res, 2),
            "poolUsedPct": tot_pct,
            "healthy": tot_pct < 85.0,
        },
        "nodes": rows_lh,
    }


def _prom_storage_pvc_utilization(ctx, parsed):
    def _pmap(expr: str) -> dict[tuple[str, str], float]:
        out_p: dict[tuple[str, str], float] = {}
        for r in (ctx.query_prom_instant(expr) or []):
            m = r.get("metric") or {}
            k = (str(m.get("namespace") or ""), str(m.get("persistentvolumeclaim") or ""))
            if k[0] and k[1]:
                out_p[k] = prom_val(r)
        return out_p

    used_b = _pmap("max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_used_bytes)")
    cap_b = _pmap("max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_capacity_bytes)")
    ino_u = _pmap("max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_inodes_used)")
    ino_t = _pmap("max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_inodes)")
    rows_pu = []
    over75 = over85 = 0
    for k in sorted(set(used_b) | set(cap_b)):
        u_gib = round(used_b.get(k, 0.0) / (1024.0 ** 3), 2)
        c_gib = round(cap_b.get(k, 0.0) / (1024.0 ** 3), 2)
        u_pct = round((used_b.get(k, 0.0) / cap_b[k]) * 100.0, 1) if cap_b.get(k, 0.0) > 0 else 0.0
        i_pct = round((ino_u.get(k, 0.0) / ino_t[k]) * 100.0, 2) if ino_t.get(k, 0.0) > 0 else 0.0
        if u_pct >= 75.0:
            over75 += 1
        if u_pct >= 85.0:
            over85 += 1
        rows_pu.append({"namespace": k[0], "pvc": k[1], "usedGiB": u_gib, "capacityGiB": c_gib, "usedPct": u_pct, "inodesUsedPct": i_pct})
    rows_pu.sort(key=lambda x: (-x["usedPct"], -x["usedGiB"]))
    return {
        "summary": {
            "pvcsMonitored": len(rows_pu),
            "peakUsedPct": rows_pu[0]["usedPct"] if rows_pu else 0.0,
            "over75PctCount": over75,
            "over85PctCount": over85,
            "totalUsedGiB": round(sum(x["usedGiB"] for x in rows_pu), 2),
            "totalCapacityGiB": round(sum(x["capacityGiB"] for x in rows_pu), 2),
        },
        "pvcs": rows_pu[:60],
    }


def _prom_backups_platform(ctx, parsed):
    unit_ts = ctx.query_prom_instant("swirl_cloud_systemd_unit_last_success_timestamp_seconds") or []
    unit_ok = {
        (r.get("metric") or {}).get("unit", ""): int(prom_val(r))
        for r in (ctx.query_prom_instant("swirl_cloud_systemd_unit_last_run_success") or [])
    }
    units = []
    for r in unit_ts:
        m = r.get("metric") or {}
        uname = m.get("unit", "")
        ts_val = prom_val(r)
        units.append({
            "unit": uname,
            "node": m.get("node", ""),
            "lastSuccessIso": datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_val > 0 else "",
            "lastRunSuccess": bool(unit_ok.get(uname, 1)),
        })
    units.sort(key=lambda x: x["unit"])
    rc_ts = ctx.query_prom_instant("swirl_cloud_restore_check_last_success_timestamp_seconds") or []
    rc_dur = {
        ((r.get("metric") or {}).get("kind", ""), (r.get("metric") or {}).get("database", "")): prom_val(r)
        for r in (ctx.query_prom_instant("swirl_cloud_restore_check_duration_seconds") or [])
    }
    restore_checks = []
    for r in rc_ts:
        m = r.get("metric") or {}
        kind, db, ts_val = m.get("kind", ""), m.get("database", ""), prom_val(r)
        restore_checks.append({
            "kind": kind,
            "database": db,
            "lastSuccessIso": datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_val > 0 else "",
            "durationSeconds": rc_dur.get((kind, db), 0),
        })
    _one_val = ctx.prom_scalar
    return {
        "systemdUnits": units,
        "restoreChecks": restore_checks,
        "hostPosture": {
            "lynisHardeningIndex": _one_val("swirl_cloud_lynis_hardening_index"),
            "smartHealthy": _one_val("swirl_cloud_smart_healthy"),
            "securityUpdatesPending": _one_val("swirl_cloud_security_updates_pending"),
            "auditSealLastSuccess": _one_val("swirl_cloud_audit_seal_last_success_timestamp_seconds"),
            "evidencePackLastSuccess": _one_val("swirl_cloud_evidence_pack_last_success_timestamp_seconds"),
            "mailRelayUp": _one_val("swirl_cloud_mail_relay_up"),
            "mailRelayDeferredQueue": _one_val('swirl_cloud_mail_relay_queue_messages{queue="deferred"}'),
            "mailRelayConfiguredSenders": _one_val("swirl_cloud_mail_relay_configured_senders"),
        },
    }


def _prom_routing_slow_endpoints(ctx, parsed):
    win = (parse_qs(parsed.query).get("window") or ["1h"])[0].strip()
    if win not in ("1h", "6h", "24h"):
        win = "1h"
    p50 = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) * 1000.0 for r in (ctx.query_prom_instant(f"histogram_quantile(0.50, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[{win}])))") or [])}
    p95 = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) * 1000.0 for r in (ctx.query_prom_instant(f"histogram_quantile(0.95, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[{win}])))") or [])}
    p99 = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) * 1000.0 for r in (ctx.query_prom_instant(f"histogram_quantile(0.99, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[{win}])))") or [])}
    err5 = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) for r in (ctx.query_prom_instant(f'sum by (service) (increase(traefik_service_requests_total{{code=~"5.."}}[{win}]))') or [])}
    err4 = {str((r.get("metric") or {}).get("service") or ""): prom_val(r) for r in (ctx.query_prom_instant(f'sum by (service) (increase(traefik_service_requests_total{{code=~"4.."}}[{win}]))') or [])}
    slow = []
    for svc_k in sorted(set(p95.keys()) | set(p99.keys())):
        if not svc_k:
            continue
        v95 = p95.get(svc_k)
        if v95 is None or v95 != v95:
            continue
        v50, v99 = p50.get(svc_k), p99.get(svc_k)
        slow.append({
            "service": svc_k,
            "p50Ms": round(v50, 1) if (v50 is not None and v50 == v50) else None,
            "p95Ms": round(v95, 1),
            "p99Ms": round(v99, 1) if (v99 is not None and v99 == v99) else None,
            "errors5xx": int(round(err5.get(svc_k, 0.0))),
            "errors4xx": int(round(err4.get(svc_k, 0.0))),
        })
    slow.sort(key=lambda x: -x["p95Ms"])
    hot = sorted([x for x in slow if x["errors5xx"] > 0 or x["errors4xx"] >= 5], key=lambda x: (-x["errors5xx"], -x["errors4xx"]))
    return {
        "window": win,
        "summary": {
            "servicesObserved": len(slow),
            "slowOver500Ms": sum(1 for x in slow if x["p95Ms"] >= 500.0),
            "total5xx": sum(x["errors5xx"] for x in slow),
            "total4xx": sum(x["errors4xx"] for x in slow),
        },
        "slowest": slow[:15],
        "errorHotspots": hot[:15],
    }


def _parse_traefik_service_name(raw_svc):
    clean = str(raw_svc or "").split("@", 1)[0]
    parts_s = clean.split("-")
    ns_found, rest = "", clean
    for n in sorted(live_k8s_ops.READABLE_NAMESPACES, key=len, reverse=True):
        if clean.startswith(f"{n}-"):
            ns_found, rest = n, clean[len(n) + 1:]
            break
    port_s = ""
    if "-" in rest and rest.rsplit("-", 1)[1].isdigit():
        rest, port_s = rest.rsplit("-", 1)
    return ns_found or (parts_s[0] if parts_s else ""), rest, port_s


def _accumulate_traefik_traffic(ctx, win):
    svc_map = {}

    def _rec(raw_svc):
        r = svc_map.get(raw_svc)
        if r is None:
            ns_s, nm_s, pt_s = _parse_traefik_service_name(raw_svc)
            r = {
                "traefikService": raw_svc, "namespace": ns_s, "serviceName": nm_s, "port": pt_s,
                "rps5m": 0.0, "requestsWindow": 0, "count2xx": 0, "count3xx": 0, "count4xx": 0,
                "count5xx": 0, "error5xxPct": 0.0, "p95LatencyMs": None,
            }
            svc_map[raw_svc] = r
        return r

    for row in (ctx.query_prom_instant("sum by (service) (rate(traefik_service_requests_total[5m]))") or []):
        s = str((row.get("metric") or {}).get("service") or "")
        if s:
            _rec(s)["rps5m"] = round(prom_val(row), 3)
    for row in (ctx.query_prom_instant(f"sum by (service, code) (increase(traefik_service_requests_total[{win}]))") or []):
        m = row.get("metric") or {}
        s, code_s = str(m.get("service") or ""), str(m.get("code") or "")
        cnt = int(round(prom_val(row)))
        if not s or cnt <= 0:
            continue
        rec = _rec(s)
        rec["requestsWindow"] += cnt
        if code_s.startswith("2"):
            rec["count2xx"] += cnt
        elif code_s.startswith("3"):
            rec["count3xx"] += cnt
        elif code_s.startswith("4"):
            rec["count4xx"] += cnt
        elif code_s.startswith("5"):
            rec["count5xx"] += cnt
    for row in (ctx.query_prom_instant("histogram_quantile(0.95, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[5m]))) * 1000") or []):
        s = str((row.get("metric") or {}).get("service") or "")
        if s:
            _rec(s)["p95LatencyMs"] = round(prom_val(row), 1)
    return svc_map


def _prom_routing_traffic(ctx, parsed):
    win = (parse_qs(parsed.query).get("window", ["1h"])[0] or "1h").strip().lower()
    if win not in ("1h", "6h", "24h"):
        win = "1h"
    svc_map = _accumulate_traefik_traffic(ctx, win)
    services_out = []
    for rec in svc_map.values():
        tot = rec["requestsWindow"]
        rec["error5xxPct"] = round((rec["count5xx"] / tot) * 100.0, 2) if tot > 0 else 0.0
        if tot > 0 or rec["rps5m"] > 0:
            services_out.append(rec)
    services_out.sort(key=lambda x: (-x["count5xx"], -x["requestsWindow"], -x["rps5m"], x["traefikService"]))
    tot_req = sum(x["requestsWindow"] for x in services_out)
    tot_5xx = sum(x["count5xx"] for x in services_out)
    return {
        "window": win,
        "summary": {
            "servicesObserved": len(services_out),
            "totalRps5m": round(sum(x["rps5m"] for x in services_out), 2),
            "totalRequestsWindow": tot_req,
            "total4xx": sum(x["count4xx"] for x in services_out),
            "total5xx": tot_5xx,
            "error5xxPct": round((tot_5xx / tot_req) * 100.0, 2) if tot_req > 0 else 0.0,
        },
        "services": services_out[:50],
    }


def _prom_certificates(ctx, parsed):
    now_ts = time.time()

    def _cert_status(days_rem):
        if days_rem is None:
            return "unknown"
        if days_rem <= 0:
            return "expired"
        if days_rem <= 14:
            return "critical"
        if days_rem <= 30:
            return "warning"
        return "ok"

    def _iso(ts_v):
        return datetime.fromtimestamp(ts_v, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_v > 0 else ""

    ssl_rows = ctx.query_prom_instant("probe_ssl_earliest_cert_expiry") or []
    tls_map = {str((r.get("metric") or {}).get("instance") or ""): str((r.get("metric") or {}).get("version") or "") for r in (ctx.query_prom_instant("probe_tls_version_info") or [])}
    https_list = []
    for r in ssl_rows:
        m = r.get("metric") or {}
        inst, exp_ts = str(m.get("instance") or ""), prom_val(r)
        if not inst or exp_ts <= 0:
            continue
        days = round((exp_ts - now_ts) / 86400.0, 1)
        https_list.append({"url": inst, "job": str(m.get("job") or ""), "namespace": str(m.get("namespace") or ""), "tlsVersion": tls_map.get(inst, ""), "expiresAt": _iso(exp_ts), "daysRemaining": days, "status": _cert_status(days)})
    https_list.sort(key=lambda x: (x["daysRemaining"], x["url"]))

    seen_tr, tr_list = set(), []
    for r in (ctx.query_prom_instant("traefik_tls_certs_not_after") or []):
        m = r.get("metric") or {}
        exp_ts, cn, sans, serial = prom_val(r), str(m.get("cn") or ""), str(m.get("sans") or ""), str(m.get("serial") or "")
        key = (cn, sans, serial)
        if exp_ts <= 0 or key in seen_tr:
            continue
        seen_tr.add(key)
        days = round((exp_ts - now_ts) / 86400.0, 1)
        tr_list.append({"cn": cn, "sans": sans, "node": str(m.get("node") or ""), "expiresAt": _iso(exp_ts), "daysRemaining": days, "status": _cert_status(days)})
    tr_list.sort(key=lambda x: (x["daysRemaining"], x["sans"]))

    k3s_list = []
    for r in (ctx.query_prom_instant("swirl_cloud_k3s_certificate_expiry_timestamp_seconds") or []):
        m = r.get("metric") or {}
        exp_ts, fname = prom_val(r), str(m.get("file") or "")
        if not fname or exp_ts <= 0:
            continue
        days = round((exp_ts - now_ts) / 86400.0, 1)
        k3s_list.append({"node": str(m.get("node") or ""), "scope": str(m.get("scope") or ""), "file": fname, "isCa": str(m.get("ca") or "").lower() == "true", "expiresAt": _iso(exp_ts), "daysRemaining": days, "status": _cert_status(days)})
    k3s_list.sort(key=lambda x: (x["daysRemaining"], x["scope"], x["file"]))

    all_certs = https_list + tr_list + k3s_list
    return {
        "summary": {
            "httpsTotal": len(https_list),
            "tls13Count": sum(1 for c in https_list if c["tlsVersion"] == "TLS 1.3"),
            "traefikTotal": len(tr_list),
            "k3sTotal": len(k3s_list),
            "minHttpsDays": https_list[0]["daysRemaining"] if https_list else None,
            "minTraefikDays": tr_list[0]["daysRemaining"] if tr_list else None,
            "minK3sDays": k3s_list[0]["daysRemaining"] if k3s_list else None,
            "expiringSoonCount": sum(1 for c in all_certs if c["status"] in ("warning", "critical")),
            "expiredCount": sum(1 for c in all_certs if c["status"] == "expired"),
        },
        "httpsEndpoints": https_list,
        "traefikCerts": tr_list,
        "k3sCerts": k3s_list,
    }


def _prom_routing_edge_latency(ctx, parsed):
    def _q_ms(expr):
        r = ctx.query_prom_instant(expr) or []
        return round(prom_val(r[0]) * 1000.0, 2) if r else None

    p50 = _q_ms("histogram_quantile(0.50, sum(rate(traefik_service_request_duration_seconds_bucket[5m])) by (le))") or _q_ms("histogram_quantile(0.50, sum(rate(traefik_entrypoint_request_duration_seconds_bucket[5m])) by (le))")
    p95 = _q_ms("histogram_quantile(0.95, sum(rate(traefik_service_request_duration_seconds_bucket[5m])) by (le))") or _q_ms("histogram_quantile(0.95, sum(rate(traefik_entrypoint_request_duration_seconds_bucket[5m])) by (le))")
    p99 = _q_ms("histogram_quantile(0.99, sum(rate(traefik_service_request_duration_seconds_bucket[5m])) by (le))") or _q_ms("histogram_quantile(0.99, sum(rate(traefik_entrypoint_request_duration_seconds_bucket[5m])) by (le))")
    svcs_out = [
        {"service": str((it.get("metric") or {}).get("service") or "unknown"), "p95Ms": round(prom_val(it) * 1000.0, 2)}
        for it in (ctx.query_prom_instant("topk(10, histogram_quantile(0.95, sum by (service, le) (rate(traefik_service_request_duration_seconds_bucket[5m]))))") or [])
    ]
    svcs_out.sort(key=lambda x: -x["p95Ms"])
    return {
        "summary": {"p50Ms": p50, "p95Ms": p95, "p99Ms": p99, "servicesProfiled": len(svcs_out)},
        "services": svcs_out,
    }


_PROM_GET_ROUTES = {
    "/v1/live/workloads/efficiency": (_prom_workloads_efficiency, {"summary": {}, "namespaces": []}),
    "/v1/live/workloads/throttling": (_prom_workloads_throttling, {"summary": {}, "items": []}),
    "/v1/live/storage/longhorn-replica-health-ratio": (_prom_storage_longhorn_replica_health_ratio, {"summary": {}, "nodes": []}),
    "/v1/live/storage/pvc-utilization": (_prom_storage_pvc_utilization, {"summary": {}, "pvcs": []}),
    "/v1/live/backups/platform": (_prom_backups_platform, {"systemdUnits": [], "restoreChecks": []}),
    "/v1/live/routing/slow-endpoints": (_prom_routing_slow_endpoints, {"window": "1h", "slowest": [], "errorHotspots": []}),
    "/v1/live/routing/traffic": (_prom_routing_traffic, {"window": "1h", "summary": {}, "services": []}),
    "/v1/live/certificates": (_prom_certificates, {"summary": {}, "httpsEndpoints": [], "traefikCerts": [], "k3sCerts": []}),
    "/v1/live/routing/edge-latency": (_prom_routing_edge_latency, {"summary": {}, "services": []}),
    "/v1/live/network/drops": (_prom_network_drops, {"summary": {}, "pods": []}),
    "/v1/live/network/telemetry": (_prom_network_telemetry, {"summary": {}, "interfaces": [], "namespaces": []}),
    "/v1/live/routing/sli": (_prom_routing_sli, {"summary": {}, "services": []}),
    "/v1/live/datastores": (_prom_datastores, {"services": [], "postgres": {}, "kafka": {}, "longhorn": {}}),
    "/v1/live/datastores/saturation": (_prom_datastores_saturation, {"overallStatus": 'unknown', "signals": []}),
    "/v1/live/workloads/hotspots": (_prom_workloads_hotspots, {"topMemory": [], "topCpu": []}),
    "/v1/live/workloads/memory-leaks": (_prom_workloads_memory_leaks, {"summary": {}, "suspects": []}),
    "/v1/live/workloads/crash-rate": (_prom_workloads_crash_rate, {"summary": {}, "containers": []}),
    "/v1/live/workloads/cpu-limits": (_prom_workloads_cpu_limits, {"summary": {}, "containers": []}),
    "/v1/live/workloads/headroom": (_prom_workloads_headroom, {"summary": {}, "containers": []}),
    "/v1/live/storage/longhorn-volume-actual-vs-provisioned": (_prom_storage_longhorn_volume_actual_vs_provisioned, {"summary": {}, "volumes": []}),
    "/v1/live/storage/longhorn-volume-robustness-matrix": (_prom_storage_longhorn_volume_robustness_matrix, {"summary": {}, "volumes": []}),
    "/v1/live/storage/longhorn-volume-size-and-actual": (_prom_storage_longhorn_volume_size_and_actual, {"summary": {}, "volumes": []}),
    "/v1/live/storage/pvc-inode-utilization-top": (_prom_storage_pvc_inode_utilization_top, {"summary": {}, "pvcs": []}),
    "/v1/live/storage/pvc-capacity-utilization-top": (_prom_storage_pvc_capacity_utilization_top, {"summary": {}, "pvcs": []}),
    "/v1/live/routing/status-mix": (_prom_routing_status_mix, {"summary": {}}),
    "/v1/live/routing/entrypoints": (_prom_routing_entrypoints, {"summary": {}, "entrypoints": []}),
    "/v1/live/network/pod-errors": (_prom_network_pod_errors, {"summary": {}, "pods": []}),
    "/v1/live/workloads/oom-radar": (_prom_workloads_oom_radar, {"summary": {}, "containers": []}),
    "/v1/live/network/coredns-health": (_prom_network_coredns_health, {"summary": {}, "rcodes": {}}),
    "/v1/live/workloads/restart-velocity": (_prom_workloads_restart_velocity, {"summary": {}, "containers": []}),
    "/v1/live/routing/rate-limits": (_prom_routing_rate_limits, {"summary": {}, "services": []}),
    "/v1/live/network/top-talkers": (_prom_network_top_talkers, {"summary": {}, "pods": []}),
    "/v1/live/routing/errors": (_prom_routing_errors, {"summary": {}, "errors": []}),
    "/v1/live/storage/forecast": (_prom_storage_forecast, {"summary": {}, "pvcs": []}),
    "/v1/live/storage/iops": (_prom_storage_iops, {"summary": {}, "devices": []}),
    "/v1/live/storage/ephemeral": (_prom_storage_ephemeral, {"summary": {}, "pods": []}),
}
