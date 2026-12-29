#!/usr/bin/env python3
"""Live FinOps, metering, chargeback, rightsizing, and resource-efficiency endpoints (/v1/live/finops/*, /v1/live/metering)."""

from __future__ import annotations
from datetime import datetime, timezone
from urllib.parse import parse_qs
from cloud_validation import utc_now_iso
import hashlib
import json
import math
import cloud_billing
import cloud_rate_card
import live_k8s_ops
from cloud_api.common import (
    prom_val,
    _strict_int,
)


def dispatch_live_finops(ctx, self, method, parsed, parts, principal) -> bool:
    if len(parts) < 3 or parts[2] not in ("finops", "metering"):
        return False
    if ctx.dispatch_prom_get(_PROM_GET_ROUTES, self, method, parsed):
        return True
    plane = ctx.plane
    k8s_client = ctx.k8s_client
    prom_base = ctx.prom_base
    _query_prom_instant = ctx.query_prom_instant
    actor = principal["actor"]
    role = principal["role"]
    _require_live_admin = ctx.make_require_live_admin(principal)
    _check_any_active_freeze = ctx.check_any_active_freeze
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
                    _slot(ns)["pods"] = int(prom_val(r))
            for r in cpu_rows:
                ns = (r.get("metric") or {}).get("namespace", "")
                if ns:
                    _slot(ns)["cpuCores"] = round(prom_val(r), 3)
            for r in mem_rows:
                ns = (r.get("metric") or {}).get("namespace", "")
                if ns:
                    _slot(ns)["memoryGiB"] = round(prom_val(r), 2)
            for r in pvc_rows:
                ns = (r.get("metric") or {}).get("namespace", "")
                if ns:
                    _slot(ns)["storageGiB"] = round(prom_val(r), 1)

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
            return ctx.prom_unavailable(self, summary={}, namespaces=[])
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
                            v = prom_val(r)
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
                "checkedAt": utc_now_iso(),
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
            return ctx.prom_unavailable(self, str(exc), summary={}, namespaces=[])
    if parsed.path == "/v1/live/finops/rightsizing" and method == "GET":
        cpu_m, mem_m = {}, {}
        if prom_base:
            try:
                for r in (_query_prom_instant('sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",pod!=""}[5m]))') or []):
                    m = r.get("metric") or {}
                    cpu_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(prom_val(r) * 1000.0, 1)
                for r in (_query_prom_instant('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",pod!=""})') or []):
                    m = r.get("metric") or {}
                    mem_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(prom_val(r) / (1024 * 1024), 1)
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
                req_cpu = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) for r in (_query_prom_instant("sum by (namespace) (kube_pod_container_resource_requests{resource='cpu'})") or [])}
                use_cpu = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) for r in (_query_prom_instant("sum by (namespace) (rate(container_cpu_usage_seconds_total{container!='',container!='POD'}[15m]))") or [])}
                req_mem = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) / (1024**3) for r in (_query_prom_instant("sum by (namespace) (kube_pod_container_resource_requests{resource='memory'})") or [])}
                use_mem = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) / (1024**3) for r in (_query_prom_instant("sum by (namespace) (container_memory_working_set_bytes{container!='',container!='POD'})") or [])}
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
        return ctx.ok(self, {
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
                    cpu_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(prom_val(r) * 1000.0, 1)
                for r in (_query_prom_instant('sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",pod!=""})') or []):
                    m = r.get("metric") or {}
                    mem_m[(str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))] = round(prom_val(r) / (1024 * 1024), 1)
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
        return ctx.ok(self, {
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
            "checkedAt": utc_now_iso(),
            "summary": {
                "bareMetalMonthlyEur": bare_eur,
                "hyperscalerMonthlyEur": hyper_tot,
                "monthlySavingsEur": monthly_sav,
                "annualSavingsEur": round(monthly_sav * 12.0, 2),
                "savingsPct": sav_pct,
            },
            "breakdown": line_items,
        })
    if parsed.path == "/v1/live/finops/namespace-limits-efficiency" and method == "GET":
        if not prom_base:
            return ctx.prom_unavailable(self, summary={}, namespaces=[])
        try:
            def _nle(expr: str) -> dict[str, float]:
                return {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) for r in (_query_prom_instant(expr) or []) if (r.get("metric") or {}).get("namespace")}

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
            return ctx.ok(self, {
                "summary": {
                    "namespacesCount": len(rows_le),
                    "peakMemLimitPct": max((x["memLimPct"] for x in rows_le), default=0.0),
                    "peakCpuLimitPct": max((x["cpuLimPct"] for x in rows_le), default=0.0),
                },
                "namespaces": rows_le,
            })
        except Exception as exc:
            return ctx.prom_unavailable(self, str(exc), summary={}, namespaces=[])
    if parsed.path == "/v1/live/finops/namespace-requests-vs-limits" and method == "GET":
        if not prom_base:
            return ctx.prom_unavailable(self, summary={}, namespaces=[])
        try:
            def _nsm(expr: str) -> dict[str, float]:
                return {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) for r in (_query_prom_instant(expr) or []) if (r.get("metric") or {}).get("namespace")}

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
            return ctx.ok(self, {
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
            return ctx.prom_unavailable(self, str(exc), summary={}, namespaces=[])
    if parsed.path == "/v1/live/finops/pod-cpu-headroom" and method == "GET":
        if not prom_base:
            return ctx.prom_unavailable(self, summary={}, containers=[])
        try:
            def _chm(expr: str) -> dict[tuple[str, str, str], float]:
                out_ch: dict[tuple[str, str, str], float] = {}
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                    if k[0] and k[1] and k[2]:
                        try:
                            out_ch[k] = prom_val(r)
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
            return ctx.ok(self, {
                "summary": {
                    "containersEvaluated": len(rows_ch),
                    "totalReclaimableCores": round(tot_slack_c, 2),
                    "topContainerSlackMilli": rows_ch[0]["slackMilli"] if rows_ch else 0,
                    "under20PctUtilCount": sum(1 for x in rows_ch if x["utilPct"] < 20.0),
                },
                "containers": rows_ch[:20],
            })
        except Exception as exc:
            return ctx.prom_unavailable(self, str(exc), summary={}, containers=[])
    if parsed.path == "/v1/live/finops/pod-memory-headroom" and method == "GET":
        if not prom_base:
            return ctx.prom_unavailable(self, summary={}, containers=[])
        try:
            def _hm(expr: str) -> dict[tuple[str, str, str], float]:
                out_h: dict[tuple[str, str, str], float] = {}
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                    if k[0] and k[1] and k[2]:
                        try:
                            out_h[k] = prom_val(r)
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
            return ctx.ok(self, {
                "summary": {
                    "containersEvaluated": len(rows_mh),
                    "totalReclaimableGiB": round(tot_slack_mib / 1024.0, 2),
                    "topContainerSlackMiB": rows_mh[0]["slackMiB"] if rows_mh else 0.0,
                    "under30PctUtilCount": sum(1 for x in rows_mh if x["utilPct"] < 30.0),
                },
                "containers": rows_mh[:20],
            })
        except Exception as exc:
            return ctx.prom_unavailable(self, str(exc), summary={}, containers=[])
    if parsed.path == "/v1/live/finops/cpu-saturation-top" and method == "GET":
        if not prom_base:
            return ctx.prom_unavailable(self, summary={}, containers=[])
        try:
            def _cpum(expr: str) -> dict[tuple[str, str, str], float]:
                out_c: dict[tuple[str, str, str], float] = {}
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                    if k[0] and k[1] and k[2]:
                        try:
                            out_c[k] = prom_val(r)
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
            return ctx.ok(self, {
                "summary": {
                    "containersSampled": len(rows_cs),
                    "peakLimitSaturationPct": peak,
                    "over80PctCount": over80,
                    "totalUsageCores": round(sum(use_c.values()), 2),
                },
                "containers": rows_cs[:20],
            })
        except Exception as exc:
            return ctx.prom_unavailable(self, str(exc), summary={}, containers=[])
    if parsed.path == "/v1/live/finops/mem-saturation-top" and method == "GET":
        if not prom_base:
            return ctx.prom_unavailable(self, summary={}, containers=[])
        try:
            def _cmap(expr: str) -> dict[tuple[str, str, str], float]:
                out_m: dict[tuple[str, str, str], float] = {}
                for r in (_query_prom_instant(expr) or []):
                    m = r.get("metric") or {}
                    k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
                    if k[0] and k[1] and k[2]:
                        try:
                            out_m[k] = prom_val(r)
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
            return ctx.ok(self, {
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
            return ctx.prom_unavailable(self, str(exc), summary={}, containers=[])
    return False


def _prom_finops_namespace_disk_io_share(ctx, parsed):
    io_r = ctx.query_prom_instant('sum by (namespace) (rate(container_fs_reads_bytes_total{container!="",image!=""}[5m]) + rate(container_fs_writes_bytes_total{container!="",image!=""}[5m])) / 1048576') or []
    rows_dio = []
    tot_io = 0.0
    for r in io_r:
        ns_d = str((r.get("metric") or {}).get("namespace") or "")
        mibs = round(prom_val(r), 3)
        if not ns_d:
            continue
        tot_io += mibs
        rows_dio.append({"namespace": ns_d, "ioMiBs": mibs})
    for x in rows_dio:
        x["sharePct"] = round((x["ioMiBs"] / tot_io) * 100.0, 2) if tot_io else 0.0
    rows_dio.sort(key=lambda x: (-x["ioMiBs"], x["namespace"]))
    return {
        "summary": {
            "namespacesActive": len(rows_dio),
            "totalDiskIoMiBs": round(tot_io, 2),
            "topNamespace": rows_dio[0]["namespace"] if rows_dio else "none",
            "topSharePct": rows_dio[0]["sharePct"] if rows_dio else 0.0,
        },
        "namespaces": rows_dio[:40],
    }


def _prom_finops_namespace_memory_usage_share(ctx, parsed):
    mem_r = ctx.query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",image!=""}) / (1024*1024*1024)') or []
    rows_nm = []
    tot_gib = 0.0
    for r in mem_r:
        ns_m = str((r.get("metric") or {}).get("namespace") or "")
        gv = round(prom_val(r), 3)
        if not ns_m or gv <= 0:
            continue
        tot_gib += gv
        rows_nm.append({"namespace": ns_m, "memoryGiB": gv})
    for x in rows_nm:
        x["sharePct"] = round((x["memoryGiB"] / tot_gib) * 100.0, 2) if tot_gib else 0.0
    rows_nm.sort(key=lambda x: (-x["memoryGiB"], x["namespace"]))
    top_ns = rows_nm[0]["namespace"] if rows_nm else "none"
    top_sh = rows_nm[0]["sharePct"] if rows_nm else 0.0
    return {
        "summary": {
            "namespacesActive": len(rows_nm),
            "totalWorkingSetGiB": round(tot_gib, 2),
            "topNamespace": top_ns,
            "topSharePct": top_sh,
        },
        "namespaces": rows_nm[:40],
    }


def _prom_finops_namespace_cpu_usage_share(ctx, parsed):
    c_r = ctx.query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or []
    rows_nc = [
        {"namespace": str((r.get("metric") or {}).get("namespace") or ""), "cpuCores": round(prom_val(r), 3)}
        for r in c_r if (r.get("metric") or {}).get("namespace")
    ]
    tot_c = sum(x["cpuCores"] for x in rows_nc)
    for x in rows_nc:
        x["sharePct"] = round((x["cpuCores"] / tot_c) * 100.0, 1) if tot_c > 0 else 0.0
    rows_nc.sort(key=lambda x: (-x["cpuCores"], x["namespace"]))
    return {
        "summary": {
            "namespacesCount": len(rows_nc),
            "totalClusterCores": round(tot_c, 2),
            "topNamespace": rows_nc[0]["namespace"] if rows_nc else "—",
        },
        "namespaces": rows_nc,
    }


def _prom_finops_pod_memory_usage_top(ctx, parsed):
    all_m = ctx.query_prom_instant('sum by (namespace, pod) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1048576') or []
    rows_mu = []
    for r in all_m:
        mt = r.get("metric") or {}
        pod_nm = str(mt.get("pod") or "")
        if not pod_nm:
            continue
        mib = round(prom_val(r), 1)
        rows_mu.append({"namespace": str(mt.get("namespace") or ""), "pod": pod_nm, "memMiB": mib})
    tot_mib = sum(x["memMiB"] for x in rows_mu)
    for x in rows_mu:
        x["sharePct"] = round((x["memMiB"] / tot_mib) * 100.0, 1) if tot_mib > 0 else 0.0
    rows_mu.sort(key=lambda x: (-x["memMiB"], x["namespace"], x["pod"]))
    return {
        "summary": {
            "podsSampled": len(rows_mu),
            "totalClusterGiB": round(tot_mib / 1024.0, 2),
            "topPodMiB": rows_mu[0]["memMiB"] if rows_mu else 0.0,
        },
        "pods": rows_mu[:20],
    }


def _prom_finops_pod_cpu_usage_top(ctx, parsed):
    all_r = ctx.query_prom_instant('sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m])) * 1000') or []
    rows_cu = []
    for r in all_r:
        mt = r.get("metric") or {}
        pod_nm = str(mt.get("pod") or "")
        if not pod_nm:
            continue
        mc = round(prom_val(r), 1)
        rows_cu.append({"namespace": str(mt.get("namespace") or ""), "pod": pod_nm, "cpuMillicores": mc})
    tot_mc = sum(x["cpuMillicores"] for x in rows_cu)
    for x in rows_cu:
        x["sharePct"] = round((x["cpuMillicores"] / tot_mc) * 100.0, 1) if tot_mc > 0 else 0.0
    rows_cu.sort(key=lambda x: (-x["cpuMillicores"], x["namespace"], x["pod"]))
    return {
        "summary": {
            "podsSampled": len(rows_cu),
            "totalClusterCores": round(tot_mc / 1000.0, 2),
            "topPodMillicores": rows_cu[0]["cpuMillicores"] if rows_cu else 0.0,
        },
        "pods": rows_cu[:20],
    }


def _prom_finops_namespace_network_bandwidth_split(ctx, parsed):
    rx_m = {str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r), 1) for r in (ctx.query_prom_instant('sum by (namespace) (rate(container_network_receive_bytes_total{pod!=""}[5m])) / 1024') or []) if (r.get("metric") or {}).get("namespace")}
    tx_m = {str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r), 1) for r in (ctx.query_prom_instant('sum by (namespace) (rate(container_network_transmit_bytes_total{pod!=""}[5m])) / 1024') or []) if (r.get("metric") or {}).get("namespace")}
    rows_nb = []
    for ns in sorted(set(rx_m) | set(tx_m)):
        rv, tv = rx_m.get(ns, 0.0), tx_m.get(ns, 0.0)
        rows_nb.append({"namespace": ns, "rxKiBps": rv, "txKiBps": tv, "totalKiBps": round(rv + tv, 1)})
    tot_bw = sum(x["totalKiBps"] for x in rows_nb)
    for x in rows_nb:
        x["sharePct"] = round((x["totalKiBps"] / tot_bw) * 100.0, 1) if tot_bw > 0 else 0.0
    rows_nb.sort(key=lambda x: (-x["totalKiBps"], x["namespace"]))
    return {
        "summary": {
            "namespacesCount": len(rows_nb),
            "totalClusterKiBps": round(tot_bw, 1),
            "topNamespace": rows_nb[0]["namespace"] if rows_nb else "—",
        },
        "namespaces": rows_nb,
    }


def _prom_finops_namespace_memory_limits_slack(ctx, parsed):
    lim_m = {str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r), 2) for r in (ctx.query_prom_instant('sum by (namespace) (kube_pod_container_resource_limits{resource="memory",container!=""}) / 1073741824') or []) if (r.get("metric") or {}).get("namespace")}
    ws_m = {str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r), 2) for r in (ctx.query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"}) / 1073741824') or []) if (r.get("metric") or {}).get("namespace")}
    rows_ms = []
    for ns in sorted(set(lim_m) | set(ws_m)):
        lv, wv = lim_m.get(ns, 0.0), ws_m.get(ns, 0.0)
        sl = round(max(0.0, lv - wv), 2)
        pct = round((wv / lv) * 100.0, 1) if lv > 0 else 0.0
        rows_ms.append({"namespace": ns, "workingSetGiB": wv, "limitGiB": lv, "headroomGiB": sl, "utilPct": pct})
    rows_ms.sort(key=lambda x: (-x["headroomGiB"], x["namespace"]))
    tot_l = round(sum(x["limitGiB"] for x in rows_ms), 2)
    tot_w = round(sum(x["workingSetGiB"] for x in rows_ms), 2)
    return {
        "summary": {
            "namespacesCount": len(rows_ms),
            "totalWorkingSetGiB": tot_w,
            "totalLimitGiB": tot_l,
            "totalHeadroomGiB": round(max(0.0, tot_l - tot_w), 2),
        },
        "namespaces": rows_ms,
    }


def _prom_finops_namespace_pvc_efficiency(ctx, parsed):
    us_m = {str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r), 2) for r in (ctx.query_prom_instant("sum by (namespace) (kubelet_volume_stats_used_bytes) / 1073741824") or []) if (r.get("metric") or {}).get("namespace")}
    ca_m = {str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r), 2) for r in (ctx.query_prom_instant("sum by (namespace) (kubelet_volume_stats_capacity_bytes) / 1073741824") or []) if (r.get("metric") or {}).get("namespace")}
    rows_pe = []
    for ns in sorted(set(ca_m) | set(us_m)):
        u_g, c_g = us_m.get(ns, 0.0), ca_m.get(ns, 0.0)
        sl_g = round(max(0.0, c_g - u_g), 2)
        pct = round((u_g / c_g) * 100.0, 1) if c_g > 0 else 0.0
        rows_pe.append({"namespace": ns, "usedGiB": u_g, "capacityGiB": c_g, "slackGiB": sl_g, "usedPct": pct})
    rows_pe.sort(key=lambda x: (-x["usedGiB"], x["namespace"]))
    tot_u = round(sum(x["usedGiB"] for x in rows_pe), 2)
    tot_c = round(sum(x["capacityGiB"] for x in rows_pe), 2)
    return {
        "summary": {
            "namespacesCount": len(rows_pe),
            "totalUsedGiB": tot_u,
            "totalCapacityGiB": tot_c,
            "fleetUsedPct": round((tot_u / tot_c) * 100.0, 1) if tot_c > 0 else 0.0,
        },
        "namespaces": rows_pe,
    }


def _prom_finops_namespace_cpu_throttling_share(ctx, parsed):
    thr_m = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) for r in (ctx.query_prom_instant('sum by (namespace) (rate(container_cpu_cfs_throttled_periods_total{container!="",container!="POD"}[5m]))') or []) if (r.get("metric") or {}).get("namespace")}
    per_m = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) for r in (ctx.query_prom_instant('sum by (namespace) (rate(container_cpu_cfs_periods_total{container!="",container!="POD"}[5m]))') or []) if (r.get("metric") or {}).get("namespace")}
    rows_ct = []
    for ns in sorted(set(per_m) | set(thr_m)):
        tv, pv = thr_m.get(ns, 0.0), per_m.get(ns, 0.0)
        pct = round((tv / pv) * 100.0, 2) if pv > 0 else 0.0
        rows_ct.append({"namespace": ns, "throttledPerSec": round(tv, 2), "periodsPerSec": round(pv, 1), "throttledPct": pct})
    rows_ct.sort(key=lambda x: (-x["throttledPct"], -x["throttledPerSec"], x["namespace"]))
    return {
        "summary": {
            "namespacesCount": len(rows_ct),
            "peakThrottledPct": max((x["throttledPct"] for x in rows_ct), default=0.0),
            "namespacesOver5Pct": sum(1 for x in rows_ct if x["throttledPct"] > 5.0),
        },
        "namespaces": rows_ct,
    }


def _prom_finops_namespace_memory_rss_vs_cache(ctx, parsed):
    rss_m = {
        str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r), 1)
        for r in (ctx.query_prom_instant('sum by (namespace) (container_memory_rss{container!="",container!="POD"}) / 1048576') or [])
        if (r.get("metric") or {}).get("namespace")
    }
    cac_m = {
        str((r.get("metric") or {}).get("namespace") or ""): round(prom_val(r), 1)
        for r in (ctx.query_prom_instant('sum by (namespace) (container_memory_cache{container!="",container!="POD"}) / 1048576') or [])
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
    return {
        "summary": {
            "namespacesCount": len(rows_rc),
            "totalRssGiB": tot_rss,
            "totalCacheGiB": tot_cac,
            "cacheSharePct": round((tot_cac / (tot_rss + tot_cac)) * 100.0, 1) if (tot_rss + tot_cac) > 0 else 0.0,
        },
        "namespaces": rows_rc,
    }


def _prom_finops_pod_disk_io_top(ctx, parsed):
    rd = {
        (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): prom_val(r) / 1024.0
        for r in (ctx.query_prom_instant('sum by (namespace, pod) (rate(container_fs_reads_bytes_total{container!="",container!="POD"}[5m]))') or [])
        if (r.get("metric") or {}).get("pod")
    }
    wr = {
        (str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): prom_val(r) / 1024.0
        for r in (ctx.query_prom_instant('sum by (namespace, pod) (rate(container_fs_writes_bytes_total{container!="",container!="POD"}[5m]))') or [])
        if (r.get("metric") or {}).get("pod")
    }
    rows_dio = []
    for key in set(rd) | set(wr):
        r_k = round(rd.get(key, 0.0), 1)
        w_k = round(wr.get(key, 0.0), 1)
        rows_dio.append({"namespace": key[0], "pod": key[1], "readKiBps": r_k, "writeKiBps": w_k, "totalKiBps": round(r_k + w_k, 1)})
    rows_dio.sort(key=lambda x: (-x["totalKiBps"], x["namespace"], x["pod"]))
    return {
        "summary": {
            "podsSampled": len(rows_dio),
            "totalClusterKiBps": round(sum(x["totalKiBps"] for x in rows_dio), 1),
            "topPodKiBps": rows_dio[0]["totalKiBps"] if rows_dio else 0.0,
        },
        "pods": rows_dio[:20],
    }


def _prom_finops_pod_network_io_top(ctx, parsed):
    rx_p = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(prom_val(r) / 1024.0, 1) for r in (ctx.query_prom_instant('sum by (namespace, pod) (rate(container_network_receive_bytes_total{pod!=""}[5m]))') or [])}
    tx_p = {(str((r.get("metric") or {}).get("namespace") or ""), str((r.get("metric") or {}).get("pod") or "")): round(prom_val(r) / 1024.0, 1) for r in (ctx.query_prom_instant('sum by (namespace, pod) (rate(container_network_transmit_bytes_total{pod!=""}[5m]))') or [])}
    rows_pn2 = []
    for k in (set(rx_p) | set(tx_p)):
        if not k[0] or not k[1]:
            continue
        rv, tv = rx_p.get(k, 0.0), tx_p.get(k, 0.0)
        rows_pn2.append({"namespace": k[0], "pod": k[1], "rxKiBps": rv, "txKiBps": tv, "totalKiBps": round(rv + tv, 1)})
    rows_pn2.sort(key=lambda x: -x["totalKiBps"])
    return {
        "summary": {
            "podsSampled": len(rows_pn2),
            "totalClusterKiBps": round(sum(x["totalKiBps"] for x in rows_pn2), 1),
            "topPodKiBps": rows_pn2[0]["totalKiBps"] if rows_pn2 else 0.0,
        },
        "pods": rows_pn2[:20],
    }


def _prom_finops_namespace_pod_density(ctx, parsed):
    pc_m = {str((r.get("metric") or {}).get("namespace") or ""): int(round(prom_val(r))) for r in (ctx.query_prom_instant('count by (namespace) (kube_pod_status_phase{phase="Running"} == 1)') or []) if (r.get("metric") or {}).get("namespace")}
    cc_m = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) * 1000.0 for r in (ctx.query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or []) if (r.get("metric") or {}).get("namespace")}
    mc_m = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) / 1048576.0 for r in (ctx.query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"})') or []) if (r.get("metric") or {}).get("namespace")}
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
    return {
        "summary": {
            "namespacesCount": len(rows_pd),
            "runningPodsTotal": tot_p,
            "fleetAvgMiBPerPod": round(sum(mc_m.values()) / max(1, tot_p), 1),
            "heaviestPodNamespace": rows_pd[0]["namespace"] if rows_pd else "",
        },
        "namespaces": rows_pd,
    }


def _prom_finops_cluster_utilization_summary(ctx, parsed):
    _qf = ctx.prom_scalar_zero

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
    return {
        "summary": {
            "cpuAllocatableCores": cpu_alloc,
            "cpuRequestedPct": cpu_req_pct,
            "cpuActualPct": cpu_use_pct,
            "memAllocatableGiB": mem_alloc,
            "memRequestedPct": mem_req_pct,
            "memActualPct": mem_use_pct,
        },
        "funnel": funnel,
    }


def _prom_finops_namespace_cost_split(ctx, parsed):
    cpu_ns = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) for r in (ctx.query_prom_instant('sum by (namespace) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))') or [])}
    mem_ns = {str((r.get("metric") or {}).get("namespace") or ""): prom_val(r) / 1073741824.0 for r in (ctx.query_prom_instant('sum by (namespace) (container_memory_working_set_bytes{container!="",container!="POD"})') or [])}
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
    return {
        "summary": {
            "namespacesCount": len(rows_nc),
            "totalCpuCores": round(tot_cpu, 2),
            "totalMemGiB": round(tot_mem, 2),
            "topNamespace": rows_nc[0]["namespace"] if rows_nc else "",
            "topNamespaceSharePct": rows_nc[0]["blendedSharePct"] if rows_nc else 0.0,
        },
        "namespaces": rows_nc,
    }


def _prom_finops_cpu_throttling_top(ctx, parsed):
    top_t = ctx.query_prom_instant('topk(20, (sum by (namespace, pod, container) (rate(container_cpu_cfs_throttled_periods_total{container!="",container!="POD"}[5m])) / clamp_min(sum by (namespace, pod, container) (rate(container_cpu_cfs_periods_total{container!="",container!="POD"}[5m])), 0.001)) * 100)') or []
    rows_t = []
    for it in top_t:
        m = it.get("metric") or {}
        pct = round(min(100.0, max(0.0, prom_val(it))), 1)
        rows_t.append({
            "namespace": str(m.get("namespace") or ""),
            "pod": str(m.get("pod") or ""),
            "container": str(m.get("container") or ""),
            "throttledPct": pct,
        })
    rows_t.sort(key=lambda x: -x["throttledPct"])
    over25 = sum(1 for x in rows_t if x["throttledPct"] >= 25.0)
    return {
        "summary": {
            "containersSampled": len(rows_t),
            "peakThrottledPct": rows_t[0]["throttledPct"] if rows_t else 0.0,
            "severeOver25PctCount": over25,
        },
        "containers": rows_t,
    }


def _prom_finops_mem_utilization(ctx, parsed):
    top_m = ctx.query_prom_instant('topk(20, sum by (namespace, pod, container) (container_memory_working_set_bytes{container!="",container!="POD"}))') or []
    req_m = {
        (str((it.get("metric") or {}).get("namespace") or ""), str((it.get("metric") or {}).get("pod") or ""), str((it.get("metric") or {}).get("container") or "")): prom_val(it)
        for it in (ctx.query_prom_instant('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="memory"})') or [])
    }
    rows_m = []
    tot_mib = 0.0
    for it in top_m:
        m = it.get("metric") or {}
        k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
        used_mib = round(prom_val(it) / (1024 * 1024), 1)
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
    return {
        "summary": {
            "containersSampled": len(rows_m),
            "top20TotalGiB": round(tot_mib / 1024.0, 2),
            "peakContainerMiB": rows_m[0]["workingSetMiB"] if rows_m else 0.0,
        },
        "containers": rows_m,
    }


def _prom_finops_cpu_utilization(ctx, parsed):
    top_u = ctx.query_prom_instant('topk(20, sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m])))') or []
    req_m = {
        (str((it.get("metric") or {}).get("namespace") or ""), str((it.get("metric") or {}).get("pod") or ""), str((it.get("metric") or {}).get("container") or "")): prom_val(it)
        for it in (ctx.query_prom_instant('sum by (namespace, pod, container) (kube_pod_container_resource_requests{resource="cpu"})') or [])
    }
    rows_u = []
    tot_c = 0.0
    for it in top_u:
        m = it.get("metric") or {}
        k = (str(m.get("namespace") or ""), str(m.get("pod") or ""), str(m.get("container") or ""))
        used = round(prom_val(it), 3)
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
    return {
        "summary": {
            "containersSampled": len(rows_u),
            "top20TotalCores": round(tot_c, 2),
            "peakContainerCores": rows_u[0]["cpuCores5m"] if rows_u else 0.0,
        },
        "containers": rows_u,
    }


_PROM_GET_ROUTES = {
    "/v1/live/finops/namespace-disk-io-share": (_prom_finops_namespace_disk_io_share, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/namespace-memory-usage-share": (_prom_finops_namespace_memory_usage_share, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/namespace-cpu-usage-share": (_prom_finops_namespace_cpu_usage_share, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/pod-memory-usage-top": (_prom_finops_pod_memory_usage_top, {"summary": {}, "pods": []}),
    "/v1/live/finops/pod-cpu-usage-top": (_prom_finops_pod_cpu_usage_top, {"summary": {}, "pods": []}),
    "/v1/live/finops/namespace-network-bandwidth-split": (_prom_finops_namespace_network_bandwidth_split, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/namespace-memory-limits-slack": (_prom_finops_namespace_memory_limits_slack, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/namespace-pvc-efficiency": (_prom_finops_namespace_pvc_efficiency, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/namespace-cpu-throttling-share": (_prom_finops_namespace_cpu_throttling_share, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/namespace-memory-rss-vs-cache": (_prom_finops_namespace_memory_rss_vs_cache, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/pod-disk-io-top": (_prom_finops_pod_disk_io_top, {"summary": {}, "pods": []}),
    "/v1/live/finops/pod-network-io-top": (_prom_finops_pod_network_io_top, {"summary": {}, "pods": []}),
    "/v1/live/finops/namespace-pod-density": (_prom_finops_namespace_pod_density, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/cluster-utilization-summary": (_prom_finops_cluster_utilization_summary, {"summary": {}, "funnel": []}),
    "/v1/live/finops/namespace-cost-split": (_prom_finops_namespace_cost_split, {"summary": {}, "namespaces": []}),
    "/v1/live/finops/cpu-throttling-top": (_prom_finops_cpu_throttling_top, {"summary": {}, "containers": []}),
    "/v1/live/finops/mem-utilization": (_prom_finops_mem_utilization, {"summary": {}, "containers": []}),
    "/v1/live/finops/cpu-utilization": (_prom_finops_cpu_utilization, {"summary": {}, "containers": []}),
}
