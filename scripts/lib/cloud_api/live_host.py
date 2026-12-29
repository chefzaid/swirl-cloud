#!/usr/bin/env python3
"""Live bare-metal host telemetry & hardware watches (/v1/live/host/*)."""

from __future__ import annotations
from datetime import datetime, timezone
import time


def dispatch_live_host(ctx, self, method, parsed, parts, principal) -> bool:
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
    if parsed.path == "/v1/live/host/security" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "score": None, "checks": []})
        try:
            def _hs_q(expr):
                r_q = _query_prom_instant(expr) or []
                if not r_q:
                    return None
                v = float(r_q[0]["value"][1])
                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

            lynis = _hs_q("swirl_cloud_lynis_hardening_index")
            smart = _hs_q("swirl_cloud_smart_healthy")
            sec_upd = _hs_q("swirl_cloud_security_updates_pending")
            aide_chg = _hs_q("sum(swirl_cloud_aide_entries)")
            mail_up = _hs_q("swirl_cloud_mail_relay_up")
            reboot_req = _hs_q("swirl_cloud_reboot_required or node_reboot_required")
            checks = [
                {"id": "lynis", "name": "Lynis CIS Host Hardening Index", "value": f"{int(round(lynis))}/100" if lynis is not None else "n/a", "status": "pass" if (lynis is None or lynis >= 75) else "warn"},
                {"id": "smart", "name": "Bare-Metal NVMe/SSD SMART Health", "value": "Healthy" if (smart is None or smart >= 1) else "ALERT", "status": "pass" if (smart is None or smart >= 1) else "fail"},
                {"id": "updates", "name": "Pending OS Security Updates", "value": str(int(round(sec_upd))) if sec_upd is not None else "0", "status": "pass" if (sec_upd is None or sec_upd == 0) else ("warn" if sec_upd <= 5 else "fail")},
                {"id": "aide", "name": "AIDE File-Integrity Changed Entries", "value": str(int(round(aide_chg))) if aide_chg is not None else "0", "status": "pass" if (aide_chg is None or aide_chg == 0) else "warn"},
                {"id": "mail", "name": "Host Postfix Alert Mail Relay", "value": "UP" if (mail_up is None or mail_up >= 1) else "DOWN", "status": "pass" if (mail_up is None or mail_up >= 1) else "warn"},
                {"id": "reboot", "name": "Pending Kernel Reboot Required", "value": "Yes" if (reboot_req is not None and reboot_req >= 1) else "No", "status": "warn" if (reboot_req is not None and reboot_req >= 1) else "pass"},
            ]
            score = 100
            for c in checks:
                if c["status"] == "fail":
                    score -= 25
                elif c["status"] == "warn":
                    score -= 10
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "score": max(0, score),
                "summary": {
                    "passed": sum(1 for c in checks if c["status"] == "pass"),
                    "warned": sum(1 for c in checks if c["status"] == "warn"),
                    "failed": sum(1 for c in checks if c["status"] == "fail"),
                    "total": len(checks),
                },
                "checks": checks,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "score": None, "checks": []})
    if parsed.path == "/v1/live/host/info" and method == "GET":
        cs_hi = k8s_client.get_cluster_summary() if k8s_client.available else {"available": False, "nodes": []}
        nodes_hi = cs_hi.get("nodes") or []
        uptime_days = load1 = load5 = load15 = cpu_cores = ram_gib = None
        uname_rel = ""
        if prom_base:
            try:
                def _hi(expr):
                    rows = _query_prom_instant(expr) or []
                    if not rows:
                        return None
                    v = float(rows[0]["value"][1])
                    return v if (v == v and v not in (float("inf"), float("-inf"))) else None

                bt = _hi("min(node_boot_time_seconds)")
                if bt is not None and bt > 0:
                    uptime_days = round((time.time() - bt) / 86400.0, 1)
                load1 = _hi("avg(node_load1)")
                load5 = _hi("avg(node_load5)")
                load15 = _hi("avg(node_load15)")
                cc = _hi('count(node_cpu_seconds_total{mode="idle"})')
                cpu_cores = int(round(cc)) if cc is not None else None
                mem_b = _hi("sum(node_memory_MemTotal_bytes)")
                ram_gib = round(mem_b / (1024 ** 3), 1) if mem_b is not None else None
                un_rows = _query_prom_instant("node_uname_info") or []
                if un_rows:
                    uname_rel = str((un_rows[0].get("metric") or {}).get("release") or "")
            except Exception:
                pass
        return self._send(200, {
            "available": bool(k8s_client.available or prom_base),
            "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host": {
                "uptimeDays": uptime_days,
                "kernelRelease": uname_rel,
                "cpuCores": cpu_cores,
                "ramTotalGiB": ram_gib,
                "load1": round(load1, 2) if load1 is not None else None,
                "load5": round(load5, 2) if load5 is not None else None,
                "load15": round(load15, 2) if load15 is not None else None,
            },
            "nodes": nodes_hi,
        })
    if parsed.path == "/v1/live/host/storage" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "filesystems": [], "nvmeDrives": [], "thermals": {}})
        try:
            fs_filter = 'fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs|proc|sysfs|devtmpfs|autofs|fuse.*"'
            sz_rows = _query_prom_instant(f"node_filesystem_size_bytes{{{fs_filter}}}") or []
            av_map = {}
            for r in (_query_prom_instant(f"node_filesystem_avail_bytes{{{fs_filter}}}") or []):
                m = r.get("metric") or {}
                av_map[(str(m.get("node") or ""), str(m.get("mountpoint") or ""))] = float(r["value"][1])
            fs_out = []
            seen_fs = set()
            for r in sz_rows:
                m = r.get("metric") or {}
                node = str(m.get("node") or "")
                mp = str(m.get("mountpoint") or "")
                if not mp or (node, mp) in seen_fs:
                    continue
                seen_fs.add((node, mp))
                sz_b = float(r["value"][1])
                if sz_b <= 0:
                    continue
                av_b = av_map.get((node, mp), 0.0)
                used_b = max(0.0, sz_b - av_b)
                pct = round((used_b / sz_b) * 100.0, 1)
                fs_out.append({
                    "node": node,
                    "device": str(m.get("device") or ""),
                    "mountpoint": mp,
                    "fstype": str(m.get("fstype") or ""),
                    "sizeGiB": round(sz_b / (1024 ** 3), 2),
                    "usedGiB": round(used_b / (1024 ** 3), 2),
                    "availGiB": round(av_b / (1024 ** 3), 2),
                    "usedPct": pct,
                })
            fs_out.sort(key=lambda x: (-x["usedPct"], x["mountpoint"]))

            wear_map = {}
            for r in (_query_prom_instant("swirl_cloud_nvme_percentage_used") or []):
                dev = str((r.get("metric") or {}).get("device") or "").replace("/dev/", "")
                if dev:
                    wear_map[dev] = int(round(float(r["value"][1])))
            rd_map = {
                str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) / (1024 * 1024), 2)
                for r in (_query_prom_instant('sum by (device) (rate(node_disk_read_bytes_total{device=~"nvme.*|md.*|sd.*"}[5m]))') or [])
            }
            wr_map = {
                str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) / (1024 * 1024), 2)
                for r in (_query_prom_instant('sum by (device) (rate(node_disk_written_bytes_total{device=~"nvme.*|md.*|sd.*"}[5m]))') or [])
            }
            nvmes = []
            for r in (_query_prom_instant("node_nvme_info") or []):
                m = r.get("metric") or {}
                dev = str(m.get("device") or "")
                wear = wear_map.get(dev)
                rd_mbs = rd_map.get(f"{dev}n1", rd_map.get(dev, 0.0))
                wr_mbs = wr_map.get(f"{dev}n1", wr_map.get(dev, 0.0))
                nvmes.append({
                    "node": str(m.get("node") or ""),
                    "device": dev,
                    "model": str(m.get("model") or ""),
                    "firmware": str(m.get("firmware_revision") or ""),
                    "serial": str(m.get("serial") or ""),
                    "state": str(m.get("state") or "live"),
                    "wearPct": wear,
                    "remainingLifePct": (100 - wear) if wear is not None else None,
                    "readMBs": rd_mbs,
                    "writeMBs": wr_mbs,
                })
            nvmes.sort(key=lambda x: x["device"])

            temps = [float(r["value"][1]) for r in (_query_prom_instant("node_hwmon_temp_celsius") or [])]
            temps = [t for t in temps if 0.0 < t < 130.0]
            thermals = {
                "sensorCount": len(temps),
                "minC": round(min(temps), 1) if temps else None,
                "avgC": round(sum(temps) / len(temps), 1) if temps else None,
                "maxC": round(max(temps), 1) if temps else None,
            }
            max_fs_pct = max((f["usedPct"] for f in fs_out), default=0.0)
            max_wear = max((n["wearPct"] for n in nvmes if n["wearPct"] is not None), default=None)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "filesystemsTotal": len(fs_out),
                    "maxFilesystemUsedPct": max_fs_pct,
                    "nvmeDrivesTotal": len(nvmes),
                    "maxNvmeWearPct": max_wear,
                    "maxTempC": thermals["maxC"],
                },
                "filesystems": fs_out,
                "nvmeDrives": nvmes,
                "thermals": thermals,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "filesystems": [], "nvmeDrives": [], "thermals": {}})
    if parsed.path == "/v1/live/host/maintenance" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "systemdUnits": [], "integrity": {}, "backups": {}, "mailRelay": {}})
        try:
            now_ts = time.time()

            def _one_f(expr):
                rows = _query_prom_instant(expr) or []
                return float(rows[0]["value"][1]) if rows else None

            def _iso_or_empty(ts_v):
                return datetime.fromtimestamp(ts_v, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if (ts_v and ts_v > 0) else ""

            def _age_h(ts_v):
                return round((now_ts - ts_v) / 3600.0, 1) if (ts_v and ts_v > 0) else None

            u_ok = _query_prom_instant("swirl_cloud_systemd_unit_last_run_success") or []
            u_run = {
                (str((r.get("metric") or {}).get("node") or ""), str((r.get("metric") or {}).get("unit") or "")): float(r["value"][1])
                for r in (_query_prom_instant("swirl_cloud_systemd_unit_last_run_timestamp_seconds") or [])
            }
            u_suc = {
                (str((r.get("metric") or {}).get("node") or ""), str((r.get("metric") or {}).get("unit") or "")): float(r["value"][1])
                for r in (_query_prom_instant("swirl_cloud_systemd_unit_last_success_timestamp_seconds") or [])
            }
            units = []
            for r in u_ok:
                m = r.get("metric") or {}
                node = str(m.get("node") or "")
                unit = str(m.get("unit") or "")
                ok = float(r["value"][1]) >= 1.0
                run_ts = u_run.get((node, unit), 0.0)
                suc_ts = u_suc.get((node, unit), 0.0)
                units.append({
                    "node": node,
                    "unit": unit,
                    "healthy": ok,
                    "lastRunAt": _iso_or_empty(run_ts),
                    "lastSuccessAt": _iso_or_empty(suc_ts),
                    "lastSuccessAgeHours": _age_h(suc_ts),
                })
            units.sort(key=lambda x: (x["healthy"], x["node"], x["unit"]))

            aide_rows = _query_prom_instant("swirl_cloud_aide_entries") or []
            aide_counts = {str((r.get("metric") or {}).get("change") or ""): int(float(r["value"][1])) for r in aide_rows}
            aide_ts = _one_f("swirl_cloud_aide_report_timestamp_seconds")

            seal_ts = _one_f("swirl_cloud_audit_seal_last_success_timestamp_seconds")
            seal_docs = _one_f("swirl_cloud_audit_seal_day_documents")
            ev_ts = _one_f("swirl_cloud_evidence_pack_last_success_timestamp_seconds")
            rc_rows = _query_prom_instant("swirl_cloud_restore_check_last_success_timestamp_seconds") or []
            rc_ts = float(rc_rows[0]["value"][1]) if rc_rows else None
            rc_db = str((rc_rows[0].get("metric") or {}).get("database") or "") if rc_rows else ""
            rc_dur = _one_f("swirl_cloud_restore_check_duration_seconds")

            mail_up = _one_f("swirl_cloud_mail_relay_up")
            mail_q = _one_f("swirl_cloud_mail_relay_queue_messages")
            mail_snd = _one_f("swirl_cloud_mail_relay_configured_senders")

            failed_units = sum(1 for u in units if not u["healthy"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "systemdUnitsTotal": len(units),
                    "systemdUnitsHealthy": len(units) - failed_units,
                    "systemdUnitsFailed": failed_units,
                    "aideChangedTotal": sum(aide_counts.values()),
                    "mailRelayUp": bool(mail_up is not None and mail_up >= 1.0),
                    "mailQueueMessages": int(mail_q) if mail_q is not None else 0,
                },
                "systemdUnits": units,
                "integrity": {
                    "aideReportAt": _iso_or_empty(aide_ts),
                    "aideAgeHours": _age_h(aide_ts),
                    "aideEntries": aide_counts,
                },
                "backups": {
                    "auditSealLastSuccessAt": _iso_or_empty(seal_ts),
                    "auditSealAgeHours": _age_h(seal_ts),
                    "auditSealDayDocuments": int(seal_docs) if seal_docs is not None else None,
                    "evidencePackLastSuccessAt": _iso_or_empty(ev_ts),
                    "evidencePackAgeDays": round((now_ts - ev_ts) / 86400.0, 1) if (ev_ts and ev_ts > 0) else None,
                    "restoreDrillLastSuccessAt": _iso_or_empty(rc_ts),
                    "restoreDrillAgeDays": round((now_ts - rc_ts) / 86400.0, 1) if (rc_ts and rc_ts > 0) else None,
                    "restoreDrillDatabase": rc_db,
                    "restoreDrillDurationSeconds": round(rc_dur, 1) if rc_dur is not None else None,
                },
                "mailRelay": {
                    "up": bool(mail_up is not None and mail_up >= 1.0),
                    "queueMessages": int(mail_q) if mail_q is not None else 0,
                    "configuredSenders": int(mail_snd) if mail_snd is not None else 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "systemdUnits": [], "integrity": {}, "backups": {}, "mailRelay": {}})
    if parsed.path == "/v1/live/host/kernel" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "metrics": {}})
        try:
            def _hk_q(expr):
                rq = _query_prom_instant(expr) or []
                if not rq:
                    return None
                v = float(rq[0]["value"][1])
                return v if (v == v and v not in (float("inf"), float("-inf"))) else None

            cores = int(round(_hk_q('count(node_cpu_seconds_total{mode="idle"})') or 0))
            l1 = _hk_q("avg(node_load1)")
            l5 = _hk_q("avg(node_load5)")
            l15 = _hk_q("avg(node_load15)")
            fd_alloc = _hk_q("sum(node_filefd_allocated)")
            fd_max = _hk_q("sum(node_filefd_maximum)")
            fd_pct = round(100.0 * fd_alloc / fd_max, 2) if (fd_alloc is not None and fd_max and fd_max > 0) else None
            ct_cur = _hk_q("sum(node_nf_conntrack_entries)")
            ct_lim = _hk_q("sum(node_nf_conntrack_entries_limit)")
            ct_pct = round(100.0 * ct_cur / ct_lim, 2) if (ct_cur is not None and ct_lim and ct_lim > 0) else None
            tcp_est = _hk_q("sum(node_netstat_Tcp_CurrEstab)")
            tcp_tw = _hk_q("sum(node_sockstat_TCP_tw)")
            psi_cpu = _hk_q("avg(rate(node_pressure_cpu_waiting_seconds_total[5m])) * 100")
            psi_mem = _hk_q("avg(rate(node_pressure_memory_waiting_seconds_total[5m])) * 100")
            psi_io = _hk_q("avg(rate(node_pressure_io_waiting_seconds_total[5m])) * 100")
            status = "critical" if ((ct_pct is not None and ct_pct >= 80.0) or (fd_pct is not None and fd_pct >= 80.0)) else (
                "watch" if ((ct_pct is not None and ct_pct >= 60.0) or (l5 is not None and cores > 0 and l5 > cores * 0.85)) else "healthy"
            )
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "status": status,
                "metrics": {
                    "cpuCores": cores,
                    "load1": round(l1, 2) if l1 is not None else None,
                    "load5": round(l5, 2) if l5 is not None else None,
                    "load15": round(l15, 2) if l15 is not None else None,
                    "loadPerCore": round(l5 / cores, 2) if (l5 is not None and cores > 0) else None,
                    "fileFdAllocated": int(round(fd_alloc)) if fd_alloc is not None else None,
                    "fileFdMax": int(round(fd_max)) if fd_max is not None else None,
                    "fileFdPct": fd_pct,
                    "conntrackEntries": int(round(ct_cur)) if ct_cur is not None else None,
                    "conntrackLimit": int(round(ct_lim)) if ct_lim is not None else None,
                    "conntrackPct": ct_pct,
                    "tcpEstablished": int(round(tcp_est)) if tcp_est is not None else None,
                    "tcpTimeWait": int(round(tcp_tw)) if tcp_tw is not None else None,
                    "psiCpuWaitPct": round(psi_cpu, 2) if psi_cpu is not None else None,
                    "psiMemWaitPct": round(psi_mem, 2) if psi_mem is not None else None,
                    "psiIoWaitPct": round(psi_io, 2) if psi_io is not None else None,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "metrics": {}})
    if parsed.path == "/v1/live/host/network-interface-rx-tx-mbps" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            nf = 'device!~"lo|veth.*|flannel.*|cni.*|cali.*|docker.*|br-.*"'
            rx_r = _query_prom_instant(f"rate(node_network_receive_bytes_total{{{nf}}}[5m]) * 8 / 1000000") or []
            tx_r = _query_prom_instant(f"rate(node_network_transmit_bytes_total{{{nf}}}[5m]) * 8 / 1000000") or []
            rx_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in rx_r}
            tx_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in tx_r}
            devs = sorted(set(rx_m) | set(tx_m))
            rows_bw = []
            tot_rx = tot_tx = 0.0
            for d in devs:
                if not d:
                    continue
                r_v = rx_m.get(d, 0.0)
                t_v = tx_m.get(d, 0.0)
                tot_rx += r_v
                tot_tx += t_v
                rows_bw.append({"device": d, "rxMbps": r_v, "txMbps": t_v, "totalMbps": round(r_v + t_v, 3)})
            rows_bw.sort(key=lambda x: (-x["totalMbps"], x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "physicalNics": len(rows_bw),
                    "totalRxMbps": round(tot_rx, 2),
                    "totalTxMbps": round(tot_tx, 2),
                    "busiestNic": rows_bw[0]["device"] if rows_bw else "none",
                },
                "interfaces": rows_bw,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/cpu-context-switches-and-procs" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            ctx_r = _query_prom_instant("rate(node_context_switches_total[5m])") or []
            run_r = _query_prom_instant("node_procs_running") or []
            blk_r = _query_prom_instant("node_procs_blocked") or []
            fda_r = _query_prom_instant("node_filefd_allocated") or []
            fdm_r = _query_prom_instant("node_filefd_maximum") or []
            ctx_s = round(float(ctx_r[0]["value"][1]), 1) if ctx_r else 0.0
            run_p = int(float(run_r[0]["value"][1])) if run_r else 0
            blk_p = int(float(blk_r[0]["value"][1])) if blk_r else 0
            fda_v = int(float(fda_r[0]["value"][1])) if fda_r else 0
            fdm_v = int(float(fdm_r[0]["value"][1])) if fdm_r else 0
            node_nm = str(((ctx_r or run_r or [{}])[0].get("metric") or {}).get("node") or "swirl-node-01")
            rows_cx = [
                {"node": node_nm, "signal": "context_switches_per_sec_5m", "value": ctx_s, "unit": "ctx/s"},
                {"node": node_nm, "signal": "procs_running", "value": run_p, "unit": "procs"},
                {"node": node_nm, "signal": "procs_blocked_io", "value": blk_p, "unit": "procs"},
                {"node": node_nm, "signal": "filefd_allocated", "value": fda_v, "unit": "fds"},
                {"node": node_nm, "signal": "filefd_maximum", "value": fdm_v, "unit": "fds"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": node_nm,
                    "contextSwitchesPerSec": ctx_s,
                    "procsRunning": run_p,
                    "procsBlocked": blk_p,
                    "fileFdAllocated": fda_v,
                },
                "metrics": rows_cx,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/network-socket-states-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "sockets": []})
        try:
            s_used = _query_prom_instant("node_sockstat_sockets_used") or []
            t_in = _query_prom_instant("node_sockstat_TCP_inuse") or []
            t_tw = _query_prom_instant("node_sockstat_TCP_tw") or []
            t_al = _query_prom_instant("node_sockstat_TCP_alloc") or []
            u_in = _query_prom_instant("node_sockstat_UDP_inuse") or []
            v_used = int(float(s_used[0]["value"][1])) if s_used else 0
            v_tin = int(float(t_in[0]["value"][1])) if t_in else 0
            v_ttw = int(float(t_tw[0]["value"][1])) if t_tw else 0
            v_tal = int(float(t_al[0]["value"][1])) if t_al else 0
            v_uin = int(float(u_in[0]["value"][1])) if u_in else 0
            node_nm = str(((s_used or t_in or [{}])[0].get("metric") or {}).get("node") or "swirl-node-01")
            rows_sk = [
                {"node": node_nm, "socketState": "sockets_used_total", "count": v_used},
                {"node": node_nm, "socketState": "TCP_inuse", "count": v_tin},
                {"node": node_nm, "socketState": "TCP_tw", "count": v_ttw},
                {"node": node_nm, "socketState": "TCP_alloc", "count": v_tal},
                {"node": node_nm, "socketState": "UDP_inuse", "count": v_uin},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": node_nm,
                    "socketsUsedTotal": v_used,
                    "tcpInuse": v_tin,
                    "tcpTimeWait": v_ttw,
                    "tcpAllocated": v_tal,
                    "udpInuse": v_uin,
                },
                "sockets": rows_sk,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "sockets": []})
    if parsed.path == "/v1/live/host/memory-buffers-and-cached-ratio" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "breakdown": []})
        try:
            def _mgib(expr):
                res = _query_prom_instant(expr) or []
                if not res:
                    return 0.0, "swirl-node-01"
                nd = str((res[0].get("metric") or {}).get("node") or "swirl-node-01")
                return round(float(res[0]["value"][1]) / (1024.0 ** 3), 2), nd
            tot_g, nd_nm = _mgib("node_memory_MemTotal_bytes")
            free_g, _ = _mgib("node_memory_MemFree_bytes")
            buf_g, _ = _mgib("node_memory_Buffers_bytes")
            cac_g, _ = _mgib("node_memory_Cached_bytes")
            act_g, _ = _mgib("node_memory_Active_bytes")
            inact_g, _ = _mgib("node_memory_Inactive_bytes")
            cache_pct = round(((buf_g + cac_g) / tot_g) * 100.0, 1) if tot_g else 0.0
            rows_mb = [
                {"node": nd_nm, "segment": "MemTotal", "gib": tot_g, "pctOfTotal": 100.0},
                {"node": nd_nm, "segment": "MemFree", "gib": free_g, "pctOfTotal": round((free_g / tot_g) * 100.0, 1) if tot_g else 0.0},
                {"node": nd_nm, "segment": "Buffers", "gib": buf_g, "pctOfTotal": round((buf_g / tot_g) * 100.0, 1) if tot_g else 0.0},
                {"node": nd_nm, "segment": "Cached", "gib": cac_g, "pctOfTotal": round((cac_g / tot_g) * 100.0, 1) if tot_g else 0.0},
                {"node": nd_nm, "segment": "Active", "gib": act_g, "pctOfTotal": round((act_g / tot_g) * 100.0, 1) if tot_g else 0.0},
                {"node": nd_nm, "segment": "Inactive", "gib": inact_g, "pctOfTotal": round((inact_g / tot_g) * 100.0, 1) if tot_g else 0.0},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": nd_nm,
                    "totalGiB": tot_g,
                    "freeGiB": free_g,
                    "buffersGiB": buf_g,
                    "cachedGiB": cac_g,
                    "reclaimableCachePct": cache_pct,
                },
                "breakdown": rows_mb,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "breakdown": []})
    if parsed.path == "/v1/live/host/disk-utilization-busy-pct-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device!~"loop.*|ram.*|dm-.*"'
            busy_r = _query_prom_instant(f"rate(node_disk_io_time_seconds_total{{{df}}}[5m]) * 100") or []
            wq_r = _query_prom_instant(f"rate(node_disk_io_time_weighted_seconds_total{{{df}}}[5m])") or []
            busy_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 2) for r in busy_r}
            wq_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in wq_r}
            rows_dk = []
            for d in sorted(set(busy_m) | set(wq_m)):
                if not d:
                    continue
                rows_dk.append({
                    "device": d,
                    "busyPct": busy_m.get(d, 0.0),
                    "weightedQueue": wq_m.get(d, 0.0),
                })
            rows_dk.sort(key=lambda x: (-x["busyPct"], -x["weightedQueue"], x["device"]))
            peak_b = rows_dk[0]["busyPct"] if rows_dk else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesMonitored": len(rows_dk),
                    "peakBusyPct": peak_b,
                    "busiestDevice": rows_dk[0]["device"] if rows_dk else "none",
                    "healthy": peak_b < 80.0,
                },
                "devices": rows_dk[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/cpu-softirq-and-steal-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "modes": []})
        try:
            cm_r = _query_prom_instant("avg by (mode) (rate(node_cpu_seconds_total[5m])) * 100") or []
            m_map = {str((r.get("metric") or {}).get("mode") or ""): round(float(r["value"][1]), 2) for r in cm_r}
            rows_cm = [
                {"mode": k, "pct": v}
                for k, v in sorted(m_map.items(), key=lambda kv: (-kv[1], kv[0]))
                if k
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "userPct": m_map.get("user", 0.0),
                    "systemPct": m_map.get("system", 0.0),
                    "iowaitPct": m_map.get("iowait", 0.0),
                    "softirqPct": m_map.get("softirq", 0.0),
                    "stealPct": m_map.get("steal", 0.0),
                    "idlePct": m_map.get("idle", 0.0),
                },
                "modes": rows_cm,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "modes": []})
    if parsed.path == "/v1/live/host/network-interface-errors-and-drops" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            nf = 'device!~"lo|veth.*|flannel.*|cni.*|cali.*|docker.*|br-.*"'
            re_r = _query_prom_instant(f"rate(node_network_receive_errs_total{{{nf}}}[5m])") or []
            te_r = _query_prom_instant(f"rate(node_network_transmit_errs_total{{{nf}}}[5m])") or []
            rd_r = _query_prom_instant(f"rate(node_network_receive_drop_total{{{nf}}}[5m])") or []
            td_r = _query_prom_instant(f"rate(node_network_transmit_drop_total{{{nf}}}[5m])") or []
            def _dm(res):
                return {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 4) for r in res}
            re_m, te_m, rd_m, td_m = _dm(re_r), _dm(te_r), _dm(rd_r), _dm(td_r)
            rows_ed = []
            tot_err = tot_drop = 0.0
            for d in sorted(set(re_m) | set(te_m) | set(rd_m) | set(td_m)):
                if not d:
                    continue
                er = round(re_m.get(d, 0.0) + te_m.get(d, 0.0), 4)
                dr = round(rd_m.get(d, 0.0) + td_m.get(d, 0.0), 4)
                tot_err += er
                tot_drop += dr
                rows_ed.append({
                    "device": d,
                    "rxErrsPerSec": re_m.get(d, 0.0),
                    "txErrsPerSec": te_m.get(d, 0.0),
                    "rxDropsPerSec": rd_m.get(d, 0.0),
                    "txDropsPerSec": td_m.get(d, 0.0),
                })
            rows_ed.sort(key=lambda x: (-(x["rxErrsPerSec"] + x["txErrsPerSec"] + x["rxDropsPerSec"] + x["txDropsPerSec"]), x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "physicalNics": len(rows_ed),
                    "totalErrsPerSec": round(tot_err, 4),
                    "totalDropsPerSec": round(tot_drop, 4),
                    "cleanWire": tot_err <= 0 and tot_drop <= 0,
                },
                "interfaces": rows_ed,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/filesystem-inode-pressure-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
        try:
            ff = 'fstype!~"tmpfs|overlay|squashfs|nsfs|proc|sysfs|cgroup.*|vfat"'
            ino_r = _query_prom_instant(f"(1 - (node_filesystem_files_free{{{ff}}} / (node_filesystem_files{{{ff}}} > 0))) * 100") or []
            rows_in = []
            for r in ino_r:
                m = r.get("metric") or {}
                try:
                    pct = float(r["value"][1])
                    if pct != pct:
                        continue
                except Exception:
                    continue
                rows_in.append({
                    "mountpoint": str(m.get("mountpoint") or ""),
                    "device": str(m.get("device") or ""),
                    "fstype": str(m.get("fstype") or ""),
                    "inodeUsedPct": round(pct, 2),
                })
            rows_in.sort(key=lambda x: (-x["inodeUsedPct"], x["mountpoint"]))
            peak = rows_in[0]["inodeUsedPct"] if rows_in else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mountsScanned": len(rows_in),
                    "peakInodeUsedPct": peak,
                    "topMount": rows_in[0]["mountpoint"] if rows_in else "none",
                    "healthy": peak < 80.0,
                },
                "mounts": rows_in,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
    if parsed.path == "/v1/live/host/memory-anon-and-shmem-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "segments": []})
        try:
            def _mg(expr):
                res = _query_prom_instant(expr) or []
                if not res:
                    return 0.0, "swirl-node-01"
                nd = str((res[0].get("metric") or {}).get("node") or "swirl-node-01")
                return round(float(res[0]["value"][1]) / (1024.0 ** 3), 3), nd
            anon_g, nd_nm = _mg("node_memory_AnonPages_bytes")
            shm_g, _ = _mg("node_memory_Shmem_bytes")
            pt_g, _ = _mg("node_memory_PageTables_bytes")
            ks_g, _ = _mg("node_memory_KernelStack_bytes")
            rows_as = [
                {"node": nd_nm, "segment": "AnonPages", "gib": anon_g},
                {"node": nd_nm, "segment": "Shmem", "gib": shm_g},
                {"node": nd_nm, "segment": "PageTables", "gib": pt_g},
                {"node": nd_nm, "segment": "KernelStack", "gib": ks_g},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": nd_nm,
                    "anonPagesGiB": anon_g,
                    "shmemGiB": shm_g,
                    "pageTablesGiB": pt_g,
                    "kernelStackGiB": ks_g,
                },
                "segments": rows_as,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "segments": []})
    if parsed.path == "/v1/live/host/disk-read-write-throughput-mbs" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device!~"loop.*|ram.*|dm-.*"'
            rd_r = _query_prom_instant(f"rate(node_disk_read_bytes_total{{{df}}}[5m]) / 1048576") or []
            wr_r = _query_prom_instant(f"rate(node_disk_written_bytes_total{{{df}}}[5m]) / 1048576") or []
            rd_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in rd_r}
            wr_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in wr_r}
            rows_tp = []
            tot_r = tot_w = 0.0
            for d in sorted(set(rd_m) | set(wr_m)):
                if not d:
                    continue
                rv, wv = rd_m.get(d, 0.0), wr_m.get(d, 0.0)
                tot_r += rv
                tot_w += wv
                rows_tp.append({"device": d, "readMBs": rv, "writeMBs": wv, "totalMBs": round(rv + wv, 3)})
            rows_tp.sort(key=lambda x: (-x["totalMBs"], x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesMonitored": len(rows_tp),
                    "totalReadMBs": round(tot_r, 2),
                    "totalWriteMBs": round(tot_w, 2),
                    "busiestDevice": rows_tp[0]["device"] if rows_tp else "none",
                },
                "devices": rows_tp[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/cpu-load-average-per-core" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "windows": []})
        try:
            l1_r = _query_prom_instant("node_load1") or []
            l5_r = _query_prom_instant("node_load5") or []
            l15_r = _query_prom_instant("node_load15") or []
            cc_r = _query_prom_instant('count(node_cpu_seconds_total{mode="idle"})') or []
            cores = max(1, int(float(cc_r[0]["value"][1]))) if cc_r else 1
            l1 = round(float(l1_r[0]["value"][1]), 2) if l1_r else 0.0
            l5 = round(float(l5_r[0]["value"][1]), 2) if l5_r else 0.0
            l15 = round(float(l15_r[0]["value"][1]), 2) if l15_r else 0.0
            nd_nm = str(((l1_r or [{}])[0].get("metric") or {}).get("node") or "swirl-node-01")
            rows_la = [
                {"node": nd_nm, "window": "1m", "load": l1, "perCore": round(l1 / cores, 3)},
                {"node": nd_nm, "window": "5m", "load": l5, "perCore": round(l5 / cores, 3)},
                {"node": nd_nm, "window": "15m", "load": l15, "perCore": round(l15 / cores, 3)},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": nd_nm,
                    "logicalCores": cores,
                    "load1": l1,
                    "load5": l5,
                    "load15": l15,
                    "load5PerCore": round(l5 / cores, 3),
                    "saturated": (l5 / cores) >= 1.0,
                },
                "windows": rows_la,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "windows": []})
    if parsed.path == "/v1/live/host/network-tcp-estab-and-listen-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _tv(expr):
                res = _query_prom_instant(expr) or []
                if not res:
                    return 0.0, "swirl-node-01"
                nd = str((res[0].get("metric") or {}).get("node") or "swirl-node-01")
                return round(float(res[0]["value"][1]), 2), nd
            est, nd_nm = _tv("node_netstat_Tcp_CurrEstab")
            act, _ = _tv("rate(node_netstat_Tcp_ActiveOpens[5m])")
            pas, _ = _tv("rate(node_netstat_Tcp_PassiveOpens[5m])")
            ins, _ = _tv("rate(node_netstat_Tcp_InSegs[5m])")
            ous, _ = _tv("rate(node_netstat_Tcp_OutSegs[5m])")
            rows_tc = [
                {"node": nd_nm, "signal": "Tcp_CurrEstab", "value": int(est), "unit": "conns"},
                {"node": nd_nm, "signal": "Tcp_ActiveOpens_5m", "value": act, "unit": "opens/s"},
                {"node": nd_nm, "signal": "Tcp_PassiveOpens_5m", "value": pas, "unit": "opens/s"},
                {"node": nd_nm, "signal": "Tcp_InSegs_5m", "value": ins, "unit": "segs/s"},
                {"node": nd_nm, "signal": "Tcp_OutSegs_5m", "value": ous, "unit": "segs/s"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": nd_nm,
                    "currEstab": int(est),
                    "activeOpensPerSec": act,
                    "passiveOpensPerSec": pas,
                    "inSegsPerSec": ins,
                    "outSegsPerSec": ous,
                },
                "metrics": rows_tc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/memory-slab-reclaimable-ratio" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "segments": []})
        try:
            def _sg(expr):
                res = _query_prom_instant(expr) or []
                if not res:
                    return 0.0, "swirl-node-01"
                nd = str((res[0].get("metric") or {}).get("node") or "swirl-node-01")
                return round(float(res[0]["value"][1]) / (1024.0 ** 3), 3), nd
            tot_s, nd_nm = _sg("node_memory_Slab_bytes")
            rec_s, _ = _sg("node_memory_SReclaimable_bytes")
            unr_s, _ = _sg("node_memory_SUnreclaim_bytes")
            rec_pct = round((rec_s / tot_s) * 100.0, 1) if tot_s else 0.0
            rows_sb = [
                {"node": nd_nm, "segment": "Slab_Total", "gib": tot_s},
                {"node": nd_nm, "segment": "SReclaimable", "gib": rec_s},
                {"node": nd_nm, "segment": "SUnreclaim", "gib": unr_s},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": nd_nm,
                    "slabTotalGiB": tot_s,
                    "reclaimableGiB": rec_s,
                    "unreclaimableGiB": unr_s,
                    "reclaimablePct": rec_pct,
                },
                "segments": rows_sb,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "segments": []})
    if parsed.path == "/v1/live/host/network-udp-and-icmp-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _uv(expr):
                res = _query_prom_instant(expr) or []
                if not res:
                    return 0.0, "swirl-node-01"
                nd = str((res[0].get("metric") or {}).get("node") or "swirl-node-01")
                return round(float(res[0]["value"][1]), 3), nd
            uin, nd_nm = _uv("rate(node_netstat_Udp_InDatagrams[5m])")
            uout, _ = _uv("rate(node_netstat_Udp_OutDatagrams[5m])")
            uerr, _ = _uv("rate(node_netstat_Udp_InErrors[5m])")
            iin, _ = _uv("rate(node_netstat_Icmp_InMsgs[5m])")
            iout, _ = _uv("rate(node_netstat_Icmp_OutMsgs[5m])")
            rows_ui = [
                {"node": nd_nm, "signal": "Udp_InDatagrams_5m", "ratePerSec": uin},
                {"node": nd_nm, "signal": "Udp_OutDatagrams_5m", "ratePerSec": uout},
                {"node": nd_nm, "signal": "Udp_InErrors_5m", "ratePerSec": uerr},
                {"node": nd_nm, "signal": "Icmp_InMsgs_5m", "ratePerSec": iin},
                {"node": nd_nm, "signal": "Icmp_OutMsgs_5m", "ratePerSec": iout},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": nd_nm,
                    "udpInPerSec": uin,
                    "udpOutPerSec": uout,
                    "udpInErrorsPerSec": uerr,
                    "icmpInPerSec": iin,
                    "icmpOutPerSec": iout,
                    "cleanUdp": uerr <= 0,
                },
                "metrics": rows_ui,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/cpu-entropy-and-boot-uptime" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            ea_r = _query_prom_instant("node_entropy_available_bits") or []
            ep_r = _query_prom_instant("node_entropy_pool_size_bits") or []
            up_r = _query_prom_instant("time() - node_boot_time_seconds") or []
            ea = int(float(ea_r[0]["value"][1])) if ea_r else 0
            ep = int(float(ep_r[0]["value"][1])) if ep_r else 256
            up_d = round(float(up_r[0]["value"][1]) / 86400.0, 2) if up_r else 0.0
            nd_nm = str(((ea_r or up_r or [{}])[0].get("metric") or {}).get("node") or "swirl-node-01")
            rows_eb = [
                {"node": nd_nm, "signal": "entropy_available_bits", "value": ea, "unit": "bits"},
                {"node": nd_nm, "signal": "entropy_pool_size_bits", "value": ep, "unit": "bits"},
                {"node": nd_nm, "signal": "uptime_days", "value": up_d, "unit": "days"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": nd_nm,
                    "entropyAvailableBits": ea,
                    "entropyPoolBits": ep,
                    "uptimeDays": up_d,
                    "entropyFull": ea >= ep and ep > 0,
                },
                "metrics": rows_eb,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/memory-hugepages-and-vmalloc-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "segments": []})
        try:
            def _hg(expr):
                res = _query_prom_instant(expr) or []
                if not res:
                    return 0.0, "swirl-node-01"
                nd = str((res[0].get("metric") or {}).get("node") or "swirl-node-01")
                return round(float(res[0]["value"][1]) / (1024.0 ** 3), 3), nd
            hwc_g, nd_nm = _hg("node_memory_HardwareCorrupted_bytes")
            vm_g, _ = _hg("node_memory_VmallocUsed_bytes")
            dm2_g, _ = _hg("node_memory_DirectMap2M_bytes")
            dm1_g, _ = _hg("node_memory_DirectMap1G_bytes")
            rows_hv = [
                {"node": nd_nm, "segment": "HardwareCorrupted", "gib": hwc_g},
                {"node": nd_nm, "segment": "VmallocUsed", "gib": vm_g},
                {"node": nd_nm, "segment": "DirectMap2M", "gib": dm2_g},
                {"node": nd_nm, "segment": "DirectMap1G", "gib": dm1_g},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "node": nd_nm,
                    "hardwareCorruptedGiB": hwc_g,
                    "vmallocUsedGiB": vm_g,
                    "directMap2MGiB": dm2_g,
                    "directMap1GGiB": dm1_g,
                    "zeroEccCorruption": hwc_g <= 0,
                },
                "segments": rows_hv,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "segments": []})
    if parsed.path == "/v1/live/host/disk-queue-depth-and-merged-io" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device!~"loop.*|ram.*|dm-.*"'
            qd_r = _query_prom_instant(f"node_disk_io_now{{{df}}}") or []
            rm_r = _query_prom_instant(f"rate(node_disk_reads_merged_total{{{df}}}[5m])") or []
            wm_r = _query_prom_instant(f"rate(node_disk_writes_merged_total{{{df}}}[5m])") or []
            qd_m = {str((r.get("metric") or {}).get("device") or ""): int(float(r["value"][1])) for r in qd_r}
            rm_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 2) for r in rm_r}
            wm_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 2) for r in wm_r}
            rows_qm = []
            for d in sorted(set(qd_m) | set(rm_m) | set(wm_m)):
                if not d:
                    continue
                rows_qm.append({
                    "device": d,
                    "inFlightQueue": qd_m.get(d, 0),
                    "readsMergedPerSec": rm_m.get(d, 0.0),
                    "writesMergedPerSec": wm_m.get(d, 0.0),
                })
            rows_qm.sort(key=lambda x: (-x["inFlightQueue"], -(x["readsMergedPerSec"] + x["writesMergedPerSec"]), x["device"]))
            max_q = max((x["inFlightQueue"] for x in rows_qm), default=0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesMonitored": len(rows_qm),
                    "maxInFlightQueue": max_q,
                    "totalWritesMergedPerSec": round(sum(x["writesMergedPerSec"] for x in rows_qm), 2),
                    "healthy": max_q < 32,
                },
                "devices": rows_qm[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/network-softnet-processed-and-squeezed" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _sv(expr):
                res = _query_prom_instant(expr) or []
                return round(float(res[0]["value"][1]), 2) if res else 0.0
            pr = _sv("sum(rate(node_softnet_processed_total[5m]))")
            dr = _sv("sum(rate(node_softnet_dropped_total[5m]))")
            sq = _sv("sum(rate(node_softnet_times_squeezed_total[5m]))")
            rows_sn = [
                {"signal": "softnet_processed_5m", "ratePerSec": pr},
                {"signal": "softnet_dropped_5m", "ratePerSec": dr},
                {"signal": "softnet_times_squeezed_5m", "ratePerSec": sq},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "processedPerSec": pr,
                    "droppedPerSec": dr,
                    "squeezedPerSec": sq,
                    "zeroSoftnetDrops": dr <= 0 and sq <= 0,
                },
                "metrics": rows_sn,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/cpu-irq-and-steal-top-cores" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "cores": []})
        try:
            cr_r = _query_prom_instant('sum by (cpu) (rate(node_cpu_seconds_total{mode=~"system|irq|softirq"}[5m])) * 100') or []
            rows_cr = [
                {"cpu": f"cpu{str((r.get('metric') or {}).get('cpu') or '0')}", "kernelIrqPct": round(float(r["value"][1]), 2)}
                for r in cr_r
            ]
            rows_cr.sort(key=lambda x: (-x["kernelIrqPct"], x["cpu"]))
            peak = rows_cr[0]["kernelIrqPct"] if rows_cr else 0.0
            avg_k = round(sum(x["kernelIrqPct"] for x in rows_cr) / len(rows_cr), 2) if rows_cr else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "coresMonitored": len(rows_cr),
                    "peakKernelIrqPct": peak,
                    "avgKernelIrqPct": avg_k,
                    "hottestCore": rows_cr[0]["cpu"] if rows_cr else "none",
                },
                "cores": rows_cr,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "cores": []})
    if parsed.path == "/v1/live/host/network-conntrack-ratio-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            ent_r = _query_prom_instant("node_nf_conntrack_entries") or []
            lim_r = _query_prom_instant("node_nf_conntrack_entries_limit") or []
            ent = int(float(ent_r[0]["value"][1])) if ent_r else 0
            lim = int(float(lim_r[0]["value"][1])) if lim_r else 0
            pct = round((ent / lim) * 100.0, 2) if lim else 0.0
            free = max(lim - ent, 0)
            rows_ct = [
                {"metric": "conntrack_entries_active", "value": ent},
                {"metric": "conntrack_entries_limit", "value": lim},
                {"metric": "conntrack_entries_free", "value": free},
                {"metric": "conntrack_utilization_pct", "value": pct},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeEntries": ent,
                    "entriesLimit": lim,
                    "freeHeadroom": free,
                    "utilizationPct": pct,
                    "healthy": pct < 75.0,
                },
                "metrics": rows_ct,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/cpu-thermal-and-throttle-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "sensors": []})
        try:
            th_r = _query_prom_instant("node_hwmon_temp_celsius") or []
            rows_th = []
            for r in th_r:
                m = r.get("metric") or {}
                val = round(float(r["value"][1]), 1)
                rows_th.append({
                    "chip": str(m.get("chip") or ""),
                    "sensor": str(m.get("sensor") or ""),
                    "tempC": val,
                })
            rows_th.sort(key=lambda x: (-x["tempC"], x["chip"], x["sensor"]))
            peak_c = rows_th[0]["tempC"] if rows_th else 0.0
            avg_c = round(sum(x["tempC"] for x in rows_th) / len(rows_th), 1) if rows_th else 0.0
            hot_c = sum(1 for x in rows_th if x["tempC"] >= 70.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "sensorsCount": len(rows_th),
                    "peakTempC": peak_c,
                    "avgTempC": avg_c,
                    "hotSensorsOver70C": hot_c,
                    "healthy": hot_c == 0,
                },
                "sensors": rows_th,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "sensors": []})
    if parsed.path == "/v1/live/host/memory-page-faults-rate-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _fv(expr):
                res = _query_prom_instant(expr) or []
                return round(float(res[0]["value"][1]), 2) if res else 0.0
            maj = _fv("rate(node_vmstat_pgmajfault[5m])")
            tot_pf = _fv("rate(node_vmstat_pgfault[5m])")
            pin = _fv("rate(node_vmstat_pgpgin[5m])")
            pout = _fv("rate(node_vmstat_pgpgout[5m])")
            rows_pf = [
                {"metric": "major_page_faults_per_sec", "value": maj},
                {"metric": "total_page_faults_per_sec", "value": tot_pf},
                {"metric": "pages_in_per_sec", "value": pin},
                {"metric": "pages_out_per_sec", "value": pout},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "majorFaultsPerSec": maj,
                    "totalFaultsPerSec": tot_pf,
                    "pagesInPerSec": pin,
                    "pagesOutPerSec": pout,
                    "noThrashing": maj < 100.0,
                },
                "metrics": rows_pf,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/memory-kernel-pagetables-overhead" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _kv(expr):
                res = _query_prom_instant(expr) or []
                return float(res[0]["value"][1]) if res else 0.0
            pt_b = _kv("node_memory_PageTables_bytes")
            ks_b = _kv("node_memory_KernelStack_bytes")
            su_b = _kv("node_memory_SUnreclaim_bytes")
            tot_b = _kv("node_memory_MemTotal_bytes")
            pt_m = round(pt_b / (1024.0 * 1024.0), 1)
            ks_m = round(ks_b / (1024.0 * 1024.0), 1)
            su_m = round(su_b / (1024.0 * 1024.0), 1)
            ov_m = round(pt_m + ks_m + su_m, 1)
            ov_pct = round(((pt_b + ks_b + su_b) / tot_b) * 100.0, 2) if tot_b else 0.0
            rows_kp = [
                {"metric": "page_tables_mib", "value": pt_m},
                {"metric": "kernel_stack_mib", "value": ks_m},
                {"metric": "slab_unreclaimable_mib", "value": su_m},
                {"metric": "total_kernel_overhead_pct", "value": ov_pct},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "pageTablesMiB": pt_m,
                    "kernelStackMiB": ks_m,
                    "slabUnreclaimMiB": su_m,
                    "totalKernelOverheadMiB": ov_m,
                    "kernelOverheadPct": ov_pct,
                    "healthy": ov_pct < 15.0,
                },
                "metrics": rows_kp,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/network-physical-nic-throughput" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            filt = 'device!~"lo|veth.*|cali.*|flannel.*|cni.*|br-.*|docker.*"'
            rx_r = _query_prom_instant(f'rate(node_network_receive_bytes_total{{{filt}}}[5m])') or []
            tx_r = _query_prom_instant(f'rate(node_network_transmit_bytes_total{{{filt}}}[5m])') or []
            imap: dict[str, dict[str, float]] = {}
            for r in rx_r:
                dev = str((r.get("metric") or {}).get("device") or "")
                imap.setdefault(dev, {"rxBps": 0.0, "txBps": 0.0})["rxBps"] = float(r["value"][1])
            for r in tx_r:
                dev = str((r.get("metric") or {}).get("device") or "")
                imap.setdefault(dev, {"rxBps": 0.0, "txBps": 0.0})["txBps"] = float(r["value"][1])
            rows_nic = []
            tot_rx_kb = tot_tx_kb = 0.0
            for dev, v in sorted(imap.items(), key=lambda kv: (-(kv[1]["rxBps"] + kv[1]["txBps"]), kv[0])):
                rx_kb = round(v["rxBps"] / 1024.0, 2)
                tx_kb = round(v["txBps"] / 1024.0, 2)
                tot_rx_kb += rx_kb
                tot_tx_kb += tx_kb
                rows_nic.append({
                    "device": dev,
                    "rxKBps": rx_kb,
                    "txKBps": tx_kb,
                    "totalMbps": round(((v["rxBps"] + v["txBps"]) * 8.0) / 1_000_000.0, 3),
                })
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "physicalNics": len(rows_nic),
                    "totalRxKBps": round(tot_rx_kb, 2),
                    "totalTxKBps": round(tot_tx_kb, 2),
                    "totalMbps": round(sum(x["totalMbps"] for x in rows_nic), 3),
                },
                "interfaces": rows_nic,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/cpu-context-switch-rate-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _cv2(expr):
                res = _query_prom_instant(expr) or []
                return round(float(res[0]["value"][1]), 1) if res else 0.0
            cs_s = _cv2("rate(node_context_switches_total[5m])")
            irq_s = _cv2("rate(node_intr_total[5m])")
            frk_s = _cv2("rate(node_forks_total[5m])")
            rows_cs = [
                {"metric": "context_switches_per_sec", "value": cs_s},
                {"metric": "hardware_interrupts_per_sec", "value": irq_s},
                {"metric": "process_forks_per_sec", "value": frk_s},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "contextSwitchesPerSec": cs_s,
                    "interruptsPerSec": irq_s,
                    "forksPerSec": frk_s,
                    "healthy": cs_s < 500000.0,
                },
                "metrics": rows_cs,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/network-tcp-tw-and-orphan-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _sv(expr):
                res = _query_prom_instant(expr) or []
                return int(float(res[0]["value"][1])) if res else 0
            tw = _sv("node_sockstat_TCP_tw")
            orp = _sv("node_sockstat_TCP_orphan")
            inu = _sv("node_sockstat_TCP_inuse")
            alc = _sv("node_sockstat_TCP_alloc")
            rows_tw = [
                {"metric": "tcp_time_wait_sockets", "value": tw},
                {"metric": "tcp_orphan_sockets", "value": orp},
                {"metric": "tcp_inuse_sockets", "value": inu},
                {"metric": "tcp_allocated_sockets", "value": alc},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "tcpTimeWait": tw,
                    "tcpOrphan": orp,
                    "tcpInUse": inu,
                    "tcpAllocated": alc,
                    "healthy": orp < 500 and tw < 20000,
                },
                "metrics": rows_tw,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/disk-io-time-weighted-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            di_r = _query_prom_instant("topk(10, rate(node_disk_io_time_weighted_seconds_total[5m]))") or []
            rows_di = [
                {"device": str((r.get("metric") or {}).get("device") or ""), "weightedIoSecPerSec": round(float(r["value"][1]), 4)}
                for r in di_r
            ]
            rows_di.sort(key=lambda x: (-x["weightedIoSecPerSec"], x["device"]))
            peak_w = rows_di[0]["weightedIoSecPerSec"] if rows_di else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesReturned": len(rows_di),
                    "peakWeightedIo": peak_w,
                    "busiestDevice": rows_di[0]["device"] if rows_di else "none",
                    "healthy": peak_w < 2.0,
                },
                "devices": rows_di,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/cpu-iowait-ratio-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "modes": []})
        try:
            def _cm(mode):
                expr = f'sum(rate(node_cpu_seconds_total{{mode="{mode}"}}[5m])) / sum(rate(node_cpu_seconds_total[5m])) * 100'
                res = _query_prom_instant(expr) or []
                return round(float(res[0]["value"][1]), 2) if res else 0.0
            u_p = _cm("user")
            s_p = _cm("system")
            io_p = _cm("iowait")
            id_p = _cm("idle")
            rows_cm2 = [
                {"mode": "user", "pct": u_p},
                {"mode": "system", "pct": s_p},
                {"mode": "iowait", "pct": io_p},
                {"mode": "idle", "pct": id_p},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "userPct": u_p,
                    "systemPct": s_p,
                    "iowaitPct": io_p,
                    "idlePct": id_p,
                    "healthyIowait": io_p < 5.0,
                },
                "modes": rows_cm2,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "modes": []})
    if parsed.path == "/v1/live/host/memory-available-ratio-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _mb_g(expr):
                res = _query_prom_instant(expr) or []
                return float(res[0]["value"][1]) if res else 0.0
            av_b = _mb_g("node_memory_MemAvailable_bytes")
            tot_b = _mb_g("node_memory_MemTotal_bytes")
            fr_b = _mb_g("node_memory_MemFree_bytes")
            ca_b = _mb_g("node_memory_Cached_bytes")
            gib = 1024.0 ** 3
            av_g = round(av_b / gib, 2)
            tot_g = round(tot_b / gib, 2)
            fr_g = round(fr_b / gib, 2)
            ca_g = round(ca_b / gib, 2)
            av_pct = round((av_b / tot_b) * 100.0, 1) if tot_b else 0.0
            rows_ma = [
                {"metric": "mem_available_gib", "value": av_g},
                {"metric": "mem_total_gib", "value": tot_g},
                {"metric": "mem_free_gib", "value": fr_g},
                {"metric": "mem_cached_gib", "value": ca_g},
                {"metric": "mem_available_pct", "value": av_pct},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "availableGiB": av_g,
                    "totalGiB": tot_g,
                    "cachedGiB": ca_g,
                    "availablePct": av_pct,
                    "healthy": av_pct >= 15.0,
                },
                "metrics": rows_ma,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/filefd-headroom-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _fdv(expr):
                res = _query_prom_instant(expr) or []
                return int(float(res[0]["value"][1])) if res else 0
            alloc_fd = _fdv("node_filefd_allocated")
            ent_av = _fdv("node_entropy_available_bits")
            ent_sz = _fdv("node_entropy_pool_size_bits")
            ent_pct = round((ent_av / ent_sz) * 100.0, 1) if ent_sz else 100.0
            rows_fd = [
                {"metric": "filefd_allocated", "value": alloc_fd},
                {"metric": "entropy_available_bits", "value": ent_av},
                {"metric": "entropy_pool_size_bits", "value": ent_sz},
                {"metric": "entropy_fill_pct", "value": ent_pct},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "allocatedFds": alloc_fd,
                    "entropyAvailableBits": ent_av,
                    "entropyPoolSizeBits": ent_sz,
                    "entropyFillPct": ent_pct,
                    "healthy": ent_av >= 128 and alloc_fd < 500000,
                },
                "metrics": rows_fd,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/network-arp-and-neigh-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            ar_r = _query_prom_instant("node_arp_entries") or []
            rows_ar = [
                {"device": str((r.get("metric") or {}).get("device") or ""), "arpEntries": int(float(r["value"][1]))}
                for r in ar_r
            ]
            rows_ar.sort(key=lambda x: (-x["arpEntries"], x["device"]))
            tot_ar = sum(x["arpEntries"] for x in rows_ar)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "interfacesCount": len(rows_ar),
                    "totalArpEntries": tot_ar,
                    "largestDevice": rows_ar[0]["device"] if rows_ar else "none",
                    "healthy": tot_ar < 4096,
                },
                "interfaces": rows_ar,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/disk-reads-writes-completed-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            rd_r = _query_prom_instant("topk(8, rate(node_disk_reads_completed_total[5m]))") or []
            wr_r = _query_prom_instant("topk(8, rate(node_disk_writes_completed_total[5m]))") or []
            dmap: dict[str, dict[str, float]] = {}
            for r in rd_r:
                dev = str((r.get("metric") or {}).get("device") or "")
                dmap.setdefault(dev, {"readIops": 0.0, "writeIops": 0.0})["readIops"] = round(float(r["value"][1]), 2)
            for r in wr_r:
                dev = str((r.get("metric") or {}).get("device") or "")
                dmap.setdefault(dev, {"readIops": 0.0, "writeIops": 0.0})["writeIops"] = round(float(r["value"][1]), 2)
            rows_dk = [
                {"device": k, **v, "totalIops": round(v["readIops"] + v["writeIops"], 2)}
                for k, v in sorted(dmap.items(), key=lambda kv: (-(kv[1]["readIops"] + kv[1]["writeIops"]), kv[0]))
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesReturned": len(rows_dk),
                    "totalReadIops": round(sum(x["readIops"] for x in rows_dk), 1),
                    "totalWriteIops": round(sum(x["writeIops"] for x in rows_dk), 1),
                    "busiestDevice": rows_dk[0]["device"] if rows_dk else "none",
                },
                "devices": rows_dk,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/cpu-load-vs-cores-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _lv(expr):
                res = _query_prom_instant(expr) or []
                return float(res[0]["value"][1]) if res else 0.0
            l1 = round(_lv("node_load1"), 2)
            l5 = round(_lv("node_load5"), 2)
            l15 = round(_lv("node_load15"), 2)
            cores = int(_lv('count(node_cpu_seconds_total{mode="idle"})')) or 1
            r5 = round(l5 / cores, 2)
            rows_ld = [
                {"metric": "load_1m", "value": l1},
                {"metric": "load_5m", "value": l5},
                {"metric": "load_15m", "value": l15},
                {"metric": "logical_cores", "value": cores},
                {"metric": "load_5m_per_core", "value": r5},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "load1m": l1,
                    "load5m": l5,
                    "load15m": l15,
                    "logicalCores": cores,
                    "load5mPerCore": r5,
                    "healthy": r5 < 1.5,
                },
                "metrics": rows_ld,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/network-icmp-errors-rate-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _icv(expr):
                res = _query_prom_instant(expr) or []
                return round(float(res[0]["value"][1]), 3) if res else 0.0
            err_s = _icv("rate(node_netstat_Icmp_InErrors[5m])")
            in_s = _icv("rate(node_netstat_Icmp_InMsgs[5m])")
            out_s = _icv("rate(node_netstat_Icmp_OutMsgs[5m])")
            rows_ic = [
                {"metric": "icmp_in_errors_per_sec", "value": err_s},
                {"metric": "icmp_in_msgs_per_sec", "value": in_s},
                {"metric": "icmp_out_msgs_per_sec", "value": out_s},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "icmpInErrorsPerSec": err_s,
                    "icmpInMsgsPerSec": in_s,
                    "icmpOutMsgsPerSec": out_s,
                    "zeroIcmpErrors": err_s <= 0,
                },
                "metrics": rows_ic,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/disk-await-latency-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device=~"nvme[0-9]+n[0-9]+|sd[a-z]+|md[0-9]+"'
            ra_r = _query_prom_instant(f"rate(node_disk_read_time_seconds_total{{{df}}}[5m]) / clamp_min(rate(node_disk_reads_completed_total{{{df}}}[5m]), 0.001) * 1000") or []
            wa_r = _query_prom_instant(f"rate(node_disk_write_time_seconds_total{{{df}}}[5m]) / clamp_min(rate(node_disk_writes_completed_total{{{df}}}[5m]), 0.001) * 1000") or []
            ra_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 2) for r in ra_r}
            wa_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 2) for r in wa_r}
            devs = sorted(set(ra_m) | set(wa_m))
            rows_aw = [
                {
                    "device": d,
                    "readAwaitMs": ra_m.get(d, 0.0),
                    "writeAwaitMs": wa_m.get(d, 0.0),
                    "peakAwaitMs": max(ra_m.get(d, 0.0), wa_m.get(d, 0.0)),
                }
                for d in devs if d
            ]
            rows_aw.sort(key=lambda x: (-x["peakAwaitMs"], x["device"]))
            pk = rows_aw[0]["peakAwaitMs"] if rows_aw else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesMonitored": len(rows_aw),
                    "peakAwaitMs": pk,
                    "slowestDevice": rows_aw[0]["device"] if rows_aw else "none",
                    "healthy": pk < 100.0,
                },
                "devices": rows_aw[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/memory-swap-and-committed-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _mgb(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(float(r[0]["value"][1]) / (1024 ** 3), 2) if r else 0.0
            com_g = _mgb("node_memory_Committed_AS_bytes")
            lim_g = _mgb("node_memory_CommitLimit_bytes")
            swap_tot_g = _mgb("node_memory_SwapTotal_bytes")
            sf_g = _mgb("node_memory_SwapFree_bytes")
            su_g = round(max(0.0, swap_tot_g - sf_g), 2)
            av_g = _mgb("node_memory_MemAvailable_bytes")
            com_pct = round((com_g / lim_g) * 100.0, 1) if lim_g > 0 else 0.0
            swp_pct = round((su_g / swap_tot_g) * 100.0, 1) if swap_tot_g > 0 else 0.0
            rows_sc = [
                {"metric": "Committed_AS Virtual Allocation", "value": f"{com_g} GiB ({com_pct}% of limit)", "healthy": com_pct < 250.0},
                {"metric": "Kernel CommitLimit", "value": f"{lim_g} GiB", "healthy": True},
                {"metric": "Available Physical RAM", "value": f"{av_g} GiB", "healthy": av_g >= 8.0},
                {"metric": "Swap Used / Total", "value": f"{su_g} / {swap_tot_g} GiB ({swp_pct}%)", "healthy": swp_pct < 80.0},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "committedAsGiB": com_g,
                    "commitRatioPct": com_pct,
                    "memAvailableGiB": av_g,
                    "swapUsedPct": swp_pct,
                    "healthy": av_g >= 8.0 and swp_pct < 80.0,
                },
                "metrics": rows_sc,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/network-tcp-retransmits-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "signals": []})
        try:
            def _trv(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(float(r[0]["value"][1]), 3) if r else 0.0
            out_s = _trv("rate(node_netstat_Tcp_OutSegs[5m])")
            ret_s = _trv("rate(node_netstat_Tcp_RetransSegs[5m])")
            ine_s = _trv("rate(node_netstat_Tcp_InErrs[5m])")
            ld_s = _trv("rate(node_netstat_TcpExt_ListenDrops[5m])")
            ret_pct = round((ret_s / out_s) * 100.0, 4) if out_s > 0 else 0.0
            rows_tr = [
                {"signal": "TCP Outgoing Segments / sec (5m)", "value": f"{out_s} /s", "healthy": True},
                {"signal": "TCP Retransmitted Segments / sec (5m)", "value": f"{ret_s} /s ({ret_pct}%)", "healthy": ret_pct < 1.0},
                {"signal": "TCP Input Errors / sec (5m)", "value": f"{ine_s} /s", "healthy": ine_s < 1.0},
                {"signal": "TCP Listen Queue Drops / sec (5m)", "value": f"{ld_s} /s", "healthy": ld_s < 5.0},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "outSegsPerSec": out_s,
                    "retransPerSec": ret_s,
                    "retransRatioPct": ret_pct,
                    "inErrsPerSec": ine_s,
                    "listenDropsPerSec": ld_s,
                    "healthy": ret_pct < 1.0 and ine_s < 1.0,
                },
                "signals": rows_tr,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "signals": []})
    if parsed.path == "/v1/live/host/memory-dirty-writeback-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "buckets": []})
        try:
            def _dm(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(float(r[0]["value"][1]) / 1_048_576.0, 2) if r else 0.0
            dirty_m = _dm("node_memory_Dirty_bytes")
            wb_m = _dm("node_memory_Writeback_bytes")
            map_m = _dm("node_memory_Mapped_bytes")
            unev_m = _dm("node_memory_Unevictable_bytes")
            mlk_m = _dm("node_memory_Mlocked_bytes")
            rows_dw = [
                {"metric": "Dirty Pages Pending Flush", "mib": dirty_m, "healthy": dirty_m < 1024},
                {"metric": "Active Disk Writeback", "mib": wb_m, "healthy": wb_m < 512},
                {"metric": "Memory-Mapped Files (Mapped)", "mib": map_m, "healthy": True},
                {"metric": "Unevictable Memory", "mib": unev_m, "healthy": unev_m < 2048},
                {"metric": "Pinned Mlocked Memory", "mib": mlk_m, "healthy": mlk_m < 2048},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "dirtyMiB": dirty_m,
                    "writebackMiB": wb_m,
                    "mappedMiB": map_m,
                    "mlockedMiB": mlk_m,
                    "healthy": dirty_m < 1024 and wb_m < 512,
                },
                "buckets": rows_dw,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "buckets": []})
    if parsed.path == "/v1/live/host/disk-iops-read-write-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device=~"nvme[0-9]+n[0-9]+|sd[a-z]+|md[0-9]+"'
            ri_r = _query_prom_instant(f"rate(node_disk_reads_completed_total{{{df}}}[5m])") or []
            wi_r = _query_prom_instant(f"rate(node_disk_writes_completed_total{{{df}}}[5m])") or []
            ri_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 1) for r in ri_r}
            wi_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 1) for r in wi_r}
            devs = sorted(set(ri_m) | set(wi_m))
            rows_io = []
            tot_ri = tot_wi = 0.0
            for d in devs:
                if not d:
                    continue
                rv = ri_m.get(d, 0.0)
                wv = wi_m.get(d, 0.0)
                tot_ri += rv
                tot_wi += wv
                rows_io.append({"device": d, "readIops": rv, "writeIops": wv, "totalIops": round(rv + wv, 1)})
            rows_io.sort(key=lambda x: (-x["totalIops"], x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesMonitored": len(rows_io),
                    "totalReadIops": round(tot_ri, 1),
                    "totalWriteIops": round(tot_wi, 1),
                    "busiestDevice": rows_io[0]["device"] if rows_io else "none",
                },
                "devices": rows_io[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/cpu-per-core-balance" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "cores": []})
        try:
            cr = _query_prom_instant('100 - (rate(node_cpu_seconds_total{mode="idle"}[5m]) * 100)') or []
            rows_cb = []
            for r in cr:
                cid = str((r.get("metric") or {}).get("cpu") or "")
                busy = round(max(0.0, min(100.0, float(r["value"][1]))), 2)
                if cid:
                    rows_cb.append({"cpu": f"cpu{cid}", "busyPct": busy})
            rows_cb.sort(key=lambda x: (-x["busyPct"], x["cpu"]))
            vals = [x["busyPct"] for x in rows_cb]
            avg_b = round(sum(vals) / len(vals), 2) if vals else 0.0
            max_b = max(vals, default=0.0)
            min_b = min(vals, default=0.0)
            skew = round(max_b - min_b, 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "coresSampled": len(rows_cb),
                    "avgBusyPct": avg_b,
                    "hottestCorePct": max_b,
                    "coreSkewPct": skew,
                    "healthy": max_b < 90.0 and skew < 45.0,
                },
                "cores": rows_cb,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "cores": []})
    if parsed.path == "/v1/live/host/memory-vmstat-page-faults" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "signals": []})
        try:
            def _vv(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(float(r[0]["value"][1]), 2) if r else 0.0
            pgf = _vv("rate(node_vmstat_pgfault[5m])")
            maj = _vv("rate(node_vmstat_pgmajfault[5m])")
            pin = _vv("rate(node_vmstat_pgpgin[5m])")
            pout = _vv("rate(node_vmstat_pgpgout[5m])")
            rows_vm = [
                {"signal": "Minor + Major Page Faults / s", "rate5m": pgf, "healthy": pgf < 500000},
                {"signal": "Major Disk Page Faults / s", "rate5m": maj, "healthy": maj < 500},
                {"signal": "Block Page-Ins (KB/s)", "rate5m": pin, "healthy": True},
                {"signal": "Block Page-Outs (KB/s)", "rate5m": pout, "healthy": True},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "pageFaultsPerSec": pgf,
                    "majorFaultsPerSec": maj,
                    "pageInsPerSec": pin,
                    "pageOutsPerSec": pout,
                    "healthy": maj < 500,
                },
                "signals": rows_vm,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "signals": []})
    if parsed.path == "/v1/live/host/network-interface-speed-and-mtu" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            nf = 'device!~"lo|veth.*|flannel.*|cni.*|cali.*|docker.*|br-.*"'
            sp_r = _query_prom_instant(f"node_network_speed_bytes{{{nf}}}") or []
            mt_r = _query_prom_instant(f"node_network_mtu_bytes{{{nf}}}") or []
            up_r = _query_prom_instant(f"node_network_up{{{nf}}}") or []
            sp_m = {str((r.get("metric") or {}).get("device") or ""): round((float(r["value"][1]) * 8.0) / 1_000_000_000.0, 2) for r in sp_r}
            mt_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in mt_r}
            up_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) >= 1 for r in up_r}
            devs = sorted(set(mt_m) | set(up_m) | set(sp_m))
            rows_ns = [
                {
                    "device": d,
                    "linkUp": up_m.get(d, False),
                    "speedGbps": sp_m.get(d, 0.0),
                    "mtuBytes": mt_m.get(d, 0),
                }
                for d in devs if d
            ]
            rows_ns.sort(key=lambda x: (not x["linkUp"], -x["speedGbps"], x["device"]))
            max_gbps = max((x["speedGbps"] for x in rows_ns), default=0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "physicalNics": len(rows_ns),
                    "linksUp": sum(1 for x in rows_ns if x["linkUp"]),
                    "maxLinkSpeedGbps": max_gbps,
                    "healthy": any(x["linkUp"] for x in rows_ns),
                },
                "interfaces": rows_ns,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/cpu-load-per-core-ratio" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "windows": []})
        try:
            def _lv(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            cores = max(1, int(round(_lv('count(node_cpu_seconds_total{mode="idle"})'))))
            l1 = round(_lv("node_load1"), 2)
            l5 = round(_lv("node_load5"), 2)
            l15 = round(_lv("node_load15"), 2)
            rows_ld = [
                {"window": "1-Minute Load", "load": l1, "perCoreRatio": round(l1 / cores, 3)},
                {"window": "5-Minute Load", "load": l5, "perCoreRatio": round(l5 / cores, 3)},
                {"window": "15-Minute Load", "load": l15, "perCoreRatio": round(l15 / cores, 3)},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "logicalCores": cores,
                    "load1": l1,
                    "load5": l5,
                    "load15": l15,
                    "load5PerCoreRatio": round(l5 / cores, 3),
                    "healthy": (l5 / cores) < 1.0,
                },
                "windows": rows_ld,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "windows": []})
    if parsed.path == "/v1/live/host/disk-read-write-bytes-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device=~"nvme[0-9]+n[0-9]+|sd[a-z]+|md[0-9]+"'
            rb_r = _query_prom_instant(f"rate(node_disk_read_bytes_total{{{df}}}[5m]) / 1048576") or []
            wb_r = _query_prom_instant(f"rate(node_disk_written_bytes_total{{{df}}}[5m]) / 1048576") or []
            rb_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in rb_r}
            wb_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in wb_r}
            devs = sorted(set(rb_m) | set(wb_m))
            rows_dr = []
            tot_r = tot_w = 0.0
            for d in devs:
                if not d:
                    continue
                rv = rb_m.get(d, 0.0)
                wv = wb_m.get(d, 0.0)
                tot_r += rv
                tot_w += wv
                rows_dr.append({"device": d, "readMiBs": rv, "writeMiBs": wv, "totalMiBs": round(rv + wv, 3)})
            rows_dr.sort(key=lambda x: (-x["totalMiBs"], x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesMonitored": len(rows_dr),
                    "totalReadMiBs": round(tot_r, 2),
                    "totalWriteMiBs": round(tot_w, 2),
                    "busiestDevice": rows_dr[0]["device"] if rows_dr else "none",
                },
                "devices": rows_dr[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/network-tcp-established-and-tw" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "sockets": []})
        try:
            def _sv(expr: str) -> int:
                r = _query_prom_instant(expr) or []
                return int(round(float(r[0]["value"][1]))) if r else 0
            estab = _sv("node_netstat_Tcp_CurrEstab")
            tw = _sv("node_sockstat_TCP_tw")
            orph = _sv("node_sockstat_TCP_orphan")
            sused = _sv("node_sockstat_sockets_used")
            udp = _sv("node_sockstat_UDP_inuse")
            rows_sk = [
                {"socketState": "TCP Established (CurrEstab)", "count": estab, "healthy": estab < 20000},
                {"socketState": "TCP TIME_WAIT (TCP_tw)", "count": tw, "healthy": tw < 15000},
                {"socketState": "TCP Orphan Sockets (TCP_orphan)", "count": orph, "healthy": orph < 200},
                {"socketState": "Total Kernel Sockets Used", "count": sused, "healthy": sused < 50000},
                {"socketState": "UDP Sockets In-Use", "count": udp, "healthy": udp < 5000},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "tcpEstablished": estab,
                    "tcpTimeWait": tw,
                    "tcpOrphan": orph,
                    "socketsUsed": sused,
                    "udpInUse": udp,
                    "healthy": orph < 200 and tw < 15000,
                },
                "sockets": rows_sk,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "sockets": []})
    if parsed.path == "/v1/live/host/filesystem-space-pressure-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
        try:
            fsf = 'mountpoint!~"/var/lib/kubelet/.*",fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs"'
            sz_r = _query_prom_instant(f"node_filesystem_size_bytes{{{fsf}}}") or []
            av_r = _query_prom_instant(f"node_filesystem_avail_bytes{{{fsf}}}") or []
            av_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in av_r}
            rows_fs = []
            over80 = 0
            for r in sz_r:
                m = r.get("metric") or {}
                mp = str(m.get("mountpoint") or "")
                sz = float(r["value"][1])
                if not mp or sz <= 0:
                    continue
                av = av_m.get(mp, 0.0)
                used = max(0.0, sz - av)
                pct = round((used / sz) * 100.0, 1)
                if pct >= 80.0:
                    over80 += 1
                rows_fs.append({
                    "mountpoint": mp,
                    "fstype": str(m.get("fstype") or ""),
                    "sizeGiB": round(sz / (1024 ** 3), 2),
                    "freeGiB": round(av / (1024 ** 3), 2),
                    "usedPct": pct,
                })
            rows_fs.sort(key=lambda x: (-x["usedPct"], x["mountpoint"]))
            peak_p = rows_fs[0]["usedPct"] if rows_fs else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mountsMonitored": len(rows_fs),
                    "peakUsedPct": peak_p,
                    "over80PctMounts": over80,
                    "healthy": over80 == 0 and peak_p < 85.0,
                },
                "mounts": rows_fs,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
    if parsed.path == "/v1/live/host/cpu-interrupts-and-forks-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "signals": []})
        try:
            def _hfv(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            intr_s = round(_hfv("rate(node_intr_total[5m])"), 1)
            ctx_s = round(_hfv("rate(node_context_switches_total[5m])"), 1)
            frk_s = round(_hfv("rate(node_forks_total[5m])"), 2)
            prun = int(round(_hfv("node_procs_running")))
            pblk = int(round(_hfv("node_procs_blocked")))
            rows_if = [
                {"signal": "Hardware Interrupts / sec (5m)", "value": f"{intr_s} /s", "healthy": intr_s < 500000},
                {"signal": "Context Switches / sec (5m)", "value": f"{ctx_s} /s", "healthy": ctx_s < 1000000},
                {"signal": "Process Forks / sec (5m)", "value": f"{frk_s} /s", "healthy": frk_s < 2000},
                {"signal": "Runnable Processes (Run Queue)", "value": str(prun), "healthy": prun < 64},
                {"signal": "I/O Blocked Processes", "value": str(pblk), "healthy": pblk < 8},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "interruptsPerSec": intr_s,
                    "contextSwitchesPerSec": ctx_s,
                    "forksPerSec": frk_s,
                    "procsRunning": prun,
                    "procsBlocked": pblk,
                    "healthy": pblk < 8 and frk_s < 2000,
                },
                "signals": rows_if,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "signals": []})
    if parsed.path == "/v1/live/host/memory-page-cache-and-slab" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "buckets": []})
        try:
            def _mg(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(float(r[0]["value"][1]) / (1024 ** 3), 2) if r else 0.0
            cached_g = _mg("node_memory_Cached_bytes")
            buf_g = _mg("node_memory_Buffers_bytes")
            srec_g = _mg("node_memory_SReclaimable_bytes")
            sunr_g = _mg("node_memory_SUnreclaim_bytes")
            pt_g = _mg("node_memory_PageTables_bytes")
            ks_g = _mg("node_memory_KernelStack_bytes")
            rows_ms = [
                {"bucket": "Page Cache (Cached)", "gib": cached_g, "reclaimable": True},
                {"bucket": "Slab Reclaimable (SReclaimable)", "gib": srec_g, "reclaimable": True},
                {"bucket": "Block Buffers (Buffers)", "gib": buf_g, "reclaimable": True},
                {"bucket": "Slab Unreclaimable (SUnreclaim)", "gib": sunr_g, "reclaimable": False},
                {"bucket": "Page Tables (PageTables)", "gib": pt_g, "reclaimable": False},
                {"bucket": "Kernel Stacks (KernelStack)", "gib": ks_g, "reclaimable": False},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "pageCacheGiB": cached_g,
                    "slabReclaimableGiB": srec_g,
                    "slabUnreclaimableGiB": sunr_g,
                    "pageTablesGiB": pt_g,
                    "healthy": sunr_g < 8.0 and pt_g < 4.0,
                },
                "buckets": rows_ms,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "buckets": []})
    if parsed.path == "/v1/live/host/network-interface-errors-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            nf = 'device!~"lo|veth.*|flannel.*|cni.*|cali.*|docker.*|br-.*"'
            up_r = _query_prom_instant(f"node_network_up{{{nf}}}") or []
            rx_r = _query_prom_instant(f"sum by (device) (increase(node_network_receive_errs_total{{{nf}}}[24h]))") or []
            tx_r = _query_prom_instant(f"sum by (device) (increase(node_network_transmit_errs_total{{{nf}}}[24h]))") or []
            up_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in up_r}
            rx_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in rx_r}
            tx_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in tx_r}
            devs = sorted(set(up_m) | set(rx_m) | set(tx_m))
            rows_ni = []
            tot_errs = up_cnt = 0
            for d in devs:
                if not d:
                    continue
                is_up = up_m.get(d, 0) >= 1
                if is_up:
                    up_cnt += 1
                re_c = rx_m.get(d, 0)
                te_c = tx_m.get(d, 0)
                tot_errs += re_c + te_c
                rows_ni.append({"device": d, "linkUp": is_up, "rxErrors24h": re_c, "txErrors24h": te_c})
            rows_ni.sort(key=lambda x: (not x["linkUp"], -(x["rxErrors24h"] + x["txErrors24h"]), x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "physicalNics": len(rows_ni),
                    "linksUp": up_cnt,
                    "totalErrors24h": tot_errs,
                    "healthy": up_cnt >= 1 and tot_errs == 0,
                },
                "interfaces": rows_ni,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/disk-queue-in-flight-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device=~"nvme[0-9]+n[0-9]+|sd[a-z]+|md[0-9]+"'
            q_r = _query_prom_instant(f"node_disk_io_now{{{df}}}") or []
            u_r = _query_prom_instant(f"rate(node_disk_io_time_seconds_total{{{df}}}[5m]) * 100") or []
            q_map = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in q_r}
            u_map = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 2) for r in u_r}
            devs = sorted(set(q_map) | set(u_map))
            rows_dq = [
                {"device": d, "inFlightQueue": q_map.get(d, 0), "busyUtilPct": u_map.get(d, 0.0)}
                for d in devs if d
            ]
            rows_dq.sort(key=lambda x: (-x["busyUtilPct"], -x["inFlightQueue"], x["device"]))
            max_u = max((x["busyUtilPct"] for x in rows_dq), default=0.0)
            max_q = max((x["inFlightQueue"] for x in rows_dq), default=0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesMonitored": len(rows_dq),
                    "maxBusyUtilPct": max_u,
                    "maxInFlightQueue": max_q,
                    "healthy": max_u < 80.0 and max_q < 32,
                },
                "devices": rows_dq[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/cpu-softirq-steal-watch" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "signals": []})
        try:
            m_r = _query_prom_instant("avg by (mode) (rate(node_cpu_seconds_total[5m])) * 100") or []
            mp = {str((r.get("metric") or {}).get("mode") or ""): round(float(r["value"][1]), 3) for r in m_r}
            irq_p = mp.get("irq", 0.0)
            sirq_p = mp.get("softirq", 0.0)
            stl_p = mp.get("steal", 0.0)
            iow_p = mp.get("iowait", 0.0)
            nice_p = mp.get("nice", 0.0)
            rows_sw = [
                {"signal": "Disk I/O Wait (iowait)", "pct": iow_p},
                {"signal": "Software Interrupts (softirq)", "pct": sirq_p},
                {"signal": "Hardware Interrupts (irq)", "pct": irq_p},
                {"signal": "Hypervisor CPU Steal (steal)", "pct": stl_p},
                {"signal": "Low-Priority Nice (nice)", "pct": nice_p},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "iowaitPct": iow_p,
                    "softirqPct": sirq_p,
                    "irqPct": irq_p,
                    "stealPct": stl_p,
                    "healthy": iow_p < 5.0 and sirq_p < 5.0 and stl_p < 2.0,
                },
                "signals": rows_sw,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "signals": []})
    if parsed.path == "/v1/live/host/memory-active-inactive-split" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "buckets": []})
        try:
            def _mai(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(float(r[0]["value"][1]), 2) if r else 0.0

            aa = _mai("max(node_memory_Active_anon_bytes) / 1073741824")
            ia = _mai("max(node_memory_Inactive_anon_bytes) / 1073741824")
            af = _mai("max(node_memory_Active_file_bytes) / 1073741824")
            if_g = _mai("max(node_memory_Inactive_file_bytes) / 1073741824")
            dirty_m = _mai("max(node_memory_Dirty_bytes) / 1048576")
            rows_ai = [
                {"bucket": "Active Anonymous (Process Heap)", "value": f"{aa} GiB"},
                {"bucket": "Inactive Anonymous", "value": f"{ia} GiB"},
                {"bucket": "Active File-Backed Cache", "value": f"{af} GiB"},
                {"bucket": "Inactive File-Backed Cache (Reclaimable)", "value": f"{if_g} GiB"},
                {"bucket": "Dirty Pages Pending Writeback", "value": f"{dirty_m} MiB"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "activeAnonGiB": aa,
                    "inactiveAnonGiB": ia,
                    "activeFileGiB": af,
                    "inactiveFileGiB": if_g,
                    "dirtyMiB": dirty_m,
                },
                "buckets": rows_ai,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "buckets": []})
    if parsed.path == "/v1/live/host/disk-space-free-gib" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
        try:
            filt = 'fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs",mountpoint!~"/var/lib/kubelet/.*"'
            av_r = _query_prom_instant(f"node_filesystem_avail_bytes{{{filt}}} / 1073741824") or []
            sz_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_size_bytes{{{filt}}} / 1073741824") or [])}
            rows_df = []
            for r in av_r:
                mt = r.get("metric") or {}
                mp = str(mt.get("mountpoint") or "")
                free_g = round(float(r["value"][1]), 2)
                tot_g = round(sz_m.get(mp, 0.0), 2)
                used_p = round(((tot_g - free_g) / tot_g) * 100.0, 1) if tot_g > 0 else 0.0
                rows_df.append({"mountpoint": mp, "device": str(mt.get("device") or ""), "fstype": str(mt.get("fstype") or ""), "freeGiB": free_g, "totalGiB": tot_g, "usedPct": used_p})
            rows_df.sort(key=lambda x: (-x["totalGiB"], x["mountpoint"]))
            root_free = next((x["freeGiB"] for x in rows_df if x["mountpoint"] == "/"), rows_df[0]["freeGiB"] if rows_df else 0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mountsCount": len(rows_df),
                    "rootFreeGiB": root_free,
                    "totalFreeGiB": round(sum(x["freeGiB"] for x in rows_df), 2),
                },
                "mounts": rows_df,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
    if parsed.path == "/v1/live/host/cpu-user-sys-iowait-ratio" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "modes": []})
        try:
            md_r = _query_prom_instant("avg by (mode) (rate(node_cpu_seconds_total[5m])) * 100") or []
            m_map = {str((r.get("metric") or {}).get("mode") or "unknown"): round(float(r["value"][1]), 2) for r in md_r}
            rows_cm = [{"mode": k, "pct": v} for k, v in sorted(m_map.items(), key=lambda kv: (-kv[1], kv[0]))]
            busy_pct = round(max(0.0, 100.0 - m_map.get("idle", 0.0)), 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "busyPct": busy_pct,
                    "userPct": m_map.get("user", 0.0),
                    "systemPct": m_map.get("system", 0.0),
                    "iowaitPct": m_map.get("iowait", 0.0),
                    "idlePct": m_map.get("idle", 0.0),
                },
                "modes": rows_cm,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "modes": []})
    if parsed.path == "/v1/live/host/network-socket-states" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "states": []})
        try:
            def _nss(expr: str) -> int:
                r = _query_prom_instant(expr) or []
                return int(round(float(r[0]["value"][1]))) if r else 0

            used = _nss("max(node_sockstat_sockets_used)")
            tcp_in = _nss("max(node_sockstat_TCP_inuse)")
            tcp_tw = _nss("max(node_sockstat_TCP_tw)")
            tcp_or = _nss("max(node_sockstat_TCP_orphan)")
            tcp_al = _nss("max(node_sockstat_TCP_alloc)")
            udp_in = _nss("max(node_sockstat_UDP_inuse)")
            rows_ss = [
                {"state": "Total Kernel Sockets Used", "count": used},
                {"state": "TCP Allocated (TCP_alloc)", "count": tcp_al},
                {"state": "TCP TIME_WAIT (TCP_tw)", "count": tcp_tw},
                {"state": "TCP Active In-Use (TCP_inuse)", "count": tcp_in},
                {"state": "TCP Orphan Sockets (TCP_orphan)", "count": tcp_or},
                {"state": "UDP Active In-Use (UDP_inuse)", "count": udp_in},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "socketsUsed": used,
                    "tcpInUse": tcp_in,
                    "tcpTimeWait": tcp_tw,
                    "tcpOrphan": tcp_or,
                    "udpInUse": udp_in,
                    "healthy": tcp_or < 100 and tcp_tw < 20000,
                },
                "states": rows_ss,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "states": []})
    if parsed.path == "/v1/live/host/disk-throughput-iops-top" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device=~"nvme.*|sd.*|md.*"'
            rb = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 2) for r in (_query_prom_instant(f"rate(node_disk_read_bytes_total{{{df}}}[5m]) / 1048576") or [])}
            wb = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 2) for r in (_query_prom_instant(f"rate(node_disk_written_bytes_total{{{df}}}[5m]) / 1048576") or [])}
            rows_dt = [
                {"device": d, "readMiBps": rb.get(d, 0.0), "writeMiBps": wb.get(d, 0.0), "totalMiBps": round(rb.get(d, 0.0) + wb.get(d, 0.0), 2)}
                for d in sorted(set(rb) | set(wb))
            ]
            rows_dt.sort(key=lambda x: (-x["totalMiBps"], x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesCount": len(rows_dt),
                    "totalReadMiBps": round(sum(x["readMiBps"] for x in rows_dt), 2),
                    "totalWriteMiBps": round(sum(x["writeMiBps"] for x in rows_dt), 2),
                    "peakDeviceMiBps": rows_dt[0]["totalMiBps"] if rows_dt else 0.0,
                },
                "devices": rows_dt[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/disk-filesystem-types" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "fstypes": []})
        try:
            cnt_m = {str((r.get("metric") or {}).get("fstype") or "unknown"): int(round(float(r["value"][1]))) for r in (_query_prom_instant('count by (fstype) (node_filesystem_size_bytes{mountpoint!~"/var/lib/kubelet/.*"})') or [])}
            gib_m = {str((r.get("metric") or {}).get("fstype") or "unknown"): round(float(r["value"][1]), 2) for r in (_query_prom_instant('sum by (fstype) (node_filesystem_size_bytes{mountpoint!~"/var/lib/kubelet/.*"}) / 1073741824') or [])}
            rows_ft = [
                {"fstype": ft, "mounts": cnt_m.get(ft, 0), "totalGiB": gib_m.get(ft, 0.0)}
                for ft in sorted(set(cnt_m) | set(gib_m))
            ]
            rows_ft.sort(key=lambda x: (-x["totalGiB"], -x["mounts"], x["fstype"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "fstypesCount": len(rows_ft),
                    "totalMounts": sum(x["mounts"] for x in rows_ft),
                    "totalCapacityGiB": round(sum(x["totalGiB"] for x in rows_ft), 1),
                },
                "fstypes": rows_ft,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "fstypes": []})
    if parsed.path == "/v1/live/host/memory-swap-and-zram" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _msz(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) / (1024.0 ** 3) if r else 0.0

            mt = round(_msz("max(node_memory_MemTotal_bytes)"), 2)
            ma = round(_msz("max(node_memory_MemAvailable_bytes)"), 2)
            st = round(_msz("max(node_memory_SwapTotal_bytes)"), 2)
            sf = round(_msz("max(node_memory_SwapFree_bytes)"), 2)
            su = round(max(0.0, st - sf), 2)
            ma_pct = round((ma / mt) * 100.0, 1) if mt > 0 else 0.0
            su_pct = round((su / st) * 100.0, 1) if st > 0 else 0.0
            rows_msz = [
                {"metric": "Physical RAM Total / Available", "value": f"{ma} / {mt} GiB ({ma_pct}% free)"},
                {"metric": "Physical RAM Used", "value": f"{round(max(0.0, mt - ma), 2)} GiB ({round(100.0 - ma_pct, 1)}%)"},
                {"metric": "Swap Total / Free", "value": f"{sf} / {st} GiB"},
                {"metric": "Swap Used", "value": f"{su} GiB ({su_pct}%)"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "memTotalGiB": mt,
                    "memAvailableGiB": ma,
                    "memFreePct": ma_pct,
                    "swapTotalGiB": st,
                    "swapUsedGiB": su,
                    "swapUsedPct": su_pct,
                    "healthy": ma_pct >= 15.0 and su_pct < 80.0,
                },
                "metrics": rows_msz,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/systemd-and-boot-age" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "details": []})
        try:
            bt_r = _query_prom_instant("max(node_boot_time_seconds)") or []
            un_r = _query_prom_instant("node_uname_info") or []
            bt_ts = float(bt_r[0]["value"][1]) if bt_r else 0.0
            now_ts = time.time()
            up_d = round(max(0.0, (now_ts - bt_ts) / 86400.0), 2) if bt_ts > 0 else 0.0
            bt_iso = datetime.fromtimestamp(bt_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if bt_ts > 0 else "—"
            um = (un_r[0].get("metric") or {}) if un_r else {}
            rel = str(um.get("release") or "unknown")
            mach = str(um.get("machine") or "x86_64")
            node_nm = str(um.get("nodename") or "node")
            rows_sb = [
                {"field": "Hostname / Arch", "value": f"{node_nm} ({mach})"},
                {"field": "Linux Kernel Release", "value": rel},
                {"field": "Last Boot Timestamp (UTC)", "value": bt_iso},
                {"field": "Continuous Uptime", "value": f"{up_d} days"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "hostname": node_nm,
                    "kernelRelease": rel,
                    "bootTimeUtc": bt_iso,
                    "uptimeDays": up_d,
                },
                "details": rows_sb,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "details": []})
    if parsed.path == "/v1/live/host/disk-io-latency-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            df = 'device=~"nvme.*|sd.*|md.*"'
            r_io = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"rate(node_disk_reads_completed_total{{{df}}}[5m])") or [])}
            w_io = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"rate(node_disk_writes_completed_total{{{df}}}[5m])") or [])}
            r_tm = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"rate(node_disk_read_time_seconds_total{{{df}}}[5m])") or [])}
            w_tm = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"rate(node_disk_write_time_seconds_total{{{df}}}[5m])") or [])}
            rows_dl = []
            for dev in sorted(set(r_io) | set(w_io)):
                ri, wi = r_io.get(dev, 0.0), w_io.get(dev, 0.0)
                tot_io = ri + wi
                tot_tm = r_tm.get(dev, 0.0) + w_tm.get(dev, 0.0)
                await_ms = round((tot_tm / tot_io) * 1000.0, 2) if tot_io > 0.01 else 0.0
                rows_dl.append({"device": dev, "readIops": round(ri, 1), "writeIops": round(wi, 1), "totalIops": round(tot_io, 1), "avgAwaitMs": await_ms})
            rows_dl.sort(key=lambda x: (-x["totalIops"], -x["avgAwaitMs"], x["device"]))
            pk_ms = max((x["avgAwaitMs"] for x in rows_dl), default=0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesCount": len(rows_dl),
                    "totalIops": round(sum(x["totalIops"] for x in rows_dl), 1),
                    "peakAwaitMs": pk_ms,
                    "healthy": pk_ms < 50.0,
                },
                "devices": rows_dl[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/kernel-entropy-and-load" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _kel(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            ent_a = int(round(_kel("max(node_entropy_available_bits)")))
            ent_p = int(round(_kel("max(node_entropy_pool_size_bits)"))) or 256
            ent_pct = round((ent_a / ent_p) * 100.0, 1)
            l1 = round(_kel("max(node_load1)"), 2)
            l5 = round(_kel("max(node_load5)"), 2)
            l15 = round(_kel("max(node_load15)"), 2)
            cores = max(1, int(round(_kel('count(node_cpu_seconds_total{mode="idle"})'))))
            l5_core = round(l5 / cores, 2)
            rows_el = [
                {"metric": "Kernel Entropy Available / Pool", "value": f"{ent_a} / {ent_p} bits ({ent_pct}%)"},
                {"metric": "1-Min Load Average (per core)", "value": f"{l1} ({round(l1 / cores, 2)}/core)"},
                {"metric": "5-Min Load Average (per core)", "value": f"{l5} ({l5_core}/core)"},
                {"metric": "15-Min Load Average (per core)", "value": f"{l15} ({round(l15 / cores, 2)}/core)"},
                {"metric": "Logical CPU Cores", "value": str(cores)},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "entropyBits": ent_a,
                    "entropyPct": ent_pct,
                    "load1": l1,
                    "load5": l5,
                    "load15": l15,
                    "load5PerCore": l5_core,
                    "cores": cores,
                    "healthy": ent_a >= 128 and l5_core < 2.0,
                },
                "metrics": rows_el,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/network-interface-bandwidth" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            nf = 'device!~"lo|veth.*|cni.*|flannel.*|cali.*|docker.*|br-.*"'
            rx_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in (_query_prom_instant(f"rate(node_network_receive_bytes_total{{{nf}}}[5m]) * 8 / 1000000") or [])}
            tx_m = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 3) for r in (_query_prom_instant(f"rate(node_network_transmit_bytes_total{{{nf}}}[5m]) * 8 / 1000000") or [])}
            up_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"node_network_up{{{nf}}}") or [])}
            rows_ni = []
            for dev in sorted(set(rx_m) | set(tx_m) | set(up_m)):
                rv, tv = rx_m.get(dev, 0.0), tx_m.get(dev, 0.0)
                rows_ni.append({"device": dev, "up": bool(up_m.get(dev, 0)), "rxMbps": rv, "txMbps": tv, "totalMbps": round(rv + tv, 3)})
            rows_ni.sort(key=lambda x: (not x["up"], -x["totalMbps"], x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "physicalNicsCount": len(rows_ni),
                    "nicsUpCount": sum(1 for x in rows_ni if x["up"]),
                    "totalRxMbps": round(sum(x["rxMbps"] for x in rows_ni), 2),
                    "totalTxMbps": round(sum(x["txMbps"] for x in rows_ni), 2),
                },
                "interfaces": rows_ni,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/cpu-context-switch-rate" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _ccs(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            ctx_s = round(_ccs("max(rate(node_context_switches_total[5m]))"), 1)
            frk_s = round(_ccs("max(rate(node_forks_total[5m]))"), 1)
            run_p = int(round(_ccs("max(node_procs_running)")))
            blk_p = int(round(_ccs("max(node_procs_blocked)")))
            rows_cs = [
                {"metric": "Context Switches / sec (5m)", "value": f"{ctx_s:,.1f}/s"},
                {"metric": "Process Forks / sec (5m)", "value": f"{frk_s:,.1f}/s"},
                {"metric": "Runnable Processes (procs_running)", "value": str(run_p)},
                {"metric": "I/O-Blocked Processes (procs_blocked)", "value": str(blk_p)},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "contextSwitchesPerSec": ctx_s,
                    "forksPerSec": frk_s,
                    "procsRunning": run_p,
                    "procsBlocked": blk_p,
                    "healthy": blk_p <= 4,
                },
                "metrics": rows_cs,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/disk-inode-pressure-summary" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
        try:
            filt = 'fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs",mountpoint!~"/var/lib/kubelet/.*"'
            sz = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_size_bytes{{{filt}}}") or [])}
            av = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_avail_bytes{{{filt}}}") or [])}
            ft = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_files{{{filt}}}") or [])}
            ff = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_files_free{{{filt}}}") or [])}
            rows_di = []
            for mp in sorted(sz):
                s_b, a_b = sz[mp], av.get(mp, 0.0)
                sp_pct = round(((s_b - a_b) / s_b) * 100.0, 1) if s_b > 0 else 0.0
                f_t, f_f = ft.get(mp, 0.0), ff.get(mp, 0.0)
                in_pct = round(((f_t - f_f) / f_t) * 100.0, 1) if f_t > 0 else 0.0
                rows_di.append({
                    "mountpoint": mp,
                    "sizeGiB": round(s_b / (1024.0 ** 3), 1),
                    "freeGiB": round(a_b / (1024.0 ** 3), 1),
                    "spaceUsedPct": sp_pct,
                    "inodeUsedPct": in_pct,
                })
            rows_di.sort(key=lambda x: (-x["spaceUsedPct"], -x["inodeUsedPct"]))
            pk_sp = max((x["spaceUsedPct"] for x in rows_di), default=0.0)
            pk_in = max((x["inodeUsedPct"] for x in rows_di), default=0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mountsChecked": len(rows_di),
                    "peakSpaceUsedPct": pk_sp,
                    "peakInodeUsedPct": pk_in,
                    "healthy": pk_sp < 85.0 and pk_in < 85.0,
                },
                "mounts": rows_di,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
    if parsed.path == "/v1/live/host/network-tcp-retransmits-detail" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _ntd(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            retr_s = round(_ntd("sum(rate(node_netstat_Tcp_RetransSegs[5m]))"), 3)
            out_s = round(_ntd("sum(rate(node_netstat_Tcp_OutSegs[5m]))"), 1)
            retr_pct = round((retr_s / out_s) * 100.0, 3) if out_s > 0 else 0.0
            in_err = int(round(_ntd("sum(increase(node_netstat_Tcp_InErrs[24h]))")))
            t_out = int(round(_ntd("sum(increase(node_netstat_TcpExt_TCPTimeouts[24h]))")))
            ovf = int(round(_ntd("sum(increase(node_netstat_TcpExt_ListenOverflows[24h]))")))
            udp_e = int(round(_ntd("sum(increase(node_netstat_Udp_InErrors[24h]))")))
            rows_td = [
                {"metric": "TCP Retransmit Ratio (5m)", "value": f"{retr_pct}% ({retr_s}/s of {out_s}/s)"},
                {"metric": "TCP Input Errors (24h)", "value": str(in_err)},
                {"metric": "TCP Timeouts (24h)", "value": str(t_out)},
                {"metric": "TCP Listen Overflows (24h)", "value": str(ovf)},
                {"metric": "UDP Input Errors (24h)", "value": str(udp_e)},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "retransmitRatioPct": retr_pct,
                    "retransPerSec": retr_s,
                    "tcpInErrs24h": in_err,
                    "tcpTimeouts24h": t_out,
                    "listenOverflows24h": ovf,
                    "udpInErrs24h": udp_e,
                    "healthy": retr_pct < 1.0 and in_err == 0 and udp_e == 0,
                },
                "metrics": rows_td,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/filesystem-readonly-errors" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
        try:
            ro_r = _query_prom_instant('node_filesystem_readonly{fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs",mountpoint!~"/var/lib/kubelet/.*"}') or []
            er_r = _query_prom_instant('node_filesystem_device_error{fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs",mountpoint!~"/var/lib/kubelet/.*"}') or []
            fd_r = _query_prom_instant("max(node_filefd_allocated)") or []
            er_map = {str((r.get("metric") or {}).get("mountpoint") or ""): int(round(float(r["value"][1]))) for r in er_r}
            rows_fs = []
            ro_cnt = err_cnt = 0
            for r in ro_r:
                mt = r.get("metric") or {}
                mp = str(mt.get("mountpoint") or "")
                ro_v = int(round(float(r["value"][1])))
                er_v = er_map.get(mp, 0)
                if ro_v:
                    ro_cnt += 1
                if er_v:
                    err_cnt += 1
                rows_fs.append({
                    "mountpoint": mp,
                    "device": str(mt.get("device") or ""),
                    "fstype": str(mt.get("fstype") or ""),
                    "readOnly": bool(ro_v),
                    "deviceError": bool(er_v),
                })
            rows_fs.sort(key=lambda x: (not x["readOnly"], not x["deviceError"], x["mountpoint"]))
            fd_alloc = int(round(float(fd_r[0]["value"][1]))) if fd_r else 0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "physicalMountsChecked": len(rows_fs),
                    "readOnlyCount": ro_cnt,
                    "deviceErrorCount": err_cnt,
                    "openFileDescriptors": fd_alloc,
                    "healthy": ro_cnt == 0 and err_cnt == 0,
                },
                "mounts": rows_fs,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
    if parsed.path == "/v1/live/host/memory-fragmentation-numa" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "regions": []})
        try:
            def _hmf(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(float(r[0]["value"][1]) / 1048576.0, 1) if r else 0.0

            mapped_m = _hmf("max(node_memory_Mapped_bytes)")
            kstack_m = _hmf("max(node_memory_KernelStack_bytes)")
            vmalloc_m = _hmf("max(node_memory_VmallocUsed_bytes)")
            unevict_m = _hmf("max(node_memory_Unevictable_bytes)")
            mlocked_m = _hmf("max(node_memory_Mlocked_bytes)")
            rows_mf = [
                {"region": "Memory-Mapped Files (Mapped)", "mib": mapped_m},
                {"region": "Kernel Vmalloc Used", "mib": vmalloc_m},
                {"region": "Kernel Thread Stacks (KernelStack)", "mib": kstack_m},
                {"region": "Unevictable Pages", "mib": unevict_m},
                {"region": "Pinned / Mlocked RAM", "mib": mlocked_m},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mappedMiB": mapped_m,
                    "kernelStackMiB": kstack_m,
                    "vmallocUsedMiB": vmalloc_m,
                    "unevictableMiB": unevict_m,
                    "mlockedMiB": mlocked_m,
                },
                "regions": rows_mf,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "regions": []})
    if parsed.path == "/v1/live/host/cpu-frequency-governor" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "cores": []})
        try:
            cur_f = {str((r.get("metric") or {}).get("cpu") or "0"): round(float(r["value"][1]) / 1e6, 1) for r in (_query_prom_instant("avg by (cpu) (node_cpu_scaling_frequency_hertz)") or [])}
            max_f = {str((r.get("metric") or {}).get("cpu") or "0"): round(float(r["value"][1]) / 1e6, 1) for r in (_query_prom_instant("max by (cpu) (node_cpu_scaling_frequency_max_hertz)") or [])}
            thr_r = _query_prom_instant("sum(increase(node_cpu_core_throttles_total[24h]))") or []
            thr_24h = int(round(float(thr_r[0]["value"][1]))) if thr_r else 0
            rows_fg = []
            for cid in sorted(cur_f, key=lambda s: int(s) if s.isdigit() else 999):
                cmhz = cur_f[cid]
                mmhz = max_f.get(cid, cmhz)
                pct = round((cmhz / mmhz) * 100.0, 1) if mmhz > 0 else 100.0
                rows_fg.append({"cpu": f"cpu{cid}", "currentMHz": cmhz, "maxMHz": mmhz, "turboPct": pct})
            avg_mhz = round(sum(x["currentMHz"] for x in rows_fg) / len(rows_fg), 1) if rows_fg else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "coresSampled": len(rows_fg),
                    "avgFreqMHz": avg_mhz,
                    "maxFreqMHz": max((x["currentMHz"] for x in rows_fg), default=0.0),
                    "thermalThrottles24h": thr_24h,
                    "healthy": thr_24h == 0,
                },
                "cores": rows_fg,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "cores": []})
    if parsed.path == "/v1/live/host/time-ntp-drift" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _qt(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            synced = _qt("min(node_timex_sync_status)") >= 1.0
            off_ms = round(abs(_qt("max(abs(node_timex_offset_seconds))")) * 1000.0, 3)
            max_err_ms = round(_qt("max(node_timex_maxerror_seconds)") * 1000.0, 2)
            est_err_ms = round(_qt("max(node_timex_estimated_error_seconds)") * 1000.0, 3)
            rows_nt2 = [
                {"metric": "NTP / Chrony Synchronized", "value": "YES" if synced else "NO"},
                {"metric": "Absolute Clock Offset (ms)", "value": off_ms},
                {"metric": "Estimated Error Bound (ms)", "value": est_err_ms},
                {"metric": "Max Error Bound (ms)", "value": max_err_ms},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "synchronized": synced,
                    "offsetMs": off_ms,
                    "estimatedErrorMs": est_err_ms,
                    "maxErrorMs": max_err_ms,
                    "healthy": synced and off_ms < 50.0,
                },
                "metrics": rows_nt2,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/cpu-temperatures-power" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "sensors": []})
        try:
            tr = _query_prom_instant("node_hwmon_temp_celsius") or []
            mx_r = _query_prom_instant("node_hwmon_temp_crit_celsius") or []
            crit_map = {(str((r.get("metric") or {}).get("chip") or ""), str((r.get("metric") or {}).get("sensor") or "")): round(float(r["value"][1]), 1) for r in mx_r}
            rows_tm = []
            for it in tr:
                m = it.get("metric") or {}
                chip, sens = str(m.get("chip") or "hwmon"), str(m.get("sensor") or "temp")
                cur = round(float(it["value"][1]), 1)
                crit = crit_map.get((chip, sens))
                head = round(crit - cur, 1) if crit is not None else None
                rows_tm.append({"chip": chip, "sensor": sens, "tempCelsius": cur, "critCelsius": crit, "headroomCelsius": head})
            rows_tm.sort(key=lambda x: -x["tempCelsius"])
            peak_c = rows_tm[0]["tempCelsius"] if rows_tm else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "sensorsCount": len(rows_tm),
                    "peakTempCelsius": peak_c,
                    "avgTempCelsius": round(sum(x["tempCelsius"] for x in rows_tm) / len(rows_tm), 1) if rows_tm else 0.0,
                    "healthy": peak_c < 85.0,
                },
                "sensors": rows_tm[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "sensors": []})
    if parsed.path == "/v1/live/host/disk-queue-utilization" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            dflt = 'device!~"loop.*|ram.*|dm-.*|sd[a-z]+[0-9]+|nvme[0-9]+n[0-9]+p[0-9]+"'
            busy_m = {str((r.get("metric") or {}).get("device") or ""): round(min(100.0, max(0.0, float(r["value"][1]) * 100.0)), 2) for r in (_query_prom_instant(f"max by (device) (rate(node_disk_io_time_seconds_total{{{dflt}}}[5m]))") or [])}
            q_now = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"max by (device) (node_disk_io_now{{{dflt}}})") or [])}
            rows_dq = [
                {"device": dv, "busyPct5m": busy_m.get(dv, 0.0), "inFlightQueue": q_now.get(dv, 0)}
                for dv in sorted(set(busy_m) | set(q_now)) if dv
            ]
            rows_dq.sort(key=lambda x: (-x["busyPct5m"], -x["inFlightQueue"]))
            peak_b = rows_dq[0]["busyPct5m"] if rows_dq else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesCount": len(rows_dq),
                    "peakBusyPct5m": peak_b,
                    "totalInFlightQueue": sum(x["inFlightQueue"] for x in rows_dq),
                    "saturatedOver80PctCount": sum(1 for x in rows_dq if x["busyPct5m"] >= 80.0),
                    "healthy": peak_b < 80.0,
                },
                "devices": rows_dq[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/vmstat-paging" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _qv(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(float(r[0]["value"][1]), 2) if r else 0.0

            pgf = _qv("sum(rate(node_vmstat_pgfault[5m]))")
            maj = _qv("sum(rate(node_vmstat_pgmajfault[5m]))")
            pin = _qv("sum(rate(node_vmstat_pgpgin[5m]))")
            pout = _qv("sum(rate(node_vmstat_pgpgout[5m]))")
            act_p = _qv("sum(node_memory_Active_bytes) / sum(node_memory_MemTotal_bytes) * 100")
            rows_vp = [
                {"metric": "Minor+Major Page Faults / sec (5m)", "value": pgf},
                {"metric": "Major Page Faults (Disk I/O) / sec (5m)", "value": maj},
                {"metric": "Pages Paged-In / sec (5m)", "value": pin},
                {"metric": "Pages Paged-Out / sec (5m)", "value": pout},
                {"metric": "Active Memory Ratio (%)", "value": f"{act_p}%"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "pgfaultPerSec": pgf,
                    "pgmajfaultPerSec": maj,
                    "pgpginPerSec": pin,
                    "pgpgoutPerSec": pout,
                    "activeMemPct": act_p,
                    "healthy": maj < 200.0,
                },
                "metrics": rows_vp,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/kernel-limits" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "ceilings": []})
        try:
            def _ql(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            ct_cur = int(round(_ql("sum(node_nf_conntrack_entries)")))
            ct_max = int(round(_ql("sum(node_nf_conntrack_entries_limit)")))
            fd_cur = int(round(_ql("sum(node_filefd_allocated)")))
            fd_max = int(round(_ql("sum(node_filefd_maximum)")))
            ent_cur = int(round(_ql("min(node_entropy_available_bits)")))
            ent_max = int(round(_ql("max(node_entropy_pool_size_bits)")))
            ct_pct = round((ct_cur / ct_max) * 100.0, 2) if ct_max > 0 else 0.0
            fd_pct = round((fd_cur / fd_max) * 100.0, 4) if fd_max > 0 else 0.0
            ent_pct = round((ent_cur / ent_max) * 100.0, 1) if ent_max > 0 else 100.0
            ceilings = [
                {"resource": "Netfilter Conntrack Table", "current": ct_cur, "limit": ct_max, "usedPct": ct_pct, "status": "warn" if ct_pct >= 70.0 else "ok"},
                {"resource": "Kernel File Descriptors", "current": fd_cur, "limit": fd_max, "usedPct": fd_pct, "status": "warn" if fd_pct >= 70.0 else "ok"},
                {"resource": "Kernel Entropy Pool (bits)", "current": ent_cur, "limit": ent_max, "usedPct": ent_pct, "status": "warn" if ent_cur < 128 else "ok"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "conntrackUsedPct": ct_pct,
                    "filefdUsedPct": fd_pct,
                    "entropyBits": ent_cur,
                    "healthy": ct_pct < 70.0 and fd_pct < 70.0 and ent_cur >= 128,
                },
                "ceilings": ceilings,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "ceilings": []})
    if parsed.path == "/v1/live/host/network-throughput-1h" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            nflt = 'device!~"lo|veth.*|cali.*|flannel.*|cni.*|br-.*|docker.*|tunl.*"'
            rx_mb = {str((r.get("metric") or {}).get("device") or ""): round((float(r["value"][1]) * 8.0) / 1e6, 2) for r in (_query_prom_instant(f"sum by (device) (rate(node_network_receive_bytes_total{{{nflt}}}[1h]))") or [])}
            tx_mb = {str((r.get("metric") or {}).get("device") or ""): round((float(r["value"][1]) * 8.0) / 1e6, 2) for r in (_query_prom_instant(f"sum by (device) (rate(node_network_transmit_bytes_total{{{nflt}}}[1h]))") or [])}
            rx_g = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) / (1024.0 ** 3), 2) for r in (_query_prom_instant(f"sum by (device) (increase(node_network_receive_bytes_total{{{nflt}}}[24h]))") or [])}
            tx_g = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) / (1024.0 ** 3), 2) for r in (_query_prom_instant(f"sum by (device) (increase(node_network_transmit_bytes_total{{{nflt}}}[24h]))") or [])}
            rows_nt = [
                {"device": d, "rxMbps1h": rx_mb.get(d, 0.0), "txMbps1h": tx_mb.get(d, 0.0), "rxGiB24h": rx_g.get(d, 0.0), "txGiB24h": tx_g.get(d, 0.0)}
                for d in sorted(set(rx_mb) | set(tx_mb)) if d
            ]
            rows_nt.sort(key=lambda x: -(x["rxGiB24h"] + x["txGiB24h"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "interfacesCount": len(rows_nt),
                    "totalRxMbps1h": round(sum(x["rxMbps1h"] for x in rows_nt), 2),
                    "totalTxMbps1h": round(sum(x["txMbps1h"] for x in rows_nt), 2),
                    "totalRxGiB24h": round(sum(x["rxGiB24h"] for x in rows_nt), 2),
                    "totalTxGiB24h": round(sum(x["txGiB24h"] for x in rows_nt), 2),
                },
                "interfaces": rows_nt[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/disk-inodes-detail" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
        try:
            fflt = 'fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"'
            tot_i = {str((r.get("metric") or {}).get("mountpoint") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"max by (mountpoint) (node_filesystem_files{{{fflt}}})") or [])}
            fre_i = {str((r.get("metric") or {}).get("mountpoint") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"max by (mountpoint) (node_filesystem_files_free{{{fflt}}})") or [])}
            rows_in = []
            for mp in sorted(tot_i):
                if not mp or tot_i[mp] <= 0:
                    continue
                ti = tot_i[mp]
                fi = fre_i.get(mp, 0)
                ui = max(0, ti - fi)
                up = round((ui / ti) * 100.0, 2)
                rows_in.append({"mountpoint": mp, "totalInodes": ti, "usedInodes": ui, "freeInodes": fi, "usedPct": up})
            rows_in.sort(key=lambda x: -x["usedPct"])
            peak_in = rows_in[0]["usedPct"] if rows_in else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mountsTracked": len(rows_in),
                    "peakInodeUsedPct": peak_in,
                    "totalInodesUsed": sum(x["usedInodes"] for x in rows_in),
                    "healthy": peak_in < 80.0,
                },
                "mounts": rows_in,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
    if parsed.path == "/v1/live/host/cpu-steal-iowait" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "modes": []})
        try:
            mr = _query_prom_instant("avg by (mode) (rate(node_cpu_seconds_total[1h])) * 100") or []
            m_map = {str((it.get("metric") or {}).get("mode") or "other"): round(max(0.0, float(it["value"][1])), 2) for it in mr}
            rows_cm = [{"mode": k, "pct1h": v} for k, v in sorted(m_map.items(), key=lambda kv: -kv[1])]
            iow = m_map.get("iowait", 0.0)
            stl = m_map.get("steal", 0.0)
            busy = round(max(0.0, 100.0 - m_map.get("idle", 0.0)), 2) if "idle" in m_map else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "busy1hPct": busy,
                    "user1hPct": m_map.get("user", 0.0),
                    "system1hPct": m_map.get("system", 0.0),
                    "iowait1hPct": iow,
                    "steal1hPct": stl,
                    "healthy": iow < 10.0 and stl < 5.0 and busy < 85.0,
                },
                "modes": rows_cm,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "modes": []})
    if parsed.path == "/v1/live/host/uptime-boot-audit" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "details": []})
        try:
            bt_r = _query_prom_instant("min(node_boot_time_seconds)") or []
            nt_r = _query_prom_instant("max(node_time_seconds)") or []
            un_r = _query_prom_instant("node_uname_info") or []
            os_r = _query_prom_instant("node_os_info") or []
            bt = float(bt_r[0]["value"][1]) if bt_r else 0.0
            nt = float(nt_r[0]["value"][1]) if nt_r else datetime.now(timezone.utc).timestamp()
            up_s = max(0.0, nt - bt) if bt > 0 else 0.0
            up_d = round(up_s / 86400.0, 2)
            boot_iso = datetime.fromtimestamp(bt, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if bt > 0 else "unknown"
            un_m = (un_r[0].get("metric") or {}) if un_r else {}
            os_m = (os_r[0].get("metric") or {}) if os_r else {}
            details = [
                {"field": "Hostname", "value": str(un_m.get("nodename") or "unknown")},
                {"field": "OS Release", "value": str(os_m.get("pretty_name") or os_m.get("name") or "Linux")},
                {"field": "Kernel Release", "value": str(un_m.get("release") or "unknown")},
                {"field": "Architecture", "value": str(un_m.get("machine") or "unknown")},
                {"field": "Last Boot (UTC)", "value": boot_iso},
                {"field": "Continuous Uptime", "value": f"{up_d} days ({round(up_s / 3600.0, 1)}h)"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "uptimeDays": up_d,
                    "bootTimestamp": boot_iso,
                    "kernelRelease": str(un_m.get("release") or ""),
                    "osPrettyName": str(os_m.get("pretty_name") or ""),
                    "rebootDriftOver90d": up_d > 90.0,
                },
                "details": details,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "details": []})
    if parsed.path == "/v1/live/host/disk-space-trends" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
        try:
            fflt = 'fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"'
            sz_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant(f"max by (mountpoint) (node_filesystem_size_bytes{{{fflt}}})") or [])}
            av_now = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant(f"max by (mountpoint) (node_filesystem_avail_bytes{{{fflt}}})") or [])}
            av_24h = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant(f"max by (mountpoint) (node_filesystem_avail_bytes{{{fflt}}} offset 24h)") or [])}
            rows_dt = []
            for mp in sorted(sz_m):
                if not mp or sz_m[mp] <= 0:
                    continue
                sz = sz_m[mp]
                av = av_now.get(mp, 0.0)
                used = max(0.0, sz - av)
                used_pct = round((used / sz) * 100.0, 1)
                prev_av = av_24h.get(mp, av)
                growth_day = round(prev_av - av, 2)
                head_85 = max(0.0, (sz * 0.85) - used)
                days_85 = round(head_85 / growth_day, 1) if growth_day > 0.05 else None
                rows_dt.append({
                    "mountpoint": mp,
                    "sizeGiB": round(sz, 1),
                    "usedPct": used_pct,
                    "growth24hGiB": growth_day,
                    "daysTo85Pct": days_85,
                })
            rows_dt.sort(key=lambda x: (-x["usedPct"], -(x["growth24hGiB"])))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mountsTracked": len(rows_dt),
                    "maxGrowth24hGiB": max((x["growth24hGiB"] for x in rows_dt), default=0.0),
                    "peakUsedPct": max((x["usedPct"] for x in rows_dt), default=0.0),
                    "urgentUnder14DaysCount": sum(1 for x in rows_dt if x["daysTo85Pct"] is not None and x["daysTo85Pct"] < 14.0),
                },
                "mounts": rows_dt,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
    if parsed.path == "/v1/live/host/context-switches" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _qs(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            ctxt = round(_qs("sum(rate(node_context_switches_total[5m]))"), 1)
            forks = round(_qs("sum(rate(node_forks_total[5m]))"), 1)
            prun = int(round(_qs("sum(node_procs_running)")))
            pblk = int(round(_qs("sum(node_procs_blocked)")))
            l1 = round(_qs("avg(node_load1)"), 2)
            l5 = round(_qs("avg(node_load5)"), 2)
            l15 = round(_qs("avg(node_load15)"), 2)
            cpus = max(1, int(round(_qs('count(node_cpu_seconds_total{mode="idle"})'))))
            l5_per_core = round(l5 / cpus, 2)
            rows_cs2 = [
                {"metric": "Context Switches / sec (5m)", "value": ctxt},
                {"metric": "Process Forks / sec (5m)", "value": forks},
                {"metric": "Runnable Procs (CPU Queue)", "value": prun},
                {"metric": "Blocked Procs (I/O Wait)", "value": pblk},
                {"metric": "Load Average (1m / 5m / 15m)", "value": f"{l1} / {l5} / {l15}"},
                {"metric": "5m Load per CPU Thread", "value": f"{l5_per_core} ({cpus} threads)"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "contextSwitchesPerSec": ctxt,
                    "forksPerSec": forks,
                    "procsRunning": prun,
                    "procsBlocked": pblk,
                    "load5PerCore": l5_per_core,
                    "cpuThreads": cpus,
                    "healthy": l5_per_core < 1.5 and pblk < 8,
                },
                "metrics": rows_cs2,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/memory-allocator" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "buckets": []})
        try:
            def _mg(metric: str) -> float:
                r = _query_prom_instant(f"sum(node_memory_{metric}_bytes)") or []
                return round(float(r[0]["value"][1]) / 1073741824.0, 2) if r else 0.0

            anon = _mg("AnonPages")
            cached = _mg("Cached")
            bufs = _mg("Buffers")
            slab = _mg("Slab")
            srec = _mg("SReclaimable")
            sunr = _mg("SUnreclaim")
            ptab = _mg("PageTables")
            shm = _mg("Shmem")
            buckets = [
                {"bucket": "AnonPages (App Heap/Stack)", "gib": anon},
                {"bucket": "Page Cache (Cached)", "gib": cached},
                {"bucket": "Kernel Slab Total", "gib": slab},
                {"bucket": "  └─ Slab Reclaimable", "gib": srec},
                {"bucket": "  └─ Slab Unreclaimable", "gib": sunr},
                {"bucket": "Block Buffers", "gib": bufs},
                {"bucket": "Shared Memory (Shmem/tmpfs)", "gib": shm},
                {"bucket": "Kernel PageTables", "gib": ptab},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "anonPagesGiB": anon,
                    "pageCacheGiB": cached,
                    "slabTotalGiB": slab,
                    "slabUnreclaimGiB": sunr,
                    "pageTablesGiB": ptab,
                    "shmemGiB": shm,
                    "healthy": sunr < 16.0 and ptab < 4.0,
                },
                "buckets": buckets,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "buckets": []})
    if parsed.path == "/v1/live/host/network-errors" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            nflt = 'device!~"lo|veth.*|cali.*|flannel.*|cni.*|br-.*|docker.*|tunl.*"'
            re_m = {str((r.get("metric") or {}).get("device") or ""): round(max(0.0, float(r["value"][1])), 1) for r in (_query_prom_instant(f"sum by (device) (increase(node_network_receive_errs_total{{{nflt}}}[24h]))") or [])}
            te_m = {str((r.get("metric") or {}).get("device") or ""): round(max(0.0, float(r["value"][1])), 1) for r in (_query_prom_instant(f"sum by (device) (increase(node_network_transmit_errs_total{{{nflt}}}[24h]))") or [])}
            rd_m = {str((r.get("metric") or {}).get("device") or ""): round(max(0.0, float(r["value"][1])), 1) for r in (_query_prom_instant(f"sum by (device) (increase(node_network_receive_drop_total{{{nflt}}}[24h]))") or [])}
            td_m = {str((r.get("metric") or {}).get("device") or ""): round(max(0.0, float(r["value"][1])), 1) for r in (_query_prom_instant(f"sum by (device) (increase(node_network_transmit_drop_total{{{nflt}}}[24h]))") or [])}
            up_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"max by (device) (node_network_up{{{nflt}}})") or [])}
            ifaces = sorted(set(re_m) | set(te_m) | set(up_m))
            rows_ne = [
                {
                    "device": d,
                    "linkUp": bool(up_m.get(d, 0)),
                    "rxErrs24h": re_m.get(d, 0.0),
                    "txErrs24h": te_m.get(d, 0.0),
                    "rxDrops24h": rd_m.get(d, 0.0),
                    "txDrops24h": td_m.get(d, 0.0),
                }
                for d in ifaces if d
            ]
            rows_ne.sort(key=lambda x: (-(x["rxErrs24h"] + x["txErrs24h"] + x["rxDrops24h"] + x["txDrops24h"]), not x["linkUp"], x["device"]))
            tot_errs = round(sum(x["rxErrs24h"] + x["txErrs24h"] for x in rows_ne), 1)
            tot_drps = round(sum(x["rxDrops24h"] + x["txDrops24h"] for x in rows_ne), 1)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "interfacesCount": len(rows_ne),
                    "linksUpCount": sum(1 for x in rows_ne if x["linkUp"]),
                    "totalErrors24h": tot_errs,
                    "totalDrops24h": tot_drps,
                    "healthy": tot_errs <= 0,
                },
                "interfaces": rows_ne[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/kernel-pressure" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "dimensions": []})
        try:
            def _qp(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return round(max(0.0, float(r[0]["value"][1])), 3) if r else 0.0

            cpu_some = _qp("sum(rate(node_pressure_cpu_waiting_seconds_total[5m])) * 100")
            mem_some = _qp("sum(rate(node_pressure_memory_waiting_seconds_total[5m])) * 100")
            mem_full = _qp("sum(rate(node_pressure_memory_stalled_seconds_total[5m])) * 100")
            io_some = _qp("sum(rate(node_pressure_io_waiting_seconds_total[5m])) * 100")
            io_full = _qp("sum(rate(node_pressure_io_stalled_seconds_total[5m])) * 100")
            dims = [
                {"dimension": "CPU Waiting (some)", "stallPct": cpu_some, "status": "warn" if cpu_some >= 25.0 else "ok"},
                {"dimension": "Memory Waiting (some)", "stallPct": mem_some, "status": "warn" if mem_some >= 5.0 else "ok"},
                {"dimension": "Memory Stalled (full)", "stallPct": mem_full, "status": "err" if mem_full >= 2.0 else "ok"},
                {"dimension": "Disk I/O Waiting (some)", "stallPct": io_some, "status": "warn" if io_some >= 10.0 else "ok"},
                {"dimension": "Disk I/O Stalled (full)", "stallPct": io_full, "status": "err" if io_full >= 5.0 else "ok"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "cpuSomePct": cpu_some,
                    "memSomePct": mem_some,
                    "memFullPct": mem_full,
                    "ioSomePct": io_some,
                    "ioFullPct": io_full,
                    "healthy": mem_full < 2.0 and io_full < 5.0 and cpu_some < 40.0,
                },
                "dimensions": dims,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "dimensions": []})
    if parsed.path == "/v1/live/host/cpu-load-balance" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "cores": []})
        try:
            cr = _query_prom_instant('100 - (avg by (cpu) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)') or []
            cores = []
            for it in cr:
                c_id = str((it.get("metric") or {}).get("cpu") or "0")
                busy = round(max(0.0, min(100.0, float(it["value"][1]))), 1)
                cores.append({"cpu": f"cpu{c_id}", "cpuIndex": int(c_id) if c_id.isdigit() else 0, "busyPct": busy})
            cores.sort(key=lambda x: -x["busyPct"])
            avg_b = round(sum(c["busyPct"] for c in cores) / len(cores), 1) if cores else 0.0
            max_b = cores[0]["busyPct"] if cores else 0.0
            min_b = cores[-1]["busyPct"] if cores else 0.0
            skew = round(max_b - min_b, 1)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "coresTotal": len(cores),
                    "avgBusyPct": avg_b,
                    "maxCoreBusyPct": max_b,
                    "minCoreBusyPct": min_b,
                    "coreSkewPct": skew,
                    "hottestCore": cores[0]["cpu"] if cores else "",
                    "healthy": max_b < 90.0,
                },
                "cores": cores,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "cores": []})
    if parsed.path == "/v1/live/host/tcp-buffers" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "metrics": []})
        try:
            def _qb(expr: str) -> float:
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0

            tcp_alloc = int(round(_qb("sum(node_sockstat_TCP_alloc)")))
            tcp_tw = int(round(_qb("sum(node_sockstat_TCP_tw)")))
            tcp_orph = int(round(_qb("sum(node_sockstat_TCP_orphan)")))
            udp_inuse = int(round(_qb("sum(node_sockstat_UDP_inuse)")))
            socks_used = int(round(_qb("sum(node_sockstat_sockets_used)")))
            dirty_mib = round(_qb("sum(node_memory_Dirty_bytes)") / 1048576.0, 2)
            wb_mib = round(_qb("sum(node_memory_Writeback_bytes)") / 1048576.0, 2)
            fds_alloc = int(round(_qb("sum(node_filefd_allocated)")))
            m_rows = [
                {"resource": "Total Allocated Sockets", "value": socks_used, "unit": "sockets"},
                {"resource": "TCP Allocated Sockets", "value": tcp_alloc, "unit": "sockets"},
                {"resource": "TCP TIME_WAIT Sockets", "value": tcp_tw, "unit": "sockets"},
                {"resource": "TCP Orphan Sockets", "value": tcp_orph, "unit": "sockets"},
                {"resource": "UDP Sockets In-Use", "value": udp_inuse, "unit": "sockets"},
                {"resource": "Kernel File Descriptors Allocated", "value": fds_alloc, "unit": "fds"},
                {"resource": "Dirty Page Cache", "value": dirty_mib, "unit": "MiB"},
                {"resource": "Active Writeback Pages", "value": wb_mib, "unit": "MiB"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "socketsUsed": socks_used,
                    "tcpAlloc": tcp_alloc,
                    "tcpTimeWait": tcp_tw,
                    "tcpOrphan": tcp_orph,
                    "udpInUse": udp_inuse,
                    "dirtyMiB": dirty_mib,
                    "writebackMiB": wb_mib,
                    "fdsAllocated": fds_alloc,
                    "healthy": tcp_orph < 2000 and dirty_mib < 2048.0,
                },
                "metrics": m_rows,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "metrics": []})
    if parsed.path == "/v1/live/host/io-bandwidth" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            dflt = 'device!~"loop.*|ram.*|dm-.*|sd[a-z]+[0-9]+|nvme[0-9]+n[0-9]+p[0-9]+"'
            r_mbs = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) / 1048576.0, 2) for r in (_query_prom_instant(f"sum by (device) (rate(node_disk_read_bytes_total{{{dflt}}}[5m]))") or [])}
            w_mbs = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) / 1048576.0, 2) for r in (_query_prom_instant(f"sum by (device) (rate(node_disk_written_bytes_total{{{dflt}}}[5m]))") or [])}
            m_ops = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 1) for r in (_query_prom_instant(f"sum by (device) (rate(node_disk_reads_merged_total{{{dflt}}}[5m]) + rate(node_disk_writes_merged_total{{{dflt}}}[5m]))") or [])}
            devs = sorted(set(r_mbs) | set(w_mbs))
            rows_bw = [
                {
                    "device": dv,
                    "readMiBps": r_mbs.get(dv, 0.0),
                    "writeMiBps": w_mbs.get(dv, 0.0),
                    "totalMiBps": round(r_mbs.get(dv, 0.0) + w_mbs.get(dv, 0.0), 2),
                    "mergedOpsPerSec": m_ops.get(dv, 0.0),
                }
                for dv in devs if dv
            ]
            rows_bw.sort(key=lambda x: -x["totalMiBps"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesCount": len(rows_bw),
                    "totalReadMiBps": round(sum(x["readMiBps"] for x in rows_bw), 2),
                    "totalWriteMiBps": round(sum(x["writeMiBps"] for x in rows_bw), 2),
                    "peakDeviceMiBps": rows_bw[0]["totalMiBps"] if rows_bw else 0.0,
                },
                "devices": rows_bw[:25],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/tcp-errors" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "counters": []})
        try:
            def _qnum(expr: str) -> float:
                res_q = _query_prom_instant(expr) or []
                if not res_q:
                    return 0.0
                try:
                    v = float(res_q[0]["value"][1])
                    return round(max(0.0, v), 1) if v == v else 0.0
                except (ValueError, TypeError):
                    return 0.0

            retrans = _qnum("sum(increase(node_netstat_Tcp_RetransSegs[1h]))")
            out_segs = _qnum("sum(increase(node_netstat_Tcp_OutSegs[1h]))")
            in_errs = _qnum("sum(increase(node_netstat_Tcp_InErrs[1h]))")
            listen_ovf = _qnum("sum(increase(node_netstat_TcpExt_ListenOverflows[1h]))")
            listen_drp = _qnum("sum(increase(node_netstat_TcpExt_ListenDrops[1h]))")
            tcp_tmo = _qnum("sum(increase(node_netstat_TcpExt_TCPTimeouts[1h]))")
            udp_errs = _qnum("sum(increase(node_netstat_Udp_InErrors[1h]))")
            retrans_pct = round((retrans / out_segs) * 100.0, 3) if out_segs > 0 else 0.0
            counters = [
                {"metric": "TCP Retransmitted Segments (1h)", "value": retrans, "status": "warn" if retrans_pct >= 1.0 else "ok"},
                {"metric": "TCP Outgoing Segments (1h)", "value": out_segs, "status": "ok"},
                {"metric": "TCP InErrs (1h)", "value": in_errs, "status": "err" if in_errs > 0 else "ok"},
                {"metric": "TCP ListenOverflows (1h)", "value": listen_ovf, "status": "warn" if listen_ovf > 100 else "ok"},
                {"metric": "TCP ListenDrops (1h)", "value": listen_drp, "status": "warn" if listen_drp > 100 else "ok"},
                {"metric": "TCP Timeouts (1h)", "value": tcp_tmo, "status": "warn" if tcp_tmo > 500 else "ok"},
                {"metric": "UDP InErrors (1h)", "value": udp_errs, "status": "err" if udp_errs > 0 else "ok"},
            ]
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "retransSegs1h": retrans,
                    "retransRatioPct": retrans_pct,
                    "tcpInErrs1h": in_errs,
                    "listenOverflows1h": listen_ovf,
                    "listenDrops1h": listen_drp,
                    "tcpTimeouts1h": tcp_tmo,
                    "udpInErrors1h": udp_errs,
                    "healthy": in_errs == 0 and udp_errs == 0 and retrans_pct < 1.0,
                },
                "counters": counters,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "counters": []})
    if parsed.path == "/v1/live/host/disk-latency" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            dflt = 'device!~"loop.*|ram.*|dm-.*"'
            r_ms = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) * 1000.0, 2) for r in (_query_prom_instant(f"max by (device) (rate(node_disk_read_time_seconds_total{{{dflt}}}[5m]) / clamp_min(rate(node_disk_reads_completed_total{{{dflt}}}[5m]), 0.01))") or [])}
            w_ms = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]) * 1000.0, 2) for r in (_query_prom_instant(f"max by (device) (rate(node_disk_write_time_seconds_total{{{dflt}}}[5m]) / clamp_min(rate(node_disk_writes_completed_total{{{dflt}}}[5m]), 0.01))") or [])}
            iops = {str((r.get("metric") or {}).get("device") or ""): round(float(r["value"][1]), 1) for r in (_query_prom_instant(f"sum by (device) (rate(node_disk_reads_completed_total{{{dflt}}}[5m]) + rate(node_disk_writes_completed_total{{{dflt}}}[5m]))") or [])}
            devs = sorted(set(r_ms) | set(w_ms) | set(iops))
            rows_dl = [
                {"device": dv, "readAwaitMs": r_ms.get(dv, 0.0), "writeAwaitMs": w_ms.get(dv, 0.0), "iops": iops.get(dv, 0.0)}
                for dv in devs if dv
            ]
            rows_dl.sort(key=lambda x: (-max(x["readAwaitMs"], x["writeAwaitMs"]), -x["iops"]))
            peak_ms = max((max(x["readAwaitMs"], x["writeAwaitMs"]) for x in rows_dl), default=0.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesCount": len(rows_dl),
                    "peakAwaitMs": peak_ms,
                    "totalIops": round(sum(x["iops"] for x in rows_dl), 1),
                    "healthy": peak_ms < 50.0,
                },
                "devices": rows_dl[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/interrupts" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "vectors": []})
        try:
            def _ir_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            irq_p = round(_ir_v('avg(rate(node_cpu_seconds_total{mode="irq"}[5m])) * 100'), 3)
            sirq_p = round(_ir_v('avg(rate(node_cpu_seconds_total{mode="softirq"}[5m])) * 100'), 3)
            hw_intr = round(_ir_v("sum(rate(node_intr_total[5m]))"), 1)
            vec_r = _query_prom_instant("topk(10, sum by (vec) (rate(node_softirqs_total[5m])))") or []
            vecs = [
                {"vector": str((it.get("metric") or {}).get("vec") or "other"), "ratePerSec": round(float(it["value"][1]), 1)}
                for it in vec_r
            ]
            vecs.sort(key=lambda x: -x["ratePerSec"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "irqCpuPct": irq_p,
                    "softirqCpuPct": sirq_p,
                    "hardwareIntrPerSec": hw_intr,
                    "totalSoftirqsPerSec": round(sum(v["ratePerSec"] for v in vecs), 1),
                    "healthy": (irq_p + sirq_p) < 15.0,
                },
                "vectors": vecs,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "vectors": []})
    if parsed.path == "/v1/live/host/swap-activity" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _sw_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            stot = _sw_v("sum(node_memory_SwapTotal_bytes)") / (1024 * 1024)
            sfree = _sw_v("sum(node_memory_SwapFree_bytes)") / (1024 * 1024)
            sused = max(0.0, stot - sfree)
            pin = round(_sw_v("sum(rate(node_vmstat_pswpin[5m]))"), 2)
            pout = round(_sw_v("sum(rate(node_vmstat_pswpout[5m]))"), 2)
            pgflt = round(_sw_v("sum(rate(node_vmstat_pgfault[5m]))"), 1)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "swapTotalMiB": round(stot, 1),
                    "swapUsedMiB": round(sused, 1),
                    "swapUsedPct": round((sused / stot) * 100.0, 1) if stot > 0 else 0.0,
                    "pagesInPerSec": pin,
                    "pagesOutPerSec": pout,
                    "pageFaultsPerSec": pgflt,
                    "thrashFree": (pin + pout) < 50.0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/commit-ratio" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _cr_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            cas = _cr_v("sum(node_memory_Committed_AS_bytes)")
            clm = _cr_v("sum(node_memory_CommitLimit_bytes)")
            mtot = _cr_v("sum(node_memory_MemTotal_bytes)")
            mavl = _cr_v("sum(node_memory_MemAvailable_bytes)")
            ratio = round((cas / clm) * 100.0, 1) if clm > 0 else 0.0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "committedAsGiB": round(cas / (1024 ** 3), 2),
                    "commitLimitGiB": round(clm / (1024 ** 3), 2),
                    "commitRatioPct": ratio,
                    "memTotalGiB": round(mtot / (1024 ** 3), 2),
                    "memAvailableGiB": round(mavl / (1024 ** 3), 2),
                    "healthy": (cas < mtot * 1.25 if mtot > 0 else True) and (mavl > mtot * 0.15 if mtot > 0 else True),
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/ephemeral-ports" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _ep_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            ct_e = int(round(_ep_v("sum(node_nf_conntrack_entries)")))
            ct_l = int(round(_ep_v("sum(node_nf_conntrack_entries_limit)")))
            ct_pct = round((ct_e / ct_l) * 100.0, 2) if ct_l > 0 else 0.0
            udp_u = int(round(_ep_v("sum(node_sockstat_UDP_inuse)")))
            ip_in = round(_ep_v("sum(rate(node_netstat_Ip_InReceives[5m]))"), 1)
            ip_out = round(_ep_v("sum(rate(node_netstat_Ip_OutRequests[5m]))"), 1)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "conntrackEntries": ct_e,
                    "conntrackLimit": ct_l,
                    "conntrackUsedPct": ct_pct,
                    "udpSocketsInUse": udp_u,
                    "ipInPps5m": ip_in,
                    "ipOutPps5m": ip_out,
                    "healthy": ct_pct < 75.0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/clocksource" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            cs_r = _query_prom_instant("node_time_clocksource_current_info") or []
            un_r = _query_prom_instant("node_uname_info") or []
            os_r = _query_prom_instant("node_os_info") or []
            clk = str((cs_r[0].get("metric") or {}).get("clocksource") or "unknown") if cs_r else "unknown"
            un_m = (un_r[0].get("metric") or {}) if un_r else {}
            os_m = (os_r[0].get("metric") or {}) if os_r else {}
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "clocksource": clk,
                    "optimalTsc": clk in ("tsc", "arch_sys_counter", "kvm-clock"),
                    "kernelRelease": str(un_m.get("release") or ""),
                    "machineArch": str(un_m.get("machine") or ""),
                    "osPrettyName": str(os_m.get("pretty_name") or os_m.get("name") or ""),
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/cpu-freq" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _cf_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            avg_mhz = round(_cf_v("avg(node_cpu_scaling_frequency_hertz)") / 1e6, 1)
            max_mhz = round(_cf_v("max(node_cpu_scaling_frequency_max_hertz)") / 1e6, 1)
            core_th = int(round(_cf_v("sum(increase(node_cpu_core_throttles_total[24h]))")))
            pkg_th = int(round(_cf_v("sum(increase(node_cpu_package_throttles_total[24h]))")))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "avgFreqMHz": avg_mhz,
                    "maxTurboMHz": max_mhz,
                    "coreThrottles24h": core_th,
                    "packageThrottles24h": pkg_th,
                    "thermalThrottleFree": (core_th + pkg_th) == 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/oom-watchdog" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _ow_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            oom7d = int(round(_ow_v("sum(increase(node_vmstat_oom_kill[7d]))")))
            slab_gb = round(_ow_v("sum(node_memory_Slab_bytes)") / (1024 ** 3), 2)
            srec_gb = round(_ow_v("sum(node_memory_SReclaimable_bytes)") / (1024 ** 3), 2)
            kstk_mb = round(_ow_v("sum(node_memory_KernelStack_bytes)") / (1024 * 1024), 1)
            ptbl_mb = round(_ow_v("sum(node_memory_PageTables_bytes)") / (1024 * 1024), 1)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "kernelOomKills7d": oom7d,
                    "slabGiB": slab_gb,
                    "slabReclaimableGiB": srec_gb,
                    "kernelStackMiB": kstk_mb,
                    "pageTablesMiB": ptbl_mb,
                    "healthy": oom7d == 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/ro-mounts" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "readonlyMounts": []})
        try:
            ro_r = _query_prom_instant('node_filesystem_readonly{fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"} == 1') or []
            err_r = _query_prom_instant('sum(node_filesystem_device_error{fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"})') or []
            tot_r = _query_prom_instant('count(node_filesystem_readonly{fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"})') or []
            ro_list = [
                {"mountpoint": str((it.get("metric") or {}).get("mountpoint") or ""), "fstype": str((it.get("metric") or {}).get("fstype") or ""), "device": str((it.get("metric") or {}).get("device") or "")}
                for it in ro_r
            ]
            dev_errs = int(round(float(err_r[0]["value"][1]))) if err_r else 0
            monitored = int(round(float(tot_r[0]["value"][1]))) if tot_r else 0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "filesystemsMonitored": monitored,
                    "readonlyRemountsCount": len(ro_list),
                    "deviceErrorsTotal": dev_errs,
                    "healthy": len(ro_list) == 0 and dev_errs == 0,
                },
                "readonlyMounts": ro_list[:30],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "readonlyMounts": []})
    if parsed.path == "/v1/live/host/net-stack" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _ns_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            sdrop = round(_ns_v("sum(rate(node_softnet_dropped_total[5m]))"), 3)
            ssqz = round(_ns_v("sum(rate(node_softnet_times_squeezed_total[5m]))"), 3)
            arp = int(round(_ns_v("sum(node_arp_entries)")))
            sock = int(round(_ns_v("sum(node_sockstat_sockets_used)")))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "softnetDroppedPerSec": sdrop,
                    "softnetSqueezedPerSec": ssqz,
                    "arpEntries": arp,
                    "socketsUsed": sock,
                    "healthy": sdrop <= 0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/disk-headroom" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "mounts": []})
        try:
            flt = 'fstype!~"tmpfs|squashfs|overlay|ramfs|fuse.*",mountpoint!~"/var/lib/kubelet/.*|/run/.*|/proc/.*|/sys/.*"'
            sz_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"max by (mountpoint) (node_filesystem_size_bytes{{{flt}}})") or [])}
            av_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"min by (mountpoint) (node_filesystem_avail_bytes{{{flt}}})") or [])}
            pr_m = {str((r.get("metric") or {}).get("mountpoint") or ""): float(r["value"][1]) for r in (_query_prom_instant(f"min by (mountpoint) (predict_linear(node_filesystem_avail_bytes{{{flt}}}[6h], 30*86400))") or [])}
            rows_dh = []
            for mp in sorted(sz_m):
                if not mp or sz_m[mp] <= 0:
                    continue
                sz_gb = sz_m[mp] / (1024 ** 3)
                av_gb = av_m.get(mp, 0.0) / (1024 ** 3)
                used_pct = round(((sz_gb - av_gb) / sz_gb) * 100.0, 1)
                pred_av = pr_m.get(mp)
                will_fill = bool(pred_av is not None and pred_av < 0)
                rows_dh.append({
                    "mountpoint": mp,
                    "sizeGiB": round(sz_gb, 1),
                    "availGiB": round(av_gb, 1),
                    "usedPct": used_pct,
                    "exhaustRisk30d": will_fill,
                })
            rows_dh.sort(key=lambda x: -x["usedPct"])
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mountsTotal": len(rows_dh),
                    "peakUsedPct": rows_dh[0]["usedPct"] if rows_dh else 0.0,
                    "exhaustRisk30dCount": sum(1 for x in rows_dh if x["exhaustRisk30d"]),
                },
                "mounts": rows_dh,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mounts": []})
    if parsed.path == "/v1/live/host/thermals-fds" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "sensors": []})
        try:
            temp_r = _query_prom_instant("node_hwmon_temp_celsius") or []
            fd_a_r = _query_prom_instant("max(node_filefd_allocated)") or []
            fd_m_r = _query_prom_instant("max(node_filefd_maximum)") or []
            sensors = []
            for it in temp_r:
                m = it.get("metric") or {}
                tc = round(float(it["value"][1]), 1)
                sensors.append({
                    "chip": str(m.get("chip") or "hwmon"),
                    "sensor": str(m.get("sensor") or "temp"),
                    "tempCelsius": tc,
                })
            sensors.sort(key=lambda x: -x["tempCelsius"])
            fd_alloc = int(round(float(fd_a_r[0]["value"][1]))) if fd_a_r else 0
            fd_max = int(round(float(fd_m_r[0]["value"][1]))) if fd_m_r else 0
            fd_pct = round((fd_alloc / fd_max) * 100.0, 3) if fd_max > 0 else 0.0
            peak_c = sensors[0]["tempCelsius"] if sensors else None
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "sensorsCount": len(sensors),
                    "peakTempCelsius": peak_c,
                    "fdAllocated": fd_alloc,
                    "fdMaximum": fd_max,
                    "fdUsedPct": fd_pct,
                    "healthy": (peak_c is None or peak_c < 85.0) and fd_pct < 75.0,
                },
                "sensors": sensors[:20],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "sensors": []})
    if parsed.path == "/v1/live/host/kernel-activity" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _ka_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            ent = int(round(_ka_v("min(node_entropy_available_bits)")))
            ctx = round(_ka_v("sum(rate(node_context_switches_total[5m]))"), 1)
            frk = round(_ka_v("sum(rate(node_forks_total[5m]))"), 1)
            intr = round(_ka_v("sum(rate(node_intr_total[5m]))"), 1)
            prun = int(round(_ka_v("sum(node_procs_running)")))
            pblk = int(round(_ka_v("sum(node_procs_blocked)")))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "entropyBits": ent,
                    "contextSwitchesPerSec": ctx,
                    "forksPerSec": frk,
                    "interruptsPerSec": intr,
                    "procsRunning": prun,
                    "procsBlocked": pblk,
                    "healthy": (ent == 0 or ent >= 256) and pblk < 20,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/systemd-health" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "failedUnits": []})
        try:
            failed_r = _query_prom_instant('node_systemd_unit_state{state="failed"} == 1') or []
            active_r = _query_prom_instant('count(node_systemd_unit_state{state="active"} == 1)') or []
            cores_r = _query_prom_instant('count(node_cpu_seconds_total{mode="idle"})') or []
            l1_r = _query_prom_instant("max(node_load1)") or []
            l5_r = _query_prom_instant("max(node_load5)") or []
            l15_r = _query_prom_instant("max(node_load15)") or []
            cores = max(1.0, float(cores_r[0]["value"][1])) if cores_r else 1.0
            l1 = round(float(l1_r[0]["value"][1]), 2) if l1_r else 0.0
            l5 = round(float(l5_r[0]["value"][1]), 2) if l5_r else 0.0
            l15 = round(float(l15_r[0]["value"][1]), 2) if l15_r else 0.0
            failed_units = sorted({str((it.get("metric") or {}).get("name") or "unknown") for it in failed_r})
            active_cnt = int(round(float(active_r[0]["value"][1]))) if active_r else 0
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "failedUnitsCount": len(failed_units),
                    "activeUnitsCount": active_cnt,
                    "systemdCollectorEnabled": bool(active_r or failed_r),
                    "cpuCores": int(round(cores)),
                    "load1": l1,
                    "load5": l5,
                    "load15": l15,
                    "load5PerCore": round(l5 / cores, 2),
                    "healthy": len(failed_units) == 0 and (l5 / cores) < 1.5,
                },
                "failedUnits": failed_units[:40],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "failedUnits": []})
    if parsed.path == "/v1/live/host/memory-pressure" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _mp_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            dirty_mb = round(_mp_v("sum(node_memory_Dirty_bytes)") / (1024 * 1024), 2)
            wb_mb = round(_mp_v("sum(node_memory_Writeback_bytes)") / (1024 * 1024), 2)
            swap_used_mb = round(max(0.0, _mp_v("sum(node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes)")) / (1024 * 1024), 2)
            maj_faults = round(_mp_v("sum(rate(node_vmstat_pgmajfault[5m]))"), 2)
            psi_mem = round(_mp_v("max(rate(node_pressure_memory_waiting_seconds_total[5m]))") * 100.0, 3)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "dirtyMiB": dirty_mb,
                    "writebackMiB": wb_mb,
                    "swapUsedMiB": swap_used_mb,
                    "majorPageFaultsPerSec": maj_faults,
                    "psiMemoryWaitingPct": psi_mem,
                    "healthy": psi_mem < 5.0 and maj_faults < 50.0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/tcp-states" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}})
        try:
            def _tcp_v(expr):
                r = _query_prom_instant(expr) or []
                return float(r[0]["value"][1]) if r else 0.0
            est = int(round(_tcp_v("sum(node_netstat_Tcp_CurrEstab)")))
            tw = int(round(_tcp_v("sum(node_sockstat_TCP_tw)")))
            orp = int(round(_tcp_v("sum(node_sockstat_TCP_orphan)")))
            alc = int(round(_tcp_v("sum(node_sockstat_TCP_alloc)")))
            retx = round(_tcp_v("sum(rate(node_netstat_Tcp_RetransSegs[5m]))"), 3)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "established": est,
                    "timeWait": tw,
                    "orphan": orp,
                    "allocated": alc,
                    "retransmitsPerSec": retx,
                    "healthy": orp < 500 and retx < 50.0,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}})
    if parsed.path == "/v1/live/host/disk-io" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "devices": []})
        try:
            rd = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (device) (rate(node_disk_read_bytes_total{device!~"loop.*|ram.*|dm-.*"}[5m]))') or [])}
            wr = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant('sum by (device) (rate(node_disk_written_bytes_total{device!~"loop.*|ram.*|dm-.*"}[5m]))') or [])}
            ut = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 100.0 for r in (_query_prom_instant('max by (device) (rate(node_disk_io_time_seconds_total{device!~"loop.*|ram.*|dm-.*"}[5m]))') or [])}
            qd = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) for r in (_query_prom_instant('max by (device) (node_disk_io_now{device!~"loop.*|ram.*|dm-.*"})') or [])}
            devs = sorted(set(rd) | set(wr) | set(ut) | set(qd))
            rows_d = []
            for dv in devs:
                if not dv:
                    continue
                rows_d.append({
                    "device": dv,
                    "readMiBPerSec": round(rd.get(dv, 0.0) / (1024 * 1024), 2),
                    "writeMiBPerSec": round(wr.get(dv, 0.0) / (1024 * 1024), 2),
                    "ioUtilPct": round(min(100.0, max(0.0, ut.get(dv, 0.0))), 2),
                    "queueDepth": int(round(qd.get(dv, 0.0))),
                })
            rows_d.sort(key=lambda x: (-x["ioUtilPct"], -(x["readMiBPerSec"] + x["writeMiBPerSec"]), x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "devicesCount": len(rows_d),
                    "totalReadMiBPerSec": round(sum(x["readMiBPerSec"] for x in rows_d), 2),
                    "totalWriteMiBPerSec": round(sum(x["writeMiBPerSec"] for x in rows_d), 2),
                    "peakIoUtilPct": max((x["ioUtilPct"] for x in rows_d), default=0.0),
                    "peakQueueDepth": max((x["queueDepth"] for x in rows_d), default=0),
                },
                "devices": rows_d[:24],
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "devices": []})
    if parsed.path == "/v1/live/host/cpu-breakdown" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "modes": {}})
        try:
            rows_cpu = _query_prom_instant("avg by (mode) (rate(node_cpu_seconds_total[5m])) * 100") or []
            modes: dict[str, float] = {}
            for item in rows_cpu:
                m = str((item.get("metric") or {}).get("mode") or "other")
                modes[m] = round(float(item["value"][1]), 2)
            idle_pct = modes.get("idle", 100.0 if not modes else 0.0)
            busy_pct = round(max(0.0, 100.0 - idle_pct), 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "busyPct": busy_pct,
                    "idlePct": round(idle_pct, 2),
                    "userPct": modes.get("user", 0.0),
                    "systemPct": modes.get("system", 0.0),
                    "iowaitPct": modes.get("iowait", 0.0),
                    "stealPct": modes.get("steal", 0.0),
                },
                "modes": modes,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "modes": {}})
    if parsed.path == "/v1/live/host/time-sync" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "clock": {}})
        try:
            def _ts_v(expr):
                rq = _query_prom_instant(expr) or []
                return float(rq[0]["value"][1]) if rq else None
            synced = _ts_v("min(node_timex_sync_status)")
            off_s = _ts_v("max(abs(node_timex_offset_seconds))")
            boot = _ts_v("min(node_boot_time_seconds)")
            now_t = _ts_v("max(node_time_seconds)") or time.time()
            up_days = round(max(0.0, (now_t - boot) / 86400.0), 2) if boot else None
            off_ms = round(off_s * 1000.0, 3) if off_s is not None else None
            is_ok = (synced is None or synced >= 1.0) and (off_ms is None or off_ms < 50.0)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "status": "synchronized" if is_ok else "drift-warning",
                "clock": {
                    "ntpSynced": bool(synced >= 1.0) if synced is not None else None,
                    "offsetMs": off_ms,
                    "uptimeDays": up_days,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "clock": {}})
    if parsed.path == "/v1/live/host/nics" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "interfaces": []})
        try:
            nf = 'device!~"lo|veth.*|cni.*|flannel.*|cali.*|docker.*|br-.*"'
            up_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"node_network_up{{{nf}}}") or [])}
            spd_m = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 8.0 / 1e6 for r in (_query_prom_instant(f"node_network_speed_bytes{{{nf}}}") or [])}
            rx_m = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 8.0 / 1e6 for r in (_query_prom_instant(f"rate(node_network_receive_bytes_total{{{nf}}}[5m])") or [])}
            tx_m = {str((r.get("metric") or {}).get("device") or ""): float(r["value"][1]) * 8.0 / 1e6 for r in (_query_prom_instant(f"rate(node_network_transmit_bytes_total{{{nf}}}[5m])") or [])}
            dr_m = {str((r.get("metric") or {}).get("device") or ""): int(round(float(r["value"][1]))) for r in (_query_prom_instant(f"increase(node_network_receive_drop_total{{{nf}}}[24h]) + increase(node_network_transmit_drop_total{{{nf}}}[24h])") or [])}
            devs = sorted(set(up_m.keys()) | set(rx_m.keys()) | set(tx_m.keys()))
            rows_nic = []
            for dv in devs:
                if not dv:
                    continue
                rx_mb = round(max(0.0, rx_m.get(dv, 0.0)), 2)
                tx_mb = round(max(0.0, tx_m.get(dv, 0.0)), 2)
                sp_mb = round(spd_m.get(dv, 0.0), 0) if spd_m.get(dv, 0.0) > 0 else None
                rows_nic.append({
                    "device": dv,
                    "up": up_m.get(dv, 1) == 1,
                    "speedMbps": int(sp_mb) if sp_mb else None,
                    "rxMbps": rx_mb,
                    "txMbps": tx_mb,
                    "drops24h": max(0, dr_m.get(dv, 0)),
                })
            rows_nic.sort(key=lambda x: (-(x["rxMbps"] + x["txMbps"]), x["device"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "interfacesCount": len(rows_nic),
                    "upCount": sum(1 for r in rows_nic if r["up"]),
                    "totalThroughputMbps": round(sum(r["rxMbps"] + r["txMbps"] for r in rows_nic), 2),
                    "totalDrops24h": sum(r["drops24h"] for r in rows_nic),
                },
                "interfaces": rows_nic,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "interfaces": []})
    if parsed.path == "/v1/live/host/filesystems" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "filesystems": []})
        try:
            filt = 'fstype=~"ext4|xfs|btrfs|zfs|ext3",mountpoint!~"/var/lib/kubelet/.*|/run/.*"'
            sz_m = {(str((r.get("metric") or {}).get("mountpoint") or ""), str((r.get("metric") or {}).get("fstype") or "")): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant(f"node_filesystem_size_bytes{{{filt}}}") or [])}
            av_m = {(str((r.get("metric") or {}).get("mountpoint") or ""), str((r.get("metric") or {}).get("fstype") or "")): float(r["value"][1]) / (1024.0 ** 3) for r in (_query_prom_instant(f"node_filesystem_avail_bytes{{{filt}}}") or [])}
            in_t = {(str((r.get("metric") or {}).get("mountpoint") or ""), str((r.get("metric") or {}).get("fstype") or "")): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_files{{{filt}}}") or [])}
            in_f = {(str((r.get("metric") or {}).get("mountpoint") or ""), str((r.get("metric") or {}).get("fstype") or "")): float(r["value"][1]) for r in (_query_prom_instant(f"node_filesystem_files_free{{{filt}}}") or [])}
            fs_rows = []
            for k, sz_g in sz_m.items():
                if sz_g <= 0:
                    continue
                av_g = av_m.get(k, 0.0)
                used_g = max(0.0, sz_g - av_g)
                used_pct = round(100.0 * used_g / sz_g, 1)
                itot = in_t.get(k, 0.0)
                ifree = in_f.get(k, 0.0)
                in_pct = round(100.0 * (itot - ifree) / itot, 1) if itot > 0 else 0.0
                st_fs = "critical" if (used_pct >= 85.0 or in_pct >= 85.0) else ("watch" if (used_pct >= 75.0 or in_pct >= 75.0) else "healthy")
                fs_rows.append({
                    "mountpoint": k[0], "fstype": k[1],
                    "sizeGiB": round(sz_g, 1), "usedGiB": round(used_g, 1), "availGiB": round(av_g, 1),
                    "spaceUsedPct": used_pct, "inodeUsedPct": in_pct, "status": st_fs,
                })
            fs_rows.sort(key=lambda x: (-max(x["spaceUsedPct"], x["inodeUsedPct"]), x["mountpoint"]))
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "summary": {
                    "mountsCount": len(fs_rows),
                    "maxSpaceUsedPct": max((r["spaceUsedPct"] for r in fs_rows), default=0.0),
                    "maxInodeUsedPct": max((r["inodeUsedPct"] for r in fs_rows), default=0.0),
                    "criticalCount": sum(1 for r in fs_rows if r["status"] == "critical"),
                },
                "filesystems": fs_rows,
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "filesystems": []})
    if parsed.path == "/v1/live/host/memory-breakdown" and method == "GET":
        if not prom_base:
            return self._send(200, {"available": False, "reason": "prometheus_url not configured", "memory": {}})
        try:
            def _mb_g(metric):
                rq = _query_prom_instant(f"sum({metric})") or []
                return round(float(rq[0]["value"][1]) / (1024.0 ** 3), 2) if rq else None
            tot = _mb_g("node_memory_MemTotal_bytes") or 0.0
            avail = _mb_g("node_memory_MemAvailable_bytes") or 0.0
            active = _mb_g("node_memory_Active_bytes")
            cached = _mb_g("node_memory_Cached_bytes")
            buffers = _mb_g("node_memory_Buffers_bytes")
            slab_rec = _mb_g("node_memory_SReclaimable_bytes")
            dirty = _mb_g("node_memory_Dirty_bytes")
            swap_t = _mb_g("node_memory_SwapTotal_bytes") or 0.0
            swap_f = _mb_g("node_memory_SwapFree_bytes") or 0.0
            used = round(max(0.0, tot - avail), 2)
            return self._send(200, {
                "available": True,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "memory": {
                    "totalGiB": tot,
                    "usedGiB": used,
                    "availableGiB": avail,
                    "usedPct": round(100.0 * used / tot, 1) if tot > 0 else 0.0,
                    "activeGiB": active,
                    "pageCacheGiB": cached,
                    "buffersGiB": buffers,
                    "slabReclaimableGiB": slab_rec,
                    "dirtyWritebackGiB": dirty,
                    "swapUsedGiB": round(max(0.0, swap_t - swap_f), 2),
                    "swapTotalGiB": swap_t,
                },
            })
        except Exception as exc:
            return self._send(200, {"available": False, "reason": str(exc), "memory": {}})
    return False
