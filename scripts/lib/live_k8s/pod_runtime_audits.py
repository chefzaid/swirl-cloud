#!/usr/bin/env python3
"""Pod runtime, scheduling, probe, image, resource, and lifecycle audits."""

from __future__ import annotations
import datetime as dt
from typing import Any
from live_k8s.common import LiveK8sError, MUTABLE_WORKLOAD_NAMESPACES, READABLE_NAMESPACES, _utc_now_iso, _valid_name


class PodRuntimeAuditsMixin:
    """Pod runtime, scheduling, probe, image, resource, and lifecycle audits."""

    def audit_pod_scheduling(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Classify live Pods by QoS class (Guaranteed/Burstable/BestEffort), PriorityClass, pending/init-stuck causes, and host-namespace flags."""
        if not self.available:
            return {"available": False, "summary": {}, "pendingPods": [], "bestEffortPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pendingPods": [], "bestEffortPods": []}
        qos_counts = {"Guaranteed": 0, "Burstable": 0, "BestEffort": 0}
        prio_counts: dict[str, int] = {}
        pending_pods = []
        best_effort = []
        host_net_cnt = total_active = 0
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if namespace and ns != namespace:
                continue
            spec = p.get("spec") or {}
            st = p.get("status") or {}
            phase = str(st.get("phase") or "")
            if phase in ("Succeeded", "Failed"):
                continue
            total_active += 1
            pname = str(meta.get("name") or "")
            qos = str(st.get("qosClass") or "BestEffort")
            qos_counts[qos] = qos_counts.get(qos, 0) + 1
            prio = str(spec.get("priorityClassName") or "(default)")
            prio_counts[prio] = prio_counts.get(prio, 0) + 1
            if spec.get("hostNetwork") or spec.get("hostPID"):
                host_net_cnt += 1
            if qos == "BestEffort":
                best_effort.append({"namespace": ns, "pod": pname, "priorityClass": prio, "phase": phase})
            if phase == "Pending":
                conds = st.get("conditions") or []
                sched_c = next((c for c in conds if c.get("type") == "PodScheduled"), {})
                pending_pods.append({
                    "namespace": ns,
                    "pod": pname,
                    "reason": str(sched_c.get("reason") or "Pending"),
                    "message": str(sched_c.get("message") or "")[:200],
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "activePods": total_active,
                "guaranteedPods": qos_counts.get("Guaranteed", 0),
                "burstablePods": qos_counts.get("Burstable", 0),
                "bestEffortPods": qos_counts.get("BestEffort", 0),
                "pendingPods": len(pending_pods),
                "hostNamespacePods": host_net_cnt,
                "priorityDistribution": [{"priorityClass": k, "pods": v} for k, v in sorted(prio_counts.items(), key=lambda kv: (-kv[1], kv[0]))],
            },
            "pendingPods": pending_pods[:30],
            "bestEffortPods": best_effort[:40],
        }

    def audit_pod_age(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit running pod runtime age across readable namespaces to flag stale >30d runtimes."""
        if not self.available:
            return {"available": False, "summary": {}, "oldestPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "oldestPods": []}
        from datetime import datetime as _dt, timezone as _tz  # noqa: PLC0415
        now_dt = _dt.now(_tz.utc)
        b_24h = b_7d = b_30d = b_stale = 0
        pods_out = []
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if namespace and ns != namespace:
                continue
            st = p.get("status") or {}
            phase = str(st.get("phase") or "")
            if phase != "Running":
                continue
            start_s = str(st.get("startTime") or meta.get("creationTimestamp") or "")
            age_d = 0.0
            if start_s:
                try:
                    age_d = round((now_dt - _dt.fromisoformat(start_s.replace("Z", "+00:00"))).total_seconds() / 86400.0, 1)
                except ValueError:
                    age_d = 0.0
            if age_d < 1.0:
                b_24h += 1
            elif age_d < 7.0:
                b_7d += 1
            elif age_d < 30.0:
                b_30d += 1
            else:
                b_stale += 1
            ctrs = (p.get("spec") or {}).get("containers") or []
            img = str(ctrs[0].get("image") or "") if ctrs else ""
            pods_out.append({
                "namespace": ns,
                "pod": str(meta.get("name") or ""),
                "ageDays": age_d,
                "startTime": start_s,
                "image": img.split("@")[0].split("/")[-1][:80],
                "stale": age_d >= 30.0,
                "canRecreate": ns in MUTABLE_WORKLOAD_NAMESPACES and bool(meta.get("ownerReferences")),
            })
        pods_out.sort(key=lambda x: (-x["ageDays"], x["namespace"], x["pod"]))
        max_age = pods_out[0]["ageDays"] if pods_out else 0.0
        avg_age = round(sum(x["ageDays"] for x in pods_out) / len(pods_out), 1) if pods_out else 0.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": len(pods_out),
                "under24h": b_24h,
                "days1to7": b_7d,
                "days7to30": b_30d,
                "staleOver30d": b_stale,
                "maxAgeDays": max_age,
                "avgAgeDays": avg_age,
            },
            "oldestPods": pods_out[:35],
        }

    def audit_pod_boot_times(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Compute container cold-start / boot durations (PodScheduled -> Ready seconds) across running pods."""
        if not self.available:
            return {"available": False, "summary": {}, "slowestPods": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)
        try:
            raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "slowestPods": []}
        from datetime import datetime as _dt  # noqa: PLC0415
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if ns_filter and ns != ns_filter:
                continue
            st = p.get("status") or {}
            if st.get("phase") != "Running":
                continue
            conds = {c.get("type"): c for c in (st.get("conditions") or []) if c.get("status") == "True"}
            t_sched = (conds.get("PodScheduled") or {}).get("lastTransitionTime") or meta.get("creationTimestamp")
            start_times = [
                str(((cs.get("state") or {}).get("running") or {}).get("startedAt") or "")
                for cs in (st.get("containerStatuses") or [])
                if ((cs.get("state") or {}).get("running") or {}).get("startedAt")
            ]
            t_ready = max(start_times) if start_times else (conds.get("Ready") or {}).get("lastTransitionTime")
            if not t_sched or not t_ready:
                continue
            try:
                sec = round(max(0.0, (_dt.fromisoformat(str(t_ready).replace("Z", "+00:00")) - _dt.fromisoformat(str(t_sched).replace("Z", "+00:00"))).total_seconds()), 1)
            except ValueError:
                continue
            if sec > 3600:
                continue
            rows.append({
                "namespace": ns,
                "pod": str(meta.get("name") or ""),
                "bootSeconds": sec,
                "status": "slow" if sec >= 60.0 else ("watch" if sec >= 25.0 else "fast"),
            })
        rows.sort(key=lambda x: (-x["bootSeconds"], x["namespace"], x["pod"]))
        secs = [r["bootSeconds"] for r in rows]
        avg_s = round(sum(secs) / len(secs), 1) if secs else 0.0
        p95_s = sorted(secs)[min(len(secs) - 1, int(len(secs) * 0.95))] if secs else 0.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsMeasured": len(rows),
                "avgBootSeconds": avg_s,
                "p95BootSeconds": p95_s,
                "maxBootSeconds": rows[0]["bootSeconds"] if rows else 0.0,
                "slowOver60s": sum(1 for r in rows if r["bootSeconds"] >= 60.0),
            },
            "slowestPods": rows[:30],
        }

    def audit_pod_volume_mounts(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit every live Pod volume and container volumeMount across readable namespaces."""
        if not self.available:
            return {"available": False, "summary": {}, "mounts": [], "riskFindings": []}
        ns_filter = _valid_name(namespace, "namespace") if namespace else None
        if ns_filter and ns_filter not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns_filter!r} is not readable by Console", status_code=403)
        raw = self._request("GET", f"/api/v1/namespaces/{ns_filter}/pods" if ns_filter else "/api/v1/pods")
        mounts = []
        risks = []
        counts = {"pvc": 0, "configMap": 0, "secret": 0, "emptyDir": 0, "hostPath": 0, "projected": 0, "other": 0}
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            phase = str((pod.get("status") or {}).get("phase") or "")
            if phase in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            spec = pod.get("spec") or {}
            vol_map: dict[str, tuple[str, str, bool]] = {}
            for v in (spec.get("volumes") or []):
                vname = str(v.get("name") or "")
                if "persistentVolumeClaim" in v:
                    vol_map[vname] = ("pvc", str((v["persistentVolumeClaim"] or {}).get("claimName") or ""), True)
                elif "configMap" in v:
                    vol_map[vname] = ("configMap", str((v["configMap"] or {}).get("name") or ""), True)
                elif "secret" in v:
                    vol_map[vname] = ("secret", str((v["secret"] or {}).get("secretName") or ""), True)
                elif "emptyDir" in v:
                    ed = v["emptyDir"] or {}
                    sz = str(ed.get("sizeLimit") or "")
                    vol_map[vname] = ("emptyDir", f"sizeLimit={sz}" if sz else "unbounded", bool(sz))
                elif "hostPath" in v:
                    vol_map[vname] = ("hostPath", str((v["hostPath"] or {}).get("path") or ""), True)
                elif "projected" in v:
                    vol_map[vname] = ("projected", "projected", True)
                else:
                    vol_map[vname] = ("other", "other", True)
            for c in (spec.get("containers") or []):
                cname = str(c.get("name") or "")
                for vm in (c.get("volumeMounts") or []):
                    vname = str(vm.get("name") or "")
                    vtype, vsrc, bounded = vol_map.get(vname, ("other", vname, True))
                    ro = bool(vm.get("readOnly"))
                    mpath = str(vm.get("mountPath") or "")
                    subp = str(vm.get("subPath") or "")
                    counts[vtype] = counts.get(vtype, 0) + 1
                    risk = "ok"
                    if vtype == "hostPath" and not ro:
                        risk = "writable-hostpath"
                    elif vtype == "emptyDir" and not bounded and not ro:
                        risk = "unbounded-emptydir"
                    rec = {
                        "namespace": ns,
                        "pod": pname,
                        "container": cname,
                        "volume": vname,
                        "type": vtype,
                        "source": vsrc,
                        "mountPath": mpath,
                        "subPath": subp,
                        "readOnly": ro,
                        "risk": risk,
                    }
                    mounts.append(rec)
                    if risk != "ok":
                        risks.append(rec)
        risk_rank = {"writable-hostpath": 0, "unbounded-emptydir": 1, "ok": 2}
        risks.sort(key=lambda x: (risk_rank.get(x["risk"], 9), x["namespace"], x["pod"], x["mountPath"]))
        mounts.sort(key=lambda x: (risk_rank.get(x["risk"], 9), x["namespace"], x["pod"], x["mountPath"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalMounts": len(mounts),
                "pvcMounts": counts["pvc"],
                "configMapMounts": counts["configMap"],
                "secretMounts": counts["secret"],
                "emptyDirMounts": counts["emptyDir"],
                "hostPathMounts": counts["hostPath"],
                "writableHostPathCount": sum(1 for r in risks if r["risk"] == "writable-hostpath"),
                "unboundedEmptyDirCount": sum(1 for r in risks if r["risk"] == "unbounded-emptydir"),
            },
            "riskFindings": risks[:80],
            "mounts": mounts[:200],
        }

    def audit_pod_dns_policies(self) -> dict[str, Any]:
        """Audit running Pod dnsPolicy and dnsConfig ndots settings across readable namespaces."""
        if not self.available:
            return {"available": False, "summary": {}, "byPolicy": [], "customNdots": []}
        raw = self._request("GET", "/api/v1/pods")
        pol_counts: dict[str, int] = {}
        custom_ndots = []
        tot = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            tot += 1
            spec = pod.get("spec") or {}
            pol = str(spec.get("dnsPolicy") or "ClusterFirst")
            pol_counts[pol] = pol_counts.get(pol, 0) + 1
            dcfg = spec.get("dnsConfig") or {}
            for opt in (dcfg.get("options") or []):
                if opt.get("name") == "ndots":
                    custom_ndots.append({
                        "namespace": ns,
                        "pod": str(meta.get("name") or ""),
                        "dnsPolicy": pol,
                        "ndots": str(opt.get("value") or ""),
                    })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsAudited": tot,
                "customNdotsCount": len(custom_ndots),
                "clusterFirstCount": pol_counts.get("ClusterFirst", 0),
                "hostNetDnsCount": pol_counts.get("ClusterFirstWithHostNet", 0),
            },
            "byPolicy": [{"policy": k, "count": v} for k, v in sorted(pol_counts.items(), key=lambda kv: (-kv[1], kv[0]))],
            "customNdots": custom_ndots[:40],
        }

    def audit_pod_qos_matrix(self) -> dict[str, Any]:
        """Audit per-namespace Pod QoS classes (Guaranteed, Burstable, BestEffort) for OOM-eviction protection."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": [], "bestEffortPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": [], "bestEffortPods": []}
        tot = guar = burst = best = 0
        ns_map: dict[str, dict[str, int]] = {}
        be_pods: list[dict[str, str]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            qos = str((p.get("status") or {}).get("qosClass") or "BestEffort")
            b = ns_map.setdefault(ns, {"pods": 0, "guaranteed": 0, "burstable": 0, "bestEffort": 0})
            b["pods"] += 1
            if qos == "Guaranteed":
                guar += 1
                b["guaranteed"] += 1
            elif qos == "Burstable":
                burst += 1
                b["burstable"] += 1
            else:
                best += 1
                b["bestEffort"] += 1
                be_pods.append({"namespace": ns, "pod": name})
        rows = [
            {
                "namespace": k,
                **v,
                "protectedPct": round(((v["guaranteed"] + v["burstable"]) / v["pods"]) * 100.0, 1) if v["pods"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["bestEffort"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsTotal": tot,
                "guaranteedCount": guar,
                "burstableCount": burst,
                "bestEffortCount": best,
                "protectedFromFirstEvictionPct": round(((guar + burst) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
            "bestEffortPods": be_pods[:40],
        }

    def audit_pod_ages(self) -> dict[str, Any]:
        """Audit running Pod uptime ages (days/hours), freshly churned (<1h) pods, and long-lived (>30d) stale-patch candidates."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        from datetime import datetime as _dt, timezone as _tz
        now = _dt.now(_tz.utc)
        rows: list[dict[str, Any]] = []
        fresh_1h = stale_30d = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ts_s = str((p.get("status") or {}).get("startTime") or meta.get("creationTimestamp") or "")
            age_h = 0.0
            if ts_s:
                try:
                    dt = _dt.fromisoformat(ts_s.replace("Z", "+00:00"))
                    age_h = max(0.0, (now - dt).total_seconds() / 3600.0)
                except ValueError:
                    pass
            age_d = round(age_h / 24.0, 2)
            if age_h < 1.0:
                fresh_1h += 1
            if age_d >= 30.0:
                stale_30d += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "pod": str(meta.get("name") or ""),
                "ageHours": round(age_h, 1),
                "ageDays": age_d,
                "startedAt": ts_s,
            })
        rows.sort(key=lambda x: -x["ageHours"])
        ages = sorted(r["ageDays"] for r in rows)
        med = ages[len(ages) // 2] if ages else 0.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsTotal": len(rows),
                "oldestPodDays": rows[0]["ageDays"] if rows else 0.0,
                "medianAgeDays": med,
                "freshUnder1hCount": fresh_1h,
                "staleOver30dCount": stale_30d,
            },
            "pods": rows[:60],
        }

    def audit_pod_dns_config(self) -> dict[str, Any]:
        """Audit running Pods for dnsPolicy, ndots tuning, and custom dnsConfig options to reduce CoreDNS amplification."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = tuned_ndots = custom_dns = cluster_first = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            dp = str(spec.get("dnsPolicy") or "ClusterFirst")
            dc = spec.get("dnsConfig") or {}
            opts = list(dc.get("options") or [])
            has_ndots = any(str(o.get("name") or "") == "ndots" and str(o.get("value") or "") not in ("", "5") for o in opts)
            b = ns_map.setdefault(ns, {"pods": 0, "clusterFirst": 0, "tunedNdots": 0, "customDnsConfig": 0})
            b["pods"] += 1
            if dp.startswith("ClusterFirst"):
                cluster_first += 1
                b["clusterFirst"] += 1
            if has_ndots:
                tuned_ndots += 1
                b["tunedNdots"] += 1
            if dc:
                custom_dns += 1
                b["customDnsConfig"] += 1
        rows = [{"namespace": k, **v} for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pods"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "clusterFirstCount": cluster_first,
                "tunedNdotsCount": tuned_ndots,
                "customDnsConfigCount": custom_dns,
                "defaultNdots5Count": max(0, tot - tuned_ndots),
            },
            "byNamespace": rows,
        }

    def audit_pod_restart_history(self) -> dict[str, Any]:
        """Forensic ledger of lifetime container restartCounts and lastState.terminated reasons/exitCodes across running Pods."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "containers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "containers": []}
        tot_ctrs = with_restarts = sum_restarts = oom_last = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pod = str(meta.get("name") or "")
            for cs in ((p.get("status") or {}).get("containerStatuses") or []):
                tot_ctrs += 1
                rc = int(cs.get("restartCount") or 0)
                sum_restarts += rc
                last_term = ((cs.get("lastState") or {}).get("terminated") or {})
                reason = str(last_term.get("reason") or "")
                exit_code = last_term.get("exitCode")
                if reason == "OOMKilled" or exit_code == 137:
                    oom_last += 1
                if rc > 0 or reason:
                    with_restarts += 1
                    rows.append({
                        "namespace": ns,
                        "pod": pod,
                        "container": str(cs.get("name") or ""),
                        "restarts": rc,
                        "lastReason": reason or "—",
                        "exitCode": exit_code if exit_code is not None else "—",
                        "finishedAt": str(last_term.get("finishedAt") or ""),
                    })
        rows.sort(key=lambda x: (-x["restarts"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_ctrs,
                "containersWithRestarts": with_restarts,
                "totalLifetimeRestarts": sum_restarts,
                "lastTerminatedOomCount": oom_last,
                "cleanZeroRestartPct": round(((tot_ctrs - with_restarts) / tot_ctrs) * 100.0, 1) if tot_ctrs else 100.0,
            },
            "containers": rows[:60],
        }

    def audit_pod_volume_types(self) -> dict[str, Any]:
        """Classify all volumes declared on running Pods by volume source type (PVC, ConfigMap, Secret, Projected, EmptyDir, HostPath, CSI)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "types": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "types": []}
        type_counts: dict[str, int] = {}
        type_ns: dict[str, set[str]] = {}
        known_keys = ("persistentVolumeClaim", "configMap", "secret", "projected", "emptyDir", "hostPath", "downwardAPI", "csi", "nfs")
        tot_vols = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                tot_vols += 1
                vtype = "other"
                for k in known_keys:
                    if v.get(k) is not None:
                        vtype = k
                        break
                type_counts[vtype] = type_counts.get(vtype, 0) + 1
                type_ns.setdefault(vtype, set()).add(ns)
        rows = [
            {
                "volumeType": k,
                "count": c,
                "sharePct": round((c / tot_vols) * 100.0, 1) if tot_vols else 0.0,
                "namespacesCount": len(type_ns.get(k, set())),
            }
            for k, c in sorted(type_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": tot_vols,
                "distinctTypesCount": len(rows),
                "pvcVolumesCount": type_counts.get("persistentVolumeClaim", 0),
                "emptyDirVolumesCount": type_counts.get("emptyDir", 0),
                "hostPathVolumesCount": type_counts.get("hostPath", 0),
            },
            "types": rows,
        }

    def audit_pod_readiness_gates(self) -> dict[str, Any]:
        """Audit Pod lifecycle conditions (PodScheduled, Initialized, ContainersReady, Ready) and custom readinessGates."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "failingPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "failingPods": []}
        tot = all_ready = custom_gates = failing_cnt = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            st = p.get("status") or {}
            phase = str(st.get("phase") or "")
            if phase in ("Succeeded",):
                continue
            tot += 1
            meta = p.get("metadata") or {}
            gates = list((p.get("spec") or {}).get("readinessGates") or [])
            if gates:
                custom_gates += 1
            conds = {str(c.get("type") or ""): str(c.get("status") or "") for c in (st.get("conditions") or [])}
            not_ok = [k for k in ("PodScheduled", "Initialized", "ContainersReady", "Ready") if conds.get(k) != "True"]
            if not not_ok:
                all_ready += 1
            else:
                failing_cnt += 1
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "phase": phase,
                    "failingConditions": ", ".join(not_ok),
                    "customGates": len(gates),
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "activePodsScanned": tot,
                "allConditionsTrueCount": all_ready,
                "failingConditionsCount": failing_cnt,
                "customReadinessGatesPods": custom_gates,
                "lifecycleReadinessPct": round((all_ready / tot) * 100.0, 1) if tot else 100.0,
            },
            "failingPods": rows[:50],
        }

    def audit_pod_termination_grace(self) -> dict[str, Any]:
        """Audit running Pods by terminationGracePeriodSeconds (0s SIGKILL risk, <30s short, 30s default, >30s extended drain)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "customPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "customPods": []}
        tot = zero_g = short_g = def_g = ext_g = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            meta = p.get("metadata") or {}
            spec = p.get("spec") or {}
            gp = spec.get("terminationGracePeriodSeconds")
            gp_i = 30 if gp is None else int(gp)
            if gp_i == 0:
                zero_g += 1
                tier = "zero-sigkill"
            elif gp_i < 30:
                short_g += 1
                tier = "short"
            elif gp_i == 30:
                def_g += 1
                tier = "default"
            else:
                ext_g += 1
                tier = "extended"
            if gp_i != 30:
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "graceSeconds": gp_i,
                    "tier": tier,
                })
        rows.sort(key=lambda x: (x["graceSeconds"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "zeroSecondSigkillCount": zero_g,
                "shortUnder30sCount": short_g,
                "default30sCount": def_g,
                "extendedOver30sCount": ext_g,
            },
            "customPods": rows[:60],
        }

    def audit_pod_phase_summary(self) -> dict[str, Any]:
        """Per-namespace Pod phase breakdown (Running, Pending, Succeeded, Failed, Unknown) and container readiness counts."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_p = run_p = pend_p = succ_p = fail_p = rdy_c = tot_c = 0
        for p in (raw.get("items") or []):
            tot_p += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            st = p.get("status") or {}
            ph = str(st.get("phase") or "Unknown")
            b = ns_map.setdefault(ns, {"pods": 0, "running": 0, "pending": 0, "succeeded": 0, "failed": 0, "readyContainers": 0, "totalContainers": 0})
            b["pods"] += 1
            if ph == "Running":
                run_p += 1
                b["running"] += 1
            elif ph == "Pending":
                pend_p += 1
                b["pending"] += 1
            elif ph == "Succeeded":
                succ_p += 1
                b["succeeded"] += 1
            elif ph == "Failed":
                fail_p += 1
                b["failed"] += 1
            if ph != "Succeeded":
                for cs in (st.get("containerStatuses") or []):
                    tot_c += 1
                    b["totalContainers"] += 1
                    if cs.get("ready"):
                        rdy_c += 1
                        b["readyContainers"] += 1
        rows = [{"namespace": k, **v} for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["failed"] + kv[1]["pending"]), -kv[1]["pods"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsTotal": tot_p,
                "runningCount": run_p,
                "pendingCount": pend_p,
                "succeededCount": succ_p,
                "failedCount": fail_p,
                "readyContainers": rdy_c,
                "totalContainers": tot_c,
                "containerReadyPct": round((rdy_c / tot_c) * 100.0, 1) if tot_c else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_image_digests(self) -> dict[str, Any]:
        """Per-namespace supply-chain audit of immutable @sha256: digest-pinned container images vs mutable tag references."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = pinned = latest_tag = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "digestPinned": 0, "tagOnly": 0, "latestTag": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                img = str(c.get("image") or "")
                tot += 1
                b["containers"] += 1
                if "@sha256:" in img:
                    pinned += 1
                    b["digestPinned"] += 1
                else:
                    b["tagOnly"] += 1
                    if img.endswith(":latest") or ":" not in img.rsplit("/", 1)[-1]:
                        latest_tag += 1
                        b["latestTag"] += 1
        rows = [
            {"namespace": k, **v, "digestPinnedPct": round((v["digestPinned"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0}
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["digestPinned"] / max(1, kv[1]["containers"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "digestPinnedCount": pinned,
                "tagOnlyCount": max(0, tot - pinned),
                "floatingLatestCount": latest_tag,
                "digestPinnedPct": round((pinned / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_annotations_audit(self) -> dict[str, Any]:
        """Audit running Pod observability, restart-trigger, checksum, and deprecated alpha seccomp annotations."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = prom_sc = restarted = checksum = alpha_sec = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            ann = meta.get("annotations") or {}
            b = ns_map.setdefault(ns, {"pods": 0, "promScrape": 0, "restartedAt": 0, "checksum": 0, "alphaSeccomp": 0})
            b["pods"] += 1
            if str(ann.get("prometheus.io/scrape") or "").lower() == "true":
                prom_sc += 1
                b["promScrape"] += 1
            if ann.get("kubectl.kubernetes.io/restartedAt"):
                restarted += 1
                b["restartedAt"] += 1
            if any(k.startswith("checksum/") for k in ann):
                checksum += 1
                b["checksum"] += 1
            if any(k.startswith("seccomp.security.alpha.kubernetes.io/") for k in ann):
                alpha_sec += 1
                b["alphaSeccomp"] += 1
        rows = [{"namespace": k, **v} for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pods"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "promScrapeAnnotated": prom_sc,
                "rolloutRestartedAnnotated": restarted,
                "checksumAnnotated": checksum,
                "deprecatedAlphaSeccompCount": alpha_sec,
            },
            "byNamespace": rows,
        }

    def audit_pod_serviceaccount_usage(self) -> dict[str, Any]:
        """Rank Pod ServiceAccount identities and measure dedicated vs shared 'default' ServiceAccount usage."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "serviceAccounts": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "serviceAccounts": []}
        sa_map: dict[tuple[str, str], int] = {}
        tot = def_pods = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sa = str((p.get("spec") or {}).get("serviceAccountName") or "default")
            if sa == "default":
                def_pods += 1
            sa_map[(ns, sa)] = sa_map.get((ns, sa), 0) + 1
        rows = [
            {"namespace": k[0], "serviceAccount": k[1], "pods": v, "isDefault": k[1] == "default"}
            for k, v in sorted(sa_map.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "distinctServiceAccounts": len(rows),
                "defaultSaPodsCount": def_pods,
                "dedicatedSaPct": round(((tot - def_pods) / tot) * 100.0, 1) if tot else 100.0,
            },
            "serviceAccounts": rows[:60],
        }

    def audit_pod_init_containers(self) -> dict[str, Any]:
        """Audit Pod initContainers, K8s native sidecar initContainers (restartPolicy=Always), and init failures."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "initContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "initContainers": []}
        pods_with_init = tot_init = native_sc = failed_init = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            spec = p.get("spec") or {}
            inits = list(spec.get("initContainers") or [])
            if not inits:
                continue
            pods_with_init += 1
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pod = str(meta.get("name") or "")
            st_map = {str(s.get("name") or ""): s for s in ((p.get("status") or {}).get("initContainerStatuses") or [])}
            for ic in inits:
                tot_init += 1
                cn = str(ic.get("name") or "")
                rp = str(ic.get("restartPolicy") or "")
                is_sc = rp == "Always"
                if is_sc:
                    native_sc += 1
                ist = st_map.get(cn) or {}
                rc = int(ist.get("restartCount") or 0)
                ok = bool(ist.get("ready")) or bool(((ist.get("state") or {}).get("terminated") or {}).get("exitCode") == 0)
                if not ok:
                    failed_init += 1
                rows.append({
                    "namespace": ns,
                    "pod": pod,
                    "initContainer": cn,
                    "nativeSidecar": is_sc,
                    "restarts": rc,
                    "completedOrReady": ok,
                })
        rows.sort(key=lambda x: (x["completedOrReady"], -x["restarts"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsWithInitContainers": pods_with_init,
                "initContainersTotal": tot_init,
                "nativeSidecarCount": native_sc,
                "failingOrPendingInitCount": failed_init,
            },
            "initContainers": rows[:60],
        }

    def audit_pod_ephemeral_containers(self) -> dict[str, Any]:
        """Security watchdog scanning running Pods for active or historical kubectl-debug ephemeralContainers."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "sessions": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "sessions": []}
        pods_sc = tot_ec = active_ec = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            pods_sc += 1
            ecs = list((p.get("spec") or {}).get("ephemeralContainers") or [])
            if not ecs:
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pod = str(meta.get("name") or "")
            st_map = {str(s.get("name") or ""): s for s in ((p.get("status") or {}).get("ephemeralContainerStatuses") or [])}
            for ec in ecs:
                tot_ec += 1
                en = str(ec.get("name") or "")
                is_run = bool(((st_map.get(en) or {}).get("state") or {}).get("running"))
                if is_run:
                    active_ec += 1
                rows.append({
                    "namespace": ns,
                    "pod": pod,
                    "ephemeralContainer": en,
                    "image": str(ec.get("image") or "")[:80],
                    "running": is_run,
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": pods_sc,
                "ephemeralContainersTotal": tot_ec,
                "activeDebugShellsCount": active_ec,
                "cleanNoDebugShells": active_ec == 0,
            },
            "sessions": rows[:50],
        }

    def audit_pod_node_distribution(self) -> dict[str, Any]:
        """Compare running/pending pod count per Node against status.allocatable.pods (kubelet maxPods ceiling)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "nodes": []}
        try:
            n_raw = self._request("GET", "/api/v1/nodes")
            p_raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "nodes": []}
        pod_cnt: dict[str, int] = {}
        unsched = 0
        for p in (p_raw.get("items") or []):
            ph = str((p.get("status") or {}).get("phase") or "")
            if ph in ("Succeeded", "Failed"):
                continue
            nn = str((p.get("spec") or {}).get("nodeName") or "")
            if nn:
                pod_cnt[nn] = pod_cnt.get(nn, 0) + 1
            else:
                unsched += 1
        rows: list[dict[str, Any]] = []
        tot_alloc = tot_used = 0
        for n in (n_raw.get("items") or []):
            nm = str((n.get("metadata") or {}).get("name") or "")
            alloc_p = int(str(((n.get("status") or {}).get("allocatable") or {}).get("pods") or "110"))
            used_p = pod_cnt.get(nm, 0)
            tot_alloc += alloc_p
            tot_used += used_p
            pct = round((used_p / alloc_p) * 100.0, 1) if alloc_p > 0 else 0.0
            rows.append({
                "node": nm,
                "activePods": used_p,
                "allocatablePods": alloc_p,
                "freeSlots": max(0, alloc_p - used_p),
                "densityPct": pct,
            })
        rows.sort(key=lambda x: -x["densityPct"])
        peak_d = rows[0]["densityPct"] if rows else 0.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "nodesTotal": len(rows),
                "activePodsScheduled": tot_used,
                "allocatablePodSlots": tot_alloc,
                "freePodSlots": max(0, tot_alloc - tot_used),
                "peakNodeDensityPct": peak_d,
                "unscheduledPods": unsched,
            },
            "nodes": rows,
        }

    def audit_pod_restart_policies(self) -> dict[str, Any]:
        """Classify active Pods by controller ownerKind (ReplicaSet, StatefulSet, DaemonSet, Job, Standalone) & restartPolicy."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byOwnerKind": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byOwnerKind": []}
        own_map: dict[str, int] = {}
        rp_map: dict[str, int] = {}
        tot = standalone = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") in ("Succeeded",):
                continue
            tot += 1
            owners = list((p.get("metadata") or {}).get("ownerReferences") or [])
            okind = str(owners[0].get("kind") or "Standalone") if owners else "Standalone"
            if okind == "Standalone":
                standalone += 1
            own_map[okind] = own_map.get(okind, 0) + 1
            rp = str((p.get("spec") or {}).get("restartPolicy") or "Always")
            rp_map[rp] = rp_map.get(rp, 0) + 1
        rows = [
            {"ownerKind": k, "pods": v, "sharePct": round((v / tot) * 100.0, 1) if tot else 0.0}
            for k, v in sorted(own_map.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "activePodsScanned": tot,
                "standaloneUnownedCount": standalone,
                "controllerManagedPct": round(((tot - standalone) / tot) * 100.0, 1) if tot else 100.0,
                "byRestartPolicy": rp_map,
            },
            "byOwnerKind": rows,
        }

    def audit_pod_pull_secrets_audit(self) -> dict[str, Any]:
        """Zero-secret audit of Pod imagePullSecrets references per namespace (names only, never Secret data)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = with_ps = 0
        ns_map: dict[str, dict[str, Any]] = {}
        uniq_names: set[str] = set()
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pss = [str(x.get("name") or "") for x in ((p.get("spec") or {}).get("imagePullSecrets") or []) if x.get("name")]
            b = ns_map.setdefault(ns, {"pods": 0, "withPullSecret": 0, "secretNames": set()})
            b["pods"] += 1
            if pss:
                with_ps += 1
                b["withPullSecret"] += 1
                for sn in pss:
                    b["secretNames"].add(sn)
                    uniq_names.add(f"{ns}/{sn}")
        rows = [
            {"namespace": k, "pods": v["pods"], "withPullSecret": v["withPullSecret"], "secretNames": ", ".join(sorted(v["secretNames"])) or "—"}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["withPullSecret"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "podsWithPullSecretCount": with_ps,
                "uniquePullSecretsCount": len(uniq_names),
            },
            "byNamespace": rows,
        }

    def audit_pod_startup_readiness(self) -> dict[str, Any]:
        """Measure Pod startup-to-Ready transition latency (Ready.lastTransitionTime - startTime) across running pods."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "slowestPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "slowestPods": []}
        def _parse_iso(ts: str) -> dt.datetime | None:
            s = str(ts or "").strip()
            if not s:
                return None
            try:
                return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
            except ValueError:
                return None
        samples: list[dict[str, Any]] = []
        restarted_excl = 0
        for p in (raw.get("items") or []):
            st = p.get("status") or {}
            if str(st.get("phase") or "") != "Running":
                continue
            if any(int(cs.get("restartCount") or 0) > 0 for cs in (st.get("containerStatuses") or [])):
                restarted_excl += 1
                continue
            start_dt = _parse_iso(str(st.get("startTime") or ""))
            ready_dt = None
            for cond in (st.get("conditions") or []):
                if cond.get("type") == "Ready" and cond.get("status") == "True":
                    ready_dt = _parse_iso(str(cond.get("lastTransitionTime") or ""))
                    break
            if start_dt and ready_dt:
                sec = max(0.0, (ready_dt - start_dt).total_seconds())
                meta = p.get("metadata") or {}
                samples.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "startupSec": round(sec, 1),
                    "containers": len((p.get("spec") or {}).get("containers") or []),
                })
        durs = sorted(x["startupSec"] for x in samples)
        p50 = durs[len(durs) // 2] if durs else 0.0
        p95 = durs[min(len(durs) - 1, int(len(durs) * 0.95))] if durs else 0.0
        slow_gt60 = sum(1 for x in durs if x > 60.0)
        samples.sort(key=lambda x: (-x["startupSec"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsMeasured": len(samples),
                "restartedExcludedCount": restarted_excl,
                "p50StartupSec": round(p50, 1),
                "p95StartupSec": round(p95, 1),
                "maxStartupSec": round(durs[-1], 1) if durs else 0.0,
                "slowOver60sCount": slow_gt60,
            },
            "slowestPods": samples[:25],
        }

    def audit_pod_termination_message_audit(self) -> dict[str, Any]:
        """Audit container terminationMessagePolicy (FallbackToLogsOnError vs File) per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = fallback_c = file_c = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "fallbackToLogs": 0, "fileOnly": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                pol = str(c.get("terminationMessagePolicy") or "File")
                if pol == "FallbackToLogsOnError":
                    fallback_c += 1
                    b["fallbackToLogs"] += 1
                else:
                    file_c += 1
                    b["fileOnly"] += 1
        rows = [
            {
                "namespace": k,
                "containers": v["containers"],
                "fallbackToLogs": v["fallbackToLogs"],
                "fileOnly": v["fileOnly"],
                "fallbackPct": round((v["fallbackToLogs"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["fallbackToLogs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "fallbackToLogsCount": fallback_c,
                "fileOnlyCount": file_c,
                "fallbackPct": round((fallback_c / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_resource_requests_efficiency(self) -> dict[str, Any]:
        """Per-namespace Pod spec CPU (mCPU) & RAM (MiB) requests/limits totals directly from K8s API."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        def _cpu_m(val: str) -> float:
            s = str(val or "").strip()
            if not s:
                return 0.0
            try:
                if s.endswith("m"):
                    return float(s[:-1])
                return float(s) * 1000.0
            except ValueError:
                return 0.0
        def _mem_mib(val: str) -> float:
            s = str(val or "").strip()
            if not s:
                return 0.0
            try:
                if s.endswith("Gi"):
                    return float(s[:-2]) * 1024.0
                if s.endswith("Mi"):
                    return float(s[:-2])
                if s.endswith("Ki"):
                    return float(s[:-2]) / 1024.0
                if s.endswith("G"):
                    return float(s[:-1]) * 953.67
                if s.endswith("M"):
                    return float(s[:-1]) * 0.95367
                return float(s) / 1048576.0
            except ValueError:
                return 0.0
        ns_map: dict[str, dict[str, Any]] = {}
        tot_cpu_r = tot_cpu_l = tot_mem_r = tot_mem_l = 0.0
        missing_req = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"namespace": ns, "containers": 0, "cpuReqM": 0.0, "cpuLimM": 0.0, "memReqMiB": 0.0, "memLimMiB": 0.0, "missingReq": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                b["containers"] += 1
                res = c.get("resources") or {}
                reqs = res.get("requests") or {}
                lims = res.get("limits") or {}
                cr, cl = _cpu_m(reqs.get("cpu")), _cpu_m(lims.get("cpu"))
                mr, ml = _mem_mib(reqs.get("memory")), _mem_mib(lims.get("memory"))
                if cr <= 0 or mr <= 0:
                    b["missingReq"] += 1
                    missing_req += 1
                b["cpuReqM"] += cr
                b["cpuLimM"] += cl
                b["memReqMiB"] += mr
                b["memLimMiB"] += ml
                tot_cpu_r += cr
                tot_cpu_l += cl
                tot_mem_r += mr
                tot_mem_l += ml
        rows = [
            {
                "namespace": v["namespace"],
                "containers": v["containers"],
                "cpuReqM": int(round(v["cpuReqM"])),
                "cpuLimM": int(round(v["cpuLimM"])),
                "memReqMiB": int(round(v["memReqMiB"])),
                "memLimMiB": int(round(v["memLimMiB"])),
                "missingReq": v["missingReq"],
            }
            for v in sorted(ns_map.values(), key=lambda x: (-x["memReqMiB"], -x["cpuReqM"], x["namespace"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesCount": len(rows),
                "totalCpuReqCores": round(tot_cpu_r / 1000.0, 2),
                "totalCpuLimCores": round(tot_cpu_l / 1000.0, 2),
                "totalMemReqGiB": round(tot_mem_r / 1024.0, 2),
                "totalMemLimGiB": round(tot_mem_l / 1024.0, 2),
                "missingRequestsCount": missing_req,
            },
            "byNamespace": rows,
        }

    def audit_pod_env_var_density(self) -> dict[str, Any]:
        """Zero-secret audit of container env var counts and envFrom Secret/ConfigMap coupling per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot_c = tot_env = tot_ef = over50 = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "envKeys": 0, "envFromRefs": 0, "maxEnvInCtr": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                b["containers"] += 1
                ec = len(c.get("env") or [])
                efc = len(c.get("envFrom") or [])
                tot_env += ec
                tot_ef += efc
                b["envKeys"] += ec
                b["envFromRefs"] += efc
                if ec > b["maxEnvInCtr"]:
                    b["maxEnvInCtr"] = ec
                if ec > 50:
                    over50 += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["envKeys"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "totalEnvKeys": tot_env,
                "totalEnvFromRefs": tot_ef,
                "containersOver50Env": over50,
                "avgEnvPerContainer": round(tot_env / tot_c, 1) if tot_c else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_image_registries_breakdown(self) -> dict[str, Any]:
        """Group running container images by upstream registry host & classify private/sovereign vs public registries."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "registries": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "registries": []}
        pub_regs = {"docker.io", "ghcr.io", "quay.io", "registry.k8s.io", "gcr.io", "k8s.gcr.io", "mcr.microsoft.com", "public.ecr.aws", "registry.gitlab.com", "docker.elastic.co"}
        reg_map: dict[str, dict[str, Any]] = {}
        tot_c = priv_c = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            for c in ((p.get("spec") or {}).get("containers") or []):
                img = str(c.get("image") or "").strip()
                if not img:
                    continue
                tot_c += 1
                first = img.split("/", 1)[0] if "/" in img else ""
                reg = first if ("." in first or ":" in first or first == "localhost") else "docker.io"
                scope = "public" if reg in pub_regs else "private"
                if scope == "private":
                    priv_c += 1
                b = reg_map.setdefault(reg, {"registry": reg, "scope": scope, "containers": 0, "images": set()})
                b["containers"] += 1
                b["images"].add(img)
        rows = [
            {"registry": v["registry"], "scope": v["scope"], "containers": v["containers"], "uniqueImages": len(v["images"])}
            for v in sorted(reg_map.values(), key=lambda x: (-x["containers"], x["registry"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "registriesCount": len(rows),
                "containersScanned": tot_c,
                "privateRegistryContainers": priv_c,
                "privateSharePct": round((priv_c / tot_c) * 100.0, 1) if tot_c else 0.0,
            },
            "registries": rows,
        }

    def audit_pod_volumes_projected_audit(self) -> dict[str, Any]:
        """Audit Pod projected volumes (serviceAccountToken/downwardAPI/configMap) vs raw Secret volume mounts."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot_proj = tot_sec = tot_cm = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"pods": 0, "projectedVols": 0, "rawSecretVols": 0, "configMapVols": 0})
            b["pods"] += 1
            for v in ((p.get("spec") or {}).get("volumes") or []):
                if v.get("projected") is not None:
                    tot_proj += 1
                    b["projectedVols"] += 1
                if v.get("secret") is not None:
                    tot_sec += 1
                    b["rawSecretVols"] += 1
                if v.get("configMap") is not None:
                    tot_cm += 1
                    b["configMapVols"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["projectedVols"], -kv[1]["rawSecretVols"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesCount": len(rows),
                "projectedVolumesTotal": tot_proj,
                "rawSecretVolumesTotal": tot_sec,
                "configMapVolumesTotal": tot_cm,
            },
            "byNamespace": rows,
        }

    def audit_pod_security_context_coverage(self) -> dict[str, Any]:
        """Holistic per-namespace Pod+Container SecurityContext score (nonRoot, dropALL, noPrivEsc, seccomp, fsGroup)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_pts = tot_max = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            psc = (p.get("spec") or {}).get("securityContext") or {}
            pod_nr = bool(psc.get("runAsNonRoot") is True)
            pod_sc = bool((psc.get("seccompProfile") or {}).get("type") in ("RuntimeDefault", "Localhost"))
            pod_fg = psc.get("fsGroup") is not None
            b = ns_map.setdefault(ns, {"containers": 0, "points": 0, "maxPoints": 0, "withFsGroup": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                csc = c.get("securityContext") or {}
                pts = 0
                if bool(csc.get("runAsNonRoot") is True) or pod_nr:
                    pts += 1
                if csc.get("allowPrivilegeEscalation") is False:
                    pts += 1
                if "ALL" in [str(x).upper() for x in ((csc.get("capabilities") or {}).get("drop") or [])]:
                    pts += 1
                if bool((csc.get("seccompProfile") or {}).get("type") in ("RuntimeDefault", "Localhost")) or pod_sc:
                    pts += 1
                if pod_fg:
                    pts += 1
                    b["withFsGroup"] += 1
                b["containers"] += 1
                b["points"] += pts
                b["maxPoints"] += 5
                tot_pts += pts
                tot_max += 5
        rows = [
            {
                "namespace": k,
                "containers": v["containers"],
                "withFsGroup": v["withFsGroup"],
                "scorePct": round((v["points"] / v["maxPoints"]) * 100.0, 1) if v["maxPoints"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["points"] / max(1, kv[1]["maxPoints"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesCount": len(rows),
                "fleetSecurityScorePct": round((tot_pts / tot_max) * 100.0, 1) if tot_max else 100.0,
                "namespacesOver80Pct": sum(1 for r in rows if r["scorePct"] >= 80.0),
            },
            "byNamespace": rows,
        }

    def audit_pod_qos_eviction_risk(self) -> dict[str, Any]:
        """Identify BestEffort pods (first to be OOM-evicted) & Guaranteed/Burstable/BestEffort fleet protection %."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "bestEffortPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "bestEffortPods": []}
        guar = burst = best = 0
        be_pods: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            st = p.get("status") or {}
            if str(st.get("phase") or "") != "Running":
                continue
            qos = str(st.get("qosClass") or "BestEffort")
            if qos == "Guaranteed":
                guar += 1
            elif qos == "Burstable":
                burst += 1
            else:
                best += 1
                m = p.get("metadata") or {}
                be_pods.append({
                    "namespace": str(m.get("namespace") or ""),
                    "pod": str(m.get("name") or ""),
                    "containers": len((p.get("spec") or {}).get("containers") or []),
                    "qosClass": qos,
                })
        be_pods.sort(key=lambda x: (x["namespace"], x["pod"]))
        tot = guar + burst + best
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsTotal": tot,
                "guaranteedCount": guar,
                "burstableCount": burst,
                "bestEffortCount": best,
                "protectedPct": round(((guar + burst) / tot) * 100.0, 1) if tot else 100.0,
            },
            "bestEffortPods": be_pods[:40],
        }

    def audit_pod_restart_velocity_by_ns(self) -> dict[str, Any]:
        """Per-namespace lifetime container restart ledger & zero-restart stability %."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_p = zero_p = tot_r = 0
        for p in (raw.get("items") or []):
            st = p.get("status") or {}
            if str(st.get("phase") or "") != "Running":
                continue
            tot_p += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            rc = sum(int(cs.get("restartCount") or 0) for cs in (st.get("containerStatuses") or []))
            tot_r += rc
            b = ns_map.setdefault(ns, {"pods": 0, "zeroRestartPods": 0, "totalRestarts": 0})
            b["pods"] += 1
            b["totalRestarts"] += rc
            if rc == 0:
                zero_p += 1
                b["zeroRestartPods"] += 1
        rows = [
            {
                "namespace": k,
                "pods": v["pods"],
                "zeroRestartPods": v["zeroRestartPods"],
                "totalRestarts": v["totalRestarts"],
                "cleanPct": round((v["zeroRestartPods"] / v["pods"]) * 100.0, 1) if v["pods"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["totalRestarts"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsTotal": tot_p,
                "totalRestarts": tot_r,
                "zeroRestartPct": round((zero_p / tot_p) * 100.0, 1) if tot_p else 100.0,
                "topRestartNamespace": rows[0]["namespace"] if rows and rows[0]["totalRestarts"] > 0 else "none",
            },
            "byNamespace": rows,
        }

    def audit_pod_image_pull_policy_audit(self) -> dict[str, Any]:
        """Audit container imagePullPolicy (IfNotPresent/Always/Never) & detect Always-on-digest or IfNotPresent-on-latest."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = if_np = always_c = never_c = anti_pat = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "ifNotPresent": 0, "always": 0, "never": 0, "antiPatterns": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                img = str(c.get("image") or "")
                pol = str(c.get("imagePullPolicy") or ("Always" if img.endswith(":latest") else "IfNotPresent"))
                if pol == "Always":
                    always_c += 1
                    b["always"] += 1
                    if "@sha256:" in img:
                        anti_pat += 1
                        b["antiPatterns"] += 1
                elif pol == "Never":
                    never_c += 1
                    b["never"] += 1
                else:
                    if_np += 1
                    b["ifNotPresent"] += 1
                    if img.endswith(":latest"):
                        anti_pat += 1
                        b["antiPatterns"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["antiPatterns"], -kv[1]["always"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "ifNotPresentCount": if_np,
                "alwaysCount": always_c,
                "neverCount": never_c,
                "antiPatternCount": anti_pat,
            },
            "byNamespace": rows,
        }

    def audit_pod_startup_probes_audit(self) -> dict[str, Any]:
        """Per-namespace audit of startupProbe, readinessProbe & livenessProbe coverage (liveness without startup guard)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = st_c = rd_c = lv_c = unguarded_lv = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "startup": 0, "readiness": 0, "liveness": 0, "livenessNoStartup": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                hs = bool(c.get("startupProbe"))
                hr = bool(c.get("readinessProbe"))
                hl = bool(c.get("livenessProbe"))
                if hs:
                    st_c += 1
                    b["startup"] += 1
                if hr:
                    rd_c += 1
                    b["readiness"] += 1
                if hl:
                    lv_c += 1
                    b["liveness"] += 1
                    if not hs:
                        unguarded_lv += 1
                        b["livenessNoStartup"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["livenessNoStartup"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "startupProbeCount": st_c,
                "readinessProbeCount": rd_c,
                "livenessProbeCount": lv_c,
                "livenessWithoutStartupCount": unguarded_lv,
            },
            "byNamespace": rows,
        }

    def audit_pod_writable_rootfs_gaps(self) -> dict[str, Any]:
        """List exact running containers still missing readOnlyRootFilesystem=true for targeted CIS 5.2.4 hardening."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "gaps": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "gaps": []}
        tot = 0
        gaps: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod_nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                if (c.get("securityContext") or {}).get("readOnlyRootFilesystem") is not True:
                    gaps.append({
                        "namespace": ns,
                        "pod": pod_nm,
                        "container": str(c.get("name") or ""),
                    })
        gaps.sort(key=lambda x: (x["namespace"], x["pod"], x["container"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "writableRootfsCount": len(gaps),
                "immutablePct": round(((tot - len(gaps)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "gaps": gaps[:50],
        }

    def audit_pod_node_selector_audit(self) -> dict[str, Any]:
        """Audit running pods for nodeSelector constraints, hostname pins & custom schedulers blocking multi-node scale-out."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "constrainedPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "constrainedPods": []}
        tot = with_ns = host_pin = custom_sched = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            sp = p.get("spec") or {}
            nsel = sp.get("nodeSelector") or {}
            sched = str(sp.get("schedulerName") or "default-scheduler")
            if sched != "default-scheduler":
                custom_sched += 1
            if nsel:
                with_ns += 1
                if "kubernetes.io/hostname" in nsel:
                    host_pin += 1
                m = p.get("metadata") or {}
                rows.append({
                    "namespace": str(m.get("namespace") or ""),
                    "pod": str(m.get("name") or ""),
                    "nodeSelector": ", ".join(f"{k}={v}" for k, v in sorted(nsel.items())),
                    "scheduler": sched,
                })
        rows.sort(key=lambda x: (x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "withNodeSelectorCount": with_ns,
                "hostnamePinnedCount": host_pin,
                "customSchedulerCount": custom_sched,
            },
            "constrainedPods": rows[:50],
        }

    def audit_pod_termination_grace_summary(self) -> dict[str, Any]:
        """Per-namespace breakdown of Pod terminationGracePeriodSeconds (0s, <30s, 30s default, >30s extended)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = zero_g = short_g = def_g = ext_g = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sp = p.get("spec") or {}
            gp = int(sp.get("terminationGracePeriodSeconds") if sp.get("terminationGracePeriodSeconds") is not None else 30)
            b = ns_map.setdefault(ns, {"pods": 0, "zeroSec": 0, "under30s": 0, "default30s": 0, "extendedOver30s": 0})
            b["pods"] += 1
            if gp == 0:
                zero_g += 1
                b["zeroSec"] += 1
            elif gp < 30:
                short_g += 1
                b["under30s"] += 1
            elif gp == 30:
                def_g += 1
                b["default30s"] += 1
            else:
                ext_g += 1
                b["extendedOver30s"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["zeroSec"], -kv[1]["under30s"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "zeroSecondCount": zero_g,
                "under30sCount": short_g,
                "default30sCount": def_g,
                "extendedOver30sCount": ext_g,
            },
            "byNamespace": rows,
        }

    def audit_pod_env_secret_refs_audit(self) -> dict[str, Any]:
        """Zero-secret audit of secretKeyRef & envFrom[].secretRef surface per namespace (names only, zero data)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, Any]] = {}
        tot_key_refs = tot_ef_refs = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"namespace": ns, "secretKeyRefs": 0, "envFromSecretRefs": 0, "uniqueSecrets": set()})
            for c in ((p.get("spec") or {}).get("containers") or []):
                for ev in (c.get("env") or []):
                    sk = ((ev.get("valueFrom") or {}).get("secretKeyRef") or {})
                    if sk.get("name"):
                        tot_key_refs += 1
                        b["secretKeyRefs"] += 1
                        b["uniqueSecrets"].add(str(sk["name"]))
                for ef in (c.get("envFrom") or []):
                    sr = (ef.get("secretRef") or {})
                    if sr.get("name"):
                        tot_ef_refs += 1
                        b["envFromSecretRefs"] += 1
                        b["uniqueSecrets"].add(str(sr["name"]))
        rows = [
            {
                "namespace": v["namespace"],
                "secretKeyRefs": v["secretKeyRefs"],
                "envFromSecretRefs": v["envFromSecretRefs"],
                "uniqueSecretsCount": len(v["uniqueSecrets"]),
            }
            for v in sorted(ns_map.values(), key=lambda x: (-(x["secretKeyRefs"] + x["envFromSecretRefs"]), x["namespace"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesCount": len(rows),
                "totalSecretKeyRefs": tot_key_refs,
                "totalEnvFromSecretRefs": tot_ef_refs,
                "uniqueSecretsReferenced": sum(r["uniqueSecretsCount"] for r in rows),
            },
            "byNamespace": rows,
        }

    def audit_pod_init_container_status(self) -> dict[str, Any]:
        """Audit running pod initContainerStatuses (completed vs native sidecar running vs restarted)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "initContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "initContainers": []}
        rows: list[dict[str, Any]] = []
        tot_ic = sidecars = restarted = 0
        for p in (raw.get("items") or []):
            st = p.get("status") or {}
            if str(st.get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod_nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            for ics in (st.get("initContainerStatuses") or []):
                tot_ic += 1
                rc = int(ics.get("restartCount") or 0)
                if rc > 0:
                    restarted += 1
                state_d = ics.get("state") or {}
                if "running" in state_d:
                    sidecars += 1
                    st_lbl = "Running(Sidecar)"
                elif "terminated" in state_d:
                    ec = (state_d.get("terminated") or {}).get("exitCode", 0)
                    st_lbl = f"Completed(exit={ec})"
                else:
                    st_lbl = "Waiting"
                rows.append({
                    "namespace": ns,
                    "pod": pod_nm,
                    "initContainer": str(ics.get("name") or ""),
                    "state": st_lbl,
                    "restarts": rc,
                })
        rows.sort(key=lambda x: (-x["restarts"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "initContainersTotal": tot_ic,
                "nativeSidecarRunningCount": sidecars,
                "restartedInitCount": restarted,
            },
            "initContainers": rows[:50],
        }

    def audit_pod_configmap_refs_audit(self) -> dict[str, Any]:
        """Inventory ConfigMap references across running pods (volume mounts, envFrom & configMapKeyRef) per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, Any]] = {}
        tot_vol = tot_env = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sp = p.get("spec") or {}
            b = ns_map.setdefault(ns, {"namespace": ns, "volumeRefs": 0, "envRefs": 0, "uniqueCms": set()})
            for v in (sp.get("volumes") or []):
                cm = v.get("configMap") or {}
                if cm.get("name"):
                    tot_vol += 1
                    b["volumeRefs"] += 1
                    b["uniqueCms"].add(str(cm["name"]))
            for c in (sp.get("containers") or []):
                for ef in (c.get("envFrom") or []):
                    cmr = ef.get("configMapRef") or {}
                    if cmr.get("name"):
                        tot_env += 1
                        b["envRefs"] += 1
                        b["uniqueCms"].add(str(cmr["name"]))
                for ev in (c.get("env") or []):
                    ckr = ((ev.get("valueFrom") or {}).get("configMapKeyRef") or {})
                    if ckr.get("name"):
                        tot_env += 1
                        b["envRefs"] += 1
                        b["uniqueCms"].add(str(ckr["name"]))
        rows = [
            {"namespace": v["namespace"], "volumeRefs": v["volumeRefs"], "envRefs": v["envRefs"], "uniqueConfigMaps": len(v["uniqueCms"])}
            for v in sorted(ns_map.values(), key=lambda x: (-(x["volumeRefs"] + x["envRefs"]), x["namespace"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesCount": len(rows),
                "totalVolumeRefs": tot_vol,
                "totalEnvRefs": tot_env,
                "uniqueConfigMapsTotal": sum(r["uniqueConfigMaps"] for r in rows),
            },
            "byNamespace": rows,
        }

    def audit_pod_privilege_escalation_gaps(self) -> dict[str, Any]:
        """CIS 5.2.5 punch-list: exact running containers still missing allowPrivilegeEscalation=false."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "gaps": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "gaps": []}
        tot = 0
        gaps: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod_nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                ape = (c.get("securityContext") or {}).get("allowPrivilegeEscalation")
                if ape is not False:
                    gaps.append({
                        "namespace": ns,
                        "pod": pod_nm,
                        "container": str(c.get("name") or ""),
                        "setting": "true" if ape is True else "unset",
                    })
        gaps.sort(key=lambda x: (x["setting"] != "true", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "gapsCount": len(gaps),
                "compliantPct": round(((tot - len(gaps)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "gaps": gaps[:50],
        }

    def audit_pod_resource_limits_gaps(self) -> dict[str, Any]:
        """FinOps/reliability punch-list: exact running containers missing CPU or Memory resource limits."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "gaps": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "gaps": []}
        tot = 0
        gaps: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod_nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                lims = (c.get("resources") or {}).get("limits") or {}
                no_cpu = not lims.get("cpu")
                no_mem = not lims.get("memory")
                if no_cpu or no_mem:
                    missing = [x for x, flag in (("cpu", no_cpu), ("memory", no_mem)) if flag]
                    gaps.append({
                        "namespace": ns,
                        "pod": pod_nm,
                        "container": str(c.get("name") or ""),
                        "missingLimits": ", ".join(missing),
                    })
        gaps.sort(key=lambda x: (x["namespace"], x["pod"], x["container"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "missingLimitsCount": len(gaps),
                "boundedPct": round(((tot - len(gaps)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "gaps": gaps[:50],
        }

    def audit_pod_resource_requests_gaps(self) -> dict[str, Any]:
        """Scheduler/HPA punch-list: exact running containers missing CPU or Memory resource requests."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "gaps": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "gaps": []}
        tot = 0
        gaps: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod_nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                reqs = (c.get("resources") or {}).get("requests") or {}
                no_cpu = not reqs.get("cpu")
                no_mem = not reqs.get("memory")
                if no_cpu or no_mem:
                    missing = [x for x, flag in (("cpu", no_cpu), ("memory", no_mem)) if flag]
                    gaps.append({
                        "namespace": ns,
                        "pod": pod_nm,
                        "container": str(c.get("name") or ""),
                        "missingRequests": ", ".join(missing),
                    })
        gaps.sort(key=lambda x: (x["namespace"], x["pod"], x["container"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "missingRequestsCount": len(gaps),
                "requestedPct": round(((tot - len(gaps)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "gaps": gaps[:50],
        }

    def audit_pod_default_sa_usage(self) -> dict[str, Any]:
        """List running pods using the shared 'default' ServiceAccount & check whether SA token automount is disabled."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        tot = def_tot = def_mounted = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            sp = p.get("spec") or {}
            sa = str(sp.get("serviceAccountName") or "default")
            if sa != "default":
                continue
            def_tot += 1
            no_tok = sp.get("automountServiceAccountToken") is False
            if not no_tok:
                def_mounted += 1
            m = p.get("metadata") or {}
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pod": str(m.get("name") or ""),
                "tokenMounted": not no_tok,
            })
        rows.sort(key=lambda x: (not x["tokenMounted"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "defaultSaPodsCount": def_tot,
                "defaultSaWithTokenCount": def_mounted,
                "dedicatedSaPct": round(((tot - def_tot) / tot) * 100.0, 1) if tot else 100.0,
            },
            "pods": rows[:50],
        }

    def audit_pod_ephemeral_storage_limits(self) -> dict[str, Any]:
        """Per-namespace audit of explicit container ephemeral-storage requests & limits to prevent DiskPressure."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_req = with_lim = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "withReq": 0, "withLim": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                res = c.get("resources") or {}
                if (res.get("requests") or {}).get("ephemeral-storage"):
                    with_req += 1
                    b["withReq"] += 1
                if (res.get("limits") or {}).get("ephemeral-storage"):
                    with_lim += 1
                    b["withLim"] += 1
        rows = [
            {
                "namespace": k,
                "containers": v["containers"],
                "withReq": v["withReq"],
                "withLim": v["withLim"],
                "limitPct": round((v["withLim"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["withLim"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "withReqCount": with_req,
                "withLimCount": with_lim,
                "limitCoveragePct": round((with_lim / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_uid_gid_summary(self) -> dict[str, Any]:
        """Per-namespace breakdown of explicit runAsUser/runAsGroup UID=0 root vs non-root numeric UIDs."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = root_u = nonroot_u = unset_u = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pod_u = ((p.get("spec") or {}).get("securityContext") or {}).get("runAsUser")
            b = ns_map.setdefault(ns, {"containers": 0, "uid0Root": 0, "nonRootNumeric": 0, "imageDefault": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                cu = (c.get("securityContext") or {}).get("runAsUser")
                eff = cu if cu is not None else pod_u
                if eff is None:
                    unset_u += 1
                    b["imageDefault"] += 1
                elif int(eff) == 0:
                    root_u += 1
                    b["uid0Root"] += 1
                else:
                    nonroot_u += 1
                    b["nonRootNumeric"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["uid0Root"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "explicitUid0Count": root_u,
                "explicitNonRootUidCount": nonroot_u,
                "imageDefaultUidCount": unset_u,
            },
            "byNamespace": rows,
        }

    def audit_pod_host_aliases_and_dns(self) -> dict[str, Any]:
        """Audit Running pods for custom /etc/hosts hostAliases or non-ClusterFirst dnsPolicy overrides."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "overrides": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "overrides": []}
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        scanned = host_alias_cnt = non_std_dns_cnt = app_bypass = 0
        overrides: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            scanned += 1
            m = p.get("metadata") or {}
            sp = p.get("spec") or {}
            ns = str(m.get("namespace") or "")
            pod = str(m.get("name") or "")
            ha = sp.get("hostAliases") or []
            dp = str(sp.get("dnsPolicy") or "ClusterFirst")
            if ha:
                host_alias_cnt += 1
            if dp != "ClusterFirst":
                non_std_dns_cnt += 1
            if ha or dp != "ClusterFirst":
                is_app = ns not in sys_ns
                if is_app:
                    app_bypass += 1
                overrides.append({
                    "namespace": ns,
                    "pod": pod,
                    "dnsPolicy": dp,
                    "hostAliasesCount": len(ha),
                    "scope": "app" if is_app else "system",
                })
        overrides.sort(key=lambda x: (x["scope"] != "app", -x["hostAliasesCount"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": scanned,
                "customHostAliasesCount": host_alias_cnt,
                "nonClusterFirstDnsCount": non_std_dns_cnt,
                "appDnsOverridesCount": app_bypass,
                "zeroAppDnsBypass": app_bypass == 0,
            },
            "overrides": overrides[:50],
        }

    def audit_pod_ipc_pid_net_matrix(self) -> dict[str, Any]:
        """Per-namespace isolation matrix of Running pods using hostNetwork, hostPID, hostIPC or shareProcessNamespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        ns_map: dict[str, dict[str, int]] = {}
        app_host_ns = tot_pods = host_net_tot = host_pid_tot = host_ipc_tot = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot_pods += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sp = p.get("spec") or {}
            hn = bool(sp.get("hostNetwork"))
            hp = bool(sp.get("hostPID"))
            hi = bool(sp.get("hostIPC"))
            spn = bool(sp.get("shareProcessNamespace"))
            b = ns_map.setdefault(ns, {"pods": 0, "hostNetwork": 0, "hostPID": 0, "hostIPC": 0, "shareProcNs": 0})
            b["pods"] += 1
            if hn:
                b["hostNetwork"] += 1
                host_net_tot += 1
            if hp:
                b["hostPID"] += 1
                host_pid_tot += 1
            if hi:
                b["hostIPC"] += 1
                host_ipc_tot += 1
            if spn:
                b["shareProcNs"] += 1
            if (hn or hp or hi) and ns not in sys_ns:
                app_host_ns += 1
        rows = [
            {"namespace": k, "scope": "system" if k in sys_ns else "app", **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["hostNetwork"] + kv[1]["hostPID"] + kv[1]["hostIPC"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot_pods,
                "hostNetworkPods": host_net_tot,
                "hostPidPods": host_pid_tot,
                "hostIpcPods": host_ipc_tot,
                "appHostNamespaceViolations": app_host_ns,
                "zeroAppHostNamespaces": app_host_ns == 0,
            },
            "byNamespace": rows,
        }

    def audit_pod_priority_class_audit(self) -> dict[str, Any]:
        """Audit Running pod priorityClassName distribution & preemption protection posture."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "classes": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "classes": []}
        pc_map: dict[str, dict[str, Any]] = {}
        tot = protected = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            sp = p.get("spec") or {}
            pc = str(sp.get("priorityClassName") or "(default-0)")
            prio = int(sp.get("priority") or 0)
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            if pc != "(default-0)" or prio > 0:
                protected += 1
            rec = pc_map.setdefault(pc, {"priorityClass": pc, "priority": prio, "pods": 0, "namespaces": set()})
            rec["pods"] += 1
            if ns:
                rec["namespaces"].add(ns)
        rows = [
            {
                "priorityClass": v["priorityClass"],
                "priority": v["priority"],
                "pods": v["pods"],
                "namespacesCount": len(v["namespaces"]),
                "sampleNamespaces": ", ".join(sorted(v["namespaces"])[:5]),
            }
            for v in sorted(pc_map.values(), key=lambda x: (-x["priority"], -x["pods"], x["priorityClass"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "distinctPriorityClasses": len(rows),
                "explicitPriorityPods": protected,
                "protectedPct": round((protected / tot) * 100.0, 1) if tot else 0.0,
            },
            "classes": rows,
        }

    def audit_pod_volume_types_inventory(self) -> dict[str, Any]:
        """Cluster-wide inventory of Kubernetes volume types mounted across Running pods."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumeTypes": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumeTypes": []}
        counts: dict[str, int] = {}
        tot_vols = tot_pods = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot_pods += 1
            for v in ((p.get("spec") or {}).get("volumes") or []):
                tot_vols += 1
                vtype = next((k for k in v.keys() if k != "name"), "other")
                counts[vtype] = counts.get(vtype, 0) + 1
        rows = [
            {"volumeType": k, "count": c, "sharePct": round((c / tot_vols) * 100.0, 1) if tot_vols else 0.0}
            for k, c in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot_pods,
                "totalVolumesMounted": tot_vols,
                "distinctVolumeTypes": len(rows),
                "hostPathVolumes": counts.get("hostPath", 0),
                "pvcVolumes": counts.get("persistentVolumeClaim", 0),
            },
            "volumeTypes": rows,
        }

    def audit_pod_dns_config_audit(self) -> dict[str, Any]:
        """Audit Running pods for explicit dnsConfig tuning (ndots, custom nameservers & search domains)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        tot = custom_cfg = ndots_tuned = custom_ns = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            m = p.get("metadata") or {}
            sp = p.get("spec") or {}
            dc = sp.get("dnsConfig") or {}
            if not dc:
                continue
            custom_cfg += 1
            opts = {str(o.get("name") or ""): str(o.get("value") or "") for o in (dc.get("options") or [])}
            ndots_v = opts.get("ndots", "default(5)")
            if "ndots" in opts:
                ndots_tuned += 1
            nss = dc.get("nameservers") or []
            if nss:
                custom_ns += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pod": str(m.get("name") or ""),
                "dnsPolicy": str(sp.get("dnsPolicy") or "ClusterFirst"),
                "ndots": ndots_v,
                "nameservers": ", ".join(str(x) for x in nss) or "cluster",
                "searchesCount": len(dc.get("searches") or []),
            })
        rows.sort(key=lambda x: (x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "customDnsConfigPods": custom_cfg,
                "ndotsTunedPods": ndots_tuned,
                "customNameserverPods": custom_ns,
            },
            "pods": rows[:50],
        }

    def audit_pod_share_process_ns_audit(self) -> dict[str, Any]:
        """Audit Running pods for shareProcessNamespace or hostUsers=false user-namespace isolation."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "findings": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "findings": []}
        tot = shared_pid = user_ns_iso = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            m = p.get("metadata") or {}
            sp = p.get("spec") or {}
            spn = bool(sp.get("shareProcessNamespace"))
            hu = sp.get("hostUsers")
            if spn:
                shared_pid += 1
            if hu is False:
                user_ns_iso += 1
            if spn or hu is False:
                rows.append({
                    "namespace": str(m.get("namespace") or ""),
                    "pod": str(m.get("name") or ""),
                    "shareProcessNamespace": spn,
                    "hostUsers": "false (isolated)" if hu is False else "true (default)",
                    "containersCount": len(sp.get("containers") or []),
                })
        rows.sort(key=lambda x: (not x["shareProcessNamespace"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "sharedProcessNsPods": shared_pid,
                "userNsIsolatedPods": user_ns_iso,
                "cleanProcessIsolation": shared_pid == 0,
            },
            "findings": rows[:50],
        }

    def audit_pod_affinity_and_spread_audit(self) -> dict[str, Any]:
        """Audit multi-replica Deployments (>=2 replicas) for podAntiAffinity or topologySpreadConstraints HA placement."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "deployments": []}
        rows: list[dict[str, Any]] = []
        ha_tot = spread_ok = 0
        for d in (raw.get("items") or []):
            m = d.get("metadata") or {}
            sp = d.get("spec") or {}
            reps = int(sp.get("replicas") if sp.get("replicas") is not None else 1)
            if reps < 2:
                continue
            ha_tot += 1
            psp = (sp.get("template") or {}).get("spec") or {}
            has_aa = bool(((psp.get("affinity") or {}).get("podAntiAffinity")))
            has_tsc = bool(psp.get("topologySpreadConstraints"))
            if has_aa or has_tsc:
                spread_ok += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "deployment": str(m.get("name") or ""),
                "replicas": reps,
                "podAntiAffinity": has_aa,
                "topologySpread": has_tsc,
                "haProtected": has_aa or has_tsc,
            })
        rows.sort(key=lambda x: (x["haProtected"], -x["replicas"], x["namespace"], x["deployment"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "multiReplicaDeployments": ha_tot,
                "spreadProtectedCount": spread_ok,
                "unprotectedHaCount": ha_tot - spread_ok,
                "spreadCoveragePct": round((spread_ok / ha_tot) * 100.0, 1) if ha_tot else 100.0,
            },
            "deployments": rows[:50],
        }

    def audit_pod_lifecycle_hooks_audit(self) -> dict[str, Any]:
        """Audit Running containers for graceful-shutdown preStop & postStart lifecycle hooks."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "hooks": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "hooks": []}
        tot = prestop_cnt = poststart_cnt = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod = str(m.get("namespace") or ""), str(m.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                lc = c.get("lifecycle") or {}
                has_pre = bool(lc.get("preStop"))
                has_post = bool(lc.get("postStart"))
                if has_pre:
                    prestop_cnt += 1
                if has_post:
                    poststart_cnt += 1
                if has_pre or has_post:
                    rows.append({
                        "namespace": ns,
                        "pod": pod,
                        "container": str(c.get("name") or ""),
                        "preStop": has_pre,
                        "postStart": has_post,
                    })
        rows.sort(key=lambda x: (x["namespace"], x["pod"], x["container"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "preStopHooksCount": prestop_cnt,
                "postStartHooksCount": poststart_cnt,
                "preStopCoveragePct": round((prestop_cnt / tot) * 100.0, 1) if tot else 0.0,
            },
            "hooks": rows[:60],
        }

    def audit_pod_env_valuefrom_sources(self) -> dict[str, Any]:
        """Structural breakdown of container env var sources (literal vs secretKeyRef/configMapKeyRef/fieldRef; zero values read)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "sources": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "sources": []}
        counts: dict[str, int] = {
            "literalValue": 0,
            "secretKeyRef": 0,
            "configMapKeyRef": 0,
            "fieldRef": 0,
            "resourceFieldRef": 0,
            "envFromSecret": 0,
            "envFromConfigMap": 0,
        }
        tot_c = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                for ev in (c.get("env") or []):
                    vf = ev.get("valueFrom") or {}
                    if "secretKeyRef" in vf:
                        counts["secretKeyRef"] += 1
                    elif "configMapKeyRef" in vf:
                        counts["configMapKeyRef"] += 1
                    elif "fieldRef" in vf:
                        counts["fieldRef"] += 1
                    elif "resourceFieldRef" in vf:
                        counts["resourceFieldRef"] += 1
                    else:
                        counts["literalValue"] += 1
                for ef in (c.get("envFrom") or []):
                    if "secretRef" in ef:
                        counts["envFromSecret"] += 1
                    elif "configMapRef" in ef:
                        counts["envFromConfigMap"] += 1
        tot_bindings = sum(counts.values())
        rows = [
            {"sourceType": k, "count": v, "sharePct": round((v / tot_bindings) * 100.0, 1) if tot_bindings else 0.0}
            for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "totalEnvBindings": tot_bindings,
                "secretBindingsCount": counts["secretKeyRef"] + counts["envFromSecret"],
                "configMapBindingsCount": counts["configMapKeyRef"] + counts["envFromConfigMap"],
            },
            "sources": rows,
        }

    def audit_pod_restart_policy_audit(self) -> dict[str, Any]:
        """Audit Running pod restartPolicy distribution & container terminationMessagePolicy diagnostic posture."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "policies": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "policies": []}
        rp_counts: dict[str, int] = {}
        tot_pods = tot_c = fallback_c = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot_pods += 1
            sp = p.get("spec") or {}
            rp = str(sp.get("restartPolicy") or "Always")
            rp_counts[rp] = rp_counts.get(rp, 0) + 1
            for c in (sp.get("containers") or []):
                tot_c += 1
                if str(c.get("terminationMessagePolicy") or "File") == "FallbackToLogsOnError":
                    fallback_c += 1
        rows = [
            {"restartPolicy": k, "pods": v, "sharePct": round((v / tot_pods) * 100.0, 1) if tot_pods else 0.0}
            for k, v in sorted(rp_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot_pods,
                "alwaysRestartPods": rp_counts.get("Always", 0),
                "containersScanned": tot_c,
                "fallbackToLogsCount": fallback_c,
                "fallbackToLogsPct": round((fallback_c / tot_c) * 100.0, 1) if tot_c else 0.0,
            },
            "policies": rows,
        }

    def audit_pod_fsgroup_and_supplemental_gids(self) -> dict[str, Any]:
        """Audit Running pods with fsGroup, fsGroupChangePolicy (OnRootMismatch vs Always) & supplementalGroups."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        tot = with_fsg = on_mismatch = with_supp = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            m = p.get("metadata") or {}
            psc = ((p.get("spec") or {}).get("securityContext") or {})
            fsg = psc.get("fsGroup")
            fsgp = str(psc.get("fsGroupChangePolicy") or "Always")
            supp = psc.get("supplementalGroups") or []
            if fsg is not None:
                with_fsg += 1
                if fsgp == "OnRootMismatch":
                    on_mismatch += 1
            if supp:
                with_supp += 1
            if fsg is not None or supp:
                rows.append({
                    "namespace": str(m.get("namespace") or ""),
                    "pod": str(m.get("name") or ""),
                    "fsGroup": str(fsg) if fsg is not None else "—",
                    "changePolicy": fsgp if fsg is not None else "—",
                    "supplementalGroups": ",".join(str(x) for x in supp[:5]) or "—",
                })
        rows.sort(key=lambda x: (x["changePolicy"] == "OnRootMismatch", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "withFsGroupPods": with_fsg,
                "onRootMismatchCount": on_mismatch,
                "withSupplementalGroups": with_supp,
                "fastMountOptPct": round((on_mismatch / with_fsg) * 100.0, 1) if with_fsg else 100.0,
            },
            "pods": rows[:60],
        }

    def audit_pod_init_container_images(self) -> dict[str, Any]:
        """Audit Running pod initContainers for registry provenance, :latest tags & explicit resource limits."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "initContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "initContainers": []}
        rows: list[dict[str, Any]] = []
        latest_cnt = with_lims = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod = str(m.get("namespace") or ""), str(m.get("name") or "")
            for ic in ((p.get("spec") or {}).get("initContainers") or []):
                img = str(ic.get("image") or "")
                is_lat = img.endswith(":latest") or (":" not in img.split("/")[-1] and "@" not in img)
                lims = (ic.get("resources") or {}).get("limits") or {}
                has_l = bool(lims.get("cpu") and lims.get("memory"))
                if is_lat:
                    latest_cnt += 1
                if has_l:
                    with_lims += 1
                rows.append({
                    "namespace": ns,
                    "pod": pod,
                    "initContainer": str(ic.get("name") or ""),
                    "image": img[:72],
                    "hasLimits": has_l,
                    "usesLatest": is_lat,
                })
        rows.sort(key=lambda x: (not x["usesLatest"], x["hasLimits"], x["namespace"], x["pod"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "initContainersTotal": tot,
                "withResourceLimits": with_lims,
                "usesLatestCount": latest_cnt,
                "limitsCoveragePct": round((with_lims / tot) * 100.0, 1) if tot else 100.0,
            },
            "initContainers": rows[:60],
        }

    def audit_pod_termination_grace_distribution(self) -> dict[str, Any]:
        """Bucket Running pod terminationGracePeriodSeconds into 0s, 1-15s, 16-30s, 31-60s & >60s bands."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "buckets": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "buckets": []}
        b_order = ["0s (abrupt)", "1-15s", "16-30s (default)", "31-60s", ">60s (long-drain)"]
        b_counts = {k: 0 for k in b_order}
        tot = max_g = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            gp = int((p.get("spec") or {}).get("terminationGracePeriodSeconds") if (p.get("spec") or {}).get("terminationGracePeriodSeconds") is not None else 30)
            if gp > max_g:
                max_g = gp
            if gp == 0:
                b_counts["0s (abrupt)"] += 1
            elif gp <= 15:
                b_counts["1-15s"] += 1
            elif gp <= 30:
                b_counts["16-30s (default)"] += 1
            elif gp <= 60:
                b_counts["31-60s"] += 1
            else:
                b_counts[">60s (long-drain)"] += 1
        rows = [
            {"band": k, "pods": b_counts[k], "sharePct": round((b_counts[k] / tot) * 100.0, 1) if tot else 0.0}
            for k in b_order
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "abruptZeroSecPods": b_counts["0s (abrupt)"],
                "longDrainOver60sPods": b_counts[">60s (long-drain)"],
                "maxGracePeriodSec": max_g,
            },
            "buckets": rows,
        }

    def audit_pod_liveness_readiness_matrix(self) -> dict[str, Any]:
        """Per-namespace Running container coverage matrix across liveness, readiness & startup health probes."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = liv = rdy = stp = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "liveness": 0, "readiness": 0, "startup": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                if c.get("livenessProbe"):
                    liv += 1
                    b["liveness"] += 1
                if c.get("readinessProbe"):
                    rdy += 1
                    b["readiness"] += 1
                if c.get("startupProbe"):
                    stp += 1
                    b["startup"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "readinessPct": round((v["readiness"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "livenessPct": round((liv / tot) * 100.0, 1) if tot else 100.0,
                "readinessPct": round((rdy / tot) * 100.0, 1) if tot else 100.0,
                "startupPct": round((stp / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_allow_priv_esc_matrix(self) -> dict[str, Any]:
        """Per-namespace CIS 5.2.5 matrix of Running containers enforcing allowPrivilegeEscalation=false."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = blocked = allowed_or_unset = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "blockedFalse": 0, "unsetOrTrue": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                ape = (c.get("securityContext") or {}).get("allowPrivilegeEscalation")
                if ape is False:
                    blocked += 1
                    b["blockedFalse"] += 1
                else:
                    allowed_or_unset += 1
                    b["unsetOrTrue"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "enforcedPct": round((v["blockedFalse"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unsetOrTrue"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "blockedFalseCount": blocked,
                "unsetOrTrueCount": allowed_or_unset,
                "enforcedPct": round((blocked / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_resource_ratio_overcommit(self) -> dict[str, Any]:
        """Per-namespace CPU & Memory limits-to-requests burst overcommit ratios across Running containers."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, float]] = {}
        tot_cr = tot_cl = tot_mr = tot_ml = 0.0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"cpuReq": 0.0, "cpuLim": 0.0, "memReq": 0.0, "memLim": 0.0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                res = c.get("resources") or {}
                req = res.get("requests") or {}
                lim = res.get("limits") or {}
                cr = self._parse_cpu_cores(req.get("cpu"))
                cl = self._parse_cpu_cores(lim.get("cpu"))
                mr = self._parse_mem_gib(req.get("memory"))
                ml = self._parse_mem_gib(lim.get("memory"))
                b["cpuReq"] += cr
                b["cpuLim"] += cl
                b["memReq"] += mr
                b["memLim"] += ml
                tot_cr += cr
                tot_cl += cl
                tot_mr += mr
                tot_ml += ml
        rows = []
        for k, v in ns_map.items():
            c_rat = round(v["cpuLim"] / v["cpuReq"], 2) if v["cpuReq"] > 0 else 0.0
            m_rat = round(v["memLim"] / v["memReq"], 2) if v["memReq"] > 0 else 0.0
            rows.append({
                "namespace": k,
                "cpuReqCores": round(v["cpuReq"], 2),
                "cpuLimCores": round(v["cpuLim"], 2),
                "cpuBurstRatio": c_rat,
                "memReqGiB": round(v["memReq"], 2),
                "memLimGiB": round(v["memLim"], 2),
                "memBurstRatio": m_rat,
            })
        rows.sort(key=lambda x: (-x["cpuBurstRatio"], -x["memBurstRatio"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesActive": len(rows),
                "clusterCpuBurstRatio": round(tot_cl / tot_cr, 2) if tot_cr > 0 else 0.0,
                "clusterMemBurstRatio": round(tot_ml / tot_mr, 2) if tot_mr > 0 else 0.0,
                "totalCpuReqCores": round(tot_cr, 2),
                "totalMemReqGiB": round(tot_mr, 2),
            },
            "byNamespace": rows,
        }

    def audit_pod_qos_class_matrix(self) -> dict[str, Any]:
        """Per-namespace Kubernetes QoS class (Guaranteed / Burstable / BestEffort) OOM protection matrix."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = guar = burst = best = 0
        for p in (raw.get("items") or []):
            st = p.get("status") or {}
            if str(st.get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            qc = str(st.get("qosClass") or "BestEffort")
            b = ns_map.setdefault(ns, {"pods": 0, "guaranteed": 0, "burstable": 0, "bestEffort": 0})
            tot += 1
            b["pods"] += 1
            if qc == "Guaranteed":
                guar += 1
                b["guaranteed"] += 1
            elif qc == "Burstable":
                burst += 1
                b["burstable"] += 1
            else:
                best += 1
                b["bestEffort"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "protectedPct": round(((v["guaranteed"] + v["burstable"]) / v["pods"]) * 100.0, 1) if v["pods"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["bestEffort"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "guaranteedPods": guar,
                "burstablePods": burst,
                "bestEffortPods": best,
                "oomProtectedPct": round(((guar + burst) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_env_from_inventory(self) -> dict[str, Any]:
        """Inventory of Running containers bulk-injecting ConfigMaps or Secrets via envFrom (zero secret values)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "refs": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "refs": []}
        rows: list[dict[str, Any]] = []
        cm_cnt = sec_cnt = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod = str(m.get("namespace") or ""), str(m.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                cn = str(c.get("name") or "")
                for ef in (c.get("envFrom") or []):
                    if "configMapRef" in ef:
                        cm_cnt += 1
                        ref = ef.get("configMapRef") or {}
                        rows.append({"namespace": ns, "pod": pod, "container": cn, "kind": "ConfigMap", "refName": str(ref.get("name") or ""), "optional": bool(ref.get("optional"))})
                    elif "secretRef" in ef:
                        sec_cnt += 1
                        ref = ef.get("secretRef") or {}
                        rows.append({"namespace": ns, "pod": pod, "container": cn, "kind": "Secret", "refName": str(ref.get("name") or ""), "optional": bool(ref.get("optional"))})
        rows.sort(key=lambda x: (x["kind"] != "Secret", x["namespace"], x["pod"], x["refName"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalEnvFromRefs": len(rows),
                "secretRefCount": sec_cnt,
                "configMapRefCount": cm_cnt,
                "uniqueNamespaces": len({x["namespace"] for x in rows}),
            },
            "refs": rows[:80],
        }

    def audit_pod_image_digest_pinned_matrix(self) -> dict[str, Any]:
        """Per-namespace supply-chain immutability matrix of Running containers pinned to @sha256: digests."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = pinned = tag_only = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "digestPinned": 0, "tagOnly": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                img = str(c.get("image") or "")
                if "@sha256:" in img:
                    pinned += 1
                    b["digestPinned"] += 1
                else:
                    tag_only += 1
                    b["tagOnly"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "pinnedPct": round((v["digestPinned"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["tagOnly"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "digestPinnedCount": pinned,
                "tagOnlyCount": tag_only,
                "pinnedPct": round((pinned / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_node_affinity_audit(self) -> dict[str, Any]:
        """Audit Running pod scheduling constraints (nodeSelector, nodeAffinity & custom tolerations) by namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_ns = with_na = with_tol = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sp = p.get("spec") or {}
            b = ns_map.setdefault(ns, {"pods": 0, "nodeSelector": 0, "nodeAffinity": 0, "customTolerations": 0})
            tot += 1
            b["pods"] += 1
            if sp.get("nodeSelector"):
                with_ns += 1
                b["nodeSelector"] += 1
            if (sp.get("affinity") or {}).get("nodeAffinity"):
                with_na += 1
                b["nodeAffinity"] += 1
            tols = [t for t in (sp.get("tolerations") or []) if not str(t.get("key") or "").startswith("node.kubernetes.io/")]
            if tols:
                with_tol += 1
                b["customTolerations"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["nodeSelector"] + kv[1]["nodeAffinity"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "withNodeSelector": with_ns,
                "withNodeAffinity": with_na,
                "withCustomTolerations": with_tol,
            },
            "byNamespace": rows,
        }

    def audit_pod_container_ports_inventory(self) -> dict[str, Any]:
        """Cluster-wide inventory of declared containerPort specs across Running containers."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "ports": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "ports": []}
        port_map: dict[tuple[int, str], dict[str, Any]] = {}
        tot_ports = priv_ports = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                for pt in (c.get("ports") or []):
                    pnum = int(pt.get("containerPort") or 0)
                    proto = str(pt.get("protocol") or "TCP").upper()
                    if pnum <= 0:
                        continue
                    tot_ports += 1
                    if pnum < 1024:
                        priv_ports += 1
                    rec = port_map.setdefault((pnum, proto), {"port": pnum, "protocol": proto, "containers": 0, "namespaces": set()})
                    rec["containers"] += 1
                    rec["namespaces"].add(ns)
        rows = [
            {
                "port": v["port"],
                "protocol": v["protocol"],
                "containers": v["containers"],
                "privilegedPort": v["port"] < 1024,
                "namespaces": ", ".join(sorted(v["namespaces"])[:5]),
            }
            for v in sorted(port_map.values(), key=lambda x: (-x["containers"], x["port"], x["protocol"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "declaredPortsTotal": tot_ports,
                "distinctPortsCount": len(rows),
                "privilegedPortsLt1024": priv_ports,
                "unprivilegedPortPct": round(((tot_ports - priv_ports) / tot_ports) * 100.0, 1) if tot_ports else 100.0,
            },
            "ports": rows[:60],
        }

    def audit_pod_pull_policy_matrix(self) -> dict[str, Any]:
        """Per-namespace Running container imagePullPolicy (IfNotPresent / Always / Never) matrix."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = ifnp = alw = nev = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "ifNotPresent": 0, "always": 0, "never": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                pol = str(c.get("imagePullPolicy") or "IfNotPresent")
                if pol == "Always":
                    alw += 1
                    b["always"] += 1
                elif pol == "Never":
                    nev += 1
                    b["never"] += 1
                else:
                    ifnp += 1
                    b["ifNotPresent"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "cacheFriendlyPct": round(((v["ifNotPresent"] + v["never"]) / v["containers"]) * 100.0, 1) if v["containers"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["always"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "ifNotPresentCount": ifnp,
                "alwaysCount": alw,
                "neverCount": nev,
                "cacheFriendlyPct": round(((ifnp + nev) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_ephemeral_containers_watch(self) -> dict[str, Any]:
        """Detect live ephemeralContainers (kubectl debug) currently attached to Running pods."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "ephemeral": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "ephemeral": []}
        tot_pods = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot_pods += 1
            m = p.get("metadata") or {}
            ns, pod = str(m.get("namespace") or ""), str(m.get("name") or "")
            for ec in ((p.get("spec") or {}).get("ephemeralContainers") or []):
                rows.append({
                    "namespace": ns,
                    "pod": pod,
                    "ephemeralContainer": str(ec.get("name") or ""),
                    "image": str(ec.get("image") or "")[:64],
                    "targetContainer": str(ec.get("targetContainerName") or "—"),
                })
        rows.sort(key=lambda x: (x["namespace"], x["pod"], x["ephemeralContainer"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot_pods,
                "activeEphemeralContainers": len(rows),
                "cleanProductionPods": len(rows) == 0,
            },
            "ephemeral": rows[:50],
        }

    def audit_pod_termination_log_paths(self) -> dict[str, Any]:
        """Audit Running container terminationMessagePath & terminationMessagePolicy settings."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "paths": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "paths": []}
        path_map: dict[tuple[str, str], int] = {}
        tot_c = custom_p = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                tp = str(c.get("terminationMessagePath") or "/dev/termination-log")
                pol = str(c.get("terminationMessagePolicy") or "File")
                if tp != "/dev/termination-log":
                    custom_p += 1
                path_map[(tp, pol)] = path_map.get((tp, pol), 0) + 1
        rows = [
            {"path": k[0], "policy": k[1], "containers": v, "sharePct": round((v / tot_c) * 100.0, 1) if tot_c else 0.0}
            for k, v in sorted(path_map.items(), key=lambda kv: (-kv[1], kv[0][0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "distinctConfigs": len(rows),
                "customPathCount": custom_p,
                "standardPathPct": round(((tot_c - custom_p) / tot_c) * 100.0, 1) if tot_c else 100.0,
            },
            "paths": rows,
        }

    def audit_pod_volume_emptydir_limits(self) -> dict[str, Any]:
        """Audit Running pod emptyDir volumes for sizeLimit bounds & RAM-backed (medium=Memory) exposure."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        rows: list[dict[str, Any]] = []
        tot_ed = bounded = mem_backed = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod = str(m.get("namespace") or ""), str(m.get("name") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                if "emptyDir" not in v:
                    continue
                ed = v.get("emptyDir") or {}
                tot_ed += 1
                sl = str(ed.get("sizeLimit") or "")
                med = str(ed.get("medium") or "Disk")
                if sl:
                    bounded += 1
                if med == "Memory":
                    mem_backed += 1
                rows.append({
                    "namespace": ns,
                    "pod": pod,
                    "volume": str(v.get("name") or ""),
                    "medium": med,
                    "sizeLimit": sl or "Unbounded",
                    "bounded": bool(sl),
                })
        rows.sort(key=lambda x: (x["bounded"], x["medium"] != "Memory", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "emptyDirVolumesTotal": tot_ed,
                "boundedCount": bounded,
                "unboundedCount": tot_ed - bounded,
                "memoryBackedCount": mem_backed,
                "boundedPct": round((bounded / tot_ed) * 100.0, 1) if tot_ed else 100.0,
            },
            "volumes": rows[:60],
        }

    def audit_pod_serviceaccount_usage_matrix(self) -> dict[str, Any]:
        """Per-namespace matrix of Running pods using dedicated vs shared 'default' ServiceAccount."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = ded = def_sa = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sa = str((p.get("spec") or {}).get("serviceAccountName") or "default")
            b = ns_map.setdefault(ns, {"pods": 0, "dedicatedSA": 0, "defaultSA": 0})
            tot += 1
            b["pods"] += 1
            if sa == "default":
                def_sa += 1
                b["defaultSA"] += 1
            else:
                ded += 1
                b["dedicatedSA"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "dedicatedPct": round((v["dedicatedSA"] / v["pods"]) * 100.0, 1) if v["pods"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["defaultSA"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "dedicatedSaPods": ded,
                "defaultSaPods": def_sa,
                "dedicatedPct": round((ded / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_startup_probe_matrix(self) -> dict[str, Any]:
        """Per-namespace Running container startupProbe adoption & liveness initialDelaySeconds audit."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_sp = high_delay = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "withStartupProbe": 0, "livenessDelayGe30s": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                if c.get("startupProbe"):
                    with_sp += 1
                    b["withStartupProbe"] += 1
                lp = c.get("livenessProbe") or {}
                if int(lp.get("initialDelaySeconds") or 0) >= 30:
                    high_delay += 1
                    b["livenessDelayGe30s"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "startupPct": round((v["withStartupProbe"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["withStartupProbe"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "withStartupProbeCount": with_sp,
                "livenessDelayGe30sCount": high_delay,
                "startupProbePct": round((with_sp / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_termination_grace_period_audit(self) -> dict[str, Any]:
        """Audit Running pods terminationGracePeriodSeconds across namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = short_cnt = default_cnt = long_cnt = max_sec = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            gp = spec.get("terminationGracePeriodSeconds")
            sec = 30 if gp is None else int(gp)
            b = ns_map.setdefault(ns, {"pods": 0, "shortUnder10s": 0, "default30s": 0, "longOver60s": 0, "maxSec": 0})
            tot += 1
            b["pods"] += 1
            if sec > max_sec:
                max_sec = sec
            if sec > b["maxSec"]:
                b["maxSec"] = sec
            if sec < 10:
                short_cnt += 1
                b["shortUnder10s"] += 1
            elif sec == 30:
                default_cnt += 1
                b["default30s"] += 1
            elif sec > 60:
                long_cnt += 1
                b["longOver60s"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["longOver60s"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "shortUnder10s": short_cnt,
                "default30s": default_cnt,
                "longOver60s": long_cnt,
                "maxGraceSec": max_sec,
            },
            "byNamespace": rows,
        }

    def audit_pod_host_network_matrix(self) -> dict[str, Any]:
        """Audit Running pods spec.hostNetwork exposure across system vs app namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        ns_map: dict[str, dict[str, int]] = {}
        tot = host_net = app_host_net = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            hn = bool((p.get("spec") or {}).get("hostNetwork"))
            b = ns_map.setdefault(ns, {"pods": 0, "hostNetwork": 0, "isolated": 0})
            tot += 1
            b["pods"] += 1
            if hn:
                host_net += 1
                b["hostNetwork"] += 1
                if ns not in sys_ns:
                    app_host_net += 1
            else:
                b["isolated"] += 1
        rows = [
            {"namespace": k, "systemExempt": k in sys_ns, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["hostNetwork"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "hostNetworkPods": host_net,
                "nonSystemHostNetworkPods": app_host_net,
                "isolatedPct": round(((tot - host_net) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_dns_policy_matrix(self) -> dict[str, Any]:
        """Audit Running pods spec.dnsPolicy distribution across namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = cf = cf_hn = df = none_p = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pol = str((p.get("spec") or {}).get("dnsPolicy") or "ClusterFirst")
            b = ns_map.setdefault(ns, {"pods": 0, "clusterFirst": 0, "clusterFirstHostNet": 0, "defaultPolicy": 0, "nonePolicy": 0})
            tot += 1
            b["pods"] += 1
            if pol == "ClusterFirstWithHostNet":
                cf_hn += 1
                b["clusterFirstHostNet"] += 1
            elif pol == "Default":
                df += 1
                b["defaultPolicy"] += 1
            elif pol == "None":
                none_p += 1
                b["nonePolicy"] += 1
            else:
                cf += 1
                b["clusterFirst"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "clusterFirstCount": cf,
                "clusterFirstHostNetCount": cf_hn,
                "defaultCount": df,
                "noneCount": none_p,
            },
            "byNamespace": rows,
        }

    def audit_pod_tolerations_coverage_matrix(self) -> dict[str, Any]:
        """Audit Running pods spec.tolerations (wildcard, custom, default-only) per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        default_keys = {"node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable"}
        ns_map: dict[str, dict[str, int]] = {}
        tot = wild = custom = default_only = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            tols = (p.get("spec") or {}).get("tolerations") or []
            has_wild = any(not t.get("key") and str(t.get("operator") or "") == "Exists" for t in tols)
            has_custom = any(t.get("key") and str(t.get("key")) not in default_keys for t in tols)
            b = ns_map.setdefault(ns, {"pods": 0, "wildcardToleration": 0, "customToleration": 0, "defaultOnly": 0})
            tot += 1
            b["pods"] += 1
            if has_wild:
                wild += 1
                b["wildcardToleration"] += 1
            elif has_custom:
                custom += 1
                b["customToleration"] += 1
            else:
                default_only += 1
                b["defaultOnly"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["wildcardToleration"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "wildcardTolerationPods": wild,
                "customTolerationPods": custom,
                "defaultOnlyPods": default_only,
            },
            "byNamespace": rows,
        }

    def audit_pod_image_tag_latest_matrix(self) -> dict[str, Any]:
        """Audit Running container image tags (:latest / untagged vs pinned semver / digest)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = latest_cnt = digest_cnt = pinned_cnt = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "latestOrUntagged": 0, "digestPinned": 0, "tagPinned": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                img = str(c.get("image") or "").strip()
                tot += 1
                b["containers"] += 1
                if "@sha256:" in img:
                    digest_cnt += 1
                    b["digestPinned"] += 1
                else:
                    last_seg = img.rsplit("/", 1)[-1]
                    if ":" not in last_seg or last_seg.endswith(":latest"):
                        latest_cnt += 1
                        b["latestOrUntagged"] += 1
                    else:
                        pinned_cnt += 1
                        b["tagPinned"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["latestOrUntagged"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "latestOrUntaggedCount": latest_cnt,
                "digestPinnedCount": digest_cnt,
                "tagPinnedCount": pinned_cnt,
                "pinnedPct": round(((tot - latest_cnt) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_ipc_uts_userns_matrix(self) -> dict[str, Any]:
        """Audit Running pods Kubernetes User Namespaces (spec.hostUsers=false) adoption per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        ns_map: dict[str, dict[str, int]] = {}
        tot = userns_cnt = host_users_cnt = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            hu = (p.get("spec") or {}).get("hostUsers")
            b = ns_map.setdefault(ns, {"pods": 0, "userNsIsolated": 0, "hostUsersDefault": 0})
            tot += 1
            b["pods"] += 1
            if hu is False:
                userns_cnt += 1
                b["userNsIsolated"] += 1
            else:
                host_users_cnt += 1
                b["hostUsersDefault"] += 1
        rows = [
            {"namespace": k, "systemExempt": k in sys_ns, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["userNsIsolated"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "userNsIsolatedPods": userns_cnt,
                "hostUsersDefaultPods": host_users_cnt,
                "userNsAdoptionPct": round((userns_cnt / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_env_vars_count_top(self) -> dict[str, Any]:
        """Rank top 25 Running containers by env var + envFrom count to spot config sprawl."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "containers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "containers": []}
        rows: list[dict[str, Any]] = []
        tot_c = tot_env = over50 = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                env_n = len(c.get("env") or [])
                ef_n = len(c.get("envFrom") or [])
                tot_c += 1
                tot_env += env_n
                if env_n >= 50:
                    over50 += 1
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "container": str(c.get("name") or ""),
                    "envCount": env_n,
                    "envFromCount": ef_n,
                })
        rows.sort(key=lambda r: (-r["envCount"], -r["envFromCount"], r["namespace"], r["pod"]))
        max_env = rows[0]["envCount"] if rows else 0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "totalEnvEntries": tot_env,
                "maxEnvCount": max_env,
                "over50EnvContainers": over50,
            },
            "containers": rows[:25],
        }

    def audit_pod_termination_message_policy_audit(self) -> dict[str, Any]:
        """Audit Running container terminationMessagePolicy (FallbackToLogsOnError vs File)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = fallback = file_only = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "fallbackToLogs": 0, "fileOnly": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                pol = str(c.get("terminationMessagePolicy") or "File")
                tot += 1
                b["containers"] += 1
                if pol == "FallbackToLogsOnError":
                    fallback += 1
                    b["fallbackToLogs"] += 1
                else:
                    file_only += 1
                    b["fileOnly"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["fallbackToLogs"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "fallbackToLogsCount": fallback,
                "fileOnlyCount": file_only,
                "fallbackPct": round((fallback / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_working_dir_and_args_audit(self) -> dict[str, Any]:
        """Audit Running container command/args/workingDir overrides vs image defaults."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = cmd_ov = args_ov = wd_ov = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "customCommand": 0, "customArgs": 0, "customWorkingDir": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                if c.get("command"):
                    cmd_ov += 1
                    b["customCommand"] += 1
                if c.get("args"):
                    args_ov += 1
                    b["customArgs"] += 1
                if c.get("workingDir"):
                    wd_ov += 1
                    b["customWorkingDir"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["customCommand"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "customCommandCount": cmd_ov,
                "customArgsCount": args_ov,
                "customWorkingDirCount": wd_ov,
            },
            "byNamespace": rows,
        }

    def audit_pod_resource_requests_ratio_matrix(self) -> dict[str, Any]:
        """Audit Running containers for explicit CPU & memory requests across namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = both = partial = none_r = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "bothRequests": 0, "partialRequests": 0, "noRequests": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                req = (c.get("resources") or {}).get("requests") or {}
                has_cpu = bool(req.get("cpu"))
                has_mem = bool(req.get("memory"))
                tot += 1
                b["containers"] += 1
                if has_cpu and has_mem:
                    both += 1
                    b["bothRequests"] += 1
                elif has_cpu or has_mem:
                    partial += 1
                    b["partialRequests"] += 1
                else:
                    none_r += 1
                    b["noRequests"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["noRequests"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "bothRequestsCount": both,
                "partialRequestsCount": partial,
                "noRequestsCount": none_r,
                "bothRequestsPct": round((both / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_host_aliases_audit(self) -> dict[str, Any]:
        """Audit Running pods injecting custom /etc/hosts entries via spec.hostAliases."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_ha = entries_tot = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            ha = (p.get("spec") or {}).get("hostAliases") or []
            b = ns_map.setdefault(ns, {"pods": 0, "withHostAliases": 0, "aliasEntries": 0})
            tot += 1
            b["pods"] += 1
            if ha:
                with_ha += 1
                b["withHostAliases"] += 1
                entries_tot += len(ha)
                b["aliasEntries"] += len(ha)
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["withHostAliases"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "podsWithHostAliases": with_ha,
                "aliasEntriesTotal": entries_tot,
                "cleanDnsOnly": with_ha == 0,
            },
            "byNamespace": rows,
        }

    def audit_pod_image_registry_domains(self) -> dict[str, Any]:
        """Inventory Running container images grouped by container registry host domain."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "registries": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "registries": []}
        reg_map: dict[str, dict[str, Any]] = {}
        tot = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            for c in ((p.get("spec") or {}).get("containers") or []):
                img = str(c.get("image") or "").strip()
                if not img:
                    continue
                first = img.split("/", 1)[0]
                reg = first if ("." in first or ":" in first or first == "localhost") else "docker.io"
                b = reg_map.setdefault(reg, {"containers": 0, "uniqueImages": set()})
                tot += 1
                b["containers"] += 1
                b["uniqueImages"].add(img)
        rows = [
            {
                "registry": k,
                "containers": v["containers"],
                "uniqueImages": len(v["uniqueImages"]),
                "sharePct": round((v["containers"] / tot) * 100.0, 1) if tot else 0.0,
            }
            for k, v in sorted(reg_map.items(), key=lambda kv: (-kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "distinctRegistries": len(rows),
                "topRegistry": rows[0]["registry"] if rows else "none",
            },
            "registries": rows,
        }

    def audit_pod_readonly_secret_mounts(self) -> dict[str, Any]:
        """Audit Running pod secret volumeMounts for readOnly: true hardening."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_m = ro_m = rw_m = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            sec_vols = {str(v.get("name") or "") for v in (spec.get("volumes") or []) if v.get("secret")}
            if not sec_vols:
                continue
            b = ns_map.setdefault(ns, {"secretMounts": 0, "readOnly": 0, "writableFlag": 0})
            for c in list(spec.get("containers") or []) + list(spec.get("initContainers") or []):
                for vm in (c.get("volumeMounts") or []):
                    if str(vm.get("name") or "") in sec_vols:
                        tot_m += 1
                        b["secretMounts"] += 1
                        if vm.get("readOnly"):
                            ro_m += 1
                            b["readOnly"] += 1
                        else:
                            rw_m += 1
                            b["writableFlag"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["writableFlag"], -kv[1]["secretMounts"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "secretMountsTotal": tot_m,
                "readOnlyMounts": ro_m,
                "writableFlagMounts": rw_m,
                "readOnlyPct": round((ro_m / tot_m) * 100.0, 1) if tot_m else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_startup_and_liveness_thresholds(self) -> dict[str, Any]:
        """Audit Running container livenessProbe failureThreshold & timeoutSeconds tuning."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_lp = tight_ft = tight_to = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "withLiveness": 0, "tightFailureThreshold": 0, "tightTimeout1s": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                lp = c.get("livenessProbe")
                if lp:
                    with_lp += 1
                    b["withLiveness"] += 1
                    ft = int(lp.get("failureThreshold") or 3)
                    to = int(lp.get("timeoutSeconds") or 1)
                    if ft <= 1:
                        tight_ft += 1
                        b["tightFailureThreshold"] += 1
                    if to <= 1:
                        tight_to += 1
                        b["tightTimeout1s"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["tightTimeout1s"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "withLivenessProbe": with_lp,
                "tightFailureThresholdLe1": tight_ft,
                "tightTimeoutLe1s": tight_to,
            },
            "byNamespace": rows,
        }

    def audit_pod_container_count_histogram(self) -> dict[str, Any]:
        """Distribution of Running pods by container count (1, 2, 3+) & initContainers per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = single = dual = multi = with_init = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            cn = len(spec.get("containers") or [])
            in_n = len(spec.get("initContainers") or [])
            b = ns_map.setdefault(ns, {"pods": 0, "singleContainer": 0, "twoContainers": 0, "threePlus": 0, "withInit": 0})
            tot += 1
            b["pods"] += 1
            if cn <= 1:
                single += 1
                b["singleContainer"] += 1
            elif cn == 2:
                dual += 1
                b["twoContainers"] += 1
            else:
                multi += 1
                b["threePlus"] += 1
            if in_n > 0:
                with_init += 1
                b["withInit"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "singleContainerPods": single,
                "twoContainerPods": dual,
                "threePlusContainerPods": multi,
                "podsWithInitContainers": with_init,
            },
            "byNamespace": rows,
        }

    def audit_pod_fsgroup_policy_matrix(self) -> dict[str, Any]:
        """Audit Running pods securityContext.fsGroup & fsGroupChangePolicy (OnRootMismatch vs Always)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_fsg = on_root = always_p = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sc = (p.get("spec") or {}).get("securityContext") or {}
            fsg = sc.get("fsGroup")
            pol = str(sc.get("fsGroupChangePolicy") or "Always")
            b = ns_map.setdefault(ns, {"pods": 0, "withFsGroup": 0, "onRootMismatch": 0, "alwaysPolicy": 0})
            tot += 1
            b["pods"] += 1
            if fsg is not None:
                with_fsg += 1
                b["withFsGroup"] += 1
                if pol == "OnRootMismatch":
                    on_root += 1
                    b["onRootMismatch"] += 1
                else:
                    always_p += 1
                    b["alwaysPolicy"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["withFsGroup"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "podsWithFsGroup": with_fsg,
                "onRootMismatchCount": on_root,
                "alwaysPolicyCount": always_p,
                "fastMountPct": round((on_root / with_fsg) * 100.0, 1) if with_fsg else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_image_pull_secrets_coverage(self) -> dict[str, Any]:
        """Audit Running pods referencing spec.imagePullSecrets across namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_ips = 0
        distinct_secs: set[str] = set()
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            ips = (p.get("spec") or {}).get("imagePullSecrets") or []
            b = ns_map.setdefault(ns, {"pods": 0, "withPullSecrets": 0, "publicOnly": 0})
            tot += 1
            b["pods"] += 1
            if ips:
                with_ips += 1
                b["withPullSecrets"] += 1
                for s in ips:
                    nm = str(s.get("name") or "")
                    if nm:
                        distinct_secs.add(f"{ns}/{nm}")
            else:
                b["publicOnly"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["withPullSecrets"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "withPullSecretsPods": with_ips,
                "distinctPullSecrets": len(distinct_secs),
                "coveragePct": round((with_ips / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_restart_count_top(self) -> dict[str, Any]:
        """Rank top 25 Running containers by cumulative restartCount across all namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "containers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "containers": []}
        rows: list[dict[str, Any]] = []
        tot_c = tot_r = with_r = 0
        for p in (raw.get("items") or []):
            status = p.get("status") or {}
            if str(status.get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for cs in (status.get("containerStatuses") or []):
                rc = int(cs.get("restartCount") or 0)
                tot_c += 1
                tot_r += rc
                if rc > 0:
                    with_r += 1
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "container": str(cs.get("name") or ""),
                    "restartCount": rc,
                    "ready": bool(cs.get("ready")),
                })
        rows.sort(key=lambda r: (-r["restartCount"], r["namespace"], r["pod"]))
        max_r = rows[0]["restartCount"] if rows else 0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "totalCumulativeRestarts": tot_r,
                "containersWithRestarts": with_r,
                "maxRestartCount": max_r,
                "zeroRestartPct": round(((tot_c - with_r) / tot_c) * 100.0, 1) if tot_c else 100.0,
            },
            "containers": rows[:25],
        }

    def audit_pod_priority_and_preemption_audit(self) -> dict[str, Any]:
        """Audit Running pod priorityClassName & preemptionPolicy across namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = crit = custom_p = default_p = never_pre = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            pc = str(spec.get("priorityClassName") or "")
            pp = str(spec.get("preemptionPolicy") or "PreemptLowerPriority")
            b = ns_map.setdefault(ns, {"pods": 0, "systemCritical": 0, "customPriority": 0, "defaultPriority": 0, "neverPreempt": 0})
            tot += 1
            b["pods"] += 1
            if pc in ("system-cluster-critical", "system-node-critical"):
                crit += 1
                b["systemCritical"] += 1
            elif pc:
                custom_p += 1
                b["customPriority"] += 1
            else:
                default_p += 1
                b["defaultPriority"] += 1
            if pp == "Never":
                never_pre += 1
                b["neverPreempt"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["systemCritical"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "systemCriticalPods": crit,
                "customPriorityPods": custom_p,
                "defaultPriorityPods": default_p,
                "neverPreemptPods": never_pre,
            },
            "byNamespace": rows,
        }

    def audit_pod_termination_grace_over_60s_list(self) -> dict[str, Any]:
        """List every Running pod with terminationGracePeriodSeconds > 60s for node-drain planning."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        tot = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            gp = (p.get("spec") or {}).get("terminationGracePeriodSeconds")
            sec = 30 if gp is None else int(gp)
            tot += 1
            if sec > 60:
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "graceSeconds": sec,
                })
        rows.sort(key=lambda r: (-r["graceSeconds"], r["namespace"], r["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "longGracePodsOver60s": len(rows),
                "maxGraceSeconds": rows[0]["graceSeconds"] if rows else 30,
            },
            "pods": rows,
        }

    def audit_pod_oomkilled_history_watch(self) -> dict[str, Any]:
        """Scan Running pods containerStatuses lastState.terminated for OOMKilled history."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "containers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "containers": []}
        tot_c = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            status = p.get("status") or {}
            if str(status.get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            for cs in (status.get("containerStatuses") or []):
                tot_c += 1
                term = (cs.get("lastState") or {}).get("terminated") or {}
                reason = str(term.get("reason") or "")
                exit_c = term.get("exitCode")
                if reason == "OOMKilled" or exit_c == 137:
                    rows.append({
                        "namespace": str(meta.get("namespace") or ""),
                        "pod": str(meta.get("name") or ""),
                        "container": str(cs.get("name") or ""),
                        "reason": reason or "Exit137",
                        "restartCount": int(cs.get("restartCount") or 0),
                    })
        rows.sort(key=lambda r: (-r["restartCount"], r["namespace"], r["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "oomKilledContainers": len(rows),
                "zeroOomHistory": len(rows) == 0,
            },
            "containers": rows,
        }

    def audit_pod_termination_log_fallback_list(self) -> dict[str, Any]:
        """Audit Running containers' terminationMessagePolicy for FallbackToLogsOnError crash-forensics coverage."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = fallback = file_only = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "fallbackToLogs": 0, "fileOnly": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                pol = str(c.get("terminationMessagePolicy") or "File")
                tot += 1
                b["containers"] += 1
                if pol == "FallbackToLogsOnError":
                    fallback += 1
                    b["fallbackToLogs"] += 1
                else:
                    file_only += 1
                    b["fileOnly"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "fallbackPct": round((v["fallbackToLogs"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["fileOnly"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "fallbackToLogsCount": fallback,
                "fileOnlyCount": file_only,
                "fallbackCoveragePct": round((fallback / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_evicted_and_failed_watch(self) -> dict[str, Any]:
        """Watchdog listing all Failed or Evicted pods across the cluster with reason & message."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "failedPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "failedPods": []}
        tot = evicted = failed_other = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            tot += 1
            st = p.get("status") or {}
            phase = str(st.get("phase") or "")
            reason = str(st.get("reason") or "")
            if phase == "Failed" or reason == "Evicted":
                if reason == "Evicted":
                    evicted += 1
                else:
                    failed_other += 1
                meta = p.get("metadata") or {}
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "phase": phase,
                    "reason": reason or "Failed",
                    "message": str(st.get("message") or "")[:140],
                })
        rows.sort(key=lambda x: (x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsTotal": tot,
                "evictedCount": evicted,
                "failedOtherCount": failed_other,
                "totalFailedOrEvicted": len(rows),
                "zeroFailedPods": len(rows) == 0,
            },
            "failedPods": rows[:50],
        }

    def audit_pod_image_pull_backoff_watch(self) -> dict[str, Any]:
        """Watchdog scanning containers for ImagePullBackOff, ErrImagePull, CrashLoopBackOff or config errors."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "waitingContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "waitingContainers": []}
        bad_reasons = {"ImagePullBackOff", "ErrImagePull", "CrashLoopBackOff", "CreateContainerConfigError", "InvalidImageName"}
        tot_c = pull_err = crash_err = cfg_err = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            st = p.get("status") or {}
            for cs in ((st.get("initContainerStatuses") or []) + (st.get("containerStatuses") or [])):
                tot_c += 1
                w = (cs.get("state") or {}).get("waiting") or {}
                reason = str(w.get("reason") or "")
                if reason in bad_reasons:
                    if reason in ("ImagePullBackOff", "ErrImagePull", "InvalidImageName"):
                        pull_err += 1
                    elif reason == "CrashLoopBackOff":
                        crash_err += 1
                    else:
                        cfg_err += 1
                    rows.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(cs.get("name") or ""),
                        "reason": reason,
                        "image": str(cs.get("image") or "")[:90],
                        "restarts": int(cs.get("restartCount") or 0),
                    })
        rows.sort(key=lambda x: (-x["restarts"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "imagePullErrors": pull_err,
                "crashLoopBackOffs": crash_err,
                "configErrors": cfg_err,
                "totalWaitingErrors": len(rows),
                "healthy": len(rows) == 0,
            },
            "waitingContainers": rows[:50],
        }

    def audit_pod_readiness_probe_coverage_audit(self) -> dict[str, Any]:
        """Per-namespace Running container readinessProbe coverage audit for zero-downtime rollouts."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_rp = missing_rp = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "withReadiness": 0, "missingReadiness": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                if c.get("readinessProbe"):
                    with_rp += 1
                    b["withReadiness"] += 1
                else:
                    missing_rp += 1
                    b["missingReadiness"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "readinessPct": round((v["withReadiness"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["missingReadiness"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "withReadinessProbe": with_rp,
                "missingReadinessProbe": missing_rp,
                "readinessCoveragePct": round((with_rp / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_liveness_probe_coverage_audit(self) -> dict[str, Any]:
        """Per-namespace Running container livenessProbe coverage audit for automated self-healing."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_lp = missing_lp = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "withLiveness": 0, "missingLiveness": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                if c.get("livenessProbe"):
                    with_lp += 1
                    b["withLiveness"] += 1
                else:
                    missing_lp += 1
                    b["missingLiveness"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "livenessPct": round((v["withLiveness"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["missingLiveness"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "withLivenessProbe": with_lp,
                "missingLivenessProbe": missing_lp,
                "livenessCoveragePct": round((with_lp / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_startup_probe_coverage_audit(self) -> dict[str, Any]:
        """Per-namespace Running container startupProbe adoption & liveness-without-startup risk audit."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_sp = live_no_sp = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "withStartup": 0, "livenessWithoutStartup": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                has_sp = bool(c.get("startupProbe"))
                has_lp = bool(c.get("livenessProbe"))
                if has_sp:
                    with_sp += 1
                    b["withStartup"] += 1
                elif has_lp:
                    live_no_sp += 1
                    b["livenessWithoutStartup"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "startupPct": round((v["withStartup"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["livenessWithoutStartup"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "withStartupProbe": with_sp,
                "livenessWithoutStartup": live_no_sp,
                "startupCoveragePct": round((with_sp / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_container_envfrom_sources_audit(self) -> dict[str, Any]:
        """Zero-secret per-namespace audit of envFrom ConfigMap & Secret bulk sources on Running containers."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_c = cm_refs = sec_refs = c_with = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "withEnvFrom": 0, "configMapRefs": 0, "secretRefs": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                b["containers"] += 1
                ef = c.get("envFrom") or []
                if ef:
                    c_with += 1
                    b["withEnvFrom"] += 1
                    for src in ef:
                        if src.get("configMapRef"):
                            cm_refs += 1
                            b["configMapRefs"] += 1
                        if src.get("secretRef"):
                            sec_refs += 1
                            b["secretRefs"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["secretRefs"] + kv[1]["configMapRefs"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot_c,
                "containersWithEnvFrom": c_with,
                "configMapEnvFromRefs": cm_refs,
                "secretEnvFromRefs": sec_refs,
            },
            "byNamespace": rows,
        }

    def audit_pod_qos_class_breakdown_audit(self) -> dict[str, Any]:
        """Per-namespace Running pod Kubernetes QoS class breakdown (Guaranteed, Burstable, BestEffort)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = guar = burst = best = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            qos = str((p.get("status") or {}).get("qosClass") or "BestEffort")
            b = ns_map.setdefault(ns, {"pods": 0, "guaranteed": 0, "burstable": 0, "bestEffort": 0})
            tot += 1
            b["pods"] += 1
            if qos == "Guaranteed":
                guar += 1
                b["guaranteed"] += 1
            elif qos == "Burstable":
                burst += 1
                b["burstable"] += 1
            else:
                best += 1
                b["bestEffort"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "protectedPct": round(((v["guaranteed"] + v["burstable"]) / v["pods"]) * 100.0, 1) if v["pods"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["bestEffort"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "guaranteedCount": guar,
                "burstableCount": burst,
                "bestEffortCount": best,
                "oomProtectedPct": round(((guar + burst) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_init_container_images_audit(self) -> dict[str, Any]:
        """Audit Running pod initContainers for image tags (:latest risk) and explicit resource limits."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "initContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "initContainers": []}
        tot_ic = latest_cnt = with_lim = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for ic in ((p.get("spec") or {}).get("initContainers") or []):
                tot_ic += 1
                img = str(ic.get("image") or "")
                is_latest = img.endswith(":latest") or (":" not in img.split("/")[-1] and "@" not in img)
                lim = (ic.get("resources") or {}).get("limits") or {}
                has_lim = bool(lim.get("cpu") or lim.get("memory"))
                if is_latest:
                    latest_cnt += 1
                if has_lim:
                    with_lim += 1
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "initContainer": str(ic.get("name") or ""),
                    "image": img[:90],
                    "latestRisk": is_latest,
                    "hasLimits": has_lim,
                })
        rows.sort(key=lambda x: (not x["latestRisk"], x["hasLimits"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "initContainersTotal": tot_ic,
                "latestTagRiskCount": latest_cnt,
                "withResourceLimits": with_lim,
                "limitsCoveragePct": round((with_lim / tot_ic) * 100.0, 1) if tot_ic else 100.0,
            },
            "initContainers": rows[:60],
        }

    def audit_pod_volume_subpath_usage_audit(self) -> dict[str, Any]:
        """Audit Running containers for volumeMounts subPath/subPathExpr (ConfigMap subPath disables live reload)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "subPathMounts": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "subPathMounts": []}
        tot_m = sub_cnt = cm_sub = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            cm_vols = {str(v.get("name") or "") for v in ((p.get("spec") or {}).get("volumes") or []) if v.get("configMap")}
            for c in ((p.get("spec") or {}).get("containers") or []):
                for vm in (c.get("volumeMounts") or []):
                    tot_m += 1
                    sp = str(vm.get("subPath") or vm.get("subPathExpr") or "")
                    if not sp:
                        continue
                    sub_cnt += 1
                    vname = str(vm.get("name") or "")
                    is_cm = vname in cm_vols
                    if is_cm:
                        cm_sub += 1
                    rows.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "volume": vname,
                        "subPath": sp[:60],
                        "isConfigMap": is_cm,
                    })
        rows.sort(key=lambda x: (not x["isConfigMap"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumeMountsTotal": tot_m,
                "subPathMountsTotal": sub_cnt,
                "configMapSubPathCount": cm_sub,
            },
            "subPathMounts": rows[:60],
        }

    def audit_pod_image_digest_vs_tag_audit(self) -> dict[str, Any]:
        """Per-namespace audit of immutable @sha256: digest-pinned vs mutable :tag container images."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = dig = tag_only = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "digestPinned": 0, "tagOnly": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                img = str(c.get("image") or "")
                tot += 1
                b["containers"] += 1
                if "@sha256:" in img:
                    dig += 1
                    b["digestPinned"] += 1
                else:
                    tag_only += 1
                    b["tagOnly"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "digestPct": round((v["digestPinned"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["tagOnly"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "digestPinnedCount": dig,
                "tagOnlyCount": tag_only,
                "digestPinnedPct": round((dig / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_container_lifecycle_hooks_list(self) -> dict[str, Any]:
        """Inventory of Running containers configuring preStop or postStart graceful-shutdown lifecycle hooks."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "hooks": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "hooks": []}
        tot_c = pre_cnt = post_cnt = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                lc = c.get("lifecycle") or {}
                has_pre = bool(lc.get("preStop"))
                has_post = bool(lc.get("postStart"))
                if has_pre:
                    pre_cnt += 1
                if has_post:
                    post_cnt += 1
                if has_pre or has_post:
                    rows.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "preStop": has_pre,
                        "postStart": has_post,
                    })
        rows.sort(key=lambda x: (x["namespace"], x["pod"], x["container"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot_c,
                "withPreStopCount": pre_cnt,
                "withPostStartCount": post_cnt,
                "preStopCoveragePct": round((pre_cnt / tot_c) * 100.0, 1) if tot_c else 0.0,
            },
            "hooks": rows[:60],
        }

    def audit_pod_env_valuefrom_fieldref_audit(self) -> dict[str, Any]:
        """Zero-secret per-namespace breakdown of container env var sources (Downward API, CM, Secret, literal)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_e = fld = cm = sec = lit = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"envVars": 0, "downwardApi": 0, "configMapKeyRef": 0, "secretKeyRef": 0, "literal": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                for ev in (c.get("env") or []):
                    tot_e += 1
                    b["envVars"] += 1
                    vf = ev.get("valueFrom") or {}
                    if vf.get("fieldRef") or vf.get("resourceFieldRef"):
                        fld += 1
                        b["downwardApi"] += 1
                    elif vf.get("configMapKeyRef"):
                        cm += 1
                        b["configMapKeyRef"] += 1
                    elif vf.get("secretKeyRef"):
                        sec += 1
                        b["secretKeyRef"] += 1
                    else:
                        lit += 1
                        b["literal"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["envVars"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "envVarsTotal": tot_e,
                "downwardApiCount": fld,
                "configMapKeyRefCount": cm,
                "secretKeyRefCount": sec,
                "literalCount": lit,
            },
            "byNamespace": rows,
        }

    def audit_pod_container_imagepull_always_list(self) -> dict[str, Any]:
        """Exact inventory of Running containers with imagePullPolicy=Always (registry outage / rate-limit risk)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "alwaysPullContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "alwaysPullContainers": []}
        tot_c = if_not = always = never = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                pol = str(c.get("imagePullPolicy") or "IfNotPresent")
                if pol == "Always":
                    always += 1
                    rows.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "image": str(c.get("image") or "")[:90],
                    })
                elif pol == "Never":
                    never += 1
                else:
                    if_not += 1
        rows.sort(key=lambda x: (x["namespace"], x["pod"], x["container"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot_c,
                "alwaysPullCount": always,
                "ifNotPresentCount": if_not,
                "neverPullCount": never,
                "cacheFriendlyPct": round(((if_not + never) / tot_c) * 100.0, 1) if tot_c else 100.0,
            },
            "alwaysPullContainers": rows[:60],
        }

    def audit_pod_termination_grace_zero_list(self) -> dict[str, Any]:
        """Exact inventory of Running pods with terminationGracePeriodSeconds < 10s (abrupt SIGKILL risk)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "shortGracePods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "shortGracePods": []}
        tot = zero_c = short_c = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            gp = (p.get("spec") or {}).get("terminationGracePeriodSeconds")
            gval = int(gp) if gp is not None else 30
            if gval < 10:
                short_c += 1
                if gval == 0:
                    zero_c += 1
                meta = p.get("metadata") or {}
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "graceSeconds": gval,
                })
        rows.sort(key=lambda x: (x["graceSeconds"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "shortGraceUnder10s": short_c,
                "zeroGracePods": zero_c,
                "zeroAbruptKills": short_c == 0,
            },
            "shortGracePods": rows[:60],
        }
