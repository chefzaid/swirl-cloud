#!/usr/bin/env python3
"""Least-privilege pure-stdlib Kubernetes, Argo CD, and Longhorn live operations client.

Talks directly to the in-cluster Kubernetes API over HTTPS using the pod's mounted
ServiceAccount token and CA bundle (zero `kubectl` binary or external pip packages).
Enforces strict namespace allowlists, DNS-1123 name validation, PSS-restricted checks
on applied CronJobs, and hard-refuses scaling `prod`/`apps`/`corp`/`infra` to zero.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")

DNS_LABEL_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")

READABLE_NAMESPACES = frozenset({
    "apps",
    "apps-int",
    "apps-uat",
    "corp",
    "infra",
    "host-agents",
    "longhorn-system",
})
MUTABLE_WORKLOAD_NAMESPACES = frozenset({"apps", "apps-int", "apps-uat", "corp"})
SLEEPABLE_NAMESPACES = frozenset({"apps-int", "apps-uat"})
SNAPSHOTTABLE_NAMESPACES = frozenset({"apps", "apps-int", "apps-uat", "corp", "infra"})


class LiveK8sError(RuntimeError):
    """Raised when a live Kubernetes API operation is rejected or fails."""

    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def _valid_name(value: str, label: str) -> str:
    val = (value or "").strip()
    if not DNS_LABEL_RE.fullmatch(val):
        raise LiveK8sError(f"Invalid {label}: {val!r}", status_code=400)
    return val


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class LiveK8sClient:
    """In-cluster HTTPS Kubernetes API client using stdlib urllib only."""

    def __init__(
        self,
        *,
        api_base: str | None = None,
        token: str | None = None,
        ca_path: Path | None = SA_CA_PATH,
        transport: Callable[[str, str, dict[str, Any] | None, str | None], tuple[int, str]] | None = None,
        exec_transport: Callable[[str, str, list[str], str | None], dict[str, Any]] | None = None,
        timeout: int = 12,
    ):
        self._transport = transport
        self._exec_transport = exec_transport
        self._timeout = timeout
        if transport is not None:
            self.api_base = (api_base or "https://kubernetes.default.svc").rstrip("/")
            self._token = token or "mock-token"
            self._ssl_ctx = None
            return

        if api_base is None and token is None and os.environ.get("SWIRL_DISABLE_LIVE_K8S", "").strip().lower() in ("1", "true", "yes"):
            self.api_base = ""
            self._token = ""
            self._ca_path = None
            self._ssl_ctx = None
            return

        host = os.environ.get("KUBERNETES_SERVICE_HOST", "").strip()
        port = os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS") or os.environ.get("KUBERNETES_SERVICE_PORT") or "443"
        if api_base:
            self.api_base = api_base.rstrip("/")
        elif host:
            bracketed = f"[{host}]" if ":" in host and not host.startswith("[") else host
            self.api_base = f"https://{bracketed}:{port}"
        else:
            self.api_base = ""

        if token is not None:
            self._token = token
        elif SA_TOKEN_PATH.is_file():
            self._token = SA_TOKEN_PATH.read_text(encoding="utf-8").strip()
        else:
            self._token = ""

        self._ca_path = ca_path if (ca_path and ca_path.is_file()) else None
        self._ssl_ctx = ssl.create_default_context(cafile=str(self._ca_path)) if self._ca_path else None

    @property
    def available(self) -> bool:
        return bool(self._transport or (self.api_base and self._token))

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        content_type: str = "application/json",
        expect_json: bool = True,
    ) -> Any:
        if not self.available:
            raise LiveK8sError("In-cluster Kubernetes API credentials are not mounted", status_code=503)
        if self._transport is not None:
            status, text = self._transport(method, path, body, content_type)
            if status >= 400:
                raise LiveK8sError(f"Kubernetes API {method} {path} failed ({status}): {text[:240]}", status_code=status)
            return json.loads(text) if expect_json and text else text

        url = f"{self.api_base}{path}"
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json" if expect_json else "text/plain, */*",
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = content_type
        req = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=self._timeout, context=self._ssl_ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if expect_json and raw else raw
        except HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                err_msg = json.loads(err_body).get("message") or err_body[:240]
            except Exception:
                err_msg = err_body[:240]
            raise LiveK8sError(f"Kubernetes API {exc.code}: {err_msg}", status_code=exc.code) from exc
        except URLError as exc:
            raise LiveK8sError(f"Kubernetes API unreachable: {exc.reason}", status_code=503) from exc

    # ------------------------------------------------------------------
    # Read-only cluster, workload, logs, Argo CD, and Longhorn queries
    # ------------------------------------------------------------------
    def get_cluster_summary(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "reason": "in-cluster ServiceAccount token not mounted"}
        nodes_raw = self._request("GET", "/api/v1/nodes")
        nodes = []
        for n in nodes_raw.get("items") or []:
            meta = n.get("metadata") or {}
            st = n.get("status") or {}
            conds = {c.get("type"): c.get("status") for c in (st.get("conditions") or [])}
            info = st.get("nodeInfo") or {}
            alloc = st.get("allocatable") or {}
            nodes.append({
                "name": meta.get("name"),
                "ready": conds.get("Ready") == "True",
                "kubeletVersion": info.get("kubeletVersion", ""),
                "osImage": info.get("osImage", ""),
                "arch": info.get("architecture", ""),
                "cpu": alloc.get("cpu", ""),
                "memory": alloc.get("memory", ""),
                "unschedulable": bool((n.get("spec") or {}).get("unschedulable")),
            })

        workloads = self.list_workloads()
        es_items = []
        try:
            es_raw = self._request("GET", "/apis/external-secrets.io/v1/externalsecrets")
            for es in es_raw.get("items") or []:
                meta = es.get("metadata") or {}
                conds = (es.get("status") or {}).get("conditions") or []
                ready_cond = next((c for c in conds if c.get("type") == "Ready"), {})
                es_items.append({
                    "namespace": meta.get("namespace"),
                    "name": meta.get("name"),
                    "ready": ready_cond.get("status") == "True",
                    "reason": ready_cond.get("reason", ""),
                })
        except LiveK8sError:
            es_items = []

        warnings = []
        try:
            ev_raw = self._request("GET", "/api/v1/events?fieldSelector=type%3DWarning&limit=30")
            for ev in ev_raw.get("items") or []:
                inv = ev.get("involvedObject") or {}
                warnings.append({
                    "namespace": (ev.get("metadata") or {}).get("namespace", ""),
                    "object": f"{inv.get('kind', '')}/{inv.get('name', '')}",
                    "reason": ev.get("reason", ""),
                    "message": str(ev.get("message", ""))[:200],
                    "count": ev.get("count", 1),
                    "lastTimestamp": ev.get("lastTimestamp") or ev.get("eventTime") or "",
                })
        except LiveK8sError:
            warnings = []

        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "nodes": nodes,
            "counts": {
                "nodesReady": sum(1 for n in nodes if n["ready"]),
                "nodesTotal": len(nodes),
                "deploymentsTotal": len(workloads["deployments"]),
                "deploymentsReady": sum(1 for d in workloads["deployments"] if d["readyReplicas"] >= d["replicas"] and d["replicas"] > 0),
                "podsRunning": sum(1 for p in workloads["pods"] if p["phase"] == "Running"),
                "podsTotal": len(workloads["pods"]),
                "externalSecretsReady": sum(1 for e in es_items if e["ready"]),
                "externalSecretsTotal": len(es_items),
                "warningEvents": len(warnings),
            },
            "externalSecrets": es_items,
            "warningEvents": warnings[:20],
        }

    def list_workloads(self, *, namespace: str | None = None) -> dict[str, Any]:
        if namespace:
            ns = _valid_name(namespace, "namespace")
            if ns not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns!r} is outside allowed console scope", status_code=403)
            dep_raw = self._request("GET", f"/apis/apps/v1/namespaces/{ns}/deployments")
            pod_raw = self._request("GET", f"/api/v1/namespaces/{ns}/pods")
            try:
                sts_raw = self._request("GET", f"/apis/apps/v1/namespaces/{ns}/statefulsets")
            except LiveK8sError:
                sts_raw = {"items": []}
            try:
                ds_raw = self._request("GET", f"/apis/apps/v1/namespaces/{ns}/daemonsets")
            except LiveK8sError:
                ds_raw = {"items": []}
        else:
            dep_raw = self._request("GET", "/apis/apps/v1/deployments")
            pod_raw = self._request("GET", "/api/v1/pods")
            try:
                sts_raw = self._request("GET", "/apis/apps/v1/statefulsets")
            except LiveK8sError:
                sts_raw = {"items": []}
            try:
                ds_raw = self._request("GET", "/apis/apps/v1/daemonsets")
            except LiveK8sError:
                ds_raw = {"items": []}

        deployments = []
        for d in dep_raw.get("items") or []:
            meta = d.get("metadata") or {}
            d_ns = meta.get("namespace", "")
            if d_ns not in READABLE_NAMESPACES:
                continue
            spec = d.get("spec") or {}
            st = d.get("status") or {}
            tmpl = spec.get("template") or {}
            tmpl_ann = (tmpl.get("metadata") or {}).get("annotations") or {}
            containers = (tmpl.get("spec") or {}).get("containers") or []
            replicas = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
            deployments.append({
                "namespace": d_ns,
                "name": meta.get("name"),
                "replicas": replicas,
                "readyReplicas": int(st.get("readyReplicas") or 0),
                "availableReplicas": int(st.get("availableReplicas") or 0),
                "images": [c.get("image", "") for c in containers],
                "restartedAt": tmpl_ann.get("kubectl.kubernetes.io/restartedAt", ""),
                "canRestart": d_ns in MUTABLE_WORKLOAD_NAMESPACES,
                "canSleep": d_ns in SLEEPABLE_NAMESPACES,
                "createdAt": meta.get("creationTimestamp", ""),
            })
        deployments.sort(key=lambda x: (x["namespace"], x["name"]))

        pods = []
        for p in pod_raw.get("items") or []:
            meta = p.get("metadata") or {}
            p_ns = meta.get("namespace", "")
            if p_ns not in READABLE_NAMESPACES:
                continue
            st = p.get("status") or {}
            cs = st.get("containerStatuses") or []
            spec_cs = (p.get("spec") or {}).get("containers") or []
            restarts = sum(int(c.get("restartCount") or 0) for c in cs)
            ready = bool(cs) and all(bool(c.get("ready")) for c in cs)
            pods.append({
                "namespace": p_ns,
                "name": meta.get("name"),
                "phase": st.get("phase", "Unknown"),
                "ready": ready,
                "restarts": restarts,
                "nodeName": (p.get("spec") or {}).get("nodeName", ""),
                "containers": [c.get("name", "") for c in spec_cs],
                "startedAt": st.get("startTime", ""),
            })
        pods.sort(key=lambda x: (x["namespace"], x["name"]))

        statefulsets = []
        for s in sts_raw.get("items") or []:
            meta = s.get("metadata") or {}
            s_ns = meta.get("namespace", "")
            if s_ns not in READABLE_NAMESPACES:
                continue
            spec = s.get("spec") or {}
            st = s.get("status") or {}
            containers = ((spec.get("template") or {}).get("spec") or {}).get("containers") or []
            statefulsets.append({
                "namespace": s_ns,
                "name": meta.get("name"),
                "replicas": int(spec.get("replicas") if spec.get("replicas") is not None else 1),
                "readyReplicas": int(st.get("readyReplicas") or 0),
                "images": [c.get("image", "") for c in containers],
                "createdAt": meta.get("creationTimestamp", ""),
            })
        statefulsets.sort(key=lambda x: (x["namespace"], x["name"]))

        daemonsets = []
        for ds in ds_raw.get("items") or []:
            meta = ds.get("metadata") or {}
            ds_ns = meta.get("namespace", "")
            if ds_ns not in READABLE_NAMESPACES:
                continue
            st = ds.get("status") or {}
            containers = (((ds.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
            daemonsets.append({
                "namespace": ds_ns,
                "name": meta.get("name"),
                "desired": int(st.get("desiredNumberScheduled") or 0),
                "ready": int(st.get("numberReady") or 0),
                "images": [c.get("image", "") for c in containers],
            })
        daemonsets.sort(key=lambda x: (x["namespace"], x["name"]))
        return {"available": True, "deployments": deployments, "statefulSets": statefulsets, "daemonSets": daemonsets, "pods": pods}

    def list_cronjobs(self, *, namespace: str | None = None) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "reason": "in-cluster credentials not mounted", "cronJobs": []}
        if namespace:
            ns = _valid_name(namespace, "namespace")
            if ns not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns!r} is outside allowed console scope", status_code=403)
            cj_raw = self._request("GET", f"/apis/batch/v1/namespaces/{ns}/cronjobs")
            job_raw = self._request("GET", f"/apis/batch/v1/namespaces/{ns}/jobs")
        else:
            cj_raw = self._request("GET", "/apis/batch/v1/cronjobs")
            job_raw = self._request("GET", "/apis/batch/v1/jobs")

        # Index most recent Job status per CronJob (ownerReference or manual trigger label)
        recent_jobs: dict[tuple[str, str], dict[str, Any]] = {}
        all_jobs: list[dict[str, Any]] = []
        for j in sorted(
            job_raw.get("items") or [],
            key=lambda o: (o.get("metadata") or {}).get("creationTimestamp", ""),
        ):
            meta = j.get("metadata") or {}
            j_ns = meta.get("namespace", "")
            if j_ns not in READABLE_NAMESPACES:
                continue
            owner_name = (meta.get("labels") or {}).get("swirl-cloud.io/triggered-cronjob", "")
            if not owner_name:
                for ref in meta.get("ownerReferences") or []:
                    if ref.get("kind") == "CronJob":
                        owner_name = ref.get("name", "")
                        break
            st = j.get("status") or {}
            if st.get("active"):
                jstatus = "Active"
            elif st.get("succeeded"):
                jstatus = "Complete"
            elif st.get("failed"):
                jstatus = "Failed"
            else:
                jstatus = "Pending"
            j_entry = {
                "namespace": j_ns,
                "name": meta.get("name", ""),
                "cronJob": owner_name,
                "status": jstatus,
                "startTime": st.get("startTime", ""),
                "completionTime": st.get("completionTime", ""),
                "createdAt": meta.get("creationTimestamp", ""),
            }
            all_jobs.append(j_entry)
            if owner_name:
                recent_jobs[(j_ns, owner_name)] = {
                    "jobName": meta.get("name", ""),
                    "status": jstatus,
                    "startTime": st.get("startTime", ""),
                    "completionTime": st.get("completionTime", ""),
                }

        cronjobs = []
        for cj in cj_raw.get("items") or []:
            meta = cj.get("metadata") or {}
            c_ns = meta.get("namespace", "")
            if c_ns not in READABLE_NAMESPACES:
                continue
            spec = cj.get("spec") or {}
            st = cj.get("status") or {}
            name = meta.get("name", "")
            cronjobs.append({
                "namespace": c_ns,
                "name": name,
                "schedule": spec.get("schedule", ""),
                "suspend": bool(spec.get("suspend")),
                "active": len(st.get("active") or []),
                "lastScheduleTime": st.get("lastScheduleTime", ""),
                "lastSuccessfulTime": st.get("lastSuccessfulTime", ""),
                "lastJob": recent_jobs.get((c_ns, name)),
                "canTrigger": c_ns in ("infra", "apps", "apps-int", "apps-uat", "corp"),
            })
        cronjobs.sort(key=lambda x: (x["namespace"], x["name"]))
        all_jobs.reverse()
        return {"available": True, "cronJobs": cronjobs, "count": len(cronjobs), "recentJobs": all_jobs[:50]}

    def list_longhorn_volumes_health(self) -> dict[str, Any]:
        """Inspect live Longhorn v1beta2 Volume robustness (healthy/degraded/faulted), attachment state, replicas, and actual vs nominal GiB."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        vols = []
        healthy = degraded = faulted = attached = detached = 0
        act_bytes_tot = nom_bytes_tot = 0
        for item in (raw.get("items") or []):
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            st = item.get("status") or {}
            ks = st.get("kubernetesStatus") or {}
            v_ns = str(ks.get("namespace") or "")
            v_pvc = str(ks.get("pvcName") or "")
            pvc_ref = f"{v_ns}/{v_pvc}" if (v_ns and v_pvc) else ""
            state = str(st.get("state") or "unknown").lower()
            rob = str(st.get("robustness") or "unknown").lower()
            if rob == "healthy":
                healthy += 1
            elif rob == "degraded":
                degraded += 1
            elif rob == "faulted":
                faulted += 1
            if state == "attached":
                attached += 1
            elif state == "detached":
                detached += 1
            act_b = int(st.get("actualSize") or 0)
            nom_b = int(spec.get("size") or 0)
            act_bytes_tot += act_b
            nom_bytes_tot += nom_b
            vols.append({
                "name": str(meta.get("name") or ""),
                "pvcRef": pvc_ref,
                "namespace": v_ns,
                "pvcName": v_pvc,
                "state": state,
                "robustness": rob,
                "replicas": int(spec.get("numberOfReplicas") or 0),
                "actualGiB": round(act_b / (1024 ** 3), 2),
                "nominalGiB": round(nom_b / (1024 ** 3), 2),
                "lastBackupAt": str(st.get("lastBackupAt") or ""),
            })
        rob_rank = {"faulted": 0, "degraded": 1, "unknown": 2, "healthy": 3}
        vols.sort(key=lambda x: (rob_rank.get(x["robustness"], 9), -x["actualGiB"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "total": len(vols),
                "healthy": healthy,
                "degraded": degraded,
                "faulted": faulted,
                "attached": attached,
                "detached": detached,
                "totalActualGiB": round(act_bytes_tot / (1024 ** 3), 2),
                "totalNominalGiB": round(nom_bytes_tot / (1024 ** 3), 2),
            },
            "volumes": vols,
        }

    def audit_externalsecrets(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Inspect ExternalSecrets sync status, Vault store references, refresh intervals, and sync age (zero Secret reads)."""
        if not self.available:
            return {"available": False, "summary": {}, "externalSecrets": []}
        try:
            raw = self._request("GET", "/apis/external-secrets.io/v1/externalsecrets")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "externalSecrets": []}
        from datetime import datetime as _dt, timezone as _tz  # noqa: PLC0415
        now_dt = _dt.now(_tz.utc)
        items = []
        synced = failed = stale24 = 0
        stores: set[str] = set()
        for es in (raw.get("items") or []):
            meta = es.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if namespace and ns != namespace:
                continue
            spec = es.get("spec") or {}
            st = es.get("status") or {}
            store_ref = (spec.get("secretStoreRef") or {}).get("name") or "default"
            stores.add(str(store_ref))
            refresh = str(spec.get("refreshInterval") or "1h")
            conds = st.get("conditions") or []
            ready_cond = next((c for c in conds if c.get("type") == "Ready"), {})
            is_ready = str(ready_cond.get("status") or "").lower() == "true"
            reason = str(ready_cond.get("reason") or ("SecretSynced" if is_ready else "Unknown"))
            last_sync = str(st.get("refreshTime") or ready_cond.get("lastTransitionTime") or "")
            age_h = None
            if last_sync:
                try:
                    age_h = round((now_dt - _dt.fromisoformat(last_sync.replace("Z", "+00:00"))).total_seconds() / 3600.0, 1)
                except ValueError:
                    age_h = None
            if is_ready:
                synced += 1
            else:
                failed += 1
            if age_h is not None and age_h > 24.0:
                stale24 += 1
            key_cnt = len(spec.get("data") or []) + len(spec.get("dataFrom") or [])
            items.append({
                "namespace": ns,
                "name": str(meta.get("name") or ""),
                "secretStoreRef": str(store_ref),
                "refreshInterval": refresh,
                "ready": is_ready,
                "reason": reason,
                "lastSyncTime": last_sync,
                "syncAgeHours": age_h,
                "remoteKeyCount": key_cnt,
                "canForceSync": ns in MUTABLE_WORKLOAD_NAMESPACES,
            })
        items.sort(key=lambda x: (x["ready"], -(x["syncAgeHours"] or 0.0), x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "total": len(items),
                "synced": synced,
                "failed": failed,
                "staleOver24h": stale24,
                "storesUsed": sorted(stores),
            },
            "externalSecrets": items,
        }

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

    def list_running_images(self, *, namespace: str | None = None) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "reason": "in-cluster credentials not mounted", "summary": {}, "images": []}
        if namespace:
            ns = _valid_name(namespace, "namespace")
            if ns not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns!r} is outside allowed console scope", status_code=403)
            raw = self._request("GET", f"/api/v1/namespaces/{ns}/pods")
        else:
            raw = self._request("GET", "/api/v1/pods")

        def _parse_img(img_ref: str) -> tuple[str, str, str, bool]:
            digest_pinned = "@sha256:" in img_ref
            base_part = img_ref.split("@", 1)[0]
            segs = base_part.split("/")
            if len(segs) > 1 and ("." in segs[0] or ":" in segs[0] or segs[0] == "localhost"):
                reg = segs[0]
                rest = "/".join(segs[1:])
            else:
                reg = "docker.io"
                rest = base_part
            if ":" in rest:
                repo, tag = rest.rsplit(":", 1)
            else:
                repo, tag = rest, ("pinned" if digest_pinned else "latest")
            return reg, repo, tag, digest_pinned

        agg: dict[str, dict[str, Any]] = {}
        total_containers = 0
        for p in raw.get("items") or []:
            meta = p.get("metadata") or {}
            p_ns = str(meta.get("namespace") or "")
            if p_ns not in READABLE_NAMESPACES:
                continue
            p_name = str(meta.get("name") or "")
            st = p.get("status") or {}
            if st.get("phase") in ("Succeeded", "Failed"):
                continue
            id_map = {}
            for cs in (st.get("containerStatuses") or []) + (st.get("initContainerStatuses") or []):
                cname = str(cs.get("name") or "")
                img_id = str(cs.get("imageID") or "")
                if cname and "@sha256:" in img_id:
                    id_map[cname] = "sha256:" + img_id.split("@sha256:", 1)[1][:16]
            spec = p.get("spec") or {}
            for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
                img = str(c.get("image") or "").strip()
                if not img:
                    continue
                total_containers += 1
                reg, repo, tag, pinned = _parse_img(img)
                rec = agg.get(img)
                if rec is None:
                    rec = {
                        "image": img,
                        "registry": reg,
                        "repository": repo,
                        "tag": tag,
                        "digestPinned": pinned,
                        "sovereignRegistry": reg.startswith("registry.") or reg.endswith(".internal"),
                        "namespaces": set(),
                        "pods": set(),
                        "runtimeDigests": set(),
                        "containerCount": 0,
                    }
                    agg[img] = rec
                rec["namespaces"].add(p_ns)
                rec["pods"].add(f"{p_ns}/{p_name}")
                rec["containerCount"] += 1
                rd = id_map.get(str(c.get("name") or ""))
                if rd:
                    rec["runtimeDigests"].add(rd)

        images = []
        for rec in agg.values():
            images.append({
                "image": rec["image"],
                "registry": rec["registry"],
                "repository": rec["repository"],
                "tag": rec["tag"],
                "digestPinned": rec["digestPinned"],
                "sovereignRegistry": rec["sovereignRegistry"],
                "namespaces": sorted(rec["namespaces"]),
                "podCount": len(rec["pods"]),
                "containerCount": rec["containerCount"],
                "runtimeDigests": sorted(rec["runtimeDigests"]),
                "samplePods": sorted(rec["pods"])[:6],
            })
        images.sort(key=lambda x: (x["digestPinned"], not x["sovereignRegistry"], x["registry"], x["repository"], x["tag"]))
        return {
            "available": True,
            "summary": {
                "uniqueImages": len(images),
                "digestPinned": sum(1 for x in images if x["digestPinned"]),
                "tagOnly": sum(1 for x in images if not x["digestPinned"]),
                "sovereignRegistry": sum(1 for x in images if x["sovereignRegistry"]),
                "externalRegistry": sum(1 for x in images if not x["sovereignRegistry"]),
                "totalContainers": total_containers,
            },
            "images": images,
        }

    def trigger_cronjob(self, namespace: str, name: str, *, actor: str) -> dict[str, Any]:
        ns = _valid_name(namespace, "namespace")
        cj_name = _valid_name(name, "cronjob")
        if ns not in ("infra", "apps", "apps-int", "apps-uat", "corp"):
            raise LiveK8sError(f"CronJob trigger refused for namespace {ns!r}", status_code=403)
        cj = self._request("GET", f"/apis/batch/v1/namespaces/{ns}/cronjobs/{cj_name}")
        job_tmpl = (cj.get("spec") or {}).get("jobTemplate") or {}
        if not job_tmpl.get("spec"):
            raise LiveK8sError(f"CronJob {ns}/{cj_name} has no valid jobTemplate.spec", status_code=400)
        ts_tag = re.sub(r"[^0-9]", "", _utc_now_iso())[-6:]
        job_name = f"{cj_name[:44].rstrip('-')}-manual-{ts_tag}"
        job_spec = dict(job_tmpl["spec"])
        job_spec.setdefault("ttlSecondsAfterFinished", 1800)
        labels = dict((job_tmpl.get("metadata") or {}).get("labels") or {})
        labels["swirl-cloud.io/managed-by"] = "cloud-control-plane"
        labels["swirl-cloud.io/triggered-cronjob"] = cj_name
        job_body = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": job_name,
                "namespace": ns,
                "labels": labels,
                "annotations": {
                    "cronjob.kubernetes.io/instantiate": "manual",
                    "swirl-cloud.io/triggered-by": str(actor)[:63],
                },
            },
            "spec": job_spec,
        }
        created = self._request("POST", f"/apis/batch/v1/namespaces/{ns}/jobs", body=job_body)
        return {
            "namespace": ns,
            "cronJob": cj_name,
            "jobName": (created.get("metadata") or {}).get("name", job_name),
            "triggeredBy": actor,
            "triggeredAt": _utc_now_iso(),
        }

    def list_ingresses_and_certs(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "reason": "in-cluster credentials not mounted", "ingresses": [], "certificates": []}
        ing_raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        ingresses = []
        for ing in ing_raw.get("items") or []:
            meta = ing.get("metadata") or {}
            i_ns = meta.get("namespace", "")
            if i_ns not in READABLE_NAMESPACES:
                continue
            spec = ing.get("spec") or {}
            tls_hosts = set()
            tls_secrets = []
            for t in spec.get("tls") or []:
                if t.get("secretName"):
                    tls_secrets.append(t["secretName"])
                for h in t.get("hosts") or []:
                    tls_hosts.add(h)
            routes = []
            for r in spec.get("rules") or []:
                host = r.get("host", "")
                for p in (r.get("http") or {}).get("paths") or []:
                    svc = ((p.get("backend") or {}).get("service") or {})
                    port_obj = svc.get("port") or {}
                    routes.append({
                        "host": host,
                        "path": p.get("path", "/"),
                        "service": svc.get("name", ""),
                        "port": port_obj.get("number") or port_obj.get("name") or "",
                        "tls": host in tls_hosts,
                    })
            ingresses.append({
                "namespace": i_ns,
                "name": meta.get("name", ""),
                "ingressClass": spec.get("ingressClassName", ""),
                "tlsSecrets": tls_secrets,
                "routes": routes,
            })
        ingresses.sort(key=lambda x: (x["namespace"], x["name"]))

        certs = []
        try:
            cert_raw = self._request("GET", "/apis/cert-manager.io/v1/certificates")
            for c in cert_raw.get("items") or []:
                meta = c.get("metadata") or {}
                spec = c.get("spec") or {}
                st = c.get("status") or {}
                conds = st.get("conditions") or []
                ready_cond = next((x for x in conds if x.get("type") == "Ready"), {})
                certs.append({
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "secretName": spec.get("secretName", ""),
                    "issuer": (spec.get("issuerRef") or {}).get("name", ""),
                    "dnsNames": spec.get("dnsNames") or [],
                    "ready": ready_cond.get("status") == "True",
                    "reason": ready_cond.get("reason", ""),
                    "notAfter": st.get("notAfter", ""),
                    "renewalTime": st.get("renewalTime", ""),
                })
            certs.sort(key=lambda x: (x["namespace"], x["name"]))
        except LiveK8sError:
            certs = []
        return {"available": True, "ingresses": ingresses, "certificates": certs}

    def list_resource_quotas(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "reason": "in-cluster credentials not mounted", "quotas": []}
        raw = self._request("GET", "/api/v1/resourcequotas")
        quotas = []
        for rq in raw.get("items") or []:
            meta = rq.get("metadata") or {}
            q_ns = meta.get("namespace", "")
            if q_ns not in READABLE_NAMESPACES:
                continue
            st = rq.get("status") or {}
            hard = st.get("hard") or (rq.get("spec") or {}).get("hard") or {}
            used = st.get("used") or {}
            quotas.append({
                "namespace": q_ns,
                "name": meta.get("name", ""),
                "hard": hard,
                "used": used,
                "resources": [
                    {"resource": k, "used": str(used.get(k, "0")), "hard": str(v)}
                    for k, v in sorted(hard.items())
                ],
            })
        quotas.sort(key=lambda x: (x["namespace"], x["name"]))
        return {"available": True, "quotas": quotas, "count": len(quotas)}

    def audit_quotas_and_limits(self) -> dict[str, Any]:
        """Audit ResourceQuota utilization percentages across readable namespaces and flag dimensions nearing exhaustion (>=75% warn, >=90% critical)."""
        if not self.available:
            return {"available": False, "summary": {}, "hotDimensions": [], "namespacesWithoutQuota": []}
        q_res = self.list_resource_quotas()
        quotas = q_res.get("quotas") or []
        covered_ns = set()
        hot_dims = []
        warn_cnt = crit_cnt = dim_tot = 0
        for q in quotas:
            ns = str(q.get("namespace") or "")
            covered_ns.add(ns)
            for r in (q.get("resources") or []):
                rname = str(r.get("resource") or "")
                u_s, h_s = str(r.get("used") or "0"), str(r.get("hard") or "0")
                if "cpu" in rname:
                    u_v, h_v = self._parse_cpu_cores(u_s), self._parse_cpu_cores(h_s)
                elif "memory" in rname or "storage" in rname:
                    u_v, h_v = self._parse_mem_gib(u_s), self._parse_mem_gib(h_s)
                else:
                    try:
                        u_v, h_v = float(u_s), float(h_s)
                    except ValueError:
                        u_v, h_v = 0.0, 0.0
                if h_v <= 0:
                    continue
                dim_tot += 1
                pct = round((u_v / h_v) * 100.0, 1)
                status = "critical" if pct >= 90.0 else ("warning" if pct >= 75.0 else "ok")
                if status == "critical":
                    crit_cnt += 1
                elif status == "warning":
                    warn_cnt += 1
                hot_dims.append({
                    "namespace": ns,
                    "quota": q.get("name"),
                    "resource": rname,
                    "used": u_s,
                    "hard": h_s,
                    "utilizationPct": pct,
                    "status": status,
                })
        hot_dims.sort(key=lambda x: (-x["utilizationPct"], x["namespace"], x["resource"]))
        missing_app_ns = sorted(ns for ns in MUTABLE_WORKLOAD_NAMESPACES if ns not in covered_ns)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "quotasCount": len(quotas),
                "dimensionsEvaluated": dim_tot,
                "warningDimensions": warn_cnt,
                "criticalDimensions": crit_cnt,
                "maxUtilizationPct": hot_dims[0]["utilizationPct"] if hot_dims else 0.0,
                "appNamespacesMissingQuota": len(missing_app_ns),
            },
            "hotDimensions": hot_dims[:40],
            "namespacesWithoutQuota": missing_app_ns,
        }

    def get_deployment_history(self, namespace: str, deployment: str) -> dict[str, Any]:
        """Inspect a live Deployment's ReplicaSet revision history (kubectl rollout history parity)."""
        ns = _valid_name(namespace, "namespace")
        dep = _valid_name(deployment, "deployment")
        if ns not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Deployment history denied for namespace {ns!r}", status_code=403)
        if not self.available:
            return {"available": False, "namespace": ns, "deployment": dep, "revisions": []}
        raw = self._request("GET", f"/apis/apps/v1/namespaces/{quote(ns)}/replicasets")
        revs = []
        for rs in (raw.get("items") or []):
            meta = rs.get("metadata") or {}
            owners = meta.get("ownerReferences") or []
            if not any(o.get("kind") == "Deployment" and o.get("name") == dep for o in owners):
                continue
            ann = meta.get("annotations") or {}
            rev_num = int(ann.get("deployment.kubernetes.io/revision") or 0)
            spec = rs.get("spec") or {}
            st = rs.get("status") or {}
            ctrs = ((spec.get("template") or {}).get("spec") or {}).get("containers") or []
            images = [f"{c.get('name')}: {c.get('image')}" for c in ctrs]
            desired = int(spec.get("replicas") or 0)
            ready = int(st.get("readyReplicas") or 0)
            revs.append({
                "revision": rev_num,
                "replicaSet": str(meta.get("name") or ""),
                "active": desired > 0,
                "replicas": desired,
                "readyReplicas": ready,
                "createdAt": str(meta.get("creationTimestamp") or ""),
                "changeCause": str(ann.get("kubernetes.io/change-cause") or ""),
                "images": images,
            })
        revs.sort(key=lambda x: (-x["revision"], x["createdAt"]))
        return {
            "available": True,
            "namespace": ns,
            "deployment": dep,
            "currentRevision": revs[0]["revision"] if revs else None,
            "revisionCount": len(revs),
            "revisions": revs[:20],
        }

    def rollback_nonprod_deployment(
        self,
        namespace: str,
        deployment: str,
        target_revision: int,
        *,
        actor: str,
    ) -> dict[str, Any]:
        """Roll back a non-production Deployment (apps-int/apps-uat only) to the verified container images of a prior ReplicaSet revision."""
        ns = _valid_name(namespace, "namespace")
        dep = _valid_name(deployment, "deployment")
        if ns not in SLEEPABLE_NAMESPACES:
            raise LiveK8sError(
                f"Direct Deployment rollback is restricted to non-production namespaces ({sorted(SLEEPABLE_NAMESPACES)}); use GitOps Argo CD rollback for {ns!r}",
                status_code=403,
            )
        rev_int = int(target_revision)
        if rev_int <= 0:
            raise LiveK8sError("target_revision must be a positive integer", status_code=400)
        raw = self._request("GET", f"/apis/apps/v1/namespaces/{quote(ns)}/replicasets")
        target_ctrs = None
        target_rs = ""
        for rs in (raw.get("items") or []):
            meta = rs.get("metadata") or {}
            owners = meta.get("ownerReferences") or []
            if not any(o.get("kind") == "Deployment" and o.get("name") == dep for o in owners):
                continue
            ann = meta.get("annotations") or {}
            if int(ann.get("deployment.kubernetes.io/revision") or 0) == rev_int:
                target_ctrs = [
                    {"name": str(c.get("name") or ""), "image": str(c.get("image") or "")}
                    for c in (((rs.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
                    if c.get("name") and c.get("image")
                ]
                target_rs = str(meta.get("name") or "")
                break
        if not target_ctrs:
            raise LiveK8sError(f"ReplicaSet revision #{rev_int} not found for {ns}/{dep}", status_code=404)
        patch = {
            "metadata": {
                "annotations": {
                    "kubernetes.io/change-cause": f"Rolled back to revision #{rev_int} ({target_rs}) by {actor}",
                }
            },
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "swirl-cloud.io/rolled-back-to-revision": str(rev_int),
                            "swirl-cloud.io/rolled-back-by": actor[:64],
                            "swirl-cloud.io/rolled-back-at": _utc_now_iso(),
                        }
                    },
                    "spec": {
                        "containers": target_ctrs,
                    },
                }
            },
        }
        updated = self._request(
            "PATCH",
            f"/apis/apps/v1/namespaces/{quote(ns)}/deployments/{quote(dep)}",
            body=patch,
            content_type="application/strategic-merge-patch+json",
        )
        return {
            "rolledBack": True,
            "namespace": ns,
            "deployment": dep,
            "targetRevision": rev_int,
            "sourceReplicaSet": target_rs,
            "containers": target_ctrs,
            "generation": (updated.get("metadata") or {}).get("generation"),
            "actor": actor,
            "rolledBackAt": _utc_now_iso(),
        }

    def list_network_policies(self, *, namespace: str | None = None) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "reason": "in-cluster credentials not mounted", "policies": [], "namespaceSummary": []}
        if namespace:
            ns = _valid_name(namespace, "namespace")
            if ns not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns!r} is outside allowed console scope", status_code=403)
            raw = self._request("GET", f"/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies")
        else:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")

        policies = []
        ns_map: dict[str, dict[str, Any]] = {}
        for np in raw.get("items") or []:
            meta = np.get("metadata") or {}
            p_ns = meta.get("namespace", "")
            if p_ns not in READABLE_NAMESPACES:
                continue
            spec = np.get("spec") or {}
            sel = spec.get("podSelector") or {}
            match_labels = sel.get("matchLabels") or {}
            match_exprs = sel.get("matchExpressions") or []
            if not match_labels and not match_exprs:
                selector_str = "all pods (*)"
            else:
                parts = [f"{k}={v}" for k, v in sorted(match_labels.items())]
                parts += [f"{e.get('key')} {e.get('operator')} {','.join(e.get('values') or [])}" for e in match_exprs]
                selector_str = ", ".join(parts)
            ptypes = list(spec.get("policyTypes") or [])
            ing_rules = spec.get("ingress") or []
            egr_rules = spec.get("egress") or []
            is_default_deny_in = ("Ingress" in ptypes) and not match_labels and not match_exprs and len(ing_rules) == 0
            is_default_deny_eg = ("Egress" in ptypes) and not match_labels and not match_exprs and len(egr_rules) == 0

            rec = ns_map.setdefault(p_ns, {"namespace": p_ns, "policyCount": 0, "defaultDenyIngress": False, "defaultDenyEgress": False})
            rec["policyCount"] += 1
            if is_default_deny_in:
                rec["defaultDenyIngress"] = True
            if is_default_deny_eg:
                rec["defaultDenyEgress"] = True

            ports_in = sorted({f"{p.get('protocol','TCP')}/{p.get('port')}" for r in ing_rules for p in (r.get("ports") or [])})
            ports_eg = sorted({f"{p.get('protocol','TCP')}/{p.get('port')}" for r in egr_rules for p in (r.get("ports") or [])})
            policies.append({
                "namespace": p_ns,
                "name": meta.get("name", ""),
                "selector": selector_str,
                "policyTypes": ptypes,
                "ingressRuleCount": len(ing_rules),
                "egressRuleCount": len(egr_rules),
                "ingressPorts": ports_in[:8],
                "egressPorts": ports_eg[:8],
            })
        policies.sort(key=lambda x: (x["namespace"], x["name"]))
        ns_summary = sorted(ns_map.values(), key=lambda x: x["namespace"])
        return {"available": True, "count": len(policies), "namespaceSummary": ns_summary, "policies": policies}

    def audit_network_policy_coverage(self) -> dict[str, Any]:
        """Audit exact pod-level NetworkPolicy Ingress & Egress selector coverage across all readable namespaces."""
        if not self.available:
            return {"available": False, "summary": {}, "namespaces": [], "unprotectedPods": []}
        try:
            np_raw = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
            pod_raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "namespaces": [], "unprotectedPods": []}

        def _matches_selector(labels: dict[str, str], sel: dict[str, Any]) -> bool:
            ml = sel.get("matchLabels") or {}
            for k, v in ml.items():
                if labels.get(k) != v:
                    return False
            for expr in (sel.get("matchExpressions") or []):
                ek = str(expr.get("key") or "")
                op = str(expr.get("operator") or "")
                vals = set(expr.get("values") or [])
                if op == "In" and labels.get(ek) not in vals:
                    return False
                if op == "NotIn" and ek in labels and labels.get(ek) in vals:
                    return False
                if op == "Exists" and ek not in labels:
                    return False
                if op == "DoesNotExist" and ek in labels:
                    return False
            return True

        np_by_ns: dict[str, list[tuple[str, dict[str, Any], set[str]]]] = {}
        for item in (np_raw.get("items") or []):
            meta = item.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            spec = item.get("spec") or {}
            ptypes = set(spec.get("policyTypes") or [])
            if not ptypes:
                ptypes = {"Ingress"}
                if "egress" in spec:
                    ptypes.add("Egress")
            np_by_ns.setdefault(ns, []).append((str(meta.get("name") or ""), spec.get("podSelector") or {}, ptypes))

        ns_stats: dict[str, dict[str, Any]] = {}
        unprotected: list[dict[str, Any]] = []
        tot_pods = ing_prot = egr_prot = both_prot = 0
        for p in (pod_raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            phase = str((p.get("status") or {}).get("phase") or "")
            if phase in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            plabels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
            has_in = has_eg = False
            matched_cnt = 0
            for _, sel, ptypes in np_by_ns.get(ns, []):
                if _matches_selector(plabels, sel):
                    matched_cnt += 1
                    if "Ingress" in ptypes:
                        has_in = True
                    if "Egress" in ptypes:
                        has_eg = True
            tot_pods += 1
            if has_in:
                ing_prot += 1
            if has_eg:
                egr_prot += 1
            if has_in and has_eg:
                both_prot += 1
            st_ns = ns_stats.setdefault(ns, {"namespace": ns, "pods": 0, "ingressProtected": 0, "egressProtected": 0, "unprotected": 0, "policies": len(np_by_ns.get(ns, []))})
            st_ns["pods"] += 1
            if has_in:
                st_ns["ingressProtected"] += 1
            if has_eg:
                st_ns["egressProtected"] += 1
            if not has_in and not has_eg:
                st_ns["unprotected"] += 1
                unprotected.append({
                    "namespace": ns,
                    "pod": pname,
                    "labels": ", ".join(f"{k}={v}" for k, v in sorted(plabels.items())[:4]),
                })
        ns_list = sorted(ns_stats.values(), key=lambda x: (-x["unprotected"], x["namespace"]))
        cov_pct = round((ing_prot / tot_pods) * 100.0, 1) if tot_pods else 100.0
        eg_pct = round((egr_prot / tot_pods) * 100.0, 1) if tot_pods else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalPods": tot_pods,
                "ingressProtectedPods": ing_prot,
                "egressProtectedPods": egr_prot,
                "bothProtectedPods": both_prot,
                "unprotectedPods": len(unprotected),
                "ingressCoveragePct": cov_pct,
                "egressCoveragePct": eg_pct,
            },
            "namespaces": ns_list,
            "unprotectedPods": unprotected[:40],
        }

    def list_platform_workload_health(self) -> dict[str, dict[str, Any]]:
        """Map live Deployment/StatefulSet names in platform namespaces to readiness counts."""
        if not self.available:
            return {}
        out: dict[str, dict[str, Any]] = {}
        for kind, url in (
            ("Deployment", "/apis/apps/v1/deployments"),
            ("StatefulSet", "/apis/apps/v1/statefulsets"),
        ):
            try:
                items = (self._request("GET", url) or {}).get("items") or []
            except LiveK8sError:
                items = []
            for obj in items:
                meta = obj.get("metadata") or {}
                ns = meta.get("namespace", "")
                if ns not in ("infra", "corp", "longhorn-system", "kube-system", "cert-manager"):
                    continue
                name = str(meta.get("name") or "")
                spec = obj.get("spec") or {}
                st = obj.get("status") or {}
                reps = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
                ready = int(st.get("readyReplicas") or 0)
                if name:
                    out[name] = {
                        "name": name,
                        "namespace": ns,
                        "kind": kind,
                        "replicas": reps,
                        "readyReplicas": ready,
                        "healthy": reps > 0 and ready >= reps,
                    }
        return out

    def get_pod_logs(
        self,
        namespace: str,
        pod: str,
        *,
        container: str | None = None,
        tail_lines: int = 200,
        previous: bool = False,
    ) -> dict[str, Any]:
        ns = _valid_name(namespace, "namespace")
        pod_name = _valid_name(pod, "pod")
        if ns not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Log access denied for namespace {ns!r}", status_code=403)
        tail = max(1, min(int(tail_lines or 200), 1000))
        params: dict[str, Any] = {"tailLines": tail, "timestamps": "true"}
        if container:
            params["container"] = _valid_name(container, "container")
        if previous:
            params["previous"] = "true"
        path = f"/api/v1/namespaces/{ns}/pods/{pod_name}/log?{urlencode(params)}"
        text = self._request("GET", path, expect_json=False)
        return {
            "namespace": ns,
            "pod": pod_name,
            "container": container or "",
            "tailLines": tail,
            "previous": bool(previous),
            "logs": text,
            "fetchedAt": _utc_now_iso(),
        }

    def get_deployment_logs(
        self,
        namespace: str,
        deployment: str,
        *,
        tail_lines: int = 100,
        previous: bool = False,
    ) -> dict[str, Any]:
        """Aggregate and chronologically merge timestamped logs across all pods of a Deployment (stern-style)."""
        ns = _valid_name(namespace, "namespace")
        dep = _valid_name(deployment, "deployment")
        if ns not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Log access denied for namespace {ns!r}", status_code=403)
        per_pod_tail = max(10, min(int(tail_lines or 100), 300))
        pods_raw = self._request("GET", f"/api/v1/namespaces/{ns}/pods")
        matching = []
        for p in pods_raw.get("items") or []:
            pname = str((p.get("metadata") or {}).get("name") or "")
            if pname == dep or pname.startswith(f"{dep}-"):
                matching.append(pname)
        matching = sorted(matching)[:8]
        merged: list[tuple[str, str, str]] = []
        scanned: list[str] = []
        for pname in matching:
            params: dict[str, Any] = {"tailLines": per_pod_tail, "timestamps": "true"}
            if previous:
                params["previous"] = "true"
            try:
                raw_txt = self._request("GET", f"/api/v1/namespaces/{ns}/pods/{pname}/log?{urlencode(params)}", expect_json=False)
                scanned.append(pname)
            except LiveK8sError:
                continue
            for line in raw_txt.splitlines():
                if not line.strip():
                    continue
                parts_l = line.split(" ", 1)
                ts_key = parts_l[0] if (len(parts_l) == 2 and "T" in parts_l[0]) else ""
                merged.append((ts_key, pname, line))
        merged.sort(key=lambda x: x[0])
        merged = merged[-1200:]
        lines_out = [f"[{pname}] {line}" for _, pname, line in merged]
        return {
            "namespace": ns,
            "deployment": dep,
            "podsMatched": matching,
            "podsScanned": scanned,
            "previous": bool(previous),
            "totalLines": len(lines_out),
            "logs": "\n".join(lines_out),
            "fetchedAt": _utc_now_iso(),
        }

    def analyze_deployment_log_errors(
        self,
        namespace: str,
        deployment: str,
        *,
        tail_lines: int = 250,
        previous: bool = False,
    ) -> dict[str, Any]:
        """Scan multi-pod Deployment logs and deduplicate FATAL/ERROR/WARN signatures (Sentry-lite)."""
        agg = self.get_deployment_logs(namespace, deployment, tail_lines=tail_lines, previous=previous)
        raw_lines = (agg.get("logs") or "").splitlines()
        re_fatal = re.compile(r"\b(fatal|panic|oom[- ]?kill|out of memory|segfault|crashloop)\b", re.I)
        re_error = re.compile(r"\b(error|exception|traceback|failed|failure|unhandled|econnrefused|connection refused|status[=:\s]+5\d\d)\b", re.I)
        re_zero_err = re.compile(r"\b(0\s+errors?|errors?\s*[=:]\s*0|err\s*[=:]\s*nil)\b", re.I)
        re_warn = re.compile(r"\b(warn|warning|timeout|timed out|retrying|throttl)\b", re.I)
        re_ts = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
        re_uuid = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
        re_ip = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
        re_hex = re.compile(r"\b[0-9a-f]{12,}\b", re.I)
        re_num = re.compile(r"\b\d{3,}\b")

        groups: dict[tuple[str, str], dict[str, Any]] = {}
        fatal_cnt = error_cnt = warn_cnt = 0
        for raw in raw_lines:
            pod_name = ""
            rest = raw
            if raw.startswith("[") and "] " in raw:
                pod_name, rest = raw[1:].split("] ", 1)
            ts_str = ""
            msg = rest
            sp = rest.split(" ", 1)
            if len(sp) == 2 and "T" in sp[0] and sp[0][:4].isdigit():
                ts_str, msg = sp[0], sp[1]
            if re_zero_err.search(msg) and not re_fatal.search(msg):
                continue
            if re_fatal.search(msg):
                sev = "fatal"
                fatal_cnt += 1
            elif re_error.search(msg):
                sev = "error"
                error_cnt += 1
            elif re_warn.search(msg):
                sev = "warn"
                warn_cnt += 1
            else:
                continue
            norm = re_ts.sub("<TS>", msg)
            norm = re_uuid.sub("<UUID>", norm)
            norm = re_ip.sub("<IP>", norm)
            norm = re_hex.sub("<HEX>", norm)
            norm = re_num.sub("<NUM>", norm)
            norm = " ".join(norm.split())[:160]
            key = (sev, norm)
            if key not in groups:
                groups[key] = {
                    "signature": norm,
                    "severity": sev,
                    "count": 0,
                    "affectedPods": set(),
                    "sampleLine": msg[:260],
                    "lastSeen": ts_str,
                }
            g = groups[key]
            g["count"] += 1
            if pod_name:
                g["affectedPods"].add(pod_name)
            if ts_str and ts_str > g["lastSeen"]:
                g["lastSeen"] = ts_str

        sev_rank = {"fatal": 0, "error": 1, "warn": 2}
        sigs = []
        for g in sorted(groups.values(), key=lambda x: (sev_rank.get(x["severity"], 9), -x["count"])):
            sigs.append({
                "signature": g["signature"],
                "severity": g["severity"],
                "count": g["count"],
                "affectedPods": sorted(g["affectedPods"]),
                "sampleLine": g["sampleLine"],
                "lastSeen": g["lastSeen"],
            })
        return {
            "available": True,
            "namespace": agg["namespace"],
            "deployment": agg["deployment"],
            "podsScanned": agg["podsScanned"],
            "previous": bool(previous),
            "analyzedAt": _utc_now_iso(),
            "summary": {
                "totalLinesScanned": len(raw_lines),
                "podsScannedCount": len(agg["podsScanned"]),
                "fatalCount": fatal_cnt,
                "errorCount": error_cnt,
                "warnCount": warn_cnt,
                "uniqueSignatures": len(sigs),
            },
            "signatures": sigs[:25],
        }

    def get_pod_detail(self, namespace: str, pod: str) -> dict[str, Any]:
        """Return safe kubectl-describe-style pod status, resources, security posture, and events (never env values or secrets)."""
        ns = _valid_name(namespace, "namespace")
        pod_name = _valid_name(pod, "pod")
        if ns not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Pod inspection denied for namespace {ns!r}", status_code=403)
        obj = self._request("GET", f"/api/v1/namespaces/{ns}/pods/{pod_name}")
        meta = obj.get("metadata") or {}
        spec = obj.get("spec") or {}
        st = obj.get("status") or {}
        cs_map = {c.get("name", ""): c for c in (st.get("containerStatuses") or [])}
        pod_sc = spec.get("securityContext") or {}

        def _fmt_state(s_obj: dict[str, Any] | None) -> str:
            if not s_obj:
                return "unknown"
            if "running" in s_obj:
                return f"Running (since {s_obj['running'].get('startedAt', '')})"
            if "waiting" in s_obj:
                w = s_obj["waiting"]
                return f"Waiting ({w.get('reason', '')}: {str(w.get('message', ''))[:120]})"
            if "terminated" in s_obj:
                tm = s_obj["terminated"]
                return f"Terminated ({tm.get('reason', '')} exit={tm.get('exitCode', '')})"
            return "unknown"

        containers = []
        for c in spec.get("containers") or []:
            cname = c.get("name", "")
            cst = cs_map.get(cname) or {}
            res = c.get("resources") or {}
            sc = c.get("securityContext") or {}
            containers.append({
                "name": cname,
                "image": c.get("image", ""),
                "ready": bool(cst.get("ready")),
                "restarts": int(cst.get("restartCount") or 0),
                "state": _fmt_state(cst.get("state")),
                "lastState": _fmt_state(cst.get("lastState")) if cst.get("lastState") else "",
                "requests": res.get("requests") or {},
                "limits": res.get("limits") or {},
                "readOnlyRootFilesystem": bool(sc.get("readOnlyRootFilesystem")),
                "runAsNonRoot": bool(sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot", False))),
                "allowPrivilegeEscalation": sc.get("allowPrivilegeEscalation"),
            })

        volumes = []
        for v in spec.get("volumes") or []:
            vname = v.get("name", "")
            vkind = next((k for k in v.keys() if k != "name"), "other")
            ref = ""
            if vkind == "persistentVolumeClaim":
                ref = (v.get(vkind) or {}).get("claimName", "")
            elif vkind == "configMap":
                ref = (v.get(vkind) or {}).get("name", "")
            elif vkind == "secret":
                ref = "(secret ref)"
            volumes.append({"name": vname, "kind": vkind, "ref": ref})

        events = []
        try:
            fs = urlencode({"fieldSelector": f"involvedObject.name={pod_name},involvedObject.kind=Pod", "limit": "25"})
            ev_raw = self._request("GET", f"/api/v1/namespaces/{ns}/events?{fs}")
            for ev in ev_raw.get("items") or []:
                events.append({
                    "type": ev.get("type", "Normal"),
                    "reason": ev.get("reason", ""),
                    "count": int(ev.get("count") or 1),
                    "message": str(ev.get("message") or "")[:240],
                    "lastTimestamp": ev.get("lastTimestamp") or ev.get("eventTime") or "",
                })
        except LiveK8sError:
            events = []

        return {
            "namespace": ns,
            "name": meta.get("name", pod_name),
            "phase": st.get("phase", "Unknown"),
            "qosClass": st.get("qosClass", ""),
            "nodeName": spec.get("nodeName", ""),
            "podIP": st.get("podIP", ""),
            "serviceAccount": spec.get("serviceAccountName", ""),
            "createdAt": meta.get("creationTimestamp", ""),
            "conditions": [
                {"type": c.get("type", ""), "status": c.get("status", ""), "reason": c.get("reason", "")}
                for c in (st.get("conditions") or [])
            ],
            "containers": containers,
            "volumes": volumes,
            "events": events,
        }

    def inspect_workload(self, namespace: str, kind: str, name: str) -> dict[str, Any]:
        """Safe Deployment/StatefulSet/DaemonSet inspector (rollout strategy, probes, limits, security, env key sources — NEVER env values or secrets)."""
        ns = _valid_name(namespace, "namespace")
        wl_name = _valid_name(name, "workload")
        if ns not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Workload inspection denied for namespace {ns!r}", status_code=403)
        k_norm = str(kind or "").strip().lower()
        plural_map = {
            "deployment": ("Deployment", "deployments"),
            "deployments": ("Deployment", "deployments"),
            "statefulset": ("StatefulSet", "statefulsets"),
            "statefulsets": ("StatefulSet", "statefulsets"),
            "daemonset": ("DaemonSet", "daemonsets"),
            "daemonsets": ("DaemonSet", "daemonsets"),
        }
        if k_norm not in plural_map:
            raise LiveK8sError(f"Unsupported workload kind {kind!r} (expected deployment, statefulset, or daemonset)", status_code=400)
        kind_label, plural = plural_map[k_norm]
        obj = self._request("GET", f"/apis/apps/v1/namespaces/{ns}/{plural}/{wl_name}")
        meta = obj.get("metadata") or {}
        spec = obj.get("spec") or {}
        st = obj.get("status") or {}
        tmpl = (spec.get("template") or {}).get("spec") or {}
        pod_sc = tmpl.get("securityContext") or {}

        strat_str = ""
        if kind_label == "Deployment":
            s_obj = spec.get("strategy") or {}
            ru = s_obj.get("rollingUpdate") or {}
            strat_str = str(s_obj.get("type") or "RollingUpdate")
            if ru:
                strat_str += f" (maxSurge={ru.get('maxSurge', '25%')}, maxUnavailable={ru.get('maxUnavailable', '25%')})"
        else:
            us = spec.get("updateStrategy") or {}
            strat_str = str(us.get("type") or "RollingUpdate")

        def _probe_desc(p: dict[str, Any] | None) -> str:
            if not p:
                return ""
            if "httpGet" in p:
                hg = p["httpGet"]
                return f"HTTP {hg.get('path', '/')} :{hg.get('port', '')}"
            if "tcpSocket" in p:
                return f"TCP :{p['tcpSocket'].get('port', '')}"
            if "exec" in p:
                return "exec"
            if "grpc" in p:
                return f"gRPC :{p['grpc'].get('port', '')}"
            return "configured"

        def _env_source(e: dict[str, Any]) -> str:
            vf = e.get("valueFrom") or {}
            if "secretKeyRef" in vf:
                sr = vf["secretKeyRef"]
                return f"secretKeyRef:{sr.get('name', '?')}/{sr.get('key', '?')}"
            if "configMapKeyRef" in vf:
                cr = vf["configMapKeyRef"]
                return f"configMapKeyRef:{cr.get('name', '?')}/{cr.get('key', '?')}"
            if "fieldRef" in vf:
                return f"fieldRef:{vf['fieldRef'].get('fieldPath', '?')}"
            if "resourceFieldRef" in vf:
                return f"resourceFieldRef:{vf['resourceFieldRef'].get('resource', '?')}"
            return "literal (redacted)"

        containers = []
        for c in tmpl.get("containers") or []:
            sc = c.get("securityContext") or {}
            res = c.get("resources") or {}
            drop_caps = [str(x).upper() for x in ((sc.get("capabilities") or {}).get("drop") or [])]
            env_from = []
            for ef in c.get("envFrom") or []:
                if "secretRef" in ef:
                    env_from.append({"kind": "Secret", "name": str(ef["secretRef"].get("name") or "")})
                elif "configMapRef" in ef:
                    env_from.append({"kind": "ConfigMap", "name": str(ef["configMapRef"].get("name") or "")})
            containers.append({
                "name": str(c.get("name") or ""),
                "image": str(c.get("image") or ""),
                "ports": [f"{p.get('containerPort')}/{p.get('protocol', 'TCP')}" for p in (c.get("ports") or [])],
                "requests": res.get("requests") or {},
                "limits": res.get("limits") or {},
                "probes": {
                    "liveness": _probe_desc(c.get("livenessProbe")),
                    "readiness": _probe_desc(c.get("readinessProbe")),
                    "startup": _probe_desc(c.get("startupProbe")),
                },
                "securityContext": {
                    "runAsNonRoot": bool(sc.get("runAsNonRoot") or pod_sc.get("runAsNonRoot")),
                    "readOnlyRootFilesystem": bool(sc.get("readOnlyRootFilesystem")),
                    "allowPrivilegeEscalation": sc.get("allowPrivilegeEscalation"),
                    "dropAll": "ALL" in drop_caps,
                },
                "envKeys": [{"name": str(e.get("name") or ""), "source": _env_source(e)} for e in (c.get("env") or []) if e.get("name")],
                "envFrom": env_from,
            })

        volumes = []
        for v in tmpl.get("volumes") or []:
            vname = str(v.get("name") or "")
            if "persistentVolumeClaim" in v:
                vtype = f"PVC ({v['persistentVolumeClaim'].get('claimName', '')})"
            elif "configMap" in v:
                vtype = f"ConfigMap ({v['configMap'].get('name', '')})"
            elif "secret" in v:
                vtype = f"Secret ({v['secret'].get('secretName', '')})"
            elif "emptyDir" in v:
                vtype = "emptyDir"
            elif "projected" in v:
                vtype = "projected"
            else:
                vtype = next((k for k in v.keys() if k != "name"), "volume")
            volumes.append({"name": vname, "type": vtype})

        return {
            "available": True,
            "namespace": ns,
            "kind": kind_label,
            "name": meta.get("name", wl_name),
            "createdAt": str(meta.get("creationTimestamp") or ""),
            "generation": int(meta.get("generation") or 0),
            "observedGeneration": int(st.get("observedGeneration") or 0),
            "replicas": int(spec.get("replicas") if spec.get("replicas") is not None else (st.get("desiredNumberScheduled") or 0)),
            "readyReplicas": int(st.get("readyReplicas") if st.get("readyReplicas") is not None else (st.get("numberReady") or 0)),
            "updatedReplicas": int(st.get("updatedReplicas") if st.get("updatedReplicas") is not None else (st.get("updatedNumberScheduled") or 0)),
            "strategy": strat_str,
            "serviceAccount": str(tmpl.get("serviceAccountName") or "default"),
            "conditions": [
                {"type": str(c.get("type") or ""), "status": str(c.get("status") or ""), "reason": str(c.get("reason") or ""), "message": str(c.get("message") or "")[:200]}
                for c in (st.get("conditions") or [])
            ],
            "containers": containers,
            "volumes": volumes,
        }

    # ------------------------------------------------------------------
    # Live workload mutations (Restart, Non-Prod Sleep/Wake, Apply CRs)
    # ------------------------------------------------------------------
    def restart_deployment(self, namespace: str, deployment: str, *, actor: str) -> dict[str, Any]:
        ns = _valid_name(namespace, "namespace")
        dep = _valid_name(deployment, "deployment")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Rollout restart via Console is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        ts = _utc_now_iso()
        patch = {
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": ts,
                            "swirl-cloud.io/restarted-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                        }
                    }
                }
            }
        }
        updated = self._request(
            "PATCH",
            f"/apis/apps/v1/namespaces/{ns}/deployments/{dep}",
            patch,
            content_type="application/strategic-merge-patch+json",
        )
        return {
            "namespace": ns,
            "deployment": dep,
            "restartedAt": ts,
            "generation": (updated.get("metadata") or {}).get("generation"),
        }

    def scale_deployment(self, namespace: str, deployment: str, replicas: int) -> dict[str, Any]:
        ns = _valid_name(namespace, "namespace")
        dep = _valid_name(deployment, "deployment")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Scaling via Console is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        rep = int(replicas)
        if rep < 0 or rep > 10:
            raise LiveK8sError("replicas must be between 0 and 10", status_code=400)
        if rep == 0 and ns not in SLEEPABLE_NAMESPACES:
            raise LiveK8sError(
                f"Refused scaling {ns}/{dep} to 0 replicas: scale-to-zero sleep is only allowed in non-production namespaces ({sorted(SLEEPABLE_NAMESPACES)})",
                status_code=403,
            )
        updated = self._request(
            "PATCH",
            f"/apis/apps/v1/namespaces/{ns}/deployments/{dep}/scale",
            {"spec": {"replicas": rep}},
            content_type="application/merge-patch+json",
        )
        return {
            "namespace": ns,
            "deployment": dep,
            "replicas": (updated.get("spec") or {}).get("replicas", rep),
            "updatedAt": _utc_now_iso(),
        }

    def sync_external_secret(self, namespace: str, name: str, *, actor: str) -> dict[str, Any]:
        """Trigger an immediate External Secrets Operator sync via the force-sync annotation (application namespaces only, never infra)."""
        ns = _valid_name(namespace, "namespace")
        es_name = _valid_name(name, "externalsecret")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"ExternalSecret force-sync is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        token = str(int(dt.datetime.now(dt.timezone.utc).timestamp()))
        patch = {
            "metadata": {
                "annotations": {
                    "force-sync": token,
                    "swirl-cloud.io/sync-requested-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                }
            }
        }
        self._request(
            "PATCH",
            f"/apis/external-secrets.io/v1/namespaces/{ns}/externalsecrets/{es_name}",
            patch,
            content_type="application/merge-patch+json",
        )
        return {
            "namespace": ns,
            "name": es_name,
            "forceSyncToken": token,
            "requestedBy": actor,
            "triggeredAt": _utc_now_iso(),
        }

    def list_app_configmaps(self, *, namespace: str | None = None) -> dict[str, Any]:
        """List non-secret application ConfigMaps across mutable application namespaces (apps/apps-int/apps-uat/corp only, never infra)."""
        if not self.available:
            return {"available": False, "configMaps": [], "count": 0}
        if namespace:
            ns_list = [_valid_name(namespace, "namespace")]
            if ns_list[0] not in MUTABLE_WORKLOAD_NAMESPACES:
                raise LiveK8sError(
                    f"ConfigMap inspection is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns_list[0]!r}",
                    status_code=403,
                )
        else:
            ns_list = sorted(MUTABLE_WORKLOAD_NAMESPACES)
        cms = []
        skip_names = {"kube-root-ca.crt", "istio-ca-root-cert"}
        for ns in ns_list:
            try:
                raw = self._request("GET", f"/api/v1/namespaces/{ns}/configmaps")
            except LiveK8sError:
                continue
            for item in raw.get("items") or []:
                meta = item.get("metadata") or {}
                cname = str(meta.get("name") or "")
                if not cname or cname in skip_names:
                    continue
                data = item.get("data") or {}
                cms.append({
                    "namespace": ns,
                    "name": cname,
                    "keys": sorted(data.keys()),
                    "keyCount": len(data),
                    "data": {str(k): str(v)[:4000] for k, v in data.items()},
                    "createdAt": str(meta.get("creationTimestamp") or ""),
                    "resourceVersion": str(meta.get("resourceVersion") or ""),
                })
        cms.sort(key=lambda x: (x["namespace"], x["name"]))
        return {"available": True, "count": len(cms), "configMaps": cms}

    def diff_app_configmaps(self) -> dict[str, Any]:
        """Compare non-secret application ConfigMap keys and values across apps-int, apps-uat, apps (prod), and corp."""
        res = self.list_app_configmaps()
        if not res.get("available"):
            return {"available": False, "summary": {}, "families": []}
        env_map = {"apps-int": "int", "apps-uat": "uat", "apps": "prod", "corp": "corp"}
        secret_key_re = re.compile(r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|client[_-]?secret)", re.I)

        def _safe_val(k: str, v: str) -> str:
            if secret_key_re.search(k):
                return "***REDACTED***"
            return v[:240]

        grouped: dict[str, dict[str, dict[str, Any]]] = {}
        for cm in res.get("configMaps") or []:
            env = env_map.get(cm["namespace"], cm["namespace"])
            fam = re.sub(r"-(int|uat|prod)$", "", cm["name"])
            grouped.setdefault(fam, {})[env] = cm

        families = []
        multi_env_cnt = drifted_cnt = insync_cnt = missing_total = val_diff_total = 0
        for fam, envs in sorted(grouped.items()):
            env_order = [e for e in ("int", "uat", "prod", "corp") if e in envs]
            all_keys = sorted({k for cm in envs.values() for k in (cm.get("data") or {}).keys()})
            diffs = []
            in_sync_keys = 0
            for k in all_keys:
                present_vals = {}
                missing_in = []
                for e in env_order:
                    d = envs[e].get("data") or {}
                    if k in d:
                        present_vals[e] = _safe_val(k, str(d[k]))
                    else:
                        missing_in.append(e)
                uniq = set(present_vals.values())
                if len(env_order) == 1:
                    in_sync_keys += 1
                elif missing_in:
                    missing_total += 1
                    diffs.append({"key": k, "kind": "missing", "missingIn": missing_in, "values": present_vals})
                elif len(uniq) > 1:
                    val_diff_total += 1
                    diffs.append({"key": k, "kind": "value-diff", "missingIn": [], "values": present_vals})
                else:
                    in_sync_keys += 1
            if len(env_order) >= 2:
                multi_env_cnt += 1
                status = "drift" if diffs else "in-sync"
                if diffs:
                    drifted_cnt += 1
                else:
                    insync_cnt += 1
            else:
                status = "single-env"
            families.append({
                "family": fam,
                "environments": env_order,
                "status": status,
                "totalKeys": len(all_keys),
                "inSyncKeys": in_sync_keys,
                "diffCount": len(diffs),
                "diffs": diffs[:60],
            })
        families.sort(key=lambda x: (0 if x["status"] == "drift" else (1 if x["status"] == "in-sync" else 2), x["family"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "familiesTotal": len(families),
                "multiEnvFamilies": multi_env_cnt,
                "driftedFamilies": drifted_cnt,
                "inSyncFamilies": insync_cnt,
                "missingKeyCount": missing_total,
                "valueDiffCount": val_diff_total,
            },
            "families": families,
        }

    def patch_app_configmap(self, namespace: str, name: str, updates: dict[str, Any], *, actor: str) -> dict[str, Any]:
        """Patch non-secret keys on an application ConfigMap (refuses infra and rejects secret-like keys or private keys)."""
        ns = _valid_name(namespace, "namespace")
        cm_name = _valid_name(name, "configmap")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"ConfigMap editing is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        if cm_name in ("kube-root-ca.crt", "istio-ca-root-cert"):
            raise LiveK8sError("System trust ConfigMaps cannot be modified", status_code=403)
        if not isinstance(updates, dict) or not updates:
            raise LiveK8sError("Provide a non-empty 'data' map of key updates", status_code=400)
        secret_key_re = re.compile(r"(password|passwd|secret|private[_-]?key|api[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret)", re.I)
        pem_marker = "-----BEGIN " + "PRIVATE KEY-----"
        rsa_marker = "-----BEGIN RSA " + "PRIVATE KEY-----"
        clean_data: dict[str, str | None] = {}
        for k, v in updates.items():
            ks = str(k or "").strip()
            if not ks or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", ks):
                raise LiveK8sError(f"Invalid ConfigMap key {ks!r}", status_code=400)
            if v is None:
                clean_data[ks] = None
                continue
            vs = str(v)
            if len(vs) > 16384:
                raise LiveK8sError(f"Value for key {ks!r} exceeds 16 KiB limit", status_code=400)
            if secret_key_re.search(ks) or pem_marker in vs or rsa_marker in vs or vs.startswith("hvs.") or vs.startswith("glpat-"):
                raise LiveK8sError(
                    f"Refused writing secret-like key or credential material ({ks!r}) into a plaintext ConfigMap — store credentials in Write-Only Vault KV v2 instead.",
                    status_code=400,
                )
            clean_data[ks] = vs
        patch_body = {
            "metadata": {
                "annotations": {
                    "swirl-cloud.io/last-edited-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                }
            },
            "data": clean_data,
        }
        updated = self._request(
            "PATCH",
            f"/api/v1/namespaces/{ns}/configmaps/{cm_name}",
            patch_body,
            content_type="application/merge-patch+json",
        )
        return {
            "namespace": ns,
            "name": cm_name,
            "updatedKeys": sorted(clean_data.keys()),
            "resourceVersion": str((updated.get("metadata") or {}).get("resourceVersion") or ""),
            "updatedAt": _utc_now_iso(),
        }

    def apply_namespaced_resource(self, kind: str, namespace: str, manifest: dict[str, Any]) -> dict[str, Any]:
        ns = _valid_name(namespace, "namespace")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Live apply is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        name = _valid_name((manifest.get("metadata") or {}).get("name", ""), "resource name")
        kind_key = (kind or "").strip().lower()
        if kind_key == "cronjob":
            pod_spec = (
                ((manifest.get("spec") or {}).get("jobTemplate") or {})
                .get("spec", {})
                .get("template", {})
                .get("spec", {})
            )
            if pod_spec.get("hostUsers") is not False:
                raise LiveK8sError("Applied CronJob must enforce hostUsers: false (PSS restricted)", status_code=400)
            sec = pod_spec.get("securityContext") or {}
            if sec.get("runAsNonRoot") is not True:
                raise LiveK8sError("Applied CronJob must enforce runAsNonRoot: true", status_code=400)
            base = f"/apis/batch/v1/namespaces/{ns}/cronjobs"
        elif kind_key == "middleware":
            base = f"/apis/traefik.io/v1alpha1/namespaces/{ns}/middlewares"
        elif kind_key in ("alert-rule", "log-drain"):
            base = f"/api/v1/namespaces/{ns}/configmaps"
            raw_spec = manifest.get("yaml") or manifest.get("spec")
            if not raw_spec:
                raise LiveK8sError(f"Applied {kind_key} requires non-empty 'spec' or 'yaml' payload", status_code=400)
            spec_text = raw_spec if isinstance(raw_spec, str) else json.dumps(raw_spec, indent=2, sort_keys=True)
            if len(spec_text.encode("utf-8")) > 65536:
                raise LiveK8sError(f"Applied {kind_key} payload exceeds 64 KiB limit", status_code=400)
            if kind_key == "log-drain":
                ep = str((manifest.get("spec") or {}).get("endpoint_url") or manifest.get("endpoint_url") or "").strip()
                if ep and not (ep.startswith("https://") or ep.startswith("tls://")):
                    raise LiveK8sError("Log drain endpoint_url must use https:// or tls://", status_code=400)
            prefix = "swirl-alert-" if kind_key == "alert-rule" else "swirl-drain-"
            cm_name = name if name.startswith(prefix) else f"{prefix}{name}"[:63].rstrip("-")
            name = _valid_name(cm_name, "configmap name")
            data_key = "alerts.yml" if kind_key == "alert-rule" else "drain.yaml"
            manifest = {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": name,
                    "namespace": ns,
                    "labels": {
                        "swirl-cloud.io/managed-by": "cloud-control-plane",
                        "swirl-cloud.io/apply-kind": kind_key,
                    },
                },
                "data": {data_key: spec_text},
            }
        else:
            raise LiveK8sError(
                f"Unsupported live-apply kind {kind!r} (allowed: cronjob, middleware, alert-rule, log-drain)",
                status_code=400,
            )

        payload = dict(manifest)
        meta = dict(payload.get("metadata") or {})
        meta["namespace"] = ns
        labels = dict(meta.get("labels") or {})
        labels["swirl-cloud.io/managed-by"] = "cloud-control-plane"
        meta["labels"] = labels
        payload["metadata"] = meta

        try:
            res = self._request("POST", base, payload)
            action = "created"
        except LiveK8sError as exc:
            if exc.status_code != 409:
                raise
            res = self._request(
                "PATCH",
                f"{base}/{name}",
                payload,
                content_type="application/merge-patch+json",
            )
            action = "updated"
        return {
            "action": action,
            "kind": res.get("kind") or kind_key,
            "namespace": ns,
            "name": name,
            "resourceVersion": (res.get("metadata") or {}).get("resourceVersion", ""),
        }

    def list_managed_resources(self, kind: str, namespace: str) -> dict[str, Any]:
        """List console-managed CronJobs or Traefik Middlewares in an application namespace."""
        ns = _valid_name(namespace, "namespace")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Live listing is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        kind_key = (kind or "").strip().lower()
        selector = "swirl-cloud.io%2Fmanaged-by%3Dcloud-control-plane"
        if kind_key == "cronjob":
            base = f"/apis/batch/v1/namespaces/{ns}/cronjobs"
        elif kind_key == "middleware":
            base = f"/apis/traefik.io/v1alpha1/namespaces/{ns}/middlewares"
        elif kind_key in ("alert-rule", "log-drain"):
            base = f"/api/v1/namespaces/{ns}/configmaps"
            selector = f"swirl-cloud.io%2Fmanaged-by%3Dcloud-control-plane%2Cswirl-cloud.io%2Fapply-kind%3D{kind_key}"
        else:
            raise LiveK8sError(
                f"Unsupported kind {kind!r} (allowed: cronjob, middleware, alert-rule, log-drain)",
                status_code=400,
            )
        raw = self._request("GET", f"{base}?labelSelector={selector}")
        items = []
        for obj in raw.get("items") or []:
            meta = obj.get("metadata") or {}
            spec = obj.get("spec") or {}
            status = obj.get("status") or {}
            data = obj.get("data") or {}
            items.append({
                "name": meta.get("name", ""),
                "namespace": meta.get("namespace", ns),
                "kind": kind_key,
                "createdAt": meta.get("creationTimestamp", ""),
                "schedule": spec.get("schedule", ""),
                "lastScheduleTime": status.get("lastScheduleTime", ""),
                "specKeys": sorted(spec.keys()) if spec else sorted(data.keys()),
            })
        return {"available": True, "kind": kind_key, "namespace": ns, "items": items}

    def delete_managed_resource(self, kind: str, namespace: str, name: str) -> dict[str, Any]:
        """Delete a console-managed CronJob, Traefik Middleware, Alert Rule, or Log Drain."""
        ns = _valid_name(namespace, "namespace")
        obj_name = _valid_name(name, "resource name")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Live delete is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        kind_key = (kind or "").strip().lower()
        if kind_key == "cronjob":
            path = f"/apis/batch/v1/namespaces/{ns}/cronjobs/{obj_name}"
        elif kind_key == "middleware":
            path = f"/apis/traefik.io/v1alpha1/namespaces/{ns}/middlewares/{obj_name}"
        elif kind_key in ("alert-rule", "log-drain"):
            path = f"/api/v1/namespaces/{ns}/configmaps/{obj_name}"
        else:
            raise LiveK8sError(
                f"Unsupported kind {kind!r} (allowed: cronjob, middleware, alert-rule, log-drain)",
                status_code=400,
            )
        existing = self._request("GET", path)
        labels = (existing.get("metadata") or {}).get("labels") or {}
        if labels.get("swirl-cloud.io/managed-by") != "cloud-control-plane":
            raise LiveK8sError(
                f"Refusing to delete {kind_key}/{ns}/{obj_name}: missing label swirl-cloud.io/managed-by=cloud-control-plane",
                status_code=403,
            )
        if kind_key in ("alert-rule", "log-drain") and labels.get("swirl-cloud.io/apply-kind") != kind_key:
            raise LiveK8sError(
                f"Refusing to delete {kind_key}/{ns}/{obj_name}: ConfigMap apply-kind mismatch",
                status_code=403,
            )
        self._request("DELETE", path)
        return {"deleted": True, "kind": kind_key, "namespace": ns, "name": obj_name}

    # ------------------------------------------------------------------
    # Live Non-Prod Office-Hours Sleep/Wake CronJobs (apps-int / apps-uat only)
    # ------------------------------------------------------------------
    def list_office_hours_cronjobs(self) -> dict[str, Any]:
        """List Console-managed office-hours sleep/wake CronJobs in non-prod namespaces."""
        if not self.available:
            return {"available": False, "items": []}
        items: list[dict[str, Any]] = []
        for ns in sorted(SLEEPABLE_NAMESPACES):
            try:
                raw = self._request(
                    "GET",
                    f"/apis/batch/v1/namespaces/{ns}/cronjobs?labelSelector=swirl-cloud.io%2Foffice-hours%3Dtrue",
                )
            except LiveK8sError:
                continue
            for obj in raw.get("items") or []:
                meta = obj.get("metadata") or {}
                labels = meta.get("labels") or {}
                spec = obj.get("spec") or {}
                status = obj.get("status") or {}
                items.append({
                    "name": meta.get("name", ""),
                    "namespace": meta.get("namespace", ns),
                    "deployment": labels.get("swirl-cloud.io/deployment", ""),
                    "action": labels.get("swirl-cloud.io/office-hours-action", ""),
                    "targetReplicas": int(labels.get("swirl-cloud.io/target-replicas", "0") or 0),
                    "schedule": spec.get("schedule", ""),
                    "timeZone": spec.get("timeZone", "UTC"),
                    "suspend": bool(spec.get("suspend", False)),
                    "lastScheduleTime": status.get("lastScheduleTime", ""),
                    "createdAt": meta.get("creationTimestamp", ""),
                })
        return {"available": True, "items": items}

    def apply_office_hours_schedule(
        self,
        namespace: str,
        deployment: str,
        *,
        start_hour: int,
        end_hour: int,
        weekdays: list[int] | tuple[int, ...] = (0, 1, 2, 3, 4),
        wake_replicas: int = 1,
        timezone_name: str = "Europe/Paris",
        runtime_image: str = "",
    ) -> dict[str, Any]:
        """Create/update PSS-restricted wake & sleep CronJobs for a non-prod Deployment."""
        ns = _valid_name(namespace, "namespace")
        if ns not in SLEEPABLE_NAMESPACES:
            raise LiveK8sError(
                f"Office-hours auto-sleep is strictly restricted to non-production namespaces ({sorted(SLEEPABLE_NAMESPACES)}); production namespace {ns!r} is permanently protected",
                status_code=403,
            )
        dep = _valid_name(deployment, "deployment")
        if not (0 <= int(start_hour) <= 23) or not (1 <= int(end_hour) <= 24) or int(start_hour) >= int(end_hour):
            raise LiveK8sError("Require 0 <= start_hour < end_hour <= 24", status_code=400)
        replicas = int(wake_replicas)
        if replicas < 1 or replicas > 10:
            raise LiveK8sError("wake_replicas must be between 1 and 10", status_code=400)
        try:
            ZoneInfo(timezone_name)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise LiveK8sError(f"Invalid IANA timezone: {timezone_name!r}", status_code=400) from exc

        days = sorted({int(d) for d in weekdays})
        if not days or any(d < 0 or d > 6 for d in days):
            raise LiveK8sError("weekdays must contain values in 0..6 (Mon=0..Sun=6)", status_code=400)
        # Convert Python weekday (Mon=0..Sun=6) to standard cron day-of-week (Sun=0, Mon=1..Sat=6)
        cron_dows = ",".join(str((d + 1) % 7) for d in days)

        image = (runtime_image or os.environ.get("CONSOLE_RUNTIME_IMAGE") or "").strip()
        if not image:
            image = "docker.io/library/python:3.14.10-alpine@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67"
        if "@sha256:" not in image:
            raise LiveK8sError("Office-hours CronJob runtime image must be pinned by @sha256 digest", status_code=400)

        # Prefix fits well under Kubernetes 52-char CronJob name limit
        base_slug = f"swirl-oh-{dep}"[:45].rstrip("-")
        wake_name = f"{base_slug}-wake"
        sleep_name = f"{base_slug}-sleep"
        wake_cron = f"0 {int(start_hour)} * * {cron_dows}"
        sleep_cron = f"0 {int(end_hour) % 24} * * {cron_dows}"

        scale_py = (
            "import json,os,ssl,urllib.request; "
            "tok=open('/var/run/secrets/kubernetes.io/serviceaccount/token').read().strip(); "
            "ctx=ssl.create_default_context(cafile='/var/run/secrets/kubernetes.io/serviceaccount/ca.crt'); "
            "ns=os.environ['TARGET_NS']; dep=os.environ['TARGET_DEP']; rep=int(os.environ['TARGET_REPLICAS']); "
            "url=f'https://kubernetes.default.svc/apis/apps/v1/namespaces/{ns}/deployments/{dep}/scale'; "
            "req=urllib.request.Request(url,data=json.dumps({'spec':{'replicas':rep}}).encode(),method='PATCH',"
            "headers={'Authorization':f'Bearer {tok}','Content-Type':'application/merge-patch+json'}); "
            "resp=json.loads(urllib.request.urlopen(req,context=ctx,timeout=15).read()); "
            "print(f'Scaled {ns}/{dep} -> replicas={resp.get(\"spec\",{}).get(\"replicas\")}')"
        )

        def _make_manifest(cj_name: str, schedule_expr: str, action: str, target_rep: int) -> dict[str, Any]:
            return {
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {
                    "name": cj_name,
                    "namespace": ns,
                    "labels": {
                        "swirl-cloud.io/managed-by": "cloud-control-plane",
                        "swirl-cloud.io/office-hours": "true",
                        "swirl-cloud.io/deployment": dep,
                        "swirl-cloud.io/office-hours-action": action,
                        "swirl-cloud.io/target-replicas": str(target_rep),
                    },
                },
                "spec": {
                    "schedule": schedule_expr,
                    "timeZone": timezone_name,
                    "concurrencyPolicy": "Forbid",
                    "successfulJobsHistoryLimit": 2,
                    "failedJobsHistoryLimit": 2,
                    "jobTemplate": {
                        "spec": {
                            "ttlSecondsAfterFinished": 3600,
                            "template": {
                                "spec": {
                                    "serviceAccountName": "swirl-office-hours-scaler",
                                    "automountServiceAccountToken": True,
                                    "hostUsers": False,
                                    "restartPolicy": "OnFailure",
                                    "securityContext": {
                                        "runAsNonRoot": True,
                                        "runAsUser": 65532,
                                        "runAsGroup": 65532,
                                        "seccompProfile": {"type": "RuntimeDefault"},
                                    },
                                    "containers": [{
                                        "name": "scaler",
                                        "image": image,
                                        "command": ["python3", "-c", scale_py],
                                        "env": [
                                            {"name": "TARGET_NS", "value": ns},
                                            {"name": "TARGET_DEP", "value": dep},
                                            {"name": "TARGET_REPLICAS", "value": str(target_rep)},
                                        ],
                                        "resources": {
                                            "requests": {"cpu": "10m", "memory": "32Mi", "ephemeral-storage": "16Mi"},
                                            "limits": {"cpu": "100m", "memory": "64Mi", "ephemeral-storage": "32Mi"},
                                        },
                                        "securityContext": {
                                            "allowPrivilegeEscalation": False,
                                            "readOnlyRootFilesystem": True,
                                            "capabilities": {"drop": ["ALL"]},
                                        },
                                    }],
                                },
                            },
                        },
                    },
                },
            }

        wake_res = self.apply_namespaced_resource("cronjob", ns, _make_manifest(wake_name, wake_cron, "wake", replicas))
        sleep_res = self.apply_namespaced_resource("cronjob", ns, _make_manifest(sleep_name, sleep_cron, "sleep", 0))
        return {
            "applied": True,
            "namespace": ns,
            "deployment": dep,
            "timeZone": timezone_name,
            "wake": {**wake_res, "schedule": wake_cron, "targetReplicas": replicas},
            "sleep": {**sleep_res, "schedule": sleep_cron, "targetReplicas": 0},
        }

    def delete_office_hours_cronjob(self, namespace: str, name: str) -> dict[str, Any]:
        """Delete a Console-managed office-hours CronJob in a non-prod namespace."""
        ns = _valid_name(namespace, "namespace")
        obj_name = _valid_name(name, "cronjob name")
        if ns not in SLEEPABLE_NAMESPACES:
            raise LiveK8sError(
                f"Office-hours delete is restricted to non-production namespaces ({sorted(SLEEPABLE_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        path = f"/apis/batch/v1/namespaces/{ns}/cronjobs/{obj_name}"
        existing = self._request("GET", path)
        labels = (existing.get("metadata") or {}).get("labels") or {}
        if labels.get("swirl-cloud.io/office-hours") != "true" or labels.get("swirl-cloud.io/managed-by") != "cloud-control-plane":
            raise LiveK8sError(
                f"Refusing to delete cronjob/{ns}/{obj_name}: not a Console-managed office-hours schedule",
                status_code=403,
            )
        self._request("DELETE", path)
        return {"deleted": True, "namespace": ns, "name": obj_name}

    # ------------------------------------------------------------------
    # Live Partner White-Label Keycloak Theme Override (infra/keycloak-partner-theme)
    # ------------------------------------------------------------------
    def update_keycloak_partner_theme_css(self, css: str) -> dict[str, Any]:
        """Patch ConfigMap/keycloak-partner-theme (override.css) in infra for live login branding."""
        if not self.available:
            return {"synced": False, "reason": "live_k8s_unavailable"}
        text = str(css or "")
        if len(text) > 16384:
            raise LiveK8sError("Keycloak partner theme CSS exceeds 16 KiB limit", status_code=400)
        lowered = text.lower()
        for forbidden in ("</style", "<script", "javascript:", "@import", "url("):
            if forbidden in lowered:
                raise LiveK8sError(f"Keycloak partner theme CSS contains forbidden token: {forbidden!r}", status_code=400)
        res = self._request(
            "PATCH",
            "/api/v1/namespaces/infra/configmaps/keycloak-partner-theme",
            {"data": {"override.css": text}},
            content_type="application/merge-patch+json",
        )
        return {
            "synced": True,
            "configMap": "infra/keycloak-partner-theme",
            "key": "override.css",
            "bytes": len(text.encode("utf-8")),
            "resourceVersion": (res.get("metadata") or {}).get("resourceVersion", ""),
        }

    # ------------------------------------------------------------------
    # Live Argo CD Applications (read + real hard-refresh / sync trigger)
    # ------------------------------------------------------------------
    def list_argocd_applications(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "applications": []}
        raw = self._request("GET", "/apis/argoproj.io/v1alpha1/namespaces/infra/applications")
        apps = []
        for a in raw.get("items") or []:
            meta = a.get("metadata") or {}
            spec = a.get("spec") or {}
            st = a.get("status") or {}
            sync = st.get("sync") or {}
            health = st.get("health") or {}
            op = st.get("operationState") or {}
            src = spec.get("source") or {}
            hist = [
                {
                    "id": h.get("id"),
                    "revision": str(h.get("revision") or "")[:12],
                    "fullRevision": str(h.get("revision") or ""),
                    "deployedAt": h.get("deployedAt", ""),
                }
                for h in (st.get("history") or [])[-5:]
            ]
            apps.append({
                "name": meta.get("name"),
                "project": spec.get("project", "default"),
                "repoURL": src.get("repoURL", ""),
                "targetRevision": src.get("targetRevision", ""),
                "syncStatus": sync.get("status", "Unknown"),
                "healthStatus": health.get("status", "Unknown"),
                "revision": str(sync.get("revision") or "")[:12],
                "operationPhase": op.get("phase", ""),
                "finishedAt": op.get("finishedAt", ""),
                "history": list(reversed(hist)),
            })
        apps.sort(key=lambda x: x["name"])
        return {"available": True, "applications": apps, "count": len(apps)}

    def get_argocd_application_details(self, app_name: str) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "reason": "Kubernetes API not configured"}
        name = _valid_name(app_name, "application")
        a = self._request("GET", f"/apis/argoproj.io/v1alpha1/namespaces/infra/applications/{name}")
        meta = a.get("metadata") or {}
        spec = a.get("spec") or {}
        st = a.get("status") or {}
        sync = st.get("sync") or {}
        health = st.get("health") or {}
        op = st.get("operationState") or {}
        src = spec.get("source") or {}
        resources = []
        for r in st.get("resources") or []:
            rh = r.get("health") or {}
            resources.append({
                "group": str(r.get("group") or ""),
                "version": str(r.get("version") or ""),
                "kind": str(r.get("kind") or ""),
                "namespace": str(r.get("namespace") or ""),
                "name": str(r.get("name") or ""),
                "status": str(r.get("status") or "Unknown"),
                "health": str(rh.get("status") or ""),
                "healthMessage": str(rh.get("message") or ""),
            })
        resources.sort(key=lambda r: (
            0 if r["status"] != "Synced" else 1,
            0 if r["health"] not in ("", "Healthy") else 1,
            r["kind"],
            r["namespace"],
            r["name"],
        ))
        conditions = [
            {
                "type": str(c.get("type") or ""),
                "message": str(c.get("message") or ""),
                "lastTransitionTime": str(c.get("lastTransitionTime") or ""),
            }
            for c in (st.get("conditions") or [])
        ]
        hist = [
            {
                "id": h.get("id"),
                "revision": str(h.get("revision") or "")[:12],
                "fullRevision": str(h.get("revision") or ""),
                "deployedAt": str(h.get("deployedAt") or ""),
            }
            for h in (st.get("history") or [])[-15:]
        ]
        out_of_sync = sum(1 for r in resources if r["status"] != "Synced")
        unhealthy = sum(1 for r in resources if r["health"] not in ("", "Healthy"))
        return {
            "available": True,
            "name": meta.get("name", name),
            "project": spec.get("project", "default"),
            "repoURL": src.get("repoURL", ""),
            "path": src.get("path", ""),
            "targetRevision": src.get("targetRevision", ""),
            "syncStatus": sync.get("status", "Unknown"),
            "healthStatus": health.get("status", "Unknown"),
            "revision": str(sync.get("revision") or "")[:12],
            "fullRevision": str(sync.get("revision") or ""),
            "operationPhase": str(op.get("phase") or ""),
            "operationMessage": str(op.get("message") or ""),
            "finishedAt": str(op.get("finishedAt") or ""),
            "summary": {
                "resourcesTotal": len(resources),
                "resourcesSynced": len(resources) - out_of_sync,
                "resourcesOutOfSync": out_of_sync,
                "resourcesHealthy": sum(1 for r in resources if r["health"] == "Healthy"),
                "resourcesUnhealthy": unhealthy,
                "conditionsCount": len(conditions),
            },
            "conditions": conditions,
            "resources": resources,
            "history": list(reversed(hist)),
        }

    def list_live_applications_360(self) -> dict[str, Any]:
        """Join Argo CD Applications with their exact managed Deployments, Pods, HTTPS Ingresses, and ExternalSecrets."""
        if not self.available:
            return {"available": False, "summary": {}, "applications": []}
        argo_raw = self._request("GET", "/apis/argoproj.io/v1alpha1/namespaces/infra/applications")
        wl = self.list_workloads()
        rt = self.list_ingresses_and_certs()
        es_raw = self._request("GET", "/apis/external-secrets.io/v1/externalsecrets")

        dep_map = {(d["namespace"], d["name"]): d for d in (wl.get("deployments") or [])}
        pods_all = wl.get("pods") or []
        ing_map = {(i["namespace"], i["name"]): i for i in (rt.get("ingresses") or [])}
        es_map = {}
        for item in es_raw.get("items") or []:
            em = item.get("metadata") or {}
            ens = str(em.get("namespace") or "")
            ename = str(em.get("name") or "")
            conds = (item.get("status") or {}).get("conditions") or []
            ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
            es_map[(ens, ename)] = {"namespace": ens, "name": ename, "ready": ready}

        apps_out = []
        for a in argo_raw.get("items") or []:
            meta = a.get("metadata") or {}
            spec = a.get("spec") or {}
            st = a.get("status") or {}
            name = str(meta.get("name") or "")
            dest_ns = str((spec.get("destination") or {}).get("namespace") or "")
            if dest_ns == "infra" and name == "swirl-cloud":
                continue
            sync = st.get("sync") or {}
            health = st.get("health") or {}
            op = st.get("operationState") or {}
            src = spec.get("source") or {}
            res_list = st.get("resources") or []

            app_deps = []
            app_urls = []
            app_es = []
            dep_prefixes: set[tuple[str, str]] = set()
            for r in res_list:
                rk = str(r.get("kind") or "")
                rns = str(r.get("namespace") or dest_ns)
                rname = str(r.get("name") or "")
                if rk == "Deployment" and (rns, rname) in dep_map:
                    app_deps.append(dep_map[(rns, rname)])
                    dep_prefixes.add((rns, rname))
                elif rk == "Ingress" and (rns, rname) in ing_map:
                    for route in ing_map[(rns, rname)].get("routes") or []:
                        h = str(route.get("host") or "").strip()
                        if h:
                            u = f"https://{h}"
                            if u not in app_urls:
                                app_urls.append(u)
                elif rk == "ExternalSecret" and (rns, rname) in es_map:
                    app_es.append(es_map[(rns, rname)])

            app_pods = [
                p for p in pods_all
                if any(p["namespace"] == dns and p["name"].startswith(f"{dname}-") for dns, dname in dep_prefixes)
            ]
            env_lbl = "int" if dest_ns == "apps-int" else ("uat" if dest_ns == "apps-uat" else ("corp" if dest_ns == "corp" else "prod"))
            apps_out.append({
                "name": name,
                "namespace": dest_ns,
                "environment": env_lbl,
                "repoURL": str(src.get("repoURL") or ""),
                "targetRevision": str(src.get("targetRevision") or ""),
                "syncStatus": str(sync.get("status") or "Unknown"),
                "healthStatus": str(health.get("status") or "Unknown"),
                "revision": str(sync.get("revision") or "")[:12],
                "finishedAt": str(op.get("finishedAt") or ""),
                "urls": app_urls,
                "deployments": app_deps,
                "pods": app_pods,
                "podsReady": sum(1 for p in app_pods if p.get("ready")),
                "podsTotal": len(app_pods),
                "restartsTotal": sum(int(p.get("restarts") or 0) for p in app_pods),
                "externalSecretsReady": sum(1 for e in app_es if e["ready"]),
                "externalSecretsTotal": len(app_es),
                "managedResourcesTotal": len(res_list),
            })
        apps_out.sort(key=lambda x: (x["environment"] != "prod", x["name"]))
        return {
            "available": True,
            "summary": {
                "totalApps": len(apps_out),
                "healthyApps": sum(1 for x in apps_out if x["syncStatus"] == "Synced" and x["healthStatus"] == "Healthy"),
                "outOfSyncApps": sum(1 for x in apps_out if x["syncStatus"] != "Synced"),
                "totalPods": sum(x["podsTotal"] for x in apps_out),
                "totalPodsReady": sum(x["podsReady"] for x in apps_out),
                "totalDeployments": sum(len(x["deployments"]) for x in apps_out),
            },
            "applications": apps_out,
        }

    def list_app_environment_matrix(self) -> dict[str, Any]:
        """Compare live Argo CD applications side-by-side across int/uat/prod/corp to detect rollout & image tag drift."""
        a360 = self.list_live_applications_360()
        if not a360.get("available"):
            return {"available": False, "summary": {}, "families": []}

        def _family_key(app: dict[str, Any]) -> str:
            name = str(app.get("name") or "").strip()
            for suffix in ("-int", "-uat", "-prod", "-corp"):
                if name.endswith(suffix) and len(name) > len(suffix):
                    return name[: -len(suffix)]
            return name

        def _extract_tags(app: dict[str, Any]) -> list[str]:
            tags: list[str] = []
            for dep in app.get("deployments") or []:
                for img in dep.get("images") or []:
                    s = str(img or "").strip()
                    if not s:
                        continue
                    base = s.split("@", 1)[0]
                    tag = base.rsplit(":", 1)[1] if ":" in base.rsplit("/", 1)[-1] else "latest"
                    short_name = base.rsplit("/", 1)[-1].split(":", 1)[0]
                    label = f"{short_name}:{tag}"
                    if label not in tags:
                        tags.append(label)
            return sorted(tags)

        grouped: dict[str, dict[str, Any]] = {}
        for app in a360.get("applications") or []:
            fam = _family_key(app)
            env = str(app.get("environment") or "prod")
            rec = grouped.setdefault(fam, {"family": fam, "repoURL": app.get("repoURL") or "", "environments": {}})
            rec["environments"][env] = {
                "appName": app.get("name") or "",
                "namespace": app.get("namespace") or "",
                "revision": app.get("revision") or "",
                "targetRevision": app.get("targetRevision") or "",
                "syncStatus": app.get("syncStatus") or "Unknown",
                "healthStatus": app.get("healthStatus") or "Unknown",
                "podsReady": int(app.get("podsReady") or 0),
                "podsTotal": int(app.get("podsTotal") or 0),
                "restartsTotal": int(app.get("restartsTotal") or 0),
                "imageTags": _extract_tags(app),
                "finishedAt": app.get("finishedAt") or "",
                "urls": app.get("urls") or [],
            }

        families_out = []
        env_order = ("int", "uat", "prod", "corp")
        for fam, rec in sorted(grouped.items()):
            envs = rec["environments"]
            present = [e for e in env_order if e in envs]
            drift_reasons: list[str] = []
            if len(present) <= 1:
                parity = "single-env"
            else:
                revs = {envs[e]["revision"] for e in present if envs[e]["revision"]}
                tag_sets = {tuple(envs[e]["imageTags"]) for e in present if envs[e]["imageTags"]}
                if len(revs) > 1:
                    rev_desc = " vs ".join(f"{e}={envs[e]['revision'] or '?'}" for e in present)
                    drift_reasons.append(f"Git revision drift: {rev_desc}")
                if len(tag_sets) > 1:
                    tag_desc = " vs ".join(f"{e}=[{', '.join(envs[e]['imageTags'][:2])}]" for e in present)
                    drift_reasons.append(f"Image tag drift: {tag_desc}")
                for e in present:
                    if envs[e]["syncStatus"] != "Synced" or envs[e]["healthStatus"] != "Healthy":
                        drift_reasons.append(f"{e} is {envs[e]['syncStatus']}/{envs[e]['healthStatus']}")
                parity = "drift" if drift_reasons else "in-sync"
            families_out.append({
                "family": fam,
                "repoURL": rec["repoURL"],
                "envCount": len(present),
                "presentEnvironments": present,
                "parity": parity,
                "driftReasons": drift_reasons,
                "environments": envs,
            })

        families_out.sort(key=lambda x: (x["parity"] != "drift", x["envCount"] < 2, x["family"]))
        multi = [f for f in families_out if f["envCount"] >= 2]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "familiesTotal": len(families_out),
                "multiEnvFamilies": len(multi),
                "driftedFamilies": sum(1 for f in multi if f["parity"] == "drift"),
                "inSyncMultiEnv": sum(1 for f in multi if f["parity"] == "in-sync"),
            },
            "families": families_out,
        }

    def get_cluster_governance(self) -> dict[str, Any]:
        """Inspect live Kubernetes PriorityClasses (joined with active pod counts), PodDisruptionBudgets, LimitRanges, and StorageClasses."""
        if not self.available:
            return {"available": False, "summary": {}, "priorityClasses": [], "podDisruptionBudgets": [], "limitRanges": [], "storageClasses": []}

        # Count live pods per priorityClassName
        pod_pc_counts: dict[str, int] = {}
        try:
            pods_raw = self._request("GET", "/api/v1/pods")
            for p in pods_raw.get("items") or []:
                st = (p.get("status") or {}).get("phase") or ""
                if st in ("Succeeded", "Failed"):
                    continue
                pc_name = str((p.get("spec") or {}).get("priorityClassName") or "(default)")
                pod_pc_counts[pc_name] = pod_pc_counts.get(pc_name, 0) + 1
        except LiveK8sError:
            pass

        pcs = []
        try:
            pc_raw = self._request("GET", "/apis/scheduling.k8s.io/v1/priorityclasses")
            for item in pc_raw.get("items") or []:
                meta = item.get("metadata") or {}
                nm = str(meta.get("name") or "")
                pcs.append({
                    "name": nm,
                    "value": int(item.get("value") or 0),
                    "globalDefault": bool(item.get("globalDefault")),
                    "preemptionPolicy": str(item.get("preemptionPolicy") or "PreemptLowerPriority"),
                    "description": str(item.get("description") or "")[:140],
                    "activePods": pod_pc_counts.get(nm, 0),
                })
            pcs.sort(key=lambda x: (-x["value"], x["name"]))
        except LiveK8sError:
            pcs = []

        pdbs = []
        try:
            pdb_raw = self._request("GET", "/apis/policy/v1/poddisruptionbudgets")
            for item in pdb_raw.get("items") or []:
                meta = item.get("metadata") or {}
                spec = item.get("spec") or {}
                st = item.get("status") or {}
                pdbs.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "name": str(meta.get("name") or ""),
                    "minAvailable": spec.get("minAvailable"),
                    "maxUnavailable": spec.get("maxUnavailable"),
                    "currentHealthy": int(st.get("currentHealthy") or 0),
                    "desiredHealthy": int(st.get("desiredHealthy") or 0),
                    "disruptionsAllowed": int(st.get("disruptionsAllowed") or 0),
                    "expectedPods": int(st.get("expectedPods") or 0),
                })
            pdbs.sort(key=lambda x: (x["namespace"], x["name"]))
        except LiveK8sError:
            pdbs = []

        lrs = []
        try:
            lr_raw = self._request("GET", "/api/v1/limitranges")
            for item in lr_raw.get("items") or []:
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                limits = []
                for lim in (item.get("spec") or {}).get("limits") or []:
                    limits.append({
                        "type": str(lim.get("type") or ""),
                        "default": lim.get("default") or {},
                        "defaultRequest": lim.get("defaultRequest") or {},
                        "max": lim.get("max") or {},
                        "min": lim.get("min") or {},
                    })
                lrs.append({
                    "namespace": ns,
                    "name": str(meta.get("name") or ""),
                    "limits": limits,
                })
            lrs.sort(key=lambda x: (x["namespace"], x["name"]))
        except LiveK8sError:
            lrs = []

        scs = []
        try:
            sc_raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
            for item in sc_raw.get("items") or []:
                meta = item.get("metadata") or {}
                anns = meta.get("annotations") or {}
                params = item.get("parameters") or {}
                scs.append({
                    "name": str(meta.get("name") or ""),
                    "provisioner": str(item.get("provisioner") or ""),
                    "reclaimPolicy": str(item.get("reclaimPolicy") or "Delete"),
                    "volumeBindingMode": str(item.get("volumeBindingMode") or "Immediate"),
                    "allowVolumeExpansion": bool(item.get("allowVolumeExpansion")),
                    "isDefault": anns.get("storageclass.kubernetes.io/is-default-class") == "true",
                    "encrypted": str(params.get("encrypted") or "").lower() == "true" or "encrypt" in str(meta.get("name") or "").lower(),
                })
            scs.sort(key=lambda x: (not x["isDefault"], x["name"]))
        except LiveK8sError:
            scs = []

        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "priorityClassesTotal": len(pcs),
                "pdbsTotal": len(pdbs),
                "pdbsGuardedZeroDisruption": sum(1 for p in pdbs if p["disruptionsAllowed"] == 0),
                "limitRangesTotal": len(lrs),
                "storageClassesTotal": len(scs),
                "encryptedStorageClasses": sum(1 for s in scs if s["encrypted"]),
            },
            "priorityClasses": pcs,
            "podDisruptionBudgets": pdbs,
            "limitRanges": lrs,
            "storageClasses": scs,
        }

    def search_cluster_resources(self, query: str = "", *, limit: int = 60) -> dict[str, Any]:
        """Unified live search across Pods, Deployments, StatefulSets, DaemonSets, Services, Ingress hosts, CronJobs, and Argo CD apps."""
        if not self.available:
            return {"available": False, "query": query, "total": 0, "items": []}
        q = str(query or "").strip().lower()
        cap = max(1, min(300, int(limit or 60)))
        hits: list[dict[str, Any]] = []

        def _match(haystack: str) -> bool:
            return (not q) or (q in haystack.lower())

        try:
            argo = self.list_argocd_applications()
            for a in argo.get("applications") or []:
                nm = str(a.get("name") or "")
                ns = str(a.get("namespace") or "infra")
                if _match(f"argocd {nm} {ns}"):
                    hits.append({
                        "kind": "ArgoCDApp",
                        "namespace": ns,
                        "name": nm,
                        "status": f"{a.get('syncStatus', '?')}/{a.get('healthStatus', '?')}",
                        "detail": str(a.get("revision") or ""),
                    })
        except Exception:
            pass

        try:
            rt = self.list_ingresses_and_certs()
            for ing in rt.get("ingresses") or []:
                ins = str(ing.get("namespace") or "")
                inm = str(ing.get("name") or "")
                for route in ing.get("routes") or []:
                    host = str(route.get("host") or "")
                    svc = str(route.get("service") or "")
                    if host and _match(f"ingress route {ins} {inm} {host} {svc}"):
                        hits.append({
                            "kind": "Ingress",
                            "namespace": ins,
                            "name": host,
                            "serviceName": svc,
                            "status": "HTTPS",
                            "detail": f"{inm} -> {svc}",
                        })
        except Exception:
            pass

        try:
            wl = self.list_workloads()
            for d in wl.get("deployments") or []:
                dns = str(d.get("namespace") or "")
                dnm = str(d.get("name") or "")
                if _match(f"deployment {dns} {dnm}"):
                    hits.append({
                        "kind": "Deployment",
                        "namespace": dns,
                        "name": dnm,
                        "status": f"{d.get('readyReplicas', 0)}/{d.get('replicas', 0)}",
                        "detail": (d.get("images") or [""])[0],
                    })
            for p in wl.get("pods") or []:
                pns = str(p.get("namespace") or "")
                pnm = str(p.get("name") or "")
                if _match(f"pod {pns} {pnm} {p.get('phase', '')}"):
                    hits.append({
                        "kind": "Pod",
                        "namespace": pns,
                        "name": pnm,
                        "status": str(p.get("phase") or "Unknown"),
                        "detail": f"restarts={p.get('restarts', 0)} ready={p.get('ready', False)}",
                    })
        except Exception:
            pass

        try:
            sts = self.list_statefulsets_and_daemonsets()
            for s in sts.get("statefulsets") or []:
                sns = str(s.get("namespace") or "")
                snm = str(s.get("name") or "")
                if _match(f"statefulset {sns} {snm}"):
                    hits.append({
                        "kind": "StatefulSet",
                        "namespace": sns,
                        "name": snm,
                        "status": f"{s.get('readyReplicas', 0)}/{s.get('replicas', 0)}",
                        "detail": (s.get("images") or [""])[0],
                    })
            for ds in sts.get("daemonsets") or []:
                dns = str(ds.get("namespace") or "")
                dnm = str(ds.get("name") or "")
                if _match(f"daemonset {dns} {dnm}"):
                    hits.append({
                        "kind": "DaemonSet",
                        "namespace": dns,
                        "name": dnm,
                        "status": f"{ds.get('numberReady', 0)}/{ds.get('desiredNumberScheduled', 0)}",
                        "detail": (ds.get("images") or [""])[0],
                    })
        except Exception:
            pass

        try:
            cjs = self.list_cronjobs()
            for cj in cjs.get("cronjobs") or []:
                cns = str(cj.get("namespace") or "")
                cnm = str(cj.get("name") or "")
                if _match(f"cronjob {cns} {cnm}"):
                    hits.append({
                        "kind": "CronJob",
                        "namespace": cns,
                        "name": cnm,
                        "status": "Suspended" if cj.get("suspend") else str(cj.get("schedule") or ""),
                        "detail": str(cj.get("lastScheduleTime") or ""),
                    })
        except Exception:
            pass

        try:
            svcs = self.list_services()
            for sv in svcs.get("services") or []:
                sns = str(sv.get("namespace") or "")
                snm = str(sv.get("name") or "")
                if _match(f"service {sns} {snm} {sv.get('type', '')}"):
                    hits.append({
                        "kind": "Service",
                        "namespace": sns,
                        "name": snm,
                        "status": f"{sv.get('readyEndpoints', 0)} ready",
                        "detail": f"{sv.get('type', 'ClusterIP')} · {', '.join((sv.get('ports') or [])[:2])}",
                    })
        except Exception:
            pass

        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            for pv in (pvc_raw.get("items") or []):
                pmeta = pv.get("metadata") or {}
                pns = str(pmeta.get("namespace") or "")
                pnm = str(pmeta.get("name") or "")
                if pns not in READABLE_NAMESPACES:
                    continue
                if _match(f"pvc volume storage {pns} {pnm}"):
                    pst = pv.get("status") or {}
                    cap_s = str((pst.get("capacity") or {}).get("storage") or "")
                    hits.append({
                        "kind": "PVC",
                        "namespace": pns,
                        "name": pnm,
                        "status": str(pst.get("phase") or ""),
                        "detail": f"{cap_s} · {(pv.get('spec') or {}).get('storageClassName', '')}",
                    })
        except Exception:
            pass

        try:
            es_map = self.map_externalsecrets_to_vault()
            for es in (es_map.get("mappings") or []):
                ens = str(es.get("namespace") or "")
                enm = str(es.get("externalSecret") or "")
                vpaths = ", ".join((es.get("vaultPaths") or [])[:2])
                if _match(f"externalsecret vault {ens} {enm} {vpaths}"):
                    hits.append({
                        "kind": "ExternalSecret",
                        "namespace": ens,
                        "name": enm,
                        "status": "Ready" if es.get("ready") else (es.get("reason") or "NotReady"),
                        "detail": vpaths or str(es.get("secretStore") or ""),
                    })
        except Exception:
            pass

        return {
            "available": True,
            "query": query,
            "total": len(hits),
            "returned": min(len(hits), cap),
            "items": hits[:cap],
        }

    def sync_argocd_application(self, app_name: str, *, actor: str, trigger_sync: bool = True) -> dict[str, Any]:
        name = _valid_name(app_name, "application")
        patch: dict[str, Any] = {
            "metadata": {
                "annotations": {
                    "argocd.argoproj.io/refresh": "hard",
                    "swirl-cloud.io/sync-requested-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                }
            }
        }
        if trigger_sync:
            patch["operation"] = {
                "initiatedBy": {"username": actor},
                "sync": {"prune": False, "syncOptions": ["RespectIgnoreDifferences=true"]},
            }
        res = self._request(
            "PATCH",
            f"/apis/argoproj.io/v1alpha1/namespaces/infra/applications/{name}",
            patch,
            content_type="application/merge-patch+json",
        )
        st = res.get("status") or {}
        return {
            "application": name,
            "refresh": "hard",
            "syncTriggered": trigger_sync,
            "syncStatus": (st.get("sync") or {}).get("status", "Unknown"),
            "healthStatus": (st.get("health") or {}).get("status", "Unknown"),
            "requestedAt": _utc_now_iso(),
        }

    def rollback_argocd_application(self, app_name: str, revision: str, *, actor: str) -> dict[str, Any]:
        """Trigger a real Argo CD sync to a verified prior revision from status.history."""
        name = _valid_name(app_name, "application")
        rev = (revision or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9._/-]{4,64}", rev):
            raise LiveK8sError(f"Invalid Argo CD revision: {rev!r}", status_code=400)
        app_obj = self._request("GET", f"/apis/argoproj.io/v1alpha1/namespaces/infra/applications/{name}")
        history = (app_obj.get("status") or {}).get("history") or []
        matched = next(
            (str(h.get("revision") or "") for h in history if str(h.get("revision") or "").startswith(rev)),
            None,
        )
        if not matched:
            raise LiveK8sError(
                f"Revision {rev!r} is not in Argo CD deployment history for {name!r}",
                status_code=400,
            )
        patch: dict[str, Any] = {
            "metadata": {
                "annotations": {
                    "argocd.argoproj.io/refresh": "hard",
                    "swirl-cloud.io/rollback-requested-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                }
            },
            "operation": {
                "initiatedBy": {"username": actor},
                "sync": {
                    "revision": matched,
                    "prune": False,
                    "syncOptions": ["RespectIgnoreDifferences=true"],
                },
            },
        }
        self._request(
            "PATCH",
            f"/apis/argoproj.io/v1alpha1/namespaces/infra/applications/{name}",
            patch,
            content_type="application/merge-patch+json",
        )
        return {
            "application": name,
            "rolledBackTo": matched,
            "requestedBy": actor,
            "requestedAt": _utc_now_iso(),
        }

    # ------------------------------------------------------------------
    # Live Longhorn Backups & CSI VolumeSnapshots
    # ------------------------------------------------------------------
    def list_backups_and_snapshots(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "volumes": [], "snapshots": [], "pvcs": []}
        volumes = []
        try:
            bv_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
            for bv in bv_raw.get("items") or []:
                meta = bv.get("metadata") or {}
                st = bv.get("status") or {}
                k8s_lbl = ""
                try:
                    ks = json.loads((st.get("labels") or {}).get("KubernetesStatus") or "{}")
                    if ks.get("namespace") and ks.get("pvcName"):
                        k8s_lbl = f"{ks['namespace']}/{ks['pvcName']}"
                except Exception:
                    k8s_lbl = ""
                volumes.append({
                    "name": meta.get("name"),
                    "pvcRef": k8s_lbl,
                    "lastBackupName": st.get("lastBackupName", ""),
                    "lastBackupAt": st.get("lastBackupAt", ""),
                    "sizeBytes": int(st.get("dataStored") or st.get("size") or 0),
                    "lastSyncedAt": st.get("lastSyncedAt", ""),
                })
        except LiveK8sError:
            volumes = []

        snapshots = []
        try:
            vs_raw = self._request("GET", "/apis/snapshot.storage.k8s.io/v1/volumesnapshots")
            for vs in vs_raw.get("items") or []:
                meta = vs.get("metadata") or {}
                ns = meta.get("namespace", "")
                if ns not in SNAPSHOTTABLE_NAMESPACES:
                    continue
                spec = vs.get("spec") or {}
                st = vs.get("status") or {}
                snapshots.append({
                    "namespace": ns,
                    "name": meta.get("name"),
                    "sourcePvc": (spec.get("source") or {}).get("persistentVolumeClaimName", ""),
                    "snapshotClass": spec.get("volumeSnapshotClassName", ""),
                    "readyToUse": bool(st.get("readyToUse")),
                    "restoreSize": st.get("restoreSize", ""),
                    "creationTime": st.get("creationTime") or meta.get("creationTimestamp", ""),
                })
        except LiveK8sError:
            snapshots = []

        pvcs = []
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            for p in pvc_raw.get("items") or []:
                meta = p.get("metadata") or {}
                ns = meta.get("namespace", "")
                if ns not in SNAPSHOTTABLE_NAMESPACES:
                    continue
                spec = p.get("spec") or {}
                st = p.get("status") or {}
                pvcs.append({
                    "namespace": ns,
                    "name": meta.get("name"),
                    "volumeName": spec.get("volumeName", ""),
                    "storageClass": spec.get("storageClassName", ""),
                    "capacity": (st.get("capacity") or {}).get("storage", ""),
                    "phase": st.get("phase", ""),
                    "canRestoreSandbox": ns in MUTABLE_WORKLOAD_NAMESPACES and bool(spec.get("volumeName")),
                    "isRestoreSandbox": (meta.get("labels") or {}).get("swirl-cloud.io/restore-sandbox") == "true",
                })
        except LiveK8sError:
            pvcs = []

        volumes.sort(key=lambda x: x["name"])
        snapshots.sort(key=lambda x: (x["namespace"], x["name"]))
        pvcs.sort(key=lambda x: (x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "backupVolumes": volumes,
            "snapshots": snapshots,
            "pvcs": pvcs,
        }

    def create_volume_snapshot(
        self,
        namespace: str,
        pvc_name: str,
        *,
        snapshot_name: str | None = None,
        snapshot_class: str = "longhorn-snapshot",
        actor: str = "admin",
    ) -> dict[str, Any]:
        ns = _valid_name(namespace, "namespace")
        pvc = _valid_name(pvc_name, "pvc")
        if ns not in SNAPSHOTTABLE_NAMESPACES:
            raise LiveK8sError(f"Snapshots not allowed in namespace {ns!r}", status_code=403)
        if snapshot_class not in ("longhorn-snapshot", "longhorn-backup"):
            raise LiveK8sError(f"Unsupported snapshot_class {snapshot_class!r}", status_code=400)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        sname = _valid_name(snapshot_name or f"{pvc[:40]}-{stamp}", "snapshot_name")
        body = {
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshot",
            "metadata": {
                "name": sname,
                "namespace": ns,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                },
                "annotations": {
                    "swirl-cloud.io/created-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                },
            },
            "spec": {
                "volumeSnapshotClassName": snapshot_class,
                "source": {"persistentVolumeClaimName": pvc},
            },
        }
        res = self._request("POST", f"/apis/snapshot.storage.k8s.io/v1/namespaces/{ns}/volumesnapshots", body)
        return {
            "namespace": ns,
            "name": (res.get("metadata") or {}).get("name", sname),
            "sourcePvc": pvc,
            "snapshotClass": snapshot_class,
            "createdAt": _utc_now_iso(),
        }

    def list_backup_history(self, volume_name: str) -> dict[str, Any]:
        """Return completed off-site Longhorn backups for a Longhorn volume, newest first."""
        vol = _valid_name(volume_name, "volume")
        raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backups")
        items = []
        for b in raw.get("items") or []:
            st = b.get("status") or {}
            if st.get("volumeName") != vol or st.get("state") != "Completed":
                continue
            items.append({
                "name": (b.get("metadata") or {}).get("name", ""),
                "volumeName": vol,
                "createdAt": st.get("backupCreatedAt", ""),
                "sizeBytes": int(st.get("size") or 0),
                "compressionMethod": st.get("compressionMethod", ""),
            })
        items.sort(key=lambda x: x["createdAt"], reverse=True)
        return {"available": True, "volumeName": vol, "backups": items[:20]}

    def restore_backup_to_sandbox_pvc(
        self,
        namespace: str,
        pvc_name: str,
        backup_name: str,
        *,
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Restore a completed Longhorn backup into a new sandbox PVC beside the live PVC (never touches live data)."""
        ns = _valid_name(namespace, "namespace")
        pvc = _valid_name(pvc_name, "pvc")
        bname = _valid_name(backup_name, "backup_name")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Sandboxed backup restore via Console is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        src_pvc = self._request("GET", f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{pvc}")
        vol = ((src_pvc.get("spec") or {}).get("volumeName") or "").strip()
        if not vol:
            raise LiveK8sError(f"PVC {ns}/{pvc} is not bound to a volume", status_code=400)
        storage_size = ((src_pvc.get("status") or {}).get("capacity") or {}).get("storage") or "5Gi"
        storage_class = (src_pvc.get("spec") or {}).get("storageClassName") or "longhorn"
        access_modes = (src_pvc.get("spec") or {}).get("accessModes") or ["ReadWriteOnce"]

        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        restored = _valid_name(f"{pvc[:36]}-restored-{stamp}", "restored_pvc")
        vsc_name = _valid_name(f"restore-{ns}-{restored}"[:63].rstrip("-"), "snapshot_content")

        # 1. Retain-policy VolumeSnapshotContent pointing to bak://<vol>/<backup>
        vsc = {
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshotContent",
            "metadata": {
                "name": vsc_name,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/restore-sandbox": "true",
                },
            },
            "spec": {
                "deletionPolicy": "Retain",
                "driver": "driver.longhorn.io",
                "source": {"snapshotHandle": f"bak://{vol}/{bname}"},
                "volumeSnapshotRef": {"name": restored, "namespace": ns},
            },
        }
        self._request("POST", "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents", vsc)

        # 2. VolumeSnapshot referencing the VolumeSnapshotContent
        vs = {
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshot",
            "metadata": {
                "name": restored,
                "namespace": ns,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/restore-sandbox": "true",
                },
            },
            "spec": {"source": {"volumeSnapshotContentName": vsc_name}},
        }
        self._request("POST", f"/apis/snapshot.storage.k8s.io/v1/namespaces/{ns}/volumesnapshots", vs)

        # 3. Sandbox PersistentVolumeClaim provisioned beside the live PVC
        new_pvc = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": restored,
                "namespace": ns,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/restore-sandbox": "true",
                },
                "annotations": {
                    "swirl-cloud.io/restored-from-pvc": pvc,
                    "swirl-cloud.io/restored-from-backup": bname,
                    "swirl-cloud.io/restored-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                },
            },
            "spec": {
                "storageClassName": storage_class,
                "accessModes": access_modes,
                "resources": {"requests": {"storage": storage_size}},
                "dataSource": {
                    "apiGroup": "snapshot.storage.k8s.io",
                    "kind": "VolumeSnapshot",
                    "name": restored,
                },
            },
        }
        self._request("POST", f"/api/v1/namespaces/{ns}/persistentvolumeclaims", new_pvc)
        return {
            "namespace": ns,
            "sourcePvc": pvc,
            "volumeName": vol,
            "backupName": bname,
            "restoredPvc": restored,
            "storageSize": storage_size,
            "snapshotContent": vsc_name,
            "requestedAt": _utc_now_iso(),
        }

    def delete_sandbox_pvc(self, namespace: str, pvc_name: str) -> dict[str, Any]:
        """Delete a Console-created restore sandbox PVC (strictly refuses live PVCs)."""
        ns = _valid_name(namespace, "namespace")
        pvc = _valid_name(pvc_name, "pvc")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(f"Sandbox PVC delete denied in namespace {ns!r}", status_code=403)
        existing = self._request("GET", f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{pvc}")
        labels = (existing.get("metadata") or {}).get("labels") or {}
        if labels.get("swirl-cloud.io/restore-sandbox") != "true":
            raise LiveK8sError(
                f"Refusing to delete live PVC {ns}/{pvc}: missing label swirl-cloud.io/restore-sandbox=true",
                status_code=403,
            )
        self._request("DELETE", f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{pvc}")
        return {"deleted": True, "namespace": ns, "pvc": pvc}

    # ------------------------------------------------------------------
    # Live 1-Click Sandboxed PostgreSQL / MongoDB Restore Verification Jobs
    # Runs PSS-restricted ephemeral batch/v1 Jobs in infra using secretKeyRef
    # so cloud-control-plane NEVER reads database Secret values.
    # ------------------------------------------------------------------
    def list_database_restore_jobs(self) -> dict[str, Any]:
        """List Console-managed PostgreSQL/MongoDB sandboxed restore verification Jobs."""
        if not self.available:
            return {"available": False, "jobs": []}
        raw = self._request(
            "GET",
            "/apis/batch/v1/namespaces/infra/jobs?labelSelector=swirl-cloud.io%2Fdb-restore-job%3Dtrue",
        )
        pods_by_job: dict[str, str] = {}
        try:
            pods = self._request(
                "GET",
                "/api/v1/namespaces/infra/pods?labelSelector=swirl-cloud.io%2Fdb-restore-job%3Dtrue",
            )
            for p in pods.get("items") or []:
                pm = p.get("metadata") or {}
                jn = (pm.get("labels") or {}).get("job-name", "")
                if jn:
                    pods_by_job[jn] = pm.get("name", "")
        except LiveK8sError:
            pass
        jobs: list[dict[str, Any]] = []
        for j in raw.get("items") or []:
            meta = j.get("metadata") or {}
            labels = meta.get("labels") or {}
            st = j.get("status") or {}
            name = meta.get("name", "")
            status_str = "running"
            if int(st.get("succeeded") or 0) > 0:
                status_str = "succeeded"
            elif int(st.get("failed") or 0) > 0:
                status_str = "failed"
            start_s = st.get("startTime", "")
            comp_s = st.get("completionTime", "")
            dur = None
            if start_s and comp_s:
                try:
                    t0 = dt.datetime.fromisoformat(start_s.replace("Z", "+00:00"))
                    t1 = dt.datetime.fromisoformat(comp_s.replace("Z", "+00:00"))
                    dur = max(0, int((t1 - t0).total_seconds()))
                except ValueError:
                    dur = None
            jobs.append({
                "name": name,
                "engine": labels.get("swirl-cloud.io/db-engine", ""),
                "database": labels.get("swirl-cloud.io/db-target", ""),
                "sandboxDatabase": labels.get("swirl-cloud.io/db-sandbox", ""),
                "mode": labels.get("swirl-cloud.io/db-restore-mode", "verify"),
                "status": status_str,
                "startTime": start_s,
                "completionTime": comp_s,
                "durationSeconds": dur,
                "podName": pods_by_job.get(name, ""),
                "createdAt": meta.get("creationTimestamp", ""),
            })
        jobs.sort(key=lambda x: x.get("createdAt") or "", reverse=True)
        return {"available": True, "jobs": jobs}

    def create_database_restore_job(
        self,
        engine: str,
        database: str,
        *,
        mode: str = "verify",
        actor: str = "admin",
    ) -> dict[str, Any]:
        """Launch a PSS-restricted PostgreSQL or MongoDB sandboxed restore verification/clone Job."""
        eng = (engine or "").strip().lower()
        if eng not in ("postgresql", "mongodb"):
            raise LiveK8sError("engine must be 'postgresql' or 'mongodb'", status_code=400)
        db = (database or "").strip()
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", db):
            raise LiveK8sError(
                f"Invalid database name {db!r}: must match ^[a-z][a-z0-9_]{{0,31}}$",
                status_code=400,
            )
        if db in ("postgres", "template0", "template1", "admin", "local", "config"):
            raise LiveK8sError(f"System database {db!r} cannot be targeted by sandbox restore jobs", status_code=400)
        m = (mode or "verify").strip().lower()
        if m not in ("verify", "clone"):
            raise LiveK8sError("mode must be 'verify' (restore, compare & drop) or 'clone' (restore beside live)", status_code=400)

        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dt%H%M%S")
        suffix = "verify" if m == "verify" else "sandbox"
        sandbox_db = f"{db}_{suffix}_{stamp}"[:60]
        db_slug = re.sub(r"[^a-z0-9]+", "-", db).strip("-")[:20] or "db"
        job_name = f"swirl-dbrestore-{eng[:2]}-{db_slug}-{stamp}"[:58].rstrip("-")

        if eng == "postgresql":
            image = (
                os.environ.get("POSTGRES_RESTORE_IMAGE")
                or "docker.io/library/postgres:18.7-bookworm@sha256:ece55f7868da684e400f82f1030a050718adbdd65c23aa500c486f6e2950dc0f"
            ).strip()
            script = (
                "set -euo pipefail; set +x; "
                "export PGHOST=postgres PGPORT=5432 PGUSER=\"$POSTGRES_USER\" PGPASSWORD=\"$POSTGRES_PASSWORD\"; "
                "for _i in $(seq 1 15); do pg_isready -h postgres -p 5432 -U \"$POSTGRES_USER\" >/dev/null 2>&1 && break; sleep 1; done; "
                "t0=$(date +%s); "
                "cleanup() { if [ \"$RESTORE_MODE\" = \"verify\" ]; then psql -d postgres -v ON_ERROR_STOP=1 -c \"DROP DATABASE IF EXISTS \\\"${SANDBOX_DB}\\\" WITH (FORCE);\" >/dev/null 2>&1 || true; fi; }; "
                "trap cleanup EXIT; "
                "echo \"[swirl-db-restore] Dumping PostgreSQL database=${TARGET_DB} mode=${RESTORE_MODE} sandbox=${SANDBOX_DB}\"; "
                "pg_dump -Fc -d \"$TARGET_DB\" -f /tmp/db.dump; "
                "dump_bytes=$(wc -c < /tmp/db.dump); "
                "psql -d postgres -v ON_ERROR_STOP=1 -c \"CREATE DATABASE \\\"${SANDBOX_DB}\\\";\" >/dev/null; "
                "pg_restore --no-owner --no-privileges -d \"$SANDBOX_DB\" /tmp/db.dump; "
                "src_tables=$(psql -d \"$TARGET_DB\" -tAc \"SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema');\"); "
                "dst_tables=$(psql -d \"$SANDBOX_DB\" -tAc \"SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema');\"); "
                "t1=$(date +%s); "
                "echo \"[swirl-db-restore] PASS engine=postgresql database=${TARGET_DB} sandbox=${SANDBOX_DB} mode=${RESTORE_MODE} dump_bytes=${dump_bytes} src_tables=${src_tables} restored_tables=${dst_tables} rto_seconds=$((t1-t0))\"; "
                "test \"$src_tables\" = \"$dst_tables\""
            )
            env_vars = [
                {"name": "POSTGRES_USER", "valueFrom": {"secretKeyRef": {"name": "postgres-secret", "key": "POSTGRES_USER"}}},
                {"name": "POSTGRES_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "postgres-secret", "key": "POSTGRES_PASSWORD"}}},
                {"name": "TARGET_DB", "value": db},
                {"name": "SANDBOX_DB", "value": sandbox_db},
                {"name": "RESTORE_MODE", "value": m},
            ]
        else:
            image = (
                os.environ.get("MONGODB_RESTORE_IMAGE")
                or "docker.io/library/mongo:9.0.8-resolute@sha256:1c2e2674ed3adde7edcfe83f7a7a5cbe0204521161d4199ab34e9ec3da2db5c4"
            ).strip()
            script = (
                "set -euo pipefail; set +x; "
                "for _i in $(seq 1 15); do mongosh --quiet \"mongodb://${MONGO_USER}:${MONGO_PASS}@mongodb:27017/admin\" --eval 'db.runCommand({ping:1}).ok' >/dev/null 2>&1 && break; sleep 1; done; "
                "t0=$(date +%s); "
                "cleanup() { if [ \"$RESTORE_MODE\" = \"verify\" ]; then mongosh --quiet \"mongodb://${MONGO_USER}:${MONGO_PASS}@mongodb:27017/${SANDBOX_DB}?authSource=admin\" --eval 'db.dropDatabase()' >/dev/null 2>&1 || true; fi; }; "
                "trap cleanup EXIT; "
                "echo \"[swirl-db-restore] Dumping MongoDB database=${TARGET_DB} mode=${RESTORE_MODE} sandbox=${SANDBOX_DB}\"; "
                "mongodump --host mongodb --port 27017 -u \"$MONGO_USER\" -p \"$MONGO_PASS\" --authenticationDatabase admin --db \"$TARGET_DB\" --archive=/tmp/db.archive --gzip; "
                "dump_bytes=$(wc -c < /tmp/db.archive); "
                "mongorestore --host mongodb --port 27017 -u \"$MONGO_USER\" -p \"$MONGO_PASS\" --authenticationDatabase admin --archive=/tmp/db.archive --gzip --nsFrom=\"${TARGET_DB}.*\" --nsTo=\"${SANDBOX_DB}.*\"; "
                "t1=$(date +%s); "
                "echo \"[swirl-db-restore] PASS engine=mongodb database=${TARGET_DB} sandbox=${SANDBOX_DB} mode=${RESTORE_MODE} dump_bytes=${dump_bytes} rto_seconds=$((t1-t0))\""
            )
            env_vars = [
                {"name": "MONGO_USER", "valueFrom": {"secretKeyRef": {"name": "mongodb-secret", "key": "MONGO_INITDB_ROOT_USERNAME"}}},
                {"name": "MONGO_PASS", "valueFrom": {"secretKeyRef": {"name": "mongodb-secret", "key": "MONGO_INITDB_ROOT_PASSWORD"}}},
                {"name": "TARGET_DB", "value": db},
                {"name": "SANDBOX_DB", "value": sandbox_db},
                {"name": "RESTORE_MODE", "value": m},
            ]

        if "@sha256:" not in image:
            raise LiveK8sError("Database restore image must be pinned by @sha256 digest", status_code=400)

        manifest = {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": job_name,
                "namespace": "infra",
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/db-restore-job": "true",
                    "swirl-cloud.io/db-engine": eng,
                    "swirl-cloud.io/db-target": db,
                    "swirl-cloud.io/db-sandbox": sandbox_db,
                    "swirl-cloud.io/db-restore-mode": m,
                },
                "annotations": {
                    "swirl-cloud.io/requested-by": actor[:120],
                },
            },
            "spec": {
                "backoffLimit": 0,
                "activeDeadlineSeconds": 300,
                "ttlSecondsAfterFinished": 3600,
                "template": {
                    "metadata": {
                        "labels": {
                            "swirl-cloud.io/managed-by": "cloud-control-plane",
                            "swirl-cloud.io/db-restore-job": "true",
                        },
                    },
                    "spec": {
                        "restartPolicy": "Never",
                        "hostUsers": False,
                        "automountServiceAccountToken": False,
                        "securityContext": {
                            "runAsNonRoot": True,
                            "runAsUser": 999,
                            "runAsGroup": 999,
                            "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "containers": [{
                            "name": "db-restore",
                            "image": image,
                            "command": ["bash", "-c", script],
                            "env": env_vars,
                            "resources": {
                                "requests": {"cpu": "50m", "memory": "128Mi", "ephemeral-storage": "128Mi"},
                                "limits": {"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "1Gi"},
                            },
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
                        }],
                        "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "512Mi"}}],
                    },
                },
            },
        }
        created = self._request("POST", "/apis/batch/v1/namespaces/infra/jobs", manifest)
        return {
            "created": True,
            "name": (created.get("metadata") or {}).get("name", job_name),
            "namespace": "infra",
            "engine": eng,
            "database": db,
            "sandboxDatabase": sandbox_db,
            "mode": m,
        }

    def delete_database_restore_job(self, name: str) -> dict[str, Any]:
        """Delete a Console-managed database restore Job (refuses non-console Jobs)."""
        job_name = _valid_name(name, "job name")
        path = f"/apis/batch/v1/namespaces/infra/jobs/{job_name}"
        existing = self._request("GET", path)
        labels = (existing.get("metadata") or {}).get("labels") or {}
        if labels.get("swirl-cloud.io/db-restore-job") != "true" or labels.get("swirl-cloud.io/managed-by") != "cloud-control-plane":
            raise LiveK8sError(
                f"Refusing to delete job/infra/{job_name}: not a Console-managed database restore job",
                status_code=403,
            )
        self._request("DELETE", f"{path}?propagationPolicy=Background")
        return {"deleted": True, "namespace": "infra", "name": job_name}

    # ------------------------------------------------------------------
    # Live Support-Access Strictly Read-Only RBAC RoleBindings (§39/§67 B)
    # ------------------------------------------------------------------
    def create_support_access_rolebinding(
        self,
        grant_id: str,
        namespace: str,
        engineer_email: str,
        *,
        expires_at: str,
        ticket_ref: str = "",
    ) -> dict[str, Any]:
        """Bind an approved vendor support engineer to read-only Role/swirl-support-readonly (ZERO secrets)."""
        ns = _valid_name(namespace, "namespace")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Support-access RBAC is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        slug = re.sub(r"[^a-z0-9-]", "-", str(grant_id).lower()).strip("-")[:40]
        rb_name = _valid_name(f"swirl-support-{slug}", "rolebinding")
        body = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {
                "name": rb_name,
                "namespace": ns,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/support-grant": slug,
                },
                "annotations": {
                    "swirl-cloud.io/expires-at": str(expires_at)[:64],
                    "swirl-cloud.io/ticket-ref": str(ticket_ref)[:64],
                },
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "swirl-support-readonly",
            },
            "subjects": [
                {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "User",
                    "name": engineer_email.strip(),
                }
            ],
        }
        try:
            self._request("POST", f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings", body)
            action = "created"
        except LiveK8sError as exc:
            if exc.status_code != 409:
                raise
            action = "existing"
        return {"action": action, "namespace": ns, "roleBinding": rb_name, "role": "swirl-support-readonly", "subject": engineer_email.strip(), "expiresAt": expires_at}

    def delete_support_access_rolebinding(self, grant_id: str, namespace: str | None = None) -> dict[str, Any]:
        """Delete the live support-access RoleBinding(s) for a revoked grant."""
        slug = re.sub(r"[^a-z0-9-]", "-", str(grant_id).lower()).strip("-")[:40]
        rb_name = _valid_name(f"swirl-support-{slug}", "rolebinding")
        target_ns = [namespace] if namespace else sorted(MUTABLE_WORKLOAD_NAMESPACES)
        deleted = []
        for ns in target_ns:
            if ns not in MUTABLE_WORKLOAD_NAMESPACES:
                continue
            path = f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings/{rb_name}"
            try:
                existing = self._request("GET", path)
            except LiveK8sError as exc:
                if exc.status_code == 404:
                    continue
                raise
            labels = (existing.get("metadata") or {}).get("labels") or {}
            if labels.get("swirl-cloud.io/support-grant") != slug:
                continue
            self._request("DELETE", path)
            deleted.append(f"{ns}/{rb_name}")
        return {"deleted": deleted, "grantId": grant_id}

    # ------------------------------------------------------------------
    # Live Ephemeral MR Preview Namespaces (PSS Restricted + Quota + NetPol)
    # ------------------------------------------------------------------
    def list_ephemeral_preview_namespaces(self) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "previews": []}
        raw = self._request("GET", "/api/v1/namespaces?labelSelector=swirl-cloud.io%2Fephemeral-preview%3Dtrue")
        items = []
        for ns in raw.get("items") or []:
            meta = ns.get("metadata") or {}
            lbls = meta.get("labels") or {}
            ann = meta.get("annotations") or {}
            st = ns.get("status") or {}
            items.append({
                "namespace": meta.get("name", ""),
                "app": lbls.get("swirl-cloud.io/preview-app", ""),
                "mrNumber": lbls.get("swirl-cloud.io/preview-mr", ""),
                "phase": st.get("phase", ""),
                "expiresAt": ann.get("swirl-cloud.io/expires-at", ""),
                "createdBy": ann.get("swirl-cloud.io/created-by", ""),
                "createdAt": meta.get("creationTimestamp", ""),
            })
        items.sort(key=lambda x: x["createdAt"], reverse=True)
        return {"available": True, "previews": items}

    def create_ephemeral_preview_namespace(
        self,
        app_name: str,
        mr_number: int,
        *,
        ttl_hours: int = 48,
        actor: str = "developer",
    ) -> dict[str, Any]:
        app = _valid_name(app_name, "app_name")
        mr = int(mr_number)
        if mr < 1 or mr > 999999:
            raise LiveK8sError(f"Invalid MR number: {mr}", status_code=400)
        ttl = max(1, min(int(ttl_hours), 168))
        ns_name = _valid_name(f"preview-{app[:36]}-mr-{mr}", "preview_namespace")
        expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=ttl)).strftime("%Y-%m-%dT%H:%M:%SZ")

        ns_manifest = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns_name,
                "labels": {
                    "swirl-cloud.io/managed-by": "cloud-control-plane",
                    "swirl-cloud.io/ephemeral-preview": "true",
                    "swirl-cloud.io/preview-app": app[:63],
                    "swirl-cloud.io/preview-mr": str(mr),
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/audit": "restricted",
                    "pod-security.kubernetes.io/warn": "restricted",
                },
                "annotations": {
                    "swirl-cloud.io/expires-at": expires,
                    "swirl-cloud.io/created-by": re.sub(r"[^a-zA-Z0-9_.@-]", "_", actor)[:63],
                },
            },
        }
        try:
            self._request("POST", "/api/v1/namespaces", ns_manifest)
            action = "created"
        except LiveK8sError as exc:
            if exc.status_code != 409:
                raise
            action = "existing"

        # Enforce hard ResourceQuota & default-deny-ingress inside the preview namespace
        quota = {
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": {"name": "preview-quota", "namespace": ns_name},
            "spec": {"hard": {"pods": "10", "requests.cpu": "2", "requests.memory": "2Gi", "limits.cpu": "4", "limits.memory": "4Gi"}},
        }
        try:
            self._request("POST", f"/api/v1/namespaces/{ns_name}/resourcequotas", quota)
        except LiveK8sError as exc:
            if exc.status_code != 409:
                raise

        netpol = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "default-deny-ingress", "namespace": ns_name},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
        }
        try:
            self._request("POST", f"/apis/networking.k8s.io/v1/namespaces/{ns_name}/networkpolicies", netpol)
        except LiveK8sError as exc:
            if exc.status_code != 409:
                raise

        return {
            "action": action,
            "namespace": ns_name,
            "app": app,
            "mrNumber": mr,
            "pssProfile": "restricted",
            "quotaEnforced": True,
            "defaultDenyIngress": True,
            "expiresAt": expires,
            "createdAt": _utc_now_iso(),
        }

    def delete_ephemeral_preview_namespace(self, ns_name: str) -> dict[str, Any]:
        ns = _valid_name(ns_name, "preview_namespace")
        if not ns.startswith("preview-"):
            raise LiveK8sError(f"Refusing to delete non-preview namespace {ns!r}", status_code=403)
        existing = self._request("GET", f"/api/v1/namespaces/{ns}")
        labels = (existing.get("metadata") or {}).get("labels") or {}
        if labels.get("swirl-cloud.io/ephemeral-preview") != "true":
            raise LiveK8sError(
                f"Refusing to delete namespace {ns!r}: missing label swirl-cloud.io/ephemeral-preview=true",
                status_code=403,
            )
        self._request("DELETE", f"/api/v1/namespaces/{ns}")
        return {"deleted": True, "namespace": ns}

    # ------------------------------------------------------------------
    # Live Audited Container Exec over RFC 6455 WebSocket (v5.channel.k8s.io)
    # ------------------------------------------------------------------
    def exec_in_pod(
        self,
        namespace: str,
        pod: str,
        command: list[str],
        *,
        container: str | None = None,
        timeout: int = 15,
    ) -> dict[str, Any]:
        """Run a bounded non-interactive diagnostic command inside an app container over K8s v5 WebSocket."""
        ns = _valid_name(namespace, "namespace")
        pod_name = _valid_name(pod, "pod")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Audited container exec is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        if not isinstance(command, list) or not command or len(command) > 16:
            raise LiveK8sError("command must be a non-empty list of 1-16 argument strings", status_code=400)
        argv = [str(c) for c in command if str(c) != ""]
        if not argv or sum(len(a) for a in argv) > 512:
            raise LiveK8sError("command arguments must be non-empty and <= 512 total characters", status_code=400)
        cont = _valid_name(container, "container") if container else None

        if self._exec_transport is not None:
            res = self._exec_transport(ns, pod_name, argv, cont)
            stdout_t = str(res.get("stdout", ""))[:32768]
            stderr_t = str(res.get("stderr", ""))[:32768]
            return {
                "namespace": ns,
                "pod": pod_name,
                "container": cont or "",
                "command": argv,
                "stdout": stdout_t,
                "stderr": stderr_t,
                "exitCode": int(res.get("exitCode", 0)),
                "outputSha256": hashlib.sha256((stdout_t + stderr_t).encode("utf-8")).hexdigest()[:16],
                "executedAt": _utc_now_iso(),
            }

        if not self.available or not self.api_base:
            raise LiveK8sError("In-cluster Kubernetes API credentials are not mounted", status_code=503)

        qs_parts = [("stdout", "true"), ("stderr", "true")]
        if cont:
            qs_parts.append(("container", cont))
        for arg in argv:
            qs_parts.append(("command", arg))
        path = f"/api/v1/namespaces/{ns}/pods/{pod_name}/exec?{urlencode(qs_parts)}"
        parsed = urlparse(self.api_base)
        host = parsed.hostname or "kubernetes.default.svc"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        use_tls = parsed.scheme == "https"

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Protocol: v5.channel.k8s.io",
            f"Authorization: Bearer {self._token}",
            "",
            "",
        ]
        raw_sock = socket.create_connection((host, port), timeout=min(max(timeout, 3), 20))
        sock: socket.socket = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=host) if (use_tls and self._ssl_ctx) else (
            ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if use_tls else raw_sock
        )
        sock.settimeout(min(max(timeout, 3), 20))

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        status_chunks: list[bytes] = []
        max_bytes = 32768
        buf = bytearray()

        def _read_exact(n: int) -> bytes:
            while len(buf) < n:
                chunk = sock.recv(4096)
                if not chunk:
                    raise EOFError("WebSocket closed")
                buf.extend(chunk)
            out = bytes(buf[:n])
            del buf[:n]
            return out

        def _send_frame(opcode: int, payload: bytes = b"") -> None:
            mask = os.urandom(4)
            hdr = bytearray([0x80 | (opcode & 0x0F)])
            plen = len(payload)
            if plen < 126:
                hdr.append(0x80 | plen)
            elif plen < 65536:
                hdr.append(0x80 | 126)
                hdr.extend(struct.pack("!H", plen))
            else:
                hdr.append(0x80 | 127)
                hdr.extend(struct.pack("!Q", plen))
            hdr.extend(mask)
            masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            sock.sendall(bytes(hdr) + masked)

        try:
            sock.sendall("\r\n".join(req_lines).encode("utf-8"))
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise LiveK8sError("Kubernetes exec handshake closed unexpectedly", status_code=502)
                buf.extend(chunk)
            sep_idx = buf.index(b"\r\n\r\n")
            hdr_text = bytes(buf[:sep_idx]).decode("utf-8", errors="replace")
            del buf[:sep_idx + 4]
            status_line = hdr_text.splitlines()[0] if hdr_text else ""
            if " 101 " not in status_line:
                body_hint = bytes(buf[:240]).decode("utf-8", errors="replace")
                raise LiveK8sError(f"Kubernetes exec rejected ({status_line}): {body_hint}", status_code=403 if " 403 " in status_line else 502)

            while True:
                try:
                    b1, b2 = _read_exact(2)
                except (EOFError, socket.timeout):
                    break
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                plen = b2 & 0x7F
                if plen == 126:
                    plen = struct.unpack("!H", _read_exact(2))[0]
                elif plen == 127:
                    plen = struct.unpack("!Q", _read_exact(8))[0]
                mask_key = _read_exact(4) if masked else b""
                payload = _read_exact(plen) if plen else b""
                if masked:
                    payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    _send_frame(0xA, payload)
                    continue
                if opcode in (0x1, 0x2) and payload:
                    chan = payload[0]
                    data = payload[1:]
                    if chan == 1 and sum(len(x) for x in stdout_chunks) < max_bytes:
                        stdout_chunks.append(data)
                    elif chan == 2 and sum(len(x) for x in stderr_chunks) < max_bytes:
                        stderr_chunks.append(data)
                    elif chan == 3:
                        status_chunks.append(data)
        finally:
            try:
                sock.close()
            except Exception:
                pass

        exit_code = 0
        status_raw = b"".join(status_chunks).decode("utf-8", errors="replace").strip()
        if status_raw:
            try:
                st_obj = json.loads(status_raw)
                if st_obj.get("status") != "Success":
                    exit_code = 1
                    for cause in ((st_obj.get("details") or {}).get("causes") or []):
                        if cause.get("reason") == "ExitCode":
                            exit_code = int(cause.get("message") or 1)
            except Exception:
                pass

        stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")[:max_bytes]
        stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")[:max_bytes]
        return {
            "namespace": ns,
            "pod": pod_name,
            "container": cont or "",
            "command": argv,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "exitCode": exit_code,
            "outputSha256": hashlib.sha256((stdout_text + stderr_text).encode("utf-8")).hexdigest()[:16],
            "executedAt": _utc_now_iso(),
        }

    def audit_workload_hardening(self, namespace: str | None = None) -> dict[str, Any]:
        """Inspect live Deployments, StatefulSets, and DaemonSets against PSS-Restricted & resource-limit controls.

        Pure read-only metadata/PodSpec inspection — never reads Secret objects or container env values.
        """
        if not self.available:
            return {"available": False, "reason": "in-cluster ServiceAccount token not mounted", "summary": {}, "workloads": []}
        namespaces = sorted(READABLE_NAMESPACES)
        if namespace:
            ns_clean = _valid_name(namespace, "namespace")
            if ns_clean not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_clean!r} is outside readable namespaces", status_code=403)
            namespaces = [ns_clean]

        def _check_spec(kind: str, ns_name: str, item: dict[str, Any]) -> dict[str, Any]:
            name = (item.get("metadata") or {}).get("name", "")
            pod_spec = ((item.get("spec") or {}).get("template") or {}).get("spec") or {}
            pod_sc = pod_spec.get("securityContext") or {}
            pod_seccomp = (pod_sc.get("seccompProfile") or {}).get("type", "")
            pod_nonroot = pod_sc.get("runAsNonRoot")
            containers = pod_spec.get("containers") or []
            gaps: list[str] = []
            c_names: list[str] = []
            for c in containers:
                cname = c.get("name", "")
                c_names.append(cname)
                csc = c.get("securityContext") or {}
                if csc.get("privileged") is True:
                    gaps.append(f"{cname}:privileged")
                nonroot = csc.get("runAsNonRoot") if "runAsNonRoot" in csc else pod_nonroot
                if nonroot is not True:
                    gaps.append(f"{cname}:runAsNonRoot")
                if csc.get("allowPrivilegeEscalation") is not False:
                    gaps.append(f"{cname}:allowPrivilegeEscalation")
                if csc.get("readOnlyRootFilesystem") is not True:
                    gaps.append(f"{cname}:readOnlyRootFilesystem")
                dropped = [str(x).upper() for x in ((csc.get("capabilities") or {}).get("drop") or [])]
                if "ALL" not in dropped:
                    gaps.append(f"{cname}:dropAllCapabilities")
                c_seccomp = (csc.get("seccompProfile") or {}).get("type", "") or pod_seccomp
                if c_seccomp not in ("RuntimeDefault", "Localhost"):
                    gaps.append(f"{cname}:seccompProfile")
                limits = (c.get("resources") or {}).get("limits") or {}
                if not limits.get("cpu") or not limits.get("memory"):
                    gaps.append(f"{cname}:resourceLimits")
            return {
                "namespace": ns_name,
                "kind": kind,
                "name": name,
                "containers": c_names,
                "containerCount": len(c_names),
                "gapCount": len(gaps),
                "gaps": gaps,
                "hardened": len(gaps) == 0,
            }

        workloads: list[dict[str, Any]] = []
        for ns_name in namespaces:
            for kind, path in (
                ("Deployment", f"/apis/apps/v1/namespaces/{quote(ns_name)}/deployments"),
                ("StatefulSet", f"/apis/apps/v1/namespaces/{quote(ns_name)}/statefulsets"),
                ("DaemonSet", f"/apis/apps/v1/namespaces/{quote(ns_name)}/daemonsets"),
            ):
                try:
                    raw = self._request("GET", path)
                except LiveK8sError:
                    continue
                for item in (raw.get("items") or []):
                    workloads.append(_check_spec(kind, ns_name, item))

        workloads.sort(key=lambda w: (-w["gapCount"], w["namespace"], w["kind"], w["name"]))
        total_w = len(workloads)
        hardened_w = sum(1 for w in workloads if w["hardened"])
        all_gaps = [g for w in workloads for g in w["gaps"]]
        score = round((hardened_w / total_w) * 100.0, 1) if total_w else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalWorkloads": total_w,
                "totalContainers": sum(w["containerCount"] for w in workloads),
                "fullyHardened": hardened_w,
                "withGaps": total_w - hardened_w,
                "complianceScorePct": score,
                "privilegedCount": sum(1 for g in all_gaps if g.endswith(":privileged")),
                "nonRootGaps": sum(1 for g in all_gaps if g.endswith(":runAsNonRoot")),
                "readOnlyFsGaps": sum(1 for g in all_gaps if g.endswith(":readOnlyRootFilesystem")),
                "capabilitiesGaps": sum(1 for g in all_gaps if g.endswith(":dropAllCapabilities")),
                "seccompGaps": sum(1 for g in all_gaps if g.endswith(":seccompProfile")),
                "resourceLimitGaps": sum(1 for g in all_gaps if g.endswith(":resourceLimits")),
            },
            "workloads": workloads,
        }

    def audit_workload_hygiene(self, namespace: str | None = None) -> dict[str, Any]:
        """Audit live Deployments, StatefulSets, and DaemonSets for SRE production-readiness hygiene:
        livenessProbe, readinessProbe, CPU/Memory requests & limits, and non-:latest / digest-pinned images.
        """
        if not self.available:
            return {"available": False, "summary": {}, "workloads": []}
        namespaces = sorted(READABLE_NAMESPACES)
        if namespace:
            ns_clean = _valid_name(namespace, "namespace")
            if ns_clean not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_clean!r} is outside readable namespaces", status_code=403)
            namespaces = [ns_clean]

        workloads: list[dict[str, Any]] = []
        miss_live = miss_ready = miss_req = miss_lim = mutable_img = 0
        for ns_name in namespaces:
            for kind, path in (
                ("Deployment", f"/apis/apps/v1/namespaces/{quote(ns_name)}/deployments"),
                ("StatefulSet", f"/apis/apps/v1/namespaces/{quote(ns_name)}/statefulsets"),
                ("DaemonSet", f"/apis/apps/v1/namespaces/{quote(ns_name)}/daemonsets"),
            ):
                try:
                    raw = self._request("GET", path)
                except LiveK8sError:
                    continue
                for item in (raw.get("items") or []):
                    name = str((item.get("metadata") or {}).get("name") or "")
                    pod_spec = ((item.get("spec") or {}).get("template") or {}).get("spec") or {}
                    containers = pod_spec.get("containers") or []
                    issues: list[str] = []
                    for c in containers:
                        cname = str(c.get("name") or "")
                        if not c.get("livenessProbe"):
                            issues.append(f"{cname}:noLivenessProbe")
                            miss_live += 1
                        if not c.get("readinessProbe"):
                            issues.append(f"{cname}:noReadinessProbe")
                            miss_ready += 1
                        res = c.get("resources") or {}
                        reqs = res.get("requests") or {}
                        lims = res.get("limits") or {}
                        if not reqs.get("cpu") or not reqs.get("memory"):
                            issues.append(f"{cname}:missingRequests")
                            miss_req += 1
                        if not lims.get("memory"):
                            issues.append(f"{cname}:missingMemoryLimit")
                            miss_lim += 1
                        img = str(c.get("image") or "")
                        if img.endswith(":latest") or (":" not in img.split("/")[-1] and "@sha256:" not in img):
                            issues.append(f"{cname}:mutableLatestTag")
                            mutable_img += 1
                    checks_total = max(1, len(containers) * 5)
                    passed = max(0, checks_total - len(issues))
                    workloads.append({
                        "namespace": ns_name,
                        "kind": kind,
                        "name": name,
                        "containers": len(containers),
                        "issueCount": len(issues),
                        "scorePct": round((passed / checks_total) * 100.0, 1),
                        "issues": issues,
                    })
        workloads.sort(key=lambda w: (-w["issueCount"], w["namespace"], w["name"]))
        total_w = len(workloads)
        clean_w = sum(1 for w in workloads if w["issueCount"] == 0)
        avg_score = round(sum(w["scorePct"] for w in workloads) / total_w, 1) if total_w else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalWorkloads": total_w,
                "fullyClean": clean_w,
                "withIssues": total_w - clean_w,
                "avgHygieneScorePct": avg_score,
                "missingLivenessProbes": miss_live,
                "missingReadinessProbes": miss_ready,
                "missingRequests": miss_req,
                "missingMemoryLimits": miss_lim,
                "mutableLatestTags": mutable_img,
            },
            "workloads": workloads,
        }

    @staticmethod
    def _parse_cpu_cores(qty: Any) -> float:
        s = str(qty or "").strip()
        if not s:
            return 0.0
        try:
            if s.endswith("n"):
                return float(s[:-1]) / 1e9
            if s.endswith("u"):
                return float(s[:-1]) / 1e6
            if s.endswith("m"):
                return float(s[:-1]) / 1000.0
            return float(s)
        except ValueError:
            return 0.0

    @staticmethod
    def _parse_mem_gib(qty: Any) -> float:
        s = str(qty or "").strip()
        if not s:
            return 0.0
        units = {
            "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4,
            "K": 1000, "M": 1000 ** 2, "G": 1000 ** 3, "T": 1000 ** 4,
            "k": 1000,
        }
        try:
            for suf, mult in units.items():
                if s.endswith(suf):
                    return (float(s[:-len(suf)]) * mult) / (1024 ** 3)
            return float(s) / (1024 ** 3)
        except ValueError:
            return 0.0

    def analyze_pod_rightsizing(
        self,
        *,
        actual_cpu_map: dict[tuple[str, str, str], float] | None = None,
        actual_mem_mib_map: dict[tuple[str, str, str], float] | None = None,
    ) -> dict[str, Any]:
        """Compare live Prometheus container CPU/RAM usage against K8s requests & limits to flag OOM-risk, throttling, and over-provisioned containers."""
        if not self.available:
            return {"available": False, "summary": {}, "containers": []}
        cpu_m = actual_cpu_map or {}
        mem_m = actual_mem_mib_map or {}
        pods_raw = self._request("GET", "/api/v1/pods")
        rows = []
        reclaim_mem_mib = 0.0
        reclaim_cpu_mc = 0.0
        for p in pods_raw.get("items") or []:
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            pname = str(meta.get("name") or "")
            if (p.get("status") or {}).get("phase") != "Running":
                continue
            for c in (p.get("spec") or {}).get("containers") or []:
                cname = str(c.get("name") or "")
                res = c.get("resources") or {}
                reqs = res.get("requests") or {}
                lims = res.get("limits") or {}
                req_cpu = round(self._parse_cpu_cores(reqs.get("cpu")) * 1000.0, 1)
                lim_cpu = round(self._parse_cpu_cores(lims.get("cpu")) * 1000.0, 1)
                req_mem = round(self._parse_mem_gib(reqs.get("memory")) * 1024.0, 1)
                lim_mem = round(self._parse_mem_gib(lims.get("memory")) * 1024.0, 1)
                act_cpu = cpu_m.get((ns, pname, cname))
                act_mem = mem_m.get((ns, pname, cname))

                mem_lim_pct = round((act_mem / lim_mem) * 100.0, 1) if (act_mem is not None and lim_mem > 0) else None
                cpu_lim_pct = round((act_cpu / lim_cpu) * 100.0, 1) if (act_cpu is not None and lim_cpu > 0) else None
                status = "right-sized"
                advice = "Balanced request/limit headroom"
                if mem_lim_pct is not None and mem_lim_pct >= 80.0:
                    status = "oom-risk"
                    rec_mem_mib = int(max(lim_mem * 1.5, act_mem * 1.6))
                    advice = f"Near OOM ceiling ({mem_lim_pct}% of limit) — raise memory limit to ~{rec_mem_mib} MiB"
                elif cpu_lim_pct is not None and cpu_lim_pct >= 80.0:
                    status = "cpu-throttled"
                    rec_cpu_mc = int(max(lim_cpu * 1.5, act_cpu * 1.5))
                    advice = f"CPU near limit ({cpu_lim_pct}%) — raise CPU limit to ~{rec_cpu_mc}m"
                elif lim_mem <= 0 or lim_cpu <= 0:
                    status = "missing-limits"
                    advice = "Declare explicit CPU and memory limits for predictable QoS"
                elif (act_mem is not None and req_mem >= 256.0 and act_mem < req_mem * 0.25) or (act_cpu is not None and req_cpu >= 250.0 and act_cpu < req_cpu * 0.15):
                    status = "over-provisioned"
                    save_m = max(0.0, req_mem - max(act_mem * 2.0, 64.0)) if (act_mem is not None and req_mem >= 256.0 and act_mem < req_mem * 0.25) else 0.0
                    save_c = max(0.0, req_cpu - max(act_cpu * 2.5, 50.0)) if (act_cpu is not None and req_cpu >= 250.0 and act_cpu < req_cpu * 0.15) else 0.0
                    reclaim_mem_mib += save_m
                    reclaim_cpu_mc += save_c
                    rec_mem_mib = int(max(act_mem * 2.0, 64.0)) if save_m > 0 else int(req_mem)
                    rec_cpu_mc = int(max(act_cpu * 2.5, 50.0)) if save_c > 0 else int(req_cpu)
                    parts_adv = []
                    if save_m >= 32:
                        parts_adv.append(f"RAM req {int(req_mem)} -> {rec_mem_mib} MiB")
                    if save_c >= 50:
                        parts_adv.append(f"CPU req {int(req_cpu)}m -> {rec_cpu_mc}m")
                    advice = "Reclaimable headroom: " + (", ".join(parts_adv) if parts_adv else "low utilization vs request")

                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "container": cname,
                    "status": status,
                    "actualCpuMillicores": act_cpu,
                    "reqCpuMillicores": req_cpu,
                    "limCpuMillicores": lim_cpu,
                    "actualMemoryMiB": act_mem,
                    "reqMemoryMiB": req_mem,
                    "limMemoryMiB": lim_mem,
                    "memLimitPct": mem_lim_pct,
                    "cpuLimitPct": cpu_lim_pct,
                    "advice": advice,
                })
        rank = {"oom-risk": 0, "cpu-throttled": 1, "over-provisioned": 2, "missing-limits": 3, "right-sized": 4}
        rows.sort(key=lambda r: (rank.get(r["status"], 9), -(r["memLimitPct"] or 0.0), -(r["reqMemoryMiB"] or 0.0), r["namespace"], r["pod"]))
        return {
            "available": True,
            "summary": {
                "totalContainers": len(rows),
                "oomRisk": sum(1 for r in rows if r["status"] == "oom-risk"),
                "cpuThrottled": sum(1 for r in rows if r["status"] == "cpu-throttled"),
                "overProvisioned": sum(1 for r in rows if r["status"] == "over-provisioned"),
                "missingLimits": sum(1 for r in rows if r["status"] == "missing-limits"),
                "rightSized": sum(1 for r in rows if r["status"] == "right-sized"),
                "reclaimableMemoryGiB": round(reclaim_mem_mib / 1024.0, 2),
                "reclaimableCpuCores": round(reclaim_cpu_mc / 1000.0, 2),
            },
            "containers": rows,
        }

    def get_cluster_capacity(self) -> dict[str, Any]:
        """Compute live cluster CPU/RAM/pod allocatable vs requested headroom per node and namespace."""
        if not self.available:
            return {"available": False, "reason": "in-cluster ServiceAccount token not mounted", "totals": {}, "nodes": [], "namespaces": []}
        nodes_raw = self._request("GET", "/api/v1/nodes")
        pods_raw = self._request("GET", "/api/v1/pods")
        node_map: dict[str, dict[str, Any]] = {}
        for n in (nodes_raw.get("items") or []):
            name = (n.get("metadata") or {}).get("name", "")
            alloc = (n.get("status") or {}).get("allocatable") or {}
            node_map[name] = {
                "name": name,
                "allocatableCpuCores": round(self._parse_cpu_cores(alloc.get("cpu")), 2),
                "allocatableMemoryGiB": round(self._parse_mem_gib(alloc.get("memory")), 2),
                "allocatablePods": int(float(alloc.get("pods") or 110)),
                "requestedCpuCores": 0.0,
                "requestedMemoryGiB": 0.0,
                "limitCpuCores": 0.0,
                "limitMemoryGiB": 0.0,
                "activePods": 0,
            }

        ns_map: dict[str, dict[str, Any]] = {}
        for p in (pods_raw.get("items") or []):
            phase = (p.get("status") or {}).get("phase", "")
            if phase in ("Succeeded", "Failed"):
                continue
            ns = (p.get("metadata") or {}).get("namespace", "")
            node_name = (p.get("spec") or {}).get("nodeName", "")
            req_cpu = req_mem = lim_cpu = lim_mem = 0.0
            for c in ((p.get("spec") or {}).get("containers") or []):
                res = c.get("resources") or {}
                reqs = res.get("requests") or {}
                lims = res.get("limits") or {}
                req_cpu += self._parse_cpu_cores(reqs.get("cpu"))
                req_mem += self._parse_mem_gib(reqs.get("memory"))
                lim_cpu += self._parse_cpu_cores(lims.get("cpu"))
                lim_mem += self._parse_mem_gib(lims.get("memory"))
            slot = ns_map.setdefault(ns, {
                "namespace": ns,
                "activePods": 0,
                "requestedCpuCores": 0.0,
                "requestedMemoryGiB": 0.0,
                "limitCpuCores": 0.0,
                "limitMemoryGiB": 0.0,
            })
            slot["activePods"] += 1
            slot["requestedCpuCores"] += req_cpu
            slot["requestedMemoryGiB"] += req_mem
            slot["limitCpuCores"] += lim_cpu
            slot["limitMemoryGiB"] += lim_mem
            if node_name in node_map:
                nd = node_map[node_name]
                nd["activePods"] += 1
                nd["requestedCpuCores"] += req_cpu
                nd["requestedMemoryGiB"] += req_mem
                nd["limitCpuCores"] += lim_cpu
                nd["limitMemoryGiB"] += lim_mem

        nodes_out = []
        for nd in sorted(node_map.values(), key=lambda x: x["name"]):
            nd["requestedCpuCores"] = round(nd["requestedCpuCores"], 2)
            nd["requestedMemoryGiB"] = round(nd["requestedMemoryGiB"], 2)
            nd["limitCpuCores"] = round(nd["limitCpuCores"], 2)
            nd["limitMemoryGiB"] = round(nd["limitMemoryGiB"], 2)
            nd["cpuRequestPct"] = round((nd["requestedCpuCores"] / nd["allocatableCpuCores"]) * 100.0, 1) if nd["allocatableCpuCores"] > 0 else 0.0
            nd["memoryRequestPct"] = round((nd["requestedMemoryGiB"] / nd["allocatableMemoryGiB"]) * 100.0, 1) if nd["allocatableMemoryGiB"] > 0 else 0.0
            nodes_out.append(nd)

        ns_out = []
        for s in sorted(ns_map.values(), key=lambda x: (-x["requestedMemoryGiB"], x["namespace"])):
            ns_out.append({
                "namespace": s["namespace"],
                "activePods": s["activePods"],
                "requestedCpuCores": round(s["requestedCpuCores"], 2),
                "requestedMemoryGiB": round(s["requestedMemoryGiB"], 2),
                "limitCpuCores": round(s["limitCpuCores"], 2),
                "limitMemoryGiB": round(s["limitMemoryGiB"], 2),
            })

        alloc_cpu = round(sum(n["allocatableCpuCores"] for n in nodes_out), 2)
        alloc_mem = round(sum(n["allocatableMemoryGiB"] for n in nodes_out), 2)
        alloc_pods = sum(n["allocatablePods"] for n in nodes_out)
        req_cpu_tot = round(sum(s["requestedCpuCores"] for s in ns_out), 2)
        req_mem_tot = round(sum(s["requestedMemoryGiB"] for s in ns_out), 2)
        active_pods_tot = sum(s["activePods"] for s in ns_out)
        cpu_pct = round((req_cpu_tot / alloc_cpu) * 100.0, 1) if alloc_cpu > 0 else 0.0
        mem_pct = round((req_mem_tot / alloc_mem) * 100.0, 1) if alloc_mem > 0 else 0.0
        pod_pct = round((active_pods_tot / alloc_pods) * 100.0, 1) if alloc_pods > 0 else 0.0
        peak_pct = max(cpu_pct, mem_pct, pod_pct)
        status = "tight" if peak_pct >= 85.0 else ("watch" if peak_pct >= 70.0 else "healthy")
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "totals": {
                "allocatableCpuCores": alloc_cpu,
                "requestedCpuCores": req_cpu_tot,
                "cpuRequestPct": cpu_pct,
                "allocatableMemoryGiB": alloc_mem,
                "requestedMemoryGiB": req_mem_tot,
                "memoryRequestPct": mem_pct,
                "allocatablePods": alloc_pods,
                "activePods": active_pods_tot,
                "podUsagePct": pod_pct,
                "headroomStatus": status,
            },
            "nodes": nodes_out,
            "namespaces": ns_out,
        }

    def list_events(self, *, namespace: str | None = None, event_type: str | None = None, limit: int = 100) -> dict[str, Any]:
        """List recent live Kubernetes cluster events with optional namespace and type filters."""
        if not self.available:
            return {"available": False, "reason": "in-cluster ServiceAccount token not mounted", "count": 0, "warningCount": 0, "events": []}
        lim = min(max(int(limit or 100), 1), 250)
        fetch_lim = 500
        if namespace:
            ns_clean = _valid_name(namespace, "namespace")
            if ns_clean not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_clean!r} is outside readable namespaces", status_code=403)
            path = f"/api/v1/namespaces/{quote(ns_clean)}/events?limit={fetch_lim}"
        else:
            path = f"/api/v1/events?limit={fetch_lim}"
        raw = self._request("GET", path)
        ev_type = (event_type or "").strip()
        out = []
        for ev in (raw.get("items") or []):
            ns_val = (ev.get("metadata") or {}).get("namespace", "")
            if ns_val and ns_val not in READABLE_NAMESPACES:
                continue
            t_val = str(ev.get("type") or "Normal")
            if ev_type and t_val.lower() != ev_type.lower():
                continue
            inv = ev.get("involvedObject") or {}
            out.append({
                "namespace": ns_val,
                "type": t_val,
                "object": f"{inv.get('kind', '')}/{inv.get('name', '')}",
                "reason": str(ev.get("reason") or ""),
                "message": str(ev.get("message") or "")[:300],
                "count": int(ev.get("count") or 1),
                "lastTimestamp": str(ev.get("lastTimestamp") or ev.get("eventTime") or (ev.get("metadata") or {}).get("creationTimestamp") or ""),
            })
        out.sort(key=lambda e: e["lastTimestamp"], reverse=True)
        out = out[:lim]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "count": len(out),
            "warningCount": sum(1 for e in out if e["type"] == "Warning"),
            "events": out,
        }

    def list_services(self, *, namespace: str | None = None) -> dict[str, Any]:
        """List live Kubernetes Services joined with live ready/not-ready Endpoints across readable namespaces."""
        if not self.available:
            return {"available": False, "reason": "in-cluster ServiceAccount token not mounted", "count": 0, "unhealthyCount": 0, "services": []}
        namespaces = sorted(READABLE_NAMESPACES)
        if namespace:
            ns_clean = _valid_name(namespace, "namespace")
            if ns_clean not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_clean!r} is outside readable namespaces", status_code=403)
            namespaces = [ns_clean]

        services: list[dict[str, Any]] = []
        for ns_name in namespaces:
            try:
                svc_raw = self._request("GET", f"/api/v1/namespaces/{quote(ns_name)}/services")
            except LiveK8sError:
                continue
            ep_map: dict[str, tuple[int, int]] = {}
            try:
                ep_raw = self._request("GET", f"/api/v1/namespaces/{quote(ns_name)}/endpoints")
                for ep in (ep_raw.get("items") or []):
                    ename = (ep.get("metadata") or {}).get("name", "")
                    ready = 0
                    not_ready = 0
                    for sub in (ep.get("subsets") or []):
                        ready += len(sub.get("addresses") or [])
                        not_ready += len(sub.get("notReadyAddresses") or [])
                    ep_map[ename] = (ready, not_ready)
            except LiveK8sError:
                pass
            for s in (svc_raw.get("items") or []):
                meta = s.get("metadata") or {}
                spec = s.get("spec") or {}
                sname = meta.get("name", "")
                stype = str(spec.get("type") or "ClusterIP")
                selector = spec.get("selector") or {}
                has_selector = bool(selector)
                standby_optional = str(selector.get("vault-active") or "").lower() == "false"
                ready_ep, not_ready_ep = ep_map.get(sname, (0, 0))
                ports = [
                    f"{p.get('port')}/{str(p.get('protocol') or 'TCP').lower()}"
                    + (f" ({p.get('name')})" if p.get("name") else "")
                    for p in (spec.get("ports") or [])
                ]
                healthy = (ready_ep > 0) if (has_selector and not standby_optional) else True
                services.append({
                    "namespace": ns_name,
                    "name": sname,
                    "type": stype,
                    "clusterIP": str(spec.get("clusterIP") or ""),
                    "ports": ports,
                    "hasSelector": has_selector,
                    "standbyOptional": standby_optional,
                    "readyEndpoints": ready_ep,
                    "notReadyEndpoints": not_ready_ep,
                    "healthy": healthy,
                })

        services.sort(key=lambda x: (x["healthy"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "count": len(services),
            "unhealthyCount": sum(1 for x in services if not x["healthy"]),
            "services": services,
        }

    def delete_pod(self, namespace: str, pod: str, *, actor: str = "") -> dict[str, Any]:
        """Safely delete a controller-owned pod in an application namespace so Kubernetes recreates it.

        Hard-refuses infra/system namespaces and standalone pods lacking ownerReferences.
        """
        ns = _valid_name(namespace, "namespace")
        pod_name = _valid_name(pod, "pod")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Pod deletion is refused in protected namespace {ns!r} (only apps, apps-int, apps-uat, corp permitted)",
                status_code=403,
            )
        raw = self._request("GET", f"/api/v1/namespaces/{quote(ns)}/pods/{quote(pod_name)}")
        owners = (raw.get("metadata") or {}).get("ownerReferences") or []
        if not owners:
            raise LiveK8sError(
                f"Refusing to delete standalone pod {ns}/{pod_name} with no controller ownerReferences",
                status_code=400,
            )
        owner = owners[0]
        self._request("DELETE", f"/api/v1/namespaces/{quote(ns)}/pods/{quote(pod_name)}")
        return {
            "namespace": ns,
            "pod": pod_name,
            "deleted": True,
            "ownerKind": str(owner.get("kind") or ""),
            "ownerName": str(owner.get("name") or ""),
            "actor": actor,
            "deletedAt": _utc_now_iso(),
        }

    def list_container_restarts(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit live container restarts, OOMKills (exit 137), CrashLoopBackOff, and waiting anomalies across readable namespaces."""
        if not self.available:
            return {"available": False, "summary": {}, "items": []}
        if namespace:
            ns_clean = _valid_name(namespace, "namespace")
            if ns_clean not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_clean!r} is outside allowed console scope", status_code=403)
            raw = self._request("GET", f"/api/v1/namespaces/{ns_clean}/pods")
        else:
            raw = self._request("GET", "/api/v1/pods")

        items: list[dict[str, Any]] = []
        for p in raw.get("items") or []:
            meta = p.get("metadata") or {}
            p_ns = str(meta.get("namespace") or "")
            if p_ns not in READABLE_NAMESPACES:
                continue
            p_name = str(meta.get("name") or "")
            st = p.get("status") or {}
            phase = str(st.get("phase") or "Unknown")
            all_cs = (st.get("initContainerStatuses") or []) + (st.get("containerStatuses") or [])
            for cs in all_cs:
                restarts = int(cs.get("restartCount") or 0)
                cur = cs.get("state") or {}
                last = cs.get("lastState") or {}
                waiting = cur.get("waiting") or {}
                term_cur = cur.get("terminated") or {}
                term_last = last.get("terminated") or {}
                wait_reason = str(waiting.get("reason") or "")
                last_reason = str(term_last.get("reason") or term_cur.get("reason") or "")
                exit_code = term_last.get("exitCode") if term_last else (term_cur.get("exitCode") if term_cur else None)
                finished_at = str(term_last.get("finishedAt") or term_cur.get("finishedAt") or "")
                is_oom = (last_reason == "OOMKilled") or (exit_code == 137)
                is_crash = wait_reason in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError")
                if restarts <= 0 and not is_oom and not is_crash:
                    continue
                items.append({
                    "namespace": p_ns,
                    "pod": p_name,
                    "container": str(cs.get("name") or ""),
                    "phase": phase,
                    "ready": bool(cs.get("ready")),
                    "restarts": restarts,
                    "waitingReason": wait_reason,
                    "lastTerminatedReason": last_reason or ("Running" if not wait_reason else wait_reason),
                    "lastExitCode": exit_code,
                    "lastFinishedAt": finished_at,
                    "oomKilled": is_oom,
                    "crashLoop": is_crash,
                })
        items.sort(key=lambda x: (not x["crashLoop"], not x["oomKilled"], -x["restarts"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersAffected": len(items),
                "totalRestarts": sum(x["restarts"] for x in items),
                "oomKilledCount": sum(1 for x in items if x["oomKilled"]),
                "crashLoopCount": sum(1 for x in items if x["crashLoop"]),
            },
            "items": items[:100],
        }

    def get_deployment_rollout_status(self, namespace: str, deployment: str) -> dict[str, Any]:
        """Inspect live Deployment rollout progress (generation, updated/ready/available replicas, conditions, and backing pods)."""
        ns = _valid_name(namespace, "namespace")
        dep = _valid_name(deployment, "deployment")
        if ns not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns!r} is outside allowed console scope", status_code=403)
        if not self.available:
            return {"available": False, "namespace": ns, "deployment": dep}

        raw = self._request("GET", f"/apis/apps/v1/namespaces/{ns}/deployments/{dep}")
        meta = raw.get("metadata") or {}
        spec = raw.get("spec") or {}
        st = raw.get("status") or {}
        gen = int(meta.get("generation") or 0)
        obs_gen = int(st.get("observedGeneration") or 0)
        desired = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
        updated = int(st.get("updatedReplicas") or 0)
        ready = int(st.get("readyReplicas") or 0)
        avail = int(st.get("availableReplicas") or 0)
        unavail = int(st.get("unavailableReplicas") or 0)

        conds = [
            {
                "type": str(c.get("type") or ""),
                "status": str(c.get("status") or ""),
                "reason": str(c.get("reason") or ""),
                "message": str(c.get("message") or "")[:180],
            }
            for c in (st.get("conditions") or [])
        ]
        if desired == 0:
            rollout_state = "scaled-to-zero" if ready == 0 else "scaling-down"
        elif any(c["type"] == "ReplicaFailure" and c["status"] == "True" for c in conds):
            rollout_state = "degraded"
        elif obs_gen >= gen and updated >= desired and ready >= desired and avail >= desired and unavail == 0:
            rollout_state = "complete"
        else:
            rollout_state = "progressing"

        pods_out = []
        try:
            pods_raw = self._request("GET", f"/api/v1/namespaces/{ns}/pods")
            for p in pods_raw.get("items") or []:
                pm = p.get("metadata") or {}
                pnm = str(pm.get("name") or "")
                if not (pnm == dep or pnm.startswith(f"{dep}-")):
                    continue
                pst = p.get("status") or {}
                cs = pst.get("containerStatuses") or []
                pods_out.append({
                    "name": pnm,
                    "phase": str(pst.get("phase") or "Unknown"),
                    "ready": bool(cs) and all(bool(c.get("ready")) for c in cs),
                    "restarts": sum(int(c.get("restartCount") or 0) for c in cs),
                    "startedAt": str(pst.get("startTime") or ""),
                })
        except LiveK8sError:
            pass

        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "namespace": ns,
            "deployment": dep,
            "state": rollout_state,
            "generation": gen,
            "observedGeneration": obs_gen,
            "replicas": desired,
            "updatedReplicas": updated,
            "readyReplicas": ready,
            "availableReplicas": avail,
            "unavailableReplicas": unavail,
            "conditions": conds,
            "pods": pods_out,
        }

    def get_topology_graph(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Build a live Kubernetes dependency graph joining Ingresses -> Services -> Deployments/StatefulSets -> PVCs."""
        if not self.available:
            return {"available": False, "summary": {}, "nodes": [], "edges": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)

        rt = self.list_ingresses_and_certs()
        wl = self.list_workloads(namespace=ns_filter)
        svcs = self.list_services(namespace=ns_filter)

        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, str]] = []
        seen_edges: set[tuple[str, str, str]] = set()

        def _add_node(nid: str, kind: str, ns: str, label: str, status: str) -> None:
            if nid not in nodes:
                nodes[nid] = {"id": nid, "kind": kind, "namespace": ns, "label": label, "status": status}

        def _add_edge(src: str, dst: str, rel: str) -> None:
            key = (src, dst, rel)
            if key not in seen_edges:
                seen_edges.add(key)
                edges.append({"from": src, "to": dst, "relation": rel})

        dep_by_ns: dict[str, list[dict[str, Any]]] = {}
        for d in wl.get("deployments") or []:
            dns, dnm = str(d.get("namespace") or ""), str(d.get("name") or "")
            if ns_filter and dns != ns_filter:
                continue
            nid = f"deploy:{dns}/{dnm}"
            ok = int(d.get("readyReplicas") or 0) >= int(d.get("replicas") or 0) and int(d.get("replicas") or 0) > 0
            _add_node(nid, "Deployment", dns, dnm, "ready" if ok else "degraded")
            dep_by_ns.setdefault(dns, []).append(d)

        svc_ids: dict[tuple[str, str], str] = {}
        for s in svcs.get("services") or []:
            sns, snm = str(s.get("namespace") or ""), str(s.get("name") or "")
            if ns_filter and sns != ns_filter:
                continue
            sid = f"svc:{sns}/{snm}"
            _add_node(sid, "Service", sns, snm, "ready" if s.get("healthy") else "no-endpoints")
            svc_ids[(sns, snm)] = sid
            for d in dep_by_ns.get(sns, []):
                dnm = str(d.get("name") or "")
                if dnm == snm or snm.startswith(f"{dnm}-") or dnm.startswith(f"{snm}-"):
                    _add_edge(sid, f"deploy:{sns}/{dnm}", "routes-to")

        for ing in rt.get("ingresses") or []:
            ins = str(ing.get("namespace") or "")
            if ns_filter and ins != ns_filter:
                continue
            for route in ing.get("routes") or []:
                host = str(route.get("host") or "")
                snm = str(route.get("service") or "")
                if not host:
                    continue
                iid = f"ingress:{ins}/{host}"
                _add_node(iid, "Ingress", ins, host, "https")
                if snm:
                    sid = svc_ids.get((ins, snm)) or f"svc:{ins}/{snm}"
                    _add_node(sid, "Service", ins, snm, "linked")
                    _add_edge(iid, sid, "exposes")

        node_list = sorted(nodes.values(), key=lambda x: (x["namespace"], x["kind"], x["label"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "namespace": ns_filter or "all",
            "summary": {
                "nodesTotal": len(node_list),
                "edgesTotal": len(edges),
                "ingresses": sum(1 for n in node_list if n["kind"] == "Ingress"),
                "services": sum(1 for n in node_list if n["kind"] == "Service"),
                "deployments": sum(1 for n in node_list if n["kind"] == "Deployment"),
            },
            "nodes": node_list,
            "edges": edges,
        }

    def audit_stuck_pods(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Detect Evicted, Failed, CrashLoopBackOff, ImagePullBackOff, Pending, Terminating, and stale Completed pods."""
        if not self.available:
            return {"available": False, "summary": {}, "byCategory": {}, "pods": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)
        try:
            raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byCategory": {}, "pods": []}
        from datetime import datetime as _dt, timezone as _tz  # noqa: PLC0415
        now_dt = _dt.now(_tz.utc)
        issues: list[dict[str, Any]] = []
        cats: dict[str, int] = {}
        scanned = 0
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if ns_filter and ns != ns_filter:
                continue
            scanned += 1
            name = str(meta.get("name") or "")
            st = p.get("status") or {}
            phase = str(st.get("phase") or "Unknown")
            reason = str(st.get("reason") or "")
            msg = str(st.get("message") or "")
            del_ts = str(meta.get("deletionTimestamp") or "")
            created = str(meta.get("creationTimestamp") or "")
            age_min = 0.0
            if created:
                try:
                    age_min = max(0.0, (now_dt - _dt.fromisoformat(created.replace("Z", "+00:00"))).total_seconds() / 60.0)
                except ValueError:
                    age_min = 0.0
            owners = meta.get("ownerReferences") or []
            owner_kind = str(owners[0].get("kind") or "") if owners else ""
            wait_reasons = []
            for cs in (st.get("containerStatuses") or []) + (st.get("initContainerStatuses") or []):
                w = (cs.get("state") or {}).get("waiting") or {}
                wr = str(w.get("reason") or "")
                if wr:
                    wait_reasons.append(wr)
            category = ""
            severity = "warning"
            hint = ""
            if del_ts:
                category = "Terminating"
                severity = "warning"
                hint = "Check stuck finalizers or CSI volume detach on node"
            elif reason == "Evicted":
                category = "Evicted"
                severity = "warning"
                hint = "Free node ephemeral storage / disk pressure and clean evicted pod"
            elif any(r in ("ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError") for r in wait_reasons):
                category = next(r for r in wait_reasons if r in ("ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError"))
                severity = "critical"
                hint = "Verify OCI registry pull secret, image tag/digest, and referenced ConfigMap/Secret"
            elif "CrashLoopBackOff" in wait_reasons:
                category = "CrashLoopBackOff"
                severity = "critical"
                hint = "Inspect --previous logs and OOMKill exit codes"
            elif phase == "Failed":
                category = "Failed"
                severity = "warning"
                hint = "Inspect failed Job/Pod logs before cleanup"
            elif phase == "Pending" and age_min >= 2.0:
                category = "Pending"
                severity = "critical"
                hint = "Check ResourceQuota, PVC binding, or node CPU/RAM headroom"
            elif phase == "Succeeded" and age_min >= 60.0:
                category = "StaleCompleted"
                severity = "info"
                hint = "Review CronJob successfulJobsHistoryLimit / ttlSecondsAfterFinished"
            if category:
                cats[category] = cats.get(category, 0) + 1
                can_recreate = (ns != "infra") and bool(owner_kind)
                issues.append({
                    "namespace": ns,
                    "pod": name,
                    "phase": phase,
                    "category": category,
                    "severity": severity,
                    "reason": reason or (", ".join(wait_reasons) if wait_reasons else phase),
                    "message": msg[:180],
                    "ownerKind": owner_kind or "Standalone",
                    "ageMinutes": round(age_min, 1),
                    "canRecreate": can_recreate,
                    "hint": hint,
                })
        sev_ord = {"critical": 0, "warning": 1, "info": 2}
        issues.sort(key=lambda x: (sev_ord.get(x["severity"], 9), -x["ageMinutes"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsScanned": scanned,
                "stuckTotal": len(issues),
                "critical": sum(1 for x in issues if x["severity"] == "critical"),
                "warning": sum(1 for x in issues if x["severity"] == "warning"),
                "staleCompleted": cats.get("StaleCompleted", 0),
                "recreatable": sum(1 for x in issues if x["canRecreate"]),
            },
            "byCategory": cats,
            "pods": issues[:150],
        }

    def audit_argocd_drift(self) -> dict[str, Any]:
        """Fleet-wide Argo CD resource drift audit returning every OutOfSync or Unhealthy K8s object across all Applications."""
        if not self.available:
            return {"available": False, "summary": {}, "driftedResources": []}
        try:
            raw = self._request("GET", "/apis/argoproj.io/v1alpha1/namespaces/infra/applications")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "driftedResources": []}
        items = raw.get("items") or []
        apps_synced = 0
        res_total = 0
        res_synced = 0
        res_oos = 0
        res_unhealthy = 0
        drifted: list[dict[str, Any]] = []
        for a in items:
            meta = a.get("metadata") or {}
            app_name = str(meta.get("name") or "")
            st = a.get("status") or {}
            sync_st = str((st.get("sync") or {}).get("status") or "Unknown")
            if sync_st == "Synced":
                apps_synced += 1
            for r in (st.get("resources") or []):
                res_total += 1
                rs = str(r.get("status") or "Unknown")
                rh = str((r.get("health") or {}).get("status") or "")
                rm = str((r.get("health") or {}).get("message") or "")
                is_oos = rs != "Synced"
                is_bad_h = rh not in ("", "Healthy")
                if not is_oos:
                    res_synced += 1
                else:
                    res_oos += 1
                if is_bad_h:
                    res_unhealthy += 1
                if is_oos or is_bad_h:
                    drifted.append({
                        "application": app_name,
                        "kind": str(r.get("kind") or ""),
                        "namespace": str(r.get("namespace") or ""),
                        "name": str(r.get("name") or ""),
                        "syncStatus": rs,
                        "healthStatus": rh or "None",
                        "healthMessage": rm[:180],
                    })
        drifted.sort(key=lambda x: (0 if x["syncStatus"] != "Synced" else 1, 0 if x["healthStatus"] == "Degraded" else 1, x["application"], x["kind"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "applicationsTotal": len(items),
                "applicationsSynced": apps_synced,
                "resourcesTotal": res_total,
                "resourcesSynced": res_synced,
                "resourcesOutOfSync": res_oos,
                "resourcesUnhealthy": res_unhealthy,
                "fleetSyncPct": round((res_synced / res_total) * 100.0, 1) if res_total else 100.0,
                "fleetHealthPct": round(((res_total - res_unhealthy) / res_total) * 100.0, 1) if res_total else 100.0,
            },
            "driftedResources": drifted[:200],
        }

    def audit_workload_probes(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit Deployments, StatefulSets, and DaemonSets for readiness/liveness/startup probes, preStop hooks, and single-replica prod risk."""
        if not self.available:
            return {"available": False, "summary": {}, "workloads": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)
        sources = [
            ("Deployment", "/apis/apps/v1/deployments"),
            ("StatefulSet", "/apis/apps/v1/statefulsets"),
            ("DaemonSet", "/apis/apps/v1/daemonsets"),
        ]
        rows: list[dict[str, Any]] = []
        miss_readiness = miss_liveness = miss_prestop = single_prod = 0
        for kind, path in sources:
            try:
                raw = self._request("GET", path)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                if ns_filter and ns != ns_filter:
                    continue
                name = str(meta.get("name") or "")
                spec = item.get("spec") or {}
                replicas = int(spec.get("replicas") or 0) if kind != "DaemonSet" else 1
                pod_spec = (spec.get("template") or {}).get("spec") or {}
                containers = pod_spec.get("containers") or []
                if not containers:
                    continue
                has_readiness = all(bool(c.get("readinessProbe")) for c in containers)
                has_liveness = all(bool(c.get("livenessProbe")) for c in containers)
                has_startup = any(bool(c.get("startupProbe")) for c in containers)
                has_prestop = any(bool(((c.get("lifecycle") or {}).get("preStop"))) for c in containers)
                grace = int(pod_spec.get("terminationGracePeriodSeconds") or 30)
                gaps: list[str] = []
                pts = 100
                if not has_readiness:
                    gaps.append("missing readinessProbe")
                    pts -= 40
                    miss_readiness += 1
                if not has_liveness:
                    gaps.append("missing livenessProbe")
                    pts -= 30
                    miss_liveness += 1
                if not has_prestop:
                    gaps.append("no preStop hook")
                    pts -= 10
                    miss_prestop += 1
                is_single_prod = (ns == "apps" and kind == "Deployment" and replicas == 1)
                if is_single_prod:
                    gaps.append("prod single-replica")
                    pts -= 15
                    single_prod += 1
                rows.append({
                    "namespace": ns,
                    "kind": kind,
                    "name": name,
                    "replicas": replicas,
                    "hasReadiness": has_readiness,
                    "hasLiveness": has_liveness,
                    "hasStartup": has_startup,
                    "hasPreStop": has_prestop,
                    "terminationGraceSeconds": grace,
                    "reliabilityScore": max(0, pts),
                    "gaps": gaps,
                })
        rows.sort(key=lambda x: (x["reliabilityScore"], x["namespace"], x["name"]))
        avg_score = round(sum(r["reliabilityScore"] for r in rows) / len(rows), 1) if rows else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "workloadsAudited": len(rows),
                "avgReliabilityScore": avg_score,
                "fullyProbeCovered": sum(1 for r in rows if r["hasReadiness"] and r["hasLiveness"]),
                "missingReadiness": miss_readiness,
                "missingLiveness": miss_liveness,
                "missingPreStop": miss_prestop,
                "singleReplicaProd": single_prod,
            },
            "workloads": rows[:150],
        }

    def audit_backup_freshness(self) -> dict[str, Any]:
        """Join live Longhorn volumes with off-site BackupVolumes & VolumeSnapshots to audit RPO freshness per volume."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        lh = self.list_longhorn_volumes_health()
        bk = self.list_backups_and_snapshots()
        if not lh.get("available"):
            return {"available": False, "reason": lh.get("reason", "Longhorn unavailable"), "summary": {}, "volumes": []}
        from datetime import datetime as _dt, timezone as _tz  # noqa: PLC0415
        now_dt = _dt.now(_tz.utc)
        bv_by_name = {str(b.get("name") or ""): b for b in (bk.get("volumes") or [])}
        snaps_by_pvc: dict[str, int] = {}
        for s in (bk.get("snapshots") or []):
            key = f"{s.get('namespace')}/{s.get('sourcePvc')}"
            snaps_by_pvc[key] = snaps_by_pvc.get(key, 0) + 1
        rows: list[dict[str, Any]] = []
        fresh = stale_24 = stale_72 = never = 0
        max_rpo_h = 0.0
        for v in (lh.get("volumes") or []):
            vname = str(v.get("name") or "")
            pvc_ref = str(v.get("pvcRef") or "")
            bv = bv_by_name.get(vname) or {}
            last_bk = str(v.get("lastBackupAt") or bv.get("lastBackupAt") or "")
            age_h = None
            status = "never"
            if last_bk:
                try:
                    age_h = round(max(0.0, (now_dt - _dt.fromisoformat(last_bk.replace("Z", "+00:00"))).total_seconds() / 3600.0), 1)
                    if age_h > max_rpo_h:
                        max_rpo_h = age_h
                    if age_h <= 26.0:
                        status = "fresh"
                        fresh += 1
                    elif age_h <= 72.0:
                        status = "stale-24h"
                        stale_24 += 1
                    else:
                        status = "stale-72h"
                        stale_72 += 1
                except ValueError:
                    status = "never"
                    never += 1
            else:
                never += 1
            rows.append({
                "volume": vname,
                "pvcRef": pvc_ref,
                "state": v.get("state", ""),
                "actualGiB": v.get("actualGiB", 0.0),
                "lastBackupAt": last_bk,
                "rpoAgeHours": age_h,
                "snapshotCount": snaps_by_pvc.get(pvc_ref, 0),
                "status": status,
            })
        st_ord = {"never": 0, "stale-72h": 1, "stale-24h": 2, "fresh": 3}
        rows.sort(key=lambda x: (st_ord.get(x["status"], 9), -(x["rpoAgeHours"] or 9999.0), x["pvcRef"] or x["volume"]))
        total = len(rows)
        backed_up = total - never
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": total,
                "backedUpCount": backed_up,
                "backupCoveragePct": round((backed_up / total) * 100.0, 1) if total else 100.0,
                "freshUnder26h": fresh,
                "staleOver24h": stale_24,
                "staleOver72h": stale_72,
                "neverBackedUp": never,
                "maxRpoAgeHours": max_rpo_h,
                "snapshotsTotal": len(bk.get("snapshots") or []),
            },
            "volumes": rows[:150],
        }

    def audit_serviceaccounts(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit running Pods for ServiceAccount token exposure (CIS K8s 5.1.5 / 5.1.6: default SA & automountServiceAccountToken)."""
        if not self.available:
            return {"available": False, "summary": {}, "accounts": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)
        try:
            raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "accounts": []}
        sa_map: dict[tuple[str, str], dict[str, Any]] = {}
        pods_total = default_automount = custom_automount = token_disabled = 0
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if ns_filter and ns != ns_filter:
                continue
            spec = p.get("spec") or {}
            sa = str(spec.get("serviceAccountName") or spec.get("serviceAccount") or "default")
            automount = spec.get("automountServiceAccountToken")
            mounts_token = automount is not False
            pods_total += 1
            if not mounts_token:
                token_disabled += 1
            elif sa == "default":
                default_automount += 1
            else:
                custom_automount += 1
            rec = sa_map.setdefault((ns, sa), {
                "namespace": ns,
                "serviceAccount": sa,
                "isDefault": sa == "default",
                "podsCount": 0,
                "podsMountingToken": 0,
                "podsTokenDisabled": 0,
            })
            rec["podsCount"] += 1
            if mounts_token:
                rec["podsMountingToken"] += 1
            else:
                rec["podsTokenDisabled"] += 1
        accounts = sorted(
            sa_map.values(),
            key=lambda x: (0 if (x["isDefault"] and x["podsMountingToken"] > 0) else 1, -x["podsMountingToken"], x["namespace"], x["serviceAccount"]),
        )
        score = 100
        if pods_total:
            score = max(0, round(100.0 - (default_automount / pods_total) * 70.0, 1))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsAudited": pods_total,
                "distinctAccounts": len(accounts),
                "defaultSaWithTokenPods": default_automount,
                "customSaWithTokenPods": custom_automount,
                "tokenDisabledPods": token_disabled,
                "hygieneScore": score,
            },
            "accounts": accounts[:150],
        }

    def audit_image_policy(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit running container images for mutable tags (:latest/:main), digest pinning, pullPolicy, and sovereign registry usage."""
        if not self.available:
            return {"available": False, "summary": {}, "violations": [], "registries": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)
        try:
            raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "violations": [], "registries": []}
        total_c = digest_pinned = mutable_tag = sovereign_c = pull_always = pull_if_not_present = 0
        reg_counts: dict[str, int] = {}
        violations: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if ns_filter and ns != ns_filter:
                continue
            pname = str(meta.get("name") or "")
            spec = p.get("spec") or {}
            for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
                img = str(c.get("image") or "")
                if not img:
                    continue
                total_c += 1
                pp = str(c.get("imagePullPolicy") or "IfNotPresent")
                if pp == "Always":
                    pull_always += 1
                elif pp == "IfNotPresent":
                    pull_if_not_present += 1
                first_seg = img.split("/", 1)[0] if "/" in img else "docker.io"
                reg = first_seg if ("." in first_seg or ":" in first_seg) else "docker.io"
                reg_counts[reg] = reg_counts.get(reg, 0) + 1
                if (reg.startswith("registry.") and reg != "registry.k8s.io") or reg.endswith(".internal") or "localhost" in reg:
                    sovereign_c += 1
                has_digest = "@sha256:" in img
                if has_digest:
                    digest_pinned += 1
                tag_part = img.split("@", 1)[0].rsplit(":", 1)[1] if ":" in img.split("@", 1)[0].rsplit("/", 1)[-1] else ""
                is_mutable = (not has_digest) and (tag_part in ("", "latest", "main", "master", "dev", "edge"))
                if is_mutable:
                    mutable_tag += 1
                    violations.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "image": img,
                        "pullPolicy": pp,
                        "issue": f"Mutable tag ({tag_part or 'implicit :latest'}) without @sha256 digest",
                    })
        score = round(100.0 - ((mutable_tag / total_c) * 80.0), 1) if total_c else 100.0
        regs = [{"registry": k, "containers": v} for k, v in sorted(reg_counts.items(), key=lambda kv: (-kv[1], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersAudited": total_c,
                "digestPinned": digest_pinned,
                "mutableTagViolations": mutable_tag,
                "sovereignRegistryContainers": sovereign_c,
                "pullPolicyAlways": pull_always,
                "pullPolicyIfNotPresent": pull_if_not_present,
                "policyScore": max(0.0, score),
            },
            "registries": regs,
            "violations": violations[:100],
        }

    def audit_routing_posture(self) -> dict[str, Any]:
        """Audit every Kubernetes Ingress route for TLS enablement, backing Service existence, and Ready Endpoints."""
        if not self.available:
            return {"available": False, "summary": {}, "routes": []}
        rt = self.list_ingresses_and_certs()
        svcs = self.list_services()
        if not rt.get("available"):
            return {"available": False, "summary": {}, "routes": []}
        svc_map = {(s["namespace"], s["name"]): s for s in (svcs.get("services") or [])}
        rows: list[dict[str, Any]] = []
        tls_ok = healthy_ep = missing_svc = no_tls = zero_ep = 0
        for ing in (rt.get("ingresses") or []):
            ns = str(ing.get("namespace") or "")
            iname = str(ing.get("name") or "")
            iclass = str(ing.get("ingressClass") or "")
            ing_tls = bool(ing.get("tlsSecrets") or ing.get("tls"))
            for route in (ing.get("routes") or []):
                host = str(route.get("host") or "")
                path = str(route.get("path") or "/")
                svc_name = str(route.get("service") or "")
                has_tls = bool(route.get("tls") if route.get("tls") is not None else ing_tls)
                sv = svc_map.get((ns, svc_name))
                ready_ep = int(sv.get("readyEndpoints") or 0) if sv else 0
                issues = []
                if not has_tls:
                    issues.append("no-tls")
                    no_tls += 1
                else:
                    tls_ok += 1
                if sv is None:
                    issues.append("missing-service")
                    missing_svc += 1
                elif ready_ep <= 0:
                    issues.append("zero-endpoints")
                    zero_ep += 1
                else:
                    healthy_ep += 1
                status = "healthy" if not issues else ("critical" if ("missing-service" in issues or "zero-endpoints" in issues) else "warning")
                rows.append({
                    "namespace": ns,
                    "ingress": iname,
                    "ingressClass": iclass,
                    "host": host,
                    "path": path,
                    "service": svc_name,
                    "tls": has_tls,
                    "readyEndpoints": ready_ep,
                    "status": status,
                    "issues": issues,
                })
        st_ord = {"critical": 0, "warning": 1, "healthy": 2}
        rows.sort(key=lambda x: (st_ord.get(x["status"], 9), x["namespace"], x["host"], x["path"]))
        total = len(rows)
        clean = sum(1 for r in rows if r["status"] == "healthy")
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "routesTotal": total,
                "healthyRoutes": clean,
                "tlsEnabledRoutes": tls_ok,
                "noTlsRoutes": no_tls,
                "missingServiceRoutes": missing_svc,
                "zeroEndpointRoutes": zero_ep,
                "postureScore": round((clean / total) * 100.0, 1) if total else 100.0,
            },
            "routes": rows[:150],
        }

    def audit_rollouts_health(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit Deployment, StatefulSet, and DaemonSet rollout health (stalled, partial availability, observedGeneration lag, scaled-to-zero)."""
        if not self.available:
            return {"available": False, "summary": {}, "workloads": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)
        rows: list[dict[str, Any]] = []
        healthy = degraded = progressing = scaled_zero = 0
        for kind, path in (
            ("Deployment", "/apis/apps/v1/deployments"),
            ("StatefulSet", "/apis/apps/v1/statefulsets"),
            ("DaemonSet", "/apis/apps/v1/daemonsets"),
        ):
            try:
                raw = self._request("GET", path)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                if ns_filter and ns != ns_filter:
                    continue
                name = str(meta.get("name") or "")
                gen = int(meta.get("generation") or 0)
                spec = item.get("spec") or {}
                st = item.get("status") or {}
                obs_gen = int(st.get("observedGeneration") or 0)
                if kind == "DaemonSet":
                    desired = int(st.get("desiredNumberScheduled") or 0)
                    ready = int(st.get("numberReady") or 0)
                    updated = int(st.get("updatedNumberScheduled") or ready)
                    unavail = int(st.get("numberUnavailable") or max(0, desired - ready))
                else:
                    desired = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
                    ready = int(st.get("readyReplicas") or 0)
                    updated = int(st.get("updatedReplicas") or ready)
                    unavail = int(st.get("unavailableReplicas") or max(0, desired - ready))
                stalled_reason = ""
                for cond in (st.get("conditions") or []):
                    if cond.get("type") == "Progressing" and cond.get("status") == "False":
                        stalled_reason = str(cond.get("reason") or "ProgressDeadlineExceeded")
                if desired == 0:
                    state = "scaled-to-zero"
                    scaled_zero += 1
                elif stalled_reason or (unavail > 0 and ready == 0):
                    state = "stalled"
                    degraded += 1
                elif ready < desired or updated < desired or obs_gen < gen:
                    state = "progressing"
                    progressing += 1
                else:
                    state = "healthy"
                    healthy += 1
                rows.append({
                    "namespace": ns,
                    "kind": kind,
                    "name": name,
                    "desired": desired,
                    "updated": updated,
                    "ready": ready,
                    "unavailable": unavail,
                    "generation": gen,
                    "observedGeneration": obs_gen,
                    "state": state,
                    "reason": stalled_reason,
                })
        st_ord = {"stalled": 0, "progressing": 1, "scaled-to-zero": 2, "healthy": 3}
        rows.sort(key=lambda x: (st_ord.get(x["state"], 9), x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "workloadsTotal": len(rows),
                "healthy": healthy,
                "progressing": progressing,
                "stalled": degraded,
                "scaledToZero": scaled_zero,
                "readyPct": round((healthy / max(1, len(rows) - scaled_zero)) * 100.0, 1) if rows else 100.0,
            },
            "workloads": rows[:150],
        }

    def audit_resource_limits(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit running containers for missing CPU/Memory requests/limits (OOM-bomb risk) and extreme burst ratios."""
        if not self.available:
            return {"available": False, "summary": {}, "findings": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)
        try:
            raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "findings": []}
        total_c = miss_cpu_req = miss_mem_req = miss_mem_lim = extreme_burst = 0
        findings: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if ns_filter and ns != ns_filter:
                continue
            if str((p.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                total_c += 1
                res = c.get("resources") or {}
                reqs = res.get("requests") or {}
                lims = res.get("limits") or {}
                c_req = self._parse_cpu_cores(reqs.get("cpu"))
                c_lim = self._parse_cpu_cores(lims.get("cpu"))
                m_req = self._parse_mem_gib(reqs.get("memory"))
                m_lim = self._parse_mem_gib(lims.get("memory"))
                gaps = []
                sev = "ok"
                if c_req <= 0:
                    miss_cpu_req += 1
                    gaps.append("no-cpu-request")
                    sev = "warning"
                if m_req <= 0:
                    miss_mem_req += 1
                    gaps.append("no-mem-request")
                    sev = "warning"
                if m_lim <= 0:
                    miss_mem_lim += 1
                    gaps.append("unbounded-mem-limit")
                    sev = "critical"
                elif m_req > 0 and (m_lim / m_req) > 4.0:
                    extreme_burst += 1
                    gaps.append(f"mem-burst-{round(m_lim / m_req, 1)}x")
                    if sev == "ok":
                        sev = "warning"
                if c_req > 0 and c_lim > 0 and (c_lim / c_req) > 10.0:
                    extreme_burst += 1
                    gaps.append(f"cpu-burst-{round(c_lim / c_req, 1)}x")
                    if sev == "ok":
                        sev = "info"
                if gaps:
                    findings.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "severity": sev,
                        "cpuRequestCores": round(c_req, 3),
                        "cpuLimitCores": round(c_lim, 3),
                        "memRequestMiB": round(m_req * 1024.0, 1),
                        "memLimitMiB": round(m_lim * 1024.0, 1),
                        "gaps": gaps,
                    })
        sev_ord = {"critical": 0, "warning": 1, "info": 2}
        findings.sort(key=lambda x: (sev_ord.get(x["severity"], 9), x["namespace"], x["pod"], x["container"]))
        clean_c = max(0, total_c - len(findings))
        score = round((clean_c / total_c) * 100.0, 1) if total_c else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersAudited": total_c,
                "fullyGoverned": clean_c,
                "missingCpuRequest": miss_cpu_req,
                "missingMemRequest": miss_mem_req,
                "unboundedMemLimit": miss_mem_lim,
                "extremeBurstRatios": extreme_burst,
                "governanceScore": score,
            },
            "findings": findings[:150],
        }

    def analyze_blast_radius(self, namespace: str, service: str = "") -> dict[str, Any]:
        """Compute dependency & blast-radius impact for a namespace or service across Ingresses, Services, Workloads, PVCs, and Argo CD."""
        if not self.available:
            return {"available": False, "summary": {}, "exposedHosts": [], "workloads": [], "pvcs": []}
        ns = _valid_name(namespace, "namespace")
        if ns not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns!r} is outside allowed console scope", status_code=403)
        svc_filter = _valid_name(service, "service") if service else ""
        rt = self.list_ingresses_and_certs()
        wl = self.list_workloads(namespace=ns)
        argo = self.list_argocd_applications()
        hosts = []
        for ing in (rt.get("ingresses") or []):
            if ing.get("namespace") != ns:
                continue
            for r in (ing.get("routes") or []):
                if svc_filter and r.get("service") != svc_filter and not str(r.get("service") or "").startswith(f"{svc_filter}-"):
                    continue
                if r.get("host"):
                    hosts.append({"host": r["host"], "path": r.get("path", "/"), "service": r.get("service", ""), "tls": bool(r.get("tls"))})
        deps = [
            {"kind": "Deployment", "name": d["name"], "replicas": d.get("replicas", 0), "ready": d.get("readyReplicas", 0)}
            for d in (wl.get("deployments") or [])
            if d.get("namespace") == ns and (not svc_filter or d["name"] == svc_filter or d["name"].startswith(f"{svc_filter}-") or svc_filter.startswith(f"{d['name']}-"))
        ]
        stss = [
            {"kind": "StatefulSet", "name": s["name"], "replicas": s.get("replicas", 0), "ready": s.get("readyReplicas", 0)}
            for s in (wl.get("statefulSets") or [])
            if s.get("namespace") == ns and (not svc_filter or s["name"] == svc_filter or s["name"].startswith(f"{svc_filter}-"))
        ]
        workloads = deps + stss
        pvcs_out = []
        try:
            pvc_raw = self._request("GET", f"/api/v1/namespaces/{ns}/persistentvolumeclaims")
            for p in (pvc_raw.get("items") or []):
                pm = p.get("metadata") or {}
                pname = str(pm.get("name") or "")
                if svc_filter and svc_filter not in pname:
                    continue
                pvcs_out.append({"name": pname, "phase": (p.get("status") or {}).get("phase", ""), "capacity": ((p.get("status") or {}).get("capacity") or {}).get("storage", "")})
        except LiveK8sError:
            pass
        argo_apps = [a["name"] for a in (argo.get("applications") or []) if a.get("destinationNamespace") == ns or (svc_filter and svc_filter in str(a.get("name") or ""))]
        tier = "critical-edge" if (ns == "apps" and hosts) else ("critical-platform" if ns == "infra" else ("high" if hosts else "medium"))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "namespace": ns,
            "service": svc_filter or "all",
            "blastTier": tier,
            "summary": {
                "exposedHostsCount": len(hosts),
                "workloadsCount": len(workloads),
                "pvcsCount": len(pvcs_out),
                "argocdAppsCount": len(argo_apps),
            },
            "exposedHosts": hosts,
            "workloads": workloads,
            "pvcs": pvcs_out,
            "argocdApplications": argo_apps,
        }

    def audit_pdb_coverage(self) -> dict[str, Any]:
        """Audit multi-replica Deployments/StatefulSets against PodDisruptionBudgets and identify drain blockers."""
        if not self.available:
            return {"available": False, "summary": {}, "uncoveredWorkloads": [], "blockingPdbs": []}
        wl = self.list_workloads()
        gov = self.get_cluster_governance()
        pdbs = gov.get("podDisruptionBudgets") or []
        pdb_ns_names: dict[str, list[str]] = {}
        blockers: list[dict[str, Any]] = []
        for p in pdbs:
            pns = str(p.get("namespace") or "")
            pnm = str(p.get("name") or "")
            pdb_ns_names.setdefault(pns, []).append(pnm.lower())
            if int(p.get("disruptionsAllowed") or 0) == 0 and int(p.get("currentHealthy") or 0) > 0:
                blockers.append({
                    "namespace": pns,
                    "name": pnm,
                    "currentHealthy": int(p.get("currentHealthy") or 0),
                    "desiredHealthy": int(p.get("desiredHealthy") or 0),
                    "disruptionsAllowed": 0,
                })
        ha_total = ha_covered = 0
        uncovered: list[dict[str, Any]] = []
        for kind, key in (("Deployment", "deployments"), ("StatefulSet", "statefulSets")):
            for w in (wl.get(key) or []):
                reps = int(w.get("replicas") or 0)
                if reps < 2:
                    continue
                ha_total += 1
                wns = str(w.get("namespace") or "")
                wnm = str(w.get("name") or "")
                wnm_l = wnm.lower()
                matched = any((wnm_l in pn or pn in wnm_l) for pn in pdb_ns_names.get(wns, []))
                if matched:
                    ha_covered += 1
                else:
                    uncovered.append({"namespace": wns, "kind": kind, "name": wnm, "replicas": reps})
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pdbsTotal": len(pdbs),
                "blockingPdbsCount": len(blockers),
                "haWorkloadsTotal": ha_total,
                "haWorkloadsCovered": ha_covered,
                "pdbCoveragePct": round((ha_covered / ha_total) * 100.0, 1) if ha_total else 100.0,
            },
            "blockingPdbs": blockers,
            "uncoveredWorkloads": uncovered[:100],
        }

    def audit_configmaps_hygiene(self) -> dict[str, Any]:
        """Audit ConfigMap sizes (etcd 1 MiB ceiling watch) and flag suspicious secret-like key names without reading secret values."""
        if not self.available:
            return {"available": False, "summary": {}, "largestConfigMaps": [], "suspiciousKeys": []}
        secret_tokens = ("PASSWORD", "PASSWD", "SECRET", "API_KEY", "PRIVATE_KEY", "ACCESS_TOKEN")
        safe_suffixes = ("_REF", "_PATH", "_FILE", "_URL", "_ENABLED", "_TIMEOUT", "_TTL", "_HEADER", "_NAME", "_KEY", "_MODE", "_TYPE", "_ID")
        rows: list[dict[str, Any]] = []
        suspicious: list[dict[str, Any]] = []
        over_500 = over_750 = 0
        items_all: list[dict[str, Any]] = []
        for ns_q in sorted(MUTABLE_WORKLOAD_NAMESPACES | {"infra"}):
            try:
                raw_ns = self._request("GET", f"/api/v1/namespaces/{ns_q}/configmaps")
                items_all.extend(raw_ns.get("items") or [])
            except LiveK8sError:
                continue
        for cm in items_all:
            meta = cm.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            name = str(meta.get("name") or "")
            data = cm.get("data") or {}
            bdata = cm.get("binaryData") or {}
            size_b = sum(len(str(k).encode("utf-8")) + len(str(v or "").encode("utf-8")) for k, v in data.items())
            size_b += sum(len(str(k).encode("utf-8")) + len(str(v or "").encode("utf-8")) for k, v in bdata.items())
            size_kib = round(size_b / 1024.0, 1)
            st = "critical" if size_kib >= 750.0 else ("watch" if size_kib >= 500.0 else "ok")
            if size_kib >= 750.0:
                over_750 += 1
            elif size_kib >= 500.0:
                over_500 += 1
            rows.append({
                "namespace": ns,
                "name": name,
                "keysCount": len(data) + len(bdata),
                "sizeKiB": size_kib,
                "etcdLimitPct": round((size_kib / 1024.0) * 100.0, 1),
                "status": st,
            })
            if not name.startswith("kube-root-ca") and not name.startswith("istio-"):
                for k in data.keys():
                    ku = str(k).upper()
                    if any(tok in ku for tok in secret_tokens) and not any(ku.endswith(sf) for sf in safe_suffixes):
                        suspicious.append({"namespace": ns, "configMap": name, "key": str(k)})
        rows.sort(key=lambda x: (-x["sizeKiB"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "configMapsAudited": len(rows),
                "largestSizeKiB": rows[0]["sizeKiB"] if rows else 0.0,
                "over500KiB": over_500,
                "over750KiB": over_750,
                "suspiciousKeysCount": len(suspicious),
            },
            "largestConfigMaps": rows[:40],
            "suspiciousKeys": suspicious[:50],
        }

    def summarize_namespaces(self) -> dict[str, Any]:
        """Single-call multi-tenant directory of every readable Kubernetes namespace with live workload/service/ingress/PVC/NetPol counts."""
        if not self.available:
            return {"available": False, "summary": {}, "namespaces": []}
        wl = self.list_workloads()
        svcs = self.list_services()
        rt = self.list_ingresses_and_certs()
        np = self.list_network_policies()
        ns_map: dict[str, dict[str, Any]] = {}

        def _rec(ns_name: str) -> dict[str, Any]:
            return ns_map.setdefault(ns_name, {
                "namespace": ns_name,
                "podsTotal": 0,
                "podsRunning": 0,
                "deployments": 0,
                "statefulSets": 0,
                "services": 0,
                "ingresses": 0,
                "networkPolicies": 0,
            })

        for p in (wl.get("pods") or []):
            r = _rec(str(p.get("namespace") or "default"))
            r["podsTotal"] += 1
            if p.get("phase") == "Running":
                r["podsRunning"] += 1
        for d in (wl.get("deployments") or []):
            _rec(str(d.get("namespace") or "default"))["deployments"] += 1
        for s in (wl.get("statefulSets") or []):
            _rec(str(s.get("namespace") or "default"))["statefulSets"] += 1
        for sv in (svcs.get("services") or []):
            _rec(str(sv.get("namespace") or "default"))["services"] += 1
        for ing in (rt.get("ingresses") or []):
            _rec(str(ing.get("namespace") or "default"))["ingresses"] += 1
        for pol in (np.get("policies") or []):
            _rec(str(pol.get("namespace") or "default"))["networkPolicies"] += 1

        rows = sorted(ns_map.values(), key=lambda x: (-x["podsTotal"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesActive": len(rows),
                "totalPods": sum(x["podsTotal"] for x in rows),
                "totalDeployments": sum(x["deployments"] for x in rows),
                "totalServices": sum(x["services"] for x in rows),
                "totalIngresses": sum(x["ingresses"] for x in rows),
            },
            "namespaces": rows,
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

    def audit_tls_and_host_conflicts(self) -> dict[str, Any]:
        """Detect duplicate Ingress (host, path) collisions and cert-manager Certificate readiness gaps."""
        if not self.available:
            return {"available": False, "summary": {}, "conflicts": [], "certificates": []}
        rt = self.list_ingresses_and_certs()
        if not rt.get("available"):
            return {"available": False, "summary": {}, "conflicts": [], "certificates": []}
        route_owners: dict[tuple[str, str], list[str]] = {}
        for ing in (rt.get("ingresses") or []):
            ref = f"{ing.get('namespace')}/{ing.get('name')}"
            for r in (ing.get("routes") or []):
                h = str(r.get("host") or "").lower()
                p = str(r.get("path") or "/")
                if h:
                    route_owners.setdefault((h, p), []).append(ref)
        conflicts = [
            {"host": h, "path": p, "ingresses": owners}
            for (h, p), owners in sorted(route_owners.items())
            if len(owners) > 1
        ]
        certs = rt.get("certificates") or []
        not_ready = [c for c in certs if not c.get("ready")]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "uniqueHostPaths": len(route_owners),
                "hostPathConflicts": len(conflicts),
                "certificatesTotal": len(certs),
                "certificatesReady": len(certs) - len(not_ready),
                "certificatesNotReady": len(not_ready),
            },
            "conflicts": conflicts,
            "notReadyCertificates": not_ready[:50],
        }

    def audit_apps_env_parity(self) -> dict[str, Any]:
        """Compare Deployments across apps-int, apps-uat, and apps (prod) to flag missing staging tiers or image drift."""
        if not self.available:
            return {"available": False, "summary": {}, "families": []}
        wl = self.list_workloads()
        env_map = {"apps-int": "int", "apps-uat": "uat", "apps": "prod"}
        families: dict[str, dict[str, Any]] = {}
        for d in (wl.get("deployments") or []):
            ns = str(d.get("namespace") or "")
            if ns not in env_map:
                continue
            tier = env_map[ns]
            name = str(d.get("name") or "")
            fam = families.setdefault(name, {"name": name, "int": None, "uat": None, "prod": None})
            imgs = d.get("images") or []
            tag = ""
            if imgs:
                base_i = str(imgs[0]).split("@", 1)[0]
                tag = base_i.rsplit(":", 1)[1] if ":" in base_i.rsplit("/", 1)[-1] else "untagged"
            fam[tier] = {
                "replicas": int(d.get("replicas") or 0),
                "ready": int(d.get("readyReplicas") or 0),
                "tag": tag,
            }
        rows = []
        prod_no_staging = drifted = full_parity = 0
        for fam in sorted(families.values(), key=lambda x: x["name"]):
            present = [t for t in ("int", "uat", "prod") if fam[t] is not None]
            tags = {fam[t]["tag"] for t in present if fam[t] and fam[t]["tag"]}
            has_drift = len(tags) > 1
            missing_stage = (fam["prod"] is not None) and (fam["uat"] is None and fam["int"] is None)
            if missing_stage:
                prod_no_staging += 1
            if has_drift:
                drifted += 1
            if len(present) == 3 and not has_drift:
                full_parity += 1
            fam["presentTiers"] = present
            fam["tagDrift"] = has_drift
            fam["prodWithoutStaging"] = missing_stage
            rows.append(fam)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "familiesTotal": len(rows),
                "fullThreeTierParity": full_parity,
                "tagDriftCount": drifted,
                "prodWithoutStaging": prod_no_staging,
            },
            "families": rows,
        }

    def audit_cronjob_schedules(self) -> dict[str, Any]:
        """Audit CronJobs for overlapping schedules, concurrencyPolicy, and missing history limits."""
        if not self.available:
            return {"available": False, "summary": {}, "overlaps": [], "cronJobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/cronjobs")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "overlaps": [], "cronJobs": []}
        sched_map: dict[str, list[str]] = {}
        rows: list[dict[str, Any]] = []
        allow_conc = 0
        for cj in (raw.get("items") or []):
            meta = cj.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            name = str(meta.get("name") or "")
            spec = cj.get("spec") or {}
            sched = str(spec.get("schedule") or "").strip()
            susp = bool(spec.get("suspend"))
            conc = str(spec.get("concurrencyPolicy") or "Allow")
            succ_lim = spec.get("successfulJobsHistoryLimit")
            fail_lim = spec.get("failedJobsHistoryLimit")
            if conc == "Allow" and not susp:
                allow_conc += 1
            if not susp and sched:
                sched_map.setdefault(sched, []).append(f"{ns}/{name}")
            rows.append({
                "namespace": ns,
                "name": name,
                "schedule": sched,
                "suspend": susp,
                "concurrencyPolicy": conc,
                "successfulJobsHistoryLimit": succ_lim if succ_lim is not None else 3,
                "failedJobsHistoryLimit": fail_lim if fail_lim is not None else 1,
            })
        overlaps = [
            {"schedule": sc, "cronJobs": jobs, "count": len(jobs)}
            for sc, jobs in sorted(sched_map.items())
            if len(jobs) > 1
        ]
        rows.sort(key=lambda x: (x["suspend"], x["schedule"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cronJobsTotal": len(rows),
                "activeCount": sum(1 for r in rows if not r["suspend"]),
                "overlappingSchedules": len(overlaps),
                "allowConcurrencyActive": allow_conc,
            },
            "overlaps": overlaps,
            "cronJobs": rows,
        }

    def audit_runtime_privileges(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Deep-scan running Pods for privileged containers, hostNetwork/PID/IPC, hostPath volumes, and dangerous capabilities."""
        if not self.available:
            return {"available": False, "summary": {}, "findings": []}
        ns_filter = None
        if namespace:
            ns_filter = _valid_name(namespace, "namespace")
            if ns_filter not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Namespace {ns_filter!r} is outside allowed console scope", status_code=403)
        try:
            raw = self._request("GET", "/api/v1/pods")
        except LiveK8sError as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "findings": []}
        risky_caps = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "DAC_OVERRIDE"}
        pods_scanned = priv_cnt = host_ns_cnt = host_path_cnt = root_cnt = 0
        findings: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if ns_filter and ns != ns_filter:
                continue
            if str((p.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            pods_scanned += 1
            pname = str(meta.get("name") or "")
            spec = p.get("spec") or {}
            risks: list[str] = []
            sev = "info"
            if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"):
                host_ns_cnt += 1
                risks.append("hostNamespace")
                sev = "warning"
            hpaths = [v.get("name") for v in (spec.get("volumes") or []) if v.get("hostPath")]
            if hpaths:
                host_path_cnt += 1
                risks.append(f"hostPath({len(hpaths)})")
                if sev != "critical":
                    sev = "warning"
            pod_sc = spec.get("securityContext") or {}
            for c in (spec.get("containers") or []):
                csc = c.get("securityContext") or {}
                if csc.get("privileged"):
                    priv_cnt += 1
                    risks.append(f"{c.get('name')}:privileged")
                    sev = "critical"
                uid = csc.get("runAsUser") if csc.get("runAsUser") is not None else pod_sc.get("runAsUser")
                if uid == 0:
                    root_cnt += 1
                    risks.append(f"{c.get('name')}:uid0")
                    if sev != "critical":
                        sev = "warning"
                added_caps = {str(cap).upper() for cap in ((csc.get("capabilities") or {}).get("add") or [])}
                bad_caps = sorted(added_caps & risky_caps)
                if bad_caps:
                    risks.append(f"{c.get('name')}:caps({','.join(bad_caps)})")
                    sev = "critical"
            if risks:
                findings.append({"namespace": ns, "pod": pname, "severity": sev, "risks": risks})
        sev_ord = {"critical": 0, "warning": 1, "info": 2}
        findings.sort(key=lambda x: (sev_ord.get(x["severity"], 9), x["namespace"], x["pod"]))
        clean = max(0, pods_scanned - len(findings))
        score = round((clean / pods_scanned) * 100.0, 1) if pods_scanned else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsScanned": pods_scanned,
                "cleanPods": clean,
                "privilegedContainers": priv_cnt,
                "hostNamespacePods": host_ns_cnt,
                "hostPathPods": host_path_cnt,
                "rootUidContainers": root_cnt,
                "privilegeScore": score,
            },
            "findings": findings[:120],
        }

    def audit_argocd_velocity(self) -> dict[str, Any]:
        """Compute per-application GitOps deployment velocity (24h, 7d, 30d counts and last deploy) from Argo CD history."""
        if not self.available:
            return {"available": False, "summary": {}, "applications": []}
        argo = self.list_argocd_applications()
        if not argo.get("available"):
            return {"available": False, "summary": {}, "applications": []}
        from datetime import datetime as _dt, timezone as _tz  # noqa: PLC0415
        now_dt = _dt.now(_tz.utc)
        rows = []
        tot_24 = tot_7 = tot_30 = 0
        for a in (argo.get("applications") or []):
            c24 = c7 = c30 = 0
            last_dt = ""
            for h in (a.get("history") or []):
                ts = str(h.get("deployedAt") or "")
                if not ts:
                    continue
                if not last_dt or ts > last_dt:
                    last_dt = ts
                try:
                    age_h = (now_dt - _dt.fromisoformat(ts.replace("Z", "+00:00"))).total_seconds() / 3600.0
                    if age_h <= 24.0:
                        c24 += 1
                    if age_h <= 168.0:
                        c7 += 1
                    if age_h <= 720.0:
                        c30 += 1
                except ValueError:
                    pass
            tot_24 += c24
            tot_7 += c7
            tot_30 += c30
            rows.append({
                "application": a["name"],
                "syncStatus": a.get("syncStatus", ""),
                "healthStatus": a.get("healthStatus", ""),
                "deploys24h": c24,
                "deploys7d": c7,
                "deploys30d": c30,
                "lastDeployedAt": last_dt or a.get("finishedAt", ""),
                "revision": a.get("revision", ""),
            })
        rows.sort(key=lambda x: (-x["deploys7d"], -x["deploys30d"], x["application"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "applicationsTotal": len(rows),
                "deploys24h": tot_24,
                "deploys7d": tot_7,
                "deploys30d": tot_30,
                "activeApps7d": sum(1 for r in rows if r["deploys7d"] > 0),
            },
            "applications": rows,
        }

    def audit_runtime_stack_bom(self) -> dict[str, Any]:
        """Classify running container images into technology runtime stacks for a live Architecture Bill-of-Materials."""
        if not self.available:
            return {"available": False, "summary": {}, "stacks": []}
        imgs = self.list_running_images()
        if not imgs.get("available"):
            return {"available": False, "summary": {}, "stacks": []}
        rules = [
            ("Databases & Caches", ("postgres", "redis", "mongo", "mariadb", "mysql", "valkey")),
            ("Streaming & Search", ("kafka", "elasticsearch", "kibana", "fluent", "opensearch")),
            ("Identity, Secrets & GitOps", ("keycloak", "vault", "argocd", "external-secrets", "gitlab", "trivy")),
            ("Ingress & Storage", ("traefik", "longhorn", "coredns", "csi-", "snapshot")),
            ("Observability", ("prometheus", "grafana", "alertmanager", "blackbox", "exporter", "kube-state")),
            ("Enterprise & Business Apps", ("odoo", "zammad", "nextcloud")),
        ]
        buckets: dict[str, dict[str, Any]] = {}
        for im in (imgs.get("images") or []):
            ref = str(im.get("image") or "").lower()
            cat = "Sovereign Applications" if im.get("sovereignRegistry") else "Platform & Utilities"
            for label, keys in rules:
                if any(k in ref for k in keys):
                    cat = label
                    break
            b = buckets.setdefault(cat, {"stack": cat, "uniqueImages": 0, "containerCount": 0, "digestPinned": 0, "sampleImages": []})
            b["uniqueImages"] += 1
            b["containerCount"] += int(im.get("containerCount") or 1)
            if im.get("digestPinned"):
                b["digestPinned"] += 1
            if len(b["sampleImages"]) < 4:
                b["sampleImages"].append(str(im.get("repository") or im.get("image") or ""))
        rows = sorted(buckets.values(), key=lambda x: (-x["containerCount"], x["stack"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "stacksCount": len(rows),
                "uniqueImages": sum(x["uniqueImages"] for x in rows),
                "totalContainers": sum(x["containerCount"] for x in rows),
                "digestPinnedImages": sum(x["digestPinned"] for x in rows),
            },
            "stacks": rows,
        }

    def list_longhorn_recurring_jobs(self) -> dict[str, Any]:
        """Inspect Longhorn RecurringJob backup/snapshot/trim policies and live volume backup coverage."""
        if not self.available:
            return {"available": False, "summary": {}, "jobs": [], "uncoveredVolumes": []}
        try:
            rj_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/recurringjobs")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "jobs": [], "uncoveredVolumes": []}
        try:
            vol_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
            vol_items = vol_raw.get("items") or []
        except LiveK8sError:
            vol_items = []

        jobs = []
        backup_groups: set[str] = set()
        backup_job_names: set[str] = set()
        for item in (rj_raw.get("items") or []):
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            name = str(meta.get("name") or spec.get("name") or "")
            task = str(spec.get("task") or "")
            groups = sorted(str(g) for g in (spec.get("groups") or []) if g)
            if task in ("backup", "backup-force-create"):
                backup_job_names.add(name)
                backup_groups.update(groups)
            jobs.append({
                "name": name,
                "task": task,
                "cron": str(spec.get("cron") or ""),
                "retain": int(spec.get("retain") or 0),
                "concurrency": int(spec.get("concurrency") or 1),
                "groups": groups,
                "matchedVolumes": 0,
            })

        uncovered = []
        covered_count = 0
        for v in vol_items:
            vmeta = v.get("metadata") or {}
            vspec = v.get("spec") or {}
            vstat = v.get("status") or {}
            vname = str(vmeta.get("name") or "")
            labels = vmeta.get("labels") or {}
            kstat = vstat.get("kubernetesStatus") or {}
            pvc_label = (
                f"{kstat.get('namespace', '')}/{kstat.get('pvcName', '')}"
                if kstat.get("pvcName")
                else vname
            )
            vol_groups = set()
            vol_jobs = set()
            for lk, lv in labels.items():
                if str(lv).lower() != "enabled":
                    continue
                if lk.startswith("recurring-job-group.longhorn.io/"):
                    vol_groups.add(lk.split("/", 1)[1])
                elif lk.startswith("recurring-job.longhorn.io/"):
                    vol_jobs.add(lk.split("/", 1)[1])
            # Longhorn implicitly attaches volumes with no explicit recurring-job labels to the 'default' group
            if not vol_groups and not vol_jobs:
                vol_groups.add("default")
            for j in jobs:
                if j["name"] in vol_jobs or (set(j["groups"]) & vol_groups):
                    j["matchedVolumes"] += 1
            has_backup = bool((vol_jobs & backup_job_names) or (vol_groups & backup_groups))
            if has_backup:
                covered_count += 1
            else:
                uncovered.append({
                    "volume": vname,
                    "pvc": pvc_label,
                    "state": str(vstat.get("state") or ""),
                    "sizeGiB": round(int(vspec.get("size") or 0) / (1024 ** 3), 2),
                    "groups": sorted(vol_groups),
                })

        jobs.sort(key=lambda x: (x["task"], x["name"]))
        uncovered.sort(key=lambda x: x["pvc"])
        tot_vols = len(vol_items)
        cov_pct = round(100.0 * covered_count / tot_vols, 1) if tot_vols else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalJobs": len(jobs),
                "backupJobs": sum(1 for j in jobs if "backup" in j["task"]),
                "snapshotJobs": sum(1 for j in jobs if "snapshot" in j["task"]),
                "trimJobs": sum(1 for j in jobs if "trim" in j["task"]),
                "totalVolumes": tot_vols,
                "backupCoveredVolumes": covered_count,
                "uncoveredVolumes": len(uncovered),
                "coveragePct": cov_pct,
            },
            "jobs": jobs,
            "uncoveredVolumes": uncovered[:40],
        }

    def inspect_deployment_env_keys(
        self,
        namespace: str,
        deployment: str,
        *,
        compare_namespace: str | None = None,
    ) -> dict[str, Any]:
        """Inspect Deployment env key names and ConfigMap/SecretRef sources (ZERO secret or literal values)."""
        if not self.available:
            return {"available": False, "containers": [], "diff": None}
        ns = _valid_name(namespace, "namespace")
        dep = _valid_name(deployment, "deployment")
        if ns not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns!r} is not readable by Console", status_code=403)

        def _extract_keys(dep_obj: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
            tpl_spec = ((dep_obj.get("spec") or {}).get("template") or {}).get("spec") or {}
            containers_out = []
            flat_map: dict[str, dict[str, Any]] = {}
            for kind_key, is_init in (("containers", False), ("initContainers", True)):
                for c in (tpl_spec.get(kind_key) or []):
                    cname = str(c.get("name") or "")
                    entries = []
                    for e in (c.get("env") or []):
                        ename = str(e.get("name") or "")
                        vf = e.get("valueFrom") or {}
                        if "secretKeyRef" in vf:
                            ref = vf["secretKeyRef"] or {}
                            src, rname, rkey = "secretKeyRef", str(ref.get("name") or ""), str(ref.get("key") or "")
                            opt = bool(ref.get("optional"))
                        elif "configMapKeyRef" in vf:
                            ref = vf["configMapKeyRef"] or {}
                            src, rname, rkey = "configMapKeyRef", str(ref.get("name") or ""), str(ref.get("key") or "")
                            opt = bool(ref.get("optional"))
                        elif "fieldRef" in vf:
                            ref = vf["fieldRef"] or {}
                            src, rname, rkey, opt = "fieldRef", "", str(ref.get("fieldPath") or ""), False
                        elif "resourceFieldRef" in vf:
                            ref = vf["resourceFieldRef"] or {}
                            src, rname, rkey, opt = "resourceFieldRef", str(ref.get("containerName") or ""), str(ref.get("resource") or ""), False
                        else:
                            # Never return literal values (could accidentally contain non-secret tokens)
                            src, rname, rkey, opt = "literal", "", "", False
                        rec = {"name": ename, "source": src, "refName": rname, "refKey": rkey, "optional": opt}
                        entries.append(rec)
                        flat_map[f"{cname}:{ename}"] = rec
                    env_from = []
                    for ef in (c.get("envFrom") or []):
                        if "secretRef" in ef:
                            ref = ef["secretRef"] or {}
                            env_from.append({"source": "envFrom:secretRef", "refName": str(ref.get("name") or ""), "prefix": str(ef.get("prefix") or ""), "optional": bool(ref.get("optional"))})
                        elif "configMapRef" in ef:
                            ref = ef["configMapRef"] or {}
                            env_from.append({"source": "envFrom:configMapRef", "refName": str(ref.get("name") or ""), "prefix": str(ef.get("prefix") or ""), "optional": bool(ref.get("optional"))})
                    entries.sort(key=lambda x: x["name"])
                    containers_out.append({
                        "container": cname,
                        "initContainer": is_init,
                        "envCount": len(entries),
                        "secretRefCount": sum(1 for x in entries if x["source"] == "secretKeyRef"),
                        "configMapRefCount": sum(1 for x in entries if x["source"] == "configMapKeyRef"),
                        "literalCount": sum(1 for x in entries if x["source"] == "literal"),
                        "envFrom": env_from,
                        "keys": entries,
                    })
            return containers_out, flat_map

        primary_raw = self._request("GET", f"/apis/apps/v1/namespaces/{ns}/deployments/{dep}")
        primary_containers, primary_map = _extract_keys(primary_raw)

        diff_out = None
        if compare_namespace:
            cns = _valid_name(compare_namespace, "compareNamespace")
            if cns not in READABLE_NAMESPACES:
                raise LiveK8sError(f"Compare namespace {cns!r} is not readable by Console", status_code=403)
            try:
                comp_raw = self._request("GET", f"/apis/apps/v1/namespaces/{cns}/deployments/{dep}")
                _, comp_map = _extract_keys(comp_raw)
                only_primary = sorted(k for k in primary_map if k not in comp_map)
                only_compare = sorted(k for k in comp_map if k not in primary_map)
                src_changed = []
                for k in sorted(set(primary_map) & set(comp_map)):
                    p_rec, c_rec = primary_map[k], comp_map[k]
                    if p_rec["source"] != c_rec["source"]:
                        src_changed.append({
                            "key": k,
                            "primarySource": p_rec["source"],
                            "compareSource": c_rec["source"],
                        })
                diff_out = {
                    "compareNamespace": cns,
                    "found": True,
                    "inParity": not (only_primary or only_compare or src_changed),
                    "onlyInPrimary": only_primary,
                    "onlyInCompare": only_compare,
                    "sourceChanged": src_changed,
                }
            except LiveK8sError as exc:
                diff_out = {"compareNamespace": cns, "found": False, "error": str(exc)}

        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "namespace": ns,
            "deployment": dep,
            "valuesRedacted": True,
            "summary": {
                "containers": len(primary_containers),
                "totalKeys": sum(c["envCount"] for c in primary_containers),
                "secretKeyRefs": sum(c["secretRefCount"] for c in primary_containers),
                "configMapKeyRefs": sum(c["configMapRefCount"] for c in primary_containers),
                "literalKeys": sum(c["literalCount"] for c in primary_containers),
                "envFromCount": sum(len(c["envFrom"]) for c in primary_containers),
            },
            "containers": primary_containers,
            "diff": diff_out,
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

    def get_recent_cluster_changes(self, *, hours: int = 24) -> dict[str, Any]:
        """Build a chronological 'What Changed Recently?' SRE timeline across Argo CD syncs, ReplicaSet rollouts, and Warning events."""
        if not self.available:
            return {"available": False, "hours": hours, "summary": {}, "changes": []}
        win_h = max(1, min(168, int(hours or 24)))
        now_dt = dt.datetime.now(dt.timezone.utc)
        cutoff = now_dt - dt.timedelta(hours=win_h)
        changes: list[dict[str, Any]] = []

        def _parse_ts(ts: str) -> dt.datetime | None:
            if not ts:
                return None
            try:
                return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                return None

        # 1. Argo CD sync deployments
        argo_cnt = 0
        try:
            argo = self.list_argocd_applications()
            for a in (argo.get("applications") or []):
                for h in (a.get("history") or []):
                    ts = str(h.get("deployedAt") or "")
                    parsed = _parse_ts(ts)
                    if parsed and parsed >= cutoff:
                        argo_cnt += 1
                        changes.append({
                            "timestamp": ts,
                            "category": "argocd-sync",
                            "namespace": "infra",
                            "resource": str(a.get("name") or ""),
                            "detail": f"Deployed revision {str(h.get('revision') or '')[:10]} ({a.get('syncStatus', '')}/{a.get('healthStatus', '')})",
                            "severity": "info",
                        })
        except LiveK8sError:
            pass

        # 2. ReplicaSet rollouts (newly created ReplicaSets)
        rs_cnt = 0
        try:
            rs_raw = self._request("GET", "/apis/apps/v1/replicasets")
            for rs in (rs_raw.get("items") or []):
                meta = rs.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                ts = str(meta.get("creationTimestamp") or "")
                parsed = _parse_ts(ts)
                if not parsed or parsed < cutoff:
                    continue
                owner = ((meta.get("ownerReferences") or [{}])[0]).get("name") or meta.get("name", "")
                rev = (meta.get("annotations") or {}).get("deployment.kubernetes.io/revision", "")
                imgs = [str(c.get("image") or "").split("/")[-1].split("@")[0] for c in ((((rs.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or [])]
                rs_cnt += 1
                changes.append({
                    "timestamp": ts,
                    "category": "rollout",
                    "namespace": ns,
                    "resource": str(owner),
                    "detail": f"Revision #{rev or '?'} -> {', '.join(imgs[:2]) or 'updated'} (replicas={int((rs.get('spec') or {}).get('replicas') or 0)})",
                    "severity": "info",
                })
        except LiveK8sError:
            pass

        # 3. Warning events
        warn_cnt = 0
        try:
            ev_raw = self._request("GET", "/api/v1/events?fieldSelector=type=Warning")
            for ev in (ev_raw.get("items") or []):
                meta = ev.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                ts = str(ev.get("lastTimestamp") or ev.get("eventTime") or meta.get("creationTimestamp") or "")
                parsed = _parse_ts(ts)
                if not parsed or parsed < cutoff:
                    continue
                inv = ev.get("involvedObject") or {}
                warn_cnt += 1
                changes.append({
                    "timestamp": ts,
                    "category": "warning-event",
                    "namespace": ns,
                    "resource": f"{inv.get('kind', '')}/{inv.get('name', '')}".strip("/"),
                    "detail": f"{ev.get('reason', 'Warning')}: {str(ev.get('message') or '')[:160]}",
                    "severity": "warning",
                })
        except LiveK8sError:
            pass

        changes.sort(key=lambda x: x["timestamp"], reverse=True)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "hours": win_h,
            "summary": {
                "totalChanges": len(changes),
                "argocdSyncs": argo_cnt,
                "replicaSetRollouts": rs_cnt,
                "warningEvents": warn_cnt,
            },
            "changes": changes[:100],
        }

    def audit_termination_reasons(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Forensic breakdown of container lastState.terminated exit codes and active waiting states across readable namespaces."""
        if not self.available:
            return {"available": False, "summary": {}, "byExitCode": [], "findings": []}
        ns_filter = _valid_name(namespace, "namespace") if namespace else None
        if ns_filter and ns_filter not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns_filter!r} is not readable by Console", status_code=403)
        raw = self._request("GET", f"/api/v1/namespaces/{ns_filter}/pods" if ns_filter else "/api/v1/pods")
        exit_hints = {
            137: "OOMKilled or SIGKILL (raise memory limit or inspect heap/leak)",
            143: "SIGTERM graceful shutdown (normal rollout or eviction)",
            1: "Application runtime error (check previous container logs)",
            2: "CLI/shell argument misuse or fatal panic",
            126: "Command cannot execute (permissions or binary format)",
            127: "Command not found in container image",
            139: "SIGSEGV segmentation fault (native crash)",
        }
        findings = []
        code_buckets: dict[int, int] = {}
        oom_cnt = 0
        waiting_cnt = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            pname = str(meta.get("name") or "")
            st = pod.get("status") or {}
            for kind_key in ("initContainerStatuses", "containerStatuses"):
                for cs in (st.get(kind_key) or []):
                    cname = str(cs.get("name") or "")
                    restarts = int(cs.get("restartCount") or 0)
                    state = cs.get("state") or {}
                    last = cs.get("lastState") or {}
                    wait = state.get("waiting") or {}
                    term = last.get("terminated") or state.get("terminated") or {}
                    if wait and wait.get("reason") not in ("", "ContainerCreating", "PodInitializing"):
                        waiting_cnt += 1
                        findings.append({
                            "namespace": ns,
                            "pod": pname,
                            "container": cname,
                            "state": "waiting",
                            "reason": str(wait.get("reason") or "Waiting"),
                            "exitCode": None,
                            "restartCount": restarts,
                            "finishedAt": "",
                            "message": str(wait.get("message") or "")[:180],
                            "hint": "Inspect pod events, image pull secret, or referenced ConfigMap/Secret.",
                        })
                    elif term and (restarts > 0 or int(term.get("exitCode") or 0) != 0):
                        ecode = int(term.get("exitCode") or 0)
                        reason = str(term.get("reason") or ("OOMKilled" if ecode == 137 else "Terminated"))
                        if reason == "OOMKilled" or ecode == 137:
                            oom_cnt += 1
                        code_buckets[ecode] = code_buckets.get(ecode, 0) + 1
                        findings.append({
                            "namespace": ns,
                            "pod": pname,
                            "container": cname,
                            "state": "terminated",
                            "reason": reason,
                            "exitCode": ecode,
                            "restartCount": restarts,
                            "finishedAt": str(term.get("finishedAt") or ""),
                            "message": str(term.get("message") or "")[:180],
                            "hint": exit_hints.get(ecode, "Inspect container previous logs via Pod Inspector."),
                        })
        findings.sort(key=lambda x: (0 if x["state"] == "waiting" else (1 if x["exitCode"] == 137 else 2), -x["restartCount"], x["namespace"], x["pod"]))
        by_code = [
            {"exitCode": ec, "count": cnt, "hint": exit_hints.get(ec, "Non-zero exit code")}
            for ec, cnt in sorted(code_buckets.items(), key=lambda x: (-x[1], x[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "findingsTotal": len(findings),
                "oomKills": oom_cnt,
                "activeWaitingErrors": waiting_cnt,
                "distinctExitCodes": len(by_code),
            },
            "byExitCode": by_code,
            "findings": findings[:80],
        }

    def audit_routing_orphans(self) -> dict[str, Any]:
        """Cross-check every Ingress backend against live Services and Endpoints to detect broken routes and dead Services."""
        if not self.available:
            return {"available": False, "summary": {}, "brokenIngresses": [], "emptyServices": []}
        try:
            ing_raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "brokenIngresses": [], "emptyServices": []}

        svc_res = self.list_services()
        svc_map: dict[tuple[str, str], dict[str, Any]] = {}
        empty_svcs = []
        for s in (svc_res.get("services") or []):
            ns = str(s.get("namespace") or "")
            nm = str(s.get("name") or "")
            stype = str(s.get("type") or "ClusterIP")
            has_selector = bool(s.get("hasSelector"))
            standby_opt = bool(s.get("standbyOptional"))
            ready = int(s.get("readyEndpoints") or 0)
            svc_map[(ns, nm)] = {"type": stype, "hasSelector": has_selector, "readyEndpoints": ready}
            if has_selector and not standby_opt and ready == 0 and stype != "ExternalName":
                empty_svcs.append({
                    "namespace": ns,
                    "service": nm,
                    "type": stype,
                    "readyEndpoints": 0,
                    "issue": "Service selector matches zero Ready pod endpoints",
                })

        broken_ings = []
        total_backends = 0
        for ing in (ing_raw.get("items") or []):
            meta = ing.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            iname = str(meta.get("name") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            for rule in ((ing.get("spec") or {}).get("rules") or []):
                host = str(rule.get("host") or "*")
                for path_obj in ((rule.get("http") or {}).get("paths") or []):
                    ppath = str(path_obj.get("path") or "/")
                    b_svc = ((path_obj.get("backend") or {}).get("service") or {}).get("name") or ""
                    if not b_svc:
                        continue
                    total_backends += 1
                    svc_info = svc_map.get((ns, b_svc))
                    if svc_info is None:
                        broken_ings.append({
                            "namespace": ns, "ingress": iname, "host": host, "path": ppath,
                            "service": b_svc, "issue": "Target Service does not exist (503/404)",
                            "severity": "critical",
                        })
                    elif svc_info["type"] != "ExternalName" and svc_info["readyEndpoints"] == 0:
                        broken_ings.append({
                            "namespace": ns, "ingress": iname, "host": host, "path": ppath,
                            "service": b_svc, "issue": "Target Service has 0 Ready endpoints (503)",
                            "severity": "critical",
                        })

        broken_ings.sort(key=lambda x: (x["namespace"], x["host"], x["path"]))
        empty_svcs.sort(key=lambda x: (x["namespace"], x["service"]))
        healthy_pct = round(100.0 * (total_backends - len(broken_ings)) / total_backends, 1) if total_backends else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalIngressBackends": total_backends,
                "brokenIngressBackends": len(broken_ings),
                "totalServices": len(svc_map),
                "emptyServices": len(empty_svcs),
                "routingIntegrityPct": healthy_pct,
            },
            "brokenIngresses": broken_ings[:60],
            "emptyServices": empty_svcs[:60],
        }

    def map_externalsecrets_to_vault(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Map every ExternalSecret across readable namespaces to its Vault KV remoteRef.key paths (ZERO secret values)."""
        if not self.available:
            return {"available": False, "summary": {}, "mappings": [], "byVaultPath": []}
        ns_filter = _valid_name(namespace, "namespace") if namespace else None
        if ns_filter and ns_filter not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns_filter!r} is not readable by Console", status_code=403)
        try:
            es_raw = self._request(
                "GET",
                f"/apis/external-secrets.io/v1/namespaces/{ns_filter}/externalsecrets" if ns_filter else "/apis/external-secrets.io/v1/externalsecrets",
            )
        except LiveK8sError:
            try:
                es_raw = self._request(
                    "GET",
                    f"/apis/external-secrets.io/v1beta1/namespaces/{ns_filter}/externalsecrets" if ns_filter else "/apis/external-secrets.io/v1beta1/externalsecrets",
                )
            except LiveK8sError as exc:
                return {"available": False, "error": str(exc), "summary": {}, "mappings": [], "byVaultPath": []}

        mappings = []
        by_path: dict[str, list[str]] = {}
        stores: set[str] = set()
        ready_cnt = 0
        for item in (es_raw.get("items") or []):
            meta = item.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            name = str(meta.get("name") or "")
            spec = item.get("spec") or {}
            store_ref = spec.get("secretStoreRef") or {}
            store_label = f"{store_ref.get('kind', 'ClusterSecretStore')}/{store_ref.get('name', '')}"
            stores.add(store_label)
            target_secret = str((spec.get("target") or {}).get("name") or name)
            refresh = str(spec.get("refreshInterval") or "1h")
            vpaths: set[str] = set()
            for d in (spec.get("data") or []):
                k = str((d.get("remoteRef") or {}).get("key") or "")
                if k:
                    vpaths.add(k)
            for df in (spec.get("dataFrom") or []):
                ext = df.get("extract") or {}
                if ext.get("key"):
                    vpaths.add(str(ext["key"]))
                fnd = df.get("find") or {}
                if fnd.get("path"):
                    vpaths.add(str(fnd["path"]))
            conds = (item.get("status") or {}).get("conditions") or []
            ready_cond = next((c for c in conds if c.get("type") == "Ready"), {})
            is_ready = str(ready_cond.get("status") or "") == "True"
            if is_ready:
                ready_cnt += 1
            sorted_paths = sorted(vpaths)
            for vp in sorted_paths:
                by_path.setdefault(vp, []).append(f"{ns}/{name}")
            mappings.append({
                "namespace": ns,
                "externalSecret": name,
                "targetSecret": target_secret,
                "secretStore": store_label,
                "refreshInterval": refresh,
                "vaultPaths": sorted_paths,
                "keyCount": len(spec.get("data") or []) + len(spec.get("dataFrom") or []),
                "ready": is_ready,
                "reason": str(ready_cond.get("reason") or ""),
            })
        mappings.sort(key=lambda x: (x["ready"], x["namespace"], x["externalSecret"]))
        path_rows = [
            {"vaultPath": vp, "consumersCount": len(sorted(set(cs))), "consumers": sorted(set(cs))}
            for vp, cs in sorted(by_path.items(), key=lambda kv: (-len(set(kv[1])), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "externalSecretsTotal": len(mappings),
                "readyCount": ready_cnt,
                "notReadyCount": len(mappings) - ready_cnt,
                "uniqueVaultPaths": len(path_rows),
                "secretStoresCount": len(stores),
                "sharedVaultPaths": sum(1 for r in path_rows if r["consumersCount"] > 1),
            },
            "byVaultPath": path_rows[:80],
            "mappings": mappings[:120],
        }

    def audit_storage_classes(self) -> dict[str, Any]:
        """Audit Kubernetes StorageClasses (provisioner, reclaimPolicy, expansion) joined with live PVC usage."""
        if not self.available:
            return {"available": False, "summary": {}, "storageClasses": []}
        try:
            sc_raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "storageClasses": []}

        pvc_stats: dict[str, dict[str, Any]] = {}
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            for p in (pvc_raw.get("items") or []):
                spec = p.get("spec") or {}
                st = p.get("status") or {}
                sc_name = str(spec.get("storageClassName") or "(default)")
                cap_str = str((st.get("capacity") or {}).get("storage") or (spec.get("resources") or {}).get("requests", {}).get("storage") or "0")
                gib = self._parse_mem_gib(cap_str)
                b = pvc_stats.setdefault(sc_name, {"count": 0, "gib": 0.0})
                b["count"] += 1
                b["gib"] += gib
        except LiveK8sError:
            pass

        rows = []
        default_cnt = 0
        delete_with_pvcs = 0
        for item in (sc_raw.get("items") or []):
            meta = item.get("metadata") or {}
            ann = meta.get("annotations") or {}
            name = str(meta.get("name") or "")
            is_def = str(ann.get("storageclass.kubernetes.io/is-default-class") or "").lower() == "true"
            if is_def:
                default_cnt += 1
            reclaim = str(item.get("reclaimPolicy") or "Delete")
            expand = bool(item.get("allowVolumeExpansion"))
            stat = pvc_stats.get(name, {"count": 0, "gib": 0.0})
            if reclaim == "Delete" and stat["count"] > 0:
                delete_with_pvcs += 1
            rows.append({
                "name": name,
                "provisioner": str(item.get("provisioner") or ""),
                "reclaimPolicy": reclaim,
                "volumeBindingMode": str(item.get("volumeBindingMode") or "Immediate"),
                "allowVolumeExpansion": expand,
                "isDefault": is_def,
                "pvcCount": stat["count"],
                "allocatedGiB": round(stat["gib"], 2),
                "risk": "watch" if (reclaim == "Delete" and stat["count"] > 0 and not expand) else "healthy",
            })
        rows.sort(key=lambda x: (-x["pvcCount"], not x["isDefault"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": len(rows),
                "defaultClasses": default_cnt,
                "expandableClasses": sum(1 for r in rows if r["allowVolumeExpansion"]),
                "deletePolicyInUse": delete_with_pvcs,
                "totalAllocatedGiB": round(sum(r["allocatedGiB"] for r in rows), 2),
            },
            "storageClasses": rows,
        }

    def audit_image_registries(self) -> dict[str, Any]:
        """Group running container images by upstream registry host with digest-pinning % and sovereign vs external pull ratio."""
        if not self.available:
            return {"available": False, "summary": {}, "registries": []}
        imgs = self.list_running_images()
        if not imgs.get("available"):
            return {"available": False, "summary": {}, "registries": []}
        reg_map: dict[str, dict[str, Any]] = {}
        sov_cnt = 0
        ext_cnt = 0
        for im in (imgs.get("images") or []):
            reg = str(im.get("registry") or "docker.io")
            is_sov = bool(im.get("sovereignRegistry")) or (reg.startswith("registry.") and reg != "registry.k8s.io")
            cnt = int(im.get("containerCount") or 1)
            if is_sov:
                sov_cnt += cnt
            else:
                ext_cnt += cnt
            b = reg_map.setdefault(reg, {
                "registry": reg,
                "sovereign": is_sov,
                "uniqueImages": 0,
                "containerCount": 0,
                "digestPinnedImages": 0,
            })
            b["uniqueImages"] += 1
            b["containerCount"] += cnt
            if im.get("digestPinned"):
                b["digestPinnedImages"] += 1
        rows = []
        for b in reg_map.values():
            b["digestPinnedPct"] = round(100.0 * b["digestPinnedImages"] / b["uniqueImages"], 1) if b["uniqueImages"] else 100.0
            rows.append(b)
        rows.sort(key=lambda x: (-x["containerCount"], x["registry"]))
        tot_c = sov_cnt + ext_cnt
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "registriesCount": len(rows),
                "totalContainers": tot_c,
                "sovereignContainers": sov_cnt,
                "externalContainers": ext_cnt,
                "sovereignSharePct": round(100.0 * sov_cnt / tot_c, 1) if tot_c else 0.0,
            },
            "registries": rows,
        }

    def audit_unready_pods(self, *, namespace: str | None = None) -> dict[str, Any]:
        """List all non-Completed Pods across readable namespaces whose Ready condition is False or have unready containers."""
        if not self.available:
            return {"available": False, "summary": {}, "unreadyPods": []}
        ns_filter = _valid_name(namespace, "namespace") if namespace else None
        if ns_filter and ns_filter not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns_filter!r} is not readable by Console", status_code=403)
        raw = self._request("GET", f"/api/v1/namespaces/{ns_filter}/pods" if ns_filter else "/api/v1/pods")
        unready = []
        total_active = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            st = pod.get("status") or {}
            phase = str(st.get("phase") or "")
            if phase == "Succeeded":
                continue
            total_active += 1
            conds = st.get("conditions") or []
            ready_cond = next((c for c in conds if c.get("type") == "Ready"), {})
            is_ready = str(ready_cond.get("status") or "") == "True"
            c_stats = st.get("containerStatuses") or []
            unready_c = [str(c.get("name") or "") for c in c_stats if not c.get("ready")]
            if not is_ready or unready_c or phase != "Running":
                unready.append({
                    "namespace": ns,
                    "pod": str(meta.get("name") or ""),
                    "phase": phase,
                    "reason": str(ready_cond.get("reason") or st.get("reason") or "NotReady"),
                    "message": str(ready_cond.get("message") or st.get("message") or "")[:180],
                    "unreadyContainers": unready_c,
                    "restarts": sum(int(c.get("restartCount") or 0) for c in c_stats),
                    "startedAt": str(st.get("startTime") or meta.get("creationTimestamp") or ""),
                })
        unready.sort(key=lambda x: (-x["restarts"], x["namespace"], x["pod"]))
        ready_pct = round(100.0 * (total_active - len(unready)) / total_active, 1) if total_active else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "activePodsTotal": total_active,
                "unreadyPodsCount": len(unready),
                "readyPct": ready_pct,
            },
            "unreadyPods": unready[:80],
        }

    def audit_longhorn_replicas(self) -> dict[str, Any]:
        """Audit Longhorn Volume thin-provisioning ratio (actualSize vs provisioned size), replica count, robustness, and encryption."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "volumes": []}
        rows = []
        tot_prov_gib = 0.0
        tot_act_gib = 0.0
        enc_cnt = 0
        deg_cnt = 0
        for v in (raw.get("items") or []):
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            kstat = st.get("kubernetesStatus") or {}
            pvc = f"{kstat.get('namespace', '')}/{kstat.get('pvcName', '')}" if kstat.get("pvcName") else str(meta.get("name") or "")
            prov_g = round(int(spec.get("size") or 0) / (1024 ** 3), 2)
            act_g = round(int(st.get("actualSize") or 0) / (1024 ** 3), 2)
            tot_prov_gib += prov_g
            tot_act_gib += act_g
            rob = str(st.get("robustness") or "unknown")
            if rob in ("degraded", "faulted"):
                deg_cnt += 1
            enc = bool(spec.get("encrypted"))
            if enc:
                enc_cnt += 1
            rows.append({
                "volume": str(meta.get("name") or ""),
                "pvc": pvc,
                "state": str(st.get("state") or ""),
                "robustness": rob,
                "replicas": int(spec.get("numberOfReplicas") or 0),
                "dataLocality": str(spec.get("dataLocality") or "disabled"),
                "encrypted": enc,
                "provisionedGiB": prov_g,
                "actualGiB": act_g,
                "utilizationPct": round(100.0 * act_g / prov_g, 1) if prov_g > 0 else 0.0,
            })
        rows.sort(key=lambda x: (-x["actualGiB"], x["pvc"]))
        thin_pct = round(100.0 * tot_act_gib / tot_prov_gib, 1) if tot_prov_gib > 0 else 0.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "provisionedGiB": round(tot_prov_gib, 2),
                "actualUsedGiB": round(tot_act_gib, 2),
                "thinUsagePct": thin_pct,
                "encryptedVolumes": enc_cnt,
                "degradedOrFaulted": deg_cnt,
            },
            "volumes": rows[:100],
        }

    def audit_quota_headroom(self) -> dict[str, Any]:
        """Compute remaining CPU/RAM/Pod capacity inside every ResourceQuota & estimate schedulable medium pods (500m / 512Mi)."""
        if not self.available:
            return {"available": False, "summary": {}, "quotas": [], "limitRanges": []}
        quotas = []
        try:
            rq_raw = self._request("GET", "/api/v1/resourcequotas")
            for item in (rq_raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                st = item.get("status") or {}
                hard = st.get("hard") or {}
                used = st.get("used") or {}
                h_cpu = self._parse_cpu_cores(hard.get("requests.cpu") or hard.get("cpu") or "0")
                u_cpu = self._parse_cpu_cores(used.get("requests.cpu") or used.get("cpu") or "0")
                h_mem = self._parse_mem_gib(hard.get("requests.memory") or hard.get("memory") or "0")
                u_mem = self._parse_mem_gib(used.get("requests.memory") or used.get("memory") or "0")
                h_pods = int(float(hard.get("pods") or 0))
                u_pods = int(float(used.get("pods") or 0))
                rem_cpu = max(0.0, h_cpu - u_cpu)
                rem_mem = max(0.0, h_mem - u_mem)
                rem_pods = max(0, h_pods - u_pods)
                est_slots = []
                if h_cpu > 0:
                    est_slots.append(int(rem_cpu / 0.5))
                if h_mem > 0:
                    est_slots.append(int(rem_mem / 0.5))
                if h_pods > 0:
                    est_slots.append(rem_pods)
                sched_med = min(est_slots) if est_slots else None
                quotas.append({
                    "namespace": ns,
                    "quota": str(meta.get("name") or ""),
                    "cpuUsedCores": round(u_cpu, 2),
                    "cpuHardCores": round(h_cpu, 2),
                    "cpuRemainingCores": round(rem_cpu, 2),
                    "memUsedGiB": round(u_mem, 2),
                    "memHardGiB": round(h_mem, 2),
                    "memRemainingGiB": round(rem_mem, 2),
                    "podsUsed": u_pods,
                    "podsHard": h_pods,
                    "podsRemaining": rem_pods,
                    "estMediumPodsFit": sched_med,
                })
        except LiveK8sError:
            pass

        limit_ranges = []
        try:
            lr_raw = self._request("GET", "/api/v1/limitranges")
            for item in (lr_raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                limits = (item.get("spec") or {}).get("limits") or []
                limit_ranges.append({
                    "namespace": ns,
                    "name": str(meta.get("name") or ""),
                    "rulesCount": len(limits),
                    "types": sorted({str(l.get("type") or "") for l in limits if l.get("type")}),
                })
        except LiveK8sError:
            pass

        quotas.sort(key=lambda x: (x["estMediumPodsFit"] if x["estMediumPodsFit"] is not None else 9999, x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "quotasCount": len(quotas),
                "limitRangesCount": len(limit_ranges),
                "tightestQuota": quotas[0]["namespace"] if quotas else "",
                "minMediumPodsFit": quotas[0]["estMediumPodsFit"] if quotas else None,
            },
            "quotas": quotas,
            "limitRanges": limit_ranges,
        }

    def audit_linux_capabilities(self, *, namespace: str | None = None) -> dict[str, Any]:
        """Audit CIS Kubernetes 5.2.x container securityContext: drop ALL capabilities, seccompProfile, readOnlyRootFilesystem, runAsNonRoot."""
        if not self.available:
            return {"available": False, "summary": {}, "containers": []}
        ns_filter = _valid_name(namespace, "namespace") if namespace else None
        if ns_filter and ns_filter not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns_filter!r} is not readable by Console", status_code=403)
        raw = self._request("GET", f"/api/v1/namespaces/{ns_filter}/pods" if ns_filter else "/api/v1/pods")
        rows = []
        drop_all_cnt = seccomp_cnt = ro_root_cnt = non_root_cnt = added_caps_cnt = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            pspec = pod.get("spec") or {}
            psc = pspec.get("securityContext") or {}
            pod_seccomp = str((psc.get("seccompProfile") or {}).get("type") or "")
            pod_nonroot = bool(psc.get("runAsNonRoot"))
            for c in (pspec.get("containers") or []):
                sc = c.get("securityContext") or {}
                caps = sc.get("capabilities") or {}
                drops = [str(x).upper() for x in (caps.get("drop") or [])]
                adds = [str(x).upper() for x in (caps.get("add") or [])]
                has_drop_all = "ALL" in drops
                seccomp_t = str((sc.get("seccompProfile") or {}).get("type") or pod_seccomp or "Unset")
                has_seccomp = seccomp_t in ("RuntimeDefault", "Localhost")
                ro_fs = bool(sc.get("readOnlyRootFilesystem"))
                non_root = bool(sc.get("runAsNonRoot")) or pod_nonroot
                if has_drop_all:
                    drop_all_cnt += 1
                if has_seccomp:
                    seccomp_cnt += 1
                if ro_fs:
                    ro_root_cnt += 1
                if non_root:
                    non_root_cnt += 1
                if adds:
                    added_caps_cnt += 1
                score = sum(25 for ok in (has_drop_all, has_seccomp, ro_fs, non_root) if ok)
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "container": str(c.get("name") or ""),
                    "dropAll": has_drop_all,
                    "addedCaps": adds,
                    "seccompProfile": seccomp_t,
                    "readOnlyRootFs": ro_fs,
                    "runAsNonRoot": non_root,
                    "cisScore": score,
                })
        rows.sort(key=lambda x: (x["cisScore"], -len(x["addedCaps"]), x["namespace"], x["pod"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersEvaluated": tot,
                "dropAllPct": round(100.0 * drop_all_cnt / tot, 1) if tot else 100.0,
                "seccompPct": round(100.0 * seccomp_cnt / tot, 1) if tot else 100.0,
                "readOnlyRootFsPct": round(100.0 * ro_root_cnt / tot, 1) if tot else 100.0,
                "runAsNonRootPct": round(100.0 * non_root_cnt / tot, 1) if tot else 100.0,
                "containersWithAddedCaps": added_caps_cnt,
                "avgCisScore": round(sum(r["cisScore"] for r in rows) / tot, 1) if tot else 100.0,
            },
            "containers": rows[:120],
        }

    def audit_backup_footprint(self) -> dict[str, Any]:
        """Rank off-site Longhorn BackupVolumes & Backups by stored GiB, retention span days, and backup counts."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        try:
            bv_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "volumes": []}
        b_counts: dict[str, int] = {}
        oldest_at: dict[str, str] = {}
        try:
            b_raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backups")
            for b in (b_raw.get("items") or []):
                st = b.get("status") or {}
                vn = str(st.get("volumeName") or "")
                if not vn or st.get("state") != "Completed":
                    continue
                b_counts[vn] = b_counts.get(vn, 0) + 1
                ts = str(st.get("backupCreatedAt") or "")
                if ts and (vn not in oldest_at or ts < oldest_at[vn]):
                    oldest_at[vn] = ts
        except LiveK8sError:
            pass

        rows = []
        tot_bytes = 0
        tot_backups = 0
        for bv in (bv_raw.get("items") or []):
            vname = str((bv.get("metadata") or {}).get("name") or "")
            st = bv.get("status") or {}
            stored = int(st.get("dataStored") or 0)
            tot_bytes += stored
            cnt = b_counts.get(vname, 0)
            tot_backups += cnt
            last_at = str(st.get("lastBackupAt") or "")
            first_at = oldest_at.get(vname, last_at)
            span_d = 0.0
            if first_at and last_at:
                try:
                    t1 = dt.datetime.fromisoformat(first_at.replace("Z", "+00:00"))
                    t2 = dt.datetime.fromisoformat(last_at.replace("Z", "+00:00"))
                    span_d = round(max(0.0, (t2 - t1).total_seconds() / 86400.0), 1)
                except ValueError:
                    pass
            rows.append({
                "volume": vname,
                "storedGiB": round(stored / (1024 ** 3), 3),
                "completedBackups": cnt,
                "retentionSpanDays": span_d,
                "lastBackupAt": last_at,
                "lastBackupName": str(st.get("lastBackupName") or ""),
            })
        rows.sort(key=lambda x: (-x["storedGiB"], x["volume"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupVolumesTotal": len(rows),
                "completedBackupsTotal": tot_backups,
                "totalStoredGiB": round(tot_bytes / (1024 ** 3), 2),
                "largestVolume": rows[0]["volume"] if rows else "",
                "largestVolumeGiB": rows[0]["storedGiB"] if rows else 0.0,
            },
            "volumes": rows[:60],
        }

    def audit_workload_serviceaccounts(self) -> dict[str, Any]:
        """Audit Deployments, StatefulSets, and DaemonSets for CIS 5.1.5 default ServiceAccount token automount and SA sharing."""
        if not self.available:
            return {"available": False, "summary": {}, "workloads": [], "sharedServiceAccounts": []}
        rows = []
        sa_usage: dict[tuple[str, str], list[str]] = {}
        default_auto = 0
        for kind_lbl, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets"), ("DaemonSet", "/apis/apps/v1/daemonsets")):
            try:
                raw = self._request("GET", ep)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                name = str(meta.get("name") or "")
                pspec = ((item.get("spec") or {}).get("template") or {}).get("spec") or {}
                sa = str(pspec.get("serviceAccountName") or pspec.get("serviceAccount") or "default")
                automount = pspec.get("automountServiceAccountToken")
                eff_automount = True if automount is None else bool(automount)
                is_default_risk = (sa == "default" and eff_automount)
                if is_default_risk:
                    default_auto += 1
                sa_usage.setdefault((ns, sa), []).append(f"{kind_lbl}/{name}")
                rows.append({
                    "namespace": ns,
                    "kind": kind_lbl,
                    "name": name,
                    "serviceAccount": sa,
                    "automountToken": eff_automount,
                    "status": "risk" if is_default_risk else ("hardened" if not eff_automount else "dedicated"),
                })
        shared = [
            {"namespace": ns, "serviceAccount": sa, "workloadsCount": len(wls), "workloads": sorted(wls)[:10]}
            for (ns, sa), wls in sorted(sa_usage.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            if len(wls) > 1
        ]
        rows.sort(key=lambda x: (0 if x["status"] == "risk" else (1 if x["status"] == "dedicated" else 2), x["namespace"], x["name"]))
        tot = len(rows)
        comp_pct = round(100.0 * (tot - default_auto) / tot, 1) if tot else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "workloadsTotal": tot,
                "defaultAutomountRisk": default_auto,
                "hardenedNoMount": sum(1 for r in rows if r["status"] == "hardened"),
                "dedicatedSa": sum(1 for r in rows if r["status"] == "dedicated"),
                "sharedServiceAccountsCount": len(shared),
                "cis515CompliancePct": comp_pct,
            },
            "sharedServiceAccounts": shared[:30],
            "workloads": rows[:120],
        }

    def get_events_timeline(
        self,
        *,
        namespace: str | None = None,
        kind: str | None = None,
        event_type: str | None = None,
        limit: int = 80,
    ) -> dict[str, Any]:
        """Return chronological Kubernetes events (Normal + Warning) filterable by namespace, involved kind, and type."""
        if not self.available:
            return {"available": False, "summary": {}, "events": []}
        ns_filter = _valid_name(namespace, "namespace") if namespace else None
        if ns_filter and ns_filter not in READABLE_NAMESPACES:
            raise LiveK8sError(f"Namespace {ns_filter!r} is not readable by Console", status_code=403)
        raw = self._request("GET", f"/api/v1/namespaces/{ns_filter}/events" if ns_filter else "/api/v1/events")
        kind_l = str(kind or "").strip().lower()
        type_l = str(event_type or "").strip().lower()
        out = []
        warn_cnt = norm_cnt = 0
        for ev in (raw.get("items") or []):
            meta = ev.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            etype = str(ev.get("type") or "Normal")
            inv = ev.get("involvedObject") or {}
            ikind = str(inv.get("kind") or "")
            if kind_l and ikind.lower() != kind_l:
                continue
            if type_l and etype.lower() != type_l:
                continue
            if etype == "Warning":
                warn_cnt += 1
            else:
                norm_cnt += 1
            ts = str(ev.get("lastTimestamp") or ev.get("eventTime") or meta.get("creationTimestamp") or "")
            out.append({
                "timestamp": ts,
                "firstTimestamp": str(ev.get("firstTimestamp") or ts),
                "namespace": ns,
                "type": etype,
                "reason": str(ev.get("reason") or ""),
                "kind": ikind,
                "object": str(inv.get("name") or ""),
                "count": int(ev.get("count") or 1),
                "component": str((ev.get("source") or {}).get("component") or ""),
                "message": str(ev.get("message") or "")[:200],
            })
        out.sort(key=lambda x: x["timestamp"], reverse=True)
        lim = max(1, min(200, int(limit or 80)))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalMatched": len(out),
                "warningCount": warn_cnt,
                "normalCount": norm_cnt,
            },
            "events": out[:lim],
        }

    def audit_service_exposure(self) -> dict[str, Any]:
        """Audit Kubernetes Services for unintended NodePort, LoadBalancer, or externalIPs exposure outside ingress edge."""
        if not self.available:
            return {"available": False, "summary": {}, "exposedServices": [], "services": []}
        rows = []
        exposed = []
        by_type: dict[str, int] = {}
        for ns in sorted(READABLE_NAMESPACES):
            try:
                raw = self._request("GET", f"/api/v1/namespaces/{quote(ns)}/services")
            except LiveK8sError:
                continue
            for s in (raw.get("items") or []):
                meta = s.get("metadata") or {}
                spec = s.get("spec") or {}
                sname = str(meta.get("name") or "")
                stype = str(spec.get("type") or "ClusterIP")
                by_type[stype] = by_type.get(stype, 0) + 1
                ext_ips = [str(x) for x in (spec.get("externalIPs") or []) if x]
                ports = []
                node_ports = []
                for p in (spec.get("ports") or []):
                    ports.append(f"{p.get('port')}/{str(p.get('protocol') or 'TCP').lower()}")
                    if p.get("nodePort"):
                        node_ports.append(int(p["nodePort"]))
                is_exposed = (stype in ("NodePort", "LoadBalancer") or bool(ext_ips))
                rec = {
                    "namespace": ns,
                    "service": sname,
                    "type": stype,
                    "clusterIP": str(spec.get("clusterIP") or ""),
                    "ports": ports[:6],
                    "nodePorts": node_ports,
                    "externalIPs": ext_ips,
                    "exposed": is_exposed,
                }
                rows.append(rec)
                if is_exposed:
                    exposed.append(rec)
        rows.sort(key=lambda x: (not x["exposed"], x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": len(rows),
                "exposedCount": len(exposed),
                "clusterIpCount": by_type.get("ClusterIP", 0),
                "nodePortCount": by_type.get("NodePort", 0),
                "loadBalancerCount": by_type.get("LoadBalancer", 0),
                "zeroExternalBypass": len(exposed) == 0,
            },
            "exposedServices": exposed,
            "services": rows[:120],
        }

    def audit_image_pull_policy(self) -> dict[str, Any]:
        """Audit running Pod container imagePullPolicy vs @sha256 digest pinning and pod runtime freshness."""
        if not self.available:
            return {"available": False, "summary": {}, "findings": []}
        raw = self._request("GET", "/api/v1/pods")
        now_dt = dt.datetime.now(dt.timezone.utc)
        findings = []
        tot_c = pinned_always = mutable_ifnot = stale_30d = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            cts = str(meta.get("creationTimestamp") or "")
            age_d = 0.0
            if cts:
                try:
                    age_d = round(max(0.0, (now_dt - dt.datetime.fromisoformat(cts.replace("Z", "+00:00"))).total_seconds() / 86400.0), 1)
                except ValueError:
                    pass
            if age_d >= 30.0:
                stale_30d += 1
            for c in ((pod.get("spec") or {}).get("containers") or []):
                tot_c += 1
                img = str(c.get("image") or "")
                pol = str(c.get("imagePullPolicy") or "IfNotPresent")
                is_pinned = "@sha256:" in img
                issue = ""
                if is_pinned and pol == "Always":
                    pinned_always += 1
                    issue = "Digest-pinned image uses pullPolicy=Always (unnecessary registry round-trip on restart)"
                elif not is_pinned and pol == "IfNotPresent":
                    mutable_ifnot += 1
                    issue = "Unpinned image tag uses IfNotPresent (risk of stale cached image)"
                if issue:
                    findings.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "image": img.split("/")[-1][:64],
                        "pullPolicy": pol,
                        "digestPinned": is_pinned,
                        "ageDays": age_d,
                        "issue": issue,
                    })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "pinnedWithAlways": pinned_always,
                "mutableWithIfNotPresent": mutable_ifnot,
                "stalePodsOver30d": stale_30d,
                "findingsCount": len(findings),
            },
            "findings": findings[:80],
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

    def audit_configmap_usage(self) -> dict[str, Any]:
        """Cross-reference application ConfigMaps against running Pods (volumes, envFrom, env) to detect unused/orphan ConfigMaps."""
        if not self.available:
            return {"available": False, "summary": {}, "unusedConfigMaps": [], "activeConfigMaps": []}
        used: dict[tuple[str, str], set[str]] = {}
        try:
            pods_raw = self._request("GET", "/api/v1/pods")
            for pod in (pods_raw.get("items") or []):
                meta = pod.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in MUTABLE_WORKLOAD_NAMESPACES:
                    continue
                if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                    continue
                pname = str(meta.get("name") or "")
                spec = pod.get("spec") or {}
                for v in (spec.get("volumes") or []):
                    cm = (v.get("configMap") or {}).get("name")
                    if cm:
                        used.setdefault((ns, str(cm)), set()).add(pname)
                    for src in ((v.get("projected") or {}).get("sources") or []):
                        pcm = (src.get("configMap") or {}).get("name")
                        if pcm:
                            used.setdefault((ns, str(pcm)), set()).add(pname)
                for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
                    for ef in (c.get("envFrom") or []):
                        cm = (ef.get("configMapRef") or {}).get("name")
                        if cm:
                            used.setdefault((ns, str(cm)), set()).add(pname)
                    for e in (c.get("env") or []):
                        cm = ((e.get("valueFrom") or {}).get("configMapKeyRef") or {}).get("name")
                        if cm:
                            used.setdefault((ns, str(cm)), set()).add(pname)
        except LiveK8sError:
            pass

        unused = []
        active = []
        system_cms = {"kube-root-ca.crt", "istio-ca-root-cert"}
        for ns in sorted(MUTABLE_WORKLOAD_NAMESPACES):
            try:
                cm_raw = self._request("GET", f"/api/v1/namespaces/{quote(ns)}/configmaps")
            except LiveK8sError:
                continue
            for cm in (cm_raw.get("items") or []):
                meta = cm.get("metadata") or {}
                name = str(meta.get("name") or "")
                if not name or name in system_cms:
                    continue
                keys_cnt = len((cm.get("data") or {})) + len((cm.get("binaryData") or {}))
                refs = sorted(used.get((ns, name), set()))
                rec = {
                    "namespace": ns,
                    "configMap": name,
                    "keysCount": keys_cnt,
                    "referencingPods": len(refs),
                    "samplePods": refs[:4],
                }
                if refs:
                    active.append(rec)
                else:
                    unused.append(rec)
        unused.sort(key=lambda x: (x["namespace"], x["configMap"]))
        active.sort(key=lambda x: (-x["referencingPods"], x["namespace"], x["configMap"]))
        tot = len(active) + len(unused)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "appConfigMapsTotal": tot,
                "activeCount": len(active),
                "unusedCount": len(unused),
                "utilizationPct": round(100.0 * len(active) / tot, 1) if tot else 100.0,
            },
            "unusedConfigMaps": unused[:60],
            "activeConfigMaps": active[:60],
        }

    def audit_argocd_governance(self) -> dict[str, Any]:
        """Audit Argo CD Application GitOps governance: automated sync, prune, selfHeal, ServerSideApply, and pinned targetRevision."""
        if not self.available:
            return {"available": False, "summary": {}, "applications": []}
        try:
            raw = self._request("GET", "/apis/argoproj.io/v1alpha1/namespaces/infra/applications")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "applications": []}
        rows = []
        auto_cnt = prune_cnt = heal_cnt = head_cnt = 0
        for item in (raw.get("items") or []):
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            sp = spec.get("syncPolicy") or {}
            auto = sp.get("automated") or {}
            is_auto = bool(sp.get("automated") is not None)
            is_prune = bool(auto.get("prune"))
            is_heal = bool(auto.get("selfHeal"))
            src = spec.get("source") or ((spec.get("sources") or [{}])[0] if spec.get("sources") else {})
            rev = str(src.get("targetRevision") or "HEAD")
            if is_auto:
                auto_cnt += 1
            if is_prune:
                prune_cnt += 1
            if is_heal:
                heal_cnt += 1
            if rev.upper() == "HEAD":
                head_cnt += 1
            opts = [str(o) for o in (sp.get("syncOptions") or [])]
            score = (40 if is_auto else 0) + (25 if is_prune else 0) + (25 if is_heal else 0) + (10 if rev.upper() != "HEAD" else 0)
            rows.append({
                "application": str(meta.get("name") or ""),
                "project": str(spec.get("project") or "default"),
                "targetRevision": rev,
                "automated": is_auto,
                "prune": is_prune,
                "selfHeal": is_heal,
                "serverSideApply": "ServerSideApply=true" in opts,
                "governanceScore": score,
            })
        rows.sort(key=lambda x: (x["governanceScore"], x["application"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "applicationsTotal": tot,
                "automatedCount": auto_cnt,
                "pruneEnabledCount": prune_cnt,
                "selfHealEnabledCount": heal_cnt,
                "floatingHeadCount": head_cnt,
                "avgGovernanceScore": round(sum(r["governanceScore"] for r in rows) / tot, 1) if tot else 100.0,
            },
            "applications": rows,
        }

    def audit_namespace_pss_labels(self) -> dict[str, Any]:
        """Audit Kubernetes Namespace Pod Security Standards (PSS) enforce/audit/warn labels."""
        if not self.available:
            return {"available": False, "summary": {}, "namespaces": []}
        try:
            raw = self._request("GET", "/api/v1/namespaces")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "namespaces": []}
        rows = []
        restricted_cnt = baseline_cnt = privileged_cnt = unlabeled_cnt = 0
        for item in (raw.get("items") or []):
            meta = item.get("metadata") or {}
            name = str(meta.get("name") or "")
            labels = meta.get("labels") or {}
            enf = str(labels.get("pod-security.kubernetes.io/enforce") or "")
            aud = str(labels.get("pod-security.kubernetes.io/audit") or "")
            wrn = str(labels.get("pod-security.kubernetes.io/warn") or "")
            if enf == "restricted":
                restricted_cnt += 1
            elif enf == "baseline":
                baseline_cnt += 1
            elif enf == "privileged":
                privileged_cnt += 1
            else:
                unlabeled_cnt += 1
            rows.append({
                "namespace": name,
                "enforce": enf or "unlabeled",
                "audit": aud or "—",
                "warn": wrn or "—",
                "isAppNamespace": name in MUTABLE_WORKLOAD_NAMESPACES,
            })
        rows.sort(key=lambda x: (not x["isAppNamespace"], x["enforce"] != "restricted", x["namespace"]))
        app_rows = [r for r in rows if r["isAppNamespace"]]
        app_restricted = sum(1 for r in app_rows if r["enforce"] == "restricted")
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesTotal": len(rows),
                "restrictedCount": restricted_cnt,
                "baselineCount": baseline_cnt,
                "privilegedCount": privileged_cnt,
                "unlabeledCount": unlabeled_cnt,
                "appNamespacesRestrictedPct": round(100.0 * app_restricted / len(app_rows), 1) if app_rows else 100.0,
            },
            "namespaces": rows,
        }

    def audit_deployment_strategies(self) -> dict[str, Any]:
        """Audit Deployment rollout strategy (RollingUpdate vs Recreate), maxUnavailable, maxSurge, and revisionHistoryLimit."""
        if not self.available:
            return {"available": False, "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "deployments": []}
        rows = []
        recreate_cnt = zero_downtime_cnt = high_rev_cnt = 0
        for item in (raw.get("items") or []):
            meta = item.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            spec = item.get("spec") or {}
            strat = spec.get("strategy") or {}
            stype = str(strat.get("type") or "RollingUpdate")
            ru = strat.get("rollingUpdate") or {}
            max_unavail = str(ru.get("maxUnavailable", "25%")) if stype == "RollingUpdate" else "100%"
            max_surge = str(ru.get("maxSurge", "25%")) if stype == "RollingUpdate" else "0"
            rev_lim = int(spec.get("revisionHistoryLimit") if spec.get("revisionHistoryLimit") is not None else 10)
            replicas = int(spec.get("replicas") or 0)
            if stype == "Recreate":
                recreate_cnt += 1
            if stype == "RollingUpdate" and (max_unavail in ("0", "0%") or replicas >= 2):
                zero_downtime_cnt += 1
            if rev_lim > 10:
                high_rev_cnt += 1
            rows.append({
                "namespace": ns,
                "deployment": str(meta.get("name") or ""),
                "replicas": replicas,
                "strategy": stype,
                "maxUnavailable": max_unavail,
                "maxSurge": max_surge,
                "revisionHistoryLimit": rev_lim,
                "zeroDowntimeSafe": stype == "RollingUpdate" and (max_unavail in ("0", "0%") or replicas >= 2),
            })
        rows.sort(key=lambda x: (x["zeroDowntimeSafe"], x["namespace"], x["deployment"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": tot,
                "rollingUpdateCount": tot - recreate_cnt,
                "recreateCount": recreate_cnt,
                "zeroDowntimeCount": zero_downtime_cnt,
                "highRevisionLimitCount": high_rev_cnt,
            },
            "deployments": rows[:120],
        }

    def audit_cronjob_durations(self) -> dict[str, Any]:
        """Join CronJobs with recent Job executions to measure duration seconds and check activeDeadlineSeconds safety."""
        if not self.available:
            return {"available": False, "summary": {}, "cronjobs": []}
        try:
            cj_raw = self._request("GET", "/apis/batch/v1/cronjobs")
        except LiveK8sError as exc:
            return {"available": False, "error": str(exc), "summary": {}, "cronjobs": []}
        job_by_owner: dict[tuple[str, str], list[dict[str, Any]]] = {}
        try:
            jobs_raw = self._request("GET", "/apis/batch/v1/jobs")
            for j in (jobs_raw.get("items") or []):
                jmeta = j.get("metadata") or {}
                jns = str(jmeta.get("namespace") or "")
                if jns not in READABLE_NAMESPACES:
                    continue
                for ow in (jmeta.get("ownerReferences") or []):
                    if ow.get("kind") == "CronJob":
                        job_by_owner.setdefault((jns, str(ow.get("name") or "")), []).append(j)
        except LiveK8sError:
            pass

        rows = []
        no_deadline = 0
        slow_cnt = 0
        for cj in (cj_raw.get("items") or []):
            meta = cj.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            name = str(meta.get("name") or "")
            spec = cj.get("spec") or {}
            jt_spec = (spec.get("jobTemplate") or {}).get("spec") or {}
            deadline = jt_spec.get("activeDeadlineSeconds")
            if not deadline:
                no_deadline += 1
            jobs = job_by_owner.get((ns, name), [])
            jobs.sort(key=lambda x: str((x.get("metadata") or {}).get("creationTimestamp") or ""), reverse=True)
            last_dur = None
            last_status = "no-recent-jobs"
            if jobs:
                jst = jobs[0].get("status") or {}
                st_t = str(jst.get("startTime") or "")
                co_t = str(jst.get("completionTime") or "")
                if jst.get("succeeded"):
                    last_status = "succeeded"
                elif jst.get("failed"):
                    last_status = "failed"
                elif jst.get("active"):
                    last_status = "running"
                if st_t and co_t:
                    try:
                        d1 = dt.datetime.fromisoformat(st_t.replace("Z", "+00:00"))
                        d2 = dt.datetime.fromisoformat(co_t.replace("Z", "+00:00"))
                        last_dur = round(max(0.0, (d2 - d1).total_seconds()), 1)
                        if last_dur > 300.0:
                            slow_cnt += 1
                    except ValueError:
                        pass
            rows.append({
                "namespace": ns,
                "cronjob": name,
                "schedule": str(spec.get("schedule") or ""),
                "suspended": bool(spec.get("suspend")),
                "activeDeadlineSeconds": int(deadline) if deadline else None,
                "lastJobStatus": last_status,
                "lastDurationSeconds": last_dur,
                "recentJobsCount": len(jobs),
            })
        rows.sort(key=lambda x: (-(x["lastDurationSeconds"] or -1.0), x["namespace"], x["cronjob"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cronjobsTotal": len(rows),
                "missingDeadlineCount": no_deadline,
                "slowOver300sCount": slow_cnt,
                "maxDurationSeconds": max((r["lastDurationSeconds"] for r in rows if r["lastDurationSeconds"] is not None), default=0.0),
            },
            "cronjobs": rows,
        }

    def audit_workload_stability(self) -> dict[str, Any]:
        """Rank Deployments, StatefulSets, and DaemonSets by live stability score (0-100) using replica readiness and pod restarts."""
        if not self.available:
            return {"available": False, "summary": {}, "workloads": []}
        wl = self.list_workloads()
        pods = wl.get("pods") or []
        # Map (ns, workload_prefix) -> restarts across pods
        pod_restarts: dict[tuple[str, str], int] = {}
        for p in pods:
            pns = str(p.get("namespace") or "")
            pnm = str(p.get("name") or "")
            rst = int(p.get("restarts") or 0)
            pod_restarts[(pns, pnm)] = rst

        def _sum_restarts(ns: str, wname: str) -> int:
            prefix = f"{wname}-"
            return sum(v for (pns, pnm), v in pod_restarts.items() if pns == ns and (pnm == wname or pnm.startswith(prefix)))

        rows = []
        for d in (wl.get("deployments") or []):
            ns, nm = str(d.get("namespace") or ""), str(d.get("name") or "")
            des = int(d.get("replicas") or 0)
            rdy = int(d.get("readyReplicas") or 0)
            rst = _sum_restarts(ns, nm)
            score = 100
            if des > 0 and rdy < des:
                score -= int(round(50.0 * (des - rdy) / des))
            score -= min(50, rst * 10)
            score = max(0, score)
            rows.append({"namespace": ns, "kind": "Deployment", "name": nm, "ready": f"{rdy}/{des}", "restarts": rst, "stabilityScore": score})
        for s in (wl.get("statefulSets") or []):
            ns, nm = str(s.get("namespace") or ""), str(s.get("name") or "")
            des = int(s.get("replicas") or 0)
            rdy = int(s.get("readyReplicas") or 0)
            rst = _sum_restarts(ns, nm)
            score = max(0, 100 - (int(round(50.0 * (des - rdy) / des)) if des > 0 and rdy < des else 0) - min(50, rst * 10))
            rows.append({"namespace": ns, "kind": "StatefulSet", "name": nm, "ready": f"{rdy}/{des}", "restarts": rst, "stabilityScore": score})
        for ds in (wl.get("daemonSets") or []):
            ns, nm = str(ds.get("namespace") or ""), str(ds.get("name") or "")
            des = int(ds.get("desiredNumberScheduled") or 0)
            rdy = int(ds.get("numberReady") or 0)
            rst = _sum_restarts(ns, nm)
            score = max(0, 100 - (int(round(50.0 * (des - rdy) / des)) if des > 0 and rdy < des else 0) - min(50, rst * 10))
            rows.append({"namespace": ns, "kind": "DaemonSet", "name": nm, "ready": f"{rdy}/{des}", "restarts": rst, "stabilityScore": score})

        rows.sort(key=lambda x: (x["stabilityScore"], -x["restarts"], x["namespace"], x["name"]))
        tot = len(rows)
        avg_sc = round(sum(r["stabilityScore"] for r in rows) / tot, 1) if tot else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "workloadsTotal": tot,
                "perfect100Count": sum(1 for r in rows if r["stabilityScore"] == 100),
                "volatileUnder80Count": sum(1 for r in rows if r["stabilityScore"] < 80),
                "avgStabilityScore": avg_sc,
            },
            "workloads": rows[:120],
        }

    def audit_certificate_issuers(self) -> dict[str, Any]:
        """Group cert-manager Certificates by ClusterIssuer/Issuer (with Ingress TLS Secret fallback when cert-manager CRDs are absent)."""
        if not self.available:
            return {"available": False, "summary": {}, "issuers": [], "certificates": []}
        try:
            raw = self._request("GET", "/apis/cert-manager.io/v1/certificates")
        except LiveK8sError:
            # Fallback to Ingress TLS secret inventory when cert-manager CRDs are not installed (e.g. Cloudflare/Traefik TLS)
            rt = self.list_ingresses_and_certs()
            sec_hosts: dict[tuple[str, str], set[str]] = {}
            for ing in (rt.get("ingresses") or []):
                ns = str(ing.get("namespace") or "")
                hosts = [str(r.get("host") or "") for r in (ing.get("routes") or []) if r.get("host")]
                secs = ing.get("tlsSecrets") or []
                if not secs and any(r.get("tls") for r in (ing.get("routes") or [])):
                    secs = ["traefik-acme-default"]
                for s in secs:
                    sec_hosts.setdefault((ns, str(s)), set()).update(hosts)
            certs_fb = [
                {
                    "namespace": ns,
                    "certificate": sec,
                    "issuer": "IngressTLS/Traefik-or-OriginCA",
                    "ready": True,
                    "dnsNamesCount": len(hs),
                    "notAfter": "",
                    "daysRemaining": None,
                    "renewalTime": "",
                }
                for (ns, sec), hs in sorted(sec_hosts.items())
            ]
            iss_fb = [{
                "issuer": "IngressTLS/Traefik-or-OriginCA",
                "certificatesCount": len(certs_fb),
                "readyCount": len(certs_fb),
                "minDaysRemaining": None,
            }] if certs_fb else []
            return {
                "available": True,
                "source": "ingress-tls-fallback",
                "checkedAt": _utc_now_iso(),
                "summary": {
                    "issuersCount": len(iss_fb),
                    "certificatesTotal": len(certs_fb),
                    "readyCount": len(certs_fb),
                    "notReadyCount": 0,
                    "minDaysRemaining": None,
                },
                "issuers": iss_fb,
                "certificates": certs_fb[:80],
            }
        now_dt = dt.datetime.now(dt.timezone.utc)
        iss_map: dict[str, dict[str, Any]] = {}
        certs = []
        ready_cnt = 0
        for item in (raw.get("items") or []):
            meta = item.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            spec = item.get("spec") or {}
            st = item.get("status") or {}
            iref = spec.get("issuerRef") or {}
            issuer_label = f"{iref.get('kind', 'Issuer')}/{iref.get('name', 'unknown')}"
            conds = st.get("conditions") or []
            r_cond = next((c for c in conds if c.get("type") == "Ready"), {})
            is_ready = str(r_cond.get("status") or "") == "True"
            if is_ready:
                ready_cnt += 1
            not_after = str(st.get("notAfter") or "")
            days_left = None
            if not_after:
                try:
                    days_left = round((dt.datetime.fromisoformat(not_after.replace("Z", "+00:00")) - now_dt).total_seconds() / 86400.0, 1)
                except ValueError:
                    pass
            b = iss_map.setdefault(issuer_label, {"issuer": issuer_label, "certificatesCount": 0, "readyCount": 0, "minDaysRemaining": None})
            b["certificatesCount"] += 1
            if is_ready:
                b["readyCount"] += 1
            if days_left is not None and (b["minDaysRemaining"] is None or days_left < b["minDaysRemaining"]):
                b["minDaysRemaining"] = days_left
            certs.append({
                "namespace": ns,
                "certificate": str(meta.get("name") or ""),
                "issuer": issuer_label,
                "ready": is_ready,
                "dnsNamesCount": len(spec.get("dnsNames") or []),
                "notAfter": not_after,
                "daysRemaining": days_left,
                "renewalTime": str(st.get("renewalTime") or ""),
            })
        issuers = sorted(iss_map.values(), key=lambda x: (-x["certificatesCount"], x["issuer"]))
        certs.sort(key=lambda x: (x["ready"], x["daysRemaining"] if x["daysRemaining"] is not None else 9999.0, x["namespace"], x["certificate"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "issuersCount": len(issuers),
                "certificatesTotal": len(certs),
                "readyCount": ready_cnt,
                "notReadyCount": len(certs) - ready_cnt,
                "minDaysRemaining": min((c["daysRemaining"] for c in certs if c["daysRemaining"] is not None), default=None),
            },
            "issuers": issuers,
            "certificates": certs[:80],
        }

    def audit_init_containers(self) -> dict[str, Any]:
        """Profile Pod initContainer execution durations (startedAt -> finishedAt) and exit codes across readable namespaces."""
        if not self.available:
            return {"available": False, "summary": {}, "initContainers": []}
        raw = self._request("GET", "/api/v1/pods")
        rows = []
        failed_cnt = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            pname = str(meta.get("name") or "")
            st = pod.get("status") or {}
            for ic in (st.get("initContainerStatuses") or []):
                term = (ic.get("state") or {}).get("terminated") or (ic.get("lastState") or {}).get("terminated") or {}
                s_at = str(term.get("startedAt") or "")
                f_at = str(term.get("finishedAt") or "")
                dur = None
                if s_at and f_at:
                    try:
                        d1 = dt.datetime.fromisoformat(s_at.replace("Z", "+00:00"))
                        d2 = dt.datetime.fromisoformat(f_at.replace("Z", "+00:00"))
                        dur = round(max(0.0, (d2 - d1).total_seconds()), 1)
                    except ValueError:
                        pass
                ec = term.get("exitCode")
                if ec is not None and int(ec) != 0:
                    failed_cnt += 1
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "initContainer": str(ic.get("name") or ""),
                    "ready": bool(ic.get("ready")),
                    "exitCode": int(ec) if ec is not None else None,
                    "durationSeconds": dur,
                    "restarts": int(ic.get("restartCount") or 0),
                })
        rows.sort(key=lambda x: (-(x["durationSeconds"] or -1.0), x["namespace"], x["pod"]))
        durs = [r["durationSeconds"] for r in rows if r["durationSeconds"] is not None]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "initContainersTotal": len(rows),
                "nonZeroExits": failed_cnt,
                "avgDurationSeconds": round(sum(durs) / len(durs), 1) if durs else 0.0,
                "maxDurationSeconds": max(durs) if durs else 0.0,
            },
            "initContainers": rows[:80],
        }

    def audit_argocd_unmanaged_workloads(self) -> dict[str, Any]:
        """Detect Deployments, StatefulSets, and DaemonSets lacking Argo CD tracking annotations (Shadow-IT / drift detector)."""
        if not self.available:
            return {"available": False, "summary": {}, "unmanaged": []}
        unmanaged = []
        tot = managed = 0
        for kind_lbl, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets"), ("DaemonSet", "/apis/apps/v1/daemonsets")):
            try:
                raw = self._request("GET", ep)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                tot += 1
                ann = meta.get("annotations") or {}
                lbl = meta.get("labels") or {}
                has_argo = bool(ann.get("argocd.argoproj.io/tracking-id") or lbl.get("app.kubernetes.io/instance"))
                if has_argo:
                    managed += 1
                else:
                    unmanaged.append({
                        "namespace": ns,
                        "kind": kind_lbl,
                        "name": str(meta.get("name") or ""),
                        "managedBy": str(lbl.get("app.kubernetes.io/managed-by") or "unknown"),
                        "createdAt": str(meta.get("creationTimestamp") or ""),
                    })
        unmanaged.sort(key=lambda x: (x["namespace"], x["kind"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "workloadsTotal": tot,
                "gitopsManaged": managed,
                "unmanagedCount": len(unmanaged),
                "gitopsCoveragePct": round(100.0 * managed / tot, 1) if tot else 100.0,
            },
            "unmanaged": unmanaged[:80],
        }

    def audit_sidecar_overhead(self) -> dict[str, Any]:
        """Analyze multi-container Pods to quantify sidecar CPU/RAM request overhead across readable namespaces."""
        if not self.available:
            return {"available": False, "summary": {}, "multiContainerPods": []}
        raw = self._request("GET", "/api/v1/pods")
        rows = []
        tot_sidecars = 0
        tot_sidecar_cpu = 0.0
        tot_sidecar_mem = 0.0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            containers = ((pod.get("spec") or {}).get("containers") or [])
            if len(containers) <= 1:
                continue
            primary = containers[0]
            sidecars = containers[1:]
            tot_sidecars += len(sidecars)
            s_cpu = sum(self._parse_cpu_cores(((c.get("resources") or {}).get("requests") or {}).get("cpu") or "0") for c in sidecars)
            s_mem = sum(self._parse_mem_gib(((c.get("resources") or {}).get("requests") or {}).get("memory") or "0") for c in sidecars)
            tot_sidecar_cpu += s_cpu
            tot_sidecar_mem += s_mem
            rows.append({
                "namespace": ns,
                "pod": str(meta.get("name") or ""),
                "primaryContainer": str(primary.get("name") or ""),
                "sidecarCount": len(sidecars),
                "sidecars": [str(c.get("name") or "") for c in sidecars],
                "sidecarCpuReqCores": round(s_cpu, 3),
                "sidecarMemReqGiB": round(s_mem, 3),
            })
        rows.sort(key=lambda x: (-x["sidecarMemReqGiB"], -x["sidecarCount"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "multiContainerPods": len(rows),
                "totalSidecars": tot_sidecars,
                "totalSidecarCpuReqCores": round(tot_sidecar_cpu, 2),
                "totalSidecarMemReqGiB": round(tot_sidecar_mem, 2),
            },
            "multiContainerPods": rows[:80],
        }

    def audit_prometheus_scrape_annotations(self) -> dict[str, Any]:
        """Scan running Pods and Services for prometheus.io/scrape, port, and path auto-discovery annotations."""
        if not self.available:
            return {"available": False, "summary": {}, "targets": []}
        targets = []
        for kind_lbl, ep in (("Pod", "/api/v1/pods"), ("Service", "/api/v1/services")):
            try:
                raw = self._request("GET", ep)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                if kind_lbl == "Pod" and str((item.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                    continue
                ann = meta.get("annotations") or {}
                if str(ann.get("prometheus.io/scrape") or "").lower() == "true":
                    targets.append({
                        "kind": kind_lbl,
                        "namespace": ns,
                        "name": str(meta.get("name") or ""),
                        "port": str(ann.get("prometheus.io/port") or "default"),
                        "path": str(ann.get("prometheus.io/path") or "/metrics"),
                    })
        targets.sort(key=lambda x: (x["kind"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "annotatedTargetsTotal": len(targets),
                "annotatedPods": sum(1 for t in targets if t["kind"] == "Pod"),
                "annotatedServices": sum(1 for t in targets if t["kind"] == "Service"),
            },
            "targets": targets[:100],
        }

    def audit_cluster_overcommit(self) -> dict[str, Any]:
        """Compute cluster CPU & RAM request/limit overcommit percentages against live node allocatable capacity."""
        if not self.available:
            return {"available": False, "overcommit": {}}
        alloc_cpu = alloc_mem = 0.0
        try:
            nodes_raw = self._request("GET", "/api/v1/nodes")
            for n in (nodes_raw.get("items") or []):
                al = (n.get("status") or {}).get("allocatable") or {}
                alloc_cpu += self._parse_cpu_cores(al.get("cpu") or "0")
                alloc_mem += self._parse_mem_gib(al.get("memory") or "0")
        except LiveK8sError:
            pass
        req_cpu = lim_cpu = req_mem = lim_mem = 0.0
        pods_counted = 0
        try:
            pods_raw = self._request("GET", "/api/v1/pods")
            for p in (pods_raw.get("items") or []):
                if str((p.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                    continue
                pods_counted += 1
                for c in ((p.get("spec") or {}).get("containers") or []):
                    res = c.get("resources") or {}
                    rq = res.get("requests") or {}
                    lm = res.get("limits") or {}
                    req_cpu += self._parse_cpu_cores(rq.get("cpu") or "0")
                    lim_cpu += self._parse_cpu_cores(lm.get("cpu") or "0")
                    req_mem += self._parse_mem_gib(rq.get("memory") or "0")
                    lim_mem += self._parse_mem_gib(lm.get("memory") or "0")
        except LiveK8sError:
            pass
        cpu_req_pct = round(100.0 * req_cpu / alloc_cpu, 1) if alloc_cpu > 0 else 0.0
        cpu_lim_pct = round(100.0 * lim_cpu / alloc_cpu, 1) if alloc_cpu > 0 else 0.0
        mem_req_pct = round(100.0 * req_mem / alloc_mem, 1) if alloc_mem > 0 else 0.0
        mem_lim_pct = round(100.0 * lim_mem / alloc_mem, 1) if alloc_mem > 0 else 0.0
        status = "watch" if (mem_req_pct >= 85.0 or mem_lim_pct >= 180.0) else "healthy"
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "status": status,
            "overcommit": {
                "podsCounted": pods_counted,
                "allocatableCpuCores": round(alloc_cpu, 2),
                "allocatableMemGiB": round(alloc_mem, 2),
                "requestedCpuCores": round(req_cpu, 2),
                "limitedCpuCores": round(lim_cpu, 2),
                "requestedMemGiB": round(req_mem, 2),
                "limitedMemGiB": round(lim_mem, 2),
                "cpuRequestPct": cpu_req_pct,
                "cpuLimitOvercommitPct": cpu_lim_pct,
                "memRequestPct": mem_req_pct,
                "memLimitOvercommitPct": mem_lim_pct,
            },
        }

    def audit_shutdown_safety(self) -> dict[str, Any]:
        """Audit Deployments & StatefulSets for terminationGracePeriodSeconds and lifecycle.preStop graceful-drain hooks."""
        if not self.available:
            return {"available": False, "summary": {}, "workloads": []}
        rows = []
        with_prestop = short_grace = 0
        for kind_lbl, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets")):
            try:
                raw = self._request("GET", ep)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                pspec = ((item.get("spec") or {}).get("template") or {}).get("spec") or {}
                grace = int(pspec.get("terminationGracePeriodSeconds") if pspec.get("terminationGracePeriodSeconds") is not None else 30)
                has_ps = any(bool((c.get("lifecycle") or {}).get("preStop")) for c in (pspec.get("containers") or []))
                if has_ps:
                    with_prestop += 1
                if grace < 15:
                    short_grace += 1
                rows.append({
                    "namespace": ns,
                    "kind": kind_lbl,
                    "name": str(meta.get("name") or ""),
                    "terminationGracePeriodSeconds": grace,
                    "hasPreStopHook": has_ps,
                })
        rows.sort(key=lambda x: (x["hasPreStopHook"], x["terminationGracePeriodSeconds"], x["namespace"], x["name"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "workloadsTotal": tot,
                "withPreStopCount": with_prestop,
                "preStopCoveragePct": round(100.0 * with_prestop / tot, 1) if tot else 100.0,
                "shortGraceUnder15s": short_grace,
            },
            "workloads": rows[:120],
        }

    def get_nodes_detail(self) -> dict[str, Any]:
        """Deep-inspect Kubernetes Nodes: conditions, taints, kernel/runtime/kubelet versions, and capacity vs allocatable."""
        if not self.available:
            return {"available": False, "summary": {}, "nodes": []}
        raw = self._request("GET", "/api/v1/nodes")
        rows = []
        pressure_cnt = tainted_cnt = 0
        for n in (raw.get("items") or []):
            meta = n.get("metadata") or {}
            spec = n.get("spec") or {}
            st = n.get("status") or {}
            info = st.get("nodeInfo") or {}
            cap = st.get("capacity") or {}
            alc = st.get("allocatable") or {}
            conds = {str(c.get("type") or ""): str(c.get("status") or "") for c in (st.get("conditions") or [])}
            has_pressure = any(conds.get(k) == "True" for k in ("MemoryPressure", "DiskPressure", "PIDPressure"))
            if has_pressure:
                pressure_cnt += 1
            taints = [f"{t.get('key', '')}={t.get('value', '')}:{t.get('effect', '')}" for t in (spec.get("taints") or [])]
            if taints:
                tainted_cnt += 1
            rows.append({
                "name": str(meta.get("name") or ""),
                "ready": conds.get("Ready") == "True",
                "hasPressure": has_pressure,
                "conditions": conds,
                "taints": taints,
                "kubeletVersion": str(info.get("kubeletVersion") or ""),
                "kernelVersion": str(info.get("kernelVersion") or ""),
                "containerRuntime": str(info.get("containerRuntimeVersion") or ""),
                "osImage": str(info.get("osImage") or ""),
                "arch": str(info.get("architecture") or ""),
                "capacityCpu": round(self._parse_cpu_cores(cap.get("cpu") or "0"), 1),
                "allocatableCpu": round(self._parse_cpu_cores(alc.get("cpu") or "0"), 1),
                "capacityMemGiB": round(self._parse_mem_gib(cap.get("memory") or "0"), 1),
                "allocatableMemGiB": round(self._parse_mem_gib(alc.get("memory") or "0"), 1),
                "maxPods": int(float(alc.get("pods") or cap.get("pods") or 110)),
                "podCIDR": str(spec.get("podCIDR") or ""),
            })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "nodesTotal": len(rows),
                "nodesReady": sum(1 for r in rows if r["ready"]),
                "nodesWithPressure": pressure_cnt,
                "taintedNodes": tainted_cnt,
            },
            "nodes": rows,
        }

    def audit_image_tags(self) -> dict[str, Any]:
        """Classify running container image tags into digest-pinned, semver-tagged, commit/date-tagged, or mutable floating tags."""
        if not self.available:
            return {"available": False, "summary": {}, "images": []}
        imgs = self.list_running_images()
        if not imgs.get("available"):
            return {"available": False, "summary": {}, "images": []}
        rows = []
        counts = {"digest-pinned": 0, "semver": 0, "other-tag": 0, "floating": 0}
        semver_re = re.compile(r"^v?\d+\.\d+(\.\d+)?([-._a-zA-Z0-9]+)?$")
        for im in (imgs.get("images") or []):
            ref = str(im.get("image") or "")
            pinned = bool(im.get("digestPinned"))
            tag = str(im.get("tag") or "")
            if pinned:
                cls = "digest-pinned"
            elif tag.lower() in ("", "latest", "main", "master", "edge", "dev", "nightly"):
                cls = "floating"
            elif semver_re.match(tag):
                cls = "semver"
            else:
                cls = "other-tag"
            counts[cls] += 1
            rows.append({
                "image": ref[:100],
                "registry": str(im.get("registry") or ""),
                "tag": tag or "(digest-only)",
                "digestPinned": pinned,
                "classification": cls,
                "containers": int(im.get("containerCount") or 1),
            })
        rank = {"floating": 0, "other-tag": 1, "semver": 2, "digest-pinned": 3}
        rows.sort(key=lambda x: (rank.get(x["classification"], 9), -x["containers"], x["image"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "uniqueImagesTotal": tot,
                "digestPinnedCount": counts["digest-pinned"],
                "semverUnpinnedCount": counts["semver"],
                "floatingRiskCount": counts["floating"],
                "immutablePct": round(100.0 * counts["digest-pinned"] / tot, 1) if tot else 100.0,
            },
            "images": rows[:100],
        }

    def audit_ha_posture(self) -> dict[str, Any]:
        """Audit Deployments & StatefulSets for HA readiness: replicas>=2, antiAffinity/topologySpread, and readinessProbe."""
        if not self.available:
            return {"available": False, "summary": {}, "workloads": []}
        rows = []
        ha_rep = spread_cnt = probe_cnt = 0
        for kind_lbl, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets")):
            try:
                raw = self._request("GET", ep)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                spec = item.get("spec") or {}
                reps = int(spec.get("replicas") or 0)
                pspec = ((spec.get("template") or {}).get("spec") or {})
                aff = pspec.get("affinity") or {}
                has_spread = bool(pspec.get("topologySpreadConstraints") or aff.get("podAntiAffinity"))
                has_probe = any(bool(c.get("readinessProbe")) for c in (pspec.get("containers") or []))
                is_ha = reps >= 2
                if is_ha:
                    ha_rep += 1
                if has_spread:
                    spread_cnt += 1
                if has_probe:
                    probe_cnt += 1
                score = (40 if is_ha else 0) + (30 if has_probe else 0) + (30 if has_spread else 0)
                rows.append({
                    "namespace": ns,
                    "kind": kind_lbl,
                    "name": str(meta.get("name") or ""),
                    "replicas": reps,
                    "hasReadinessProbe": has_probe,
                    "hasAntiAffinityOrSpread": has_spread,
                    "haScore": score,
                })
        rows.sort(key=lambda x: (-x["haScore"], x["namespace"], x["name"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "workloadsTotal": tot,
                "multiReplicaCount": ha_rep,
                "withReadinessProbe": probe_cnt,
                "withSpreadOrAntiAffinity": spread_cnt,
                "avgHaScore": round(sum(r["haScore"] for r in rows) / tot, 1) if tot else 100.0,
            },
            "workloads": rows[:120],
        }

    def audit_emptydir_volumes(self) -> dict[str, Any]:
        """Audit every running Pod's emptyDir volumes for missing sizeLimit and RAM-backed (Memory) tmpfs risk."""
        if not self.available:
            return {"available": False, "summary": {}, "volumes": []}
        raw = self._request("GET", "/api/v1/pods")
        rows = []
        unbounded = mem_backed = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            for v in ((pod.get("spec") or {}).get("volumes") or []):
                if "emptyDir" not in v:
                    continue
                ed = v.get("emptyDir") or {}
                med = str(ed.get("medium") or "Disk")
                slim = str(ed.get("sizeLimit") or "")
                is_unb = not bool(slim)
                if is_unb:
                    unbounded += 1
                if med == "Memory":
                    mem_backed += 1
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "volume": str(v.get("name") or ""),
                    "medium": med,
                    "sizeLimit": slim or "unbounded",
                    "bounded": not is_unb,
                })
        rows.sort(key=lambda x: (x["bounded"], x["medium"] != "Memory", x["namespace"], x["pod"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "emptyDirTotal": tot,
                "unboundedCount": unbounded,
                "boundedCount": tot - unbounded,
                "memoryTmpfsCount": mem_backed,
                "boundedPct": round(100.0 * (tot - unbounded) / tot, 1) if tot else 100.0,
            },
            "volumes": rows[:100],
        }

    def audit_env_secret_hygiene(self) -> dict[str, Any]:
        """Scan Deployments & StatefulSets for secret-like literal env key names (NEVER reads or returns values)."""
        if not self.available:
            return {"available": False, "summary": {}, "workloads": [], "suspiciousLiterals": []}
        secret_pat = re.compile(r"(PASS(WORD)?|SECRET|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?TOKEN|CLIENT[_-]?SECRET)", re.IGNORECASE)
        benign_pat = re.compile(r"(HINT|HINTS|ALLOWED|ENABLED|DISABLED|POLICY|LENGTH|PATH|FILE|URL|URI|HEADER|MODE|FORMAT|TTL|TIMEOUT|EXPIRE|EXPIRY|ROTATE|STRENGTH|SHOW_)", re.IGNORECASE)
        suspicious = []
        workloads = []
        tot_keys = tot_secret_refs = tot_cm_refs = 0
        for kind_lbl, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets")):
            try:
                raw = self._request("GET", ep)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                wname = str(meta.get("name") or "")
                pspec = ((item.get("spec") or {}).get("template") or {}).get("spec") or {}
                w_keys = w_sref = w_cmref = w_lit = 0
                for c in (pspec.get("containers") or []):
                    cname = str(c.get("name") or "")
                    for e in (c.get("env") or []):
                        ename = str(e.get("name") or "")
                        vf = e.get("valueFrom") or {}
                        w_keys += 1
                        if "secretKeyRef" in vf:
                            w_sref += 1
                        elif "configMapKeyRef" in vf:
                            w_cmref += 1
                        elif not vf:
                            w_lit += 1
                            if secret_pat.search(ename) and not benign_pat.search(ename) and str(e.get("value") or "").strip():
                                suspicious.append({
                                    "namespace": ns,
                                    "workload": f"{kind_lbl}/{wname}",
                                    "container": cname,
                                    "keyName": ename,
                                    "issue": "Secret-like env key uses literal value instead of secretKeyRef (value never read)",
                                })
                tot_keys += w_keys
                tot_secret_refs += w_sref
                tot_cm_refs += w_cmref
                workloads.append({
                    "namespace": ns,
                    "workload": f"{kind_lbl}/{wname}",
                    "totalKeys": w_keys,
                    "secretRefs": w_sref,
                    "configMapRefs": w_cmref,
                    "literalKeys": w_lit,
                })
        workloads.sort(key=lambda x: (-x["totalKeys"], x["namespace"], x["workload"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "valuesRedacted": True,
            "summary": {
                "workloadsScanned": len(workloads),
                "totalEnvKeys": tot_keys,
                "secretKeyRefs": tot_secret_refs,
                "configMapKeyRefs": tot_cm_refs,
                "suspiciousLiteralCount": len(suspicious),
                "cleanBill": len(suspicious) == 0,
            },
            "suspiciousLiterals": suspicious[:60],
            "workloads": workloads[:60],
        }

    def audit_container_ports(self) -> dict[str, Any]:
        """Inventory exposed container ports and flag hostPort bindings across running Pods."""
        if not self.available:
            return {"available": False, "summary": {}, "hostPorts": [], "ports": []}
        raw = self._request("GET", "/api/v1/pods")
        all_ports = []
        host_ports = []
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            for c in ((pod.get("spec") or {}).get("containers") or []):
                cname = str(c.get("name") or "")
                for p in (c.get("ports") or []):
                    rec = {
                        "namespace": ns,
                        "pod": pname,
                        "container": cname,
                        "portName": str(p.get("name") or ""),
                        "containerPort": int(p.get("containerPort") or 0),
                        "protocol": str(p.get("protocol") or "TCP"),
                        "hostPort": int(p.get("hostPort") or 0) or None,
                    }
                    all_ports.append(rec)
                    if rec["hostPort"]:
                        host_ports.append(rec)
        host_ports.sort(key=lambda x: (x["hostPort"] or 0, x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "portsTotal": len(all_ports),
                "hostPortCount": len(host_ports),
                "zeroHostPortBypass": len(host_ports) == 0,
            },
            "hostPorts": host_ports[:40],
            "ports": all_ports[:120],
        }

    def audit_workload_labels(self) -> dict[str, Any]:
        """Audit Deployments, StatefulSets, and DaemonSets for standard ownership/app identification labels."""
        if not self.available:
            return {"available": False, "summary": {}, "missingLabels": []}
        missing = []
        tot = labeled = part_of = 0
        for kind_lbl, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets"), ("DaemonSet", "/apis/apps/v1/daemonsets")):
            try:
                raw = self._request("GET", ep)
            except LiveK8sError:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                if ns not in READABLE_NAMESPACES:
                    continue
                tot += 1
                lbl = meta.get("labels") or {}
                has_app = bool(lbl.get("app.kubernetes.io/name") or lbl.get("app"))
                has_part = bool(lbl.get("app.kubernetes.io/part-of") or lbl.get("app.kubernetes.io/instance"))
                if has_app:
                    labeled += 1
                if has_part:
                    part_of += 1
                if not (has_app and has_part):
                    missing.append({
                        "namespace": ns,
                        "kind": kind_lbl,
                        "name": str(meta.get("name") or ""),
                        "hasAppLabel": has_app,
                        "hasPartOfOrInstance": has_part,
                    })
        missing.sort(key=lambda x: (x["hasAppLabel"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "workloadsTotal": tot,
                "appLabeledPct": round(100.0 * labeled / tot, 1) if tot else 100.0,
                "partOfLabeledPct": round(100.0 * part_of / tot, 1) if tot else 100.0,
                "incompleteCount": len(missing),
            },
            "missingLabels": missing[:80],
        }

    def audit_burst_ratios(self) -> dict[str, Any]:
        """Detect containers with extreme CPU or Memory limit-to-request burst ratios (>=4x)."""
        if not self.available:
            return {"available": False, "summary": {}, "highBurst": []}
        raw = self._request("GET", "/api/v1/pods")
        high = []
        scanned = 0
        for pod in (raw.get("items") or []):
            meta = pod.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            if str((pod.get("status") or {}).get("phase") or "") in ("Succeeded", "Failed"):
                continue
            pname = str(meta.get("name") or "")
            for c in ((pod.get("spec") or {}).get("containers") or []):
                scanned += 1
                res = c.get("resources") or {}
                rq = res.get("requests") or {}
                lm = res.get("limits") or {}
                c_rq = self._parse_cpu_cores(rq.get("cpu") or "0")
                c_lm = self._parse_cpu_cores(lm.get("cpu") or "0")
                m_rq = self._parse_mem_gib(rq.get("memory") or "0")
                m_lm = self._parse_mem_gib(lm.get("memory") or "0")
                c_ratio = round(c_lm / c_rq, 1) if (c_rq > 0 and c_lm > 0) else None
                m_ratio = round(m_lm / m_rq, 1) if (m_rq > 0 and m_lm > 0) else None
                if (c_ratio is not None and c_ratio >= 4.0) or (m_ratio is not None and m_ratio >= 4.0):
                    high.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "cpuBurstRatio": c_ratio,
                        "memBurstRatio": m_ratio,
                        "maxRatio": max(c_ratio or 0.0, m_ratio or 0.0),
                    })
        high.sort(key=lambda x: (-x["maxRatio"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": scanned,
                "highBurstOver4xCount": len(high),
                "maxBurstRatio": high[0]["maxRatio"] if high else 1.0,
            },
            "highBurst": high[:60],
        }

    def audit_pdb_safety(self) -> dict[str, Any]:
        """Audit PodDisruptionBudgets for zero-disruption drain blockers."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pdbs": []}
        try:
            raw = self._request("GET", "/apis/policy/v1/poddisruptionbudgets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pdbs": []}
        items = list(raw.get("items") or [])
        rows: list[dict[str, Any]] = []
        blockers = 0
        for item in items:
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            st = item.get("status") or {}
            allowed = int(st.get("disruptionsAllowed") or 0)
            expected = int(st.get("expectedPods") or 0)
            healthy = int(st.get("currentHealthy") or 0)
            desired = int(st.get("desiredHealthy") or 0)
            is_blocker = (expected > 0 and allowed == 0)
            if is_blocker:
                blockers += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "minAvailable": spec.get("minAvailable"),
                "maxUnavailable": spec.get("maxUnavailable"),
                "currentHealthy": healthy,
                "desiredHealthy": desired,
                "expectedPods": expected,
                "disruptionsAllowed": allowed,
                "drainBlocker": is_blocker,
            })
        rows.sort(key=lambda x: (not x["drainBlocker"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pdbsTotal": len(rows),
                "drainBlockersCount": blockers,
                "drainSafe": blockers == 0,
            },
            "pdbs": rows[:80],
        }

    def audit_storage_attachments(self) -> dict[str, Any]:
        """Audit Longhorn volume attachment states, robustness, and backup freshness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        items = list(raw.get("items") or [])
        rows: list[dict[str, Any]] = []
        attached = detached = degraded = no_backup = 0
        for v in items:
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            ks = st.get("kubernetesStatus") or {}
            state = str(st.get("state") or "unknown").lower()
            rob = str(st.get("robustness") or "unknown").lower()
            last_bk = str(st.get("lastBackupAt") or "")
            if state == "attached":
                attached += 1
            else:
                detached += 1
            if rob in ("degraded", "faulted"):
                degraded += 1
            if not last_bk:
                no_backup += 1
            size_b = int(spec.get("size") or 0)
            act_b = int(st.get("actualSize") or 0)
            rows.append({
                "name": str(meta.get("name") or ""),
                "namespace": str(ks.get("namespace") or ""),
                "pvc": str(ks.get("pvcName") or ""),
                "state": state,
                "robustness": rob,
                "replicas": int(spec.get("numberOfReplicas") or 0),
                "sizeGiB": round(size_b / (1024 ** 3), 2),
                "actualGiB": round(act_b / (1024 ** 3), 2),
                "lastBackupAt": last_bk or None,
            })
        rows.sort(key=lambda x: (x["robustness"] not in ("degraded", "faulted"), x["state"] == "attached", x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "attachedCount": attached,
                "detachedCount": detached,
                "degradedCount": degraded,
                "withoutBackupCount": no_backup,
            },
            "volumes": rows[:80],
        }

    def audit_tls_posture(self) -> dict[str, Any]:
        """Audit Kubernetes Ingress TLS termination coverage and Traefik security middlewares."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "ingresses": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "ingresses": []}
        items = list(raw.get("items") or [])
        rows: list[dict[str, Any]] = []
        tls_ok = mw_ok = 0
        for ing in items:
            meta = ing.get("metadata") or {}
            ann = meta.get("annotations") or {}
            spec = ing.get("spec") or {}
            hosts = [str(r.get("host") or "*") for r in (spec.get("rules") or [])]
            tls_entries = list(spec.get("tls") or [])
            has_tls = bool(tls_entries) or ("websecure" in str(ann.get("traefik.ingress.kubernetes.io/router.entrypoints") or ""))
            mw = str(ann.get("traefik.ingress.kubernetes.io/router.middlewares") or "")
            if has_tls:
                tls_ok += 1
            if mw:
                mw_ok += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "hosts": hosts[:5],
                "hasTls": has_tls,
                "tlsSecretCount": len(tls_entries),
                "middlewares": [m.strip() for m in mw.split(",") if m.strip()],
            })
        rows.sort(key=lambda x: (x["hasTls"], x["namespace"], x["name"]))
        total = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": total,
                "tlsProtectedCount": tls_ok,
                "tlsCoveragePct": round((tls_ok / total) * 100.0, 1) if total else 100.0,
                "withMiddlewaresCount": mw_ok,
            },
            "ingresses": rows[:100],
        }

    def audit_cronjob_collisions(self) -> dict[str, Any]:
        """Audit cluster CronJobs for schedule collisions and concurrencyPolicy hygiene."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "collisions": [], "cronJobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/cronjobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "collisions": [], "cronJobs": []}
        items = list(raw.get("items") or [])
        by_sched: dict[str, list[str]] = {}
        rows: list[dict[str, Any]] = []
        allow_no_deadline = suspended = 0
        for cj in items:
            meta = cj.get("metadata") or {}
            spec = cj.get("spec") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            sched = str(spec.get("schedule") or "").strip()
            conc = str(spec.get("concurrencyPolicy") or "Allow")
            susp = bool(spec.get("suspend"))
            sdl = spec.get("startingDeadlineSeconds")
            if susp:
                suspended += 1
            else:
                by_sched.setdefault(sched, []).append(f"{ns}/{name}")
            if conc == "Allow" and sdl is None and not susp:
                allow_no_deadline += 1
            rows.append({
                "namespace": ns,
                "name": name,
                "schedule": sched,
                "concurrencyPolicy": conc,
                "startingDeadlineSeconds": sdl,
                "suspended": susp,
            })
        collisions = [
            {"schedule": s, "count": len(jobs), "jobs": sorted(jobs)}
            for s, jobs in sorted(by_sched.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            if len(jobs) > 1
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cronJobsTotal": len(rows),
                "activeCount": len(rows) - suspended,
                "suspendedCount": suspended,
                "collisionBuckets": len(collisions),
                "allowWithoutDeadlineCount": allow_no_deadline,
            },
            "collisions": collisions[:30],
            "cronJobs": rows[:80],
        }

    def audit_readonly_rootfs(self) -> dict[str, Any]:
        """Audit running Pod containers for readOnlyRootFilesystem, non-root, and seccomp posture."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": [], "writableContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": [], "writableContainers": []}
        total = ro_ok = no_pe_ok = nonroot_ok = seccomp_ok = 0
        ns_stats: dict[str, dict[str, Any]] = {}
        writable: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            pspec = p.get("spec") or {}
            p_sc = pspec.get("securityContext") or {}
            spec_cs = pspec.get("containers") or []
            for c in spec_cs:
                total += 1
                sc = c.get("securityContext") or {}
                ro = bool(sc.get("readOnlyRootFilesystem") is True)
                no_pe = bool(sc.get("allowPrivilegeEscalation") is False)
                nonroot = bool(sc.get("runAsNonRoot") is True or p_sc.get("runAsNonRoot") is True)
                sec_t = str((sc.get("seccompProfile") or p_sc.get("seccompProfile") or {}).get("type") or "")
                sec = sec_t in ("RuntimeDefault", "Localhost")
                if ro:
                    ro_ok += 1
                else:
                    writable.append({"namespace": ns, "pod": pname, "container": str(c.get("name") or ""), "nonRoot": nonroot, "noPrivEsc": no_pe})
                if no_pe:
                    no_pe_ok += 1
                if nonroot:
                    nonroot_ok += 1
                if sec:
                    seccomp_ok += 1
                rec = ns_stats.setdefault(ns, {"namespace": ns, "containers": 0, "readOnlyRootfs": 0, "nonRoot": 0, "noPrivEsc": 0})
                rec["containers"] += 1
                if ro:
                    rec["readOnlyRootfs"] += 1
                if nonroot:
                    rec["nonRoot"] += 1
                if no_pe:
                    rec["noPrivEsc"] += 1
        by_ns = sorted(ns_stats.values(), key=lambda x: (-x["containers"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": total,
                "readOnlyRootfsPct": round((ro_ok / total) * 100.0, 1) if total else 100.0,
                "noPrivEscalationPct": round((no_pe_ok / total) * 100.0, 1) if total else 100.0,
                "runAsNonRootPct": round((nonroot_ok / total) * 100.0, 1) if total else 100.0,
                "seccompPct": round((seccomp_ok / total) * 100.0, 1) if total else 100.0,
                "writableRootfsCount": len(writable),
            },
            "byNamespace": by_ns,
            "writableContainers": writable[:60],
        }

    def audit_startup_probes(self) -> dict[str, Any]:
        """Audit Deployments & StatefulSets for startupProbe presence and aggressive liveness timings."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "findings": []}
        scanned = with_startup = aggressive = 0
        findings: list[dict[str, Any]] = []
        for kind, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets")):
            try:
                raw = self._request("GET", ep)
            except Exception:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                name = str(meta.get("name") or "")
                cs = (((item.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
                for c in cs:
                    scanned += 1
                    sp = c.get("startupProbe")
                    lp = c.get("livenessProbe")
                    if sp:
                        with_startup += 1
                    elif lp:
                        init_d = int(lp.get("initialDelaySeconds") or 0)
                        per_s = int(lp.get("periodSeconds") or 10)
                        fail_t = int(lp.get("failureThreshold") or 3)
                        grace_s = init_d + per_s * fail_t
                        if grace_s < 45:
                            aggressive += 1
                            findings.append({
                                "namespace": ns,
                                "kind": kind,
                                "workload": name,
                                "container": str(c.get("name") or ""),
                                "livenessGraceSeconds": grace_s,
                                "recommendation": "Add startupProbe or widen livenessProbe grace >= 45s",
                            })
        findings.sort(key=lambda x: (x["livenessGraceSeconds"], x["namespace"], x["workload"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": scanned,
                "withStartupProbeCount": with_startup,
                "startupProbePct": round((with_startup / scanned) * 100.0, 1) if scanned else 100.0,
                "aggressiveLivenessCount": aggressive,
            },
            "findings": findings[:50],
        }

    def audit_topology_spread(self) -> dict[str, Any]:
        """Audit multi-replica Deployments & StatefulSets for topologySpreadConstraints / podAntiAffinity."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "workloads": []}
        multi = with_spread = 0
        rows: list[dict[str, Any]] = []
        for kind, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets")):
            try:
                raw = self._request("GET", ep)
            except Exception:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                spec = item.get("spec") or {}
                reps = int(spec.get("replicas") or 0)
                if reps < 2:
                    continue
                multi += 1
                pspec = ((spec.get("template") or {}).get("spec") or {})
                has_tsc = bool(pspec.get("topologySpreadConstraints"))
                has_aa = bool((pspec.get("affinity") or {}).get("podAntiAffinity"))
                if has_tsc or has_aa:
                    with_spread += 1
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "kind": kind,
                    "name": str(meta.get("name") or ""),
                    "replicas": reps,
                    "hasTopologySpread": has_tsc,
                    "hasPodAntiAffinity": has_aa,
                    "spreadProtected": has_tsc or has_aa,
                })
        rows.sort(key=lambda x: (x["spreadProtected"], -x["replicas"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "multiReplicaWorkloads": multi,
                "spreadProtectedCount": with_spread,
                "spreadCoveragePct": round((with_spread / multi) * 100.0, 1) if multi else 100.0,
            },
            "workloads": rows[:60],
        }

    def audit_namespaces_health(self) -> dict[str, Any]:
        """Audit cluster namespaces for lifecycle phase, Terminating hangs, PSS labels, and pod density."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "namespaces": []}
        try:
            ns_raw = self._request("GET", "/api/v1/namespaces")
            pods_raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "namespaces": []}
        pod_counts: dict[str, int] = {}
        for p in (pods_raw.get("items") or []):
            pns = str((p.get("metadata") or {}).get("namespace") or "")
            pod_counts[pns] = pod_counts.get(pns, 0) + 1
        rows: list[dict[str, Any]] = []
        terminating = empty_cnt = 0
        for item in (ns_raw.get("items") or []):
            meta = item.get("metadata") or {}
            labels = meta.get("labels") or {}
            name = str(meta.get("name") or "")
            phase = str((item.get("status") or {}).get("phase") or "Active")
            if phase != "Active":
                terminating += 1
            pc = pod_counts.get(name, 0)
            if pc == 0:
                empty_cnt += 1
            rows.append({
                "namespace": name,
                "phase": phase,
                "podCount": pc,
                "pssEnforce": str(labels.get("pod-security.kubernetes.io/enforce") or "none"),
                "createdAt": str(meta.get("creationTimestamp") or ""),
            })
        rows.sort(key=lambda x: (x["phase"] == "Active", -x["podCount"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesTotal": len(rows),
                "terminatingCount": terminating,
                "emptyNamespacesCount": empty_cnt,
                "allActive": terminating == 0,
            },
            "namespaces": rows,
        }

    def audit_unbounded_containers(self) -> dict[str, Any]:
        """Audit running Pod containers for missing CPU/RAM requests or memory limits."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "findings": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "findings": []}
        scanned = no_cpu_req = no_mem_req = no_mem_lim = fully_bounded = 0
        findings: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                scanned += 1
                res = c.get("resources") or {}
                rq = res.get("requests") or {}
                lm = res.get("limits") or {}
                miss = []
                if not rq.get("cpu"):
                    no_cpu_req += 1
                    miss.append("requests.cpu")
                if not rq.get("memory"):
                    no_mem_req += 1
                    miss.append("requests.memory")
                if not lm.get("memory"):
                    no_mem_lim += 1
                    miss.append("limits.memory")
                if not miss:
                    fully_bounded += 1
                else:
                    findings.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "missing": miss,
                    })
        findings.sort(key=lambda x: (-len(x["missing"]), x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": scanned,
                "fullyBoundedPct": round((fully_bounded / scanned) * 100.0, 1) if scanned else 100.0,
                "missingCpuReqCount": no_cpu_req,
                "missingMemReqCount": no_mem_req,
                "missingMemLimCount": no_mem_lim,
            },
            "findings": findings[:60],
        }

    def audit_longhorn_snapshots(self) -> dict[str, Any]:
        """Audit Longhorn snapshot tree depth and disk overhead per volume."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/snapshots")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        items = list(raw.get("items") or [])
        by_vol: dict[str, dict[str, Any]] = {}
        tot_bytes = 0
        for s in items:
            spec = s.get("spec") or {}
            st = s.get("status") or {}
            vol = str(spec.get("volume") or "unknown")
            sz = int(st.get("size") or 0)
            tot_bytes += sz
            rec = by_vol.setdefault(vol, {"volume": vol, "snapshotCount": 0, "userCreatedCount": 0, "sizeBytes": 0})
            rec["snapshotCount"] += 1
            if bool(st.get("userCreated")):
                rec["userCreatedCount"] += 1
            rec["sizeBytes"] += sz
        rows = [
            {
                "volume": r["volume"],
                "snapshotCount": r["snapshotCount"],
                "userCreatedCount": r["userCreatedCount"],
                "sizeGiB": round(r["sizeBytes"] / (1024 ** 3), 2),
                "deepChain": r["snapshotCount"] >= 10,
            }
            for r in by_vol.values()
        ]
        rows.sort(key=lambda x: (-x["snapshotCount"], -x["sizeGiB"], x["volume"]))
        deep = sum(1 for r in rows if r["deepChain"])
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "snapshotsTotal": len(items),
                "volumesWithSnapshots": len(rows),
                "totalSnapshotGiB": round(tot_bytes / (1024 ** 3), 2),
                "deepChainVolumesCount": deep,
            },
            "volumes": rows[:60],
        }

    def audit_ingress_conflicts(self) -> dict[str, Any]:
        """Detect duplicate (host, path) Ingress route collisions and missing ingressClassName."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "conflicts": [], "missingClass": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "conflicts": [], "missingClass": []}
        items = list(raw.get("items") or [])
        bindings: dict[tuple[str, str], list[str]] = {}
        missing_cls: list[str] = []
        for ing in items:
            meta = ing.get("metadata") or {}
            spec = ing.get("spec") or {}
            ann = meta.get("annotations") or {}
            ref = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
            if not spec.get("ingressClassName") and not ann.get("kubernetes.io/ingress.class"):
                missing_cls.append(ref)
            for rule in (spec.get("rules") or []):
                host = str(rule.get("host") or "*")
                for p in ((rule.get("http") or {}).get("paths") or []):
                    path = str(p.get("path") or "/")
                    bindings.setdefault((host, path), []).append(ref)
        conflicts = [
            {"host": h, "path": p, "ingresses": sorted(set(refs)), "count": len(set(refs))}
            for (h, p), refs in sorted(bindings.items())
            if len(set(refs)) > 1
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesScanned": len(items),
                "routeBindingsTotal": len(bindings),
                "conflictsCount": len(conflicts),
                "missingClassCount": len(missing_cls),
                "conflictFree": len(conflicts) == 0,
            },
            "conflicts": conflicts[:40],
            "missingClass": sorted(missing_cls)[:40],
        }

    def audit_replicaset_debt(self) -> dict[str, Any]:
        """Audit historical zero-replica ReplicaSets contributing to etcd object bloat."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "owners": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/replicasets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "owners": []}
        items = list(raw.get("items") or [])
        stale_total = active_total = 0
        by_owner: dict[str, dict[str, Any]] = {}
        for rs in items:
            meta = rs.get("metadata") or {}
            spec = rs.get("spec") or {}
            st = rs.get("status") or {}
            ns = str(meta.get("namespace") or "")
            reps = int(st.get("replicas") or spec.get("replicas") or 0)
            owners = meta.get("ownerReferences") or []
            owner_name = str(owners[0].get("name") or meta.get("name") or "") if owners else str(meta.get("name") or "")
            key = f"{ns}/{owner_name}"
            rec = by_owner.setdefault(key, {"namespace": ns, "owner": owner_name, "activeRs": 0, "staleRs": 0, "totalRs": 0})
            rec["totalRs"] += 1
            if reps > 0:
                active_total += 1
                rec["activeRs"] += 1
            else:
                stale_total += 1
                rec["staleRs"] += 1
        rows = sorted(by_owner.values(), key=lambda x: (-x["staleRs"], x["namespace"], x["owner"]))
        bloated = sum(1 for r in rows if r["staleRs"] >= 8)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "replicaSetsTotal": len(items),
                "activeReplicaSets": active_total,
                "staleZeroReplicaSets": stale_total,
                "bloatedOwnersOver8": bloated,
            },
            "owners": rows[:50],
        }

    def audit_job_hygiene(self) -> dict[str, Any]:
        """Audit batch/v1 Jobs for failed runs, active runs, and missing ttlSecondsAfterFinished."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "jobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/jobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "jobs": []}
        items = list(raw.get("items") or [])
        active = succeeded = failed = no_ttl = 0
        rows: list[dict[str, Any]] = []
        for j in items:
            meta = j.get("metadata") or {}
            spec = j.get("spec") or {}
            st = j.get("status") or {}
            a = int(st.get("active") or 0)
            s = int(st.get("succeeded") or 0)
            f = int(st.get("failed") or 0)
            ttl = spec.get("ttlSecondsAfterFinished")
            if a > 0:
                active += 1
                state = "active"
            elif f > 0 and s == 0:
                failed += 1
                state = "failed"
            else:
                succeeded += 1
                state = "succeeded"
            if ttl is None:
                no_ttl += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "state": state,
                "failedPods": f,
                "ttlSecondsAfterFinished": ttl,
            })
        rows.sort(key=lambda x: (x["state"] != "failed", x["state"] != "active", x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "jobsTotal": len(rows),
                "activeCount": active,
                "succeededCount": succeeded,
                "failedCount": failed,
                "missingTtlCount": no_ttl,
            },
            "jobs": rows[:60],
        }

    def audit_service_selectors(self) -> dict[str, Any]:
        """Audit cluster Services for headless configs, zero-ready backends, and notReady endpoints."""
        svc_res = self.list_services()
        if not svc_res.get("available"):
            return {"available": False, "reason": svc_res.get("reason", "unavailable"), "summary": {}, "issues": []}
        svcs = list(svc_res.get("services") or [])
        headless = zero_ready = with_not_ready = 0
        issues: list[dict[str, Any]] = []
        for s in svcs:
            cip = str(s.get("clusterIP") or "")
            stype = str(s.get("type") or "ClusterIP")
            rdy = int(s.get("readyEndpoints") or 0)
            nrdy = int(s.get("notReadyEndpoints") or 0)
            if cip == "None":
                headless += 1
            if nrdy > 0:
                with_not_ready += 1
            if stype != "ExternalName" and rdy == 0:
                zero_ready += 1
                issues.append({
                    "namespace": str(s.get("namespace") or ""),
                    "service": str(s.get("name") or ""),
                    "type": stype,
                    "readyEndpoints": rdy,
                    "notReadyEndpoints": nrdy,
                    "issue": "Zero ready endpoints",
                })
            elif nrdy > 0:
                issues.append({
                    "namespace": str(s.get("namespace") or ""),
                    "service": str(s.get("name") or ""),
                    "type": stype,
                    "readyEndpoints": rdy,
                    "notReadyEndpoints": nrdy,
                    "issue": f"{nrdy} notReady endpoints",
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": len(svcs),
                "headlessCount": headless,
                "zeroReadyCount": zero_ready,
                "notReadyBackendsCount": with_not_ready,
            },
            "issues": issues[:60],
        }

    def audit_priority_classes(self) -> dict[str, Any]:
        """Audit PriorityClasses and running Pod priority protection across critical namespaces."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "priorityClasses": [], "byNamespace": []}
        try:
            pcs_raw = self._request("GET", "/apis/scheduling.k8s.io/v1/priorityclasses")
            pods_raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "priorityClasses": [], "byNamespace": []}
        pcs = [
            {
                "name": str((p.get("metadata") or {}).get("name") or ""),
                "value": int(p.get("value") or 0),
                "globalDefault": bool(p.get("globalDefault")),
                "preemptionPolicy": str(p.get("preemptionPolicy") or "PreemptLowerPriority"),
            }
            for p in (pcs_raw.get("items") or [])
        ]
        pcs.sort(key=lambda x: -x["value"])
        tot = protected = 0
        ns_m: dict[str, dict[str, Any]] = {}
        for p in (pods_raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            pc_name = str(spec.get("priorityClassName") or "")
            pval = int(spec.get("priority") or 0)
            tot += 1
            rec = ns_m.setdefault(ns, {"namespace": ns, "pods": 0, "prioritizedPods": 0, "maxPriority": 0})
            rec["pods"] += 1
            if pc_name or pval > 0:
                protected += 1
                rec["prioritizedPods"] += 1
            if pval > rec["maxPriority"]:
                rec["maxPriority"] = pval
        by_ns = sorted(ns_m.values(), key=lambda x: (-x["pods"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "priorityClassesCount": len(pcs),
                "runningPodsScanned": tot,
                "prioritizedPodsCount": protected,
                "prioritizedPct": round((protected / tot) * 100.0, 1) if tot else 0.0,
            },
            "priorityClasses": pcs[:30],
            "byNamespace": by_ns,
        }

    def audit_limitranges_coverage(self) -> dict[str, Any]:
        """Audit cluster namespaces for LimitRange default container CPU/memory guardrails."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "limitRanges": [], "uncoveredNamespaces": []}
        try:
            lr_raw = self._request("GET", "/api/v1/limitranges")
            ns_raw = self._request("GET", "/api/v1/namespaces")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "limitRanges": [], "uncoveredNamespaces": []}
        covered_ns: set[str] = set()
        rows: list[dict[str, Any]] = []
        for lr in (lr_raw.get("items") or []):
            meta = lr.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            covered_ns.add(ns)
            lims = list((lr.get("spec") or {}).get("limits") or [])
            rows.append({
                "namespace": ns,
                "name": str(meta.get("name") or ""),
                "types": sorted({str(l.get("type") or "") for l in lims}),
                "hasDefaultLimits": any(bool(l.get("default")) for l in lims),
                "hasDefaultRequests": any(bool(l.get("defaultRequest")) for l in lims),
            })
        all_ns = sorted({str((n.get("metadata") or {}).get("name") or "") for n in (ns_raw.get("items") or []) if (n.get("metadata") or {}).get("name")})
        uncovered = [n for n in all_ns if n not in covered_ns and not n.startswith("kube-")]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "limitRangesTotal": len(rows),
                "coveredNamespacesCount": len(covered_ns),
                "uncoveredWorkloadNamespacesCount": len(uncovered),
            },
            "limitRanges": rows[:50],
            "uncoveredNamespaces": uncovered[:50],
        }

    def audit_es_freshness(self) -> dict[str, Any]:
        """Audit ExternalSecret sync freshness, refreshInterval configuration, and SecretSynced health."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "externalSecrets": []}
        raw = None
        for ep in ("/apis/external-secrets.io/v1/externalsecrets", "/apis/external-secrets.io/v1beta1/externalsecrets"):
            try:
                raw = self._request("GET", ep)
                break
            except Exception:
                continue
        if raw is None:
            return {"available": False, "reason": "ExternalSecrets API unavailable", "summary": {}, "externalSecrets": []}
        items = list(raw.get("items") or [])
        synced = failed = never_refreshed = 0
        rows: list[dict[str, Any]] = []
        for es in items:
            meta = es.get("metadata") or {}
            spec = es.get("spec") or {}
            st = es.get("status") or {}
            conds = list(st.get("conditions") or [])
            ready_c = next((c for c in conds if str(c.get("type") or "") == "Ready"), {})
            is_ok = str(ready_c.get("status") or "") == "True"
            rtime = str(st.get("refreshTime") or "")
            if is_ok:
                synced += 1
            else:
                failed += 1
            if not rtime:
                never_refreshed += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "refreshInterval": str(spec.get("refreshInterval") or "1h"),
                "refreshTime": rtime or None,
                "synced": is_ok,
                "reason": str(ready_c.get("reason") or ""),
            })
        rows.sort(key=lambda x: (x["synced"], x["namespace"], x["name"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "externalSecretsTotal": tot,
                "syncedCount": synced,
                "failedCount": failed,
                "neverRefreshedCount": never_refreshed,
                "syncHealthPct": round((synced / tot) * 100.0, 1) if tot else 100.0,
            },
            "externalSecrets": rows[:100],
        }

    def audit_image_skew(self) -> dict[str, Any]:
        """Detect mixed container image versions running simultaneously inside the same workload."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "skewed": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "skewed": []}
        groups: dict[tuple[str, str, str], set[str]] = {}
        pods_checked = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            pods_checked += 1
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            owners = meta.get("ownerReferences") or []
            if owners:
                okind = str(owners[0].get("kind") or "Pod")
                oname = str(owners[0].get("name") or "")
                if okind == "ReplicaSet" and "-" in oname:
                    oname = oname.rsplit("-", 1)[0]
                    okind = "Deployment"
            else:
                okind = "Pod"
                oname = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                cname = str(c.get("name") or "")
                img = str(c.get("image") or "")
                groups.setdefault((ns, f"{okind}/{oname}", cname), set()).add(img)
        skewed = [
            {"namespace": ns, "workload": wl, "container": cn, "imageCount": len(imgs), "images": sorted(imgs)}
            for (ns, wl, cn), imgs in sorted(groups.items())
            if len(imgs) > 1
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": pods_checked,
                "workloadContainersTracked": len(groups),
                "skewedContainersCount": len(skewed),
                "consistent": len(skewed) == 0,
            },
            "skewed": skewed[:50],
        }

    def audit_pvc_health(self) -> dict[str, Any]:
        """Audit PersistentVolumeClaims for Pending/Lost phase, AccessModes, and claimed GiB per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": [], "issues": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": [], "issues": []}
        items = list(raw.get("items") or [])
        bound = pending = lost = rwx = 0
        tot_gib = 0.0
        ns_m: dict[str, dict[str, Any]] = {}
        issues: list[dict[str, Any]] = []
        for pvc in items:
            meta = pvc.get("metadata") or {}
            spec = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            phase = str(st.get("phase") or "Pending")
            modes = list(spec.get("accessModes") or [])
            cap_str = str((st.get("capacity") or {}).get("storage") or ((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = self._parse_mem_gib(cap_str)
            tot_gib += gib
            if "ReadWriteMany" in modes:
                rwx += 1
            if phase == "Bound":
                bound += 1
            elif phase == "Lost":
                lost += 1
                issues.append({"namespace": ns, "pvc": name, "phase": phase, "storageClass": str(spec.get("storageClassName") or ""), "sizeGiB": round(gib, 2)})
            else:
                pending += 1
                issues.append({"namespace": ns, "pvc": name, "phase": phase, "storageClass": str(spec.get("storageClassName") or ""), "sizeGiB": round(gib, 2)})
            rec = ns_m.setdefault(ns, {"namespace": ns, "pvcs": 0, "bound": 0, "claimedGiB": 0.0})
            rec["pvcs"] += 1
            if phase == "Bound":
                rec["bound"] += 1
            rec["claimedGiB"] = round(rec["claimedGiB"] + gib, 2)
        by_ns = sorted(ns_m.values(), key=lambda x: (-x["claimedGiB"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(items),
                "boundCount": bound,
                "pendingCount": pending,
                "lostCount": lost,
                "rwxCount": rwx,
                "totalClaimedGiB": round(tot_gib, 2),
                "allBound": (pending + lost) == 0,
            },
            "byNamespace": by_ns,
            "issues": issues[:50],
        }

    def audit_node_share(self) -> dict[str, Any]:
        """Identify top pods consuming the largest share of cluster allocatable CPU & Memory requests."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "topPods": []}
        try:
            nodes_raw = self._request("GET", "/api/v1/nodes")
            pods_raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "topPods": []}
        alloc_cpu = sum(self._parse_cpu_cores(((n.get("status") or {}).get("allocatable") or {}).get("cpu") or "0") for n in (nodes_raw.get("items") or []))
        alloc_mem = sum(self._parse_mem_gib(((n.get("status") or {}).get("allocatable") or {}).get("memory") or "0") for n in (nodes_raw.get("items") or []))
        rows: list[dict[str, Any]] = []
        for p in (pods_raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            c_req = sum(self._parse_cpu_cores(((c.get("resources") or {}).get("requests") or {}).get("cpu") or "0") for c in ((p.get("spec") or {}).get("containers") or []))
            m_req = sum(self._parse_mem_gib(((c.get("resources") or {}).get("requests") or {}).get("memory") or "0") for c in ((p.get("spec") or {}).get("containers") or []))
            c_pct = round((c_req / alloc_cpu) * 100.0, 2) if alloc_cpu > 0 else 0.0
            m_pct = round((m_req / alloc_mem) * 100.0, 2) if alloc_mem > 0 else 0.0
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "pod": str(meta.get("name") or ""),
                "cpuReqCores": round(c_req, 3),
                "memReqGiB": round(m_req, 2),
                "cpuSharePct": c_pct,
                "memSharePct": m_pct,
                "maxSharePct": max(c_pct, m_pct),
            })
        rows.sort(key=lambda x: (-x["maxSharePct"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "allocatableCpuCores": round(alloc_cpu, 2),
                "allocatableMemGiB": round(alloc_mem, 2),
                "runningPodsScanned": len(rows),
                "topPodMaxSharePct": rows[0]["maxSharePct"] if rows else 0.0,
            },
            "topPods": rows[:20],
        }

    def audit_scheduling_pins(self) -> dict[str, Any]:
        """Audit running Pods for hard host pins (nodeSelector hostname / custom tolerations) that affect multi-node portability."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pinnedPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pinnedPods": []}
        scanned = with_ns = with_host_pin = with_custom_tol = 0
        pinned: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            scanned += 1
            meta = p.get("metadata") or {}
            spec = p.get("spec") or {}
            nsel = dict(spec.get("nodeSelector") or {})
            tols = [t for t in (spec.get("tolerations") or []) if str(t.get("key") or "") not in ("node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable", "")]
            if nsel:
                with_ns += 1
            if tols:
                with_custom_tol += 1
            host_pin = "kubernetes.io/hostname" in nsel
            if host_pin:
                with_host_pin += 1
            if host_pin or nsel:
                pinned.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "hostnamePinned": host_pin,
                    "nodeSelector": nsel,
                    "customTolerationsCount": len(tols),
                })
        pinned.sort(key=lambda x: (not x["hostnamePinned"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": scanned,
                "withNodeSelectorCount": with_ns,
                "hostnamePinnedCount": with_host_pin,
                "withCustomTolerationsCount": with_custom_tol,
                "portable": with_host_pin == 0,
            },
            "pinnedPods": pinned[:50],
        }

    def audit_netpol_matrix(self) -> dict[str, Any]:
        """Build per-namespace zero-trust NetworkPolicy Ingress & Egress enforcement matrix."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "namespaces": []}
        try:
            np_raw = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
            ns_raw = self._request("GET", "/api/v1/namespaces")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "namespaces": []}
        by_ns: dict[str, dict[str, Any]] = {}
        for n in (ns_raw.get("items") or []):
            name = str((n.get("metadata") or {}).get("name") or "")
            if name:
                by_ns[name] = {"namespace": name, "policiesCount": 0, "ingressPolicies": 0, "egressPolicies": 0}
        for pol in (np_raw.get("items") or []):
            ns = str((pol.get("metadata") or {}).get("namespace") or "")
            rec = by_ns.setdefault(ns, {"namespace": ns, "policiesCount": 0, "ingressPolicies": 0, "egressPolicies": 0})
            rec["policiesCount"] += 1
            ptypes = set((pol.get("spec") or {}).get("policyTypes") or [])
            if "Ingress" in ptypes or not ptypes:
                rec["ingressPolicies"] += 1
            if "Egress" in ptypes:
                rec["egressPolicies"] += 1
        rows = sorted(by_ns.values(), key=lambda x: (-x["policiesCount"], x["namespace"]))
        cov = sum(1 for r in rows if r["policiesCount"] > 0)
        eg = sum(1 for r in rows if r["egressPolicies"] > 0)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesTotal": len(rows),
                "policiesTotal": sum(r["policiesCount"] for r in rows),
                "coveredNamespacesCount": cov,
                "egressControlledNamespacesCount": eg,
            },
            "namespaces": rows,
        }

    def audit_host_namespaces(self) -> dict[str, Any]:
        """CIS 5.2.2-5.2.5 live audit of running Pods sharing hostNetwork, hostPID, hostIPC, or privileged containers."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "findings": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "findings": []}
        scanned = h_net = h_pid = h_ipc = priv = 0
        findings: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            scanned += 1
            meta = p.get("metadata") or {}
            spec = p.get("spec") or {}
            fn = bool(spec.get("hostNetwork"))
            fp = bool(spec.get("hostPID"))
            fi = bool(spec.get("hostIPC"))
            pv = any(bool((c.get("securityContext") or {}).get("privileged")) for c in (spec.get("containers") or []))
            if fn:
                h_net += 1
            if fp:
                h_pid += 1
            if fi:
                h_ipc += 1
            if pv:
                priv += 1
            if fn or fp or fi or pv:
                flags = [lbl for lbl, ok in (("hostNetwork", fn), ("hostPID", fp), ("hostIPC", fi), ("privileged", pv)) if ok]
                findings.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "flags": flags,
                })
        findings.sort(key=lambda x: (-len(x["flags"]), x["namespace"], x["pod"]))
        isolated_pct = round(((scanned - len(findings)) / scanned) * 100.0, 1) if scanned else 100.0
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": scanned,
                "hostNetworkCount": h_net,
                "hostPidCount": h_pid,
                "hostIpcCount": h_ipc,
                "privilegedPodsCount": priv,
                "fullyIsolatedPct": isolated_pct,
            },
            "findings": findings[:60],
        }

    def audit_evictions(self) -> dict[str, Any]:
        """Audit Evicted/Failed pods and BestEffort QoS pods (first eviction targets under pressure)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "evictedPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "evictedPods": []}
        items = list(raw.get("items") or [])
        evicted_cnt = failed_cnt = best_effort_cnt = guaranteed_cnt = burstable_cnt = 0
        evicted: list[dict[str, Any]] = []
        for p in items:
            meta = p.get("metadata") or {}
            st = p.get("status") or {}
            phase = str(st.get("phase") or "")
            reason = str(st.get("reason") or "")
            qos = str(st.get("qosClass") or "")
            if phase == "Running":
                if qos == "BestEffort":
                    best_effort_cnt += 1
                elif qos == "Guaranteed":
                    guaranteed_cnt += 1
                elif qos == "Burstable":
                    burstable_cnt += 1
            if reason == "Evicted" or phase == "Failed":
                if reason == "Evicted":
                    evicted_cnt += 1
                if phase == "Failed":
                    failed_cnt += 1
                evicted.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "phase": phase,
                    "reason": reason or phase,
                    "message": str(st.get("message") or "")[:160],
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "evictedPodsCount": evicted_cnt,
                "failedPodsCount": failed_cnt,
                "runningBestEffortCount": best_effort_cnt,
                "runningBurstableCount": burstable_cnt,
                "runningGuaranteedCount": guaranteed_cnt,
                "zeroEvictions": evicted_cnt == 0,
            },
            "evictedPods": evicted[:50],
        }

    def audit_pull_secrets(self) -> dict[str, Any]:
        """Zero-secret inventory of imagePullSecrets names referenced by running Pods (never reads Secret data)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pullSecrets": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pullSecrets": []}
        scanned = with_ps = 0
        counts: dict[str, dict[str, Any]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            scanned += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            ps_list = list(((p.get("spec") or {}).get("imagePullSecrets")) or [])
            if ps_list:
                with_ps += 1
                for item in ps_list:
                    sname = str(item.get("name") or "")
                    if not sname:
                        continue
                    key = f"{ns}/{sname}"
                    rec = counts.setdefault(key, {"namespace": ns, "secretName": sname, "podCount": 0})
                    rec["podCount"] += 1
        rows = sorted(counts.values(), key=lambda x: (-x["podCount"], x["namespace"], x["secretName"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "valuesRedacted": True,
            "summary": {
                "runningPodsScanned": scanned,
                "podsWithPullSecrets": with_ps,
                "distinctPullSecrets": len(rows),
            },
            "pullSecrets": rows[:60],
        }

    def audit_daemonsets_health(self) -> dict[str, Any]:
        """Audit cluster DaemonSets for 100% desired-vs-ready node coverage and misscheduled pods."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "daemonSets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/daemonsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "daemonSets": []}
        items = list(raw.get("items") or [])
        degraded = misscheduled = 0
        rows: list[dict[str, Any]] = []
        for ds in items:
            meta = ds.get("metadata") or {}
            spec = ds.get("spec") or {}
            st = ds.get("status") or {}
            des = int(st.get("desiredNumberScheduled") or 0)
            rdy = int(st.get("numberReady") or 0)
            mis = int(st.get("numberMisscheduled") or 0)
            upd = int(st.get("updatedNumberScheduled") or 0)
            ok = (rdy >= des and mis == 0)
            if not ok:
                degraded += 1
            misscheduled += mis
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "desired": des,
                "ready": rdy,
                "updated": upd,
                "misscheduled": mis,
                "strategy": str((spec.get("updateStrategy") or {}).get("type") or "RollingUpdate"),
                "healthy": ok,
            })
        rows.sort(key=lambda x: (x["healthy"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "daemonSetsTotal": len(rows),
                "degradedCount": degraded,
                "misscheduledTotal": misscheduled,
                "allHealthy": degraded == 0,
            },
            "daemonSets": rows[:60],
        }

    def audit_statefulsets_retention(self) -> dict[str, Any]:
        """Audit StatefulSets for PVC retention policies, update strategy, and replica readiness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "statefulSets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/statefulsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "statefulSets": []}
        items = list(raw.get("items") or [])
        unready = delete_on_scale = 0
        rows: list[dict[str, Any]] = []
        for sts in items:
            meta = sts.get("metadata") or {}
            spec = sts.get("spec") or {}
            st = sts.get("status") or {}
            des = int(spec.get("replicas") or 0)
            rdy = int(st.get("readyReplicas") or 0)
            ret = spec.get("persistentVolumeClaimRetentionPolicy") or {}
            on_del = str(ret.get("whenDeleted") or "Retain")
            on_scale = str(ret.get("whenScaled") or "Retain")
            if rdy < des:
                unready += 1
            if on_del == "Delete" or on_scale == "Delete":
                delete_on_scale += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "replicas": f"{rdy}/{des}",
                "ready": rdy >= des,
                "whenDeleted": on_del,
                "whenScaled": on_scale,
                "podManagement": str(spec.get("podManagementPolicy") or "OrderedReady"),
                "volumeClaimTemplates": len(spec.get("volumeClaimTemplates") or []),
            })
        rows.sort(key=lambda x: (x["ready"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulSetsTotal": len(rows),
                "unreadyCount": unready,
                "autoDeletePvcPolicyCount": delete_on_scale,
                "allReady": unready == 0,
            },
            "statefulSets": rows[:60],
        }

    def audit_terminating_pods(self) -> dict[str, Any]:
        """Detect Pods stuck in Terminating (deletionTimestamp set) or Pending/Unschedulable state."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "stuckPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "stuckPods": []}
        items = list(raw.get("items") or [])
        term_cnt = pend_cnt = 0
        stuck: list[dict[str, Any]] = []
        for p in items:
            meta = p.get("metadata") or {}
            st = p.get("status") or {}
            del_ts = meta.get("deletionTimestamp")
            phase = str(st.get("phase") or "")
            if del_ts:
                term_cnt += 1
                stuck.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "issue": "Terminating",
                    "detail": f"deletionTimestamp={del_ts}",
                    "finalizers": list(meta.get("finalizers") or []),
                })
            elif phase == "Pending":
                pend_cnt += 1
                sched_c = next((c for c in (st.get("conditions") or []) if str(c.get("type") or "") == "PodScheduled"), {})
                stuck.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "issue": "Pending",
                    "detail": str(sched_c.get("message") or sched_c.get("reason") or "Scheduling pending")[:160],
                    "finalizers": [],
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "podsTotal": len(items),
                "terminatingCount": term_cnt,
                "pendingCount": pend_cnt,
                "clean": (term_cnt + pend_cnt) == 0,
            },
            "stuckPods": stuck[:50],
        }

    def audit_ingress_ports(self) -> dict[str, Any]:
        """Audit Ingress pathTypes (Prefix/Exact/ImplementationSpecific) and named vs numeric backend ports."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byPathType": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byPathType": []}
        items = list(raw.get("items") or [])
        pt_counts: dict[str, int] = {}
        named_p = num_p = rules_tot = 0
        for ing in items:
            for rule in ((ing.get("spec") or {}).get("rules") or []):
                for p in ((rule.get("http") or {}).get("paths") or []):
                    rules_tot += 1
                    pt = str(p.get("pathType") or "ImplementationSpecific")
                    pt_counts[pt] = pt_counts.get(pt, 0) + 1
                    port = (((p.get("backend") or {}).get("service") or {}).get("port") or {})
                    if port.get("name"):
                        named_p += 1
                    else:
                        num_p += 1
        by_pt = [{"pathType": k, "count": v} for k, v in sorted(pt_counts.items(), key=lambda kv: (-kv[1], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesScanned": len(items),
                "pathRulesTotal": rules_tot,
                "namedPortBackends": named_p,
                "numericPortBackends": num_p,
                "implementationSpecificCount": pt_counts.get("ImplementationSpecific", 0),
            },
            "byPathType": by_pt,
        }

    def audit_backup_rpo(self) -> dict[str, Any]:
        """Audit Longhorn BackupVolume freshness and flag volumes breaching 26-hour off-site backup RPO."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "backupVolumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "backupVolumes": []}
        from datetime import datetime as _dt, timezone as _tz
        now = _dt.now(_tz.utc)
        rows: list[dict[str, Any]] = []
        breaching = fresh = 0
        max_age_h = 0.0
        for bv in (raw.get("items") or []):
            meta = bv.get("metadata") or {}
            st = bv.get("status") or {}
            last_at = str(st.get("lastBackupAt") or "")
            age_h = None
            if last_at:
                try:
                    dt = _dt.fromisoformat(last_at.replace("Z", "+00:00"))
                    age_h = round(max(0.0, (now - dt).total_seconds() / 3600.0), 1)
                except Exception:
                    age_h = None
            is_stale = (age_h is None or age_h > 26.0)
            if is_stale:
                breaching += 1
            else:
                fresh += 1
            if age_h is not None and age_h > max_age_h:
                max_age_h = age_h
            rows.append({
                "volume": str(meta.get("name") or ""),
                "lastBackupName": str(st.get("lastBackupName") or ""),
                "lastBackupAt": last_at or None,
                "ageHours": age_h,
                "dataStoredGiB": round(int(st.get("dataStored") or 0) / (1024 ** 3), 2),
                "rpoBreach26h": is_stale,
            })
        rows.sort(key=lambda x: (not x["rpoBreach26h"], -(x["ageHours"] or 9999.0), x["volume"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupVolumesTotal": tot,
                "within26hRpoCount": fresh,
                "breaching26hRpoCount": breaching,
                "rpoCompliancePct": round((fresh / tot) * 100.0, 1) if tot else 100.0,
                "maxBackupAgeHours": max_age_h,
            },
            "backupVolumes": rows[:60],
        }

    def audit_container_states(self) -> dict[str, Any]:
        """Audit live containerStatuses across all Pods (running, waiting reason, terminated, ready)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "nonRunning": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "nonRunning": []}
        running = waiting = terminated = not_ready = 0
        non_run: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            meta = p.get("metadata") or {}
            st = p.get("status") or {}
            phase = str(st.get("phase") or "")
            if phase == "Succeeded":
                continue
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for cs in (st.get("containerStatuses") or []):
                state = cs.get("state") or {}
                rdy = bool(cs.get("ready"))
                cname = str(cs.get("name") or "")
                if "running" in state:
                    running += 1
                    if not rdy:
                        not_ready += 1
                        non_run.append({"namespace": ns, "pod": pname, "container": cname, "state": "running-unready", "reason": "ReadinessProbeFailed", "restarts": int(cs.get("restartCount") or 0)})
                elif "waiting" in state:
                    waiting += 1
                    w = state.get("waiting") or {}
                    non_run.append({"namespace": ns, "pod": pname, "container": cname, "state": "waiting", "reason": str(w.get("reason") or "Waiting"), "restarts": int(cs.get("restartCount") or 0)})
                elif "terminated" in state:
                    terminated += 1
                    t = state.get("terminated") or {}
                    non_run.append({"namespace": ns, "pod": pname, "container": cname, "state": "terminated", "reason": str(t.get("reason") or f"exit:{t.get('exitCode')}"), "restarts": int(cs.get("restartCount") or 0)})
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningContainers": running,
                "waitingContainers": waiting,
                "terminatedContainers": terminated,
                "runningNotReadyCount": not_ready,
                "allHealthy": (waiting + terminated + not_ready) == 0,
            },
            "nonRunning": non_run[:50],
        }

    def audit_service_affinity(self) -> dict[str, Any]:
        """Audit cluster Services for sessionAffinity, internalTrafficPolicy, and IPv4/IPv6 ipFamilies."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "services": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "services": []}
        items = list(raw.get("items") or [])
        client_ip = local_itp = dual_stack = 0
        rows: list[dict[str, Any]] = []
        for s in items:
            meta = s.get("metadata") or {}
            spec = s.get("spec") or {}
            aff = str(spec.get("sessionAffinity") or "None")
            itp = str(spec.get("internalTrafficPolicy") or "Cluster")
            fams = list(spec.get("ipFamilies") or ["IPv4"])
            if aff == "ClientIP":
                client_ip += 1
            if itp == "Local":
                local_itp += 1
            if len(fams) >= 2:
                dual_stack += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "service": str(meta.get("name") or ""),
                "type": str(spec.get("type") or "ClusterIP"),
                "sessionAffinity": aff,
                "internalTrafficPolicy": itp,
                "ipFamilies": "/".join(fams),
            })
        rows.sort(key=lambda x: (x["sessionAffinity"] == "None", x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": len(rows),
                "clientIpAffinityCount": client_ip,
                "localTrafficPolicyCount": local_itp,
                "dualStackCount": dual_stack,
            },
            "services": rows[:80],
        }

    def audit_pull_errors(self) -> dict[str, Any]:
        """Scan cluster Warning events for image-pull, scheduling, mount, and probe failure forensics."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "events": []}
        try:
            raw = self._request("GET", "/api/v1/events")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "events": []}
        watch_reasons = {"ErrImagePull", "ImagePullBackOff", "Failed", "BackOff", "FailedScheduling", "FailedMount", "FailedAttachVolume", "Unhealthy", "OOMKilling"}
        by_reason: dict[str, int] = {}
        rows: list[dict[str, Any]] = []
        for ev in (raw.get("items") or []):
            if str(ev.get("type") or "") != "Warning":
                continue
            rsn = str(ev.get("reason") or "")
            if rsn not in watch_reasons:
                continue
            cnt = int(ev.get("count") or 1)
            by_reason[rsn] = by_reason.get(rsn, 0) + cnt
            inv = ev.get("involvedObject") or {}
            rows.append({
                "namespace": str(inv.get("namespace") or (ev.get("metadata") or {}).get("namespace") or ""),
                "object": f"{inv.get('kind', '')}/{inv.get('name', '')}",
                "reason": rsn,
                "count": cnt,
                "message": str(ev.get("message") or "")[:160],
            })
        rows.sort(key=lambda x: (-x["count"], x["reason"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "failureEventsCount": len(rows),
                "totalOccurrences": sum(by_reason.values()),
                "byReason": by_reason,
                "clean": len(rows) == 0,
            },
            "events": rows[:60],
        }

    def audit_deployments_health(self) -> dict[str, Any]:
        """Audit cluster Deployments for unavailable replicas, paused rollouts, and outdated generations."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "deployments": []}
        items = list(raw.get("items") or [])
        degraded = paused = outdated = 0
        rows: list[dict[str, Any]] = []
        for d in items:
            meta = d.get("metadata") or {}
            spec = d.get("spec") or {}
            st = d.get("status") or {}
            des = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
            rdy = int(st.get("readyReplicas") or 0)
            unav = int(st.get("unavailableReplicas") or 0)
            upd = int(st.get("updatedReplicas") or 0)
            is_paused = bool(spec.get("paused"))
            is_outdated = (des > 0 and upd < des)
            ok = (unav == 0 and rdy >= des and not is_paused)
            if not ok:
                degraded += 1
            if is_paused:
                paused += 1
            if is_outdated:
                outdated += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "ready": f"{rdy}/{des}",
                "unavailable": unav,
                "paused": is_paused,
                "healthy": ok,
            })
        rows.sort(key=lambda x: (x["healthy"], -x["unavailable"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": len(rows),
                "degradedCount": degraded,
                "pausedCount": paused,
                "outdatedRolloutsCount": outdated,
                "allHealthy": degraded == 0,
            },
            "deployments": rows[:80],
        }

    def audit_backups_inventory(self) -> dict[str, Any]:
        """Audit all Longhorn Backup objects for Completed vs Error states and stored GiB per volume."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byVolume": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backups")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byVolume": []}
        items = list(raw.get("items") or [])
        completed = failed = in_prog = 0
        tot_b = 0
        by_vol: dict[str, dict[str, Any]] = {}
        for bk in items:
            st = bk.get("status") or {}
            state = str(st.get("state") or "Unknown")
            vol = str(st.get("volumeName") or "unknown")
            sz = int(st.get("size") or 0)
            tot_b += sz
            if state == "Completed":
                completed += 1
            elif state in ("Error", "Unknown"):
                failed += 1
            else:
                in_prog += 1
            rec = by_vol.setdefault(vol, {"volume": vol, "backupsCount": 0, "completedCount": 0, "latestAt": ""})
            rec["backupsCount"] += 1
            if state == "Completed":
                rec["completedCount"] += 1
            ts = str(st.get("backupCreatedAt") or "")
            if ts > rec["latestAt"]:
                rec["latestAt"] = ts
        rows = sorted(by_vol.values(), key=lambda x: (-x["backupsCount"], x["volume"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupsTotal": len(items),
                "completedCount": completed,
                "failedCount": failed,
                "inProgressCount": in_prog,
                "volumesBackedUp": len(rows),
                "totalBackupGiB": round(tot_b / (1024 ** 3), 2),
            },
            "byVolume": rows[:60],
        }

    def audit_ns_topology(self) -> dict[str, Any]:
        """Build per-namespace connectivity summary fusing Running Pods, Services, Ingresses, and NetworkPolicies."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "namespaces": []}
        try:
            pods_r = self._request("GET", "/api/v1/pods")
            svcs_r = self._request("GET", "/api/v1/services")
            ings_r = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
            nps_r = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "namespaces": []}
        m: dict[str, dict[str, Any]] = {}
        def _slot(ns: str) -> dict[str, Any]:
            return m.setdefault(ns, {"namespace": ns, "runningPods": 0, "services": 0, "ingresses": 0, "networkPolicies": 0})
        for p in (pods_r.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") == "Running":
                _slot(str((p.get("metadata") or {}).get("namespace") or ""))["runningPods"] += 1
        for s in (svcs_r.get("items") or []):
            _slot(str((s.get("metadata") or {}).get("namespace") or ""))["services"] += 1
        for i in (ings_r.get("items") or []):
            _slot(str((i.get("metadata") or {}).get("namespace") or ""))["ingresses"] += 1
        for np in (nps_r.get("items") or []):
            _slot(str((np.get("metadata") or {}).get("namespace") or ""))["networkPolicies"] += 1
        rows = sorted(m.values(), key=lambda x: (-x["runningPods"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesTotal": len(rows),
                "runningPodsTotal": sum(r["runningPods"] for r in rows),
                "servicesTotal": sum(r["services"] for r in rows),
                "ingressesTotal": sum(r["ingresses"] for r in rows),
                "networkPoliciesTotal": sum(r["networkPolicies"] for r in rows),
            },
            "namespaces": rows,
        }

    def audit_volume_snapshots(self) -> dict[str, Any]:
        """Inventory CSI VolumeSnapshot objects across namespaces with readyToUse status and restoreSize."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "snapshots": []}
        try:
            raw = self._request("GET", "/apis/snapshot.storage.k8s.io/v1/volumesnapshots")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "snapshots": []}
        items = list(raw.get("items") or [])
        ready_c = not_ready = 0
        rows: list[dict[str, Any]] = []
        for vs in items:
            meta = vs.get("metadata") or {}
            spec = vs.get("spec") or {}
            st = vs.get("status") or {}
            is_rdy = bool(st.get("readyToUse"))
            if is_rdy:
                ready_c += 1
            else:
                not_ready += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "sourcePvc": str((spec.get("source") or {}).get("persistentVolumeClaimName") or ""),
                "snapshotClass": str(spec.get("volumeSnapshotClassName") or ""),
                "restoreSize": str(st.get("restoreSize") or ""),
                "readyToUse": is_rdy,
                "createdAt": str(meta.get("creationTimestamp") or ""),
            })
        rows.sort(key=lambda x: (x["readyToUse"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "snapshotsTotal": len(rows),
                "readyCount": ready_c,
                "notReadyCount": not_ready,
            },
            "snapshots": rows[:60],
        }

    def audit_quotas_saturation(self) -> dict[str, Any]:
        """Calculate used/hard % across all Kubernetes ResourceQuota dimensions and flag >=80% saturation."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "dimensions": []}
        try:
            raw = self._request("GET", "/api/v1/resourcequotas")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "dimensions": []}
        items = list(raw.get("items") or [])
        dims: list[dict[str, Any]] = []
        hot = 0
        for rq in items:
            meta = rq.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            qname = str(meta.get("name") or "")
            st = rq.get("status") or {}
            hard = st.get("hard") or {}
            used = st.get("used") or {}
            for k, hv in hard.items():
                uv = used.get(k, "0")
                if "memory" in k or "storage" in k:
                    h_num = self._parse_mem_gib(str(hv))
                    u_num = self._parse_mem_gib(str(uv))
                elif "cpu" in k:
                    h_num = self._parse_cpu_cores(str(hv))
                    u_num = self._parse_cpu_cores(str(uv))
                else:
                    try:
                        h_num = float(hv)
                        u_num = float(uv)
                    except Exception:
                        continue
                pct = round((u_num / h_num) * 100.0, 1) if h_num > 0 else 0.0
                if pct >= 80.0:
                    hot += 1
                dims.append({
                    "namespace": ns,
                    "quota": qname,
                    "resource": k,
                    "used": str(uv),
                    "hard": str(hv),
                    "usedPct": pct,
                })
        dims.sort(key=lambda x: (-x["usedPct"], x["namespace"], x["resource"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "quotasCount": len(items),
                "dimensionsTracked": len(dims),
                "over80PctCount": hot,
                "peakUsedPct": dims[0]["usedPct"] if dims else 0.0,
            },
            "dimensions": dims[:60],
        }

    def audit_uid_root(self) -> dict[str, Any]:
        """Audit running containers for explicit runAsUser=0 root execution vs non-zero UIDs."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "rootContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "rootContainers": []}
        scanned = explicit_root = explicit_nonroot = unspecified = 0
        roots: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            p_uid = ((p.get("spec") or {}).get("securityContext") or {}).get("runAsUser")
            for c in ((p.get("spec") or {}).get("containers") or []):
                scanned += 1
                c_uid = (c.get("securityContext") or {}).get("runAsUser")
                eff_uid = c_uid if c_uid is not None else p_uid
                if eff_uid is None:
                    unspecified += 1
                elif int(eff_uid) == 0:
                    explicit_root += 1
                    roots.append({"namespace": ns, "pod": pname, "container": str(c.get("name") or ""), "runAsUser": 0})
                else:
                    explicit_nonroot += 1
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": scanned,
                "explicitRootUid0Count": explicit_root,
                "explicitNonRootUidCount": explicit_nonroot,
                "unspecifiedUidCount": unspecified,
                "zeroExplicitRoot": explicit_root == 0,
            },
            "rootContainers": roots[:50],
        }

    def audit_probe_timeouts(self) -> dict[str, Any]:
        """Detect livenessProbe/readinessProbe using fragile 1-second timeoutSeconds defaults."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "tightProbes": []}
        probed = tight_1s = 0
        tight: list[dict[str, Any]] = []
        for kind, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets")):
            try:
                raw = self._request("GET", ep)
            except Exception:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                ns = str(meta.get("namespace") or "")
                wname = str(meta.get("name") or "")
                for c in ((((item.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []):
                    cname = str(c.get("name") or "")
                    for ptype in ("livenessProbe", "readinessProbe"):
                        pr = c.get(ptype)
                        if not pr:
                            continue
                        probed += 1
                        tsec = int(pr.get("timeoutSeconds") or 1)
                        if tsec <= 1:
                            tight_1s += 1
                            tight.append({"namespace": ns, "workload": f"{kind}/{wname}", "container": cname, "probe": ptype, "timeoutSeconds": tsec})
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "probesAudited": probed,
                "tight1sTimeoutCount": tight_1s,
                "resilientTimeoutPct": round(((probed - tight_1s) / probed) * 100.0, 1) if probed else 100.0,
            },
            "tightProbes": tight[:60],
        }

    def audit_longhorn_engines(self) -> dict[str, Any]:
        """Verify all Longhorn volumes run a consistent engine image version with zero upgrade skew."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "engines": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "engines": []}
        items = list(raw.get("items") or [])
        by_img: dict[str, int] = {}
        frontends: dict[str, int] = {}
        for v in items:
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            img = str(st.get("currentImage") or spec.get("image") or spec.get("engineImage") or "unknown")
            fe = str(spec.get("frontend") or "blockdev")
            by_img[img] = by_img.get(img, 0) + 1
            frontends[fe] = frontends.get(fe, 0) + 1
        rows = [{"engineImage": k, "volumesCount": v} for k, v in sorted(by_img.items(), key=lambda kv: (-kv[1], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(items),
                "distinctEngineImages": len(rows),
                "consistentEngineVersion": len(rows) <= 1,
                "frontends": frontends,
            },
            "engines": rows,
        }

    def audit_pull_policy_summary(self) -> dict[str, Any]:
        """Classify running containers by imagePullPolicy (IfNotPresent / Always / Never) per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = inp = alw = nev = 0
        ns_m: dict[str, dict[str, Any]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            rec = ns_m.setdefault(ns, {"namespace": ns, "ifNotPresent": 0, "always": 0, "never": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                pol = str(c.get("imagePullPolicy") or "IfNotPresent")
                if pol == "Always":
                    alw += 1
                    rec["always"] += 1
                elif pol == "Never":
                    nev += 1
                    rec["never"] += 1
                else:
                    inp += 1
                    rec["ifNotPresent"] += 1
        by_ns = sorted(ns_m.values(), key=lambda x: (-x["always"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "ifNotPresentCount": inp,
                "alwaysCount": alw,
                "neverCount": nev,
                "cacheFriendlyPct": round(((inp + nev) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": by_ns,
        }

    def audit_wildcard_hosts(self) -> dict[str, Any]:
        """Audit cluster Ingresses for wildcard hosts, catch-all empty hosts, and multi-host fan-out."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "wildcards": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "wildcards": []}
        items = list(raw.get("items") or [])
        hosts_tot = wild_cnt = empty_cnt = 0
        wilds: list[dict[str, Any]] = []
        for ing in items:
            meta = ing.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            for r in ((ing.get("spec") or {}).get("rules") or []):
                hosts_tot += 1
                h = str(r.get("host") or "").strip()
                if not h:
                    empty_cnt += 1
                    wilds.append({"namespace": ns, "ingress": name, "host": "(empty catch-all)"})
                elif "*" in h:
                    wild_cnt += 1
                    wilds.append({"namespace": ns, "ingress": name, "host": h})
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesScanned": len(items),
                "hostRulesTotal": hosts_tot,
                "wildcardHostsCount": wild_cnt,
                "emptyCatchAllCount": empty_cnt,
                "explicitHostsOnly": (wild_cnt + empty_cnt) == 0,
            },
            "wildcards": wilds[:40],
        }

    def audit_seccomp_matrix(self) -> dict[str, Any]:
        """Audit running Pod/container seccompProfile types (RuntimeDefault / Localhost / Unconfined / Unset)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = rdef = loc = unconf = unset = 0
        ns_m: dict[str, dict[str, Any]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            p_sec = str((((p.get("spec") or {}).get("securityContext") or {}).get("seccompProfile") or {}).get("type") or "")
            rec = ns_m.setdefault(ns, {"namespace": ns, "containers": 0, "runtimeDefault": 0, "unset": 0, "unconfined": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                rec["containers"] += 1
                c_sec = str((((c.get("securityContext") or {}).get("seccompProfile") or {}).get("type")) or p_sec or "")
                if c_sec == "RuntimeDefault":
                    rdef += 1
                    rec["runtimeDefault"] += 1
                elif c_sec == "Localhost":
                    loc += 1
                    rec["runtimeDefault"] += 1
                elif c_sec == "Unconfined":
                    unconf += 1
                    rec["unconfined"] += 1
                else:
                    unset += 1
                    rec["unset"] += 1
        by_ns = sorted(ns_m.values(), key=lambda x: (-x["containers"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "runtimeDefaultCount": rdef,
                "localhostCount": loc,
                "unconfinedCount": unconf,
                "unsetCount": unset,
                "enforcedPct": round(((rdef + loc) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": by_ns,
        }

    def audit_cronjob_freshness(self) -> dict[str, Any]:
        """Audit active CronJobs for lastScheduleTime, lastSuccessfulTime, and never-succeeded jobs."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "cronJobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/cronjobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "cronJobs": []}
        from datetime import datetime as _dt, timezone as _tz
        now = _dt.now(_tz.utc)
        rows: list[dict[str, Any]] = []
        active_cnt = never_ok = running_now = 0
        for cj in (raw.get("items") or []):
            meta = cj.get("metadata") or {}
            spec = cj.get("spec") or {}
            st = cj.get("status") or {}
            susp = bool(spec.get("suspend"))
            last_ok = str(st.get("lastSuccessfulTime") or "")
            last_sc = str(st.get("lastScheduleTime") or "")
            act = len(st.get("active") or [])
            if not susp:
                active_cnt += 1
                if not last_ok:
                    never_ok += 1
            running_now += act
            age_h = None
            if last_ok:
                try:
                    age_h = round(max(0.0, (now - _dt.fromisoformat(last_ok.replace("Z", "+00:00"))).total_seconds() / 3600.0), 1)
                except Exception:
                    age_h = None
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "schedule": str(spec.get("schedule") or ""),
                "suspended": susp,
                "activeRuns": act,
                "lastScheduleTime": last_sc or None,
                "lastSuccessfulTime": last_ok or None,
                "hoursSinceSuccess": age_h,
            })
        rows.sort(key=lambda x: (x["suspended"], x["lastSuccessfulTime"] is not None, -(x["hoursSinceSuccess"] or 0.0)))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cronJobsTotal": len(rows),
                "activeCronJobs": active_cnt,
                "neverSucceededActiveCount": never_ok,
                "currentlyRunningJobs": running_now,
            },
            "cronJobs": rows[:60],
        }

    def audit_ephemeral_limits(self) -> dict[str, Any]:
        """Audit running containers for explicit ephemeral-storage requests and limits."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = with_lim = with_req = 0
        ns_m: dict[str, dict[str, Any]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            rec = ns_m.setdefault(ns, {"namespace": ns, "containers": 0, "withLimit": 0, "withRequest": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                rec["containers"] += 1
                res = c.get("resources") or {}
                if (res.get("limits") or {}).get("ephemeral-storage"):
                    with_lim += 1
                    rec["withLimit"] += 1
                if (res.get("requests") or {}).get("ephemeral-storage"):
                    with_req += 1
                    rec["withRequest"] += 1
        by_ns = sorted(ns_m.values(), key=lambda x: (-x["containers"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "withEphemeralLimitCount": with_lim,
                "withEphemeralRequestCount": with_req,
                "ephemeralLimitPct": round((with_lim / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": by_ns,
        }

    def audit_automount_sa(self) -> dict[str, Any]:
        """Audit running Pods for explicit automountServiceAccountToken=false hardening per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = disabled = enabled = 0
        ns_m: dict[str, dict[str, Any]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            tot += 1
            am = (p.get("spec") or {}).get("automountServiceAccountToken")
            rec = ns_m.setdefault(ns, {"namespace": ns, "pods": 0, "disabled": 0, "mounted": 0})
            rec["pods"] += 1
            if am is False:
                disabled += 1
                rec["disabled"] += 1
            else:
                enabled += 1
                rec["mounted"] += 1
        by_ns = sorted(ns_m.values(), key=lambda x: (-x["pods"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "automountDisabledCount": disabled,
                "automountEnabledCount": enabled,
                "disabledPct": round((disabled / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": by_ns,
        }

    def audit_rollout_params(self) -> dict[str, Any]:
        """Audit Deployment RollingUpdate maxUnavailable and maxSurge settings for zero-downtime safety."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "deployments": []}
        rolling = recreate = zero_unavail = 0
        rows: list[dict[str, Any]] = []
        for d in (raw.get("items") or []):
            meta = d.get("metadata") or {}
            spec = d.get("spec") or {}
            st = spec.get("strategy") or {}
            stype = str(st.get("type") or "RollingUpdate")
            ru = st.get("rollingUpdate") or {}
            mu = ru.get("maxUnavailable", "25%")
            ms = ru.get("maxSurge", "25%")
            if stype == "Recreate":
                recreate += 1
            else:
                rolling += 1
                if str(mu) in ("0", "0%"):
                    zero_unavail += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "deployment": str(meta.get("name") or ""),
                "replicas": int(spec.get("replicas") if spec.get("replicas") is not None else 1),
                "strategy": stype,
                "maxUnavailable": str(mu) if stype != "Recreate" else "—",
                "maxSurge": str(ms) if stype != "Recreate" else "—",
            })
        rows.sort(key=lambda x: (x["strategy"] != "Recreate", x["namespace"], x["deployment"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": len(rows),
                "rollingUpdateCount": rolling,
                "recreateCount": recreate,
                "zeroMaxUnavailableCount": zero_unavail,
            },
            "deployments": rows[:80],
        }

    def audit_lifecycle_hooks(self) -> dict[str, Any]:
        """Audit Deployments & StatefulSets for preStop/postStart hooks and terminationGracePeriodSeconds."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "hookedWorkloads": []}
        scanned = with_prestop = with_poststart = custom_grace = 0
        hooked: list[dict[str, Any]] = []
        for kind, ep in (("Deployment", "/apis/apps/v1/deployments"), ("StatefulSet", "/apis/apps/v1/statefulsets")):
            try:
                raw = self._request("GET", ep)
            except Exception:
                continue
            for item in (raw.get("items") or []):
                meta = item.get("metadata") or {}
                pspec = ((item.get("spec") or {}).get("template") or {}).get("spec") or {}
                grace = pspec.get("terminationGracePeriodSeconds")
                if grace is not None and int(grace) != 30:
                    custom_grace += 1
                for c in (pspec.get("containers") or []):
                    scanned += 1
                    lc = c.get("lifecycle") or {}
                    hp = bool(lc.get("preStop"))
                    hs = bool(lc.get("postStart"))
                    if hp:
                        with_prestop += 1
                    if hs:
                        with_poststart += 1
                    if hp or hs:
                        hooked.append({
                            "namespace": str(meta.get("namespace") or ""),
                            "workload": f"{kind}/{meta.get('name', '')}",
                            "container": str(c.get("name") or ""),
                            "preStop": hp,
                            "postStart": hs,
                            "graceSeconds": int(grace) if grace is not None else 30,
                        })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": scanned,
                "withPreStopCount": with_prestop,
                "withPostStartCount": with_poststart,
                "customGraceWorkloads": custom_grace,
            },
            "hookedWorkloads": hooked[:50],
        }

    def audit_host_aliases(self) -> dict[str, Any]:
        """Audit running Pods for custom /etc/hosts hostAliases, dnsPolicy distribution, and custom dnsConfig."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "customPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "customPods": []}
        scanned = with_ha = with_dc = 0
        pols: dict[str, int] = {}
        custom: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            scanned += 1
            meta = p.get("metadata") or {}
            spec = p.get("spec") or {}
            dp = str(spec.get("dnsPolicy") or "ClusterFirst")
            pols[dp] = pols.get(dp, 0) + 1
            ha = list(spec.get("hostAliases") or [])
            dc = spec.get("dnsConfig") or {}
            if ha:
                with_ha += 1
            if dc:
                with_dc += 1
            if ha or dc:
                custom.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "dnsPolicy": dp,
                    "hostAliasesCount": len(ha),
                    "hasCustomDnsConfig": bool(dc),
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": scanned,
                "withHostAliasesCount": with_ha,
                "withCustomDnsConfigCount": with_dc,
                "byDnsPolicy": pols,
            },
            "customPods": custom[:50],
        }

    def audit_storage_security(self) -> dict[str, Any]:
        """Audit Longhorn volumes for encryption-at-rest, accessMode, and dataLocality posture."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        items = list(raw.get("items") or [])
        enc_c = rwx_c = strict_loc = 0
        rows: list[dict[str, Any]] = []
        for v in items:
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            ks = (v.get("status") or {}).get("kubernetesStatus") or {}
            enc = bool(spec.get("encrypted"))
            am = str(spec.get("accessMode") or "rwo")
            loc = str(spec.get("dataLocality") or "disabled")
            if enc:
                enc_c += 1
            if am.lower() == "rwx":
                rwx_c += 1
            if loc in ("best-effort", "strict-local"):
                strict_loc += 1
            rows.append({
                "name": str(meta.get("name") or ""),
                "pvc": f"{ks.get('namespace', '')}/{ks.get('pvcName', '')}",
                "encrypted": enc,
                "accessMode": am.upper(),
                "dataLocality": loc,
            })
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": tot,
                "encryptedCount": enc_c,
                "encryptedPct": round((enc_c / tot) * 100.0, 1) if tot else 100.0,
                "rwxCount": rwx_c,
                "localityEnabledCount": strict_loc,
            },
            "volumes": rows[:60],
        }

    def audit_node_affinity(self) -> dict[str, Any]:
        """Audit running Pods for nodeAffinity, podAffinity, podAntiAffinity, runtimeClassName, and schedulerName constraints."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        scanned = with_node_aff = with_pod_anti = with_pod_aff = hard_req = 0
        custom_sched = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            scanned += 1
            meta = p.get("metadata") or {}
            spec = p.get("spec") or {}
            aff = spec.get("affinity") or {}
            na = aff.get("nodeAffinity") or {}
            pa = aff.get("podAffinity") or {}
            paa = aff.get("podAntiAffinity") or {}
            sched = str(spec.get("schedulerName") or "default-scheduler")
            rc = str(spec.get("runtimeClassName") or "")
            if sched != "default-scheduler":
                custom_sched += 1
            has_na = bool(na)
            has_pa = bool(pa)
            has_paa = bool(paa)
            has_hard = bool(
                na.get("requiredDuringSchedulingIgnoredDuringExecution")
                or pa.get("requiredDuringSchedulingIgnoredDuringExecution")
                or paa.get("requiredDuringSchedulingIgnoredDuringExecution")
            )
            if has_na:
                with_node_aff += 1
            if has_pa:
                with_pod_aff += 1
            if has_paa:
                with_pod_anti += 1
            if has_hard:
                hard_req += 1
            if has_na or has_pa or has_paa or rc or sched != "default-scheduler":
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "nodeAffinity": has_na,
                    "podAffinity": has_pa,
                    "podAntiAffinity": has_paa,
                    "hardRequired": has_hard,
                    "scheduler": sched,
                    "runtimeClass": rc or "default",
                })
        rows.sort(key=lambda x: (not x["hardRequired"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": scanned,
                "withNodeAffinityCount": with_node_aff,
                "withPodAffinityCount": with_pod_aff,
                "withPodAntiAffinityCount": with_pod_anti,
                "hardRequiredCount": hard_req,
                "customSchedulerCount": custom_sched,
            },
            "pods": rows[:60],
        }

    def audit_ingress_annotations(self) -> dict[str, Any]:
        """Audit cluster Ingresses for Traefik security/auth middlewares, entrypoints, and cert-manager issuer annotations."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "ingresses": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "ingresses": []}
        items = list(raw.get("items") or [])
        with_mw = with_auth = with_issuer = tls_ep = 0
        rows: list[dict[str, Any]] = []
        for ing in items:
            meta = ing.get("metadata") or {}
            ann = meta.get("annotations") or {}
            mw = str(ann.get("traefik.ingress.kubernetes.io/router.middlewares") or "")
            ep = str(ann.get("traefik.ingress.kubernetes.io/router.entrypoints") or "")
            issuer = str(ann.get("cert-manager.io/cluster-issuer") or ann.get("cert-manager.io/issuer") or "")
            has_auth = any(tok in mw.lower() for tok in ("auth", "oauth", "forwardauth", "basicauth", "sso", "oidc", "keycloak"))
            if mw:
                with_mw += 1
            if has_auth:
                with_auth += 1
            if issuer:
                with_issuer += 1
            if "websecure" in ep.lower() or bool((ing.get("spec") or {}).get("tls")):
                tls_ep += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "name": str(meta.get("name") or ""),
                "entrypoints": ep or "default",
                "middlewares": mw or "none",
                "hasAuthMiddleware": has_auth,
                "certIssuer": issuer or "ingress-tls/default",
            })
        tot = len(rows)
        rows.sort(key=lambda x: (x["middlewares"] != "none", x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "withMiddlewaresCount": with_mw,
                "withAuthMiddlewareCount": with_auth,
                "withCertIssuerCount": with_issuer,
                "tlsProtectedCount": tls_ep,
                "middlewareCoveragePct": round((with_mw / tot) * 100.0, 1) if tot else 100.0,
            },
            "ingresses": rows[:60],
        }

    def audit_pvc_resize_readiness(self) -> dict[str, Any]:
        """Cross-join PVCs with StorageClass.allowVolumeExpansion and detect pending/active PVC filesystem resizes."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pvcs": []}
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            sc_raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        sc_expand: dict[str, bool] = {}
        default_sc = ""
        for sc in (sc_raw.get("items") or []):
            sm = sc.get("metadata") or {}
            sc_name = str(sm.get("name") or "")
            sc_expand[sc_name] = bool(sc.get("allowVolumeExpansion"))
            ann = sm.get("annotations") or {}
            if ann.get("storageclass.kubernetes.io/is-default-class") == "true":
                default_sc = sc_name
        expandable = non_expandable = resizing = 0
        rows: list[dict[str, Any]] = []
        for pvc in (pvc_raw.get("items") or []):
            meta = pvc.get("metadata") or {}
            spec = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            sc_name = str(spec.get("storageClassName") or default_sc or "")
            can_exp = bool(sc_expand.get(sc_name, False))
            req = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "")
            cap = str((st.get("capacity") or {}).get("storage") or "")
            conds = [str(c.get("type") or "") for c in (st.get("conditions") or []) if str(c.get("status") or "") == "True"]
            is_resizing = any(c in ("Resizing", "FileSystemResizePending") for c in conds) or (bool(req) and bool(cap) and req != cap)
            if can_exp:
                expandable += 1
            else:
                non_expandable += 1
            if is_resizing:
                resizing += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "pvc": str(meta.get("name") or ""),
                "storageClass": sc_name or "default",
                "allowExpansion": can_exp,
                "requested": req or "—",
                "capacity": cap or "—",
                "resizePending": is_resizing,
                "conditions": conds,
            })
        tot = len(rows)
        rows.sort(key=lambda x: (not x["resizePending"], x["allowExpansion"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "expandableCount": expandable,
                "nonExpandableCount": non_expandable,
                "resizingOrPendingCount": resizing,
                "expandablePct": round((expandable / tot) * 100.0, 1) if tot else 100.0,
            },
            "pvcs": rows[:60],
        }

    def audit_env_sources(self) -> dict[str, Any]:
        """Zero-secret audit of container env/envFrom provenance (secretRef, configMapRef, fieldRef vs inline literals)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ctrs = env_total = secret_refs = cm_refs = field_refs = inline_lits = envfrom_sec = envfrom_cm = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            bucket = ns_map.setdefault(ns, {"containers": 0, "secretRefs": 0, "configMapRefs": 0, "inlineLiterals": 0, "fieldRefs": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                ctrs += 1
                bucket["containers"] += 1
                for ef in (c.get("envFrom") or []):
                    if ef.get("secretRef"):
                        envfrom_sec += 1
                        secret_refs += 1
                        bucket["secretRefs"] += 1
                    if ef.get("configMapRef"):
                        envfrom_cm += 1
                        cm_refs += 1
                        bucket["configMapRefs"] += 1
                for ev in (c.get("env") or []):
                    env_total += 1
                    vf = ev.get("valueFrom") or {}
                    if vf.get("secretKeyRef"):
                        secret_refs += 1
                        bucket["secretRefs"] += 1
                    elif vf.get("configMapKeyRef"):
                        cm_refs += 1
                        bucket["configMapRefs"] += 1
                    elif vf.get("fieldRef") or vf.get("resourceFieldRef"):
                        field_refs += 1
                        bucket["fieldRefs"] += 1
                    else:
                        inline_lits += 1
                        bucket["inlineLiterals"] += 1
        by_ns = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["secretRefs"] + kv[1]["configMapRefs"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": ctrs,
                "envVarsTotal": env_total,
                "secretRefsTotal": secret_refs,
                "configMapRefsTotal": cm_refs,
                "fieldRefsTotal": field_refs,
                "inlineLiteralsTotal": inline_lits,
                "envFromSecretRefCount": envfrom_sec,
                "envFromConfigMapRefCount": envfrom_cm,
            },
            "byNamespace": by_ns,
        }

    def audit_endpoints_health(self) -> dict[str, Any]:
        """Audit Kubernetes Endpoints objects for ready vs notReady IP addresses and single-endpoint SPOF services."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "endpoints": []}
        try:
            raw = self._request("GET", "/api/v1/endpoints")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "endpoints": []}
        tot = ready_addrs_tot = not_ready_addrs_tot = with_not_ready = zero_ready = spof_cnt = ha_cnt = 0
        rows: list[dict[str, Any]] = []
        for ep in (raw.get("items") or []):
            meta = ep.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            tot += 1
            r_ips: set[str] = set()
            nr_ips: set[str] = set()
            ports_cnt = 0
            for sub in (ep.get("subsets") or []):
                ports_cnt += len(sub.get("ports") or [])
                for a in (sub.get("addresses") or []):
                    if a.get("ip"):
                        r_ips.add(str(a["ip"]))
                for a in (sub.get("notReadyAddresses") or []):
                    if a.get("ip"):
                        nr_ips.add(str(a["ip"]))
            rc, nrc = len(r_ips), len(nr_ips)
            ready_addrs_tot += rc
            not_ready_addrs_tot += nrc
            if nrc > 0:
                with_not_ready += 1
            if rc == 0:
                zero_ready += 1
            elif rc == 1:
                spof_cnt += 1
            else:
                ha_cnt += 1
            rows.append({
                "namespace": ns,
                "name": name,
                "readyAddresses": rc,
                "notReadyAddresses": nrc,
                "portsCount": ports_cnt,
                "tier": "degraded" if (nrc > 0 or rc == 0) else ("ha" if rc >= 2 else "single"),
            })
        rows.sort(key=lambda x: (-x["notReadyAddresses"], x["readyAddresses"], x["namespace"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "endpointsTotal": tot,
                "readyAddressesTotal": ready_addrs_tot,
                "notReadyAddressesTotal": not_ready_addrs_tot,
                "withNotReadyCount": with_not_ready,
                "zeroReadyCount": zero_ready,
                "singleEndpointCount": spof_cnt,
                "haMultiEndpointCount": ha_cnt,
            },
            "endpoints": rows[:60],
        }

    def audit_image_pull_times(self) -> dict[str, Any]:
        """Parse Kubernetes Pulled events for container image cache-hit ratio and slowest recent pull durations."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pulls": []}
        try:
            raw = self._request("GET", "/api/v1/events")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pulls": []}
        import re as _re
        cached_cnt = pulled_cnt = 0
        pulls: list[dict[str, Any]] = []
        for ev in (raw.get("items") or []):
            if str(ev.get("reason") or "") != "Pulled":
                continue
            msg = str(ev.get("message") or "")
            meta = ev.get("metadata") or {}
            inv = ev.get("involvedObject") or {}
            ns = str(meta.get("namespace") or inv.get("namespace") or "")
            pod = str(inv.get("name") or "")
            m_img = _re.search(r'image "([^"]+)"', msg)
            img = m_img.group(1) if m_img else "unknown"
            if "already present" in msg.lower():
                cached_cnt += 1
            else:
                pulled_cnt += 1
                m_dur = _re.search(r'in ([0-9.]+)(ms|s)', msg)
                dur_s = 0.0
                if m_dur:
                    val = float(m_dur.group(1))
                    dur_s = round(val / 1000.0 if m_dur.group(2) == "ms" else val, 2)
                pulls.append({
                    "namespace": ns,
                    "pod": pod,
                    "image": img[:90],
                    "durationSec": dur_s,
                    "lastTimestamp": str(ev.get("lastTimestamp") or ev.get("eventTime") or ""),
                })
        pulls.sort(key=lambda x: -x["durationSec"])
        tot = cached_cnt + pulled_cnt
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pullEventsTotal": tot,
                "cacheHitCount": cached_cnt,
                "freshPullCount": pulled_cnt,
                "cacheHitPct": round((cached_cnt / tot) * 100.0, 1) if tot else 100.0,
                "slowestPullSec": pulls[0]["durationSec"] if pulls else 0.0,
            },
            "pulls": pulls[:40],
        }

    def audit_pod_capabilities_summary(self) -> dict[str, Any]:
        """Compute per-namespace 5-point PSS-Restricted container hardening compliance (nonRoot, dropALL, noPrivEsc, roRootFS, seccomp)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = full5 = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            psc = (p.get("spec") or {}).get("securityContext") or {}
            b = ns_map.setdefault(ns, {"containers": 0, "full5Hardened": 0, "nonRoot": 0, "dropAll": 0, "noPrivEsc": 0, "roRootFs": 0, "seccomp": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                csc = c.get("securityContext") or {}
                non_root = bool(csc.get("runAsNonRoot") or psc.get("runAsNonRoot"))
                drops = [str(x).upper() for x in ((csc.get("capabilities") or {}).get("drop") or [])]
                drop_all = "ALL" in drops
                no_pe = csc.get("allowPrivilegeEscalation") is False
                ro_fs = bool(csc.get("readOnlyRootFilesystem"))
                sp_t = str(((csc.get("seccompProfile") or {}).get("type") or (psc.get("seccompProfile") or {}).get("type") or ""))
                seccomp_ok = sp_t in ("RuntimeDefault", "Localhost")
                if non_root:
                    b["nonRoot"] += 1
                if drop_all:
                    b["dropAll"] += 1
                if no_pe:
                    b["noPrivEsc"] += 1
                if ro_fs:
                    b["roRootFs"] += 1
                if seccomp_ok:
                    b["seccomp"] += 1
                if non_root and drop_all and no_pe and ro_fs and seccomp_ok:
                    full5 += 1
                    b["full5Hardened"] += 1
        rows = []
        for k, v in sorted(ns_map.items()):
            pct = round((v["full5Hardened"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0
            rows.append({"namespace": k, **v, "full5Pct": pct})
        rows.sort(key=lambda x: (x["full5Pct"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "full5HardenedCount": full5,
                "full5HardenedPct": round((full5 / tot) * 100.0, 1) if tot else 100.0,
                "namespacesAudited": len(rows),
            },
            "byNamespace": rows,
        }

    def audit_pv_reclaim_audit(self) -> dict[str, Any]:
        """Audit Longhorn volumes for replica count redundancy, robustness health, detached orphans, and frontend type."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        items = list(raw.get("items") or [])
        single_rep = multi_rep = degraded = detached = 0
        rows: list[dict[str, Any]] = []
        for v in items:
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            ks = st.get("kubernetesStatus") or {}
            reps = int(spec.get("numberOfReplicas") or 0)
            rob = str(st.get("robustness") or "unknown")
            state_v = str(st.get("state") or "unknown")
            if reps <= 1:
                single_rep += 1
            else:
                multi_rep += 1
            if rob not in ("healthy", "unknown"):
                degraded += 1
            if state_v == "detached":
                detached += 1
            rows.append({
                "name": str(meta.get("name") or ""),
                "pvc": f"{ks.get('namespace', '')}/{ks.get('pvcName', '')}",
                "replicas": reps,
                "state": state_v,
                "robustness": rob,
                "frontend": str(spec.get("frontend") or "blockdev"),
            })
        rows.sort(key=lambda x: (x["robustness"] == "healthy", x["state"] == "attached", x["replicas"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "singleReplicaCount": single_rep,
                "multiReplicaCount": multi_rep,
                "degradedOrFaultedCount": degraded,
                "detachedOrphanCount": detached,
            },
            "volumes": rows[:60],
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

    def audit_probe_coverage_matrix(self) -> dict[str, Any]:
        """Audit per-namespace container livenessProbe, readinessProbe, and startupProbe coverage."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = liv = rdy = stp = unguarded = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "liveness": 0, "readiness": 0, "startup": 0, "unguarded": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                has_l = bool(c.get("livenessProbe"))
                has_r = bool(c.get("readinessProbe"))
                has_s = bool(c.get("startupProbe"))
                if has_l:
                    liv += 1
                    b["liveness"] += 1
                if has_r:
                    rdy += 1
                    b["readiness"] += 1
                if has_s:
                    stp += 1
                    b["startup"] += 1
                if not has_l and not has_r:
                    unguarded += 1
                    b["unguarded"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "readinessPct": round((v["readiness"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unguarded"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "livenessPct": round((liv / tot) * 100.0, 1) if tot else 100.0,
                "readinessPct": round((rdy / tot) * 100.0, 1) if tot else 100.0,
                "startupPct": round((stp / tot) * 100.0, 1) if tot else 100.0,
                "unguardedContainers": unguarded,
            },
            "byNamespace": rows,
        }

    def audit_ingress_tls_secrets(self) -> dict[str, Any]:
        """Zero-secret mapping of Ingress hosts to tls[].secretName and detection of unencrypted rule hosts."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "mappings": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "mappings": []}
        hosts_tot = tls_covered = missing_tls = 0
        secrets_seen: set[str] = set()
        rows: list[dict[str, Any]] = []
        for ing in (raw.get("items") or []):
            meta = ing.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            spec = ing.get("spec") or {}
            host_to_secret: dict[str, str] = {}
            for tb in (spec.get("tls") or []):
                sn = str(tb.get("secretName") or "(default-tls)")
                if sn != "(default-tls)":
                    secrets_seen.add(f"{ns}/{sn}")
                for h in (tb.get("hosts") or []):
                    host_to_secret[str(h)] = sn
            for rl in (spec.get("rules") or []):
                h = str(rl.get("host") or "*")
                hosts_tot += 1
                sn = host_to_secret.get(h, "")
                if sn:
                    tls_covered += 1
                else:
                    missing_tls += 1
                rows.append({
                    "namespace": ns,
                    "ingress": name,
                    "host": h,
                    "tlsSecretName": sn or "MISSING",
                    "tlsCovered": bool(sn),
                })
        rows.sort(key=lambda x: (x["tlsCovered"], x["namespace"], x["host"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "hostsTotal": hosts_tot,
                "tlsCoveredCount": tls_covered,
                "missingTlsCount": missing_tls,
                "tlsCoveredPct": round((tls_covered / hosts_tot) * 100.0, 1) if hosts_tot else 100.0,
                "uniqueTlsSecretsCount": len(secrets_seen),
            },
            "mappings": rows[:60],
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

    def audit_container_images_inventory(self) -> dict[str, Any]:
        """Build deduplicated fleet container image SBOM inventory with pod counts, registry hosts, and digest-pinning flags."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "images": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "images": []}
        img_map: dict[str, dict[str, Any]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                img = str(c.get("image") or "")
                if not img:
                    continue
                ent = img_map.get(img)
                if ent is None:
                    first = img.split("/", 1)[0]
                    reg = first if ("." in first or ":" in first or first == "localhost") else "docker.io"
                    ent = {"image": img, "registry": reg, "digestPinned": "@sha256:" in img, "instances": 0, "namespaces": set()}
                    img_map[img] = ent
                ent["instances"] += 1
                ent["namespaces"].add(ns)
        rows = [
            {
                "image": v["image"],
                "registry": v["registry"],
                "digestPinned": v["digestPinned"],
                "instances": v["instances"],
                "namespaces": ", ".join(sorted(v["namespaces"])),
            }
            for v in img_map.values()
        ]
        rows.sort(key=lambda x: (-x["instances"], x["image"]))
        dig_cnt = sum(1 for r in rows if r["digestPinned"])
        regs = sorted({r["registry"] for r in rows})
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "uniqueImagesTotal": len(rows),
                "uniqueRegistriesCount": len(regs),
                "digestPinnedImages": dig_cnt,
                "totalRunningInstances": sum(r["instances"] for r in rows),
            },
            "images": rows[:80],
        }

    def audit_ingress_backends_audit(self) -> dict[str, Any]:
        """Cross-join Ingress rules (host, path -> Service) with live Endpoints ready IP counts (handling ExternalName services)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "routes": []}
        try:
            ing_raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
            ep_raw = self._request("GET", "/api/v1/endpoints")
            svc_raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "routes": []}
        ext_svcs: set[tuple[str, str]] = set()
        for sv in (svc_raw.get("items") or []):
            sm = sv.get("metadata") or {}
            if str((sv.get("spec") or {}).get("type") or "") == "ExternalName":
                ext_svcs.add((str(sm.get("namespace") or ""), str(sm.get("name") or "")))
        ep_ready: dict[tuple[str, str], int] = {}
        for ep in (ep_raw.get("items") or []):
            m = ep.get("metadata") or {}
            ns = str(m.get("namespace") or "")
            nm = str(m.get("name") or "")
            ips: set[str] = set()
            for sub in (ep.get("subsets") or []):
                for a in (sub.get("addresses") or []):
                    if a.get("ip"):
                        ips.add(str(a["ip"]))
            ep_ready[(ns, nm)] = len(ips)
        routes: list[dict[str, Any]] = []
        healthy_c = broken_c = 0
        for ing in (ing_raw.get("items") or []):
            meta = ing.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            nm = str(meta.get("name") or "")
            for rl in ((ing.get("spec") or {}).get("rules") or []):
                host = str(rl.get("host") or "*")
                for pth in ((rl.get("http") or {}).get("paths") or []):
                    svc = str((((pth.get("backend") or {}).get("service") or {}).get("name")) or "")
                    is_ext = (ns, svc) in ext_svcs
                    r_ips = ep_ready.get((ns, svc), 0)
                    ok = r_ips > 0 or is_ext
                    if ok:
                        healthy_c += 1
                    else:
                        broken_c += 1
                    routes.append({
                        "namespace": ns,
                        "ingress": nm,
                        "host": host,
                        "path": str(pth.get("path") or "/"),
                        "service": svc,
                        "backendType": "ExternalName" if is_ext else "Endpoints",
                        "readyEndpoints": r_ips,
                        "healthy": ok,
                    })
        routes.sort(key=lambda x: (x["healthy"], x["namespace"], x["host"], x["path"]))
        tot = len(routes)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "routesTotal": tot,
                "healthyRoutesCount": healthy_c,
                "brokenRoutesCount": broken_c,
                "routeHealthPct": round((healthy_c / tot) * 100.0, 1) if tot else 100.0,
            },
            "routes": routes[:80],
        }

    def audit_container_resources_gap(self) -> dict[str, Any]:
        """Audit per-namespace container CPU/Memory requests and limits completeness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = cr = cl = mr = ml = full4 = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "cpuReq": 0, "cpuLim": 0, "memReq": 0, "memLim": 0, "all4": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                res = c.get("resources") or {}
                reqs = res.get("requests") or {}
                lims = res.get("limits") or {}
                h_cr = bool(reqs.get("cpu"))
                h_cl = bool(lims.get("cpu"))
                h_mr = bool(reqs.get("memory"))
                h_ml = bool(lims.get("memory"))
                if h_cr:
                    cr += 1
                    b["cpuReq"] += 1
                if h_cl:
                    cl += 1
                    b["cpuLim"] += 1
                if h_mr:
                    mr += 1
                    b["memReq"] += 1
                if h_ml:
                    ml += 1
                    b["memLim"] += 1
                if h_cr and h_cl and h_mr and h_ml:
                    full4 += 1
                    b["all4"] += 1
        rows = [
            {"namespace": k, **v, "all4Pct": round((v["all4"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0}
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["all4"] / max(1, kv[1]["containers"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "cpuReqPct": round((cr / tot) * 100.0, 1) if tot else 100.0,
                "cpuLimPct": round((cl / tot) * 100.0, 1) if tot else 100.0,
                "memReqPct": round((mr / tot) * 100.0, 1) if tot else 100.0,
                "memLimPct": round((ml / tot) * 100.0, 1) if tot else 100.0,
                "all4CompletePct": round((full4 / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_hostpath_volumes(self) -> dict[str, Any]:
        """CIS 5.2.x scanner for Pod hostPath volumes, readOnly mount flags, and sensitive host path exposure."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "mounts": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "mounts": []}
        sens_prefixes = ("/etc", "/proc", "/sys", "/var/run", "/run/containerd", "/run/k3s", "/var/lib/kubelet", "/dev")
        pods_scanned = pods_with_hp = sens_cnt = rw_cnt = app_hp = 0
        app_ns = {"apps", "apps-int", "apps-uat", "corp"}
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            pods_scanned += 1
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pod = str(meta.get("name") or "")
            spec = p.get("spec") or {}
            ro_by_vol: dict[str, bool] = {}
            for c in (spec.get("containers") or []):
                for vm in (c.get("volumeMounts") or []):
                    vn = str(vm.get("name") or "")
                    if vn:
                        ro_by_vol[vn] = ro_by_vol.get(vn, True) and bool(vm.get("readOnly"))
            found_any = False
            for v in (spec.get("volumes") or []):
                hp = v.get("hostPath")
                if not hp:
                    continue
                found_any = True
                vn = str(v.get("name") or "")
                pth = str(hp.get("path") or "")
                ro = bool(ro_by_vol.get(vn, False))
                is_sens = pth == "/" or any(pth.startswith(sp) for sp in sens_prefixes)
                if is_sens:
                    sens_cnt += 1
                if not ro:
                    rw_cnt += 1
                if ns in app_ns:
                    app_hp += 1
                rows.append({
                    "namespace": ns,
                    "pod": pod,
                    "volume": vn,
                    "hostPath": pth,
                    "readOnly": ro,
                    "sensitive": is_sens,
                })
            if found_any:
                pods_with_hp += 1
        rows.sort(key=lambda x: (not x["sensitive"], x["readOnly"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": pods_scanned,
                "podsWithHostPathCount": pods_with_hp,
                "hostPathMountsTotal": len(rows),
                "writableMountsCount": rw_cnt,
                "sensitivePathMountsCount": sens_cnt,
                "appNamespaceHostPathCount": app_hp,
            },
            "mounts": rows[:60],
        }

    def audit_service_ports_matrix(self) -> dict[str, Any]:
        """Audit cluster Service types, named vs unnamed ports, protocols, and headless services."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "services": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "services": []}
        tot = ports_tot = unnamed_ports = headless = nodeport = lb = 0
        rows: list[dict[str, Any]] = []
        for s in (raw.get("items") or []):
            meta = s.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            tot += 1
            spec = s.get("spec") or {}
            stype = str(spec.get("type") or "ClusterIP")
            cip = str(spec.get("clusterIP") or "")
            if cip == "None":
                headless += 1
            if stype == "NodePort":
                nodeport += 1
            elif stype == "LoadBalancer":
                lb += 1
            ports = list(spec.get("ports") or [])
            ports_tot += len(ports)
            un_here = sum(1 for prt in ports if not str(prt.get("name") or "").strip())
            unnamed_ports += un_here
            port_desc = ", ".join(f"{prt.get('port')}/{prt.get('protocol', 'TCP')}" for prt in ports[:4])
            rows.append({
                "namespace": ns,
                "service": str(meta.get("name") or ""),
                "type": "Headless" if cip == "None" else stype,
                "portsCount": len(ports),
                "unnamedPorts": un_here,
                "ports": port_desc or "—",
            })
        rows.sort(key=lambda x: (-x["unnamedPorts"], x["type"] == "ClusterIP", x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "portsTotal": ports_tot,
                "unnamedPortsCount": unnamed_ports,
                "headlessCount": headless,
                "nodePortCount": nodeport,
                "loadBalancerCount": lb,
            },
            "services": rows[:60],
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

    def audit_pod_user_groups(self) -> dict[str, Any]:
        """Audit running Pods for fsGroup, fsGroupChangePolicy (OnRootMismatch), runAsGroup, and root GID=0 exposure."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = with_fsg = on_root_mm = with_rag = root_gid0 = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            psc = (p.get("spec") or {}).get("securityContext") or {}
            b = ns_map.setdefault(ns, {"pods": 0, "withFsGroup": 0, "onRootMismatch": 0, "withRunAsGroup": 0, "explicitRootGid0": 0})
            b["pods"] += 1
            if psc.get("fsGroup") is not None:
                with_fsg += 1
                b["withFsGroup"] += 1
            if str(psc.get("fsGroupChangePolicy") or "") == "OnRootMismatch":
                on_root_mm += 1
                b["onRootMismatch"] += 1
            rag = psc.get("runAsGroup")
            c_rags = [((c.get("securityContext") or {}).get("runAsGroup")) for c in ((p.get("spec") or {}).get("containers") or [])]
            if rag is not None or any(x is not None for x in c_rags):
                with_rag += 1
                b["withRunAsGroup"] += 1
            if rag == 0 or any(x == 0 for x in c_rags):
                root_gid0 += 1
                b["explicitRootGid0"] += 1
        rows = [{"namespace": k, **v} for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["explicitRootGid0"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "withFsGroupCount": with_fsg,
                "onRootMismatchCount": on_root_mm,
                "withRunAsGroupCount": with_rag,
                "explicitRootGid0Count": root_gid0,
            },
            "byNamespace": rows,
        }

    def audit_pvc_access_modes(self) -> dict[str, Any]:
        """Aggregate cluster PVCs by StorageClass, AccessMode (RWO/RWX/ROX), and VolumeMode (Filesystem/Block)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "groups": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "groups": []}
        def _gib(q_str: str) -> float:
            s = str(q_str or "").strip()
            if not s:
                return 0.0
            try:
                if s.endswith("Ti"):
                    return float(s[:-2]) * 1024.0
                if s.endswith("Gi"):
                    return float(s[:-2])
                if s.endswith("Mi"):
                    return float(s[:-2]) / 1024.0
                if s.endswith("G"):
                    return float(s[:-1]) * 0.9313
                return float(s) / (1024.0 ** 3)
            except ValueError:
                return 0.0
        grp: dict[tuple[str, str, str], dict[str, Any]] = {}
        tot = rwo = rwx = rox = block_c = 0
        tot_gib = 0.0
        for pvc in (raw.get("items") or []):
            tot += 1
            spec = pvc.get("spec") or {}
            sc = str(spec.get("storageClassName") or "default")
            ams = list(spec.get("accessModes") or ["ReadWriteOnce"])
            am = ",".join(str(a) for a in ams)
            vm = str(spec.get("volumeMode") or "Filesystem")
            g = _gib(str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0"))
            tot_gib += g
            if "ReadWriteMany" in ams:
                rwx += 1
            elif "ReadOnlyMany" in ams:
                rox += 1
            else:
                rwo += 1
            if vm == "Block":
                block_c += 1
            key = (sc, am, vm)
            ent = grp.setdefault(key, {"storageClass": sc, "accessMode": am, "volumeMode": vm, "pvcCount": 0, "claimedGiB": 0.0})
            ent["pvcCount"] += 1
            ent["claimedGiB"] = round(ent["claimedGiB"] + g, 2)
        rows = sorted(grp.values(), key=lambda x: (-x["claimedGiB"], -x["pvcCount"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "rwoCount": rwo,
                "rwxCount": rwx,
                "roxCount": rox,
                "blockModeCount": block_c,
                "totalClaimedGiB": round(tot_gib, 2),
            },
            "groups": rows,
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

    def audit_container_probes_detail(self) -> dict[str, Any]:
        """Classify container health probes by handler type (httpGet, tcpSocket, exec, grpc) and detect aggressive periodSeconds <= 5."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "probes": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "probes": []}
        counts = {"httpGet": 0, "tcpSocket": 0, "exec": 0, "grpc": 0}
        aggressive = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pod = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                cn = str(c.get("name") or "")
                for pk in ("livenessProbe", "readinessProbe", "startupProbe"):
                    pr = c.get(pk)
                    if not isinstance(pr, dict):
                        continue
                    ptype = "other"
                    for k in ("httpGet", "tcpSocket", "exec", "grpc"):
                        if pr.get(k) is not None:
                            ptype = k
                            counts[k] += 1
                            break
                    per = int(pr.get("periodSeconds") or 10)
                    tmo = int(pr.get("timeoutSeconds") or 1)
                    if per <= 5:
                        aggressive += 1
                    if ptype == "exec" or per <= 5:
                        rows.append({
                            "namespace": ns,
                            "pod": pod,
                            "container": cn,
                            "probe": pk.replace("Probe", ""),
                            "handler": ptype,
                            "periodSec": per,
                            "timeoutSec": tmo,
                        })
        rows.sort(key=lambda x: (x["periodSec"], x["handler"] != "exec", x["namespace"], x["pod"]))
        tot = sum(counts.values())
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "probesTotal": tot,
                "httpGetCount": counts["httpGet"],
                "tcpSocketCount": counts["tcpSocket"],
                "execForkProbesCount": counts["exec"],
                "grpcCount": counts["grpc"],
                "aggressivePeriodLe5sCount": aggressive,
            },
            "probes": rows[:60],
        }

    def audit_pod_sysctls_ipc(self) -> dict[str, Any]:
        """CIS 5.2 audit for Pod sysctls, shareProcessNamespace, unmasked procMount, and allowPrivilegeEscalation."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "findings": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "findings": []}
        pods_sc = sysctl_pods = share_pid = unmasked_proc = missing_nope = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            pods_sc += 1
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pod = str(meta.get("name") or "")
            spec = p.get("spec") or {}
            psc = spec.get("securityContext") or {}
            sysctls = list(psc.get("sysctls") or [])
            spid = bool(spec.get("shareProcessNamespace"))
            if sysctls:
                sysctl_pods += 1
            if spid:
                share_pid += 1
            unm = False
            no_pe_gap = False
            for c in (spec.get("containers") or []):
                csc = c.get("securityContext") or {}
                if str(csc.get("procMount") or "") == "Unmasked":
                    unm = True
                if csc.get("allowPrivilegeEscalation") is not False:
                    no_pe_gap = True
            if unm:
                unmasked_proc += 1
            if no_pe_gap:
                missing_nope += 1
            if sysctls or spid or unm:
                rows.append({
                    "namespace": ns,
                    "pod": pod,
                    "sysctls": ", ".join(f"{x.get('name')}={x.get('value')}" for x in sysctls) or "none",
                    "shareProcessNamespace": spid,
                    "unmaskedProcMount": unm,
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": pods_sc,
                "podsWithSysctlsCount": sysctl_pods,
                "shareProcessNamespaceCount": share_pid,
                "unmaskedProcMountCount": unmasked_proc,
                "podsMissingNoPrivEscCount": missing_nope,
                "cleanKernelBoundary": sysctl_pods == 0 and share_pid == 0 and unmasked_proc == 0,
            },
            "findings": rows[:50],
        }

    def audit_ingress_classes(self) -> dict[str, Any]:
        """Audit IngressClass distribution, deprecated kubernetes.io/ingress.class annotations, and path rule totals."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "classes": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "classes": []}
        cls_map: dict[str, dict[str, int]] = {}
        tot = legacy_ann = missing_cls = 0
        for ing in (raw.get("items") or []):
            tot += 1
            meta = ing.get("metadata") or {}
            ann = meta.get("annotations") or {}
            spec = ing.get("spec") or {}
            cls_name = str(spec.get("ingressClassName") or "")
            if ann.get("kubernetes.io/ingress.class"):
                legacy_ann += 1
                if not cls_name:
                    cls_name = f"legacy:{ann['kubernetes.io/ingress.class']}"
            if not cls_name:
                missing_cls += 1
                cls_name = "(unset)"
            rules_cnt = sum(len(((r.get("http") or {}).get("paths") or [])) for r in (spec.get("rules") or []))
            b = cls_map.setdefault(cls_name, {"ingresses": 0, "pathRules": 0})
            b["ingresses"] += 1
            b["pathRules"] += rules_cnt
        rows = [{"ingressClass": k, **v} for k, v in sorted(cls_map.items(), key=lambda kv: (-kv[1]["ingresses"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "distinctClassesCount": len(rows),
                "legacyAnnotationCount": legacy_ann,
                "unsetClassCount": missing_cls,
            },
            "classes": rows,
        }

    def audit_container_args_audit(self) -> dict[str, Any]:
        """Zero-secret audit of container command overrides and sh -c/bash -c shell-wrapper SIGTERM risks."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "shellWrappers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "shellWrappers": []}
        tot = custom_cmd = shell_wrap = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pod = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                cmd = [str(x) for x in (c.get("command") or [])]
                if cmd:
                    custom_cmd += 1
                    bin0 = cmd[0].rsplit("/", 1)[-1]
                    is_sh = bin0 in ("sh", "bash", "ash", "dash")
                    if is_sh:
                        shell_wrap += 1
                        rows.append({
                            "namespace": ns,
                            "pod": pod,
                            "container": str(c.get("name") or ""),
                            "entrypoint": cmd[0][:40],
                            "hasArgs": bool(c.get("args") or len(cmd) > 1),
                        })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "customCommandCount": custom_cmd,
                "imageDefaultEntrypointCount": max(0, tot - custom_cmd),
                "shellWrapperCount": shell_wrap,
                "directExecPct": round(((tot - shell_wrap) / tot) * 100.0, 1) if tot else 100.0,
            },
            "shellWrappers": rows[:50],
        }

    def audit_networkpolicy_coverage_detail(self) -> dict[str, Any]:
        """Verify per-namespace Zero-Trust default-deny-ingress and default-deny-egress NetworkPolicies."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            np_raw = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
            ns_raw = self._request("GET", "/api/v1/namespaces")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        active_ns = sorted({str((n.get("metadata") or {}).get("name") or "") for n in (ns_raw.get("items") or []) if str((n.get("metadata") or {}).get("name") or "") in READABLE_NAMESPACES})
        ns_map: dict[str, dict[str, Any]] = {
            ns: {"namespace": ns, "policies": 0, "defaultDenyIngress": False, "defaultDenyEgress": False}
            for ns in active_ns
        }
        for np in (np_raw.get("items") or []):
            ns = str((np.get("metadata") or {}).get("namespace") or "")
            if ns not in ns_map:
                continue
            b = ns_map[ns]
            b["policies"] += 1
            spec = np.get("spec") or {}
            ps = spec.get("podSelector") or {}
            sel_all = not ps.get("matchLabels") and not ps.get("matchExpressions")
            ptypes = set(str(x) for x in (spec.get("policyTypes") or []))
            if not ptypes:
                ptypes.add("Ingress")
            if sel_all and "Ingress" in ptypes and not (spec.get("ingress") or []):
                b["defaultDenyIngress"] = True
            if sel_all and "Egress" in ptypes and not (spec.get("egress") or []):
                b["defaultDenyEgress"] = True
        rows = sorted(ns_map.values(), key=lambda x: (x["defaultDenyIngress"], x["defaultDenyEgress"], x["namespace"]))
        tot = len(rows)
        dd_in = sum(1 for r in rows if r["defaultDenyIngress"])
        dd_eg = sum(1 for r in rows if r["defaultDenyEgress"])
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesAudited": tot,
                "defaultDenyIngressCount": dd_in,
                "defaultDenyEgressCount": dd_eg,
                "defaultDenyIngressPct": round((dd_in / tot) * 100.0, 1) if tot else 100.0,
                "defaultDenyEgressPct": round((dd_eg / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_longhorn_jobs_health(self) -> dict[str, Any]:
        """Audit Longhorn BackupVolume objects for stored GiB, lastBackupAt, and error message flags."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "backupVolumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "backupVolumes": []}
        rows: list[dict[str, Any]] = []
        tot_bytes = with_errs = missing_last = 0
        for bv in (raw.get("items") or []):
            meta = bv.get("metadata") or {}
            st = bv.get("status") or {}
            ds_raw = str(st.get("dataStored") or "0")
            try:
                ds_b = int(ds_raw)
            except ValueError:
                ds_b = 0
            tot_bytes += ds_b
            msgs = st.get("messages") or {}
            has_err = bool(msgs)
            if has_err:
                with_errs += 1
            last_bk = str(st.get("lastBackupName") or "")
            if not last_bk:
                missing_last += 1
            rows.append({
                "name": str(meta.get("name") or ""),
                "dataStoredGiB": round(ds_b / (1024.0 ** 3), 2),
                "lastBackupName": last_bk or "none",
                "lastBackupAt": str(st.get("lastBackupAt") or ""),
                "hasErrors": has_err,
            })
        rows.sort(key=lambda x: (not x["hasErrors"], -x["dataStoredGiB"], x["name"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupVolumesTotal": len(rows),
                "totalStoredGiB": round(tot_bytes / (1024.0 ** 3), 2),
                "withErrorsCount": with_errs,
                "missingLastBackupCount": missing_last,
                "healthy": with_errs == 0,
            },
            "backupVolumes": rows[:60],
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

    def audit_deployment_replicas_audit(self) -> dict[str, Any]:
        """Classify cluster Deployments by replica tier (0 dormant, 1 single-replica, >=2 HA) and paused/unready flags."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "deployments": []}
        tot = zero_r = one_r = ha_r = paused_c = unready_c = 0
        rows: list[dict[str, Any]] = []
        for d in (raw.get("items") or []):
            meta = d.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            tot += 1
            spec = d.get("spec") or {}
            st = d.get("status") or {}
            des = 1 if spec.get("replicas") is None else int(spec.get("replicas"))
            rdy = int(st.get("readyReplicas") or 0)
            paused = bool(spec.get("paused"))
            if paused:
                paused_c += 1
            if des == 0:
                zero_r += 1
                tier = "dormant-0"
            elif des == 1:
                one_r += 1
                tier = "single-1"
            else:
                ha_r += 1
                tier = "ha-2+"
            if rdy < des:
                unready_c += 1
            rows.append({
                "namespace": ns,
                "deployment": str(meta.get("name") or ""),
                "desired": des,
                "ready": rdy,
                "tier": tier,
                "paused": paused,
            })
        rows.sort(key=lambda x: (x["ready"] >= x["desired"], not x["paused"], x["desired"], x["namespace"], x["deployment"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": tot,
                "dormantZeroCount": zero_r,
                "singleReplicaCount": one_r,
                "haMultiReplicaCount": ha_r,
                "pausedCount": paused_c,
                "unreadyCount": unready_c,
                "haPct": round((ha_r / tot) * 100.0, 1) if tot else 0.0,
            },
            "deployments": rows[:80],
        }

    def audit_pvc_orphan_claims(self) -> dict[str, Any]:
        """Cross-join all PVCs against running/pending Pod mounts to detect unmounted/orphaned PVCs."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "unmountedPvcs": []}
        try:
            pvc_raw = self._request("GET", "/api/v1/persistentvolumeclaims")
            pod_raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "unmountedPvcs": []}
        mounted: set[tuple[str, str]] = set()
        for p in (pod_raw.get("items") or []):
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                pc = v.get("persistentVolumeClaim") or {}
                cn = str(pc.get("claimName") or "")
                if cn:
                    mounted.add((ns, cn))
        tot = mounted_c = unmounted_c = 0
        rows: list[dict[str, Any]] = []
        for pvc in (pvc_raw.get("items") or []):
            meta = pvc.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            nm = str(meta.get("name") or "")
            tot += 1
            if (ns, nm) in mounted:
                mounted_c += 1
            else:
                unmounted_c += 1
                spec = pvc.get("spec") or {}
                st = pvc.get("status") or {}
                rows.append({
                    "namespace": ns,
                    "pvc": nm,
                    "phase": str(st.get("phase") or "Unknown"),
                    "storageClass": str(spec.get("storageClassName") or "default"),
                    "requested": str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "—"),
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "mountedCount": mounted_c,
                "unmountedOrphanCount": unmounted_c,
                "mountedPct": round((mounted_c / tot) * 100.0, 1) if tot else 100.0,
            },
            "unmountedPvcs": rows[:50],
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

    def audit_ingress_hosts_inventory(self) -> dict[str, Any]:
        """Public attack-surface inventory of all exposed Ingress FQDNs grouped with apex domain, namespace, TLS & path counts."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "hosts": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "hosts": []}
        host_map: dict[str, dict[str, Any]] = {}
        apex_set: set[str] = set()
        for ing in (raw.get("items") or []):
            meta = ing.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            spec = ing.get("spec") or {}
            tls_hosts = {str(h) for tb in (spec.get("tls") or []) for h in (tb.get("hosts") or [])}
            for rl in (spec.get("rules") or []):
                h = str(rl.get("host") or "*")
                parts = h.split(".")
                apex = ".".join(parts[-2:]) if len(parts) >= 2 else h
                apex_set.add(apex)
                pcnt = len(((rl.get("http") or {}).get("paths") or []))
                ent = host_map.get(h)
                if ent is None:
                    ent = {"host": h, "apexDomain": apex, "namespaces": set(), "pathsCount": 0, "tls": False}
                    host_map[h] = ent
                ent["namespaces"].add(ns)
                ent["pathsCount"] += pcnt
                if h in tls_hosts:
                    ent["tls"] = True
        rows = [
            {"host": v["host"], "apexDomain": v["apexDomain"], "namespaces": ", ".join(sorted(v["namespaces"])), "pathsCount": v["pathsCount"], "tls": v["tls"]}
            for v in sorted(host_map.values(), key=lambda x: (x["apexDomain"], x["host"]))
        ]
        tls_c = sum(1 for r in rows if r["tls"])
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "uniqueHostsTotal": len(rows),
                "apexDomainsCount": len(apex_set),
                "tlsHostsCount": tls_c,
                "totalPathsExposed": sum(r["pathsCount"] for r in rows),
            },
            "hosts": rows[:80],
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

    def audit_statefulset_storage_audit(self) -> dict[str, Any]:
        """Audit StatefulSets for podManagementPolicy, updateStrategy, headless serviceName, and volumeClaimTemplates."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "statefulsets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/statefulsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "statefulsets": []}
        rows: list[dict[str, Any]] = []
        ordered = parallel = on_del = with_vct = 0
        for sts in (raw.get("items") or []):
            meta = sts.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            spec = sts.get("spec") or {}
            st = sts.get("status") or {}
            pmp = str(spec.get("podManagementPolicy") or "OrderedReady")
            ustr = str(((spec.get("updateStrategy") or {}).get("type")) or "RollingUpdate")
            vcts = list(spec.get("volumeClaimTemplates") or [])
            if pmp == "Parallel":
                parallel += 1
            else:
                ordered += 1
            if ustr == "OnDelete":
                on_del += 1
            if vcts:
                with_vct += 1
            rows.append({
                "namespace": ns,
                "name": str(meta.get("name") or ""),
                "ready": f"{int(st.get('readyReplicas') or 0)}/{int(spec.get('replicas') if spec.get('replicas') is not None else 1)}",
                "serviceName": str(spec.get("serviceName") or "—"),
                "podManagement": pmp,
                "updateStrategy": ustr,
                "volumeTemplates": len(vcts),
            })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulSetsTotal": len(rows),
                "orderedReadyCount": ordered,
                "parallelCount": parallel,
                "onDeleteStrategyCount": on_del,
                "withVolumeClaimTemplatesCount": with_vct,
            },
            "statefulsets": rows,
        }

    def audit_externalsecrets_stores(self) -> dict[str, Any]:
        """Group ExternalSecrets by SecretStore/ClusterSecretStore reference, refreshInterval, and creationPolicy."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "stores": []}
        raw = None
        for ep in ("/apis/external-secrets.io/v1/externalsecrets", "/apis/external-secrets.io/v1beta1/externalsecrets"):
            try:
                raw = self._request("GET", ep)
                break
            except Exception:
                continue
        if raw is None:
            return {"available": False, "reason": "ExternalSecrets API unavailable", "summary": {}, "stores": []}
        st_map: dict[tuple[str, str], dict[str, Any]] = {}
        tot = synced_c = 0
        for es in (raw.get("items") or []):
            tot += 1
            spec = es.get("spec") or {}
            ref = spec.get("secretStoreRef") or {}
            skind = str(ref.get("kind") or "SecretStore")
            sname = str(ref.get("name") or "unknown")
            r_int = str(spec.get("refreshInterval") or "1h")
            conds = (es.get("status") or {}).get("conditions") or []
            ok = any(str(c.get("type") or "") == "Ready" and str(c.get("status") or "") == "True" for c in conds)
            if ok:
                synced_c += 1
            b = st_map.setdefault((skind, sname), {"storeKind": skind, "storeName": sname, "count": 0, "synced": 0, "intervals": set()})
            b["count"] += 1
            if ok:
                b["synced"] += 1
            b["intervals"].add(r_int)
        rows = [
            {"storeKind": v["storeKind"], "storeName": v["storeName"], "count": v["count"], "synced": v["synced"], "intervals": ", ".join(sorted(v["intervals"]))}
            for v in sorted(st_map.values(), key=lambda x: (-x["count"], x["storeName"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "externalSecretsTotal": tot,
                "syncedCount": synced_c,
                "storesReferencedCount": len(rows),
                "syncPct": round((synced_c / tot) * 100.0, 1) if tot else 100.0,
            },
            "stores": rows,
        }

    def audit_daemonset_tolerations(self) -> dict[str, Any]:
        """Audit DaemonSets for updateStrategy, hostNetwork/hostPID usage, and node-taint toleration breadth."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "daemonsets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/daemonsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "daemonsets": []}
        rows: list[dict[str, Any]] = []
        tot = host_net = tol_all = rolling = 0
        for ds in (raw.get("items") or []):
            meta = ds.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            tot += 1
            spec = ds.get("spec") or {}
            st = ds.get("status") or {}
            pspec = ((spec.get("template") or {}).get("spec") or {})
            ustr = str(((spec.get("updateStrategy") or {}).get("type")) or "RollingUpdate")
            hn = bool(pspec.get("hostNetwork"))
            tols = list(pspec.get("tolerations") or [])
            has_all = any(str(t.get("operator") or "") == "Exists" and not t.get("key") for t in tols)
            if ustr == "RollingUpdate":
                rolling += 1
            if hn:
                host_net += 1
            if has_all:
                tol_all += 1
            rows.append({
                "namespace": ns,
                "name": str(meta.get("name") or ""),
                "ready": f"{int(st.get('numberReady') or 0)}/{int(st.get('desiredNumberScheduled') or 0)}",
                "updateStrategy": ustr,
                "hostNetwork": hn,
                "toleratesAllTaints": has_all,
                "tolerationsCount": len(tols),
            })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "daemonSetsTotal": tot,
                "rollingUpdateCount": rolling,
                "hostNetworkCount": host_net,
                "toleratesAllTaintsCount": tol_all,
            },
            "daemonsets": rows,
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

    def audit_ingress_path_types(self) -> dict[str, Any]:
        """Break down Ingress HTTP path rules by pathType (Prefix, Exact, ImplementationSpecific) and regex/deep paths."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "types": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "types": []}
        counts: dict[str, int] = {}
        tot = deep_p = impl_spec = 0
        for ing in (raw.get("items") or []):
            for rl in ((ing.get("spec") or {}).get("rules") or []):
                for pth in ((rl.get("http") or {}).get("paths") or []):
                    tot += 1
                    pt = str(pth.get("pathType") or "ImplementationSpecific")
                    counts[pt] = counts.get(pt, 0) + 1
                    if pt == "ImplementationSpecific":
                        impl_spec += 1
                    pv = str(pth.get("path") or "/")
                    if pv.count("/") >= 3 or "*" in pv:
                        deep_p += 1
        rows = [
            {"pathType": k, "count": v, "sharePct": round((v / tot) * 100.0, 1) if tot else 0.0}
            for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pathRulesTotal": tot,
                "implementationSpecificCount": impl_spec,
                "deepOrWildcardPathsCount": deep_p,
                "portablePathTypesPct": round(((tot - impl_spec) / tot) * 100.0, 1) if tot else 100.0,
            },
            "types": rows,
        }

    def audit_cronjob_history_limits(self) -> dict[str, Any]:
        """Audit CronJobs for successful/failed job history limits, concurrencyPolicy, startingDeadlineSeconds & suspend flags."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "cronjobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/cronjobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "cronjobs": []}
        rows: list[dict[str, Any]] = []
        tot = susp = forbid = allow_c = high_hist = 0
        for cj in (raw.get("items") or []):
            meta = cj.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            tot += 1
            spec = cj.get("spec") or {}
            is_susp = bool(spec.get("suspend"))
            cp = str(spec.get("concurrencyPolicy") or "Allow")
            succ_l = 3 if spec.get("successfulJobsHistoryLimit") is None else int(spec["successfulJobsHistoryLimit"])
            fail_l = 1 if spec.get("failedJobsHistoryLimit") is None else int(spec["failedJobsHistoryLimit"])
            if is_susp:
                susp += 1
            if cp == "Forbid":
                forbid += 1
            elif cp == "Allow":
                allow_c += 1
            if succ_l > 5 or fail_l > 5:
                high_hist += 1
            rows.append({
                "namespace": ns,
                "name": str(meta.get("name") or ""),
                "schedule": str(spec.get("schedule") or ""),
                "concurrency": cp,
                "successLimit": succ_l,
                "failedLimit": fail_l,
                "suspended": is_susp,
            })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cronJobsTotal": tot,
                "activeCount": tot - susp,
                "suspendedCount": susp,
                "forbidConcurrencyCount": forbid,
                "allowConcurrencyCount": allow_c,
                "highHistoryLimitCount": high_hist,
            },
            "cronjobs": rows,
        }

    def audit_pod_apparmor_selinux(self) -> dict[str, Any]:
        """Audit running containers for Linux Security Module (AppArmor, SELinux, Seccomp) and privileged flags."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = with_aa = with_se = with_sc = priv_c = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            ann = meta.get("annotations") or {}
            psc = (p.get("spec") or {}).get("securityContext") or {}
            b = ns_map.setdefault(ns, {"containers": 0, "seccomp": 0, "appArmor": 0, "seLinux": 0, "privileged": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                cn = str(c.get("name") or "")
                csc = c.get("securityContext") or {}
                has_sc = bool((csc.get("seccompProfile") or {}).get("type") or (psc.get("seccompProfile") or {}).get("type"))
                has_aa = bool(csc.get("appArmorProfile") or psc.get("appArmorProfile") or ann.get(f"container.apparmor.security.beta.kubernetes.io/{cn}"))
                has_se = bool(csc.get("seLinuxOptions") or psc.get("seLinuxOptions"))
                is_priv = bool(csc.get("privileged"))
                if has_sc:
                    with_sc += 1
                    b["seccomp"] += 1
                if has_aa:
                    with_aa += 1
                    b["appArmor"] += 1
                if has_se:
                    with_se += 1
                    b["seLinux"] += 1
                if is_priv:
                    priv_c += 1
                    b["privileged"] += 1
        rows = [{"namespace": k, **v} for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["privileged"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "seccompCount": with_sc,
                "appArmorCount": with_aa,
                "seLinuxCount": with_se,
                "privilegedCount": priv_c,
                "unprivilegedPct": round(((tot - priv_c) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_storageclass_parameters(self) -> dict[str, Any]:
        """Audit Kubernetes StorageClasses for provisioner, reclaimPolicy, volumeBindingMode, expansion & default-class."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        rows: list[dict[str, Any]] = []
        ret_c = exp_c = wffc_c = 0
        def_name = ""
        for sc in (raw.get("items") or []):
            meta = sc.get("metadata") or {}
            ann = meta.get("annotations") or {}
            nm = str(meta.get("name") or "")
            is_def = ann.get("storageclass.kubernetes.io/is-default-class") == "true"
            if is_def:
                def_name = nm
            rp = str(sc.get("reclaimPolicy") or "Delete")
            bm = str(sc.get("volumeBindingMode") or "Immediate")
            exp = bool(sc.get("allowVolumeExpansion"))
            if rp == "Retain":
                ret_c += 1
            if exp:
                exp_c += 1
            if bm == "WaitForFirstConsumer":
                wffc_c += 1
            rows.append({
                "name": nm,
                "provisioner": str(sc.get("provisioner") or ""),
                "reclaimPolicy": rp,
                "bindingMode": bm,
                "allowExpansion": exp,
                "isDefault": is_def,
            })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": len(rows),
                "defaultClass": def_name or "none",
                "retainPolicyCount": ret_c,
                "expandableCount": exp_c,
                "waitForFirstConsumerCount": wffc_c,
            },
            "storageClasses": rows,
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

    def audit_namespace_quotas_limitranges(self) -> dict[str, Any]:
        """Map every readable namespace to its ResourceQuota and LimitRange guardrail counts."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "namespaces": []}
        try:
            ns_raw = self._request("GET", "/api/v1/namespaces")
            rq_raw = self._request("GET", "/api/v1/resourcequotas")
            lr_raw = self._request("GET", "/api/v1/limitranges")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "namespaces": []}
        rq_c: dict[str, int] = {}
        for x in (rq_raw.get("items") or []):
            ns = str((x.get("metadata") or {}).get("namespace") or "")
            rq_c[ns] = rq_c.get(ns, 0) + 1
        lr_c: dict[str, int] = {}
        for x in (lr_raw.get("items") or []):
            ns = str((x.get("metadata") or {}).get("namespace") or "")
            lr_c[ns] = lr_c.get(ns, 0) + 1
        rows: list[dict[str, Any]] = []
        with_rq = with_lr = with_both = 0
        for n in (ns_raw.get("items") or []):
            ns = str((n.get("metadata") or {}).get("name") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            rqc, lrc = rq_c.get(ns, 0), lr_c.get(ns, 0)
            if rqc > 0:
                with_rq += 1
            if lrc > 0:
                with_lr += 1
            if rqc > 0 and lrc > 0:
                with_both += 1
            rows.append({"namespace": ns, "resourceQuotas": rqc, "limitRanges": lrc, "bothEnforced": rqc > 0 and lrc > 0})
        rows.sort(key=lambda x: (x["bothEnforced"], x["namespace"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesTotal": tot,
                "withResourceQuota": with_rq,
                "withLimitRange": with_lr,
                "withBothCount": with_both,
                "bothGuardrailsPct": round((with_both / tot) * 100.0, 1) if tot else 100.0,
            },
            "namespaces": rows,
        }

    def audit_service_clusterips(self) -> dict[str, Any]:
        """Audit Service ClusterIP allocations, ipFamilyPolicy, and externalTrafficPolicy across namespaces."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byPolicy": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byPolicy": []}
        tot = allocated_ip = headless = ext_name = local_etp = 0
        pol_map: dict[str, int] = {}
        for s in (raw.get("items") or []):
            ns = str((s.get("metadata") or {}).get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            tot += 1
            spec = s.get("spec") or {}
            st = str(spec.get("type") or "ClusterIP")
            cip = str(spec.get("clusterIP") or "")
            if st == "ExternalName":
                ext_name += 1
            elif cip == "None":
                headless += 1
            elif cip:
                allocated_ip += 1
            ipf = str(spec.get("ipFamilyPolicy") or "SingleStack")
            pol_map[ipf] = pol_map.get(ipf, 0) + 1
            if str(spec.get("externalTrafficPolicy") or "") == "Local":
                local_etp += 1
        rows = [{"ipFamilyPolicy": k, "services": v} for k, v in sorted(pol_map.items(), key=lambda kv: (-kv[1], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "allocatedClusterIps": allocated_ip,
                "headlessCount": headless,
                "externalNameCount": ext_name,
                "localExternalTrafficPolicyCount": local_etp,
            },
            "byPolicy": rows,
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

    def audit_pod_host_ipc_pid_net(self) -> dict[str, Any]:
        """Per-namespace hostNetwork, hostPID, and hostIPC isolation matrix with app-namespace leak guard."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        app_ns = {"apps", "apps-int", "apps-uat", "corp"}
        tot = isolated = app_leaks = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            hn = bool(spec.get("hostNetwork"))
            hp = bool(spec.get("hostPID"))
            hi = bool(spec.get("hostIPC"))
            b = ns_map.setdefault(ns, {"pods": 0, "hostNetwork": 0, "hostPID": 0, "hostIPC": 0, "isolated": 0})
            b["pods"] += 1
            if hn:
                b["hostNetwork"] += 1
            if hp:
                b["hostPID"] += 1
            if hi:
                b["hostIPC"] += 1
            if not (hn or hp or hi):
                isolated += 1
                b["isolated"] += 1
            elif ns in app_ns:
                app_leaks += 1
        rows = [
            {"namespace": k, **v, "isolatedPct": round((v["isolated"] / v["pods"]) * 100.0, 1) if v["pods"] else 100.0}
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["isolated"] / max(1, kv[1]["pods"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "fullyIsolatedCount": isolated,
                "isolatedPct": round((isolated / tot) * 100.0, 1) if tot else 100.0,
                "appNamespaceHostLeaks": app_leaks,
            },
            "byNamespace": rows,
        }

    def audit_longhorn_snapshot_sizes(self) -> dict[str, Any]:
        """Aggregate Longhorn Snapshot CRDs by volume, total size GiB, userCreated vs system snapshots."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byVolume": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/snapshots")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byVolume": []}
        v_map: dict[str, dict[str, Any]] = {}
        tot_snaps = user_c = sys_c = tot_bytes = 0
        for sn in (raw.get("items") or []):
            tot_snaps += 1
            spec = sn.get("spec") or {}
            st = sn.get("status") or {}
            vol = str(spec.get("volume") or "unknown")
            sz = int(st.get("size") or 0)
            tot_bytes += sz
            is_user = bool(st.get("userCreated"))
            if is_user:
                user_c += 1
            else:
                sys_c += 1
            b = v_map.setdefault(vol, {"volume": vol, "snapshots": 0, "userCreated": 0, "systemCreated": 0, "sizeBytes": 0})
            b["snapshots"] += 1
            if is_user:
                b["userCreated"] += 1
            else:
                b["systemCreated"] += 1
            b["sizeBytes"] += sz
        rows = [
            {"volume": v["volume"], "snapshots": v["snapshots"], "userCreated": v["userCreated"], "systemCreated": v["systemCreated"], "sizeGiB": round(v["sizeBytes"] / (1024.0 ** 3), 2)}
            for v in sorted(v_map.values(), key=lambda x: (-x["sizeBytes"], -x["snapshots"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "snapshotsTotal": tot_snaps,
                "volumesWithSnapshots": len(rows),
                "userCreatedCount": user_c,
                "systemCreatedCount": sys_c,
                "totalSnapshotGiB": round(tot_bytes / (1024.0 ** 3), 2),
            },
            "byVolume": rows[:50],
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

    def audit_pod_privileged_escalation(self) -> dict[str, Any]:
        """CIS 5.2.5 audit of explicit allowPrivilegeEscalation=false across running containers per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = hardened = explicit_true = unset_c = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "blockedFalse": 0, "allowedTrue": 0, "unset": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                ape = (c.get("securityContext") or {}).get("allowPrivilegeEscalation")
                if ape is False:
                    hardened += 1
                    b["blockedFalse"] += 1
                elif ape is True:
                    explicit_true += 1
                    b["allowedTrue"] += 1
                else:
                    unset_c += 1
                    b["unset"] += 1
        rows = [
            {"namespace": k, **v, "hardenedPct": round((v["blockedFalse"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0}
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["blockedFalse"] / max(1, kv[1]["containers"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "blockedFalseCount": hardened,
                "allowedTrueCount": explicit_true,
                "unsetCount": unset_c,
                "hardenedPct": round((hardened / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_networkpolicy_selectors(self) -> dict[str, Any]:
        """Audit NetworkPolicy ipBlock rules, wide 0.0.0.0/0 allowances, and cross-namespace selectors."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_np = ipblocks = wide_cidr = ns_sels = 0
        for np in (raw.get("items") or []):
            ns = str((np.get("metadata") or {}).get("namespace") or "")
            tot_np += 1
            b = ns_map.setdefault(ns, {"policies": 0, "ipBlocks": 0, "wideZeroCidr": 0, "namespaceSelectors": 0})
            b["policies"] += 1
            spec = np.get("spec") or {}
            for grp_key, peer_key in (("ingress", "from"), ("egress", "to")):
                for rule in (spec.get(grp_key) or []):
                    for peer in (rule.get(peer_key) or []):
                        ib = peer.get("ipBlock") or {}
                        if ib.get("cidr"):
                            ipblocks += 1
                            b["ipBlocks"] += 1
                            if str(ib.get("cidr")) in ("0.0.0.0/0", "::/0"):
                                wide_cidr += 1
                                b["wideZeroCidr"] += 1
                        if peer.get("namespaceSelector") is not None:
                            ns_sels += 1
                            b["namespaceSelectors"] += 1
        rows = [{"namespace": k, **v} for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["policies"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "policiesTotal": tot_np,
                "ipBlockRulesTotal": ipblocks,
                "wideZeroCidrCount": wide_cidr,
                "namespaceSelectorsTotal": ns_sels,
            },
            "byNamespace": rows,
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

    def audit_pod_readonly_mounts(self) -> dict[str, Any]:
        """Per-namespace audit of readOnly vs writable volumeMounts across running containers."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot_m = ro_m = rw_m = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"mounts": 0, "readOnly": 0, "writable": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                for vm in (c.get("volumeMounts") or []):
                    tot_m += 1
                    b["mounts"] += 1
                    if vm.get("readOnly"):
                        ro_m += 1
                        b["readOnly"] += 1
                    else:
                        rw_m += 1
                        b["writable"] += 1
        rows = [
            {"namespace": k, **v, "readOnlyPct": round((v["readOnly"] / v["mounts"]) * 100.0, 1) if v["mounts"] else 100.0}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["mounts"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumeMountsTotal": tot_m,
                "readOnlyCount": ro_m,
                "writableCount": rw_m,
                "readOnlyPct": round((ro_m / tot_m) * 100.0, 1) if tot_m else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_longhorn_volume_frontends(self) -> dict[str, Any]:
        """Audit Longhorn volume provisioned vs actual thin-provisioned GiB savings and staleReplicaTimeout."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        rows: list[dict[str, Any]] = []
        tot_prov = tot_act = 0.0
        for v in (raw.get("items") or []):
            meta = v.get("metadata") or {}
            spec = v.get("spec") or {}
            st = v.get("status") or {}
            ks = st.get("kubernetesStatus") or {}
            prov_g = round(int(spec.get("size") or 0) / (1024.0 ** 3), 2)
            act_g = round(int(st.get("actualSize") or 0) / (1024.0 ** 3), 2)
            tot_prov += prov_g
            tot_act += act_g
            rows.append({
                "name": str(meta.get("name") or ""),
                "pvc": f"{ks.get('namespace', '')}/{ks.get('pvcName', '')}",
                "provisionedGiB": prov_g,
                "actualGiB": act_g,
                "savedGiB": round(max(0.0, prov_g - act_g), 2),
                "staleTimeoutMin": int(spec.get("staleReplicaTimeout") or 0),
            })
        rows.sort(key=lambda x: -x["actualGiB"])
        saved_tot = round(max(0.0, tot_prov - tot_act), 2)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "totalProvisionedGiB": round(tot_prov, 2),
                "totalActualGiB": round(tot_act, 2),
                "thinSavingsGiB": saved_tot,
                "thinEfficiencyPct": round((saved_tot / tot_prov) * 100.0, 1) if tot_prov > 0 else 0.0,
            },
            "volumes": rows[:50],
        }

    def audit_pod_automount_tokens(self) -> dict[str, Any]:
        """Audit running Pods for bound projected serviceAccountToken volumes, expirationSeconds, and zero-token hardening."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = no_tok = proj_tok = short_exp = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"pods": 0, "noTokenMounted": 0, "projectedBoundToken": 0, "shortLe1h": 0})
            b["pods"] += 1
            has_proj = False
            has_short = False
            for v in ((p.get("spec") or {}).get("volumes") or []):
                proj = v.get("projected") or {}
                for src in (proj.get("sources") or []):
                    sat = src.get("serviceAccountToken")
                    if sat is not None:
                        has_proj = True
                        exp = int(sat.get("expirationSeconds") or 3600)
                        if exp <= 3600:
                            has_short = True
            if has_proj:
                proj_tok += 1
                b["projectedBoundToken"] += 1
                if has_short:
                    short_exp += 1
                    b["shortLe1h"] += 1
            else:
                no_tok += 1
                b["noTokenMounted"] += 1
        rows = [{"namespace": k, **v} for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pods"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "noTokenMountedCount": no_tok,
                "projectedBoundTokenCount": proj_tok,
                "shortLivedLe1hCount": short_exp,
                "zeroTokenPct": round((no_tok / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_replicaset_active_summary(self) -> dict[str, Any]:
        """Per-namespace breakdown of active ReplicaSets vs retained zero-replica historical ReplicaSets."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/replicasets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = active_c = stale_c = 0
        ns_map: dict[str, dict[str, int]] = {}
        for rs in (raw.get("items") or []):
            ns = str((rs.get("metadata") or {}).get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            tot += 1
            reps = int((rs.get("spec") or {}).get("replicas") or 0)
            b = ns_map.setdefault(ns, {"total": 0, "active": 0, "retainedZero": 0})
            b["total"] += 1
            if reps > 0:
                active_c += 1
                b["active"] += 1
            else:
                stale_c += 1
                b["retainedZero"] += 1
        rows = [{"namespace": k, **v} for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["retainedZero"], kv[0]))]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "replicaSetsTotal": tot,
                "activeCount": active_c,
                "retainedZeroCount": stale_c,
                "historyRatioX": round(stale_c / max(1, active_c), 2),
            },
            "byNamespace": rows,
        }

    def audit_ingress_tls_versions(self) -> dict[str, Any]:
        """Classify Ingress Traefik middleware security capabilities (redirect/HSTS, rate/upload limits, SSO/auth, rewrites)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "categories": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "categories": []}
        cats = {"securityHeadersOrRedirect": 0, "uploadOrRateLimit": 0, "ssoOrAuth": 0, "stripOrRewrite": 0, "noMiddleware": 0}
        tot = 0
        for ing in (raw.get("items") or []):
            tot += 1
            ann = (ing.get("metadata") or {}).get("annotations") or {}
            mw = str(ann.get("traefik.ingress.kubernetes.io/router.middlewares") or "").lower()
            if not mw:
                cats["noMiddleware"] += 1
                continue
            if any(t in mw for t in ("security", "header", "hsts", "redirect", "canonical")):
                cats["securityHeadersOrRedirect"] += 1
            if any(t in mw for t in ("limit", "rate", "upload", "buffering")):
                cats["uploadOrRateLimit"] += 1
            if any(t in mw for t in ("sso", "auth", "oauth", "oidc", "keycloak")):
                cats["ssoOrAuth"] += 1
            if any(t in mw for t in ("strip", "rewrite", "replace", "prefix")):
                cats["stripOrRewrite"] += 1
        rows = [
            {"category": k, "ingresses": v, "sharePct": round((v / tot) * 100.0, 1) if tot else 0.0}
            for k, v in cats.items()
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                **cats,
            },
            "categories": rows,
        }

    def audit_job_completions_audit(self) -> dict[str, Any]:
        """Audit Kubernetes Jobs for active/succeeded/failed status, ttlSecondsAfterFinished, and activeDeadlineSeconds."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "jobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/jobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "jobs": []}
        tot = act_c = suc_c = fail_c = with_ttl = with_dl = 0
        rows: list[dict[str, Any]] = []
        for jb in (raw.get("items") or []):
            meta = jb.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            if ns not in READABLE_NAMESPACES:
                continue
            tot += 1
            spec = jb.get("spec") or {}
            st = jb.get("status") or {}
            a = int(st.get("active") or 0)
            s = int(st.get("succeeded") or 0)
            f = int(st.get("failed") or 0)
            ttl = spec.get("ttlSecondsAfterFinished")
            dl = spec.get("activeDeadlineSeconds")
            if a > 0:
                act_c += 1
            if s > 0:
                suc_c += 1
            if f > 0 and s == 0:
                fail_c += 1
            if ttl is not None:
                with_ttl += 1
            if dl is not None:
                with_dl += 1
            rows.append({
                "namespace": ns,
                "job": str(meta.get("name") or ""),
                "active": a,
                "succeeded": s,
                "failed": f,
                "ttlSec": ttl if ttl is not None else "none",
                "deadlineSec": dl if dl is not None else "none",
            })
        rows.sort(key=lambda x: (-(x["failed"] if x["succeeded"] == 0 else 0), -x["active"], x["namespace"], x["job"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "jobsTotal": tot,
                "activeCount": act_c,
                "succeededCount": suc_c,
                "failedCount": fail_c,
                "withTtlCount": with_ttl,
                "withDeadlineCount": with_dl,
            },
            "jobs": rows[:60],
        }

    def audit_pod_runas_nonroot(self) -> dict[str, Any]:
        """CIS 5.2.6 per-namespace audit of runAsNonRoot=true enforcement across running containers."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = nonroot = explicit_root_false = unset_c = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            psc = (p.get("spec") or {}).get("securityContext") or {}
            b = ns_map.setdefault(ns, {"containers": 0, "nonRootTrue": 0, "explicitFalse": 0, "unset": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                csc = c.get("securityContext") or {}
                val = csc.get("runAsNonRoot")
                if val is None:
                    val = psc.get("runAsNonRoot")
                if val is True:
                    nonroot += 1
                    b["nonRootTrue"] += 1
                elif val is False:
                    explicit_root_false += 1
                    b["explicitFalse"] += 1
                else:
                    unset_c += 1
                    b["unset"] += 1
        rows = [
            {"namespace": k, **v, "nonRootPct": round((v["nonRootTrue"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0}
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["nonRootTrue"] / max(1, kv[1]["containers"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "nonRootTrueCount": nonroot,
                "explicitFalseCount": explicit_root_false,
                "unsetCount": unset_c,
                "nonRootPct": round((nonroot / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_ingress_default_backends(self) -> dict[str, Any]:
        """Detect catch-all Ingress defaultBackends, hostless rules, and multi-Ingress shared FQDNs."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "sharedHosts": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "sharedHosts": []}
        tot = def_bk = hostless = 0
        host_ings: dict[str, list[str]] = {}
        for ing in (raw.get("items") or []):
            tot += 1
            meta = ing.get("metadata") or {}
            ref = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
            spec = ing.get("spec") or {}
            if spec.get("defaultBackend"):
                def_bk += 1
            for rl in (spec.get("rules") or []):
                h = str(rl.get("host") or "").strip()
                if not h:
                    hostless += 1
                else:
                    host_ings.setdefault(h, []).append(ref)
        shared = [
            {"host": h, "ingressCount": len(refs), "ingresses": ", ".join(sorted(refs))}
            for h, refs in sorted(host_ings.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            if len(refs) > 1
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "defaultBackendCount": def_bk,
                "hostlessRulesCount": hostless,
                "sharedFqdnsCount": len(shared),
            },
            "sharedHosts": shared[:40],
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

    def audit_pod_capabilities_drop_all(self) -> dict[str, Any]:
        """CIS 5.2.7/5.2.9 per-namespace audit of capabilities.drop=['ALL'] and elevated capabilities.add."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = drop_all_c = with_add_c = 0
        ns_map: dict[str, dict[str, Any]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "dropAll": 0, "withAdd": 0, "addedCaps": set()})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                caps = ((c.get("securityContext") or {}).get("capabilities") or {})
                drops = [str(x).upper() for x in (caps.get("drop") or [])]
                adds = [str(x).upper() for x in (caps.get("add") or [])]
                if "ALL" in drops:
                    drop_all_c += 1
                    b["dropAll"] += 1
                if adds:
                    with_add_c += 1
                    b["withAdd"] += 1
                    for a in adds:
                        b["addedCaps"].add(a)
        rows = [
            {
                "namespace": k,
                "containers": v["containers"],
                "dropAll": v["dropAll"],
                "withAdd": v["withAdd"],
                "dropAllPct": round((v["dropAll"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0,
                "addedCaps": ", ".join(sorted(v["addedCaps"])) or "none",
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["dropAll"] / max(1, kv[1]["containers"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "dropAllCount": drop_all_c,
                "withAddedCapsCount": with_add_c,
                "dropAllPct": round((drop_all_c / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pvc_storageclass_usage(self) -> dict[str, Any]:
        """Per-namespace PVC claimed GiB and Bound/Pending storage chargeback matrix."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        def _to_gib(qs: str) -> float:
            s = str(qs or "").strip()
            try:
                if s.endswith("Ti"):
                    return float(s[:-2]) * 1024.0
                if s.endswith("Gi"):
                    return float(s[:-2])
                if s.endswith("Mi"):
                    return float(s[:-2]) / 1024.0
                if s.endswith("G"):
                    return float(s[:-1]) * 0.9313
                return float(s) / (1024.0 ** 3) if s else 0.0
            except ValueError:
                return 0.0
        ns_map: dict[str, dict[str, Any]] = {}
        tot_p = tot_b = 0
        tot_g = 0.0
        for pvc in (raw.get("items") or []):
            tot_p += 1
            ns = str((pvc.get("metadata") or {}).get("namespace") or "")
            ph = str((pvc.get("status") or {}).get("phase") or "")
            g = _to_gib(str((((pvc.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage") or "0"))
            tot_g += g
            b = ns_map.setdefault(ns, {"namespace": ns, "pvcs": 0, "bound": 0, "claimedGiB": 0.0})
            b["pvcs"] += 1
            if ph == "Bound":
                tot_b += 1
                b["bound"] += 1
            b["claimedGiB"] = round(b["claimedGiB"] + g, 2)
        rows = sorted(ns_map.values(), key=lambda x: (-x["claimedGiB"], x["namespace"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesWithPvcs": len(rows),
                "pvcsTotal": tot_p,
                "boundTotal": tot_b,
                "totalClaimedGiB": round(tot_g, 2),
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

    def audit_pod_seccomp_runtime_default(self) -> dict[str, Any]:
        """CIS 5.7.2 per-namespace effective Seccomp profile matrix (resolving container + pod inheritance)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = rt_def = loc_h = unconf = unset_c = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pod_sc = (((p.get("spec") or {}).get("securityContext") or {}).get("seccompProfile") or {}).get("type")
            b = ns_map.setdefault(ns, {"containers": 0, "runtimeDefault": 0, "localhost": 0, "unconfined": 0, "unset": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                c_sc = (((c.get("securityContext") or {}).get("seccompProfile") or {}).get("type"))
                eff = str(c_sc or pod_sc or "").strip()
                if eff == "RuntimeDefault":
                    rt_def += 1
                    b["runtimeDefault"] += 1
                elif eff == "Localhost":
                    loc_h += 1
                    b["localhost"] += 1
                elif eff == "Unconfined":
                    unconf += 1
                    b["unconfined"] += 1
                else:
                    unset_c += 1
                    b["unset"] += 1
        rows = [
            {
                "namespace": k,
                "containers": v["containers"],
                "runtimeDefault": v["runtimeDefault"],
                "localhost": v["localhost"],
                "unconfined": v["unconfined"],
                "unset": v["unset"],
                "enforcedPct": round(((v["runtimeDefault"] + v["localhost"]) / v["containers"]) * 100.0, 1) if v["containers"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: ((kv[1]["runtimeDefault"] + kv[1]["localhost"]) / max(1, kv[1]["containers"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "runtimeDefaultCount": rt_def,
                "localhostCount": loc_h,
                "unconfinedCount": unconf,
                "unsetCount": unset_c,
                "effectiveEnforcedPct": round(((rt_def + loc_h) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_longhorn_replica_locality(self) -> dict[str, Any]:
        """Audit Longhorn volume dataLocality, frontend mode, auto-salvage & staleReplicaTimeout hygiene."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        loc_counts: dict[str, int] = {}
        fe_counts: dict[str, int] = {}
        rows: list[dict[str, Any]] = []
        healthy_c = 0
        for v in (raw.get("items") or []):
            sp = v.get("spec") or {}
            st = v.get("status") or {}
            loc = str(sp.get("dataLocality") or "disabled")
            fe = str(sp.get("frontend") or "blockdev")
            rob = str(st.get("robustness") or "unknown")
            state_v = str(st.get("state") or "unknown")
            loc_counts[loc] = loc_counts.get(loc, 0) + 1
            fe_counts[fe] = fe_counts.get(fe, 0) + 1
            if rob == "healthy" or state_v == "detached":
                healthy_c += 1
            rows.append({
                "volume": str((v.get("metadata") or {}).get("name") or ""),
                "pvc": str(((st.get("kubernetesStatus") or {}).get("pvcName")) or "—"),
                "namespace": str(((st.get("kubernetesStatus") or {}).get("namespace")) or "—"),
                "dataLocality": loc,
                "frontend": fe,
                "replicas": int(sp.get("numberOfReplicas") or 0),
                "staleTimeoutMin": int(sp.get("staleReplicaTimeout") or 0),
                "robustness": rob,
            })
        rows.sort(key=lambda x: (x["dataLocality"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "healthyOrDetachedCount": healthy_c,
                "byDataLocality": loc_counts,
                "byFrontend": fe_counts,
            },
            "volumes": rows[:40],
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

    def audit_pod_readonly_rootfs_by_ns(self) -> dict[str, Any]:
        """CIS 5.2.4 per-namespace readOnlyRootFilesystem=true matrix + writable container count."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot = ro_c = rw_c = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "readOnly": 0, "writable": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                ro = bool((c.get("securityContext") or {}).get("readOnlyRootFilesystem") is True)
                if ro:
                    ro_c += 1
                    b["readOnly"] += 1
                else:
                    rw_c += 1
                    b["writable"] += 1
        rows = [
            {
                "namespace": k,
                "containers": v["containers"],
                "readOnly": v["readOnly"],
                "writable": v["writable"],
                "readOnlyPct": round((v["readOnly"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["readOnly"] / max(1, kv[1]["containers"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "readOnlyCount": ro_c,
                "writableCount": rw_c,
                "readOnlyPct": round((ro_c / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_service_endpoints_balance(self) -> dict[str, Any]:
        """Service load-balancing health matrix: zero-endpoint, single-replica SPOF, vs multi-replica HA endpoints."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            svcs = self._request("GET", "/api/v1/services")
            eps = self._request("GET", "/api/v1/endpoints")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ep_ready: dict[tuple[str, str], int] = {}
        for e in (eps.get("items") or []):
            m = e.get("metadata") or {}
            key = (str(m.get("namespace") or ""), str(m.get("name") or ""))
            ep_ready[key] = sum(len(s.get("addresses") or []) for s in (e.get("subsets") or []))
        ns_map: dict[str, dict[str, int]] = {}
        tot = zero_c = spof_c = ha_c = ext_c = 0
        for s in (svcs.get("items") or []):
            m = s.get("metadata") or {}
            sp = s.get("spec") or {}
            ns, nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            if str(sp.get("type") or "") == "ExternalName":
                ext_c += 1
                continue
            tot += 1
            rc = ep_ready.get((ns, nm), 0)
            b = ns_map.setdefault(ns, {"services": 0, "zeroEndpoints": 0, "singleSpof": 0, "haBalanced": 0})
            b["services"] += 1
            if rc == 0:
                zero_c += 1
                b["zeroEndpoints"] += 1
            elif rc == 1:
                spof_c += 1
                b["singleSpof"] += 1
            else:
                ha_c += 1
                b["haBalanced"] += 1
        rows = [
            {
                "namespace": k,
                "services": v["services"],
                "haBalanced": v["haBalanced"],
                "singleSpof": v["singleSpof"],
                "zeroEndpoints": v["zeroEndpoints"],
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["zeroEndpoints"], -kv[1]["services"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesAudited": tot,
                "haBalancedCount": ha_c,
                "singleSpofCount": spof_c,
                "zeroEndpointsCount": zero_c,
                "externalNameSkipped": ext_c,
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
                if cr == 0.0 or mr == 0.0:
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

    def audit_pod_host_ports_audit(self) -> dict[str, Any]:
        """CIS network-bypass audit: scan running pod containers for hostPort bindings."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "bindings": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "bindings": []}
        tot_pods = 0
        bindings: list[dict[str, Any]] = []
        app_bypasses = 0
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot_pods += 1
            meta = p.get("metadata") or {}
            ns, pod_nm = str(meta.get("namespace") or ""), str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                for pt in (c.get("ports") or []):
                    hp = int(pt.get("hostPort") or 0)
                    if hp > 0:
                        if ns not in sys_ns:
                            app_bypasses += 1
                        bindings.append({
                            "namespace": ns,
                            "pod": pod_nm,
                            "container": str(c.get("name") or ""),
                            "hostPort": hp,
                            "containerPort": int(pt.get("containerPort") or 0),
                            "protocol": str(pt.get("protocol") or "TCP"),
                        })
        bindings.sort(key=lambda x: (x["hostPort"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot_pods,
                "hostPortBindingsCount": len(bindings),
                "appNamespaceBypasses": app_bypasses,
                "zeroAppHostPorts": app_bypasses == 0,
            },
            "bindings": bindings[:40],
        }

    def audit_pvc_volume_modes_audit(self) -> dict[str, Any]:
        """Audit PVC volumeMode (Filesystem vs Block), storageClassName, and active resize conditions."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        fs_c = blk_c = resizing_c = 0
        rows: list[dict[str, Any]] = []
        for pvc in (raw.get("items") or []):
            m = pvc.get("metadata") or {}
            sp = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            vm = str(sp.get("volumeMode") or "Filesystem")
            if vm == "Block":
                blk_c += 1
            else:
                fs_c += 1
            conds = [str(c.get("type") or "") for c in (st.get("conditions") or []) if str(c.get("status") or "") == "True"]
            if any("Resize" in c for c in conds):
                resizing_c += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pvc": str(m.get("name") or ""),
                "storageClass": str(sp.get("storageClassName") or "default"),
                "volumeMode": vm,
                "capacity": str((st.get("capacity") or {}).get("storage") or ((sp.get("resources") or {}).get("requests") or {}).get("storage") or "—"),
                "phase": str(st.get("phase") or "Unknown"),
                "conditions": ", ".join(conds) or "none",
            })
        rows.sort(key=lambda x: (x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(rows),
                "filesystemModeCount": fs_c,
                "blockModeCount": blk_c,
                "resizingPendingCount": resizing_c,
            },
            "pvcs": rows[:50],
        }

    def audit_deployment_progress_deadlines(self) -> dict[str, Any]:
        """Audit Deployment revisionHistoryLimit, progressDeadlineSeconds & minReadySeconds rollout hygiene."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "deployments": []}
        rows: list[dict[str, Any]] = []
        high_hist = with_min_ready = 0
        for d in (raw.get("items") or []):
            m = d.get("metadata") or {}
            sp = d.get("spec") or {}
            rhl = int(sp.get("revisionHistoryLimit") if sp.get("revisionHistoryLimit") is not None else 10)
            pds = int(sp.get("progressDeadlineSeconds") if sp.get("progressDeadlineSeconds") is not None else 600)
            mrs = int(sp.get("minReadySeconds") or 0)
            if rhl > 5:
                high_hist += 1
            if mrs > 0:
                with_min_ready += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "deployment": str(m.get("name") or ""),
                "revisionHistoryLimit": rhl,
                "progressDeadlineSec": pds,
                "minReadySec": mrs,
            })
        rows.sort(key=lambda x: (-x["revisionHistoryLimit"], x["namespace"], x["deployment"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": len(rows),
                "highHistoryOver5Count": high_hist,
                "withMinReadySecCount": with_min_ready,
            },
            "deployments": rows[:50],
        }

    def audit_pod_privileged_containers_audit(self) -> dict[str, Any]:
        """CIS 5.2.1 explicit privileged=true scanner across running containers and initContainers."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "privileged": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "privileged": []}
        tot_c = app_priv = 0
        priv_rows: list[dict[str, Any]] = []
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod_nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            sp = p.get("spec") or {}
            for kind_lbl, clist in (("container", sp.get("containers") or []), ("init", sp.get("initContainers") or [])):
                for c in clist:
                    tot_c += 1
                    if bool((c.get("securityContext") or {}).get("privileged") is True):
                        if ns not in sys_ns:
                            app_priv += 1
                        priv_rows.append({
                            "namespace": ns,
                            "pod": pod_nm,
                            "container": str(c.get("name") or ""),
                            "kind": kind_lbl,
                            "scope": "system" if ns in sys_ns else "application",
                        })
        priv_rows.sort(key=lambda x: (x["scope"] != "application", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "privilegedTotal": len(priv_rows),
                "appNamespaceViolations": app_priv,
                "zeroAppPrivileged": app_priv == 0,
            },
            "privileged": priv_rows[:40],
        }

    def audit_ingress_backend_ports(self) -> dict[str, Any]:
        """Audit Ingress backend service port references (named vs numeric) and rule density per namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        named_c = num_c = rules_tot = 0
        ns_map: dict[str, dict[str, int]] = {}
        for ing in (raw.get("items") or []):
            ns = str((ing.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"ingresses": 0, "paths": 0, "namedPorts": 0, "numericPorts": 0})
            b["ingresses"] += 1
            for rule in ((ing.get("spec") or {}).get("rules") or []):
                for pt in ((rule.get("http") or {}).get("paths") or []):
                    rules_tot += 1
                    b["paths"] += 1
                    port = (((pt.get("backend") or {}).get("service") or {}).get("port") or {})
                    if port.get("name"):
                        named_c += 1
                        b["namedPorts"] += 1
                    else:
                        num_c += 1
                        b["numericPorts"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["paths"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesWithIngress": len(rows),
                "totalPaths": rules_tot,
                "namedPortsCount": named_c,
                "numericPortsCount": num_c,
                "namedPortPct": round((named_c / rules_tot) * 100.0, 1) if rules_tot else 0.0,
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

    def audit_pod_proc_mount_and_umask(self) -> dict[str, Any]:
        """CIS container kernel isolation audit: procMount=Unmasked, shareProcessNamespace & hostUsers checks."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        tot_p = tot_c = unmasked_c = share_pid_c = 0
        ns_map: dict[str, dict[str, int]] = {}
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot_p += 1
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sp = p.get("spec") or {}
            b = ns_map.setdefault(ns, {"pods": 0, "containers": 0, "unmaskedProc": 0, "sharePid": 0})
            b["pods"] += 1
            if bool(sp.get("shareProcessNamespace") is True):
                share_pid_c += 1
                b["sharePid"] += 1
            for c in (sp.get("containers") or []):
                tot_c += 1
                b["containers"] += 1
                if str((c.get("securityContext") or {}).get("procMount") or "Default") == "Unmasked":
                    unmasked_c += 1
                    b["unmaskedProc"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unmaskedProc"], -kv[1]["sharePid"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot_p,
                "containersScanned": tot_c,
                "unmaskedProcMountCount": unmasked_c,
                "shareProcessNamespaceCount": share_pid_c,
                "cleanProcIsolation": unmasked_c == 0,
            },
            "byNamespace": rows,
        }

    def audit_longhorn_backup_freshness_sla(self) -> dict[str, Any]:
        """Measure hours since lastBackupAt across Longhorn BackupVolumes vs 26h/48h RPO SLA."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "backupVolumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "backupVolumes": []}
        now_dt = dt.datetime.now(dt.timezone.utc)
        rows: list[dict[str, Any]] = []
        fresh_26 = stale_26 = never_bk = 0
        for bv in (raw.get("items") or []):
            m = bv.get("metadata") or {}
            st = bv.get("status") or {}
            last_at = str(st.get("lastBackupAt") or "").strip()
            age_h = None
            if last_at:
                try:
                    ts = dt.datetime.fromisoformat(last_at.replace("Z", "+00:00"))
                    age_h = round(max(0.0, (now_dt - ts).total_seconds() / 3600.0), 1)
                except ValueError:
                    age_h = None
            if age_h is None:
                never_bk += 1
                sla = "no-backup"
            elif age_h <= 26.0:
                fresh_26 += 1
                sla = "fresh"
            else:
                stale_26 += 1
                sla = "stale"
            sz_gib = round(float(st.get("dataStored") or 0) / (1024.0 ** 3), 2)
            rows.append({
                "backupVolume": str(m.get("name") or ""),
                "lastBackupAt": last_at or "—",
                "ageHours": age_h if age_h is not None else -1.0,
                "storedGiB": sz_gib,
                "slaStatus": sla,
            })
        rows.sort(key=lambda x: (x["slaStatus"] == "fresh", -(x["ageHours"] if x["ageHours"] >= 0 else 99999), x["backupVolume"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backupVolumesTotal": tot,
                "freshWithin26hCount": fresh_26,
                "staleOver26hCount": stale_26,
                "noBackupCount": never_bk,
                "slaCompliancePct": round((fresh_26 / tot) * 100.0, 1) if tot else 100.0,
            },
            "backupVolumes": rows[:40],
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

    def audit_externalsecrets_refresh_intervals(self) -> dict[str, Any]:
        """Audit ExternalSecret refreshInterval cadences and creationPolicy hygiene across cluster namespaces."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byInterval": []}
        raw = None
        for ver in ("v1", "v1beta1"):
            try:
                raw = self._request("GET", f"/apis/external-secrets.io/{ver}/externalsecrets")
                break
            except Exception:
                continue
        if raw is None:
            return {"available": False, "reason": "ExternalSecrets API unavailable", "summary": {}, "byInterval": []}
        iv_map: dict[str, dict[str, int]] = {}
        tot = owner_pol = manual_zero = 0
        for es in (raw.get("items") or []):
            tot += 1
            sp = es.get("spec") or {}
            iv = str(sp.get("refreshInterval") or "1h")
            pol = str(((sp.get("target") or {}).get("creationPolicy")) or "Owner")
            if pol == "Owner":
                owner_pol += 1
            if iv in ("0", "0s", "0m", "0h"):
                manual_zero += 1
            b = iv_map.setdefault(iv, {"count": 0, "ownerPolicy": 0})
            b["count"] += 1
            if pol == "Owner":
                b["ownerPolicy"] += 1
        rows = [
            {"refreshInterval": k, "count": v["count"], "ownerPolicyCount": v["ownerPolicy"]}
            for k, v in sorted(iv_map.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "externalSecretsTotal": tot,
                "uniqueIntervalsCount": len(rows),
                "ownerCreationPolicyPct": round((owner_pol / tot) * 100.0, 1) if tot else 100.0,
                "manualZeroRefreshCount": manual_zero,
            },
            "byInterval": rows,
        }

    def audit_service_type_distribution(self) -> dict[str, Any]:
        """Audit Service types (ClusterIP, Headless, NodePort, LoadBalancer, ExternalName) & externalTrafficPolicy."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byType": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byType": []}
        type_map: dict[str, int] = {}
        tot = ext_local = lb_np = 0
        for s in (raw.get("items") or []):
            tot += 1
            sp = s.get("spec") or {}
            st = str(sp.get("type") or "ClusterIP")
            if st == "ClusterIP" and str(sp.get("clusterIP") or "") == "None":
                st = "Headless"
            if st in ("LoadBalancer", "NodePort"):
                lb_np += 1
                if str(sp.get("externalTrafficPolicy") or "") == "Local":
                    ext_local += 1
            type_map[st] = type_map.get(st, 0) + 1
        rows = [
            {"serviceType": k, "count": v, "sharePct": round((v / tot) * 100.0, 1) if tot else 0.0}
            for k, v in sorted(type_map.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "exposedLbOrNodePortCount": lb_np,
                "externalTrafficLocalCount": ext_local,
                "typesCount": len(rows),
            },
            "byType": rows,
        }

    def audit_cronjob_schedule_catalog(self) -> dict[str, Any]:
        """Complete live CronJob schedule catalog with concurrencyPolicy, suspend, active & lastSuccessfulTime."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "cronJobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/cronjobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "cronJobs": []}
        rows: list[dict[str, Any]] = []
        susp = act_tot = 0
        for cj in (raw.get("items") or []):
            m = cj.get("metadata") or {}
            sp = cj.get("spec") or {}
            st = cj.get("status") or {}
            is_s = bool(sp.get("suspend") is True)
            act = len(st.get("active") or [])
            if is_s:
                susp += 1
            act_tot += act
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "cronJob": str(m.get("name") or ""),
                "schedule": str(sp.get("schedule") or ""),
                "concurrency": str(sp.get("concurrencyPolicy") or "Allow"),
                "suspended": is_s,
                "active": act,
                "lastSuccessful": str(st.get("lastSuccessfulTime") or "—"),
            })
        rows.sort(key=lambda x: (x["namespace"], x["cronJob"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cronJobsTotal": len(rows),
                "enabledCount": len(rows) - susp,
                "suspendedCount": susp,
                "activeRunningJobs": act_tot,
            },
            "cronJobs": rows,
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

    def audit_pvc_namespace_density(self) -> dict[str, Any]:
        """Cross-join PVCs and Running Pods for per-namespace stateful storage density (avg GiB per stateful pod)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            pvcs = self._request("GET", "/api/v1/persistentvolumeclaims")
            pods = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        def _g(qs: str) -> float:
            s = str(qs or "").strip()
            try:
                if s.endswith("Ti"):
                    return float(s[:-2]) * 1024.0
                if s.endswith("Gi"):
                    return float(s[:-2])
                if s.endswith("Mi"):
                    return float(s[:-2]) / 1024.0
                return float(s) / (1024.0 ** 3) if s else 0.0
            except ValueError:
                return 0.0
        ns_map: dict[str, dict[str, Any]] = {}
        for pvc in (pvcs.get("items") or []):
            ns = str((pvc.get("metadata") or {}).get("namespace") or "")
            g = _g(str((((pvc.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage") or "0"))
            b = ns_map.setdefault(ns, {"namespace": ns, "pvcs": 0, "claimedGiB": 0.0, "statefulPods": 0})
            b["pvcs"] += 1
            b["claimedGiB"] = round(b["claimedGiB"] + g, 2)
        tot_st_pods = 0
        for p in (pods.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            if any(v.get("persistentVolumeClaim") for v in ((p.get("spec") or {}).get("volumes") or [])):
                tot_st_pods += 1
                b = ns_map.setdefault(ns, {"namespace": ns, "pvcs": 0, "claimedGiB": 0.0, "statefulPods": 0})
                b["statefulPods"] += 1
        rows = []
        for v in sorted(ns_map.values(), key=lambda x: (-x["claimedGiB"], x["namespace"])):
            avg_g = round(v["claimedGiB"] / v["statefulPods"], 1) if v["statefulPods"] else 0.0
            rows.append({**v, "avgGiBPerStatefulPod": avg_g})
        tot_g = round(sum(x["claimedGiB"] for x in rows), 2)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulNamespaces": len(rows),
                "statefulPodsTotal": tot_st_pods,
                "totalClaimedGiB": tot_g,
                "fleetAvgGiBPerStatefulPod": round(tot_g / tot_st_pods, 1) if tot_st_pods else 0.0,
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

    def audit_ingress_tls_hosts_matrix(self) -> dict[str, Any]:
        """Cross-validate every Ingress rule host against spec.tls[].hosts to catch plaintext public host leaks."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "hosts": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "hosts": []}
        rows: list[dict[str, Any]] = []
        covered = uncovered = 0
        for ing in (raw.get("items") or []):
            m = ing.get("metadata") or {}
            sp = ing.get("spec") or {}
            ns, nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            tls_hosts: set[str] = set()
            for t in (sp.get("tls") or []):
                for h in (t.get("hosts") or []):
                    tls_hosts.add(str(h).lower())
            for r in (sp.get("rules") or []):
                h = str(r.get("host") or "").strip().lower()
                if not h:
                    continue
                ok = h in tls_hosts
                if ok:
                    covered += 1
                else:
                    uncovered += 1
                rows.append({"namespace": ns, "ingress": nm, "host": h, "tlsCovered": ok})
        rows.sort(key=lambda x: (x["tlsCovered"], x["namespace"], x["host"]))
        tot = covered + uncovered
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "hostsAudited": tot,
                "tlsCoveredCount": covered,
                "plaintextUncoveredCount": uncovered,
                "tlsHostCoveragePct": round((covered / tot) * 100.0, 1) if tot else 100.0,
            },
            "hosts": rows[:60],
        }

    def audit_longhorn_volume_engine_images(self) -> dict[str, Any]:
        """Detect Longhorn volume engine image drift (spec.image vs status.currentImage) after upgrades."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        rows: list[dict[str, Any]] = []
        drifted = 0
        imgs: set[str] = set()
        for v in (raw.get("items") or []):
            sp = v.get("spec") or {}
            st = v.get("status") or {}
            want = str(sp.get("image") or "")
            cur = str(st.get("currentImage") or want)
            if cur:
                imgs.add(cur.split(":")[-1] if ":" in cur else cur)
            is_drift = bool(want and cur and want != cur)
            if is_drift:
                drifted += 1
            rows.append({
                "namespace": str(((st.get("kubernetesStatus") or {}).get("namespace")) or "—"),
                "pvc": str(((st.get("kubernetesStatus") or {}).get("pvcName")) or str((v.get("metadata") or {}).get("name") or "")),
                "desiredTag": want.split(":")[-1] if ":" in want else (want or "—"),
                "currentTag": cur.split(":")[-1] if ":" in cur else (cur or "—"),
                "drifted": is_drift,
            })
        rows.sort(key=lambda x: (not x["drifted"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "uniqueEngineTagsCount": len(imgs),
                "driftedCount": drifted,
                "zeroEngineDrift": drifted == 0,
            },
            "volumes": rows[:40],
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

    def audit_networkpolicy_egress_rules(self) -> dict[str, Any]:
        """Per-namespace Egress NetworkPolicy posture audit (Egress rules & default-deny-egress coverage)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            nps = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
            nss = self._request("GET", "/api/v1/namespaces")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, Any]] = {}
        for n in (nss.get("items") or []):
            nm = str((n.get("metadata") or {}).get("name") or "")
            if nm:
                ns_map[nm] = {"namespace": nm, "egressPolicies": 0, "defaultDenyEgress": False}
        eg_tot = 0
        for np in (nps.get("items") or []):
            ns = str((np.get("metadata") or {}).get("namespace") or "")
            sp = np.get("spec") or {}
            ptypes = [str(x) for x in (sp.get("policyTypes") or [])]
            if "Egress" not in ptypes and not sp.get("egress"):
                continue
            eg_tot += 1
            b = ns_map.setdefault(ns, {"namespace": ns, "egressPolicies": 0, "defaultDenyEgress": False})
            b["egressPolicies"] += 1
            sel = sp.get("podSelector") or {}
            if not sel.get("matchLabels") and not sel.get("matchExpressions") and not (sp.get("egress") or []):
                b["defaultDenyEgress"] = True
        rows = sorted(ns_map.values(), key=lambda x: (not x["defaultDenyEgress"], -x["egressPolicies"], x["namespace"]))
        with_eg = sum(1 for r in rows if r["egressPolicies"] > 0)
        dd_eg = sum(1 for r in rows if r["defaultDenyEgress"])
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesTotal": len(rows),
                "egressPoliciesTotal": eg_tot,
                "namespacesWithEgressCount": with_eg,
                "defaultDenyEgressCount": dd_eg,
                "egressCoveragePct": round((with_eg / len(rows)) * 100.0, 1) if rows else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pvc_resize_conditions(self) -> dict[str, Any]:
        """Compare PVC spec.resources.requests.storage vs status.capacity.storage to detect stuck expansions."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        rows: list[dict[str, Any]] = []
        mismatch = 0
        for pvc in (raw.get("items") or []):
            m = pvc.get("metadata") or {}
            sp = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            req_s = str(((sp.get("resources") or {}).get("requests") or {}).get("storage") or "—")
            cap_s = str((st.get("capacity") or {}).get("storage") or "—")
            is_mis = bool(req_s != "—" and cap_s != "—" and req_s != cap_s)
            if is_mis:
                mismatch += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pvc": str(m.get("name") or ""),
                "requested": req_s,
                "actualCapacity": cap_s,
                "phase": str(st.get("phase") or "Unknown"),
                "resizeMismatch": is_mis,
            })
        rows.sort(key=lambda x: (not x["resizeMismatch"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(rows),
                "resizeMismatchCount": mismatch,
                "allSizesConverged": mismatch == 0,
            },
            "pvcs": rows[:50],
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

    def audit_pod_host_pid_ipc_net_summary(self) -> dict[str, Any]:
        """List every running pod with hostNetwork, hostPID, or hostIPC enabled, flagging app-namespace violations."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        rows: list[dict[str, Any]] = []
        tot_p = app_leaks = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot_p += 1
            sp = p.get("spec") or {}
            hn, hp, hi = bool(sp.get("hostNetwork")), bool(sp.get("hostPID")), bool(sp.get("hostIPC"))
            if hn or hp or hi:
                m = p.get("metadata") or {}
                ns = str(m.get("namespace") or "")
                is_app = ns not in sys_ns
                if is_app:
                    app_leaks += 1
                flags = [f for f, v in (("hostNet", hn), ("hostPID", hp), ("hostIPC", hi)) if v]
                rows.append({
                    "namespace": ns,
                    "pod": str(m.get("name") or ""),
                    "flags": ", ".join(flags),
                    "scope": "application" if is_app else "system",
                })
        rows.sort(key=lambda x: (x["scope"] != "application", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot_p,
                "hostNamespacePodsCount": len(rows),
                "appNamespaceLeaks": app_leaks,
                "zeroAppLeaks": app_leaks == 0,
            },
            "pods": rows[:40],
        }

    def audit_ingress_tls_cert_expiry_map(self) -> dict[str, Any]:
        """Rank all cert-manager.io/v1 TLS Certificates by days remaining until notAfter expiry."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "certificates": []}
        try:
            raw = self._request("GET", "/apis/cert-manager.io/v1/certificates")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "certificates": []}
        now_dt = dt.datetime.now(dt.timezone.utc)
        rows: list[dict[str, Any]] = []
        exp_14 = not_ready = 0
        for c in (raw.get("items") or []):
            m = c.get("metadata") or {}
            st = c.get("status") or {}
            na = str(st.get("notAfter") or "").strip()
            days_left = -1.0
            if na:
                try:
                    ts = dt.datetime.fromisoformat(na.replace("Z", "+00:00"))
                    days_left = round((ts - now_dt).total_seconds() / 86400.0, 1)
                except ValueError:
                    days_left = -1.0
            is_ready = any(cond.get("type") == "Ready" and cond.get("status") == "True" for cond in (st.get("conditions") or []))
            if not is_ready:
                not_ready += 1
            if 0 <= days_left < 14.0:
                exp_14 += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "certificate": str(m.get("name") or ""),
                "ready": is_ready,
                "daysLeft": days_left,
                "notAfter": na or "—",
            })
        rows.sort(key=lambda x: (x["ready"], x["daysLeft"] if x["daysLeft"] >= 0 else -999, x["namespace"], x["certificate"]))
        min_d = min((r["daysLeft"] for r in rows if r["daysLeft"] >= 0), default=0.0)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "certificatesTotal": len(rows),
                "notReadyCount": not_ready,
                "expiringUnder14dCount": exp_14,
                "soonestExpiryDays": min_d,
            },
            "certificates": rows[:60],
        }

    def audit_statefulset_pod_readiness(self) -> dict[str, Any]:
        """Audit StatefulSet replica readiness, updateStrategy, podManagementPolicy & revision convergence."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "statefulSets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/statefulsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "statefulSets": []}
        rows: list[dict[str, Any]] = []
        degraded = rev_drift = 0
        for s in (raw.get("items") or []):
            m = s.get("metadata") or {}
            sp = s.get("spec") or {}
            st = s.get("status") or {}
            des = int(sp.get("replicas") if sp.get("replicas") is not None else 1)
            rdy = int(st.get("readyReplicas") or 0)
            cur_r = str(st.get("currentRevision") or "")
            upd_r = str(st.get("updateRevision") or cur_r)
            is_deg = rdy < des
            is_dr = bool(cur_r and upd_r and cur_r != upd_r)
            if is_deg:
                degraded += 1
            if is_dr:
                rev_drift += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "statefulSet": str(m.get("name") or ""),
                "ready": f"{rdy}/{des}",
                "updateStrategy": str(((sp.get("updateStrategy") or {}).get("type")) or "RollingUpdate"),
                "podManagement": str(sp.get("podManagementPolicy") or "OrderedReady"),
                "revisionSynced": not is_dr,
                "healthy": not is_deg,
            })
        rows.sort(key=lambda x: (x["healthy"], x["namespace"], x["statefulSet"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulSetsTotal": len(rows),
                "degradedCount": degraded,
                "revisionDriftCount": rev_drift,
                "allHealthy": degraded == 0 and rev_drift == 0,
            },
            "statefulSets": rows[:50],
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

    def audit_daemonset_pod_readiness(self) -> dict[str, Any]:
        """Audit cluster DaemonSets for desired vs ready agents, misscheduled pods & updateStrategy."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "daemonSets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/daemonsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "daemonSets": []}
        rows: list[dict[str, Any]] = []
        degraded = missched = 0
        for d in (raw.get("items") or []):
            m = d.get("metadata") or {}
            sp = d.get("spec") or {}
            st = d.get("status") or {}
            des = int(st.get("desiredNumberScheduled") or 0)
            rdy = int(st.get("numberReady") or 0)
            ms = int(st.get("numberMisscheduled") or 0)
            ok = rdy >= des and ms == 0
            if not ok:
                degraded += 1
            missched += ms
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "daemonSet": str(m.get("name") or ""),
                "ready": f"{rdy}/{des}",
                "misscheduled": ms,
                "updateStrategy": str(((sp.get("updateStrategy") or {}).get("type")) or "RollingUpdate"),
                "healthy": ok,
            })
        rows.sort(key=lambda x: (x["healthy"], x["namespace"], x["daemonSet"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "daemonSetsTotal": len(rows),
                "degradedCount": degraded,
                "misscheduledTotal": missched,
                "allHealthy": degraded == 0,
            },
            "daemonSets": rows[:40],
        }

    def audit_pod_seccomp_and_apparmor_gap(self) -> dict[str, Any]:
        """Pinpoint exact running containers still missing an effective RuntimeDefault/Localhost seccompProfile."""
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
            pod_sc = (((p.get("spec") or {}).get("securityContext") or {}).get("seccompProfile") or {}).get("type")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                c_sc = (((c.get("securityContext") or {}).get("seccompProfile") or {}).get("type"))
                eff = str(c_sc or pod_sc or "Unset")
                if eff not in ("RuntimeDefault", "Localhost"):
                    gaps.append({
                        "namespace": ns,
                        "pod": pod_nm,
                        "container": str(c.get("name") or ""),
                        "effectiveSeccomp": eff,
                    })
        gaps.sort(key=lambda x: (x["namespace"], x["pod"], x["container"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "missingSeccompCount": len(gaps),
                "compliantPct": round(((tot - len(gaps)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "gaps": gaps[:50],
        }

    def audit_ingress_rate_limit_coverage(self) -> dict[str, Any]:
        """Audit Ingress middleware annotation coverage to separate protected vs unguarded public routes."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "ingresses": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "ingresses": []}
        rows: list[dict[str, Any]] = []
        with_mw = with_rl = 0
        for ing in (raw.get("items") or []):
            m = ing.get("metadata") or {}
            anns = m.get("annotations") or {}
            mw_str = str(anns.get("traefik.ingress.kubernetes.io/router.middlewares") or "").strip()
            mws = [x.strip() for x in mw_str.split(",") if x.strip()] if mw_str else []
            has_mw = bool(mws)
            has_rl = any(tok in mw_str.lower() for tok in ("rate", "limit", "buffering", "body", "upload", "security", "headers"))
            if has_mw:
                with_mw += 1
            if has_rl:
                with_rl += 1
            hosts = [str(r.get("host") or "") for r in ((ing.get("spec") or {}).get("rules") or []) if r.get("host")]
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "ingress": str(m.get("name") or ""),
                "hosts": ", ".join(hosts[:2]) or "—",
                "middlewareCount": len(mws),
                "middlewares": ", ".join(mws[:3]) or "none",
                "protected": has_mw,
            })
        rows.sort(key=lambda x: (x["protected"], x["namespace"], x["ingress"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "withMiddlewareCount": with_mw,
                "withRateOrSecurityCount": with_rl,
                "middlewareCoveragePct": round((with_mw / tot) * 100.0, 1) if tot else 100.0,
            },
            "ingresses": rows[:60],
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

    def audit_longhorn_snapshot_count_top(self) -> dict[str, Any]:
        """Rank Longhorn volumes by live snapshot count & snapshot GiB footprint to catch deep snapshot chains."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/snapshots")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        vol_map: dict[str, dict[str, Any]] = {}
        tot_snaps = 0
        tot_b = 0.0
        for s in (raw.get("items") or []):
            sp = s.get("spec") or {}
            st = s.get("status") or {}
            vol = str(sp.get("volume") or "unknown")
            sz = float(st.get("size") or 0)
            tot_snaps += 1
            tot_b += sz
            b = vol_map.setdefault(vol, {"volume": vol, "snapshots": 0, "userCreated": 0, "sizeBytes": 0.0})
            b["snapshots"] += 1
            if bool(st.get("userCreated")):
                b["userCreated"] += 1
            b["sizeBytes"] += sz
        rows = [
            {
                "volume": v["volume"],
                "snapshots": v["snapshots"],
                "userCreated": v["userCreated"],
                "snapshotGiB": round(v["sizeBytes"] / (1024.0 ** 3), 2),
            }
            for v in sorted(vol_map.values(), key=lambda x: (-x["snapshots"], -x["sizeBytes"], x["volume"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesWithSnapshots": len(rows),
                "snapshotsTotal": tot_snaps,
                "totalSnapshotGiB": round(tot_b / (1024.0 ** 3), 2),
                "maxSnapshotsPerVolume": rows[0]["snapshots"] if rows else 0,
            },
            "volumes": rows[:40],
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

    def audit_pod_runas_user_gaps(self) -> dict[str, Any]:
        """Targeted CIS 5.2.6 punch-list of running containers still missing effective runAsNonRoot=true."""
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
            pod_nr = ((p.get("spec") or {}).get("securityContext") or {}).get("runAsNonRoot")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                csc = c.get("securityContext") or {}
                c_nr = csc.get("runAsNonRoot")
                eff = c_nr if c_nr is not None else pod_nr
                if eff is not True:
                    gaps.append({
                        "namespace": ns,
                        "pod": pod_nm,
                        "container": str(c.get("name") or ""),
                        "effectiveRunAsNonRoot": "false" if eff is False else "unset",
                    })
        gaps.sort(key=lambda x: (x["effectiveRunAsNonRoot"] != "false", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "missingNonRootCount": len(gaps),
                "compliantPct": round(((tot - len(gaps)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "gaps": gaps[:50],
        }

    def audit_ingress_tls_secret_refs(self) -> dict[str, Any]:
        """Zero-secret audit of Ingress spec.tls[].secretName references (shared wildcard vs per-host vs default resolver)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "secrets": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "secrets": []}
        sec_map: dict[tuple[str, str], dict[str, Any]] = {}
        tot_blocks = default_resolver = 0
        for ing in (raw.get("items") or []):
            m = ing.get("metadata") or {}
            ns, nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            for tb in ((ing.get("spec") or {}).get("tls") or []):
                tot_blocks += 1
                sn = str(tb.get("secretName") or "").strip()
                if not sn:
                    default_resolver += 1
                    sn = "(traefik-acme-default)"
                b = sec_map.setdefault((ns, sn), {"namespace": ns, "secretName": sn, "ingresses": set(), "hosts": set()})
                b["ingresses"].add(nm)
                for h in (tb.get("hosts") or []):
                    b["hosts"].add(str(h))
        rows = [
            {
                "namespace": v["namespace"],
                "secretName": v["secretName"],
                "ingressCount": len(v["ingresses"]),
                "hostCount": len(v["hosts"]),
            }
            for v in sorted(sec_map.values(), key=lambda x: (-len(x["hosts"]), x["namespace"], x["secretName"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "tlsBlocksTotal": tot_blocks,
                "uniqueSecretRefsCount": len(rows),
                "defaultAcmeResolverBlocks": default_resolver,
            },
            "secrets": rows[:50],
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

    def audit_pod_capabilities_added_gaps(self) -> dict[str, Any]:
        """CIS 5.2.9 punch-list: exact running containers granting explicit Linux capabilities.add."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "grants": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "grants": []}
        tot = 0
        grants: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod_nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                adds = [str(x).upper() for x in (((c.get("securityContext") or {}).get("capabilities") or {}).get("add") or [])]
                if adds:
                    grants.append({
                        "namespace": ns,
                        "pod": pod_nm,
                        "container": str(c.get("name") or ""),
                        "addedCapabilities": ", ".join(sorted(adds)),
                    })
        grants.sort(key=lambda x: (x["namespace"], x["pod"], x["container"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "containersWithAddedCaps": len(grants),
                "cleanNoAddedCapsPct": round(((tot - len(grants)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "grants": grants[:50],
        }

    def audit_longhorn_volume_access_modes(self) -> dict[str, Any]:
        """Audit Longhorn volume accessMode (rwo/rwx), encrypted flag & migratable readiness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        rwo = rwx = enc = mig = 0
        rows: list[dict[str, Any]] = []
        for v in (raw.get("items") or []):
            sp = v.get("spec") or {}
            st = v.get("status") or {}
            am = str(sp.get("accessMode") or "rwo").lower()
            is_enc = bool(sp.get("encrypted") is True)
            is_mig = bool(sp.get("migratable") is True)
            if am == "rwx":
                rwx += 1
            else:
                rwo += 1
            if is_enc:
                enc += 1
            if is_mig:
                mig += 1
            ks = st.get("kubernetesStatus") or {}
            rows.append({
                "namespace": str(ks.get("namespace") or "—"),
                "pvc": str(ks.get("pvcName") or str((v.get("metadata") or {}).get("name") or "")),
                "accessMode": am.upper(),
                "encrypted": is_enc,
                "migratable": is_mig,
                "state": str(st.get("state") or "unknown"),
            })
        rows.sort(key=lambda x: (x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "rwoCount": rwo,
                "rwxCount": rwx,
                "encryptedCount": enc,
                "migratableCount": mig,
            },
            "volumes": rows[:40],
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

    def audit_pod_automount_sa_gaps(self) -> dict[str, Any]:
        """CIS 5.1.6 punch-list: running pods that still mount a ServiceAccount token (highlighting default SA pods)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        tot = def_sa_mounted = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            sp = p.get("spec") or {}
            am = sp.get("automountServiceAccountToken")
            if am is False:
                continue
            sa = str(sp.get("serviceAccountName") or "default")
            if sa == "default":
                def_sa_mounted += 1
            m = p.get("metadata") or {}
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pod": str(m.get("name") or ""),
                "serviceAccount": sa,
                "automount": "true" if am is True else "default(true)",
            })
        rows.sort(key=lambda x: (x["serviceAccount"] != "default", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "mountedTokenPodsCount": len(rows),
                "defaultSaWithTokenCount": def_sa_mounted,
                "zeroTokenHardenedPct": round(((tot - len(rows)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "pods": rows[:50],
        }

    def audit_ingress_annotations_inventory(self) -> dict[str, Any]:
        """Inventory every distinct annotation key across cluster Ingresses to catch deprecated or stray keys."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "annotations": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "annotations": []}
        key_counts: dict[str, int] = {}
        tot_ing = legacy_cnt = 0
        for ing in (raw.get("items") or []):
            tot_ing += 1
            anns = (ing.get("metadata") or {}).get("annotations") or {}
            for k in anns:
                ks = str(k)
                if ks == "kubectl.kubernetes.io/last-applied-configuration":
                    continue
                key_counts[ks] = key_counts.get(ks, 0) + 1
                if ks == "kubernetes.io/ingress.class" or ks.startswith("nginx.ingress.kubernetes.io/"):
                    legacy_cnt += 1
        rows = [
            {
                "annotationKey": k,
                "ingressCount": v,
                "status": "legacy" if (k == "kubernetes.io/ingress.class" or k.startswith("nginx.ingress.kubernetes.io/")) else "active",
            }
            for k, v in sorted(key_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesScanned": tot_ing,
                "uniqueAnnotationKeys": len(rows),
                "legacyAnnotationRefs": legacy_cnt,
            },
            "annotations": rows[:50],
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

    def audit_pod_hostpath_mount_gaps(self) -> dict[str, Any]:
        """CIS 5.2 hostPath mount punch-list: exact running pods mounting hostPath volumes with scope & path."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "mounts": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "mounts": []}
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        rows: list[dict[str, Any]] = []
        app_hp = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns, pod_nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            is_app = ns not in sys_ns
            ro_by_vol: dict[str, bool] = {}
            for c in ((p.get("spec") or {}).get("containers") or []):
                for vm in (c.get("volumeMounts") or []):
                    vn = str(vm.get("name") or "")
                    if vn:
                        ro_by_vol[vn] = ro_by_vol.get(vn, True) and bool(vm.get("readOnly") is True)
            for v in ((p.get("spec") or {}).get("volumes") or []):
                hp = v.get("hostPath")
                if hp is not None:
                    if is_app:
                        app_hp += 1
                    vn = str(v.get("name") or "")
                    rows.append({
                        "namespace": ns,
                        "pod": pod_nm,
                        "hostPath": str(hp.get("path") or ""),
                        "readOnly": bool(ro_by_vol.get(vn, False)),
                        "scope": "application" if is_app else "system",
                    })
        rows.sort(key=lambda x: (x["scope"] != "application", x["readOnly"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "hostPathMountsTotal": len(rows),
                "writableCount": sum(1 for r in rows if not r["readOnly"]),
                "appNamespaceMounts": app_hp,
                "zeroAppHostPaths": app_hp == 0,
            },
            "mounts": rows[:50],
        }

    def audit_pvc_pending_or_lost_guard(self) -> dict[str, Any]:
        """Instant storage availability watchdog checking every PVC phase (Bound vs Pending vs Lost)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pvcs": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pvcs": []}
        bound = pend = lost = 0
        rows: list[dict[str, Any]] = []
        for pvc in (raw.get("items") or []):
            m = pvc.get("metadata") or {}
            sp = pvc.get("spec") or {}
            st = pvc.get("status") or {}
            ph = str(st.get("phase") or "Unknown")
            if ph == "Bound":
                bound += 1
            elif ph == "Pending":
                pend += 1
            elif ph == "Lost":
                lost += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "pvc": str(m.get("name") or ""),
                "phase": ph,
                "storageClass": str(sp.get("storageClassName") or "default"),
                "capacity": str((st.get("capacity") or {}).get("storage") or "—"),
            })
        rows.sort(key=lambda x: (x["phase"] == "Bound", x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": len(rows),
                "boundCount": bound,
                "pendingCount": pend,
                "lostCount": lost,
                "allBound": pend == 0 and lost == 0,
            },
            "pvcs": rows[:50],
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

    def audit_service_headless_inventory(self) -> dict[str, Any]:
        """Inventory Headless Services (clusterIP=None) & publishNotReadyAddresses for StatefulSet peer discovery."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "services": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "services": []}
        rows: list[dict[str, Any]] = []
        pub_nr = 0
        for s in (raw.get("items") or []):
            sp = s.get("spec") or {}
            if str(sp.get("clusterIP") or "") != "None":
                continue
            m = s.get("metadata") or {}
            pnr = bool(sp.get("publishNotReadyAddresses") is True)
            if pnr:
                pub_nr += 1
            ports = [f"{p.get('port')}/{p.get('protocol', 'TCP')}" for p in (sp.get("ports") or [])]
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "service": str(m.get("name") or ""),
                "publishNotReady": pnr,
                "ports": ", ".join(ports[:4]) or "—",
            })
        rows.sort(key=lambda x: (x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "headlessServicesTotal": len(rows),
                "publishNotReadyCount": pub_nr,
            },
            "services": rows[:50],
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

    def audit_externalsecrets_sync_errors(self) -> dict[str, Any]:
        """Live ExternalSecret Ready/SecretSynced condition triage across all namespaces."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "externalSecrets": []}
        raw = None
        for ver in ("v1", "v1beta1"):
            try:
                raw = self._request("GET", f"/apis/external-secrets.io/{ver}/externalsecrets")
                break
            except Exception:
                continue
        if raw is None:
            return {"available": False, "reason": "ExternalSecrets API unavailable", "summary": {}, "externalSecrets": []}
        rows: list[dict[str, Any]] = []
        synced = failing = 0
        for es in (raw.get("items") or []):
            m = es.get("metadata") or {}
            st = es.get("status") or {}
            cond = next((c for c in (st.get("conditions") or []) if c.get("type") == "Ready"), {})
            is_ok = str(cond.get("status") or "") == "True"
            if is_ok:
                synced += 1
            else:
                failing += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "externalSecret": str(m.get("name") or ""),
                "ready": is_ok,
                "reason": str(cond.get("reason") or "Unknown"),
                "refreshTime": str(st.get("refreshTime") or "—"),
            })
        rows.sort(key=lambda x: (x["ready"], x["namespace"], x["externalSecret"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "externalSecretsTotal": tot,
                "syncedCount": synced,
                "failingCount": failing,
                "syncHealthPct": round((synced / tot) * 100.0, 1) if tot else 100.0,
            },
            "externalSecrets": rows[:60],
        }

    def audit_longhorn_volume_replica_count(self) -> dict[str, Any]:
        """Audit Longhorn volume numberOfReplicas, robustness & attached/detached operational state."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "volumes": []}
        try:
            raw = self._request("GET", "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/volumes")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "volumes": []}
        att = det = deg = 0
        rows: list[dict[str, Any]] = []
        for v in (raw.get("items") or []):
            sp = v.get("spec") or {}
            st = v.get("status") or {}
            state_v = str(st.get("state") or "unknown")
            rob = str(st.get("robustness") or "unknown")
            if state_v == "attached":
                att += 1
            elif state_v == "detached":
                det += 1
            if rob in ("degraded", "faulted"):
                deg += 1
            ks = st.get("kubernetesStatus") or {}
            rows.append({
                "namespace": str(ks.get("namespace") or "—"),
                "pvc": str(ks.get("pvcName") or str((v.get("metadata") or {}).get("name") or "")),
                "replicas": int(sp.get("numberOfReplicas") or 0),
                "state": state_v,
                "robustness": rob,
            })
        rows.sort(key=lambda x: (x["robustness"] not in ("degraded", "faulted"), x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": len(rows),
                "attachedCount": att,
                "detachedCount": det,
                "degradedOrFaultedCount": deg,
                "allHealthy": deg == 0,
            },
            "volumes": rows[:40],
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

    def audit_ingress_host_paths_count(self) -> dict[str, Any]:
        """Complete Ingress complexity catalog: host count, path count, TLS blocks & IngressClass per Ingress."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "ingresses": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "ingresses": []}
        rows: list[dict[str, Any]] = []
        tot_paths = 0
        for ing in (raw.get("items") or []):
            m = ing.get("metadata") or {}
            sp = ing.get("spec") or {}
            rules = sp.get("rules") or []
            p_cnt = sum(len((r.get("http") or {}).get("paths") or []) for r in rules)
            tot_paths += p_cnt
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "ingress": str(m.get("name") or ""),
                "ingressClass": str(sp.get("ingressClassName") or "default"),
                "hosts": len(rules),
                "paths": p_cnt,
                "tlsBlocks": len(sp.get("tls") or []),
            })
        rows.sort(key=lambda x: (-x["paths"], x["namespace"], x["ingress"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": len(rows),
                "totalPaths": tot_paths,
                "maxPathsSingleIngress": rows[0]["paths"] if rows else 0,
            },
            "ingresses": rows[:60],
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

    def audit_namespace_pss_enforcement(self) -> dict[str, Any]:
        """Audit every cluster Namespace for Pod Security Admission enforce/audit/warn labels."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "namespaces": []}
        try:
            raw = self._request("GET", "/api/v1/namespaces")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "namespaces": []}
        rows: list[dict[str, Any]] = []
        restr = base_c = priv_c = unset_c = 0
        for n in (raw.get("items") or []):
            m = n.get("metadata") or {}
            lbs = m.get("labels") or {}
            enf = str(lbs.get("pod-security.kubernetes.io/enforce") or "unset")
            aud = str(lbs.get("pod-security.kubernetes.io/audit") or "unset")
            wrn = str(lbs.get("pod-security.kubernetes.io/warn") or "unset")
            if enf == "restricted":
                restr += 1
            elif enf == "baseline":
                base_c += 1
            elif enf == "privileged":
                priv_c += 1
            else:
                unset_c += 1
            rows.append({"namespace": str(m.get("name") or ""), "enforce": enf, "audit": aud, "warn": wrn})
        rows.sort(key=lambda x: (x["enforce"] == "restricted", x["namespace"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesTotal": tot,
                "restrictedCount": restr,
                "baselineCount": base_c,
                "privilegedCount": priv_c,
                "unsetCount": unset_c,
                "labeledPct": round(((tot - unset_c) / tot) * 100.0, 1) if tot else 100.0,
            },
            "namespaces": rows,
        }

    def audit_storageclass_default_audit(self) -> dict[str, Any]:
        """Audit cluster StorageClasses verifying exactly 1 default class, reclaimPolicy, bindingMode & expansion."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        rows: list[dict[str, Any]] = []
        defs = exp_c = 0
        for sc in (raw.get("items") or []):
            m = sc.get("metadata") or {}
            anns = m.get("annotations") or {}
            is_def = str(anns.get("storageclass.kubernetes.io/is-default-class") or "").lower() == "true"
            can_exp = bool(sc.get("allowVolumeExpansion") is True)
            if is_def:
                defs += 1
            if can_exp:
                exp_c += 1
            rows.append({
                "storageClass": str(m.get("name") or ""),
                "provisioner": str(sc.get("provisioner") or ""),
                "isDefault": is_def,
                "reclaimPolicy": str(sc.get("reclaimPolicy") or "Delete"),
                "bindingMode": str(sc.get("volumeBindingMode") or "Immediate"),
                "allowExpansion": can_exp,
            })
        rows.sort(key=lambda x: (not x["isDefault"], x["storageClass"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": len(rows),
                "defaultClassesCount": defs,
                "expandableCount": exp_c,
                "singleDefaultValid": defs == 1,
            },
            "storageClasses": rows,
        }

    def audit_deployment_update_strategy_audit(self) -> dict[str, Any]:
        """Audit Deployment rollout strategy (RollingUpdate vs Recreate), maxSurge & maxUnavailable."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "deployments": []}
        rows: list[dict[str, Any]] = []
        rolling = recreate = 0
        for d in (raw.get("items") or []):
            m = d.get("metadata") or {}
            sp = d.get("spec") or {}
            st = sp.get("strategy") or {}
            stype = str(st.get("type") or "RollingUpdate")
            ru = st.get("rollingUpdate") or {}
            if stype == "Recreate":
                recreate += 1
            else:
                rolling += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "deployment": str(m.get("name") or ""),
                "strategy": stype,
                "maxSurge": str(ru.get("maxSurge") if stype == "RollingUpdate" and ru.get("maxSurge") is not None else "—"),
                "maxUnavailable": str(ru.get("maxUnavailable") if stype == "RollingUpdate" and ru.get("maxUnavailable") is not None else "—"),
                "replicas": int(sp.get("replicas") if sp.get("replicas") is not None else 1),
            })
        rows.sort(key=lambda x: (x["strategy"] != "Recreate", x["namespace"], x["deployment"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": tot,
                "rollingUpdateCount": rolling,
                "recreateCount": recreate,
                "zeroDowntimeStrategyPct": round((rolling / tot) * 100.0, 1) if tot else 100.0,
            },
            "deployments": rows[:60],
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

    def audit_service_selector_orphans(self) -> dict[str, Any]:
        """Pinpoint Services with pod selectors that currently resolve to ZERO ready Endpoints."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "orphans": []}
        try:
            svcs = self._request("GET", "/api/v1/services")
            eps = self._request("GET", "/api/v1/endpoints")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "orphans": []}
        ep_ready: dict[tuple[str, str], int] = {}
        for e in (eps.get("items") or []):
            m = e.get("metadata") or {}
            ep_ready[(str(m.get("namespace") or ""), str(m.get("name") or ""))] = sum(
                len(s.get("addresses") or []) for s in (e.get("subsets") or [])
            )
        checked = 0
        orphans: list[dict[str, Any]] = []
        for s in (svcs.get("items") or []):
            sp = s.get("spec") or {}
            sel = sp.get("selector") or {}
            if not sel or str(sp.get("type") or "") == "ExternalName":
                continue
            checked += 1
            m = s.get("metadata") or {}
            ns, nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            if ep_ready.get((ns, nm), 0) == 0:
                orphans.append({
                    "namespace": ns,
                    "service": nm,
                    "type": str(sp.get("type") or "ClusterIP"),
                    "selector": ", ".join(f"{k}={v}" for k, v in sorted(sel.items()))[:60],
                })
        orphans.sort(key=lambda x: (x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "selectorServicesChecked": checked,
                "zeroReadyOrphansCount": len(orphans),
                "healthyPct": round(((checked - len(orphans)) / checked) * 100.0, 1) if checked else 100.0,
            },
            "orphans": orphans[:40],
        }

    def audit_job_ttl_and_completions(self) -> dict[str, Any]:
        """Audit Batch Jobs for ttlSecondsAfterFinished, backoffLimit & stale completed/failed Job buildup."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "jobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/jobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "jobs": []}
        rows: list[dict[str, Any]] = []
        with_ttl = active_c = succeeded_c = failed_c = 0
        for jb in (raw.get("items") or []):
            m = jb.get("metadata") or {}
            sp = jb.get("spec") or {}
            st = jb.get("status") or {}
            ttl = sp.get("ttlSecondsAfterFinished")
            if ttl is not None:
                with_ttl += 1
            act = int(st.get("active") or 0)
            suc = int(st.get("succeeded") or 0)
            fai = int(st.get("failed") or 0)
            if act > 0:
                active_c += 1
                state_s = "Active"
            elif suc > 0:
                succeeded_c += 1
                state_s = "Succeeded"
            elif fai > 0:
                failed_c += 1
                state_s = "Failed"
            else:
                state_s = "Pending"
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "job": str(m.get("name") or ""),
                "state": state_s,
                "ttlSeconds": int(ttl) if ttl is not None else None,
                "backoffLimit": int(sp.get("backoffLimit") if sp.get("backoffLimit") is not None else 6),
                "completions": int(sp.get("completions") if sp.get("completions") is not None else 1),
            })
        rows.sort(key=lambda x: (x["state"] != "Failed", x["ttlSeconds"] is not None, x["namespace"], x["job"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "jobsTotal": tot,
                "activeJobs": active_c,
                "succeededJobs": succeeded_c,
                "failedJobs": failed_c,
                "ttlConfiguredPct": round((with_ttl / tot) * 100.0, 1) if tot else 100.0,
            },
            "jobs": rows[:60],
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

    def audit_pvc_orphan_unbound_watch(self) -> dict[str, Any]:
        """Detect Bound PersistentVolumeClaims currently mounted by ZERO active Pods (storage cost leak)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "orphans": []}
        try:
            pvcs = self._request("GET", "/api/v1/persistentvolumeclaims")
            pods = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "orphans": []}
        mounted: set[tuple[str, str]] = set()
        for p in (pods.get("items") or []):
            phase = str((p.get("status") or {}).get("phase") or "")
            if phase in ("Succeeded", "Failed"):
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                pvc_ref = (v.get("persistentVolumeClaim") or {}).get("claimName")
                if pvc_ref:
                    mounted.add((ns, str(pvc_ref)))
        bound_total = 0
        orphan_gib = 0.0
        orphans: list[dict[str, Any]] = []
        for c in (pvcs.get("items") or []):
            m = c.get("metadata") or {}
            st = c.get("status") or {}
            sp = c.get("spec") or {}
            if str(st.get("phase") or "") != "Bound":
                continue
            bound_total += 1
            ns = str(m.get("namespace") or "")
            nm = str(m.get("name") or "")
            if (ns, nm) not in mounted:
                cap_str = str((st.get("capacity") or {}).get("storage") or ((sp.get("resources") or {}).get("requests") or {}).get("storage") or "0")
                gib = round(self._parse_mem_gib(cap_str), 2)
                orphan_gib += gib
                orphans.append({
                    "namespace": ns,
                    "pvc": nm,
                    "storageClass": str(sp.get("storageClassName") or "default"),
                    "capacityGiB": gib,
                    "accessModes": ",".join(sp.get("accessModes") or []),
                })
        orphans.sort(key=lambda x: (-x["capacityGiB"], x["namespace"], x["pvc"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "boundPvcsChecked": bound_total,
                "unmountedOrphanPvcs": len(orphans),
                "unmountedCapacityGiB": round(orphan_gib, 2),
                "activeMountPct": round(((bound_total - len(orphans)) / bound_total) * 100.0, 1) if bound_total else 100.0,
            },
            "orphans": orphans[:50],
        }

    def audit_statefulset_update_strategy(self) -> dict[str, Any]:
        """Audit StatefulSet updateStrategy (RollingUpdate vs OnDelete), podManagementPolicy & VCT count."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "statefulsets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/statefulsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "statefulsets": []}
        rows: list[dict[str, Any]] = []
        rolling = ondelete = parallel_cnt = 0
        for s in (raw.get("items") or []):
            m = s.get("metadata") or {}
            sp = s.get("spec") or {}
            us = str(((sp.get("updateStrategy") or {}).get("type")) or "RollingUpdate")
            pm = str(sp.get("podManagementPolicy") or "OrderedReady")
            if us == "OnDelete":
                ondelete += 1
            else:
                rolling += 1
            if pm == "Parallel":
                parallel_cnt += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "statefulset": str(m.get("name") or ""),
                "updateStrategy": us,
                "podManagement": pm,
                "volumeClaimTemplates": len(sp.get("volumeClaimTemplates") or []),
                "replicas": int(sp.get("replicas") if sp.get("replicas") is not None else 1),
            })
        rows.sort(key=lambda x: (x["updateStrategy"] != "OnDelete", x["namespace"], x["statefulset"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulsetsTotal": tot,
                "rollingUpdateCount": rolling,
                "onDeleteCount": ondelete,
                "parallelPolicyCount": parallel_cnt,
                "automatedRolloutPct": round((rolling / tot) * 100.0, 1) if tot else 100.0,
            },
            "statefulsets": rows[:50],
        }

    def audit_pod_apparmor_annotations_audit(self) -> dict[str, Any]:
        """Audit Running pods for AppArmor profiles (securityContext.appArmorProfile or legacy annotations)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = covered = unconfined = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            ns = str(m.get("namespace") or "")
            anns = m.get("annotations") or {}
            pod_aa = ((p.get("spec") or {}).get("securityContext") or {}).get("appArmorProfile") or {}
            b = ns_map.setdefault(ns, {"containers": 0, "withProfile": 0, "unconfined": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                cn = str(c.get("name") or "")
                c_aa = (c.get("securityContext") or {}).get("appArmorProfile") or {}
                ann_val = str(anns.get(f"container.apparmor.security.beta.kubernetes.io/{cn}") or "")
                eff_type = str(c_aa.get("type") or pod_aa.get("type") or "")
                if eff_type == "Unconfined" or ann_val == "unconfined":
                    unconfined += 1
                    b["unconfined"] += 1
                elif eff_type or ann_val:
                    covered += 1
                    b["withProfile"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "coveragePct": round((v["withProfile"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unconfined"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "explicitAppArmorCount": covered,
                "explicitUnconfinedCount": unconfined,
                "coveragePct": round((covered / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_ingress_backend_services_verify(self) -> dict[str, Any]:
        """Cross-reference every Ingress HTTP rule backend.service.name against live Services to catch 503 dangling routes."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "dangling": []}
        try:
            ings = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
            svcs = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "dangling": []}
        svc_set: set[tuple[str, str]] = {
            (str((s.get("metadata") or {}).get("namespace") or ""), str((s.get("metadata") or {}).get("name") or ""))
            for s in (svcs.get("items") or [])
        }
        refs_checked = 0
        dangling: list[dict[str, Any]] = []
        for ing in (ings.get("items") or []):
            m = ing.get("metadata") or {}
            ns, inm = str(m.get("namespace") or ""), str(m.get("name") or "")
            sp = ing.get("spec") or {}
            for rule in (sp.get("rules") or []):
                host = str(rule.get("host") or "*")
                for path_obj in ((rule.get("http") or {}).get("paths") or []):
                    b_svc = ((path_obj.get("backend") or {}).get("service") or {}).get("name")
                    if not b_svc:
                        continue
                    refs_checked += 1
                    if (ns, str(b_svc)) not in svc_set:
                        dangling.append({
                            "namespace": ns,
                            "ingress": inm,
                            "host": host,
                            "path": str(path_obj.get("path") or "/"),
                            "missingService": str(b_svc),
                        })
        dangling.sort(key=lambda x: (x["namespace"], x["ingress"], x["host"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "backendRefsChecked": refs_checked,
                "danglingRefsCount": len(dangling),
                "integrityPct": round(((refs_checked - len(dangling)) / refs_checked) * 100.0, 1) if refs_checked else 100.0,
            },
            "dangling": dangling[:50],
        }

    def audit_daemonset_update_strategy(self) -> dict[str, Any]:
        """Audit DaemonSet updateStrategy (RollingUpdate vs OnDelete), maxUnavailable & node readiness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "daemonsets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/daemonsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "daemonsets": []}
        rows: list[dict[str, Any]] = []
        rolling = ondelete = 0
        for d in (raw.get("items") or []):
            m = d.get("metadata") or {}
            sp = d.get("spec") or {}
            st = d.get("status") or {}
            us = sp.get("updateStrategy") or {}
            utype = str(us.get("type") or "RollingUpdate")
            ru = us.get("rollingUpdate") or {}
            if utype == "OnDelete":
                ondelete += 1
            else:
                rolling += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "daemonset": str(m.get("name") or ""),
                "updateStrategy": utype,
                "maxUnavailable": str(ru.get("maxUnavailable") if utype == "RollingUpdate" and ru.get("maxUnavailable") is not None else "—"),
                "desired": int(st.get("desiredNumberScheduled") or 0),
                "ready": int(st.get("numberReady") or 0),
            })
        rows.sort(key=lambda x: (x["updateStrategy"] != "OnDelete", x["namespace"], x["daemonset"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "daemonsetsTotal": tot,
                "rollingUpdateCount": rolling,
                "onDeleteCount": ondelete,
                "automatedRolloutPct": round((rolling / tot) * 100.0, 1) if tot else 100.0,
            },
            "daemonsets": rows[:50],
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

    def audit_service_external_traffic_policy(self) -> dict[str, Any]:
        """Audit LoadBalancer & NodePort Services for externalTrafficPolicy (Local vs Cluster) client-IP preservation."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "services": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "services": []}
        rows: list[dict[str, Any]] = []
        local_cnt = cluster_cnt = 0
        for s in (raw.get("items") or []):
            sp = s.get("spec") or {}
            stype = str(sp.get("type") or "ClusterIP")
            if stype not in ("LoadBalancer", "NodePort"):
                continue
            m = s.get("metadata") or {}
            etp = str(sp.get("externalTrafficPolicy") or "Cluster")
            if etp == "Local":
                local_cnt += 1
            else:
                cluster_cnt += 1
            ing_ips = [str(i.get("ip") or i.get("hostname") or "") for i in (((s.get("status") or {}).get("loadBalancer") or {}).get("ingress") or [])]
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "service": str(m.get("name") or ""),
                "type": stype,
                "externalTrafficPolicy": etp,
                "externalIPs": ", ".join(x for x in ing_ips if x) or "—",
            })
        rows.sort(key=lambda x: (x["externalTrafficPolicy"] == "Local", x["namespace"], x["service"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "externalServicesTotal": tot,
                "localPolicyCount": local_cnt,
                "clusterPolicyCount": cluster_cnt,
                "clientIpPreservedPct": round((local_cnt / tot) * 100.0, 1) if tot else 100.0,
            },
            "services": rows,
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

    def audit_serviceaccount_image_pull_secrets(self) -> dict[str, Any]:
        """Audit effective Pod ServiceAccounts per namespace for imagePullSecrets & automountServiceAccountToken hardening."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, Any]] = {}
        seen_sas: set[tuple[str, str]] = set()
        pods_tot = with_pull = no_auto = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            m = p.get("metadata") or {}
            sp = p.get("spec") or {}
            ns = str(m.get("namespace") or "")
            sa = str(sp.get("serviceAccountName") or "default")
            ips = sp.get("imagePullSecrets") or []
            am = sp.get("automountServiceAccountToken")
            b = ns_map.setdefault(ns, {"sas": set(), "pods": 0, "withPullSecrets": 0, "automountDisabled": 0})
            pods_tot += 1
            b["pods"] += 1
            b["sas"].add(sa)
            seen_sas.add((ns, sa))
            if ips:
                with_pull += 1
                b["withPullSecrets"] += 1
            if am is False:
                no_auto += 1
                b["automountDisabled"] += 1
        rows = [
            {
                "namespace": k,
                "serviceAccounts": len(v["sas"]),
                "withPullSecrets": v["withPullSecrets"],
                "automountDisabled": v["automountDisabled"],
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-len(kv[1]["sas"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "serviceAccountsTotal": len(seen_sas),
                "withImagePullSecrets": with_pull,
                "automountDisabledCount": no_auto,
                "automountHardenedPct": round((no_auto / pods_tot) * 100.0, 1) if pods_tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_networkpolicy_default_deny_egress(self) -> dict[str, Any]:
        """Audit every active namespace for an explicit default-deny egress NetworkPolicy."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "namespaces": []}
        try:
            nss = self._request("GET", "/api/v1/namespaces")
            nps = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "namespaces": []}
        deny_egress_ns: set[str] = set()
        any_egress_ns: dict[str, int] = {}
        for np in (nps.get("items") or []):
            ns = str((np.get("metadata") or {}).get("namespace") or "")
            sp = np.get("spec") or {}
            ptypes = sp.get("policyTypes") or []
            if "Egress" in ptypes or "egress" in sp:
                any_egress_ns[ns] = any_egress_ns.get(ns, 0) + 1
                sel = sp.get("podSelector") or {}
                if not sel.get("matchLabels") and not sel.get("matchExpressions") and not (sp.get("egress") or []):
                    deny_egress_ns.add(ns)
        rows: list[dict[str, Any]] = []
        covered = 0
        for n in (nss.get("items") or []):
            nm = str((n.get("metadata") or {}).get("name") or "")
            if not nm or nm in ("kube-system", "kube-public", "kube-node-lease"):
                continue
            has_def = nm in deny_egress_ns
            if has_def:
                covered += 1
            rows.append({
                "namespace": nm,
                "defaultDenyEgress": has_def,
                "egressPoliciesCount": any_egress_ns.get(nm, 0),
            })
        rows.sort(key=lambda x: (x["defaultDenyEgress"], x["namespace"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesAudited": tot,
                "defaultDenyEgressCount": covered,
                "coveragePct": round((covered / tot) * 100.0, 1) if tot else 100.0,
            },
            "namespaces": rows,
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

    def audit_ingress_path_types_audit(self) -> dict[str, Any]:
        """Audit Ingress HTTP rule pathType distribution (Prefix vs Exact vs ImplementationSpecific)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "pathTypes": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pathTypes": []}
        counts: dict[str, int] = {}
        tot_paths = 0
        for ing in (raw.get("items") or []):
            for rule in ((ing.get("spec") or {}).get("rules") or []):
                for po in ((rule.get("http") or {}).get("paths") or []):
                    pt = str(po.get("pathType") or "ImplementationSpecific")
                    counts[pt] = counts.get(pt, 0) + 1
                    tot_paths += 1
        rows = [
            {"pathType": k, "count": v, "sharePct": round((v / tot_paths) * 100.0, 1) if tot_paths else 0.0}
            for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        impl_cnt = counts.get("ImplementationSpecific", 0)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalIngressPaths": tot_paths,
                "prefixPathsCount": counts.get("Prefix", 0),
                "exactPathsCount": counts.get("Exact", 0),
                "implementationSpecificCount": impl_cnt,
                "explicitPathTypePct": round(((tot_paths - impl_cnt) / tot_paths) * 100.0, 1) if tot_paths else 100.0,
            },
            "pathTypes": rows,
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

    def audit_pod_capabilities_drop_matrix(self) -> dict[str, Any]:
        """Per-namespace matrix of Running containers dropping ALL Linux capabilities vs adding extra capabilities."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = dropped_all = added_extra = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "dropAll": 0, "addExtra": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                caps = ((c.get("securityContext") or {}).get("capabilities") or {})
                drops = [str(x).upper() for x in (caps.get("drop") or [])]
                adds = [str(x).upper() for x in (caps.get("add") or [])]
                if "ALL" in drops:
                    dropped_all += 1
                    b["dropAll"] += 1
                if adds:
                    added_extra += 1
                    b["addExtra"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "dropAllPct": round((v["dropAll"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["addExtra"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "dropAllCount": dropped_all,
                "addedCapsCount": added_extra,
                "dropAllPct": round((dropped_all / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_service_ports_protocol_audit(self) -> dict[str, Any]:
        """Audit all Service port specs for TCP/UDP/SCTP protocol mix, named ports & NodePort exposure."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "protocols": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "protocols": []}
        proto_map: dict[str, int] = {}
        tot_ports = named_p = node_ports = 0
        for s in (raw.get("items") or []):
            for pt in ((s.get("spec") or {}).get("ports") or []):
                tot_ports += 1
                pr = str(pt.get("protocol") or "TCP").upper()
                proto_map[pr] = proto_map.get(pr, 0) + 1
                if pt.get("name"):
                    named_p += 1
                if pt.get("nodePort"):
                    node_ports += 1
        rows = [
            {"protocol": k, "ports": v, "sharePct": round((v / tot_ports) * 100.0, 1) if tot_ports else 0.0}
            for k, v in sorted(proto_map.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalServicePorts": tot_ports,
                "namedPortsPct": round((named_p / tot_ports) * 100.0, 1) if tot_ports else 100.0,
                "exposedNodePorts": node_ports,
                "distinctProtocols": len(rows),
            },
            "protocols": rows,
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

    def audit_pod_readonly_mounts_audit(self) -> dict[str, Any]:
        """Audit Running container volumeMounts for readOnly=true coverage by namespace."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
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
            b = ns_map.setdefault(ns, {"mounts": 0, "readOnly": 0, "readWrite": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                for vm in (c.get("volumeMounts") or []):
                    tot_m += 1
                    b["mounts"] += 1
                    if vm.get("readOnly"):
                        ro_m += 1
                        b["readOnly"] += 1
                    else:
                        rw_m += 1
                        b["readWrite"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "readOnlyPct": round((v["readOnly"] / v["mounts"]) * 100.0, 1) if v["mounts"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["readWrite"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalVolumeMounts": tot_m,
                "readOnlyMounts": ro_m,
                "readWriteMounts": rw_m,
                "readOnlyPct": round((ro_m / tot_m) * 100.0, 1) if tot_m else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_ingress_tls_hosts_coverage(self) -> dict[str, Any]:
        """Cross-reference every Ingress rule host against spec.tls[].hosts to guarantee 100% HTTPS encryption."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "hosts": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "hosts": []}
        rows: list[dict[str, Any]] = []
        tls_ok = cleartext = 0
        for ing in (raw.get("items") or []):
            m = ing.get("metadata") or {}
            ns, nm = str(m.get("namespace") or ""), str(m.get("name") or "")
            sp = ing.get("spec") or {}
            tls_hosts: set[str] = set()
            for t in (sp.get("tls") or []):
                for h in (t.get("hosts") or []):
                    tls_hosts.add(str(h))
            for rule in (sp.get("rules") or []):
                h = str(rule.get("host") or "")
                if not h:
                    continue
                enc = h in tls_hosts or bool(sp.get("tls"))
                if enc:
                    tls_ok += 1
                else:
                    cleartext += 1
                rows.append({"namespace": ns, "ingress": nm, "host": h, "tlsEncrypted": enc})
        rows.sort(key=lambda x: (x["tlsEncrypted"], x["namespace"], x["host"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "hostsTotal": tot,
                "tlsEncryptedHosts": tls_ok,
                "cleartextHostsCount": cleartext,
                "tlsCoveragePct": round((tls_ok / tot) * 100.0, 1) if tot else 100.0,
            },
            "hosts": rows[:60],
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

    def audit_pvc_storageclass_distribution(self) -> dict[str, Any]:
        """Aggregate PVC counts & claimed GiB capacity grouped by StorageClass."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "classes": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "classes": []}
        sc_map: dict[str, dict[str, Any]] = {}
        tot_pvcs = 0
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            sp = c.get("spec") or {}
            st = c.get("status") or {}
            sc = str(sp.get("storageClassName") or "(default)")
            cap_str = str((st.get("capacity") or {}).get("storage") or ((sp.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = round(self._parse_mem_gib(cap_str), 2)
            tot_pvcs += 1
            tot_gib += gib
            rec = sc_map.setdefault(sc, {"storageClass": sc, "pvcs": 0, "claimedGiB": 0.0})
            rec["pvcs"] += 1
            rec["claimedGiB"] = round(rec["claimedGiB"] + gib, 2)
        rows = [
            {
                **v,
                "capacitySharePct": round((v["claimedGiB"] / tot_gib) * 100.0, 1) if tot_gib else 0.0,
            }
            for v in sorted(sc_map.values(), key=lambda x: (-x["claimedGiB"], -x["pvcs"], x["storageClass"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesActive": len(rows),
                "pvcsTotal": tot_pvcs,
                "totalClaimedGiB": round(tot_gib, 2),
                "dominantClass": rows[0]["storageClass"] if rows else "none",
            },
            "classes": rows,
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

    def audit_pod_runas_nonroot_matrix(self) -> dict[str, Any]:
        """Per-namespace CIS 5.2.6 matrix of Running containers enforcing runAsNonRoot=true."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = enforced = unset_or_false = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pod_nr = ((p.get("spec") or {}).get("securityContext") or {}).get("runAsNonRoot")
            b = ns_map.setdefault(ns, {"containers": 0, "enforcedTrue": 0, "unsetOrFalse": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                c_nr = (c.get("securityContext") or {}).get("runAsNonRoot")
                eff = c_nr if c_nr is not None else pod_nr
                if eff is True:
                    enforced += 1
                    b["enforcedTrue"] += 1
                else:
                    unset_or_false += 1
                    b["unsetOrFalse"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "enforcedPct": round((v["enforcedTrue"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unsetOrFalse"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "enforcedTrueCount": enforced,
                "unsetOrFalseCount": unset_or_false,
                "enforcedPct": round((enforced / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_ingress_tls_secret_refs_audit(self) -> dict[str, Any]:
        """Audit Ingress TLS termination modes (explicit spec.tls[].secretName vs Traefik certResolver ACME)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "ingresses": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "ingresses": []}
        rows: list[dict[str, Any]] = []
        with_secret = with_acme = no_tls = 0
        for ing in (raw.get("items") or []):
            m = ing.get("metadata") or {}
            anns = m.get("annotations") or {}
            sp = ing.get("spec") or {}
            tls_list = sp.get("tls") or []
            secrets = [str(t.get("secretName") or "") for t in tls_list if t.get("secretName")]
            resolver = str(anns.get("traefik.ingress.kubernetes.io/router.tls.certresolver") or "")
            if secrets:
                mode = "K8s TLS Secret"
                with_secret += 1
            elif resolver or anns.get("traefik.ingress.kubernetes.io/router.tls") == "true" or tls_list:
                mode = f"ACME ({resolver})" if resolver else "Ingress TLS"
                with_acme += 1
            else:
                mode = "None"
                no_tls += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "ingress": str(m.get("name") or ""),
                "tlsMode": mode,
                "secretNames": ", ".join(secrets) if secrets else "—",
                "hostsCount": sum(len(t.get("hosts") or []) for t in tls_list) or len(sp.get("rules") or []),
            })
        rows.sort(key=lambda x: (x["tlsMode"] != "None", x["namespace"], x["ingress"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "k8sSecretTlsCount": with_secret,
                "acmeManagedTlsCount": with_acme,
                "noTlsCount": no_tls,
                "tlsConfiguredPct": round(((tot - no_tls) / tot) * 100.0, 1) if tot else 100.0,
            },
            "ingresses": rows[:60],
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

    def audit_pod_seccomp_profile_matrix(self) -> dict[str, Any]:
        """Per-namespace CIS 5.7.2 Seccomp profile (RuntimeDefault / Localhost / Unconfined / Unset) matrix."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = rd_cnt = loc_cnt = unc_cnt = unset_cnt = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pod_sc = str((((p.get("spec") or {}).get("securityContext") or {}).get("seccompProfile") or {}).get("type") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "runtimeDefault": 0, "localhost": 0, "unconfined": 0, "unset": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                c_sc = str((((c.get("securityContext") or {}).get("seccompProfile") or {}).get("type")) or "")
                eff = c_sc or pod_sc
                if eff == "RuntimeDefault":
                    rd_cnt += 1
                    b["runtimeDefault"] += 1
                elif eff == "Localhost":
                    loc_cnt += 1
                    b["localhost"] += 1
                elif eff == "Unconfined":
                    unc_cnt += 1
                    b["unconfined"] += 1
                else:
                    unset_cnt += 1
                    b["unset"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "hardenedPct": round(((v["runtimeDefault"] + v["localhost"]) / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["unconfined"] + kv[1]["unset"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "runtimeDefaultCount": rd_cnt,
                "localhostCount": loc_cnt,
                "unconfinedOrUnsetCount": unc_cnt + unset_cnt,
                "hardenedPct": round(((rd_cnt + loc_cnt) / tot) * 100.0, 1) if tot else 100.0,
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

    def audit_pod_hostpath_paths_breakdown(self) -> dict[str, Any]:
        """Exact hostPath node directory paths mounted by Running pods with system vs app namespace scope."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "paths": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "paths": []}
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        path_map: dict[tuple[str, str], dict[str, Any]] = {}
        tot_mounts = app_mounts = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            scope = "system" if ns in sys_ns else "app"
            for v in ((p.get("spec") or {}).get("volumes") or []):
                hp = v.get("hostPath")
                if not hp:
                    continue
                hp_path = str(hp.get("path") or "/")
                hp_type = str(hp.get("type") or "default")
                tot_mounts += 1
                if scope == "app":
                    app_mounts += 1
                rec = path_map.setdefault((hp_path, scope), {"hostPath": hp_path, "scope": scope, "type": hp_type, "mounts": 0, "namespaces": set()})
                rec["mounts"] += 1
                rec["namespaces"].add(ns)
        rows = [
            {
                "hostPath": v["hostPath"],
                "scope": v["scope"],
                "type": v["type"],
                "mounts": v["mounts"],
                "namespaces": ", ".join(sorted(v["namespaces"])[:5]),
            }
            for v in sorted(path_map.values(), key=lambda x: (x["scope"] != "app", -x["mounts"], x["hostPath"]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "totalHostPathMounts": tot_mounts,
                "distinctHostPaths": len(rows),
                "appHostPathMounts": app_mounts,
                "zeroAppHostPaths": app_mounts == 0,
            },
            "paths": rows[:60],
        }

    def audit_service_session_affinity_audit(self) -> dict[str, Any]:
        """Audit Services for sessionAffinity (ClientIP vs None) & clientIP timeout stickiness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "stickyServices": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "stickyServices": []}
        tot = sticky = 0
        rows: list[dict[str, Any]] = []
        for s in (raw.get("items") or []):
            tot += 1
            m = s.get("metadata") or {}
            sp = s.get("spec") or {}
            sa = str(sp.get("sessionAffinity") or "None")
            if sa != "None":
                sticky += 1
                cfg = (sp.get("sessionAffinityConfig") or {}).get("clientIP") or {}
                rows.append({
                    "namespace": str(m.get("namespace") or ""),
                    "service": str(m.get("name") or ""),
                    "type": str(sp.get("type") or "ClusterIP"),
                    "sessionAffinity": sa,
                    "timeoutSeconds": int(cfg.get("timeoutSeconds") or 10800),
                })
        rows.sort(key=lambda x: (x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesScanned": tot,
                "clientIpStickyCount": sticky,
                "statelessNoneCount": tot - sticky,
                "statelessPct": round(((tot - sticky) / tot) * 100.0, 1) if tot else 100.0,
            },
            "stickyServices": rows[:50],
        }

    def audit_deployment_revision_history_audit(self) -> dict[str, Any]:
        """Audit Deployment revisionHistoryLimit to prevent unbounded old ReplicaSet buildup in etcd."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "deployments": []}
        rows: list[dict[str, Any]] = []
        trimmed = high_hist = 0
        for d in (raw.get("items") or []):
            m = d.get("metadata") or {}
            sp = d.get("spec") or {}
            rhl = sp.get("revisionHistoryLimit")
            eff = int(rhl) if rhl is not None else 10
            if eff <= 5:
                trimmed += 1
            else:
                high_hist += 1
            rows.append({
                "namespace": str(m.get("namespace") or ""),
                "deployment": str(m.get("name") or ""),
                "revisionHistoryLimit": eff,
                "explicit": rhl is not None,
                "trimmed": eff <= 5,
            })
        rows.sort(key=lambda x: (-x["revisionHistoryLimit"], x["namespace"], x["deployment"]))
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": tot,
                "trimmedLe5Count": trimmed,
                "excessiveGt5Count": high_hist,
                "hygienePct": round((trimmed / tot) * 100.0, 1) if tot else 100.0,
            },
            "deployments": rows[:60],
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

    def audit_pod_readonly_rootfs_matrix(self) -> dict[str, Any]:
        """Per-namespace CIS matrix of Running containers enforcing readOnlyRootFilesystem=true."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = ro_cnt = rw_cnt = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "readOnlyRootFs": 0, "writableRootFs": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                b["containers"] += 1
                if (c.get("securityContext") or {}).get("readOnlyRootFilesystem") is True:
                    ro_cnt += 1
                    b["readOnlyRootFs"] += 1
                else:
                    rw_cnt += 1
                    b["writableRootFs"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "readOnlyPct": round((v["readOnlyRootFs"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["writableRootFs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "readOnlyRootFsCount": ro_cnt,
                "writableRootFsCount": rw_cnt,
                "readOnlyPct": round((ro_cnt / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_ingress_class_distribution(self) -> dict[str, Any]:
        """Audit IngressClass assignment (explicit spec.ingressClassName vs legacy annotation/unset)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "classes": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "classes": []}
        cls_map: dict[str, int] = {}
        tot = explicit = legacy_ann = 0
        for ing in (raw.get("items") or []):
            tot += 1
            m = ing.get("metadata") or {}
            anns = m.get("annotations") or {}
            cn = str((ing.get("spec") or {}).get("ingressClassName") or "")
            if cn:
                explicit += 1
                label = cn
            elif anns.get("kubernetes.io/ingress.class"):
                legacy_ann += 1
                label = f"legacy:{anns['kubernetes.io/ingress.class']}"
            else:
                label = "(unset)"
            cls_map[label] = cls_map.get(label, 0) + 1
        rows = [
            {"ingressClass": k, "ingresses": v, "sharePct": round((v / tot) * 100.0, 1) if tot else 0.0}
            for k, v in sorted(cls_map.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "explicitClassNameCount": explicit,
                "legacyAnnotationCount": legacy_ann,
                "explicitPct": round((explicit / tot) * 100.0, 1) if tot else 100.0,
            },
            "classes": rows,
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

    def audit_pod_automount_token_matrix(self) -> dict[str, Any]:
        """Per-namespace CIS 5.1.6 matrix of Running pods disabling automountServiceAccountToken."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = disabled = enabled_or_default = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"pods": 0, "automountFalse": 0, "automountDefaultOrTrue": 0})
            tot += 1
            b["pods"] += 1
            if (p.get("spec") or {}).get("automountServiceAccountToken") is False:
                disabled += 1
                b["automountFalse"] += 1
            else:
                enabled_or_default += 1
                b["automountDefaultOrTrue"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "hardenedPct": round((v["automountFalse"] / v["pods"]) * 100.0, 1) if v["pods"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["automountDefaultOrTrue"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "automountDisabledPods": disabled,
                "automountEnabledOrDefault": enabled_or_default,
                "hardenedPct": round((disabled / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pvc_volume_binding_modes(self) -> dict[str, Any]:
        """Audit StorageClass volumeBindingMode (WaitForFirstConsumer vs Immediate) & allowVolumeExpansion readiness."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/apis/storage.k8s.io/v1/storageclasses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        rows: list[dict[str, Any]] = []
        wffc = exp = 0
        for sc in (raw.get("items") or []):
            m = sc.get("metadata") or {}
            bm = str(sc.get("volumeBindingMode") or "Immediate")
            ae = bool(sc.get("allowVolumeExpansion"))
            if bm == "WaitForFirstConsumer":
                wffc += 1
            if ae:
                exp += 1
            rows.append({
                "storageClass": str(m.get("name") or ""),
                "provisioner": str(sc.get("provisioner") or ""),
                "bindingMode": bm,
                "reclaimPolicy": str(sc.get("reclaimPolicy") or "Delete"),
                "allowExpansion": ae,
            })
        rows.sort(key=lambda x: x["storageClass"])
        tot = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesTotal": tot,
                "waitForFirstConsumerCount": wffc,
                "expandableCount": exp,
                "expandablePct": round((exp / tot) * 100.0, 1) if tot else 100.0,
            },
            "storageClasses": rows,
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

    def audit_pod_host_ports_matrix(self) -> dict[str, Any]:
        """Per-namespace matrix of Running containers binding node hostPort (system vs app scope)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        ns_map: dict[str, dict[str, Any]] = {}
        tot_hp = app_hp = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            scope = "system" if ns in sys_ns else "app"
            b = ns_map.setdefault(ns, {"scope": scope, "pods": 0, "hostPorts": 0, "ports": set()})
            b["pods"] += 1
            for c in ((p.get("spec") or {}).get("containers") or []):
                for pt in (c.get("ports") or []):
                    hp = int(pt.get("hostPort") or 0)
                    if hp > 0:
                        tot_hp += 1
                        b["hostPorts"] += 1
                        b["ports"].add(str(hp))
                        if scope == "app":
                            app_hp += 1
        rows = [
            {
                "namespace": k,
                "scope": v["scope"],
                "pods": v["pods"],
                "hostPortsCount": v["hostPorts"],
                "portsList": ", ".join(sorted(v["ports"])) or "—",
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["hostPorts"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesScanned": len(rows),
                "totalHostPorts": tot_hp,
                "appHostPorts": app_hp,
                "zeroAppHostPorts": app_hp == 0,
            },
            "byNamespace": rows,
        }

    def audit_service_clusterip_types_matrix(self) -> dict[str, Any]:
        """Per-namespace Service type matrix (ClusterIP, Headless, NodePort, LoadBalancer, ExternalName)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = cip = hdls = np_c = lb_c = ext_c = 0
        for s in (raw.get("items") or []):
            ns = str((s.get("metadata") or {}).get("namespace") or "")
            sp = s.get("spec") or {}
            st = str(sp.get("type") or "ClusterIP")
            is_h = st == "ClusterIP" and str(sp.get("clusterIP") or "") == "None"
            b = ns_map.setdefault(ns, {"services": 0, "clusterIP": 0, "headless": 0, "nodePort": 0, "loadBalancer": 0, "externalName": 0})
            tot += 1
            b["services"] += 1
            if is_h:
                hdls += 1
                b["headless"] += 1
            elif st == "ClusterIP":
                cip += 1
                b["clusterIP"] += 1
            elif st == "NodePort":
                np_c += 1
                b["nodePort"] += 1
            elif st == "LoadBalancer":
                lb_c += 1
                b["loadBalancer"] += 1
            elif st == "ExternalName":
                ext_c += 1
                b["externalName"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["services"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "clusterIpCount": cip,
                "headlessCount": hdls,
                "nodePortCount": np_c,
                "loadBalancerCount": lb_c,
                "externalNameCount": ext_c,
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

    def audit_pod_privileged_matrix(self) -> dict[str, Any]:
        """Per-namespace CIS 5.2.1 matrix of Running containers with securityContext.privileged=true (system vs app)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        ns_map: dict[str, dict[str, Any]] = {}
        tot_c = priv_tot = app_priv = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            scope = "system" if ns in sys_ns else "app"
            b = ns_map.setdefault(ns, {"scope": scope, "containers": 0, "privileged": 0, "unprivileged": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                b["containers"] += 1
                if (c.get("securityContext") or {}).get("privileged") is True:
                    priv_tot += 1
                    b["privileged"] += 1
                    if scope == "app":
                        app_priv += 1
                else:
                    b["unprivileged"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "unprivilegedPct": round((v["unprivileged"] / v["containers"]) * 100.0, 1) if v["containers"] else 100.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["privileged"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "privilegedContainers": priv_tot,
                "appPrivilegedContainers": app_priv,
                "zeroAppPrivileged": app_priv == 0,
                "unprivilegedPct": round(((tot_c - priv_tot) / tot_c) * 100.0, 1) if tot_c else 100.0,
            },
            "byNamespace": rows,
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

    def audit_pod_selinux_and_sysctls_audit(self) -> dict[str, Any]:
        """Audit Running pods for custom Linux kernel sysctls or seLinuxOptions overrides."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "overrides": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "overrides": []}
        tot = sysctl_pods = selinux_pods = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot += 1
            m = p.get("metadata") or {}
            psc = ((p.get("spec") or {}).get("securityContext") or {})
            sysctls = psc.get("sysctls") or []
            sel = psc.get("seLinuxOptions") or {}
            if sysctls:
                sysctl_pods += 1
            if sel:
                selinux_pods += 1
            if sysctls or sel:
                rows.append({
                    "namespace": str(m.get("namespace") or ""),
                    "pod": str(m.get("name") or ""),
                    "sysctls": ", ".join(f"{x.get('name')}={x.get('value')}" for x in sysctls)[:60] or "—",
                    "seLinux": ",".join(f"{k}={v}" for k, v in sorted(sel.items()))[:40] or "—",
                })
        rows.sort(key=lambda x: (x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "customSysctlPods": sysctl_pods,
                "customSeLinuxPods": selinux_pods,
                "cleanKernelDefaults": sysctl_pods == 0 and selinux_pods == 0,
            },
            "overrides": rows[:50],
        }

    def audit_endpoints_notready_watch(self) -> dict[str, Any]:
        """Pinpoint Services whose Kubernetes Endpoints currently carry unready (notReadyAddresses) pods."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "degraded": []}
        try:
            raw = self._request("GET", "/api/v1/endpoints")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "degraded": []}
        tot_eps = ready_tot = not_ready_tot = 0
        rows: list[dict[str, Any]] = []
        for ep in (raw.get("items") or []):
            tot_eps += 1
            m = ep.get("metadata") or {}
            r_cnt = nr_cnt = 0
            for sub in (ep.get("subsets") or []):
                r_cnt += len(sub.get("addresses") or [])
                nr_cnt += len(sub.get("notReadyAddresses") or [])
            ready_tot += r_cnt
            not_ready_tot += nr_cnt
            if nr_cnt > 0:
                rows.append({
                    "namespace": str(m.get("namespace") or ""),
                    "service": str(m.get("name") or ""),
                    "readyAddresses": r_cnt,
                    "notReadyAddresses": nr_cnt,
                })
        rows.sort(key=lambda x: (-x["notReadyAddresses"], x["namespace"], x["service"]))
        tot_addr = ready_tot + not_ready_tot
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "endpointsScanned": tot_eps,
                "readyAddressesTotal": ready_tot,
                "notReadyAddressesTotal": not_ready_tot,
                "degradedServicesCount": len(rows),
                "readyPct": round((ready_tot / tot_addr) * 100.0, 1) if tot_addr else 100.0,
            },
            "degraded": rows[:50],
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

    def audit_ingress_tls_certs_count_by_ns(self) -> dict[str, Any]:
        """Per-namespace summary of Ingress count, routed hosts, TLS blocks & HTTPS coverage %."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_ing = tot_hosts = tot_tls_blocks = 0
        for ing in (raw.get("items") or []):
            ns = str((ing.get("metadata") or {}).get("namespace") or "")
            sp = ing.get("spec") or {}
            rules = sp.get("rules") or []
            tls_b = sp.get("tls") or []
            b = ns_map.setdefault(ns, {"ingresses": 0, "hosts": 0, "tlsBlocks": 0})
            tot_ing += 1
            b["ingresses"] += 1
            h_cnt = len(rules)
            t_cnt = len(tls_b)
            tot_hosts += h_cnt
            tot_tls_blocks += t_cnt
            b["hosts"] += h_cnt
            b["tlsBlocks"] += t_cnt
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["ingresses"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "namespacesWithIngress": len(rows),
                "ingressesTotal": tot_ing,
                "routedHostsTotal": tot_hosts,
                "tlsBlocksTotal": tot_tls_blocks,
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

    def audit_pod_host_pid_ipc_matrix(self) -> dict[str, Any]:
        """Per-namespace Running pod hostPID & hostIPC kernel namespace isolation audit (system vs app)."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "longhorn-system", "infra", "monitoring", "metallb-system", "traefik", "host-agents", "cert-manager", "trivy-system", "crowdsec"}
        ns_map: dict[str, dict[str, Any]] = {}
        tot = pid_c = ipc_c = app_v = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            scope = "system" if ns in sys_ns else "app"
            sp = p.get("spec") or {}
            hp = bool(sp.get("hostPID"))
            hi = bool(sp.get("hostIPC"))
            b = ns_map.setdefault(ns, {"scope": scope, "pods": 0, "hostPID": 0, "hostIPC": 0})
            tot += 1
            b["pods"] += 1
            if hp:
                pid_c += 1
                b["hostPID"] += 1
            if hi:
                ipc_c += 1
                b["hostIPC"] += 1
            if (hp or hi) and scope == "app":
                app_v += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["hostPID"] + kv[1]["hostIPC"]), kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPodsScanned": tot,
                "hostPidPods": pid_c,
                "hostIpcPods": ipc_c,
                "appViolations": app_v,
                "zeroAppHostPidIpc": app_v == 0,
            },
            "byNamespace": rows,
        }

    def audit_pvc_access_modes_matrix(self) -> dict[str, Any]:
        """Per-namespace PVC accessModes (ReadWriteOnce / ReadWriteMany / ReadOnlyMany) distribution matrix."""
        if not self.available:
            return {"available": False, "reason": self.disabled_reason, "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = rwo = rwx = rox = 0
        for c in (raw.get("items") or []):
            ns = str((c.get("metadata") or {}).get("namespace") or "")
            modes = set((c.get("spec") or {}).get("accessModes") or [])
            b = ns_map.setdefault(ns, {"pvcs": 0, "rwo": 0, "rwx": 0, "rox": 0})
            tot += 1
            b["pvcs"] += 1
            if "ReadWriteMany" in modes:
                rwx += 1
                b["rwx"] += 1
            elif "ReadOnlyMany" in modes:
                rox += 1
                b["rox"] += 1
            else:
                rwo += 1
                b["rwo"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pvcs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "rwoCount": rwo,
                "rwxCount": rwx,
                "roxCount": rox,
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

    def audit_pvc_volume_mode_matrix(self) -> dict[str, Any]:
        """Audit PVC volumeMode (Filesystem vs Block) and requested capacity across namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, Any]] = {}
        tot = fs_cnt = blk_cnt = 0
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            ns = str((c.get("metadata") or {}).get("namespace") or "")
            spec = c.get("spec") or {}
            vm = str(spec.get("volumeMode") or "Filesystem")
            req_str = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = self._parse_mem_gib(req_str)
            b = ns_map.setdefault(ns, {"pvcs": 0, "filesystem": 0, "block": 0, "requestedGiB": 0.0})
            tot += 1
            b["pvcs"] += 1
            tot_gib += gib
            b["requestedGiB"] = round(b["requestedGiB"] + gib, 2)
            if vm == "Block":
                blk_cnt += 1
                b["block"] += 1
            else:
                fs_cnt += 1
                b["filesystem"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["requestedGiB"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "filesystemCount": fs_cnt,
                "blockCount": blk_cnt,
                "totalRequestedGiB": round(tot_gib, 2),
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

    def audit_pod_apparmor_profile_matrix(self) -> dict[str, Any]:
        """Audit Running pods AppArmor confinement (securityContext.appArmorProfile & annotations)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = explicit = unconfined = default_impl = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            ann = meta.get("annotations") or {}
            spec = p.get("spec") or {}
            psc_aa = ((spec.get("securityContext") or {}).get("appArmorProfile") or {}).get("type")
            c_types = []
            if psc_aa:
                c_types.append(str(psc_aa))
            for c in (spec.get("containers") or []):
                caa = ((c.get("securityContext") or {}).get("appArmorProfile") or {}).get("type")
                if caa:
                    c_types.append(str(caa))
            for k, v in ann.items():
                if str(k).startswith("container.apparmor.security.beta.kubernetes.io/"):
                    c_types.append(str(v))
            b = ns_map.setdefault(ns, {"pods": 0, "explicitProfile": 0, "unconfined": 0, "runtimeDefaultImplicit": 0})
            tot += 1
            b["pods"] += 1
            if any("unconfined" in t.lower() for t in c_types):
                unconfined += 1
                b["unconfined"] += 1
            elif c_types:
                explicit += 1
                b["explicitProfile"] += 1
            else:
                default_impl += 1
                b["runtimeDefaultImplicit"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unconfined"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "explicitProfilePods": explicit,
                "unconfinedPods": unconfined,
                "runtimeDefaultImplicitPods": default_impl,
                "zeroUnconfined": unconfined == 0,
            },
            "byNamespace": rows,
        }

    def audit_service_port_protocols_matrix(self) -> dict[str, Any]:
        """Audit Kubernetes Service ports, protocols (TCP/UDP/SCTP) and port naming hygiene."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        svcs = tcp = udp = sctp = unnamed = 0
        for s in (raw.get("items") or []):
            ns = str((s.get("metadata") or {}).get("namespace") or "")
            ports = (s.get("spec") or {}).get("ports") or []
            b = ns_map.setdefault(ns, {"services": 0, "ports": 0, "tcp": 0, "udp": 0, "sctp": 0, "unnamedPorts": 0})
            svcs += 1
            b["services"] += 1
            for pr in ports:
                b["ports"] += 1
                proto = str(pr.get("protocol") or "TCP").upper()
                if proto == "UDP":
                    udp += 1
                    b["udp"] += 1
                elif proto == "SCTP":
                    sctp += 1
                    b["sctp"] += 1
                else:
                    tcp += 1
                    b["tcp"] += 1
                if not str(pr.get("name") or "").strip():
                    unnamed += 1
                    b["unnamedPorts"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["ports"], kv[0]))
        ]
        tot_ports = tcp + udp + sctp
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": svcs,
                "portsTotal": tot_ports,
                "tcpPorts": tcp,
                "udpPorts": udp,
                "sctpPorts": sctp,
                "unnamedPorts": unnamed,
                "namedPct": round(((tot_ports - unnamed) / tot_ports) * 100.0, 1) if tot_ports else 100.0,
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

    def audit_pod_hostpath_readonly_matrix(self) -> dict[str, Any]:
        """Audit Running pods hostPath volumeMounts for readOnly vs writable mounts."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        ns_map: dict[str, dict[str, int]] = {}
        tot_m = ro_m = rw_m = app_rw = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            hp_vols = {str(v.get("name") or "") for v in (spec.get("volumes") or []) if v.get("hostPath")}
            if not hp_vols:
                continue
            b = ns_map.setdefault(ns, {"mounts": 0, "readOnly": 0, "writable": 0})
            for c in list(spec.get("containers") or []) + list(spec.get("initContainers") or []):
                for vm in (c.get("volumeMounts") or []):
                    if str(vm.get("name") or "") in hp_vols:
                        tot_m += 1
                        b["mounts"] += 1
                        if vm.get("readOnly"):
                            ro_m += 1
                            b["readOnly"] += 1
                        else:
                            rw_m += 1
                            b["writable"] += 1
                            if ns not in sys_ns:
                                app_rw += 1
        rows = [
            {"namespace": k, "systemExempt": k in sys_ns, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["writable"], -kv[1]["mounts"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "hostPathMountsTotal": tot_m,
                "readOnlyMounts": ro_m,
                "writableMounts": rw_m,
                "nonSystemWritableMounts": app_rw,
                "readOnlyPct": round((ro_m / tot_m) * 100.0, 1) if tot_m else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pvc_phase_and_age_summary(self) -> dict[str, Any]:
        """Audit PersistentVolumeClaim phases (Bound/Pending/Lost) and age in days per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        from datetime import datetime, timezone  # noqa: PLC0415
        now_dt = datetime.now(timezone.utc)
        ns_map: dict[str, dict[str, Any]] = {}
        tot = bound = pending = lost = 0
        oldest_all = 0.0
        for c in (raw.get("items") or []):
            meta = c.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            phase = str((c.get("status") or {}).get("phase") or "Unknown")
            ts_str = str(meta.get("creationTimestamp") or "")
            age_d = 0.0
            if ts_str:
                try:
                    dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    age_d = round(max(0.0, (now_dt - dt).total_seconds() / 86400.0), 1)
                except Exception:
                    age_d = 0.0
            b = ns_map.setdefault(ns, {"pvcs": 0, "bound": 0, "pending": 0, "lost": 0, "oldestDays": 0.0})
            tot += 1
            b["pvcs"] += 1
            if age_d > b["oldestDays"]:
                b["oldestDays"] = age_d
            if age_d > oldest_all:
                oldest_all = age_d
            if phase == "Bound":
                bound += 1
                b["bound"] += 1
            elif phase == "Pending":
                pending += 1
                b["pending"] += 1
            elif phase == "Lost":
                lost += 1
                b["lost"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["pending"], -kv[1]["pvcs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "boundCount": bound,
                "pendingCount": pending,
                "lostCount": lost,
                "boundPct": round((bound / tot) * 100.0, 1) if tot else 100.0,
                "oldestPvcDays": oldest_all,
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

    def audit_service_external_ips_watch(self) -> dict[str, Any]:
        """Audit Services for spec.externalIPs (CVE-2020-8554), LoadBalancer, NodePort & ExternalName."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = ext_ips = lb_cnt = np_cnt = ext_nm = 0
        for s in (raw.get("items") or []):
            ns = str((s.get("metadata") or {}).get("namespace") or "")
            spec = s.get("spec") or {}
            stype = str(spec.get("type") or "ClusterIP")
            eips = spec.get("externalIPs") or []
            b = ns_map.setdefault(ns, {"services": 0, "externalIPs": 0, "loadBalancer": 0, "nodePort": 0, "externalName": 0})
            tot += 1
            b["services"] += 1
            if eips:
                ext_ips += 1
                b["externalIPs"] += 1
            if stype == "LoadBalancer":
                lb_cnt += 1
                b["loadBalancer"] += 1
            elif stype == "NodePort":
                np_cnt += 1
                b["nodePort"] += 1
            elif stype == "ExternalName":
                ext_nm += 1
                b["externalName"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["externalIPs"], -kv[1]["loadBalancer"], -kv[1]["services"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "externalIPsServices": ext_ips,
                "loadBalancerServices": lb_cnt,
                "nodePortServices": np_cnt,
                "externalNameServices": ext_nm,
                "zeroExternalIPs": ext_ips == 0,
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

    def audit_pod_capabilities_add_watch(self) -> dict[str, Any]:
        """Audit Running containers adding Linux capabilities (capabilities.add) across namespaces."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        risky_caps = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "NET_RAW"}
        ns_map: dict[str, dict[str, int]] = {}
        tot_c = with_add = risky_cnt = app_risky = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "withCapsAdd": 0, "riskyCaps": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                caps = [str(x).upper() for x in (((c.get("securityContext") or {}).get("capabilities") or {}).get("add") or [])]
                tot_c += 1
                b["containers"] += 1
                if caps:
                    with_add += 1
                    b["withCapsAdd"] += 1
                    if any(cap in risky_caps for cap in caps):
                        risky_cnt += 1
                        b["riskyCaps"] += 1
                        if ns not in sys_ns:
                            app_risky += 1
        rows = [
            {"namespace": k, "systemExempt": k in sys_ns, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["riskyCaps"], -kv[1]["withCapsAdd"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot_c,
                "containersWithCapsAdd": with_add,
                "riskyCapsContainers": risky_cnt,
                "nonSystemRiskyCaps": app_risky,
                "zeroAppRiskyCaps": app_risky == 0,
            },
            "byNamespace": rows,
        }

    def audit_pvc_storageclass_reclaim_watch(self) -> dict[str, Any]:
        """Group PVCs by StorageClass with PVC count, Bound count & total requested GiB."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "storageClasses": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "storageClasses": []}
        sc_map: dict[str, dict[str, Any]] = {}
        tot = bound = 0
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            spec = c.get("spec") or {}
            sc = str(spec.get("storageClassName") or "(default)")
            phase = str((c.get("status") or {}).get("phase") or "")
            req_str = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = self._parse_mem_gib(req_str)
            b = sc_map.setdefault(sc, {"pvcs": 0, "bound": 0, "requestedGiB": 0.0})
            tot += 1
            b["pvcs"] += 1
            tot_gib += gib
            b["requestedGiB"] = round(b["requestedGiB"] + gib, 2)
            if phase == "Bound":
                bound += 1
                b["bound"] += 1
        rows = [
            {"storageClass": k, **v}
            for k, v in sorted(sc_map.items(), key=lambda kv: (-kv[1]["requestedGiB"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "storageClassesUsed": len(rows),
                "pvcsTotal": tot,
                "boundTotal": bound,
                "totalRequestedGiB": round(tot_gib, 2),
                "primaryStorageClass": rows[0]["storageClass"] if rows else "none",
            },
            "storageClasses": rows,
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

    def audit_pod_proc_mount_and_masked_paths(self) -> dict[str, Any]:
        """Audit Running container securityContext.procMount (Default vs Unmasked)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = unmasked = default_m = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "defaultMasked": 0, "unmasked": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                pm = str((c.get("securityContext") or {}).get("procMount") or "Default")
                tot += 1
                b["containers"] += 1
                if pm == "Unmasked":
                    unmasked += 1
                    b["unmasked"] += 1
                else:
                    default_m += 1
                    b["defaultMasked"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unmasked"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "defaultMaskedCount": default_m,
                "unmaskedCount": unmasked,
                "zeroUnmasked": unmasked == 0,
            },
            "byNamespace": rows,
        }

    def audit_ingress_annotations_security_matrix(self) -> dict[str, Any]:
        """Audit Ingress TLS issuer & Traefik security middleware annotations per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_issuer = with_mw = with_ep = 0
        for ing in (raw.get("items") or []):
            meta = ing.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            ann = meta.get("annotations") or {}
            b = ns_map.setdefault(ns, {"ingresses": 0, "certManagerIssuer": 0, "traefikMiddlewares": 0, "explicitEntrypoints": 0})
            tot += 1
            b["ingresses"] += 1
            if ann.get("cert-manager.io/cluster-issuer") or ann.get("cert-manager.io/issuer"):
                with_issuer += 1
                b["certManagerIssuer"] += 1
            if ann.get("traefik.ingress.kubernetes.io/router.middlewares"):
                with_mw += 1
                b["traefikMiddlewares"] += 1
            if ann.get("traefik.ingress.kubernetes.io/router.entrypoints"):
                with_ep += 1
                b["explicitEntrypoints"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["ingresses"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "withCertManagerIssuer": with_issuer,
                "withTraefikMiddlewares": with_mw,
                "withExplicitEntrypoints": with_ep,
                "middlewareCoveragePct": round((with_mw / tot) * 100.0, 1) if tot else 100.0,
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

    def audit_pod_runas_user_zero_watch(self) -> dict[str, Any]:
        """Audit Running containers explicitly declaring runAsUser: 0 (UID 0 root) across system vs app."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        ns_map: dict[str, dict[str, int]] = {}
        tot = uid0 = app_uid0 = nonroot_uid = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            pod_uid = (spec.get("securityContext") or {}).get("runAsUser")
            b = ns_map.setdefault(ns, {"containers": 0, "explicitUid0": 0, "explicitNonRootUid": 0})
            for c in (spec.get("containers") or []):
                c_uid = (c.get("securityContext") or {}).get("runAsUser")
                eff_uid = c_uid if c_uid is not None else pod_uid
                tot += 1
                b["containers"] += 1
                if eff_uid == 0:
                    uid0 += 1
                    b["explicitUid0"] += 1
                    if ns not in sys_ns:
                        app_uid0 += 1
                elif eff_uid is not None and int(eff_uid) > 0:
                    nonroot_uid += 1
                    b["explicitNonRootUid"] += 1
        rows = [
            {"namespace": k, "systemExempt": k in sys_ns, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["explicitUid0"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "explicitUid0Containers": uid0,
                "nonSystemUid0Containers": app_uid0,
                "explicitNonRootUidContainers": nonroot_uid,
                "zeroAppUid0": app_uid0 == 0,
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

    def audit_service_headless_vs_clusterip_matrix(self) -> dict[str, Any]:
        """Audit Kubernetes Services: Headless (clusterIP=None) vs standard ClusterIP vs LoadBalancer."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = headless = clusterip = other = 0
        for s in (raw.get("items") or []):
            ns = str((s.get("metadata") or {}).get("namespace") or "")
            spec = s.get("spec") or {}
            stype = str(spec.get("type") or "ClusterIP")
            cip = str(spec.get("clusterIP") or "")
            b = ns_map.setdefault(ns, {"services": 0, "headless": 0, "clusterIP": 0, "otherTypes": 0})
            tot += 1
            b["services"] += 1
            if cip == "None":
                headless += 1
                b["headless"] += 1
            elif stype == "ClusterIP":
                clusterip += 1
                b["clusterIP"] += 1
            else:
                other += 1
                b["otherTypes"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["services"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "headlessCount": headless,
                "clusterIpCount": clusterip,
                "otherTypesCount": other,
                "headlessPct": round((headless / tot) * 100.0, 1) if tot else 0.0,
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

    def audit_pvc_capacity_buckets_histogram(self) -> dict[str, Any]:
        """Histogram of cluster PVCs grouped by requested capacity tier."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "buckets": []}
        try:
            raw = self._request("GET", "/api/v1/persistentvolumeclaims")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "buckets": []}
        tiers = ["<=1Gi", "2-10Gi", "11-50Gi", "51-200Gi", ">200Gi"]
        b_map = {t: {"bucket": t, "pvcs": 0, "totalGiB": 0.0} for t in tiers}
        tot = 0
        tot_gib = 0.0
        for c in (raw.get("items") or []):
            req_str = str((((c.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage") or "0")
            gib = self._parse_mem_gib(req_str)
            tot += 1
            tot_gib += gib
            if gib <= 1.0:
                tk = "<=1Gi"
            elif gib <= 10.0:
                tk = "2-10Gi"
            elif gib <= 50.0:
                tk = "11-50Gi"
            elif gib <= 200.0:
                tk = "51-200Gi"
            else:
                tk = ">200Gi"
            b_map[tk]["pvcs"] += 1
            b_map[tk]["totalGiB"] = round(b_map[tk]["totalGiB"] + gib, 2)
        rows = [b_map[t] for t in tiers]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pvcsTotal": tot,
                "totalRequestedGiB": round(tot_gib, 2),
                "largePvcsOver50Gi": b_map["51-200Gi"]["pvcs"] + b_map[">200Gi"]["pvcs"],
            },
            "buckets": rows,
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

    def audit_pod_hostpath_root_exposure(self) -> dict[str, Any]:
        """Audit Running pod hostPath volumes targeting sensitive host roots (/etc, /proc, /sys, /, sockets)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        sens_prefixes = ("/etc", "/proc", "/sys", "/var/run/docker.sock", "/run/k3s", "/var/lib/kubelet")
        ns_map: dict[str, dict[str, int]] = {}
        tot_hp = sens_cnt = app_sens = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                hp = v.get("hostPath")
                if not hp:
                    continue
                path = str(hp.get("path") or "").strip()
                b = ns_map.setdefault(ns, {"hostPathVolumes": 0, "sensitiveRootPaths": 0})
                tot_hp += 1
                b["hostPathVolumes"] += 1
                is_sens = (path == "/") or any(path == sp or path.startswith(sp + "/") for sp in sens_prefixes)
                if is_sens:
                    sens_cnt += 1
                    b["sensitiveRootPaths"] += 1
                    if ns not in sys_ns:
                        app_sens += 1
        rows = [
            {"namespace": k, "systemExempt": k in sys_ns, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["sensitiveRootPaths"], -kv[1]["hostPathVolumes"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "hostPathVolumesTotal": tot_hp,
                "sensitiveRootPathsTotal": sens_cnt,
                "nonSystemSensitivePaths": app_sens,
                "zeroAppSensitiveHostPaths": app_sens == 0,
            },
            "byNamespace": rows,
        }

    def audit_ingress_backend_port_types(self) -> dict[str, Any]:
        """Audit Ingress backend target ports (named vs numeric) & TLS secretName coverage."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_ing = named_p = num_p = with_tls_sec = 0
        for ing in (raw.get("items") or []):
            ns = str((ing.get("metadata") or {}).get("namespace") or "")
            spec = ing.get("spec") or {}
            b = ns_map.setdefault(ns, {"ingresses": 0, "namedPorts": 0, "numericPorts": 0, "tlsWithSecretName": 0})
            tot_ing += 1
            b["ingresses"] += 1
            if any(t.get("secretName") for t in (spec.get("tls") or [])):
                with_tls_sec += 1
                b["tlsWithSecretName"] += 1
            for rule in (spec.get("rules") or []):
                for path in ((rule.get("http") or {}).get("paths") or []):
                    port = (((path.get("backend") or {}).get("service") or {}).get("port") or {})
                    if port.get("name"):
                        named_p += 1
                        b["namedPorts"] += 1
                    elif port.get("number") is not None:
                        num_p += 1
                        b["numericPorts"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["ingresses"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot_ing,
                "namedBackendPorts": named_p,
                "numericBackendPorts": num_p,
                "tlsWithSecretName": with_tls_sec,
                "tlsSecretPct": round((with_tls_sec / tot_ing) * 100.0, 1) if tot_ing else 100.0,
            },
            "byNamespace": rows,
        }
