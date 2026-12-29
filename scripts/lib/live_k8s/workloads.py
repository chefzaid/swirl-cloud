#!/usr/bin/env python3
"""Workloads, logs, exec, CronJobs, scaling, rollouts, and managed resource CRUD."""

from __future__ import annotations
import base64
import datetime as dt
import hashlib
import json
import os
import re
import socket
import ssl
import struct
from typing import Any
from urllib.parse import quote, urlencode, urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import cloud_validation
from live_k8s.common import LiveK8sError, MAX_EXEC_WS_FRAME_BYTES, MUTABLE_WORKLOAD_NAMESPACES, PINNED_IMAGE_RE, READABLE_NAMESPACES, SLEEPABLE_NAMESPACES, WS_SUBPROTOCOL_RE, _strict_int, _strict_timeout, _utc_now_iso, _valid_name


class WorkloadsMixin:
    """Workloads, logs, exec, CronJobs, scaling, rollouts, and managed resource CRUD."""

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
        rev_int = _strict_int(target_revision, "target_revision")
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
        if not isinstance(previous, bool):
            raise LiveK8sError("previous must be a boolean", status_code=400)
        tail = max(1, min(_strict_int(200 if tail_lines is None else tail_lines, "tail_lines"), 1000))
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
        if not isinstance(previous, bool):
            raise LiveK8sError("previous must be a boolean", status_code=400)
        per_pod_tail = max(10, min(_strict_int(100 if tail_lines is None else tail_lines, "tail_lines"), 300))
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
        rep = _strict_int(replicas, "replicas")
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

    def apply_namespaced_resource(self, kind: str, namespace: str, manifest: dict[str, Any]) -> dict[str, Any]:
        ns = _valid_name(namespace, "namespace")
        if ns not in MUTABLE_WORKLOAD_NAMESPACES:
            raise LiveK8sError(
                f"Live apply is restricted to application namespaces ({sorted(MUTABLE_WORKLOAD_NAMESPACES)}), refused {ns!r}",
                status_code=403,
            )
        if not isinstance(manifest, dict):
            raise LiveK8sError("Applied manifest must be a JSON object", status_code=400)
        meta_in = manifest.get("metadata")
        if not isinstance(meta_in, dict):
            raise LiveK8sError("Applied manifest must include a metadata object", status_code=400)
        name = _valid_name(meta_in.get("name", ""), "resource name")
        kind_key = (kind or "").strip().lower()
        if kind_key == "cronjob":
            if "kind" in manifest and manifest["kind"] != "CronJob":
                raise LiveK8sError(f"Expected CronJob manifest kind, got {manifest['kind']!r}", status_code=400)
            spec_obj = manifest.get("spec")
            jt_obj = spec_obj.get("jobTemplate") if isinstance(spec_obj, dict) else None
            jt_spec = jt_obj.get("spec") if isinstance(jt_obj, dict) else None
            tpl_obj = jt_spec.get("template") if isinstance(jt_spec, dict) else None
            pod_spec = tpl_obj.get("spec") if isinstance(tpl_obj, dict) else None
            if not isinstance(pod_spec, dict):
                raise LiveK8sError("Applied CronJob must include spec.jobTemplate.spec.template.spec object", status_code=400)
            if pod_spec.get("hostUsers") is not False:
                raise LiveK8sError("Applied CronJob must enforce hostUsers: false (PSS restricted)", status_code=400)
            if pod_spec.get("hostNetwork") or pod_spec.get("hostPID") or pod_spec.get("hostIPC"):
                raise LiveK8sError("Applied CronJob must not enable hostNetwork, hostPID, or hostIPC", status_code=400)
            sec = pod_spec.get("securityContext")
            if not isinstance(sec, dict) or sec.get("runAsNonRoot") is not True:
                raise LiveK8sError("Applied CronJob must enforce runAsNonRoot: true", status_code=400)
            if sec.get("runAsUser") == 0 and not isinstance(sec.get("runAsUser"), bool):
                raise LiveK8sError("Applied CronJob must not set runAsUser: 0", status_code=400)
            vols = pod_spec.get("volumes")
            if vols is not None and not isinstance(vols, list):
                raise LiveK8sError("Applied CronJob volumes must be a list", status_code=400)
            for vol in list(vols or []):
                if isinstance(vol, dict) and vol.get("hostPath") is not None:
                    raise LiveK8sError("Applied CronJob must not mount hostPath volumes (PSS restricted)", status_code=400)
            raw_ctrs = pod_spec.get("containers")
            if raw_ctrs is not None and not isinstance(raw_ctrs, list):
                raise LiveK8sError("Applied CronJob containers must be a list", status_code=400)
            for ctr_list_name in ("initContainers", "ephemeralContainers"):
                val = pod_spec.get(ctr_list_name)
                if val is not None and not isinstance(val, list):
                    raise LiveK8sError(f"Applied CronJob {ctr_list_name} must be a list", status_code=400)
            for ctr in (
                list(raw_ctrs or [])
                + list(pod_spec.get("initContainers") or [])
                + list(pod_spec.get("ephemeralContainers") or [])
            ):
                if not isinstance(ctr, dict):
                    raise LiveK8sError("Applied CronJob container entry must be an object", status_code=400)
                csec = ctr.get("securityContext")
                if not isinstance(csec, dict) or bool(csec.get("privileged")) or csec.get("allowPrivilegeEscalation") is not False:
                    raise LiveK8sError(
                        "Applied CronJob containers must set allowPrivilegeEscalation: false and must not be privileged",
                        status_code=400,
                    )
                if csec.get("runAsUser") == 0 and not isinstance(csec.get("runAsUser"), bool):
                    raise LiveK8sError("Applied CronJob containers must not set runAsUser: 0", status_code=400)
                caps = csec.get("capabilities")
                if isinstance(caps, dict):
                    added = caps.get("add") or []
                    if not isinstance(added, list) or any(str(c).upper() != "NET_BIND_SERVICE" for c in added):
                        raise LiveK8sError(
                            "Applied CronJob containers may only add NET_BIND_SERVICE capability (PSS restricted)",
                            status_code=400,
                        )
            base = f"/apis/batch/v1/namespaces/{ns}/cronjobs"
        elif kind_key == "middleware":
            if "kind" in manifest and manifest["kind"] != "Middleware":
                raise LiveK8sError(f"Expected Middleware manifest kind, got {manifest['kind']!r}", status_code=400)
            if not isinstance(manifest.get("spec"), dict):
                raise LiveK8sError("Applied Middleware must include a spec object", status_code=400)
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
                spec_map = manifest.get("spec") if isinstance(manifest.get("spec"), dict) else {}
                urls_to_check: list[str] = []
                ep = str(spec_map.get("endpoint_url") or manifest.get("endpoint_url") or "").strip()
                if ep:
                    urls_to_check.append(ep)
                for found_url in re.findall(r"""(?:https?|tls)://[^\s'"`<>]+""", spec_text):
                    if found_url not in urls_to_check:
                        urls_to_check.append(found_url)
                for u in urls_to_check:
                    if any(ch.isspace() or ord(ch) < 32 for ch in u) or not u.startswith(("https://", "tls://")):
                        raise LiveK8sError("Log drain endpoint_url must be a clean https:// or tls:// URL", status_code=400)
                    parsed_ep = urlparse(u)
                    if parsed_ep.username is not None or parsed_ep.password is not None:
                        raise LiveK8sError("Log drain endpoint_url must not contain embedded credentials", status_code=400)
                    try:
                        cloud_validation.validate_public_host_no_ssrf(parsed_ep.hostname or "", label="Log drain endpoint_url")
                    except ValueError as exc:
                        raise LiveK8sError(str(exc), status_code=400) from exc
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
            existing = self._request("GET", f"{base}/{name}")
            existing_labels = (existing.get("metadata") or {}).get("labels") or {}
            if existing_labels.get("swirl-cloud.io/managed-by") != "cloud-control-plane":
                raise LiveK8sError(
                    f"Refusing to overwrite {kind_key}/{ns}/{name}: existing object is not managed by cloud-control-plane",
                    status_code=403,
                ) from exc
            if kind_key in ("alert-rule", "log-drain") and existing_labels.get("swirl-cloud.io/apply-kind") != kind_key:
                raise LiveK8sError(
                    f"Refusing to overwrite {kind_key}/{ns}/{name}: existing ConfigMap apply-kind mismatch",
                    status_code=403,
                ) from exc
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
        sh = _strict_int(start_hour, "start_hour")
        eh = _strict_int(end_hour, "end_hour")
        if not (0 <= sh <= 23) or not (1 <= eh <= 24) or sh >= eh:
            raise LiveK8sError("Require 0 <= start_hour < end_hour <= 24", status_code=400)
        replicas = _strict_int(wake_replicas, "wake_replicas")
        if replicas < 1 or replicas > 10:
            raise LiveK8sError("wake_replicas must be between 1 and 10", status_code=400)
        try:
            ZoneInfo(timezone_name)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise LiveK8sError(f"Invalid IANA timezone: {timezone_name!r}", status_code=400) from exc

        if not isinstance(weekdays, (list, tuple)):
            raise LiveK8sError("weekdays must be a list of integers in 0..6 (Mon=0..Sun=6)", status_code=400)
        days = sorted({_strict_int(d, "weekday") for d in weekdays})
        if not days or any(d < 0 or d > 6 for d in days):
            raise LiveK8sError("weekdays must contain values in 0..6 (Mon=0..Sun=6)", status_code=400)
        # Convert Python weekday (Mon=0..Sun=6) to standard cron day-of-week (Sun=0, Mon=1..Sat=6)
        cron_dows = ",".join(str((d + 1) % 7) for d in days)

        image = (runtime_image or os.environ.get("CONSOLE_RUNTIME_IMAGE") or "").strip()
        if not image:
            image = "docker.io/library/python:3.14.10-alpine@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67"
        if not PINNED_IMAGE_RE.fullmatch(image):
            raise LiveK8sError("Office-hours CronJob runtime image must be pinned by @sha256:<64-hex> digest", status_code=400)

        # Prefix fits well under Kubernetes 52-char CronJob name limit
        base_slug = f"swirl-oh-{dep}"[:45].rstrip("-")
        wake_name = f"{base_slug}-wake"
        sleep_name = f"{base_slug}-sleep"
        wake_cron = f"0 {sh} * * {cron_dows}"
        sleep_cron = f"0 {eh % 24} * * {cron_dows}"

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
        if not all(isinstance(c, str) for c in command):
            raise LiveK8sError("command entries must all be strings", status_code=400)
        if any("\x00" in c for c in command):
            raise LiveK8sError("command arguments must not contain NUL bytes", status_code=400)
        argv = [c for c in command if c != ""]
        if not argv or sum(len(a) for a in argv) > 512:
            raise LiveK8sError("command arguments must be non-empty and <= 512 total characters", status_code=400)
        cont = _valid_name(container, "container") if container else None
        exec_timeout = _strict_timeout(timeout, lo=3.0, hi=20.0)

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
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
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
        raw_sock = socket.create_connection((host, port), timeout=exec_timeout)
        try:
            sock: socket.socket = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=host) if (use_tls and self._ssl_ctx) else (
                ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if use_tls else raw_sock
            )
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise
        sock.settimeout(exec_timeout)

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
                if len(buf) > 32768:
                    raise LiveK8sError("Kubernetes exec handshake headers too large", status_code=502)
            sep_idx = buf.index(b"\r\n\r\n")
            hdr_text = bytes(buf[:sep_idx]).decode("utf-8", errors="replace")
            del buf[:sep_idx + 4]
            hdr_lines = hdr_text.splitlines()
            status_line = hdr_lines[0] if hdr_lines else ""
            if " 101 " not in status_line:
                body_hint = bytes(buf[:240]).decode("utf-8", errors="replace")
                raise LiveK8sError(f"Kubernetes exec rejected ({status_line}): {body_hint}", status_code=403 if " 403 " in status_line else 502)
            resp_hdrs: dict[str, str] = {}
            for line in hdr_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            if resp_hdrs.get("sec-websocket-accept") != expected_accept:
                raise LiveK8sError("Kubernetes exec handshake failed Sec-WebSocket-Accept verification", status_code=502)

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
                if plen > MAX_EXEC_WS_FRAME_BYTES:
                    raise LiveK8sError("Kubernetes exec WebSocket frame exceeds 1 MiB limit", status_code=502)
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
                    elif chan == 3 and sum(len(x) for x in status_chunks) < max_bytes:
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

    def open_websocket_subresource(
        self,
        path: str,
        *,
        subprotocols: tuple[str, ...] = ("plain.kubevirt.io",),
        timeout: float = 15.0,
    ) -> tuple[socket.socket, bytes, str]:
        """Open an authenticated RFC 6455 WebSocket stream to a KubeVirt tenant VMI console/vnc subresource."""
        if not isinstance(path, str) or not re.fullmatch(
            r"/apis/subresources\.kubevirt\.io/v1/namespaces/tenant-[a-z0-9](?:[-a-z0-9]*[a-z0-9])?/virtualmachineinstances/[a-z0-9](?:[-a-z0-9]*[a-z0-9])?/(?:console|vnc)",
            path,
        ):
            raise LiveK8sError(
                f"Refused WebSocket subresource path outside tenant KubeVirt console/vnc scope: {path!r}",
                status_code=403,
            )

        if self._ws_subresource_opener is not None:
            return self._ws_subresource_opener(path, tuple(subprotocols), float(timeout))

        if not self.api_base or not self._token:
            raise LiveK8sError("In-cluster Kubernetes API credentials are not mounted", status_code=503)

        parsed = urlparse(self.api_base)
        host = parsed.hostname or "kubernetes.default.svc"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        use_tls = parsed.scheme == "https"

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
            f"Authorization: Bearer {self._token}",
        ]
        if subprotocols:
            for sp in subprotocols:
                if not isinstance(sp, str) or not WS_SUBPROTOCOL_RE.fullmatch(sp):
                    raise LiveK8sError(f"Invalid WebSocket subprotocol: {sp!r}", status_code=400)
            req_lines.append(f"Sec-WebSocket-Protocol: {', '.join(subprotocols)}")
        req_lines.extend(["", ""])

        conn_timeout = _strict_timeout(timeout, lo=3.0, hi=30.0)
        try:
            raw_sock = socket.create_connection((host, port), timeout=conn_timeout)
        except OSError as exc:
            raise LiveK8sError(f"Kubernetes API WebSocket unreachable: {exc}", status_code=503) from exc

        try:
            sock: socket.socket = (
                self._ssl_ctx.wrap_socket(raw_sock, server_hostname=host)
                if (use_tls and self._ssl_ctx)
                else (ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if use_tls else raw_sock)
            )
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise
        sock.settimeout(conn_timeout)
        buf = bytearray()
        try:
            sock.sendall("\r\n".join(req_lines).encode("utf-8"))
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise LiveK8sError("KubeVirt console WebSocket handshake closed unexpectedly", status_code=502)
                buf.extend(chunk)
                if len(buf) > 32768:
                    raise LiveK8sError("KubeVirt console WebSocket handshake headers too large", status_code=502)
            sep_idx = buf.index(b"\r\n\r\n")
            hdr_text = bytes(buf[:sep_idx]).decode("utf-8", errors="replace")
            leftover = bytes(buf[sep_idx + 4:])
            lines = hdr_text.splitlines()
            status_line = lines[0] if lines else ""
            if " 101 " not in status_line:
                body_hint = leftover[:240].decode("utf-8", errors="replace")
                code = 403 if " 403 " in status_line else (404 if " 404 " in status_line else 502)
                raise LiveK8sError(
                    f"KubeVirt console WebSocket rejected ({status_line}): {body_hint}",
                    status_code=code,
                )
            resp_headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_headers[k.strip().lower()] = v.strip()
            if resp_headers.get("sec-websocket-accept") != expected_accept:
                raise LiveK8sError("KubeVirt console WebSocket handshake failed Sec-WebSocket-Accept verification", status_code=502)
            selected = resp_headers.get("sec-websocket-protocol", "")
            return sock, leftover, selected
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            raise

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

    def audit_image_tags(self) -> dict[str, Any]:
        """Classify running container image tags into digest-pinned, semver-tagged, commit/date-tagged, or mutable floating tags."""
        if not self.available:
            return {"available": False, "summary": {}, "images": []}
        imgs = self.list_running_images()
        if not imgs.get("available"):
            return {"available": False, "summary": {}, "images": []}
        rows = []
        counts = {"digest-pinned": 0, "semver": 0, "other-tag": 0, "floating": 0}
        semver_re = re.compile(r"^v?\d+\.\d+(?:\.\d+)*(?:[-_a-zA-Z][-._a-zA-Z0-9]*)?\Z")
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

    def audit_deployment_max_surge_unavailable_audit(self) -> dict[str, Any]:
        """Audit Deployments RollingUpdate maxSurge & maxUnavailable zero-downtime settings."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = zero_unavail = rolling_std = recreate = 0
        for d in (raw.get("items") or []):
            ns = str((d.get("metadata") or {}).get("namespace") or "")
            strat = (d.get("spec") or {}).get("strategy") or {}
            stype = str(strat.get("type") or "RollingUpdate")
            ru = strat.get("rollingUpdate") or {}
            mu = ru.get("maxUnavailable")
            b = ns_map.setdefault(ns, {"deployments": 0, "zeroMaxUnavailable": 0, "rollingDefault": 0, "recreate": 0})
            tot += 1
            b["deployments"] += 1
            if stype == "Recreate":
                recreate += 1
                b["recreate"] += 1
            elif str(mu) in ("0", "0%"):
                zero_unavail += 1
                b["zeroMaxUnavailable"] += 1
            else:
                rolling_std += 1
                b["rollingDefault"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["deployments"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": tot,
                "zeroMaxUnavailableCount": zero_unavail,
                "rollingStandardCount": rolling_std,
                "recreateCount": recreate,
                "rollingPct": round(((tot - recreate) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_daemonset_update_strategy_audit(self) -> dict[str, Any]:
        """Audit DaemonSets updateStrategy (RollingUpdate vs OnDelete) & readiness per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/daemonsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = rolling = ondel = ready_ok = 0
        for d in (raw.get("items") or []):
            ns = str((d.get("metadata") or {}).get("namespace") or "")
            st = str((((d.get("spec") or {}).get("updateStrategy") or {}).get("type")) or "RollingUpdate")
            status = d.get("status") or {}
            des = int(status.get("desiredNumberScheduled") or 0)
            rdy = int(status.get("numberReady") or 0)
            b = ns_map.setdefault(ns, {"daemonSets": 0, "rollingUpdate": 0, "onDelete": 0, "fullyReady": 0})
            tot += 1
            b["daemonSets"] += 1
            if st == "OnDelete":
                ondel += 1
                b["onDelete"] += 1
            else:
                rolling += 1
                b["rollingUpdate"] += 1
            if rdy >= des:
                ready_ok += 1
                b["fullyReady"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["daemonSets"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "daemonSetsTotal": tot,
                "rollingUpdateCount": rolling,
                "onDeleteCount": ondel,
                "fullyReadyCount": ready_ok,
                "rollingPct": round((rolling / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_cronjob_schedule_and_suspend_audit(self) -> dict[str, Any]:
        """Audit CronJobs active vs suspended status & concurrencyPolicy per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/cronjobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = susp = forbid = allow_c = 0
        for cj in (raw.get("items") or []):
            ns = str((cj.get("metadata") or {}).get("namespace") or "")
            spec = cj.get("spec") or {}
            is_s = bool(spec.get("suspend"))
            cp = str(spec.get("concurrencyPolicy") or "Allow")
            b = ns_map.setdefault(ns, {"cronJobs": 0, "active": 0, "suspended": 0, "forbidConcurrency": 0})
            tot += 1
            b["cronJobs"] += 1
            if is_s:
                susp += 1
                b["suspended"] += 1
            else:
                b["active"] += 1
            if cp == "Forbid":
                forbid += 1
                b["forbidConcurrency"] += 1
            elif cp == "Allow":
                allow_c += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["cronJobs"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cronJobsTotal": tot,
                "activeCount": tot - susp,
                "suspendedCount": susp,
                "forbidConcurrencyCount": forbid,
                "allowConcurrencyCount": allow_c,
            },
            "byNamespace": rows,
        }

    def audit_deployment_paused_rollouts_watch(self) -> dict[str, Any]:
        """Watchdog detecting Deployments with spec.paused=true or stalled/unavailable rollouts."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "deployments": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "deployments": []}
        tot = paused = stalled = healthy = 0
        rows: list[dict[str, Any]] = []
        for d in (raw.get("items") or []):
            tot += 1
            meta = d.get("metadata") or {}
            spec = d.get("spec") or {}
            st = d.get("status") or {}
            is_paused = bool(spec.get("paused"))
            desired = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
            ready = int(st.get("readyReplicas") or 0)
            gen = int(meta.get("generation") or 0)
            obs = int(st.get("observedGeneration") or 0)
            is_stalled = (desired > 0 and ready < desired) or (gen > 0 and obs < gen)
            if is_paused:
                paused += 1
            if is_stalled:
                stalled += 1
            if not is_paused and not is_stalled:
                healthy += 1
            else:
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "deployment": str(meta.get("name") or ""),
                    "paused": is_paused,
                    "desired": desired,
                    "ready": ready,
                    "generationLag": max(gen - obs, 0),
                })
        rows.sort(key=lambda x: (not x["paused"], x["namespace"], x["deployment"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": tot,
                "pausedCount": paused,
                "stalledCount": stalled,
                "healthyCount": healthy,
                "healthyPct": round((healthy / tot) * 100.0, 1) if tot else 100.0,
            },
            "deployments": rows,
        }

    def audit_statefulset_ordered_vs_parallel_audit(self) -> dict[str, Any]:
        """Audit StatefulSets for podManagementPolicy (OrderedReady vs Parallel), updateStrategy & readiness."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "statefulSets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/statefulsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "statefulSets": []}
        tot = ordered = parallel = ready_all = 0
        rows: list[dict[str, Any]] = []
        for s in (raw.get("items") or []):
            tot += 1
            meta = s.get("metadata") or {}
            spec = s.get("spec") or {}
            st = s.get("status") or {}
            pmp = str(spec.get("podManagementPolicy") or "OrderedReady")
            ust = str((spec.get("updateStrategy") or {}).get("type") or "RollingUpdate")
            des = int(spec.get("replicas") if spec.get("replicas") is not None else 1)
            rdy = int(st.get("readyReplicas") or 0)
            if pmp == "Parallel":
                parallel += 1
            else:
                ordered += 1
            if rdy >= des:
                ready_all += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "statefulSet": str(meta.get("name") or ""),
                "podManagementPolicy": pmp,
                "updateStrategy": ust,
                "readyReplicas": rdy,
                "desiredReplicas": des,
            })
        rows.sort(key=lambda x: (x["readyReplicas"] >= x["desiredReplicas"], x["namespace"], x["statefulSet"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "statefulSetsTotal": tot,
                "orderedReadyCount": ordered,
                "parallelCount": parallel,
                "fullyReadyCount": ready_all,
                "readyPct": round((ready_all / tot) * 100.0, 1) if tot else 100.0,
            },
            "statefulSets": rows,
        }

    def audit_cronjob_concurrency_policy_audit(self) -> dict[str, Any]:
        """Audit CronJobs for concurrencyPolicy (Forbid/Replace/Allow) and history limit hygiene."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "cronJobs": []}
        try:
            raw = self._request("GET", "/apis/batch/v1/cronjobs")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "cronJobs": []}
        tot = forbid = replace = allow = suspended = 0
        rows: list[dict[str, Any]] = []
        for cj in (raw.get("items") or []):
            tot += 1
            meta = cj.get("metadata") or {}
            spec = cj.get("spec") or {}
            pol = str(spec.get("concurrencyPolicy") or "Allow")
            susp = bool(spec.get("suspend"))
            if susp:
                suspended += 1
            if pol == "Forbid":
                forbid += 1
            elif pol == "Replace":
                replace += 1
            else:
                allow += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "cronJob": str(meta.get("name") or ""),
                "concurrencyPolicy": pol,
                "schedule": str(spec.get("schedule") or ""),
                "suspend": susp,
                "successHistoryLimit": int(spec.get("successfulJobsHistoryLimit") if spec.get("successfulJobsHistoryLimit") is not None else 3),
                "failedHistoryLimit": int(spec.get("failedJobsHistoryLimit") if spec.get("failedJobsHistoryLimit") is not None else 1),
            })
        rows.sort(key=lambda x: (x["concurrencyPolicy"] != "Allow", x["namespace"], x["cronJob"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cronJobsTotal": tot,
                "forbidCount": forbid,
                "replaceCount": replace,
                "allowCount": allow,
                "suspendedCount": suspended,
                "safeConcurrencyPct": round(((forbid + replace) / tot) * 100.0, 1) if tot else 100.0,
            },
            "cronJobs": rows,
        }

    def audit_daemonset_tolerations_coverage_audit(self) -> dict[str, Any]:
        """Audit all DaemonSets for tolerations, control-plane coverage & ready node counts."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "daemonSets": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/daemonsets")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "daemonSets": []}
        tot = ready_all = tol_cp = 0
        rows: list[dict[str, Any]] = []
        for ds in (raw.get("items") or []):
            tot += 1
            meta = ds.get("metadata") or {}
            tols = ((((ds.get("spec") or {}).get("template") or {}).get("spec") or {}).get("tolerations")) or []
            st = ds.get("status") or {}
            des = int(st.get("desiredNumberScheduled") or 0)
            rdy = int(st.get("numberReady") or 0)
            has_cp = any(
                (t.get("operator") == "Exists" and not t.get("key"))
                or "control-plane" in str(t.get("key") or "")
                or "master" in str(t.get("key") or "")
                for t in tols
            )
            if has_cp:
                tol_cp += 1
            if rdy >= des:
                ready_all += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "daemonSet": str(meta.get("name") or ""),
                "desired": des,
                "ready": rdy,
                "tolerationsCount": len(tols),
                "toleratesControlPlane": has_cp,
            })
        rows.sort(key=lambda x: (x["ready"] >= x["desired"], x["namespace"], x["daemonSet"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "daemonSetsTotal": tot,
                "fullyReadyCount": ready_all,
                "controlPlaneTolerating": tol_cp,
                "readyPct": round((ready_all / tot) * 100.0, 1) if tot else 100.0,
            },
            "daemonSets": rows,
        }

    def audit_deployment_min_ready_seconds_audit(self) -> dict[str, Any]:
        """Audit Deployments for minReadySeconds rollout soak-time and progressDeadlineSeconds."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/apps/v1/deployments")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_min_rdy = custom_dl = 0
        for d in (raw.get("items") or []):
            ns = str((d.get("metadata") or {}).get("namespace") or "")
            spec = d.get("spec") or {}
            mrs = int(spec.get("minReadySeconds") or 0)
            pdl = int(spec.get("progressDeadlineSeconds") if spec.get("progressDeadlineSeconds") is not None else 600)
            b = ns_map.setdefault(ns, {"deployments": 0, "withMinReady": 0, "customDeadline": 0})
            tot += 1
            b["deployments"] += 1
            if mrs > 0:
                with_min_rdy += 1
                b["withMinReady"] += 1
            if pdl != 600:
                custom_dl += 1
                b["customDeadline"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["withMinReady"], -kv[1]["deployments"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "deploymentsTotal": tot,
                "withMinReadySeconds": with_min_rdy,
                "customProgressDeadline": custom_dl,
                "soakCoveragePct": round((with_min_rdy / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }
