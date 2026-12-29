#!/usr/bin/env python3
"""Workloads, logs, exec, CronJobs, scaling, rollouts, and managed resource CRUD."""

from __future__ import annotations
import base64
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
from live_k8s.common import LiveK8sError, MAX_EXEC_WS_FRAME_BYTES, MUTABLE_WORKLOAD_NAMESPACES, PINNED_IMAGE_RE, READABLE_NAMESPACES, SLEEPABLE_NAMESPACES, WS_SUBPROTOCOL_RE, _strict_int, _strict_timeout, _utc_now_iso, _valid_name, _ok_resp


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
        return _ok_resp({
            "summary": {
                "containersAffected": len(items),
                "totalRestarts": sum(x["restarts"] for x in items),
                "oomKilledCount": sum(1 for x in items if x["oomKilled"]),
                "crashLoopCount": sum(1 for x in items if x["crashLoop"]),
            },
            "items": items[:100],
        })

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

        return _ok_resp({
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
        })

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

        return _ok_resp({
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
        })
