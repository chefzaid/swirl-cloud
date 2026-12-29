#!/usr/bin/env python3
"""Read-only Kubernetes workload, CronJob, ConfigMap, and controller audits."""

from __future__ import annotations
import datetime as dt
import re
from typing import Any
from urllib.parse import quote
from live_k8s.common import LiveK8sError, READABLE_NAMESPACES, _valid_name, _iter_running_pods, _pct, _ok_resp


class WorkloadAuditsMixin:
    """Read-only Kubernetes workload, CronJob, ConfigMap, and controller audits."""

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
        score = _pct(hardened_w, total_w)
        return _ok_resp({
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
        })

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
        return _ok_resp({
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
        })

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
        return _ok_resp({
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
        })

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
        return _ok_resp({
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
        })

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
        return _ok_resp({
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
        })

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
        return _ok_resp({
            "summary": {
                "workloadsTotal": len(rows),
                "healthy": healthy,
                "progressing": progressing,
                "stalled": degraded,
                "scaledToZero": scaled_zero,
                "readyPct": round((healthy / max(1, len(rows) - scaled_zero)) * 100.0, 1) if rows else 100.0,
            },
            "workloads": rows[:150],
        })

    def audit_cronjob_schedules(self) -> dict[str, Any]:
        """Audit CronJobs for overlapping schedules, concurrencyPolicy, and missing history limits."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/cronjobs", reason='', summary={}, overlaps=[], cronJobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "cronJobsTotal": len(rows),
                "activeCount": sum(1 for r in rows if not r["suspend"]),
                "overlappingSchedules": len(overlaps),
                "allowConcurrencyActive": allow_conc,
            },
            "overlaps": overlaps,
            "cronJobs": rows,
        })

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
        return _ok_resp({
            "summary": {
                "registriesCount": len(rows),
                "totalContainers": tot_c,
                "sovereignContainers": sov_cnt,
                "externalContainers": ext_cnt,
                "sovereignSharePct": round(100.0 * sov_cnt / tot_c, 1) if tot_c else 0.0,
            },
            "registries": rows,
        })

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
        return _ok_resp({
            "summary": {
                "activePodsTotal": total_active,
                "unreadyPodsCount": len(unready),
                "readyPct": ready_pct,
            },
            "unreadyPods": unready[:80],
        })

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
        return _ok_resp({
            "summary": {
                "containersScanned": tot_c,
                "pinnedWithAlways": pinned_always,
                "mutableWithIfNotPresent": mutable_ifnot,
                "stalePodsOver30d": stale_30d,
                "findingsCount": len(findings),
            },
            "findings": findings[:80],
        })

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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": tot,
                "rollingUpdateCount": tot - recreate_cnt,
                "recreateCount": recreate_cnt,
                "zeroDowntimeCount": zero_downtime_cnt,
                "highRevisionLimitCount": high_rev_cnt,
            },
            "deployments": rows[:120],
        })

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
        return _ok_resp({
            "summary": {
                "cronjobsTotal": len(rows),
                "missingDeadlineCount": no_deadline,
                "slowOver300sCount": slow_cnt,
                "maxDurationSeconds": max((r["lastDurationSeconds"] for r in rows if r["lastDurationSeconds"] is not None), default=0.0),
            },
            "cronjobs": rows,
        })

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
        return _ok_resp({
            "summary": {
                "workloadsTotal": tot,
                "perfect100Count": sum(1 for r in rows if r["stabilityScore"] == 100),
                "volatileUnder80Count": sum(1 for r in rows if r["stabilityScore"] < 80),
                "avgStabilityScore": avg_sc,
            },
            "workloads": rows[:120],
        })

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
        return _ok_resp({
            "summary": {
                "initContainersTotal": len(rows),
                "nonZeroExits": failed_cnt,
                "avgDurationSeconds": round(sum(durs) / len(durs), 1) if durs else 0.0,
                "maxDurationSeconds": max(durs) if durs else 0.0,
            },
            "initContainers": rows[:80],
        })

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
        return _ok_resp({
            "summary": {
                "workloadsTotal": tot,
                "gitopsManaged": managed,
                "unmanagedCount": len(unmanaged),
                "gitopsCoveragePct": round(100.0 * managed / tot, 1) if tot else 100.0,
            },
            "unmanaged": unmanaged[:80],
        })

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
        return _ok_resp({
            "summary": {
                "uniqueImagesTotal": tot,
                "digestPinnedCount": counts["digest-pinned"],
                "semverUnpinnedCount": counts["semver"],
                "floatingRiskCount": counts["floating"],
                "immutablePct": round(100.0 * counts["digest-pinned"] / tot, 1) if tot else 100.0,
            },
            "images": rows[:100],
        })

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
        return _ok_resp({
            "summary": {
                "portsTotal": len(all_ports),
                "hostPortCount": len(host_ports),
                "zeroHostPortBypass": len(host_ports) == 0,
            },
            "hostPorts": host_ports[:40],
            "ports": all_ports[:120],
        })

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
        return _ok_resp({
            "summary": {
                "workloadsTotal": tot,
                "appLabeledPct": round(100.0 * labeled / tot, 1) if tot else 100.0,
                "partOfLabeledPct": round(100.0 * part_of / tot, 1) if tot else 100.0,
                "incompleteCount": len(missing),
            },
            "missingLabels": missing[:80],
        })

    def audit_cronjob_collisions(self) -> dict[str, Any]:
        """Audit cluster CronJobs for schedule collisions and concurrencyPolicy hygiene."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/cronjobs", summary={}, collisions=[], cronJobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "cronJobsTotal": len(rows),
                "activeCount": len(rows) - suspended,
                "suspendedCount": suspended,
                "collisionBuckets": len(collisions),
                "allowWithoutDeadlineCount": allow_no_deadline,
            },
            "collisions": collisions[:30],
            "cronJobs": rows[:80],
        })

    def audit_unbounded_containers(self) -> dict[str, Any]:
        """Audit running Pod containers for missing CPU/RAM requests or memory limits."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, findings=[])
        if _err is not None:
            return _err
        scanned = no_cpu_req = no_mem_req = no_mem_lim = fully_bounded = 0
        findings: list[dict[str, Any]] = []
        for ns, p in _iter_running_pods(raw):
            meta = p.get("metadata") or {}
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
        return _ok_resp({
            "summary": {
                "containersScanned": scanned,
                "fullyBoundedPct": _pct(fully_bounded, scanned),
                "missingCpuReqCount": no_cpu_req,
                "missingMemReqCount": no_mem_req,
                "missingMemLimCount": no_mem_lim,
            },
            "findings": findings[:60],
        })

    def audit_replicaset_debt(self) -> dict[str, Any]:
        """Audit historical zero-replica ReplicaSets contributing to etcd object bloat."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/replicasets", summary={}, owners=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "replicaSetsTotal": len(items),
                "activeReplicaSets": active_total,
                "staleZeroReplicaSets": stale_total,
                "bloatedOwnersOver8": bloated,
            },
            "owners": rows[:50],
        })

    def audit_job_hygiene(self) -> dict[str, Any]:
        """Audit batch/v1 Jobs for failed runs, active runs, and missing ttlSecondsAfterFinished."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/jobs", summary={}, jobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "jobsTotal": len(rows),
                "activeCount": active,
                "succeededCount": succeeded,
                "failedCount": failed,
                "missingTtlCount": no_ttl,
            },
            "jobs": rows[:60],
        })

    def audit_image_skew(self) -> dict[str, Any]:
        """Detect mixed container image versions running simultaneously inside the same workload."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, skewed=[])
        if _err is not None:
            return _err
        groups: dict[tuple[str, str, str], set[str]] = {}
        pods_checked = 0
        for ns, p in _iter_running_pods(raw):
            pods_checked += 1
            meta = p.get("metadata") or {}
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
        return _ok_resp({
            "summary": {
                "runningPodsScanned": pods_checked,
                "workloadContainersTracked": len(groups),
                "skewedContainersCount": len(skewed),
                "consistent": len(skewed) == 0,
            },
            "skewed": skewed[:50],
        })

    def audit_daemonsets_health(self) -> dict[str, Any]:
        """Audit cluster DaemonSets for 100% desired-vs-ready node coverage and misscheduled pods."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/daemonsets", summary={}, daemonSets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "daemonSetsTotal": len(rows),
                "degradedCount": degraded,
                "misscheduledTotal": misscheduled,
                "allHealthy": degraded == 0,
            },
            "daemonSets": rows[:60],
        })

    def audit_statefulsets_retention(self) -> dict[str, Any]:
        """Audit StatefulSets for PVC retention policies, update strategy, and replica readiness."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/statefulsets", summary={}, statefulSets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "statefulSetsTotal": len(rows),
                "unreadyCount": unready,
                "autoDeletePvcPolicyCount": delete_on_scale,
                "allReady": unready == 0,
            },
            "statefulSets": rows[:60],
        })

    def audit_terminating_pods(self) -> dict[str, Any]:
        """Detect Pods stuck in Terminating (deletionTimestamp set) or Pending/Unschedulable state."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, stuckPods=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "podsTotal": len(items),
                "terminatingCount": term_cnt,
                "pendingCount": pend_cnt,
                "clean": (term_cnt + pend_cnt) == 0,
            },
            "stuckPods": stuck[:50],
        })

    def audit_container_states(self) -> dict[str, Any]:
        """Audit live containerStatuses across all Pods (running, waiting reason, terminated, ready)."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, nonRunning=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "runningContainers": running,
                "waitingContainers": waiting,
                "terminatedContainers": terminated,
                "runningNotReadyCount": not_ready,
                "allHealthy": (waiting + terminated + not_ready) == 0,
            },
            "nonRunning": non_run[:50],
        })

    def audit_pull_errors(self) -> dict[str, Any]:
        """Scan cluster Warning events for image-pull, scheduling, mount, and probe failure forensics."""
        raw, _err = self._fetch_k8s_raw("/api/v1/events", summary={}, events=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "failureEventsCount": len(rows),
                "totalOccurrences": sum(by_reason.values()),
                "byReason": by_reason,
                "clean": len(rows) == 0,
            },
            "events": rows[:60],
        })

    def audit_deployments_health(self) -> dict[str, Any]:
        """Audit cluster Deployments for unavailable replicas, paused rollouts, and outdated generations."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", summary={}, deployments=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": len(rows),
                "degradedCount": degraded,
                "pausedCount": paused,
                "outdatedRolloutsCount": outdated,
                "allHealthy": degraded == 0,
            },
            "deployments": rows[:80],
        })

    def audit_pull_policy_summary(self) -> dict[str, Any]:
        """Classify running containers by imagePullPolicy (IfNotPresent / Always / Never) per namespace."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, byNamespace=[])
        if _err is not None:
            return _err
        tot = inp = alw = nev = 0
        ns_m: dict[str, dict[str, Any]] = {}
        for ns, p in _iter_running_pods(raw):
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
        return _ok_resp({
            "summary": {
                "containersScanned": tot,
                "ifNotPresentCount": inp,
                "alwaysCount": alw,
                "neverCount": nev,
                "cacheFriendlyPct": round(((inp + nev) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": by_ns,
        })

    def audit_cronjob_freshness(self) -> dict[str, Any]:
        """Audit active CronJobs for lastScheduleTime, lastSuccessfulTime, and never-succeeded jobs."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/cronjobs", summary={}, cronJobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "cronJobsTotal": len(rows),
                "activeCronJobs": active_cnt,
                "neverSucceededActiveCount": never_ok,
                "currentlyRunningJobs": running_now,
            },
            "cronJobs": rows[:60],
        })

    def audit_rollout_params(self) -> dict[str, Any]:
        """Audit Deployment RollingUpdate maxUnavailable and maxSurge settings for zero-downtime safety."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", summary={}, deployments=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": len(rows),
                "rollingUpdateCount": rolling,
                "recreateCount": recreate,
                "zeroMaxUnavailableCount": zero_unavail,
            },
            "deployments": rows[:80],
        })

    def audit_image_pull_times(self) -> dict[str, Any]:
        """Parse Kubernetes Pulled events for container image cache-hit ratio and slowest recent pull durations."""
        raw, _err = self._fetch_k8s_raw("/api/v1/events", summary={}, pulls=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "pullEventsTotal": tot,
                "cacheHitCount": cached_cnt,
                "freshPullCount": pulled_cnt,
                "cacheHitPct": _pct(cached_cnt, tot),
                "slowestPullSec": pulls[0]["durationSec"] if pulls else 0.0,
            },
            "pulls": pulls[:40],
        })

    def audit_container_images_inventory(self) -> dict[str, Any]:
        """Build deduplicated fleet container image SBOM inventory with pod counts, registry hosts, and digest-pinning flags."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, images=[])
        if _err is not None:
            return _err
        img_map: dict[str, dict[str, Any]] = {}
        for ns, p in _iter_running_pods(raw):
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
        return _ok_resp({
            "summary": {
                "uniqueImagesTotal": len(rows),
                "uniqueRegistriesCount": len(regs),
                "digestPinnedImages": dig_cnt,
                "totalRunningInstances": sum(r["instances"] for r in rows),
            },
            "images": rows[:80],
        })

    def audit_container_resources_gap(self) -> dict[str, Any]:
        """Audit per-namespace container CPU/Memory requests and limits completeness."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, byNamespace=[])
        if _err is not None:
            return _err
        tot = cr = cl = mr = ml = full4 = 0
        ns_map: dict[str, dict[str, int]] = {}
        for ns, p in _iter_running_pods(raw):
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
            {"namespace": k, **v, "all4Pct": _pct(v["all4"], v["containers"])}
            for k, v in sorted(ns_map.items(), key=lambda kv: (kv[1]["all4"] / max(1, kv[1]["containers"]), kv[0]))
        ]
        return _ok_resp({
            "summary": {
                "containersScanned": tot,
                "cpuReqPct": _pct(cr, tot),
                "cpuLimPct": _pct(cl, tot),
                "memReqPct": _pct(mr, tot),
                "memLimPct": _pct(ml, tot),
                "all4CompletePct": _pct(full4, tot),
            },
            "byNamespace": rows,
        })

    def audit_container_probes_detail(self) -> dict[str, Any]:
        """Classify container health probes by handler type (httpGet, tcpSocket, exec, grpc) and detect aggressive periodSeconds <= 5."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, probes=[])
        if _err is not None:
            return _err
        counts = {"httpGet": 0, "tcpSocket": 0, "exec": 0, "grpc": 0}
        aggressive = 0
        rows: list[dict[str, Any]] = []
        for ns, p in _iter_running_pods(raw):
            meta = p.get("metadata") or {}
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
        return _ok_resp({
            "summary": {
                "probesTotal": tot,
                "httpGetCount": counts["httpGet"],
                "tcpSocketCount": counts["tcpSocket"],
                "execForkProbesCount": counts["exec"],
                "grpcCount": counts["grpc"],
                "aggressivePeriodLe5sCount": aggressive,
            },
            "probes": rows[:60],
        })

    def audit_container_args_audit(self) -> dict[str, Any]:
        """Zero-secret audit of container command overrides and sh -c/bash -c shell-wrapper SIGTERM risks."""
        raw, _err = self._fetch_k8s_raw("/api/v1/pods", summary={}, shellWrappers=[])
        if _err is not None:
            return _err
        tot = custom_cmd = shell_wrap = 0
        rows: list[dict[str, Any]] = []
        for ns, p in _iter_running_pods(raw):
            meta = p.get("metadata") or {}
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
        return _ok_resp({
            "summary": {
                "containersScanned": tot,
                "customCommandCount": custom_cmd,
                "imageDefaultEntrypointCount": max(0, tot - custom_cmd),
                "shellWrapperCount": shell_wrap,
                "directExecPct": round(((tot - shell_wrap) / tot) * 100.0, 1) if tot else 100.0,
            },
            "shellWrappers": rows[:50],
        })

    def audit_deployment_replicas_audit(self) -> dict[str, Any]:
        """Classify cluster Deployments by replica tier (0 dormant, 1 single-replica, >=2 HA) and paused/unready flags."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", summary={}, deployments=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": tot,
                "dormantZeroCount": zero_r,
                "singleReplicaCount": one_r,
                "haMultiReplicaCount": ha_r,
                "pausedCount": paused_c,
                "unreadyCount": unready_c,
                "haPct": _pct(ha_r, tot, 0.0),
            },
            "deployments": rows[:80],
        })

    def audit_daemonset_tolerations(self) -> dict[str, Any]:
        """Audit DaemonSets for updateStrategy, hostNetwork/hostPID usage, and node-taint toleration breadth."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/daemonsets", summary={}, daemonsets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "daemonSetsTotal": tot,
                "rollingUpdateCount": rolling,
                "hostNetworkCount": host_net,
                "toleratesAllTaintsCount": tol_all,
            },
            "daemonsets": rows,
        })

    def audit_cronjob_history_limits(self) -> dict[str, Any]:
        """Audit CronJobs for successful/failed job history limits, concurrencyPolicy, startingDeadlineSeconds & suspend flags."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/cronjobs", summary={}, cronjobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "cronJobsTotal": tot,
                "activeCount": tot - susp,
                "suspendedCount": susp,
                "forbidConcurrencyCount": forbid,
                "allowConcurrencyCount": allow_c,
                "highHistoryLimitCount": high_hist,
            },
            "cronjobs": rows,
        })

    def audit_replicaset_active_summary(self) -> dict[str, Any]:
        """Per-namespace breakdown of active ReplicaSets vs retained zero-replica historical ReplicaSets."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/replicasets", summary={}, byNamespace=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "replicaSetsTotal": tot,
                "activeCount": active_c,
                "retainedZeroCount": stale_c,
                "historyRatioX": round(stale_c / max(1, active_c), 2),
            },
            "byNamespace": rows,
        })

    def audit_job_completions_audit(self) -> dict[str, Any]:
        """Audit Kubernetes Jobs for active/succeeded/failed status, ttlSecondsAfterFinished, and activeDeadlineSeconds."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/jobs", summary={}, jobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "jobsTotal": tot,
                "activeCount": act_c,
                "succeededCount": suc_c,
                "failedCount": fail_c,
                "withTtlCount": with_ttl,
                "withDeadlineCount": with_dl,
            },
            "jobs": rows[:60],
        })

    def audit_deployment_progress_deadlines(self) -> dict[str, Any]:
        """Audit Deployment revisionHistoryLimit, progressDeadlineSeconds & minReadySeconds rollout hygiene."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", summary={}, deployments=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": len(rows),
                "highHistoryOver5Count": high_hist,
                "withMinReadySecCount": with_min_ready,
            },
            "deployments": rows[:50],
        })

    def audit_cronjob_schedule_catalog(self) -> dict[str, Any]:
        """Complete live CronJob schedule catalog with concurrencyPolicy, suspend, active & lastSuccessfulTime."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/cronjobs", summary={}, cronJobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "cronJobsTotal": len(rows),
                "enabledCount": len(rows) - susp,
                "suspendedCount": susp,
                "activeRunningJobs": act_tot,
            },
            "cronJobs": rows,
        })

    def audit_statefulset_pod_readiness(self) -> dict[str, Any]:
        """Audit StatefulSet replica readiness, updateStrategy, podManagementPolicy & revision convergence."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/statefulsets", summary={}, statefulSets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "statefulSetsTotal": len(rows),
                "degradedCount": degraded,
                "revisionDriftCount": rev_drift,
                "allHealthy": degraded == 0 and rev_drift == 0,
            },
            "statefulSets": rows[:50],
        })

    def audit_daemonset_pod_readiness(self) -> dict[str, Any]:
        """Audit cluster DaemonSets for desired vs ready agents, misscheduled pods & updateStrategy."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/daemonsets", summary={}, daemonSets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "daemonSetsTotal": len(rows),
                "degradedCount": degraded,
                "misscheduledTotal": missched,
                "allHealthy": degraded == 0,
            },
            "daemonSets": rows[:40],
        })

    def audit_deployment_update_strategy_audit(self) -> dict[str, Any]:
        """Audit Deployment rollout strategy (RollingUpdate vs Recreate), maxSurge & maxUnavailable."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", summary={}, deployments=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": tot,
                "rollingUpdateCount": rolling,
                "recreateCount": recreate,
                "zeroDowntimeStrategyPct": _pct(rolling, tot),
            },
            "deployments": rows[:60],
        })

    def audit_job_ttl_and_completions(self) -> dict[str, Any]:
        """Audit Batch Jobs for ttlSecondsAfterFinished, backoffLimit & stale completed/failed Job buildup."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/jobs", summary={}, jobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "jobsTotal": tot,
                "activeJobs": active_c,
                "succeededJobs": succeeded_c,
                "failedJobs": failed_c,
                "ttlConfiguredPct": _pct(with_ttl, tot),
            },
            "jobs": rows[:60],
        })

    def audit_statefulset_update_strategy(self) -> dict[str, Any]:
        """Audit StatefulSet updateStrategy (RollingUpdate vs OnDelete), podManagementPolicy & VCT count."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/statefulsets", summary={}, statefulsets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "statefulsetsTotal": tot,
                "rollingUpdateCount": rolling,
                "onDeleteCount": ondelete,
                "parallelPolicyCount": parallel_cnt,
                "automatedRolloutPct": _pct(rolling, tot),
            },
            "statefulsets": rows[:50],
        })

    def audit_daemonset_update_strategy(self) -> dict[str, Any]:
        """Audit DaemonSet updateStrategy (RollingUpdate vs OnDelete), maxUnavailable & node readiness."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/daemonsets", summary={}, daemonsets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "daemonsetsTotal": tot,
                "rollingUpdateCount": rolling,
                "onDeleteCount": ondelete,
                "automatedRolloutPct": _pct(rolling, tot),
            },
            "daemonsets": rows[:50],
        })

    def audit_deployment_revision_history_audit(self) -> dict[str, Any]:
        """Audit Deployment revisionHistoryLimit to prevent unbounded old ReplicaSet buildup in etcd."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", summary={}, deployments=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": tot,
                "trimmedLe5Count": trimmed,
                "excessiveGt5Count": high_hist,
                "hygienePct": _pct(trimmed, tot),
            },
            "deployments": rows[:60],
        })

    def audit_deployment_max_surge_unavailable_audit(self) -> dict[str, Any]:
        """Audit Deployments RollingUpdate maxSurge & maxUnavailable zero-downtime settings."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", reason='kubernetes client unavailable', summary={}, byNamespace=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": tot,
                "zeroMaxUnavailableCount": zero_unavail,
                "rollingStandardCount": rolling_std,
                "recreateCount": recreate,
                "rollingPct": round(((tot - recreate) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        })

    def audit_daemonset_update_strategy_audit(self) -> dict[str, Any]:
        """Audit DaemonSets updateStrategy (RollingUpdate vs OnDelete) & readiness per namespace."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/daemonsets", reason='kubernetes client unavailable', summary={}, byNamespace=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "daemonSetsTotal": tot,
                "rollingUpdateCount": rolling,
                "onDeleteCount": ondel,
                "fullyReadyCount": ready_ok,
                "rollingPct": _pct(rolling, tot),
            },
            "byNamespace": rows,
        })

    def audit_cronjob_schedule_and_suspend_audit(self) -> dict[str, Any]:
        """Audit CronJobs active vs suspended status & concurrencyPolicy per namespace."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/cronjobs", reason='kubernetes client unavailable', summary={}, byNamespace=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "cronJobsTotal": tot,
                "activeCount": tot - susp,
                "suspendedCount": susp,
                "forbidConcurrencyCount": forbid,
                "allowConcurrencyCount": allow_c,
            },
            "byNamespace": rows,
        })

    def audit_deployment_paused_rollouts_watch(self) -> dict[str, Any]:
        """Watchdog detecting Deployments with spec.paused=true or stalled/unavailable rollouts."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", summary={}, deployments=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": tot,
                "pausedCount": paused,
                "stalledCount": stalled,
                "healthyCount": healthy,
                "healthyPct": _pct(healthy, tot),
            },
            "deployments": rows,
        })

    def audit_statefulset_ordered_vs_parallel_audit(self) -> dict[str, Any]:
        """Audit StatefulSets for podManagementPolicy (OrderedReady vs Parallel), updateStrategy & readiness."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/statefulsets", summary={}, statefulSets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "statefulSetsTotal": tot,
                "orderedReadyCount": ordered,
                "parallelCount": parallel,
                "fullyReadyCount": ready_all,
                "readyPct": _pct(ready_all, tot),
            },
            "statefulSets": rows,
        })

    def audit_cronjob_concurrency_policy_audit(self) -> dict[str, Any]:
        """Audit CronJobs for concurrencyPolicy (Forbid/Replace/Allow) and history limit hygiene."""
        raw, _err = self._fetch_k8s_raw("/apis/batch/v1/cronjobs", summary={}, cronJobs=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "cronJobsTotal": tot,
                "forbidCount": forbid,
                "replaceCount": replace,
                "allowCount": allow,
                "suspendedCount": suspended,
                "safeConcurrencyPct": round(((forbid + replace) / tot) * 100.0, 1) if tot else 100.0,
            },
            "cronJobs": rows,
        })

    def audit_daemonset_tolerations_coverage_audit(self) -> dict[str, Any]:
        """Audit all DaemonSets for tolerations, control-plane coverage & ready node counts."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/daemonsets", summary={}, daemonSets=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "daemonSetsTotal": tot,
                "fullyReadyCount": ready_all,
                "controlPlaneTolerating": tol_cp,
                "readyPct": _pct(ready_all, tot),
            },
            "daemonSets": rows,
        })

    def audit_deployment_min_ready_seconds_audit(self) -> dict[str, Any]:
        """Audit Deployments for minReadySeconds rollout soak-time and progressDeadlineSeconds."""
        raw, _err = self._fetch_k8s_raw("/apis/apps/v1/deployments", summary={}, byNamespace=[])
        if _err is not None:
            return _err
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
        return _ok_resp({
            "summary": {
                "deploymentsTotal": tot,
                "withMinReadySeconds": with_min_rdy,
                "customProgressDeadline": custom_dl,
                "soakCoveragePct": _pct(with_min_rdy, tot, 0.0),
            },
            "byNamespace": rows,
        })
