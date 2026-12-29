#!/usr/bin/env python3
"""Cluster summary, quotas, ConfigMaps, GitOps/Argo CD, observability, and FinOps operations."""

from __future__ import annotations
import datetime as dt
import re
from typing import Any
from urllib.parse import quote
from live_k8s.common import LiveK8sError, MUTABLE_WORKLOAD_NAMESPACES, READABLE_NAMESPACES, _utc_now_iso, _valid_name, contains_secret_value


class PlatformMixin:
    """Cluster summary, quotas, ConfigMaps, GitOps/Argo CD, observability, and FinOps operations."""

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
            if secret_key_re.search(ks) or contains_secret_value(vs) or vs.startswith(("hvs.", "hvb.", "glpat-", "glrt-", "cfut_")):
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
        if not isinstance(trigger_sync, bool):
            raise LiveK8sError("trigger_sync must be a boolean", status_code=400)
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
