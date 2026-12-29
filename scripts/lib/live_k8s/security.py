#!/usr/bin/env python3
"""RBAC, ServiceAccount, ExternalSecrets, Trivy, compliance, and privilege audits."""

from __future__ import annotations
import datetime as dt
import re
from typing import Any
from live_k8s.common import CSS_FORBIDDEN_RE, EMAIL_SUBJECT_RE, LiveK8sError, MUTABLE_WORKLOAD_NAMESPACES, READABLE_NAMESPACES, _utc_now_iso, _valid_name


class SecurityMixin:
    """RBAC, ServiceAccount, ExternalSecrets, Trivy, compliance, and privilege audits."""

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

    def update_keycloak_partner_theme_css(self, css: str) -> dict[str, Any]:
        """Patch ConfigMap/keycloak-partner-theme (override.css) in infra for live login branding."""
        if not self.available:
            return {"synced": False, "reason": "live_k8s_unavailable"}
        text = str(css or "")
        if len(text) > 16384:
            raise LiveK8sError("Keycloak partner theme CSS exceeds 16 KiB limit", status_code=400)
        bad_css = CSS_FORBIDDEN_RE.search(text)
        if bad_css:
            raise LiveK8sError(f"Keycloak partner theme CSS contains forbidden construct: {bad_css.group(0)!r}", status_code=400)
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
        subject_email = (engineer_email or "").strip()
        if (
            not EMAIL_SUBJECT_RE.fullmatch(subject_email)
            or subject_email.lower().startswith("system:")
        ):
            raise LiveK8sError(
                f"Support-access RBAC subject must be a valid engineer email address, refused {subject_email!r}",
                status_code=400,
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
