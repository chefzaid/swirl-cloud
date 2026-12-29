#!/usr/bin/env python3
"""Pod security context, capabilities, seccomp, non-root, and host-isolation audits."""

from __future__ import annotations
from typing import Any
from live_k8s.common import _utc_now_iso


class PodSecurityAuditsMixin:
    """Pod security context, capabilities, seccomp, non-root, and host-isolation audits."""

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

    def audit_pod_runas_group_and_fsgroup_audit(self) -> dict[str, Any]:
        """Audit Running containers explicit runAsGroup (non-root GID vs GID 0 vs unspecified)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = nonroot_gid = gid0 = unspec = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            pod_gid = (spec.get("securityContext") or {}).get("runAsGroup")
            b = ns_map.setdefault(ns, {"containers": 0, "nonRootGid": 0, "gid0": 0, "unspecified": 0})
            for c in (spec.get("containers") or []):
                c_gid = (c.get("securityContext") or {}).get("runAsGroup")
                eff = c_gid if c_gid is not None else pod_gid
                tot += 1
                b["containers"] += 1
                if eff is None:
                    unspec += 1
                    b["unspecified"] += 1
                elif int(eff) == 0:
                    gid0 += 1
                    b["gid0"] += 1
                else:
                    nonroot_gid += 1
                    b["nonRootGid"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["nonRootGid"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "explicitNonRootGidCount": nonroot_gid,
                "explicitGid0Count": gid0,
                "unspecifiedGidCount": unspec,
                "explicitNonRootGidPct": round((nonroot_gid / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_projected_volume_sources(self) -> dict[str, Any]:
        """Audit Running pod projected volumes (bound SA token, configMap, secret, downwardAPI)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_pv = sa_tok = cm_src = sec_src = dw_src = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                proj = v.get("projected")
                if not proj:
                    continue
                b = ns_map.setdefault(ns, {"projectedVolumes": 0, "saTokenSources": 0, "configMapSources": 0, "secretSources": 0, "downwardApiSources": 0})
                tot_pv += 1
                b["projectedVolumes"] += 1
                for src in (proj.get("sources") or []):
                    if src.get("serviceAccountToken"):
                        sa_tok += 1
                        b["saTokenSources"] += 1
                    if src.get("configMap"):
                        cm_src += 1
                        b["configMapSources"] += 1
                    if src.get("secret"):
                        sec_src += 1
                        b["secretSources"] += 1
                    if src.get("downwardAPI"):
                        dw_src += 1
                        b["downwardApiSources"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["projectedVolumes"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "projectedVolumesTotal": tot_pv,
                "boundSaTokenSources": sa_tok,
                "configMapSources": cm_src,
                "secretSources": sec_src,
                "downwardApiSources": dw_src,
            },
            "byNamespace": rows,
        }

    def audit_pod_volume_types_security_audit(self) -> dict[str, Any]:
        """Audit Running pod volume source types (projected, emptyDir, pvc, secret, configMap, hostPath)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "types": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "types": []}
        t_map: dict[str, int] = {}
        tot = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            for v in ((p.get("spec") or {}).get("volumes") or []):
                vtype = next((k for k in v.keys() if k != "name"), "other")
                tot += 1
                t_map[vtype] = t_map.get(vtype, 0) + 1
        rows = [
            {"volumeType": k, "count": cnt, "sharePct": round((cnt / tot) * 100.0, 1) if tot else 0.0}
            for k, cnt in sorted(t_map.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "volumesTotal": tot,
                "distinctTypes": len(rows),
                "hostPathCount": t_map.get("hostPath", 0),
                "projectedCount": t_map.get("projected", 0),
            },
            "types": rows,
        }

    def audit_pod_host_ipc_pid_net_summary(self) -> dict[str, Any]:
        """Unified kernel namespace isolation scorecard (hostNetwork, hostPID, hostIPC, hostUsers=false)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        ns_map: dict[str, dict[str, int]] = {}
        tot = any_host = app_host = userns = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            hn = bool(spec.get("hostNetwork"))
            hp = bool(spec.get("hostPID"))
            hi = bool(spec.get("hostIPC"))
            hu_f = spec.get("hostUsers") is False
            b = ns_map.setdefault(ns, {"pods": 0, "anyHostNs": 0, "userNsIsolated": 0, "fullyIsolated": 0})
            tot += 1
            b["pods"] += 1
            if hu_f:
                userns += 1
                b["userNsIsolated"] += 1
            if hn or hp or hi:
                any_host += 1
                b["anyHostNs"] += 1
                if ns not in sys_ns:
                    app_host += 1
            else:
                b["fullyIsolated"] += 1
        rows = [
            {"namespace": k, "systemExempt": k in sys_ns, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["anyHostNs"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "anyHostNsPods": any_host,
                "nonSystemHostNsPods": app_host,
                "userNsIsolatedPods": userns,
                "zeroAppHostNs": app_host == 0,
            },
            "byNamespace": rows,
        }

    def audit_pod_readonly_configmap_mounts(self) -> dict[str, Any]:
        """Audit Running pod configMap volumeMounts for explicit readOnly: true."""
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
            cm_vols = {str(v.get("name") or "") for v in (spec.get("volumes") or []) if v.get("configMap")}
            if not cm_vols:
                continue
            b = ns_map.setdefault(ns, {"cmMounts": 0, "readOnly": 0, "writableFlag": 0})
            for c in list(spec.get("containers") or []) + list(spec.get("initContainers") or []):
                for vm in (c.get("volumeMounts") or []):
                    if str(vm.get("name") or "") in cm_vols:
                        tot_m += 1
                        b["cmMounts"] += 1
                        if vm.get("readOnly"):
                            ro_m += 1
                            b["readOnly"] += 1
                        else:
                            rw_m += 1
                            b["writableFlag"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["cmMounts"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "cmMountsTotal": tot_m,
                "readOnlyMounts": ro_m,
                "writableFlagMounts": rw_m,
                "readOnlyPct": round((ro_m / tot_m) * 100.0, 1) if tot_m else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_host_pid_ipc_net_exemptions(self) -> dict[str, Any]:
        """List every Running pod sharing any host namespace (hostNetwork/hostPID/hostIPC)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        tot = app_viol = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            nm = str(meta.get("name") or "")
            spec = p.get("spec") or {}
            hn, hp, hi = bool(spec.get("hostNetwork")), bool(spec.get("hostPID")), bool(spec.get("hostIPC"))
            tot += 1
            if hn or hp or hi:
                is_sys = ns in sys_ns
                if not is_sys:
                    app_viol += 1
                flags = [f for f, v in (("hostNetwork", hn), ("hostPID", hp), ("hostIPC", hi)) if v]
                rows.append({
                    "namespace": ns,
                    "pod": nm,
                    "flags": ",".join(flags),
                    "systemExempt": is_sys,
                })
        rows.sort(key=lambda r: (r["systemExempt"], r["namespace"], r["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "hostNamespacePods": len(rows),
                "nonSystemViolations": app_viol,
                "zeroAppViolations": app_viol == 0,
            },
            "pods": rows,
        }

    def audit_pod_sysctls_allowlist_audit(self) -> dict[str, Any]:
        """Audit Running pods declaring securityContext.sysctls (safe allowlist vs unsafe)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        safe_set = {
            "kernel.shm_rmid_forced",
            "net.ipv4.ip_local_port_range",
            "net.ipv4.ip_unprivileged_port_start",
            "net.ipv4.tcp_syncookies",
            "net.ipv4.ping_group_range",
            "net.ipv4.ip_local_reserved_ports",
            "net.ipv4.tcp_keepalive_time",
            "net.ipv4.tcp_fin_timeout",
            "net.ipv4.tcp_keepalive_intvl",
            "net.ipv4.tcp_keepalive_probes",
        }
        tot = with_sys = unsafe_cnt = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            sysctls = ((p.get("spec") or {}).get("securityContext") or {}).get("sysctls") or []
            tot += 1
            if sysctls:
                with_sys += 1
                names = [str(s.get("name") or "") for s in sysctls]
                unsafe = [n for n in names if n not in safe_set]
                if unsafe:
                    unsafe_cnt += 1
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "pod": str(meta.get("name") or ""),
                    "sysctls": ",".join(names),
                    "unsafe": bool(unsafe),
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "podsWithSysctls": with_sys,
                "unsafeSysctlPods": unsafe_cnt,
                "zeroUnsafeSysctls": unsafe_cnt == 0,
            },
            "pods": rows,
        }

    def audit_pod_seccomp_unconfined_list(self) -> dict[str, Any]:
        """List every Running pod lacking explicit RuntimeDefault/Localhost seccompProfile."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "pods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pods": []}
        sys_ns = {"kube-system", "host-agents", "longhorn-system", "metallb-system", "kube-public", "kube-node-lease"}
        tot = app_gaps = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            spec = p.get("spec") or {}
            pod_st = str((((spec.get("securityContext") or {}).get("seccompProfile") or {}).get("type")) or "")
            good_pod = pod_st in ("RuntimeDefault", "Localhost")
            ctrs = spec.get("containers") or []
            good_all_c = bool(ctrs) and all(
                str((((c.get("securityContext") or {}).get("seccompProfile") or {}).get("type")) or "") in ("RuntimeDefault", "Localhost")
                for c in ctrs
            )
            tot += 1
            if not (good_pod or good_all_c):
                is_sys = ns in sys_ns
                if not is_sys:
                    app_gaps += 1
                rows.append({
                    "namespace": ns,
                    "pod": str(meta.get("name") or ""),
                    "podSeccomp": pod_st or "(unset)",
                    "systemExempt": is_sys,
                })
        rows.sort(key=lambda r: (r["systemExempt"], r["namespace"], r["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "seccompGapPods": len(rows),
                "nonSystemSeccompGaps": app_gaps,
                "enforcedPct": round(((tot - len(rows)) / tot) * 100.0, 1) if tot else 100.0,
            },
            "pods": rows,
        }

    def audit_pod_nonroot_effective_matrix(self) -> dict[str, Any]:
        """Resolve effective runAsNonRoot (pod-level + container-level override) per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = eff_true = eff_false = unset = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            spec = p.get("spec") or {}
            pod_nr = (spec.get("securityContext") or {}).get("runAsNonRoot")
            b = ns_map.setdefault(ns, {"containers": 0, "effectiveTrue": 0, "effectiveFalse": 0, "unset": 0})
            for c in (spec.get("containers") or []):
                c_nr = (c.get("securityContext") or {}).get("runAsNonRoot")
                eff = c_nr if c_nr is not None else pod_nr
                tot += 1
                b["containers"] += 1
                if eff is True:
                    eff_true += 1
                    b["effectiveTrue"] += 1
                elif eff is False:
                    eff_false += 1
                    b["effectiveFalse"] += 1
                else:
                    unset += 1
                    b["unset"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["effectiveTrue"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersScanned": tot,
                "effectiveNonRootTrue": eff_true,
                "effectiveNonRootFalse": eff_false,
                "unsetCount": unset,
                "effectiveNonRootPct": round((eff_true / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_seccomp_explicit_audit(self) -> dict[str, Any]:
        """Per-namespace effective seccompProfile resolution (container override over pod securityContext)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = rt_def = loc = unconf = unset = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pod_sc = ((p.get("spec") or {}).get("securityContext") or {}).get("seccompProfile") or {}
            pod_type = str(pod_sc.get("type") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "runtimeDefault": 0, "localhost": 0, "unconfined": 0, "unset": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                c_sc = (c.get("securityContext") or {}).get("seccompProfile") or {}
                eff = str(c_sc.get("type") or pod_type or "")
                tot += 1
                b["containers"] += 1
                if eff == "RuntimeDefault":
                    rt_def += 1
                    b["runtimeDefault"] += 1
                elif eff == "Localhost":
                    loc += 1
                    b["localhost"] += 1
                elif eff == "Unconfined":
                    unconf += 1
                    b["unconfined"] += 1
                else:
                    unset += 1
                    b["unset"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "explicitSafePct": round(((v["runtimeDefault"] + v["localhost"]) / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["unconfined"] + kv[1]["unset"]), -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "runtimeDefaultCount": rt_def,
                "localhostCount": loc,
                "unconfinedCount": unconf,
                "unsetCount": unset,
                "explicitSafePct": round(((rt_def + loc) / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_capabilities_drop_all_audit(self) -> dict[str, Any]:
        """Per-namespace PSS-Restricted Linux capabilities.drop=['ALL'] compliance across Running containers."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = drop_all = missing_drop = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            b = ns_map.setdefault(ns, {"containers": 0, "dropAll": 0, "missingDropAll": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                drops = [str(x).upper() for x in ((((c.get("securityContext") or {}).get("capabilities") or {}).get("drop")) or [])]
                tot += 1
                b["containers"] += 1
                if "ALL" in drops:
                    drop_all += 1
                    b["dropAll"] += 1
                else:
                    missing_drop += 1
                    b["missingDropAll"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "dropAllPct": round((v["dropAll"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["missingDropAll"], -kv[1]["containers"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "dropAllCount": drop_all,
                "missingDropAllCount": missing_drop,
                "dropAllPct": round((drop_all / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_automount_token_explicit_audit(self) -> dict[str, Any]:
        """Per-namespace CIS 5.1.6 audit of Running pods automountServiceAccountToken explicit false vs true/unset."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = exp_false = exp_true = unset = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            val = (p.get("spec") or {}).get("automountServiceAccountToken")
            b = ns_map.setdefault(ns, {"pods": 0, "disabledFalse": 0, "explicitTrue": 0, "implicitDefault": 0})
            tot += 1
            b["pods"] += 1
            if val is False:
                exp_false += 1
                b["disabledFalse"] += 1
            elif val is True:
                exp_true += 1
                b["explicitTrue"] += 1
            else:
                unset += 1
                b["implicitDefault"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "disabledPct": round((v["disabledFalse"] / v["pods"]) * 100.0, 1) if v["pods"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-(kv[1]["explicitTrue"] + kv[1]["implicitDefault"]), -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "disabledFalseCount": exp_false,
                "explicitTrueCount": exp_true,
                "implicitDefaultCount": unset,
                "disabledPct": round((exp_false / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_pod_privileged_containers_watch(self) -> dict[str, Any]:
        """Exact inventory of Running containers with securityContext.privileged=true (system vs app)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "privilegedContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "privilegedContainers": []}
        sys_ns = {"kube-system", "longhorn-system", "kyverno", "cert-manager"}
        tot_c = priv_sys = priv_app = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                if bool((c.get("securityContext") or {}).get("privileged")):
                    is_sys = ns in sys_ns
                    if is_sys:
                        priv_sys += 1
                    else:
                        priv_app += 1
                    rows.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "scope": "system" if is_sys else "workload-violation",
                    })
        rows.sort(key=lambda x: (x["scope"] == "system", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot_c,
                "privilegedTotal": len(rows),
                "privilegedSystem": priv_sys,
                "privilegedAppViolations": priv_app,
                "zeroAppPrivileged": priv_app == 0,
            },
            "privilegedContainers": rows,
        }

    def audit_pod_hostpath_mount_paths_audit(self) -> dict[str, Any]:
        """Exact inventory of hostPath volume mounts across Running pods flagging sensitive host paths."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "hostPathMounts": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "hostPathMounts": []}
        sys_ns = {"kube-system", "longhorn-system", "kyverno", "cert-manager"}
        sens_prefixes = ("/etc", "/proc", "/sys", "/root", "/var/run", "/var/lib/kubelet")
        tot_hp = sens_cnt = app_cnt = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            is_sys = ns in sys_ns
            for v in ((p.get("spec") or {}).get("volumes") or []):
                hp = v.get("hostPath")
                if not hp:
                    continue
                path_str = str(hp.get("path") or "")
                is_sens = path_str == "/" or any(path_str.startswith(pr) for pr in sens_prefixes)
                tot_hp += 1
                if is_sens:
                    sens_cnt += 1
                if not is_sys:
                    app_cnt += 1
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "volume": str(v.get("name") or ""),
                    "hostPath": path_str,
                    "scope": "system" if is_sys else "workload",
                    "sensitive": is_sens,
                })
        rows.sort(key=lambda x: (x["scope"] == "system", not x["sensitive"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "hostPathMountsTotal": tot_hp,
                "sensitiveHostPaths": sens_cnt,
                "workloadHostPaths": app_cnt,
                "zeroWorkloadHostPaths": app_cnt == 0,
            },
            "hostPathMounts": rows[:60],
        }

    def audit_pod_readonly_rootfs_explicit_audit(self) -> dict[str, Any]:
        """Exact inventory of Running containers with readOnlyRootFilesystem != true (system vs workload)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "writableContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "writableContainers": []}
        sys_ns = {"kube-system", "longhorn-system", "kyverno", "cert-manager"}
        tot = ro_cnt = wr_sys = wr_app = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            is_sys = ns in sys_ns
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot += 1
                if bool((c.get("securityContext") or {}).get("readOnlyRootFilesystem")):
                    ro_cnt += 1
                else:
                    if is_sys:
                        wr_sys += 1
                    else:
                        wr_app += 1
                    rows.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "scope": "system" if is_sys else "workload",
                    })
        rows.sort(key=lambda x: (x["scope"] == "system", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "readOnlyCount": ro_cnt,
                "writableWorkloadCount": wr_app,
                "writableSystemCount": wr_sys,
                "readOnlyPct": round((ro_cnt / tot) * 100.0, 1) if tot else 100.0,
            },
            "writableContainers": rows[:60],
        }

    def audit_pod_hostnetwork_exemptions_list(self) -> dict[str, Any]:
        """Exact inventory of Running pods with spec.hostNetwork=true distinguishing system vs workload."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "hostNetworkPods": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "hostNetworkPods": []}
        sys_ns = {"kube-system", "longhorn-system", "kyverno", "cert-manager"}
        tot_p = hn_sys = hn_app = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            tot_p += 1
            if not bool((p.get("spec") or {}).get("hostNetwork")):
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            is_sys = ns in sys_ns
            if is_sys:
                hn_sys += 1
            else:
                hn_app += 1
            rows.append({
                "namespace": ns,
                "pod": str(meta.get("name") or ""),
                "dnsPolicy": str((p.get("spec") or {}).get("dnsPolicy") or "ClusterFirst"),
                "scope": "system" if is_sys else "workload-exemption",
            })
        rows.sort(key=lambda x: (x["scope"] == "system", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot_p,
                "hostNetworkTotal": len(rows),
                "systemHostNetwork": hn_sys,
                "workloadHostNetwork": hn_app,
                "zeroWorkloadHostNetwork": hn_app == 0,
            },
            "hostNetworkPods": rows,
        }

    def audit_pod_supplemental_groups_audit(self) -> dict[str, Any]:
        """Per-namespace audit of pod securityContext fsGroup, fsGroupChangePolicy & supplementalGroups."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_fsg = on_root_mm = with_supp = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            sc = (p.get("spec") or {}).get("securityContext") or {}
            b = ns_map.setdefault(ns, {"pods": 0, "withFsGroup": 0, "onRootMismatch": 0, "withSupplemental": 0})
            tot += 1
            b["pods"] += 1
            if sc.get("fsGroup") is not None:
                with_fsg += 1
                b["withFsGroup"] += 1
            if str(sc.get("fsGroupChangePolicy") or "") == "OnRootMismatch":
                on_root_mm += 1
                b["onRootMismatch"] += 1
            if sc.get("supplementalGroups"):
                with_supp += 1
                b["withSupplemental"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["withFsGroup"], -kv[1]["pods"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "runningPods": tot,
                "withFsGroupCount": with_fsg,
                "onRootMismatchCount": on_root_mm,
                "withSupplementalGroups": with_supp,
            },
            "byNamespace": rows,
        }

    def audit_pod_runas_nonroot_explicit_list(self) -> dict[str, Any]:
        """Actionable inventory of Running containers lacking effective runAsNonRoot=true (system vs workload)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "missingNonRoot": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "missingNonRoot": []}
        sys_ns = {"kube-system", "longhorn-system", "kyverno", "cert-manager"}
        tot_c = ok_cnt = gap_app = gap_sys = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            is_sys = ns in sys_ns
            pod_nr = ((p.get("spec") or {}).get("securityContext") or {}).get("runAsNonRoot")
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                c_nr = (c.get("securityContext") or {}).get("runAsNonRoot")
                eff = c_nr if c_nr is not None else pod_nr
                if eff is True:
                    ok_cnt += 1
                else:
                    if is_sys:
                        gap_sys += 1
                    else:
                        gap_app += 1
                    rows.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "effectiveValue": "false" if eff is False else "unset",
                        "scope": "system" if is_sys else "workload",
                    })
        rows.sort(key=lambda x: (x["scope"] == "system", x["effectiveValue"] != "false", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot_c,
                "enforcedNonRootCount": ok_cnt,
                "workloadGaps": gap_app,
                "systemGaps": gap_sys,
                "enforcedPct": round((ok_cnt / tot_c) * 100.0, 1) if tot_c else 100.0,
            },
            "missingNonRoot": rows[:60],
        }

    def audit_pod_allow_priv_escalation_list(self) -> dict[str, Any]:
        """Exact inventory of Running containers lacking explicit allowPrivilegeEscalation=false."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "missingContainers": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "missingContainers": []}
        sys_ns = {"kube-system", "longhorn-system", "kyverno", "cert-manager"}
        tot_c = hard_c = gap_app = gap_sys = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            is_sys = ns in sys_ns
            for c in ((p.get("spec") or {}).get("containers") or []):
                tot_c += 1
                ape = (c.get("securityContext") or {}).get("allowPrivilegeEscalation")
                if ape is False:
                    hard_c += 1
                else:
                    if is_sys:
                        gap_sys += 1
                    else:
                        gap_app += 1
                    rows.append({
                        "namespace": ns,
                        "pod": pname,
                        "container": str(c.get("name") or ""),
                        "value": "true" if ape is True else "unset",
                        "scope": "system" if is_sys else "workload",
                    })
        rows.sort(key=lambda x: (x["scope"] == "system", x["value"] != "true", x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot_c,
                "hardenedFalseCount": hard_c,
                "workloadGaps": gap_app,
                "systemGaps": gap_sys,
                "hardenedPct": round((hard_c / tot_c) * 100.0, 1) if tot_c else 100.0,
            },
            "missingContainers": rows[:60],
        }

    def audit_pod_empty_dir_memory_medium_watch(self) -> dict[str, Any]:
        """Inventory of Running pods mounting RAM-backed emptyDir (medium=Memory) volumes & sizeLimit bounds."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "tmpfsVolumes": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "tmpfsVolumes": []}
        tot_ed = mem_ed = unbounded_mem = 0
        rows: list[dict[str, Any]] = []
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            meta = p.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            pname = str(meta.get("name") or "")
            for v in ((p.get("spec") or {}).get("volumes") or []):
                ed = v.get("emptyDir")
                if ed is None:
                    continue
                tot_ed += 1
                if str(ed.get("medium") or "") != "Memory":
                    continue
                mem_ed += 1
                slim = str(ed.get("sizeLimit") or "")
                if not slim:
                    unbounded_mem += 1
                rows.append({
                    "namespace": ns,
                    "pod": pname,
                    "volume": str(v.get("name") or ""),
                    "sizeLimit": slim or "UNBOUNDED",
                    "bounded": bool(slim),
                })
        rows.sort(key=lambda x: (x["bounded"], x["namespace"], x["pod"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "emptyDirVolumesTotal": tot_ed,
                "memoryTmpfsCount": mem_ed,
                "unboundedTmpfsCount": unbounded_mem,
                "allTmpfsBounded": unbounded_mem == 0,
            },
            "tmpfsVolumes": rows,
        }

    def audit_pod_runas_group_explicit_list(self) -> dict[str, Any]:
        """Per-namespace audit of explicit non-root runAsGroup (>0) vs GID 0 vs unset across Running containers."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/pods")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = nonroot_g = gid0 = unset = 0
        for p in (raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pod_gid = ((p.get("spec") or {}).get("securityContext") or {}).get("runAsGroup")
            b = ns_map.setdefault(ns, {"containers": 0, "nonRootGid": 0, "gidZero": 0, "unset": 0})
            for c in ((p.get("spec") or {}).get("containers") or []):
                c_gid = (c.get("securityContext") or {}).get("runAsGroup")
                eff = c_gid if c_gid is not None else pod_gid
                tot += 1
                b["containers"] += 1
                if eff is None:
                    unset += 1
                    b["unset"] += 1
                elif int(eff) == 0:
                    gid0 += 1
                    b["gidZero"] += 1
                else:
                    nonroot_g += 1
                    b["nonRootGid"] += 1
        rows = [
            {
                "namespace": k,
                **v,
                "explicitNonRootGidPct": round((v["nonRootGid"] / v["containers"]) * 100.0, 1) if v["containers"] else 0.0,
            }
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["gidZero"], -kv[1]["unset"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "containersTotal": tot,
                "nonRootGidCount": nonroot_g,
                "gidZeroCount": gid0,
                "unsetCount": unset,
                "explicitNonRootGidPct": round((nonroot_g / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }
