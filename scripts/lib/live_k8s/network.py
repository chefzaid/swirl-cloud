#!/usr/bin/env python3
"""Ingress, Service, NetworkPolicy, TLS, DNS, and routing audits."""

from __future__ import annotations
import datetime as dt
from typing import Any
from urllib.parse import quote
from live_k8s.common import LiveK8sError, READABLE_NAMESPACES, _utc_now_iso, _valid_name


class NetworkMixin:
    """Ingress, Service, NetworkPolicy, TLS, DNS, and routing audits."""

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
                tls_hosts.update(t.get("hosts") or [])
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
            for _, sel, ptypes in np_by_ns.get(ns, []):
                if _matches_selector(plabels, sel):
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
                external_name = str(spec.get("externalName") or "")
                healthy = bool(external_name) if stype == "ExternalName" else ((ready_ep > 0) if (has_selector and not standby_optional) else True)
                services.append({
                    "namespace": ns_name,
                    "name": sname,
                    "type": stype,
                    "clusterIP": str(spec.get("clusterIP") or ""),
                    "externalName": external_name,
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
        tls_ok = missing_svc = no_tls = zero_ep = 0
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
                is_external_name = bool(sv and sv.get("type") == "ExternalName" and sv.get("externalName"))
                if sv is None:
                    issues.append("missing-service")
                    missing_svc += 1
                elif not is_external_name and ready_ep <= 0:
                    issues.append("zero-endpoints")
                    zero_ep += 1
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

    def audit_service_endpoints_balance_ratio(self) -> dict[str, Any]:
        """Audit Kubernetes Endpoints HA fan-out (>=2 ready IPs vs single vs zero ready)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/endpoints")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = ha = single = zero = 0
        for ep in (raw.get("items") or []):
            ns = str((ep.get("metadata") or {}).get("namespace") or "")
            ready = sum(len(sub.get("addresses") or []) for sub in (ep.get("subsets") or []))
            b = ns_map.setdefault(ns, {"endpoints": 0, "haTwoPlus": 0, "singleReady": 0, "zeroReady": 0})
            tot += 1
            b["endpoints"] += 1
            if ready >= 2:
                ha += 1
                b["haTwoPlus"] += 1
            elif ready == 1:
                single += 1
                b["singleReady"] += 1
            else:
                zero += 1
                b["zeroReady"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["haTwoPlus"], -kv[1]["endpoints"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "endpointsTotal": tot,
                "haTwoPlusCount": ha,
                "singleReadyCount": single,
                "zeroReadyCount": zero,
                "haBalancedPct": round((ha / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_ingress_host_tls_san_coverage(self) -> dict[str, Any]:
        """Audit Ingress routed hostnames matched by explicit spec.tls[].hosts SAN blocks."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot_h = cov_h = uncov_h = 0
        for ing in (raw.get("items") or []):
            ns = str((ing.get("metadata") or {}).get("namespace") or "")
            spec = ing.get("spec") or {}
            tls_hosts = set()
            for t in (spec.get("tls") or []):
                for h in (t.get("hosts") or []):
                    tls_hosts.add(str(h).strip().lower())
            b = ns_map.setdefault(ns, {"routedHosts": 0, "tlsMatchedHosts": 0, "unmatchedHosts": 0})
            for rule in (spec.get("rules") or []):
                h = str(rule.get("host") or "").strip().lower()
                if not h:
                    continue
                tot_h += 1
                b["routedHosts"] += 1
                matched = (h in tls_hosts) or any(th.startswith("*.") and h.endswith(th[1:]) for th in tls_hosts)
                if matched:
                    cov_h += 1
                    b["tlsMatchedHosts"] += 1
                else:
                    uncov_h += 1
                    b["unmatchedHosts"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["unmatchedHosts"], -kv[1]["routedHosts"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "routedHostsTotal": tot_h,
                "tlsMatchedHosts": cov_h,
                "unmatchedHosts": uncov_h,
                "sanCoveragePct": round((cov_h / tot_h) * 100.0, 1) if tot_h else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_networkpolicy_pod_selector_coverage(self) -> dict[str, Any]:
        """Audit NetworkPolicies per namespace for blanket podSelector={} vs targeted selectors."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = blanket = targeted = with_egress = 0
        for np in (raw.get("items") or []):
            ns = str((np.get("metadata") or {}).get("namespace") or "")
            spec = np.get("spec") or {}
            ps = spec.get("podSelector") or {}
            ptypes = set(spec.get("policyTypes") or [])
            b = ns_map.setdefault(ns, {"policies": 0, "blanketAllPods": 0, "targetedSelector": 0, "enforcesEgress": 0})
            tot += 1
            b["policies"] += 1
            if not ps.get("matchLabels") and not ps.get("matchExpressions"):
                blanket += 1
                b["blanketAllPods"] += 1
            else:
                targeted += 1
                b["targetedSelector"] += 1
            if "Egress" in ptypes or spec.get("egress") is not None:
                with_egress += 1
                b["enforcesEgress"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["policies"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "policiesTotal": tot,
                "namespacesProtected": len(rows),
                "blanketAllPodsPolicies": blanket,
                "targetedPolicies": targeted,
                "egressEnforcingPolicies": with_egress,
            },
            "byNamespace": rows,
        }

    def audit_service_internal_traffic_policy(self) -> dict[str, Any]:
        """Audit Kubernetes Service internalTrafficPolicy (Local vs Cluster) & ipFamilyPolicy."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = loc = clus = dual = 0
        for s in (raw.get("items") or []):
            ns = str((s.get("metadata") or {}).get("namespace") or "")
            spec = s.get("spec") or {}
            itp = str(spec.get("internalTrafficPolicy") or "Cluster")
            ifp = str(spec.get("ipFamilyPolicy") or "SingleStack")
            b = ns_map.setdefault(ns, {"services": 0, "localPolicy": 0, "clusterPolicy": 0, "dualStack": 0})
            tot += 1
            b["services"] += 1
            if itp == "Local":
                loc += 1
                b["localPolicy"] += 1
            else:
                clus += 1
                b["clusterPolicy"] += 1
            if "DualStack" in ifp:
                dual += 1
                b["dualStack"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["services"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "localPolicyCount": loc,
                "clusterPolicyCount": clus,
                "dualStackCount": dual,
            },
            "byNamespace": rows,
        }

    def audit_ingress_default_backend_watch(self) -> dict[str, Any]:
        """Audit Ingresses defining spec.defaultBackend vs explicit host/path rules per namespace."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = with_db = host_only = rules_tot = 0
        for ing in (raw.get("items") or []):
            ns = str((ing.get("metadata") or {}).get("namespace") or "")
            spec = ing.get("spec") or {}
            has_db = bool(spec.get("defaultBackend"))
            rc = len(spec.get("rules") or [])
            b = ns_map.setdefault(ns, {"ingresses": 0, "withDefaultBackend": 0, "rulesOnly": 0, "rulesCount": 0})
            tot += 1
            b["ingresses"] += 1
            rules_tot += rc
            b["rulesCount"] += rc
            if has_db:
                with_db += 1
                b["withDefaultBackend"] += 1
            else:
                host_only += 1
                b["rulesOnly"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["ingresses"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "withDefaultBackend": with_db,
                "rulesOnlyIngresses": host_only,
                "rulesTotal": rules_tot,
            },
            "byNamespace": rows,
        }

    def audit_service_session_affinity_timeout_audit(self) -> dict[str, Any]:
        """Audit Kubernetes Services ClientIP sessionAffinity & timeoutSeconds vs stateless None."""
        if not self.available:
            return {"available": False, "reason": "kubernetes client unavailable", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = sticky = stateless = custom_to = 0
        for s in (raw.get("items") or []):
            ns = str((s.get("metadata") or {}).get("namespace") or "")
            spec = s.get("spec") or {}
            sa = str(spec.get("sessionAffinity") or "None")
            to = (((spec.get("sessionAffinityConfig") or {}).get("clientIP") or {}).get("timeoutSeconds"))
            b = ns_map.setdefault(ns, {"services": 0, "statelessNone": 0, "clientIpSticky": 0, "customTimeout": 0})
            tot += 1
            b["services"] += 1
            if sa == "ClientIP":
                sticky += 1
                b["clientIpSticky"] += 1
                if to is not None:
                    custom_to += 1
                    b["customTimeout"] += 1
            else:
                stateless += 1
                b["statelessNone"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["clientIpSticky"], -kv[1]["services"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "statelessNoneCount": stateless,
                "clientIpStickyCount": sticky,
                "customTimeoutCount": custom_to,
                "statelessPct": round((stateless / tot) * 100.0, 1) if tot else 100.0,
            },
            "byNamespace": rows,
        }

    def audit_networkpolicy_namespace_gaps_list(self) -> dict[str, Any]:
        """Identify active workload namespaces with Running pods that have zero NetworkPolicies."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "namespaces": []}
        try:
            pods_raw = self._request("GET", "/api/v1/pods")
            np_raw = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "namespaces": []}
        pod_counts: dict[str, int] = {}
        for p in (pods_raw.get("items") or []):
            if str((p.get("status") or {}).get("phase") or "") != "Running":
                continue
            ns = str((p.get("metadata") or {}).get("namespace") or "")
            pod_counts[ns] = pod_counts.get(ns, 0) + 1
        np_counts: dict[str, int] = {}
        for np_obj in (np_raw.get("items") or []):
            ns = str((np_obj.get("metadata") or {}).get("namespace") or "")
            np_counts[ns] = np_counts.get(ns, 0) + 1
        rows: list[dict[str, Any]] = []
        protected = unprotected = 0
        for ns, pcnt in sorted(pod_counts.items(), key=lambda kv: (np_counts.get(kv[0], 0) > 0, -kv[1], kv[0])):
            ncnt = np_counts.get(ns, 0)
            if ncnt > 0:
                protected += 1
            else:
                unprotected += 1
            rows.append({
                "namespace": ns,
                "runningPods": pcnt,
                "networkPolicies": ncnt,
                "status": "protected" if ncnt > 0 else "gap-unprotected",
            })
        tot_ns = len(rows)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "activeNamespaces": tot_ns,
                "protectedNamespaces": protected,
                "unprotectedNamespaces": unprotected,
                "coveragePct": round((protected / tot_ns) * 100.0, 1) if tot_ns else 100.0,
            },
            "namespaces": rows,
        }

    def audit_service_loadbalancer_ingress_watch(self) -> dict[str, Any]:
        """Inventory of LoadBalancer & NodePort Services verifying external ingress IP assignment."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "services": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "services": []}
        tot_svc = lb_cnt = np_cnt = pending_lb = 0
        rows: list[dict[str, Any]] = []
        for s in (raw.get("items") or []):
            tot_svc += 1
            meta = s.get("metadata") or {}
            spec = s.get("spec") or {}
            stype = str(spec.get("type") or "ClusterIP")
            if stype not in ("LoadBalancer", "NodePort"):
                continue
            ing_list = (((s.get("status") or {}).get("loadBalancer") or {}).get("ingress")) or []
            ips = [str(x.get("ip") or x.get("hostname") or "") for x in ing_list if x.get("ip") or x.get("hostname")]
            if stype == "LoadBalancer":
                lb_cnt += 1
                if not ips:
                    pending_lb += 1
            else:
                np_cnt += 1
            ports_str = ",".join(str(p.get("port") or "") for p in (spec.get("ports") or []))
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "service": str(meta.get("name") or ""),
                "type": stype,
                "externalIps": ",".join(ips) if ips else ("PENDING" if stype == "LoadBalancer" else "node-port"),
                "trafficPolicy": str(spec.get("externalTrafficPolicy") or "Cluster"),
                "ports": ports_str,
            })
        rows.sort(key=lambda x: (x["type"] != "LoadBalancer", x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot_svc,
                "loadBalancerCount": lb_cnt,
                "nodePortCount": np_cnt,
                "pendingLoadBalancers": pending_lb,
                "allLoadBalancersReady": pending_lb == 0,
            },
            "services": rows,
        }

    def audit_ingress_tls_secret_presence_audit(self) -> dict[str, Any]:
        """Audit all Ingresses verifying spec.tls secretName coverage across host rules."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "ingresses": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "ingresses": []}
        tot = tls_ok = missing_tls = 0
        rows: list[dict[str, Any]] = []
        for ing in (raw.get("items") or []):
            tot += 1
            meta = ing.get("metadata") or {}
            spec = ing.get("spec") or {}
            hosts = sorted({str(r.get("host") or "*") for r in (spec.get("rules") or [])})
            tls_entries = spec.get("tls") or []
            secrets = [str(t.get("secretName") or "") for t in tls_entries if t.get("secretName")]
            has_tls = len(secrets) > 0
            if has_tls:
                tls_ok += 1
            else:
                missing_tls += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "ingress": str(meta.get("name") or ""),
                "hosts": ", ".join(hosts) if hosts else "*",
                "tlsSecrets": ", ".join(secrets) if secrets else "NONE",
                "tlsCovered": has_tls,
            })
        rows.sort(key=lambda x: (x["tlsCovered"], x["namespace"], x["ingress"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "ingressesTotal": tot,
                "tlsCoveredCount": tls_ok,
                "missingTlsCount": missing_tls,
                "tlsCoveragePct": round((tls_ok / tot) * 100.0, 1) if tot else 100.0,
            },
            "ingresses": rows,
        }

    def audit_service_endpoint_port_mismatch_watch(self) -> dict[str, Any]:
        """Cross-check selector-backed Services against Endpoints to spot zero-ready-address blackholes."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "blackholeServices": []}
        try:
            svc_raw = self._request("GET", "/api/v1/services")
            ep_raw = self._request("GET", "/api/v1/endpoints")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "blackholeServices": []}
        ep_ready: dict[tuple[str, str], int] = {}
        for ep in (ep_raw.get("items") or []):
            meta = ep.get("metadata") or {}
            key = (str(meta.get("namespace") or ""), str(meta.get("name") or ""))
            rcnt = sum(len(sub.get("addresses") or []) for sub in (ep.get("subsets") or []))
            ep_ready[key] = rcnt
        tot_sel = healthy_cnt = 0
        rows: list[dict[str, Any]] = []
        for s in (svc_raw.get("items") or []):
            spec = s.get("spec") or {}
            if not (spec.get("selector") or {}):
                continue
            tot_sel += 1
            meta = s.get("metadata") or {}
            ns = str(meta.get("namespace") or "")
            name = str(meta.get("name") or "")
            rcnt = ep_ready.get((ns, name), 0)
            if rcnt > 0:
                healthy_cnt += 1
            else:
                rows.append({
                    "namespace": ns,
                    "service": name,
                    "type": str(spec.get("type") or "ClusterIP"),
                    "readyAddresses": 0,
                    "ports": ",".join(str(p.get("port") or "") for p in (spec.get("ports") or [])),
                })
        rows.sort(key=lambda x: (x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "selectorServicesTotal": tot_sel,
                "healthyWithEndpoints": healthy_cnt,
                "zeroReadyBlackholes": len(rows),
                "healthyPct": round((healthy_cnt / tot_sel) * 100.0, 1) if tot_sel else 100.0,
            },
            "blackholeServices": rows,
        }

    def audit_service_clusterip_none_audit(self) -> dict[str, Any]:
        """Inventory of Headless Services (clusterIP=None) verifying publishNotReadyAddresses & selectors."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "headlessServices": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "headlessServices": []}
        tot_svc = hl_cnt = pub_nr = with_sel = 0
        rows: list[dict[str, Any]] = []
        for s in (raw.get("items") or []):
            tot_svc += 1
            meta = s.get("metadata") or {}
            spec = s.get("spec") or {}
            if str(spec.get("clusterIP") or "") != "None":
                continue
            hl_cnt += 1
            pnr = bool(spec.get("publishNotReadyAddresses"))
            has_sel = bool(spec.get("selector"))
            if pnr:
                pub_nr += 1
            if has_sel:
                with_sel += 1
            rows.append({
                "namespace": str(meta.get("namespace") or ""),
                "service": str(meta.get("name") or ""),
                "hasSelector": has_sel,
                "publishNotReady": pnr,
                "ports": ",".join(str(p.get("port") or "") for p in (spec.get("ports") or [])),
            })
        rows.sort(key=lambda x: (x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot_svc,
                "headlessServicesCount": hl_cnt,
                "withSelectorCount": with_sel,
                "publishNotReadyCount": pub_nr,
            },
            "headlessServices": rows,
        }

    def audit_ingress_path_type_distribution(self) -> dict[str, Any]:
        """Distribution of Ingress HTTP rule pathType (Prefix, Exact, ImplementationSpecific)."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "pathTypes": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "pathTypes": []}
        pt_map: dict[str, int] = {}
        tot_paths = 0
        for ing in (raw.get("items") or []):
            for rule in ((ing.get("spec") or {}).get("rules") or []):
                for p in ((rule.get("http") or {}).get("paths") or []):
                    pt = str(p.get("pathType") or "ImplementationSpecific")
                    tot_paths += 1
                    pt_map[pt] = pt_map.get(pt, 0) + 1
        rows = [{"pathType": k, "count": v} for k, v in sorted(pt_map.items(), key=lambda kv: (-kv[1], kv[0]))]
        explicit = pt_map.get("Prefix", 0) + pt_map.get("Exact", 0)
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "pathsTotal": tot_paths,
                "prefixCount": pt_map.get("Prefix", 0),
                "exactCount": pt_map.get("Exact", 0),
                "implementationSpecificCount": pt_map.get("ImplementationSpecific", 0),
                "explicitPathTypePct": round((explicit / tot_paths) * 100.0, 1) if tot_paths else 100.0,
            },
            "pathTypes": rows,
        }

    def audit_networkpolicy_egress_rules_audit(self) -> dict[str, Any]:
        """Per-namespace audit of NetworkPolicies enforcing Egress vs Ingress-only policyTypes."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "byNamespace": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/networkpolicies")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "byNamespace": []}
        ns_map: dict[str, dict[str, int]] = {}
        tot = ing_cnt = egr_cnt = both_cnt = 0
        for np_obj in (raw.get("items") or []):
            ns = str((np_obj.get("metadata") or {}).get("namespace") or "")
            spec = np_obj.get("spec") or {}
            ptypes = set(spec.get("policyTypes") or [])
            if not ptypes:
                if "ingress" in spec:
                    ptypes.add("Ingress")
                if "egress" in spec:
                    ptypes.add("Egress")
            b = ns_map.setdefault(ns, {"policies": 0, "ingressPolicies": 0, "egressPolicies": 0, "bothDirections": 0})
            tot += 1
            b["policies"] += 1
            has_i = "Ingress" in ptypes
            has_e = "Egress" in ptypes
            if has_i:
                ing_cnt += 1
                b["ingressPolicies"] += 1
            if has_e:
                egr_cnt += 1
                b["egressPolicies"] += 1
            if has_i and has_e:
                both_cnt += 1
                b["bothDirections"] += 1
        rows = [
            {"namespace": k, **v}
            for k, v in sorted(ns_map.items(), key=lambda kv: (-kv[1]["egressPolicies"], -kv[1]["policies"], kv[0]))
        ]
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "policiesTotal": tot,
                "ingressPolicies": ing_cnt,
                "egressPolicies": egr_cnt,
                "bothDirections": both_cnt,
                "egressAdoptionPct": round((egr_cnt / tot) * 100.0, 1) if tot else 0.0,
            },
            "byNamespace": rows,
        }

    def audit_service_external_name_audit(self) -> dict[str, Any]:
        """Audit cluster Services for type=ExternalName (SSRF / DNS redirect guardrail) & type distribution."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "externalNameServices": []}
        try:
            raw = self._request("GET", "/api/v1/services")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "externalNameServices": []}
        tot = cip = lb = np_c = ext_c = 0
        rows: list[dict[str, Any]] = []
        for s in (raw.get("items") or []):
            tot += 1
            meta = s.get("metadata") or {}
            spec = s.get("spec") or {}
            st = str(spec.get("type") or "ClusterIP")
            if st == "ExternalName":
                ext_c += 1
                rows.append({
                    "namespace": str(meta.get("namespace") or ""),
                    "service": str(meta.get("name") or ""),
                    "externalName": str(spec.get("externalName") or ""),
                })
            elif st == "LoadBalancer":
                lb += 1
            elif st == "NodePort":
                np_c += 1
            else:
                cip += 1
        rows.sort(key=lambda x: (x["namespace"], x["service"]))
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "servicesTotal": tot,
                "clusterIpCount": cip,
                "loadBalancerCount": lb,
                "nodePortCount": np_c,
                "externalNameCount": ext_c,
                "zeroExternalName": ext_c == 0,
            },
            "externalNameServices": rows,
        }

    def audit_ingress_duplicate_hosts_watch(self) -> dict[str, Any]:
        """Conflict detector scanning all Kubernetes Ingresses for overlapping host+path routing collisions."""
        if not self.available:
            return {"available": False, "reason": "kubernetes_not_configured", "summary": {}, "collisions": []}
        try:
            raw = self._request("GET", "/apis/networking.k8s.io/v1/ingresses")
        except Exception as exc:
            return {"available": False, "reason": str(exc), "summary": {}, "collisions": []}
        route_map: dict[tuple[str, str], list[str]] = {}
        tot_routes = 0
        for ing in (raw.get("items") or []):
            meta = ing.get("metadata") or {}
            ref = f"{meta.get('namespace', '')}/{meta.get('name', '')}"
            for rule in ((ing.get("spec") or {}).get("rules") or []):
                host = str(rule.get("host") or "*")
                for p in ((rule.get("http") or {}).get("paths") or []):
                    path = str(p.get("path") or "/")
                    tot_routes += 1
                    route_map.setdefault((host, path), []).append(ref)
        rows: list[dict[str, Any]] = []
        for (host, path), refs in sorted(route_map.items()):
            uniq = sorted(set(refs))
            if len(uniq) > 1:
                rows.append({
                    "host": host,
                    "path": path,
                    "ingressesCount": len(uniq),
                    "ingresses": ", ".join(uniq),
                })
        return {
            "available": True,
            "checkedAt": _utc_now_iso(),
            "summary": {
                "routesScanned": tot_routes,
                "uniqueRoutes": len(route_map),
                "collisionsCount": len(rows),
                "zeroCollisions": len(rows) == 0,
            },
            "collisions": rows,
        }
