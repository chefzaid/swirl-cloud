#!/usr/bin/env python3
"""Live Vault, ExternalSecrets, Keycloak IAM, GitLab, Argo CD, JML, apply, db-access, and previews endpoints."""

from __future__ import annotations
from datetime import datetime, timezone
from urllib.parse import parse_qs
from cloud_validation import utc_now_iso
import time
from typing import Any
import console_governance
import live_k8s_ops
import live_vault_ops
import live_webhook_worker
from cloud_api.common import (
    prom_val,
    _strict_bool,
    _strict_int,
)


def _int_vault(ctx, self, method, parsed, parts, principal) -> bool:
    plane = ctx.plane
    k8s_client = ctx.k8s_client
    vault_client = ctx.vault_client
    prom_base = ctx.prom_base
    actor = principal["actor"]
    role = principal["role"]
    _require_live_admin = ctx.make_require_live_admin(principal)
    _require_live_dev_or_admin = ctx.make_require_live_dev_or_admin(principal)
    _check_any_active_freeze = ctx.check_any_active_freeze
    if parsed.path == "/v1/live/vault/status" and method == "GET":
        v_info = {"configured": vault_client.available, "initialized": None, "sealed": None, "active": None, "version": "", "clusterName": "", "runtimeAllocMiB": None}
        if vault_client.available:
            try:
                v_code, v_data = vault_client._raw_request("GET", "/v1/sys/health")
                v_info["initialized"] = bool(v_data.get("initialized"))
                v_info["sealed"] = bool(v_data.get("sealed"))
                v_info["active"] = (v_code == 200) and not v_info["sealed"]
                v_info["version"] = str(v_data.get("version") or "")
                v_info["clusterName"] = str(v_data.get("cluster_name") or "")
            except Exception as exc:
                v_info["error"] = str(exc)[:180]
        sync_24h, err_24h = None, None
        if prom_base:
            try:
                _pv = ctx.prom_scalar

                alloc_b = _pv("vault_runtime_alloc_bytes")
                if alloc_b is not None:
                    v_info["runtimeAllocMiB"] = round(alloc_b / (1024 * 1024), 1)
                if v_info["sealed"] is None:
                    un_v = _pv("vault_core_unsealed")
                    if un_v is not None:
                        v_info["sealed"] = un_v < 1.0
                if v_info["active"] is None:
                    ac_v = _pv("vault_core_active")
                    if ac_v is not None:
                        v_info["active"] = (ac_v >= 1.0)
                sync_24h = _pv("sum(increase(externalsecret_sync_calls_total[24h]))")
                err_24h = _pv("sum(increase(externalsecret_sync_calls_error[24h]))")
            except Exception:
                pass
        es_list = []
        if k8s_client.available:
            try:
                cs_es = k8s_client.get_cluster_summary()
                for es in (cs_es.get("externalSecrets") or []):
                    ens = str(es.get("namespace") or "")
                    es_list.append({
                        "namespace": ens,
                        "name": str(es.get("name") or ""),
                        "ready": bool(es.get("ready")),
                        "reason": str(es.get("reason") or ""),
                        "canSync": ens in live_k8s_ops.MUTABLE_WORKLOAD_NAMESPACES,
                    })
                es_list.sort(key=lambda x: (x["ready"], x["namespace"], x["name"]))
            except Exception:
                pass
        s_tot = int(round(sync_24h)) if sync_24h is not None else None
        s_err = int(round(err_24h)) if err_24h is not None else None
        s_pct = round(((s_tot - (s_err or 0)) / s_tot) * 100.0, 2) if (s_tot and s_tot > 0) else (100.0 if s_tot == 0 else None)
        return self._send(200, {
            "available": bool(vault_client.available or k8s_client.available or prom_base),
            "checkedAt": utc_now_iso(),
            "vault": v_info,
            "eso": {
                "syncCalls24h": s_tot,
                "syncErrors24h": s_err,
                "syncSuccessPct": s_pct,
                "readyTotal": sum(1 for x in es_list if x["ready"]),
                "total": len(es_list),
            },
            "externalSecrets": es_list,
        })
    if len(parts) == 6 and parts[2] == "externalsecrets" and parts[5] == "sync" and method == "POST":
        es_ns, es_name = parts[3], parts[4]
        if es_ns not in ("apps", "apps-int", "apps-uat", "corp"):
            return self._send(403, {"error": f"ExternalSecret force-sync is restricted to application namespaces (refused {es_ns!r})"})
        if es_ns in ("apps-int", "apps-uat"):
            _require_live_dev_or_admin()
        else:
            _require_live_admin()
            _check_any_active_freeze(es_ns)
        res = k8s_client.sync_external_secret(es_ns, es_name, actor=actor)
        plane._record_audit(
            actor, role, "live.externalsecret.sync", "cluster", es_ns,
            f"{es_ns}/{es_name}", None, res, "allowed", f"triggered ESO force-sync ({res['forceSyncToken']})", None,
        )
        plane.conn.commit()
        return self._send(200, res)
    if len(parts) == 6 and parts[2] == "vault" and parts[3] == "apps":
        app_slug, env_slug = parts[4], parts[5]
        q = parse_qs(parsed.query)
        subkey = (q.get("subkey", ["app"])[0] or "app").strip()
        if method == "GET":
            paths_res = vault_client.list_app_secret_paths(app_slug, env_slug)
            meta_res = vault_client.get_secret_metadata(app_slug, env_slug, subkey=subkey)
            return self._send(200, {
                "available": bool(paths_res.get("available")),
                "app": app_slug,
                "env": env_slug,
                "subkey": subkey,
                "paths": paths_res.get("paths") or [],
                "metadata": meta_res,
            })
        if method == "POST":
            _require_live_dev_or_admin()
            if env_slug == "prod":
                _require_live_admin()
            _check_any_active_freeze("apps" if env_slug == "prod" else f"apps-{env_slug}")
            body = self._read_json()
            target_subkey = str(body.get("subkey") or subkey or "app").strip()
            secrets_map = dict(body.get("secrets") or {})
            dotenv_raw = str(body.get("dotenv_text") or "").strip()
            if dotenv_raw:
                for raw_line in dotenv_raw.splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    secrets_map[k.strip()] = v.strip().strip('"').strip("'")
            res = vault_client.write_app_secrets(
                app_slug,
                env_slug,
                secrets_map,
                subkey=target_subkey,
                actor=actor,
                patch=_strict_bool(body, "patch", True),
            )
            plane._record_audit(
                actor, role, "live.vault.secret.write", "cluster", "live", res["path"], None,
                {"writtenKeys": res["writtenKeys"], "version": res["version"]},
                "allowed", f"wrote {len(res['writtenKeys'])} write-only secret key(s) to Vault", None,
            )
            plane.conn.commit()
            return self._send(200, res)
    if len(parts) == 7 and parts[2] == "vault" and parts[3] == "apps" and method == "DELETE":
        _require_live_admin()
        env_slug = parts[5]
        _check_any_active_freeze("apps" if env_slug == "prod" else f"apps-{env_slug}")
        res = vault_client.delete_app_secret_path(parts[4], env_slug, subkey=parts[6])
        plane._record_audit(actor, role, "live.vault.secret.delete", "cluster", "live", res["path"], None, res, "allowed", "deleted Vault application secret path", None)
        plane.conn.commit()
        return self._send(200, res)
    return False


def _int_iam(ctx, self, method, parsed, parts, principal) -> bool:
    plane = ctx.plane
    kc_client = ctx.kc_client
    actor = principal["actor"]
    role = principal["role"]
    _require_live_admin = ctx.make_require_live_admin(principal)
    if parsed.path == "/v1/live/iam/realm-policy" and method == "GET":
        if not kc_client.available:
            return self._send(200, {"available": False, "reason": "Keycloak not configured", "oidc": {}, "posture": {}})
        try:
            oidc = kc_client.get_oidc_status() or {}
            u_list = (kc_client.list_users(limit=100) or {}).get("users") or []
            enabled = [u for u in u_list if u.get("enabled")]
            mfa_cnt = sum(1 for u in enabled if u.get("totp"))
            admins = [u for u in enabled if any("admin" in str(g.get("name") or "").lower() for g in (u.get("groups") or []))]
            return ctx.ok(self, {
                "oidc": {
                    "issuer": oidc.get("issuer", ""),
                    "jwksKeysCount": oidc.get("jwksKeysCount", 0),
                    "pkceS256Supported": "S256" in (oidc.get("codeChallengeMethods") or ["S256"]),
                    "signingAlgs": (oidc.get("idTokenSigningAlgs") or [])[:8],
                    "grantTypes": (oidc.get("grantTypes") or [])[:8],
                },
                "posture": {
                    "enabledUsers": len(enabled),
                    "disabledUsers": len(u_list) - len(enabled),
                    "mfaEnrolled": mfa_cnt,
                    "mfaCoveragePct": round(100.0 * mfa_cnt / len(enabled), 1) if enabled else 100.0,
                    "adminUsers": len(admins),
                    "adminsWithMfa": sum(1 for a in admins if a.get("totp")),
                },
            })
        except Exception as exc:
            return ctx.prom_unavailable(self, str(exc), oidc={}, posture={})
    if len(parts) >= 4 and parts[2] == "iam":
        if parsed.path == "/v1/live/iam/oidc-status" and method == "GET":
            return self._send(200, kc_client.get_oidc_status())
        if parsed.path == "/v1/live/iam/security-audit" and method == "GET":
            if not kc_client.available:
                return self._send(200, {"available": False, "reason": "Keycloak Admin API not configured", "score": None, "findings": []})
            try:
                u_list = (kc_client.list_users(limit=100) or {}).get("users") or []
                oidc_st = kc_client.get_oidc_status() or {}
                enabled = [u for u in u_list if u.get("enabled")]
                disabled_with_grp = [u for u in u_list if not u.get("enabled") and (u.get("groups") or [])]
                admins = [u for u in enabled if any("admin" in str(g.get("name") or "").lower() for g in (u.get("groups") or []))]
                admins_no_mfa = [u.get("username") for u in admins if not u.get("totp")]
                users_no_mfa = [u.get("username") for u in enabled if not u.get("totp")]
                unverified = [u.get("username") for u in enabled if not u.get("emailVerified")]
                pending_act = [u.get("username") for u in enabled if (u.get("requiredActions") or [])]
                findings = []
                score = 100
                if admins_no_mfa:
                    score -= 30
                    findings.append({"severity": "critical", "control": "privileged-mfa", "detail": f"{len(admins_no_mfa)} privileged admin(s) without TOTP MFA: {', '.join(admins_no_mfa)}", "remediation": "Trigger CONFIGURE_TOTP required action in Live IAM"})
                if users_no_mfa:
                    score -= 15
                    findings.append({"severity": "warning", "control": "user-mfa-coverage", "detail": f"{len(users_no_mfa)}/{len(enabled)} enabled user(s) lack TOTP MFA", "remediation": "Enforce MFA enrollment across all human accounts"})
                if unverified:
                    score -= 10
                    findings.append({"severity": "warning", "control": "email-verification", "detail": f"{len(unverified)} enabled user(s) have unverified emails", "remediation": "Trigger VERIFY_EMAIL action"})
                if disabled_with_grp:
                    score -= 10
                    findings.append({"severity": "warning", "control": "dormant-group-members", "detail": f"{len(disabled_with_grp)} disabled user(s) still assigned to groups", "remediation": "Strip group memberships during offboarding"})
                if pending_act:
                    score -= 5
                    findings.append({"severity": "info", "control": "pending-required-actions", "detail": f"{len(pending_act)} user(s) have pending onboarding/security actions", "remediation": "Follow up with users to complete login actions"})
                if not oidc_st.get("discoveryReachable", True):
                    score -= 20
                    findings.append({"severity": "critical", "control": "oidc-discovery", "detail": "Keycloak OIDC discovery endpoint unreachable", "remediation": "Inspect Keycloak pod health and ingress"})
                return ctx.ok(self, {
                    "score": max(0, score),
                    "summary": {
                        "totalUsers": len(u_list),
                        "enabledUsers": len(enabled),
                        "privilegedAdmins": len(admins),
                        "privilegedAdminsWithoutMfa": len(admins_no_mfa),
                        "mfaCoveragePct": round(((len(enabled) - len(users_no_mfa)) / len(enabled)) * 100.0, 1) if enabled else 100.0,
                        "findingsCount": len(findings),
                    },
                    "findings": findings,
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "score": None, "findings": []})
        if parsed.path == "/v1/live/iam/sessions/summary" and method == "GET":
            if not kc_client.available:
                return self._send(200, {"available": False, "summary": {}, "sessions": []})
            u_res = kc_client.list_users(limit=100)
            all_sess = []
            users_online = 0
            for u_item in (u_res.get("users") or []):
                uid = str(u_item.get("id") or "")
                if not uid or not u_item.get("enabled"):
                    continue
                try:
                    s_res = kc_client.list_user_sessions(uid)
                    s_items = s_res.get("sessions") or []
                    if s_items:
                        users_online += 1
                    for s_it in s_items:
                        all_sess.append({
                            "userId": uid,
                            "username": str(u_item.get("username") or ""),
                            "email": str(u_item.get("email") or ""),
                            "ipAddress": str(s_it.get("ipAddress") or ""),
                            "clients": s_it.get("clients") or [],
                            "startTimestamp": s_it.get("startTimestamp"),
                            "lastAccessTimestamp": s_it.get("lastAccessTimestamp"),
                        })
                except Exception:
                    pass
            all_sess.sort(key=lambda x: -(int(x.get("lastAccessTimestamp") or 0)))
            return ctx.ok(self, {
                "summary": {
                    "activeSessionsTotal": len(all_sess),
                    "usersOnline": users_online,
                    "uniqueIps": len({s["ipAddress"] for s in all_sess if s["ipAddress"]}),
                },
                "sessions": all_sess[:100],
            })
        _require_live_admin()
        if parsed.path == "/v1/live/iam/groups" and method == "GET":
            return self._send(200, kc_client.list_groups())
        if parsed.path == "/v1/live/iam/users" and method == "GET":
            q = parse_qs(parsed.query)
            search = (q.get("search", [""])[0] or "").strip()
            limit = int(q.get("limit", ["100"])[0] or "100")
            return self._send(200, kc_client.list_users(search=search, limit=limit))
        if len(parts) == 6 and parts[3] == "users" and parts[5] == "sessions" and method == "GET":
            return self._send(200, kc_client.list_user_sessions(parts[4]))
        if len(parts) == 6 and parts[3] == "users" and parts[5] == "logout" and method == "POST":
            res = kc_client.logout_user_sessions(parts[4], actor_email=actor)
            plane._record_audit(actor, role, "live.iam.user.logout", "cluster", "live", res["username"] or parts[4], None, res, "allowed", "revoked all active Keycloak SSO sessions", None)
            plane.conn.commit()
            return self._send(200, res)
        if parsed.path == "/v1/live/iam/users" and method == "POST":
            body = self._read_json()
            res = kc_client.invite_user(
                username=str(body.get("username") or ""),
                email=str(body.get("email") or ""),
                first_name=str(body.get("firstName") or ""),
                last_name=str(body.get("lastName") or ""),
                group_ids=list(body.get("groupIds") or []),
                require_totp=_strict_bool(body, "requireTotp", True),
                send_email=_strict_bool(body, "sendEmail", True),
            )
            plane._record_audit(actor, role, "live.iam.user.invite", "cluster", "live", res["username"], None, res, "allowed", "invited user in live Keycloak", None)
            plane.conn.commit()
            return self._send(201, res)
        if len(parts) == 6 and parts[3] == "users" and parts[5] == "enabled" and method == "POST":
            body = self._read_json()
            res = kc_client.set_user_enabled(parts[4], _strict_bool(body, "enabled", True), actor_email=actor)
            plane._record_audit(actor, role, "live.iam.user.enabled", "cluster", "live", res["username"] or parts[4], None, res, "allowed", f"set Keycloak user enabled={res['enabled']}", None)
            plane.conn.commit()
            return self._send(200, res)
        if len(parts) == 6 and parts[3] == "users" and parts[5] == "actions" and method == "POST":
            body = self._read_json()
            res = kc_client.trigger_user_actions(
                parts[4], list(body.get("actions") or ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]),
                send_email=_strict_bool(body, "sendEmail", True),
            )
            plane._record_audit(actor, role, "live.iam.user.actions", "cluster", "live", res["username"] or parts[4], None, res, "allowed", "triggered Keycloak required actions", None)
            plane.conn.commit()
            return self._send(200, res)
        if len(parts) == 7 and parts[3] == "users" and parts[5] == "groups" and method in ("PUT", "DELETE"):
            member = method == "PUT"
            res = kc_client.set_user_group(parts[4], parts[6], member=member, actor_email=actor)
            plane._record_audit(actor, role, "live.iam.group.membership", "cluster", "live", f"{parts[4]}/{parts[6]}", None, res, "allowed", f"{'added' if member else 'removed'} user group membership in Keycloak", None)
            plane.conn.commit()
            return self._send(200, res)
    return False


def _int_gitlab(ctx, self, method, parsed, parts, principal) -> bool:
    plane = ctx.plane
    k8s_client = ctx.k8s_client
    gl_client = ctx.gl_client
    prom_base = ctx.prom_base
    _query_prom_instant = ctx.query_prom_instant
    actor = principal["actor"]
    role = principal["role"]
    _require_live_admin = ctx.make_require_live_admin(principal)
    _require_live_dev_or_admin = ctx.make_require_live_dev_or_admin(principal)
    _check_any_active_freeze = ctx.check_any_active_freeze
    if parsed.path == "/v1/live/gitlab/ci-queue" and method == "GET":
        if not gl_client.available:
            return self._send(200, {"available": False, "reason": getattr(gl_client, "disabled_reason", "gitlab not configured"), "summary": {}, "active": []})
        try:
            pl = gl_client.list_pipelines(per_project=6)
            rows_q = list(pl.get("pipelines") or [])
            running = [p for p in rows_q if str(p.get("status") or "") == "running"]
            pending = [p for p in rows_q if str(p.get("status") or "") in ("pending", "created", "waiting_for_resource")]
            done = [p for p in rows_q if str(p.get("status") or "") in ("success", "failed")]
            ok_c = sum(1 for p in done if str(p.get("status") or "") == "success")
            return ctx.ok(self, {
                "summary": {
                    "pipelinesSampled": len(rows_q),
                    "runningCount": len(running),
                    "queuedPendingCount": len(pending),
                    "recentSuccessRatePct": round((ok_c / len(done)) * 100.0, 1) if done else 100.0,
                },
                "active": (running + pending)[:20],
            })
        except Exception as exc:
            return ctx.prom_unavailable(self, str(exc), summary={}, active=[])
    if len(parts) >= 4 and parts[2] == "gitlab":
        if parsed.path == "/v1/live/gitlab/releases" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
            try:
                return self._send(200, gl_client.list_release_tags())
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
        if parsed.path == "/v1/live/gitlab/branches" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
            try:
                return self._send(200, gl_client.audit_branch_hygiene())
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
        if parsed.path == "/v1/live/gitlab/hygiene" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": []})
            try:
                projs = (gl_client.list_projects() or {}).get("projects") or []
                pub_cnt = sum(1 for p in projs if str(p.get("visibility") or "").lower() == "public")
                arch_cnt = sum(1 for p in projs if p.get("archived"))
                return ctx.ok(self, {
                    "summary": {
                        "projectsTotal": len(projs),
                        "publicExposureCount": pub_cnt,
                        "archivedCount": arch_cnt,
                        "privateOnlyCompliant": pub_cnt == 0,
                    },
                    "projects": [
                        {
                            "project": p.get("pathWithNamespace") or p.get("name", ""),
                            "visibility": p.get("visibility", "private"),
                            "defaultBranch": p.get("defaultBranch", "main"),
                            "archived": bool(p.get("archived")),
                            "lastActivityAt": p.get("lastActivityAt", ""),
                        }
                        for p in projs
                    ],
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": []})
        if parsed.path == "/v1/live/gitlab/ci/failures" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API not configured", "summary": {}, "projects": [], "recentFailures": []})
            try:
                pl_all = gl_client.list_pipelines(per_project=10) or {}
                pls = pl_all.get("pipelines") or []
                proj_map: dict[str, dict[str, Any]] = {}
                fails: list[dict[str, Any]] = []
                for p in pls:
                    pn = str(p.get("project") or p.get("projectPath") or "unknown")
                    st_p = str(p.get("status") or "").lower()
                    pr = proj_map.setdefault(pn, {"project": pn, "total": 0, "success": 0, "failed": 0, "canceled": 0, "running": 0})
                    pr["total"] += 1
                    if st_p == "success":
                        pr["success"] += 1
                    elif st_p == "failed":
                        pr["failed"] += 1
                        fails.append({
                            "id": p.get("pipelineId") or p.get("id"),
                            "projectId": p.get("projectId"),
                            "project": pn,
                            "ref": p.get("ref", ""),
                            "sha": str(p.get("sha") or "")[:8],
                            "createdAt": p.get("createdAt") or p.get("updatedAt") or "",
                            "webUrl": p.get("webUrl") or "",
                        })
                    elif st_p == "canceled":
                        pr["canceled"] += 1
                    elif st_p in ("running", "pending", "created"):
                        pr["running"] += 1
                proj_rows = []
                for pr in proj_map.values():
                    done = pr["success"] + pr["failed"]
                    pr["successRatePct"] = round((pr["success"] / done) * 100.0, 1) if done else 100.0
                    proj_rows.append(pr)
                proj_rows.sort(key=lambda x: (-x["failed"], x["successRatePct"], x["project"]))
                tot_done = sum(x["success"] + x["failed"] for x in proj_rows)
                tot_ok = sum(x["success"] for x in proj_rows)
                return ctx.ok(self, {
                    "summary": {
                        "pipelinesScanned": len(pls),
                        "failedCount": len(fails),
                        "projectsTracked": len(proj_rows),
                        "overallSuccessRatePct": round((tot_ok / tot_done) * 100.0, 1) if tot_done else 100.0,
                    },
                    "projects": proj_rows,
                    "recentFailures": fails[:30],
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "projects": [], "recentFailures": []})
        if parsed.path == "/v1/live/gitlab/mrs/audit" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab credentials not configured", "summary": {}, "mergeRequests": []})
            try:
                mr_res = gl_client.list_merge_requests(state="opened")
                now_dt = datetime.now(timezone.utc)
                mrs_out = []
                stale_cnt = draft_cnt = 0
                authors: dict[str, int] = {}
                for m in (mr_res.get("mergeRequests") or []):
                    upd = str(m.get("updatedAt") or "")
                    age_d = None
                    if upd:
                        try:
                            age_d = round((now_dt - datetime.fromisoformat(upd.replace("Z", "+00:00"))).total_seconds() / 86400.0, 1)
                        except ValueError:
                            age_d = None
                    title = str(m.get("title") or "")
                    is_draft = title.lower().startswith(("draft:", "wip:"))
                    is_stale = age_d is not None and age_d >= 7.0
                    if is_stale:
                        stale_cnt += 1
                    if is_draft:
                        draft_cnt += 1
                    au = str(m.get("author") or "unknown")
                    authors[au] = authors.get(au, 0) + 1
                    mrs_out.append({
                        "id": m.get("id"),
                        "iid": m.get("iid"),
                        "projectId": m.get("projectId"),
                        "title": title,
                        "author": au,
                        "sourceBranch": m.get("sourceBranch"),
                        "targetBranch": m.get("targetBranch"),
                        "webUrl": m.get("webUrl"),
                        "updatedAt": upd,
                        "ageDays": age_d,
                        "draft": is_draft,
                        "stale": is_stale,
                    })
                mrs_out.sort(key=lambda x: (not x["stale"], -(x["ageDays"] or 0.0)))
                return self._send(200, {
                    "available": True,
                    "checkedAt": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "summary": {
                        "openTotal": len(mrs_out),
                        "staleOver7d": stale_cnt,
                        "draftCount": draft_cnt,
                        "activeAuthors": len(authors),
                    },
                    "mergeRequests": mrs_out,
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "mergeRequests": []})
        if parsed.path == "/v1/live/gitlab/runners" and method == "GET":
            if not prom_base:
                return self._send(200, {"available": False, "reason": "prometheus_url not configured", "summary": {}, "runners": []})
            try:
                conc_rows = _query_prom_instant("gitlab_runner_concurrent") or []
                active_rows = _query_prom_instant("sum by (pod, instance) (gitlab_runner_jobs)") or []
                active_map = {str((r.get("metric") or {}).get("pod") or (r.get("metric") or {}).get("instance") or ""): int(round(prom_val(r))) for r in active_rows}
                runners_out = []
                for r in conc_rows:
                    m = r.get("metric") or {}
                    pod_nm = str(m.get("pod") or m.get("instance") or "runner")
                    slots = int(round(prom_val(r)))
                    runners_out.append({
                        "runner": pod_nm,
                        "namespace": str(m.get("namespace") or ""),
                        "concurrentSlots": slots,
                        "activeJobs": active_map.get(pod_nm, 0),
                    })
                runners_out.sort(key=lambda x: x["runner"])

                _pr = ctx.prom_scalar

                jobs_24h = _pr("sum(increase(gitlab_runner_jobs_total[24h]))")
                fail_24h = _pr("sum(increase(gitlab_runner_failed_jobs_total[24h]))")
                q_p90 = _pr("histogram_quantile(0.90, sum by (le) (rate(gitlab_runner_job_queue_duration_seconds_bucket[6h])))")
                j_tot = int(round(jobs_24h)) if jobs_24h is not None else 0
                j_fail = int(round(fail_24h)) if fail_24h is not None else 0
                pass_pct = round(((max(0, j_tot - j_fail)) / j_tot) * 100.0, 1) if j_tot > 0 else 100.0
                return ctx.ok(self, {
                    "summary": {
                        "runnerPools": len(runners_out),
                        "totalSlots": sum(x["concurrentSlots"] for x in runners_out),
                        "activeJobs": sum(x["activeJobs"] for x in runners_out),
                        "jobs24h": j_tot,
                        "failedJobs24h": j_fail,
                        "passRate24hPct": pass_pct,
                        "queueP90Seconds": round(q_p90, 1) if q_p90 is not None else None,
                    },
                    "runners": runners_out,
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "runners": []})
        if parsed.path == "/v1/live/gitlab/projects" and method == "GET":
            search = (parse_qs(parsed.query).get("search", [""])[0] or "").strip()
            return self._send(200, gl_client.list_projects(search=search))
        if parsed.path == "/v1/live/gitlab/merge-requests" and method == "GET":
            st_f = (parse_qs(parsed.query).get("state", ["opened"])[0] or "opened").strip()
            return self._send(200, gl_client.list_merge_requests(state=st_f))
        if parsed.path == "/v1/live/gitlab/pipelines" and method == "GET":
            pp = max(1, min(50, int((parse_qs(parsed.query).get("per_project", ["4"])[0] or "4"))))
            return self._send(200, gl_client.list_pipelines(per_project=pp))
        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "jobs" and method == "GET":
            pid_i, pipe_i = int(parts[4]), int(parts[5])
            if pid_i <= 0 or pipe_i <= 0:
                return self._send(400, {"error": "GitLab project_id and pipeline_id must be positive integers"})
            return self._send(200, gl_client.list_pipeline_jobs(pid_i, pipe_i))
        if len(parts) == 8 and parts[3] == "projects" and parts[5] == "jobs" and parts[7] == "trace" and method == "GET":
            pid_i, jid_i = int(parts[4]), int(parts[6])
            if pid_i <= 0 or jid_i <= 0:
                return self._send(400, {"error": "GitLab project_id and job_id must be positive integers"})
            return self._send(200, gl_client.get_job_trace(pid_i, jid_i))
        if parsed.path == "/v1/live/gitlab/registry/hygiene" and method == "GET":
            if not gl_client.available:
                return self._send(200, {"available": False, "reason": "GitLab API credentials not configured", "summary": {}, "repositories": []})
            try:
                reg_r = gl_client.list_registry_repositories(limit=100)
                imgs_r = k8s_client.list_running_images() if k8s_client.available else {"images": []}
                running_by_repo: dict[str, int] = {}
                for img in (imgs_r.get("images") or []):
                    raw_img = str(img.get("image") or "")
                    repo_part = raw_img.split("@", 1)[0]
                    if ":" in repo_part.split("/")[-1]:
                        repo_part = repo_part.rsplit(":", 1)[0]
                    running_by_repo[repo_part.lower()] = running_by_repo.get(repo_part.lower(), 0) + int(img.get("podCount") or 1)
                repos_out = []
                active_app = unused_app = cache_cnt = pods_sov = 0
                for r in (reg_r.get("repositories") or []):
                    loc = str(r.get("location") or "").lower()
                    pc = running_by_repo.get(loc, 0)
                    is_c = bool(r.get("isCache"))
                    if is_c:
                        st_r = "build-cache"
                        cache_cnt += 1
                    elif pc > 0:
                        st_r = "active-in-cluster"
                        active_app += 1
                        pods_sov += pc
                    else:
                        st_r = "unused-in-cluster"
                        unused_app += 1
                    repos_out.append({
                        "id": r.get("id"),
                        "projectId": r.get("projectId"),
                        "path": r.get("path"),
                        "location": r.get("location"),
                        "isCache": is_c,
                        "activeInCluster": pc > 0,
                        "activePodCount": pc,
                        "status": st_r,
                    })
                rank_r = {"unused-in-cluster": 0, "active-in-cluster": 1, "build-cache": 2}
                repos_out.sort(key=lambda x: (rank_r.get(x["status"], 9), x["path"]))
                return ctx.ok(self, {
                    "summary": {
                        "repositoriesTotal": len(repos_out),
                        "activeAppRepos": active_app,
                        "unusedAppRepos": unused_app,
                        "cacheRepos": cache_cnt,
                        "activeClusterPodsUsingRegistry": pods_sov,
                    },
                    "repositories": repos_out,
                })
            except Exception as exc:
                return self._send(200, {"available": False, "reason": str(exc), "summary": {}, "repositories": []})
        if parsed.path == "/v1/live/gitlab/registry" and method == "GET":
            reg = gl_client.list_registry_repositories()
            gc_info = {"metricsAvailable": False}
            if prom_base:
                try:
                    up_r = _query_prom_instant('up{job="gitlab-registry"}') or []
                    runs_r = _query_prom_instant("sum(registry_gc_runs_total)") or []
                    gc_info = {
                        "metricsAvailable": bool(up_r),
                        "registryUp": bool(up_r and float(up_r[0]["value"][1]) >= 1.0),
                        "onlineGcRunsTotal": int(float(runs_r[0]["value"][1])) if runs_r else 0,
                    }
                except Exception:
                    gc_info = {"metricsAvailable": False}
            reg["onlineGc"] = gc_info
            return self._send(200, reg)
        if len(parts) == 7 and parts[3] == "registry" and parts[6] == "tags" and method == "GET":
            return self._send(200, gl_client.list_registry_tags(int(parts[4]), int(parts[5])))
        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "retry" and method == "POST":
            _require_live_dev_or_admin()
            res = gl_client.retry_pipeline(int(parts[4]), int(parts[5]))
            plane._record_audit(
                actor, role, "live.gitlab.pipeline.retry", "cluster", "gitlab",
                f"project:{parts[4]}/pipeline:{parts[5]}", None, res, "allowed", "retried live GitLab CI pipeline", None,
            )
            plane.conn.commit()
            return self._send(200, res)
        if len(parts) == 7 and parts[3] == "pipelines" and parts[6] == "cancel" and method == "POST":
            _require_live_dev_or_admin()
            res = gl_client.cancel_pipeline(int(parts[4]), int(parts[5]))
            plane._record_audit(
                actor, role, "live.gitlab.pipeline.cancel", "cluster", "gitlab",
                f"project:{parts[4]}/pipeline:{parts[5]}", None, res, "allowed", "canceled live GitLab CI pipeline", None,
            )
            plane.conn.commit()
            return self._send(200, res)
        if len(parts) == 6 and parts[3] == "projects" and parts[5] == "pipeline" and method == "POST":
            _require_live_dev_or_admin()
            body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
            ref = str((body or {}).get("ref") or "main").strip()
            res = gl_client.trigger_pipeline(int(parts[4]), ref=ref)
            plane._record_audit(
                actor, role, "live.gitlab.pipeline.trigger", "cluster", "gitlab",
                f"project:{parts[4]}@{ref}", None, res, "allowed", f"triggered live GitLab CI pipeline #{res.get('pipelineId')}", None,
            )
            plane.conn.commit()
            return self._send(201, res)
        if parsed.path == "/v1/live/gitlab/module-mr" and method == "POST":
            _require_live_admin()
            _check_any_active_freeze("prod")
            body = self._read_json()
            res = gl_client.open_module_toggle_mr(
                str(body.get("module") or ""),
                str(body.get("values_toggle") or ""),
                enabled=_strict_bool(body, "enabled", True),
                actor=actor,
                target_branch=str(body.get("target_branch") or "main"),
            )
            plane._record_audit(actor, role, "live.gitlab.module_mr", "cluster", "live", res["sourceBranch"], None, res, "allowed", f"opened GitLab MR !{res['iid']} for platform module", None)
            plane.conn.commit()
            return self._send(201, res)
        if parsed.path == "/v1/live/gitlab/onboard-mr" and method == "POST":
            _require_live_dev_or_admin()
            _check_any_active_freeze("int")
            body = self._read_json()
            res = gl_client.open_app_onboarding_mr(
                body["project"],
                app_name=str(body.get("app_name") or ""),
                swirl_app_yaml=str(body.get("swirl_app_yaml") or ""),
                gitlab_ci_yaml=str(body.get("gitlab_ci_yaml") or ""),
                actor=actor,
                target_branch=str(body.get("target_branch") or "main"),
            )
            plane._record_audit(actor, role, "live.gitlab.onboard_mr", "cluster", "live", res["sourceBranch"], None, res, "allowed", f"opened GitLab onboarding MR !{res['iid']}", None)
            plane.conn.commit()
            return self._send(201, res)
        if parsed.path == "/v1/live/gitlab/observability-mr" and method == "POST":
            _require_live_dev_or_admin()
            _check_any_active_freeze("prod")
            body = self._read_json()
            res = gl_client.open_observability_mr(
                kind=str(body.get("kind") or ""),
                name=str(body.get("name") or ""),
                yaml_content=str(body.get("yaml") or ""),
                actor=actor,
                target_branch=str(body.get("target_branch") or "main"),
            )
            plane._record_audit(
                actor, role, "live.gitlab.observability_mr", "cluster", "live",
                res["sourceBranch"], None, res, "allowed",
                f"opened GitOps MR !{res['iid']} for {body.get('kind')}/{body.get('name')}", None,
            )
            plane.conn.commit()
            return self._send(201, res)
    return False


def _int_argocd(ctx, self, method, parsed, parts, principal) -> bool:
    plane = ctx.plane
    k8s_client = ctx.k8s_client
    webhook_transport = ctx.webhook_transport
    actor = principal["actor"]
    role = principal["role"]
    _require_live_admin = ctx.make_require_live_admin(principal)
    _check_any_active_freeze = ctx.check_any_active_freeze
    if parsed.path == "/v1/live/argocd/sync-policies" and method == "GET":
        apps_sp = (k8s_client.list_argocd_applications() if k8s_client.available else {})
        if not apps_sp.get("available"):
            return self._send(200, {"available": False, "reason": apps_sp.get("reason", "unavailable"), "summary": {}, "applications": []})
        rows_sp = []
        synced_c = healthy_c = auto_c = 0
        for a in (apps_sp.get("applications") or []):
            ss = str(a.get("syncStatus") or "Unknown")
            hs = str(a.get("healthStatus") or "Unknown")
            is_auto = bool(a.get("autoSync", True))
            if ss == "Synced":
                synced_c += 1
            if hs == "Healthy":
                healthy_c += 1
            if is_auto:
                auto_c += 1
            rows_sp.append({
                "name": str(a.get("name") or ""),
                "namespace": str(a.get("destinationNamespace") or a.get("namespace") or ""),
                "syncStatus": ss,
                "healthStatus": hs,
                "autoSync": is_auto,
                "revision": str(a.get("revision") or "")[:12],
            })
        tot_sp = len(rows_sp)
        return ctx.ok(self, {
            "summary": {
                "applicationsTotal": tot_sp,
                "syncedCount": synced_c,
                "healthyCount": healthy_c,
                "autoSyncCount": auto_c,
                "allSyncedAndHealthy": (synced_c == tot_sp and healthy_c == tot_sp),
            },
            "applications": rows_sp,
        })
    if parsed.path == "/v1/live/argocd/sync-outofsync" and method == "POST":
        _require_live_admin()
        body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
        dry_run = _strict_bool(body, "dryRun", False)
        include_unknown = _strict_bool(body, "includeUnknown", False)
        if not dry_run:
            _check_any_active_freeze("prod")
        argo_list = k8s_client.list_argocd_applications()
        allowed_statuses = {"OutOfSync", "Unknown"} if include_unknown else {"OutOfSync"}
        candidates = [
            a for a in (argo_list.get("applications") or [])
            if str(a.get("syncStatus") or "") in allowed_statuses
        ]
        if dry_run:
            return self._send(200, {
                "available": True,
                "dryRun": True,
                "candidateCount": len(candidates),
                "candidates": [{"name": a["name"], "syncStatus": a.get("syncStatus"), "healthStatus": a.get("healthStatus")} for a in candidates],
            })
        synced_apps, failed_apps = [], []
        for a in candidates:
            try:
                r_sync = k8s_client.sync_argocd_application(a["name"], actor=actor, trigger_sync=True)
                synced_apps.append({"name": a["name"], "revision": r_sync.get("revision") or a.get("revision")})
            except Exception as exc:
                failed_apps.append({"name": a["name"], "error": str(exc)})
        out_res = {
            "available": True,
            "dryRun": False,
            "syncedCount": len(synced_apps),
            "failedCount": len(failed_apps),
            "synced": synced_apps,
            "failed": failed_apps,
        }
        if synced_apps or failed_apps:
            plane._record_audit(
                actor, role, "live.argocd.sync_outofsync", "cluster", "live", "argocd",
                None, out_res, "allowed",
                f"batch synced {len(synced_apps)} OutOfSync Argo CD app(s) ({len(failed_apps)} failed)", None,
            )
            plane.conn.commit()
        if synced_apps:
            live_webhook_worker.dispatch_matching_webhooks(
                plane, event="deployment.started", env="prod",
                app=",".join(x["name"] for x in synced_apps), actor=actor,
                message=f"Batch Argo CD sync triggered for {len(synced_apps)} OutOfSync app(s)",
                transport=webhook_transport,
            )
        return self._send(200, out_res)
    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "details" and method == "GET":
        return self._send(200, k8s_client.get_argocd_application_details(parts[4]))
    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "sync" and method == "POST":
        _require_live_admin()
        _check_any_active_freeze("prod")
        body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
        res = k8s_client.sync_argocd_application(
            parts[4], actor=actor, trigger_sync=_strict_bool(body, "sync", True),
        )
        plane._record_audit(actor, role, "live.argocd.sync", "cluster", "live", parts[4], None, res, "allowed", "triggered live Argo CD hard refresh/sync", None)
        plane.conn.commit()
        live_webhook_worker.dispatch_matching_webhooks(
            plane, event="deployment.started", env="prod", app=parts[4], actor=actor,
            message=f"Argo CD sync triggered for {parts[4]}", transport=webhook_transport,
        )
        return self._send(200, res)
    if len(parts) == 6 and parts[2] == "argocd" and parts[3] == "applications" and parts[5] == "rollback" and method == "POST":
        _require_live_admin()
        _check_any_active_freeze("prod")
        body = self._read_json()
        res = k8s_client.rollback_argocd_application(parts[4], str(body.get("revision") or ""), actor=actor)
        plane._record_audit(actor, role, "live.argocd.rollback", "cluster", "live", parts[4], None, res, "allowed", f"rolled back Argo CD app to {res['rolledBackTo']}", None)
        plane.conn.commit()
        live_webhook_worker.dispatch_matching_webhooks(
            plane, event="deployment.started", env="prod", app=parts[4], actor=actor,
            message=f"Argo CD rollback to {res['rolledBackTo']} triggered for {parts[4]}", transport=webhook_transport,
        )
        return self._send(200, res)
    return False


def _int_ops(ctx, self, method, parsed, parts, principal) -> bool:
    plane = ctx.plane
    k8s_client = ctx.k8s_client
    gl_client = ctx.gl_client
    kc_client = ctx.kc_client
    vault_client = ctx.vault_client
    webhook_transport = ctx.webhook_transport
    actor = principal["actor"]
    role = principal["role"]
    _require_live_admin = ctx.make_require_live_admin(principal)
    _require_live_dev_or_admin = ctx.make_require_live_dev_or_admin(principal)
    _check_any_active_freeze = ctx.check_any_active_freeze
    if parsed.path == "/v1/live/jml/offboard" and method == "POST":
        _require_live_admin()
        body = self._read_json()
        target_email = str(body.get("email") or "").strip().lower()
        confirm_email = str(body.get("confirm_email") or "").strip().lower()
        if not target_email or confirm_email != target_email:
            raise ValueError("confirm_email must match leaver email verbatim")
        kc_res = kc_client.offboard_user_by_email(target_email, actor_email=actor)
        # Also revoke any Console SSH keys / API keys belonging to that user
        console_governance.ensure_governance_schema(plane)
        revoked_ssh = plane.conn.execute("DELETE FROM user_ssh_keys WHERE lower(actor) = ?", (target_email,)).rowcount
        now_iso = utc_now_iso()
        revoked_api = plane.conn.execute(
            "UPDATE api_keys SET revoked_at = ? WHERE revoked_at IS NULL AND lower(name) LIKE ?",
            (now_iso, f"%{target_email}%"),
        ).rowcount
        out = {
            "keycloak": kc_res,
            "gitlab": gl_client.offboard_user_by_email(target_email),
            "consoleKeysRevoked": {"sshKeys": revoked_ssh, "apiKeys": revoked_api},
        }
        plane._record_audit(actor, role, "live.jml.offboard", "cluster", "live", target_email, None, out, "allowed", "executed live JML leaver revocation", None)
        plane.conn.commit()
        return self._send(200, out)
    if len(parts) == 4 and parts[2] == "apply" and method == "GET":
        ns = (parse_qs(parsed.query).get("namespace", ["apps-int"])[0] or "apps-int").strip()
        return self._send(200, k8s_client.list_managed_resources(parts[3], ns))
    if len(parts) == 4 and parts[2] == "apply" and method == "POST":
        _require_live_admin()
        body = self._read_json()
        _check_any_active_freeze(body["namespace"])
        res = k8s_client.apply_namespaced_resource(parts[3], body["namespace"], body["manifest"])
        plane._record_audit(actor, role, f"live.apply.{parts[3]}", "cluster", "live", f"{res['namespace']}/{res['name']}", None, res, "allowed", f"applied live {parts[3]} to cluster", None)
        plane.conn.commit()
        return self._send(200, res)
    if len(parts) == 6 and parts[2] == "apply" and method == "DELETE":
        _require_live_admin()
        _check_any_active_freeze(parts[4])
        res = k8s_client.delete_managed_resource(parts[3], parts[4], parts[5])
        plane._record_audit(actor, role, f"live.delete.{parts[3]}", "cluster", "live", f"{res['namespace']}/{res['name']}", None, res, "allowed", f"deleted live {parts[3]} from cluster", None)
        plane.conn.commit()
        return self._send(200, res)
    if parts[2] == "db-access":
        if parsed.path == "/v1/live/db-access/roles" and method == "GET":
            return self._send(200, vault_client.list_db_access_roles())
        if parsed.path == "/v1/live/db-access/issue" and method == "POST":
            _require_live_dev_or_admin()
            body = self._read_json()
            try:
                res = vault_client.issue_db_access_credentials(
                    str(body.get("role") or ""),
                    actor=actor,
                    caller_role=role,
                )
            except live_vault_ops.LiveVaultError as exc:
                return self._send(exc.status_code, {"error": str(exc)})
            audit_safe = {k: v for k, v in res.items() if k != "password"}
            plane._record_audit(
                actor, role, "live.db_access.issue", "cluster", "live",
                res["role"], None, audit_safe, "allowed",
                f"minted {res['privilege']} short-lived PostgreSQL login {res['username']} on {res['database']}", None,
            )
            plane.conn.commit()
            return self._send(201, res)
    if parsed.path == "/v1/live/previews":
        if method == "GET":
            return self._send(200, k8s_client.list_ephemeral_preview_namespaces())
        if method == "POST":
            _require_live_dev_or_admin()
            _check_any_active_freeze("int")
            body = self._read_json()
            res = k8s_client.create_ephemeral_preview_namespace(
                str(body.get("app_name") or ""),
                _strict_int(body, "mr_number", 0),
                ttl_hours=_strict_int(body, "ttl_hours", 48),
                actor=actor,
            )
            plane._record_audit(actor, role, "live.preview.create", "cluster", "live", res["namespace"], None, res, "allowed", f"created live ephemeral preview namespace {res['namespace']}", None)
            plane.conn.commit()
            live_webhook_worker.dispatch_matching_webhooks(
                plane, event="preview.created", env="int", app=res["app"], actor=actor,
                message=f"Created ephemeral preview namespace {res['namespace']} (expires {res['expiresAt']})",
                transport=webhook_transport,
            )
            return self._send(201, res)
    if len(parts) == 4 and parts[2] == "previews" and method == "DELETE":
        _require_live_dev_or_admin()
        res = k8s_client.delete_ephemeral_preview_namespace(parts[3])
        plane._record_audit(actor, role, "live.preview.delete", "cluster", "live", res["namespace"], None, res, "allowed", f"deleted live ephemeral preview namespace {res['namespace']}", None)
        plane.conn.commit()
        live_webhook_worker.dispatch_matching_webhooks(
            plane, event="preview.removed", env="int", app=res["namespace"], actor=actor,
            message=f"Deleted ephemeral preview namespace {res['namespace']}",
            transport=webhook_transport,
        )
        return self._send(200, res)
    return False


_SECTION_HANDLERS = {
    "vault": _int_vault,
    "externalsecrets": _int_vault,
    "iam": _int_iam,
    "gitlab": _int_gitlab,
    "argocd": _int_argocd,
    "jml": _int_ops,
    "apply": _int_ops,
    "db-access": _int_ops,
    "previews": _int_ops,
}


def dispatch_live_integrations(ctx, self, method, parsed, parts, principal) -> bool:
    if len(parts) < 3:
        return False
    if ctx.dispatch_prom_get(_PROM_GET_ROUTES, self, method, parsed):
        return True
    handler_fn = _SECTION_HANDLERS.get(parts[2])
    if handler_fn is None:
        return False
    return bool(handler_fn(ctx, self, method, parsed, parts, principal))


def _prom_vault_credential_ages(ctx, parsed):
    now_ts = time.time()
    ts_rows = ctx.query_prom_instant("swirl_cloud_vault_secret_last_written_timestamp_seconds") or []
    ver_map = {
        (r.get("metric") or {}).get("path", ""): int(prom_val(r))
        for r in (ctx.query_prom_instant("swirl_cloud_vault_secret_version") or [])
    }
    secrets_out = []
    for r in ts_rows:
        path_str = str((r.get("metric") or {}).get("path") or "")
        ts_val = prom_val(r)
        age_days = round((now_ts - ts_val) / 86400.0, 1) if ts_val > 0 else None
        iso_str = datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts_val > 0 else ""
        st_lbl = "fresh" if (age_days is not None and age_days < 90) else ("aging" if (age_days is not None and age_days < 300) else "rotation-due")
        secrets_out.append({
            "path": path_str,
            "version": ver_map.get(path_str),
            "lastRotatedIso": iso_str,
            "ageDays": age_days,
            "status": st_lbl,
        })
    secrets_out.sort(key=lambda x: -(x["ageDays"] or 0.0))
    return {
        "summary": {
            "total": len(secrets_out),
            "fresh": sum(1 for s in secrets_out if s["status"] == "fresh"),
            "aging": sum(1 for s in secrets_out if s["status"] == "aging"),
            "rotationDue": sum(1 for s in secrets_out if s["status"] == "rotation-due"),
            "oldestDays": secrets_out[0]["ageDays"] if secrets_out else None,
        },
        "secrets": secrets_out,
    }


def _prom_vault_mounts(ctx, parsed):
    _vq = ctx.prom_scalar
    act = _vq("max(vault_core_active)")
    unsealed = _vq("max(vault_core_unsealed)")
    leases = _vq("sum(vault_expire_num_leases)")
    tokens = _vq("sum(vault_token_count)")
    gor = _vq("max(vault_runtime_num_goroutines)")
    aud_fail = _vq("sum(vault_audit_log_request_failure)")
    enc_est = _vq("sum(vault_barrier_estimated_encryptions)")
    return {
        "status": "healthy" if (unsealed is None or unsealed >= 1.0) and (aud_fail or 0) == 0 else "degraded",
        "telemetry": {
            "active": bool(act >= 1.0) if act is not None else None,
            "unsealed": bool(unsealed >= 1.0) if unsealed is not None else None,
            "activeLeases": int(round(leases)) if leases is not None else None,
            "tokenCount": int(round(tokens)) if tokens is not None else None,
            "goroutines": int(round(gor)) if gor is not None else None,
            "auditFailures": int(round(aud_fail)) if aud_fail is not None else 0,
            "barrierEncryptions": int(round(enc_est)) if enc_est is not None else None,
        },
    }


def _prom_argocd_metrics(ctx, parsed):
    _pa = ctx.prom_scalar

    rec_rate = _pa("sum(rate(argocd_app_reconcile_count[5m]))")
    rec_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_app_reconcile_bucket[15m])))")
    git_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_git_request_duration_seconds_bucket[15m])))")
    git_fail_24h = _pa("sum(increase(argocd_git_lsremote_fail_total[24h]))")
    k8s_p95 = _pa("histogram_quantile(0.95, sum by (le) (rate(argocd_kubectl_request_duration_seconds_bucket[15m])))")
    syncs_ok, syncs_fail = 0, 0
    for r in (ctx.query_prom_instant("sum by (phase) (increase(argocd_app_sync_total[24h]))") or []):
        ph = str((r.get("metric") or {}).get("phase") or "").lower()
        cnt = int(round(prom_val(r)))
        if ph == "succeeded":
            syncs_ok += cnt
        elif ph in ("failed", "error"):
            syncs_fail += cnt
    return {
        "summary": {
            "reconcilePerSec": round(rec_rate, 3) if rec_rate is not None else 0.0,
            "reconcileP95Seconds": round(rec_p95, 2) if rec_p95 is not None else None,
            "gitFetchP95Ms": round(git_p95 * 1000.0, 1) if git_p95 is not None else None,
            "kubectlP95Ms": round(k8s_p95 * 1000.0, 1) if k8s_p95 is not None else None,
            "syncsSucceeded24h": syncs_ok,
            "syncsFailed24h": syncs_fail,
            "gitFailures24h": int(round(git_fail_24h)) if git_fail_24h is not None else 0,
        },
    }


_PROM_GET_ROUTES = {
    "/v1/live/vault/credential-ages": (_prom_vault_credential_ages, {"secrets": [], "summary": {}}),
    "/v1/live/vault/mounts": (_prom_vault_mounts, {"telemetry": {}}),
    "/v1/live/argocd/metrics": (_prom_argocd_metrics, {"summary": {}}),
}
