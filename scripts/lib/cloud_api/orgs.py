#!/usr/bin/env python3
"""Organization-scoped governance, Data Act exit, HYOK, support-access, and auditor-room routes (/v1/orgs/*)."""

from __future__ import annotations

from datetime import date, datetime, timezone

from cloud_validation import sha256_canonical_json

import auditor_room
import cloud_control_plane as cp
import cloud_rate_card
import cloud_tofu
import console_governance
import cozystack_driver
import data_act_exit
import jml_lifecycle
import live_k8s_ops
import live_vault_ops
import operator_transparency_log as otl
from cloud_api.common import _strict_bool, _strict_float, _strict_int


def _require_org_scope(principal, target_org: str) -> None:
    if principal.get("org_id") and principal["org_id"] != target_org:
        raise cp.AuthorizationError("API key is scoped to another organization")


def _require_no_project_scope(principal, message: str) -> None:
    if principal.get("project_id"):
        raise cp.AuthorizationError(message)


def _resolve_export_projects(plane, target_org: str, principal, proj_filter) -> tuple[str | None, list[str]]:
    actor, role = principal["actor"], principal["role"]
    scoped_proj = principal.get("project_id")
    if scoped_proj and proj_filter and proj_filter != scoped_proj:
        raise cp.AuthorizationError("API key is scoped to another project")
    directory = plane.list_directory(org_id=target_org, project_id=scoped_proj, actor=actor, role=role)
    projects = []
    for o in directory.get("organizations") or []:
        if o["org_id"] == target_org:
            projects = [p["project_id"] for p in o.get("projects") or []]
    if scoped_proj:
        return scoped_proj, [scoped_proj]
    if proj_filter and proj_filter not in projects:
        projects.append(proj_filter)
    return scoped_proj, projects


def _collect_data_act_export(plane, target_org: str, principal, body: dict, *, include_manifests: bool = False):
    actor, role = principal["actor"], principal["role"]
    eff_raw = body.get("effective_date")
    eff_date = date.fromisoformat(str(eff_raw)) if eff_raw else datetime.now(timezone.utc).date()
    schedule = data_act_exit.validate_and_render_switching_schedule(
        org_id=target_org,
        notice_days=_strict_int(body, "notice_days", 30),
        transition_days=_strict_int(body, "transition_days", 30),
        extended_transition_reason=body.get("extended_transition_reason"),
        post_exit_retrieval_days=_strict_int(body, "post_exit_retrieval_days", 30),
        switching_fee_eur=_strict_float(body, "switching_fee_eur", 0.0),
        egress_fee_eur=_strict_float(body, "egress_fee_eur", 0.0),
        effective_date=eff_date,
    )
    scoped_proj, projects = _resolve_export_projects(plane, target_org, principal, body.get("project_id"))
    exported_resources, hcl_blocks, manifest_docs, quotas_map = [], [], [], {}
    for pid in projects:
        if include_manifests:
            quotas_map[pid] = plane.get_quota(target_org, pid)
        res_list = plane.list_resources(target_org, pid, actor=actor, role=role)
        exported_resources.extend(res_list)
        if res_list:
            hcl_blocks.append(f"# --- Project: {target_org}/{pid} ---\n" + cloud_tofu.render_opentofu(target_org, pid, res_list))
            if include_manifests:
                for r in res_list:
                    sz = plane._size_entry(r["kind"], r["size"])
                    manifest_docs.extend(cozystack_driver._dump_doc(doc) for doc in cozystack_driver.render_manifests(r, sz))
    return eff_date, schedule, scoped_proj, projects, exported_resources, hcl_blocks, manifest_docs, quotas_map


def _org_jml(ctx, self, method, parts, principal, target_org: str) -> bool:
    if len(parts) != 5 or parts[4] != "plan" or method != "POST":
        return False
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
    body = self._read_json()
    ev_type = str(body.get("event") or "joiner").lower()
    emp = {"employee_id": body.get("employee_id") or "EMP-100", "email": body["email"]}
    if ev_type == "joiner":
        plan = jml_lifecycle.plan_joiner(emp, role=body.get("role", "engineer"))
    elif ev_type == "mover":
        plan = jml_lifecycle.plan_mover(emp, old_role=body["old_role"], new_role=body["new_role"])
    elif ev_type == "leaver":
        plan = jml_lifecycle.plan_leaver(
            emp,
            owned_projects=body.get("owned_projects") or [],
            owned_files=body.get("owned_files") or [],
            successor_email=body.get("successor_email"),
            active_sessions=_strict_int(body, "active_sessions", 0),
            active_api_keys=body.get("active_api_keys") or [],
            active_ssh_certs=body.get("active_ssh_certs") or [],
        )
    else:
        raise ValueError("event must be 'joiner', 'mover', or 'leaver'")
    return self._send(200, plan)


def _org_data_act(ctx, self, method, parts, principal, target_org: str) -> bool:
    if len(parts) != 5 or method != "POST" or parts[4] not in ("exit", "exit-bundle"):
        return False
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if parts[4] == "exit":
        plane._enforce(actor, role, "resource.list", target_org, "platform", allowed_actions=allowed_actions)
        body = self._read_json()
        _, schedule, _, _, exported_resources, hcl_blocks, _, _ = _collect_data_act_export(
            plane, target_org, principal, body, include_manifests=False,
        )
        return self._send(200, {
            "schedule": schedule,
            "resource_count": len(exported_resources),
            "resources": exported_resources,
            "opentofu_hcl": "\n\n".join(hcl_blocks),
        })
    if role not in ("owner", "admin"):
        raise cp.AuthorizationError(f"Role {role!r} cannot export signed org exit bundles; owner or admin required")
    plane._enforce(actor, role, "resource.list", target_org, "platform", allowed_actions=allowed_actions)
    plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
    body = self._read_json()
    eff_date, schedule, scoped_proj, projects, exported_resources, hcl_blocks, manifest_docs, quotas_map = (
        _collect_data_act_export(plane, target_org, principal, body, include_manifests=True)
    )
    if scoped_proj:
        q_sql = (
            "SELECT id, timestamp, actor, role, action, org_id, project_id, resource_id, result, reason "
            "FROM audit_events WHERE org_id=? AND project_id=? ORDER BY timestamp DESC LIMIT 500"
        )
        q_params = (target_org, scoped_proj)
    else:
        q_sql = (
            "SELECT id, timestamp, actor, role, action, org_id, project_id, resource_id, result, reason "
            "FROM audit_events WHERE org_id=? ORDER BY timestamp DESC LIMIT 500"
        )
        q_params = (target_org,)
    org_events = [dict(r) for r in plane.conn.execute(q_sql, q_params).fetchall()]
    tar_bytes, manifest = data_act_exit.build_org_exit_tarball(
        org_id=target_org,
        schedule=schedule,
        projects=projects,
        resources=exported_resources,
        opentofu_hcl="\n\n".join(hcl_blocks),
        manifests_yaml="\n---\n".join(manifest_docs),
        quotas=quotas_map,
        rate_card=cloud_rate_card.audit_summary(cloud_rate_card.snapshot(plane.conn, plane.catalog_path)),
        audit_events=org_events,
    )
    plane._record_audit(
        actor, role, "org.data_act.exit_bundle", target_org, "platform", target_org,
        None, {"bundleSha256": manifest["bundleSha256"], "resourceCount": manifest["resourceCount"], "bytes": len(tar_bytes)},
        "allowed", "exported EU Data Act zero-fee portability bundle", None,
    )
    plane.conn.commit()
    safe_org = "".join(c if (c.isalnum() or c in "-_") else "-" for c in target_org).strip("-") or "org"
    fname = f"swirl-exit-{safe_org}-{eff_date.isoformat()}.tar.gz"
    return self._send_bytes(
        200,
        tar_bytes,
        content_type="application/gzip",
        extra_headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "X-Swirl-Exit-Sha256": manifest["bundleSha256"],
        },
    )


def _sync_support_grant_rbac(k8s_client, grant: dict, *, approve: bool, namespace: str = "apps-int"):
    if not k8s_client.available:
        return None
    try:
        if approve:
            return k8s_client.create_support_access_rolebinding(
                grant["id"], namespace, grant["vendor_engineer"],
                expires_at=grant["expires_at"], ticket_ref=grant.get("ticket_ref", ""),
            )
        return k8s_client.delete_support_access_rolebinding(grant["id"])
    except live_k8s_ops.LiveK8sError as exc:
        return {"error": str(exc)}


def _org_support_access(ctx, self, method, parts, principal, target_org: str) -> bool:
    plane, k8s_client = ctx.plane, ctx.k8s_client
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    proj_err = "Project-scoped API keys cannot manage organization support access grants"
    if len(parts) == 4 and method == "GET":
        return self._send(200, {"items": console_governance.list_support_grants(plane, org_id=target_org, actor=actor, role=role, allowed_actions=allowed_actions)})
    if len(parts) == 4 and method == "POST":
        _require_no_project_scope(principal, proj_err)
        body = self._read_json()
        g = console_governance.request_support_grant(
            plane, org_id=target_org,
            vendor_engineer=body["vendor_engineer"],
            ticket_ref=body["ticket_ref"],
            scope=body["scope"],
            ttl_minutes=_strict_int(body, "ttl_minutes", 120),
            actor=actor, role=role, allowed_actions=allowed_actions,
        )
        return self._send(201, {"grant": g})
    if len(parts) == 6 and parts[5] == "approve" and method == "POST":
        _require_no_project_scope(principal, proj_err)
        body = self._read_json() if int(self.headers.get("Content-Length") or "0") > 0 else {}
        g = console_governance.approve_support_grant(plane, org_id=target_org, grant_id=parts[4], actor=actor, role=role, allowed_actions=allowed_actions)
        live_rbac = _sync_support_grant_rbac(k8s_client, g, approve=True, namespace=str(body.get("namespace") or "apps-int").strip())
        return self._send(200, {"grant": g, "live_rbac": live_rbac})
    if len(parts) == 6 and parts[5] == "revoke" and method == "POST":
        _require_no_project_scope(principal, proj_err)
        g = console_governance.revoke_support_grant(plane, org_id=target_org, grant_id=parts[4], actor=actor, role=role, allowed_actions=allowed_actions)
        live_rbac_revoked = _sync_support_grant_rbac(k8s_client, g, approve=False)
        return self._send(200, {"grant": g, "live_rbac_revoked": live_rbac_revoked})
    return False


def _call_vault_hyok(vault_client, fn):
    if not vault_client.available:
        return None
    try:
        return fn()
    except live_vault_ops.LiveVaultError as exc:
        return {"available": True, "error": str(exc)}


def _org_hyok(ctx, self, method, parts, principal, target_org: str) -> bool:
    plane, vault_client = ctx.plane, ctx.vault_client
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    proj_err = "Project-scoped API keys cannot manage organization HYOK KMS bindings"
    if len(parts) == 4 and method == "GET":
        binding = console_governance.get_hyok_binding(plane, org_id=target_org, actor=actor, role=role, allowed_actions=allowed_actions)
        return self._send(200, {"binding": binding, "live_vault_key": _call_vault_hyok(vault_client, lambda: vault_client.get_hyok_transit_key(target_org))})
    if len(parts) == 4 and method == "PUT":
        _require_no_project_scope(principal, proj_err)
        body = self._read_json()
        b = console_governance.bind_hyok_kms(
            plane, org_id=target_org,
            provider_type=body["provider_type"],
            kms_endpoint=body["kms_endpoint"],
            key_ref=body["key_ref"],
            actor=actor, role=role, allowed_actions=allowed_actions,
        )
        return self._send(200, {"binding": b, "live_vault_key": _call_vault_hyok(vault_client, lambda: vault_client.ensure_hyok_transit_key(target_org))})
    if len(parts) == 5 and parts[4] in ("withdraw", "restore") and method == "POST":
        _require_no_project_scope(principal, proj_err)
        body = self._read_json()
        is_withdraw = parts[4] == "withdraw"
        b = console_governance.set_hyok_status(
            plane, org_id=target_org, new_status=("withdrawn" if is_withdraw else "active"),
            reason=body.get("reason", ""), actor=actor, role=role, allowed_actions=allowed_actions,
        )
        live_vk = _call_vault_hyok(
            vault_client,
            lambda: (vault_client.withdraw_hyok_transit_key(target_org) if is_withdraw else vault_client.restore_hyok_transit_key(target_org)),
        )
        return self._send(200, {"binding": b, "live_vault_key": live_vk})
    return False


def _build_auditor_room_bundle(ctx, target_org: str, actor: str, body: dict) -> dict:
    today_s = datetime.now(timezone.utc).date().isoformat()
    as_of = str(body.get("as_of") or today_s)
    next_year = f"{int(as_of[:4]) + 1}-06-01"
    policies = body.get("policies") or [
        {"id": "POL-ISP", "title": "Information Security Policy", "version": "2.1", "approved_by": actor, "total_staff": 12, "accepted_staff": 12},
        {"id": "POL-ACC", "title": "Access Control & MFA Policy", "version": "1.4", "approved_by": actor, "total_staff": 12, "accepted_staff": 12},
    ]
    people = body.get("people") or {"leaver_revocation_sla_hours": 4.0, "max_observed_leaver_hours": 1.5, "joiners_trained_pct": 100.0}
    suppliers = body.get("suppliers") or [
        {"name": "EU Bare-Metal Datacenter", "data_class": "infrastructure", "certificate": "ISO 27001 + Tier III", "review_due_date": next_year},
    ]
    risks = body.get("risks") or [
        {"id": "RSK-01", "title": "Single-region hardware outage", "owner": actor, "review_due_date": next_year},
    ]
    gov = auditor_room.evaluate_governance_registers(
        as_of=as_of, policies=policies, people=people, suppliers=suppliers, risks=risks,
    )
    raw_ctrl = ctx.load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
    bundle = {
        "schemaVersion": 1,
        "org_id": target_org,
        "generated_at": cp.iso(None),
        "generated_by": actor,
        "governance": gov,
        "control_count": len(raw_ctrl.get("controls") or []),
        "frameworks": raw_ctrl.get("frameworks") or {},
        "live_compliance": ctx.fetch_live_compliance(),
    }
    bundle["manifestSha256"] = sha256_canonical_json(bundle)
    return bundle


def _org_auditor_room_tokens(ctx, self, method, parts, principal, target_org: str) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5 and method == "GET":
        plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
        return self._send(200, {"items": auditor_room.list_auditor_tokens(plane, org_id=target_org)})
    if len(parts) == 5 and method == "POST":
        _require_no_project_scope(principal, "Project-scoped API keys cannot manage organization Auditor's Room tokens")
        if role not in ("admin", "owner"):
            raise cp.AuthorizationError("Only organization owners/admins may issue Auditor's Room tokens")
        plane._enforce(actor, role, "api_key.create", target_org, "platform", allowed_actions=allowed_actions)
        body = self._read_json()
        tok = auditor_room.create_auditor_token(
            plane,
            org_id=target_org,
            label=str(body.get("label") or ""),
            auditor_email=str(body.get("auditor_email") or ""),
            ttl_days=_strict_int(body, "ttl_days", 14),
            actor=actor,
        )
        plane._record_audit(actor, role, "auditor_room.token.create", target_org, "platform", tok["id"], None, {"label": tok["label"], "auditor_email": tok["auditor_email"], "expires_at": tok["expires_at"]}, "allowed", "issued read-only Auditor's Room token", None)
        plane.conn.commit()
        return self._send(201, {"token": tok})
    if len(parts) == 6 and method == "DELETE":
        _require_no_project_scope(principal, "Project-scoped API keys cannot manage organization Auditor's Room tokens")
        if role not in ("admin", "owner"):
            raise cp.AuthorizationError("Only organization owners/admins may revoke Auditor's Room tokens")
        plane._enforce(actor, role, "api_key.revoke", target_org, "platform", allowed_actions=allowed_actions)
        res = auditor_room.revoke_auditor_token(plane, org_id=target_org, token_id=parts[5])
        plane._record_audit(actor, role, "auditor_room.token.revoke", target_org, "platform", parts[5], None, res, "allowed", "revoked Auditor's Room token", None)
        plane.conn.commit()
        return self._send(200, res)
    return False


def _org_auditor_room_qa(ctx, self, method, parts, principal, target_org: str) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if len(parts) == 5 and method == "GET":
        plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
        return self._send(200, {"items": auditor_room.list_qa(plane, org_id=target_org)})
    if len(parts) == 7 and parts[6] == "answer" and method == "POST":
        _require_no_project_scope(principal, "Project-scoped API keys cannot answer organization Auditor's Room questions")
        if role not in ("admin", "owner", "operator"):
            raise cp.AuthorizationError("Only admins/operators may answer Auditor's Room questions")
        if allowed_actions is not None and "resource.update" not in allowed_actions:
            raise cp.AuthorizationError("API key allowed_actions does not permit answering Auditor's Room questions")
        body = self._read_json()
        ans = auditor_room.answer_question(
            plane, org_id=target_org, qa_id=parts[5], answer=str(body.get("answer") or ""), answered_by=actor,
        )
        plane._record_audit(actor, role, "auditor_room.qa.answer", target_org, "platform", parts[5], None, ans, "allowed", "answered Auditor's Room question", None)
        plane.conn.commit()
        return self._send(200, {"qa": ans})
    return False


def _org_auditor_room(ctx, self, method, parts, principal, target_org: str) -> bool:
    if len(parts) >= 5 and parts[4] == "tokens":
        return _org_auditor_room_tokens(ctx, self, method, parts, principal, target_org)
    if len(parts) >= 5 and parts[4] == "qa":
        return _org_auditor_room_qa(ctx, self, method, parts, principal, target_org)
    if len(parts) == 4 and method == "POST":
        ctx.plane._enforce(principal["actor"], principal["role"], "audit.read", target_org, "platform", allowed_actions=principal.get("allowed_actions"))
        return self._send(200, _build_auditor_room_bundle(ctx, target_org, principal["actor"], self._read_json()))
    return False


def _org_transparency_log(ctx, self, method, principal, target_org: str) -> bool:
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if method == "GET":
        plane._enforce(actor, role, "audit.read", target_org, "platform", allowed_actions=allowed_actions)
        return self._send(200, otl.export_customer_log(plane, target_org))
    if method == "POST":
        if principal.get("org_id"):
            raise cp.AuthorizationError("Project-scoped keys cannot write operator transparency entries")
        plane._enforce(actor, role, "org.suspend", target_org, "platform", allowed_actions=allowed_actions)
        body = self._read_json()
        entry = otl.record_operator_action(
            plane,
            org_id=target_org,
            operator=body.get("operator", actor),
            action=body["action"],
            target_resource=body["target_resource"],
            reason_or_ticket=body["reason_or_ticket"],
            project_id=body.get("project_id", "platform"),
            host_name=body.get("host_name", "control-plane"),
            consent_approval_id=body.get("consent_approval_id"),
            emergency_breakglass=_strict_bool(body, "emergency_breakglass", False),
        )
        return self._send(201, {"entry": entry})
    return False


def _org_policy_route(plane, self, method, principal, target_org: str) -> bool:
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    if method == "GET":
        plane._enforce(actor, role, "quota.read", target_org, "platform", allowed_actions=allowed_actions)
        return self._send(200, plane.get_org_order_policy(target_org))
    if method == "PUT":
        _require_no_project_scope(principal, "Project-scoped API keys cannot modify organization spending policies")
        body = self._read_json()
        return self._send(200, plane.set_org_order_policy(
            target_org,
            monthly_ceiling_eur=body.get("monthly_ceiling_eur"),
            dual_approval_threshold_eur=body.get("dual_approval_threshold_eur"),
            actor=actor, role=role, allowed_actions=allowed_actions,
        ))
    return False


def _org_suspend_action(plane, self, action: str, principal: dict, target_org: str) -> bool:
    if principal.get("org_id"):
        raise cp.AuthorizationError("Project-scoped API keys cannot perform platform org actions")
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    body = self._read_json()
    if action == "suspend":
        return self._send(200, plane.suspend_organization(
            target_org, reason=body.get("reason", "policy-action"),
            actor=actor, role=role, allowed_actions=allowed_actions,
        ))
    return self._send(200, plane.unsuspend_organization(
        target_org, actor=actor, role=role, allowed_actions=allowed_actions,
    ))


def _org_admin_actions(ctx, self, method, parts, principal, target_org: str) -> bool:
    if len(parts) != 4:
        return False
    plane = ctx.plane
    actor, role, allowed_actions = principal["actor"], principal["role"], principal.get("allowed_actions")
    action = parts[3]
    if action == "transparency-log":
        return _org_transparency_log(ctx, self, method, principal, target_org)
    if action == "quotas" and method == "GET":
        plane._enforce(actor, role, "quota.read", target_org, "platform", allowed_actions=allowed_actions)
        return self._send(200, plane.get_org_quota_rollup(target_org))
    if action == "policy":
        return _org_policy_route(plane, self, method, principal, target_org)
    if method == "POST" and action in ("suspend", "unsuspend"):
        return _org_suspend_action(plane, self, action, principal, target_org)
    return False


_ORG_SECTION_HANDLERS = {
    "jml": _org_jml,
    "data-act": _org_data_act,
    "support-access": _org_support_access,
    "hyok": _org_hyok,
    "auditor-room": _org_auditor_room,
    "transparency-log": _org_admin_actions,
    "quotas": _org_admin_actions,
    "policy": _org_admin_actions,
    "suspend": _org_admin_actions,
    "unsuspend": _org_admin_actions,
}


def dispatch_orgs(ctx, self, method, parsed, parts, principal) -> bool:
    if len(parts) < 4 or parts[0] != "v1" or parts[1] != "orgs":
        return False
    handler = _ORG_SECTION_HANDLERS.get(parts[3])
    if handler is None:
        return False
    target_org = parts[2]
    _require_org_scope(principal, target_org)
    return handler(ctx, self, method, parts, principal, target_org)
