#!/usr/bin/env python3
"""Platform, AI, FinOps, compliance, fleet, branding, and host routes for Swirl Cloud API."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import re
from urllib.parse import parse_qs

import ai_gateway_policy
import cloud_ai_gateway
import cloud_catalog_packages
import cloud_control_plane as cp
import cloud_fleet
import cloud_rate_card
import cloud_sizes
import console_governance
import cozystack_driver
import live_k8s_ops
import office_hours
import oscal
import partner_branding
import ssh_ca_broker
from cloud_api.common import RouteContext, _strict_bool, _strict_float, _strict_int

_PLATFORM_PREFIXES = frozenset({
    "me",
    "partner",
    "fleet",
    "compliance",
    "apps",
    "observability",
    "ai",
    "catalog",
    "finops",
    "migrations",
    "directory",
    "hosts",
})


def dispatch_platform_routes(ctx: RouteContext, handler, method: str, parsed, parts: list[str], principal: dict) -> bool:
    """Dispatch platform-scoped /v1/{me,partner,fleet,compliance,apps,observability,ai,catalog,finops,migrations,directory,hosts}/* routes."""
    if len(parts) < 2 or parts[0] != "v1" or parts[1] not in _PLATFORM_PREFIXES:
        return False

    plane = ctx.plane
    k8s_client = ctx.k8s_client
    actor = principal["actor"]
    role = principal["role"]
    allowed_actions = principal.get("allowed_actions")
    sec = parts[1]

    if sec == "me":
        if parsed.path == "/v1/me/ssh-keys":
            if method == "GET":
                return bool(handler._send(200, {"items": console_governance.list_user_ssh_keys(plane, actor=actor)}))
            if method == "POST":
                if allowed_actions is not None and not (set(allowed_actions) & (cp.WRITE_ACTIONS | cp.ADMIN_ACTIONS)):
                    raise cp.AuthorizationError("Read-only API key cannot add SSH keys")
                body = handler._read_json()
                k = console_governance.add_user_ssh_key(plane, actor=actor, name=body["name"], public_key=body["public_key"])
                return bool(handler._send(201, {"key": k}))
        if len(parts) == 4 and parts[2] == "ssh-keys" and method == "DELETE":
            if allowed_actions is not None and not (set(allowed_actions) & (cp.WRITE_ACTIONS | cp.ADMIN_ACTIONS)):
                raise cp.AuthorizationError("Read-only API key cannot delete SSH keys")
            return bool(handler._send(200, console_governance.delete_user_ssh_key(plane, actor=actor, key_id=parts[3])))
        if parsed.path == "/v1/me/ssh-ca/validate" and method == "POST":
            body = handler._read_json()
            # Always derive group eligibility strictly from the authenticated principal, never caller body.
            groups = (
                ["platform-admins"]
                if (not principal.get("org_id") and role in ("admin", "owner", "operator"))
                else ["developers"]
            )
            validated = ssh_ca_broker.validate_certificate_request(
                username=actor,
                groups=groups,
                principals=body.get("principals") or ["ubuntu"],
                ttl_seconds=_strict_int(body, "ttl_seconds", 28800),
                allow_root_principal=_strict_bool(body, "allow_root_principal", False),
            )
            cli = (
                f"vault write -field=signed_key ssh-client-signer/sign/platform-admin "
                f"public_key=@~/.ssh/id_ed25519.pub valid_principals={','.join(validated['principals'])} "
                f"ttl={validated['ttl_seconds']}s > ~/.ssh/id_ed25519-cert.pub"
            )
            return bool(handler._send(200, {"request": validated, "vault_cli": cli}))
        return False

    if sec == "partner":
        if parsed.path == "/v1/partner/branding/compile" and method == "POST":
            body = handler._read_json()
            return bool(handler._send(200, partner_branding.compile_partner_branding(body)))
        if parsed.path == "/v1/partner/branding/apply":
            if principal.get("org_id") or role not in ("admin", "owner"):
                raise cp.AuthorizationError("Only platform admins/owners may change runtime Console branding")
            plane._enforce(actor, role, "org_policy.set", "platform", "branding", allowed_actions=allowed_actions)
            if method == "PUT":
                body = handler._read_json()
                applied = partner_branding.apply_runtime_branding(plane, body, actor=actor)
                kc_sync = {"synced": False, "reason": "live_k8s_unavailable"}
                if k8s_client.available:
                    try:
                        kc_css = partner_branding.render_keycloak_override_css(
                            primary_color=applied["primaryColor"],
                            accent_color=applied["accentColor"],
                            brand_name=applied["brandName"],
                        )
                        kc_sync = k8s_client.update_keycloak_partner_theme_css(kc_css)
                    except (live_k8s_ops.LiveK8sError, partner_branding.BrandingError) as exc:
                        kc_sync = {"synced": False, "error": str(exc)}
                applied["keycloak_theme_sync"] = kc_sync
                plane._record_audit(actor, role, "partner.branding.apply", "cluster", "live", applied["slug"], None, applied, "allowed", "applied live partner branding", None)
                plane.conn.commit()
                return bool(handler._send(200, applied))
            if method == "DELETE":
                res = partner_branding.reset_runtime_branding(plane)
                kc_sync = {"synced": False, "reason": "live_k8s_unavailable"}
                if k8s_client.available:
                    try:
                        kc_sync = k8s_client.update_keycloak_partner_theme_css(
                            partner_branding.DEFAULT_KEYCLOAK_PARTNER_CSS
                        )
                    except live_k8s_ops.LiveK8sError as exc:
                        kc_sync = {"synced": False, "error": str(exc)}
                res["keycloak_theme_sync"] = kc_sync
                plane._record_audit(actor, role, "partner.branding.reset", "cluster", "live", "default", None, res, "allowed", "reset live partner branding to default", None)
                plane.conn.commit()
                return bool(handler._send(200, res))
        return False

    if sec == "fleet":
        if parsed.path == "/v1/fleet/enroll" and method == "POST":
            if principal.get("org_id") or role not in ("admin", "owner", "operator"):
                raise cp.AuthorizationError("Only platform admins/operators may enroll fleet clusters")
            if allowed_actions is not None and "host.enroll" not in allowed_actions:
                raise cp.AuthorizationError("API key allowed_actions does not permit fleet cluster enrollment")
            body = handler._read_json()
            enrolled = cloud_fleet.enroll_installation(
                plane,
                installation_id=str(body.get("installation_id") or "").strip(),
                partner_id=str(body.get("partner_id") or "").strip(),
                actor=actor,
            )
            plane._record_audit(actor, role, "fleet.cluster.enroll", "cluster", "live", enrolled["installation_id"], None, {"partner_id": enrolled["partner_id"]}, "allowed", "enrolled fleet installation with HMAC heartbeat key", None)
            plane.conn.commit()
            return bool(handler._send(201, enrolled))
        if len(parts) == 3:
            if principal.get("org_id"):
                raise cp.AuthorizationError("Project-scoped API keys cannot access partner fleet telemetry")
            if parts[2] == "heartbeats" and method == "POST":
                plane._enforce(actor, role, "host.enroll", "platform", "platform", allowed_actions=allowed_actions)
                body = handler._read_json()
                return bool(handler._send(201, {"installation": cloud_fleet.record_heartbeat(plane, body)}))
            if parts[2] == "health" and method == "GET":
                plane._enforce(actor, role, "host.list", "platform", "platform", allowed_actions=allowed_actions)
                query = parse_qs(parsed.query)
                partner_id = query.get("partner_id", [""])[0]
                if not partner_id:
                    raise ValueError("partner_id query parameter is required")
                return bool(handler._send(200, cloud_fleet.fleet_health_report(plane, partner_id=partner_id)))
        return False

    if sec == "compliance":
        if parsed.path == "/v1/compliance/live" and method == "GET":
            return bool(handler._send(200, ctx.fetch_live_compliance()))
        if parsed.path in ("/v1/compliance/oscal", "/v1/compliance/connector") and method == "GET":
            raw_ctrl = ctx.load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
            live = ctx.fetch_live_compliance()
            now_dt = datetime.now(timezone.utc)
            st_map = {2: "PASS", 1: "NO EVIDENCE", 0: "FAIL"}
            eval_rows = []
            for c in (raw_ctrl.get("controls") or []):
                cid = c["id"]
                chk_rows = []
                for chk in (c.get("checks") or []):
                    cv_num = (live.get("checks") or {}).get(f"{cid}:{chk['id']}")
                    chk_rows.append({
                        "id": chk["id"],
                        "description": chk.get("description", ""),
                        "proves": chk.get("proves", "control"),
                        "status": st_map.get(cv_num, "NO EVIDENCE" if live.get("available") else "MANUAL"),
                    })
                c_num = (live.get("controls") or {}).get(cid)
                c_status = st_map.get(c_num, "MANUAL" if not chk_rows else "NO EVIDENCE")
                eval_rows.append({"id": cid, "title": c.get("title", cid), "status": c_status, "checks": chk_rows})
            if parsed.path == "/v1/compliance/connector":
                q = parse_qs(parsed.query)
                tgt = (q.get("target") or ["vanta"])[0]
                payload = oscal.connector_payload(eval_rows, now_dt, target=tgt, platform={"revision": "live"})
                payload["live_prometheus_used"] = bool(live.get("available"))
                payload["payloadSha256"] = hashlib.sha256(
                    json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                return bool(handler._send(200, payload))
            oscal_cat = oscal.catalog(raw_ctrl, now_dt, "v1.1")
            oscal_ssp = oscal.system_security_plan(raw_ctrl, now_dt, "v1.1", platform={"revision": "live"})
            oscal_res = oscal.assessment_results(eval_rows, now_dt, "v1.1", platform={"revision": "live"})
            pack = {
                "schema": f"OSCAL-{oscal.OSCAL_VERSION}",
                "generated_at": cp.iso(None),
                "live_prometheus_used": bool(live.get("available")),
                "catalog": oscal_cat["catalog"],
                "system-security-plan": oscal_ssp["system-security-plan"],
                "assessment-results": oscal_res["assessment-results"],
            }
            pack["packSha256"] = hashlib.sha256(
                json.dumps(pack, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            return bool(handler._send(200, pack))
        return False

    if sec == "apps":
        if parsed.path == "/v1/apps/import" and method == "POST":
            body = handler._read_json()
            fmt = str(body.get("format") or "procfile").lower()
            content = str(body.get("content") or "").strip()
            if not content:
                raise ValueError("Manifest 'content' is required")
            app_name = re.sub(r"[^a-z0-9-]+", "-", str(body.get("name") or "imported-app").lower()).strip("-") or "imported-app"
            addons = []
            secret_keys = []
            processes = {}
            port = 8080
            secret_toks = ("SECRET", "PASSWORD", "TOKEN", "PRIVATE_KEY", "API_KEY", "DATABASE_URL", "REDIS_URL")
            addon_aliases = {"postgres": "postgres", "postgresql": "postgres", "redis": "valkey", "valkey": "valkey", "s3": "bucket", "minio": "bucket", "garage": "bucket", "kafka": "kafka", "clickhouse": "clickhouse"}
            if fmt == "app-json":
                doc = json.loads(content)
                app_name = re.sub(r"[^a-z0-9-]+", "-", str(doc.get("name") or app_name).lower()).strip("-") or app_name
                for a in (doc.get("addons") or []):
                    an = str(a.get("plan") if isinstance(a, dict) else a).lower()
                    for k, v in addon_aliases.items():
                        if k in an and v not in addons:
                            addons.append(v)
                for ek in (doc.get("env") or {}).keys():
                    if any(tok in ek.upper() for tok in secret_toks):
                        secret_keys.append(ek.upper())
            elif fmt == "compose":
                for line in content.splitlines():
                    low = line.strip().lower()
                    if low.startswith("image:"):
                        for k, v in addon_aliases.items():
                            if k in low and v not in addons:
                                addons.append(v)
                    m_port = re.search(r"(\d{2,5}):(\d{2,5})", low)
                    if m_port:
                        port = int(m_port.group(2))
                    for tok in secret_toks:
                        m_env = re.search(r"\b([A-Z][A-Z0-9_]*)\b", line)
                        if m_env and tok in m_env.group(1) and m_env.group(1) not in secret_keys:
                            secret_keys.append(m_env.group(1))
            else:
                for line in content.splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or ":" not in s:
                        continue
                    pname, pcmd = s.split(":", 1)
                    processes[pname.strip()] = pcmd.strip()
            contract_lines = [
                "schemaVersion: 1",
                f"name: {app_name}",
                f"port: {port}",
                "exposure: public",
                "environments: [int, uat, prod]",
            ]
            if addons:
                contract_lines.append(f"addons: [{', '.join(sorted(addons))}]")
            if processes:
                contract_lines.append("processes:")
                for pk, pv in processes.items():
                    contract_lines.append(f"  {pk}: \"{pv}\"")
            copy_hints = {
                "postgres": 'pg_dump --format=custom "$SOURCE_DATABASE_URL" | pg_restore --no-owner --dbname "$TARGET_DATABASE_URL"',
                "valkey": 'valkey-cli --rdb dump.rdb && valkey-cli -u "$TARGET_VALKEY_URL" --pipe < dump.rdb',
                "bucket": "rclone sync source-s3:$SOURCE_BUCKET swirl-s3:$TARGET_BUCKET --checksum",
                "kafka": "kafka-mirror-maker --consumer.config source.properties --producer.config target.properties",
                "clickhouse": "clickhouse-client --query \"BACKUP DATABASE app TO S3('$TARGET_S3_URI')\"",
            }
            return bool(handler._send(200, {
                "name": app_name,
                "source_format": fmt,
                "mapped_addons": sorted(addons),
                "vault_secret_keys": sorted(set(secret_keys)),
                "processes": processes,
                "swirl_app_yaml": "\n".join(contract_lines) + "\n",
                "data_migration_commands": {a: copy_hints[a] for a in sorted(addons) if a in copy_hints},
            }))
        if parsed.path == "/v1/apps/preview-contract" and method == "POST":
            body = handler._read_json()
            app_name = str(body.get("name") or "").strip().lower()
            if not app_name or not all(ch.isalnum() or ch == "-" for ch in app_name):
                raise ValueError("Application name must be a lowercase slug (letters, digits, hyphens)")
            rt_cat = ctx.load_bundle_json("runtime-support.json", "config/runtime-support.yaml")
            runtimes = rt_cat.get("runtimes") or {}
            runtime_key = str(body.get("runtime") or "nodejs")
            if runtime_key not in runtimes:
                raise ValueError(f"Unsupported runtime {runtime_key!r}")
            rt = runtimes[runtime_key]
            version = str(body.get("version") or rt.get("defaultVersion") or "")
            ver_meta = (rt.get("versions") or {}).get(version) or {}
            eol_date = str(ver_meta.get("eolDate") or "")
            today_str = cp.utcnow().strftime("%Y-%m-%d")
            eol_status = "eol" if (eol_date and eol_date < today_str) else "supported"
            port = _strict_int(body, "port", rt.get("defaultPort") or 8080)
            health_path = str(body.get("health_path") or rt.get("defaultHealthPath") or "/healthz")
            repo_url = str(body.get("repository") or f"https://gitlab.example.com/{app_name}/{app_name}.git")
            addons = [str(a) for a in (body.get("addons") or []) if a in ("postgres", "valkey", "s3", "keycloak-sso")]
            envs = [str(e) for e in (body.get("environments") or ["int", "uat", "prod"]) if e]
            contract_lines = [
                "# Declarative Swirl Cloud application contract (swirl-app.yaml)",
                "schemaVersion: 2",
                f"name: {app_name}",
                f"repository: {repo_url}",
                "runtime:",
                f"  name: {runtime_key}",
                f"  version: \"{version}\"",
                f"  buildpack: {rt.get('buildpack', '')}",
                "service:",
                f"  port: {port}",
                f"  healthPath: {health_path}",
                f"environments: [{', '.join(envs)}]",
            ]
            if addons:
                contract_lines.append(f"addons: [{', '.join(addons)}]")
            ci_yaml = "\n".join([
                "include:",
                "  - project: platform/swirl-cloud",
                "    file:",
                "      - ci/swirl-app-v2.gitlab-ci.yml",
                "      - ci/security.gitlab-ci.yml",
                "variables:",
                f"  SWIRL_APP_NAME: \"{app_name}\"",
                f"  SWIRL_RUNTIME: \"{runtime_key}:{version}\"",
            ])
            return bool(handler._send(200, {
                "name": app_name,
                "runtime": runtime_key,
                "version": version,
                "eol_date": eol_date,
                "eol_status": eol_status,
                "swirl_app_yaml": "\n".join(contract_lines) + "\n",
                "gitlab_ci_yaml": ci_yaml + "\n",
            }))
        return False

    if sec == "observability":
        if parsed.path == "/v1/observability/cluster" and method == "GET":
            return bool(handler._send(200, ctx.fetch_cluster_observability()))
        return False

    if sec == "ai":
        if parsed.path == "/v1/ai/openai/models" and method == "GET":
            cat_doc = ctx.load_bundle_json("ai-models.json", "config/ai-models.yaml")
            gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
            return bool(handler._send(200, gw.list_models()))
        if parsed.path == "/v1/ai/openai/chat/completions" and method == "POST":
            body = handler._read_json()
            cat_doc = ctx.load_bundle_json("ai-models.json", "config/ai-models.yaml")
            gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
            try:
                resp = gw.chat_completions(
                    plane.conn, body,
                    org_id=str(principal.get("org_id") or body.get("org_id") or "swirl"),
                    project_id=str(principal.get("project_id") or body.get("project_id") or "core"),
                    actor=actor,
                )
                return bool(handler._send(200, resp))
            except cloud_ai_gateway.AiGatewayPolicyError as exc:
                return bool(handler._send(403, {"error": str(exc)}))
            except cloud_ai_gateway.AiBackendError as exc:
                return bool(handler._send(502, {"error": str(exc)}))
        if parsed.path == "/v1/ai/openai/embeddings" and method == "POST":
            body = handler._read_json()
            cat_doc = ctx.load_bundle_json("ai-models.json", "config/ai-models.yaml")
            gw = cloud_ai_gateway.SovereignAiGateway(catalogue=cat_doc.get("models") or [])
            try:
                resp = gw.embeddings(
                    plane.conn, body,
                    org_id=str(principal.get("org_id") or body.get("org_id") or "swirl"),
                    project_id=str(principal.get("project_id") or body.get("project_id") or "core"),
                    actor=actor,
                )
                return bool(handler._send(200, resp))
            except cloud_ai_gateway.AiGatewayPolicyError as exc:
                return bool(handler._send(403, {"error": str(exc)}))
            except cloud_ai_gateway.AiBackendError as exc:
                return bool(handler._send(502, {"error": str(exc)}))
        if parsed.path == "/v1/ai/usage" and method == "GET":
            return bool(handler._send(200, cloud_ai_gateway.summarize_usage(
                plane.conn,
                org_id=principal.get("org_id"),
                project_id=principal.get("project_id"),
            )))
        if parsed.path == "/v1/ai/gateway/simulate" and method == "POST":
            body = handler._read_json()
            cat_doc = ctx.load_bundle_json("ai-models.json", "config/ai-models.yaml")
            rc_rates = cloud_rate_card.metering_rates(plane.conn)
            models = []
            for m in (cat_doc.get("models") or []):
                models.append(ai_gateway_policy.register_model(
                    model_id=m["id"],
                    provider=m.get("publisher", "Swirl Local"),
                    hosting="local",
                    region="eu-west-1",
                    licence=m.get("licence", "Apache-2.0"),
                    gpai_code_signatory=bool((m.get("aiAct") or {}).get("gpaiTransparencyReady")),
                    eur_per_1m_input_tokens=rc_rates["aiInputPer1MTokens"],
                    eur_per_1m_output_tokens=rc_rates["aiOutputPer1MTokens"],
                ))
            models.append(ai_gateway_policy.register_model(
                model_id="external-non-eu-llm",
                provider="Non-EU Vendor",
                hosting="non-eu-external",
                region="us-east-1",
                licence="Proprietary",
                eur_per_1m_input_tokens=2.50,
                eur_per_1m_output_tokens=10.00,
            ))
            gw = ai_gateway_policy.SovereignAiGateway(models)
            try:
                res = gw.authorize_and_meter(
                    project=body.get("project") or "core",
                    actor=actor,
                    model_id=body["model_id"],
                    data_class=body.get("data_class", "internal"),
                    use_case=body.get("use_case", "code-assistant"),
                    prompt_tokens=_strict_int(body, "prompt_tokens", 1200),
                    completion_tokens=_strict_int(body, "completion_tokens", 400),
                    monthly_budget_eur=_strict_float(body, "monthly_budget_eur", 50.0),
                    oversight_owner=body.get("oversight_owner") or None,
                    risk_assessment_ref=body.get("risk_assessment_ref") or None,
                    allow_non_eu_public=_strict_bool(body, "allow_non_eu_public", False),
                )
            except ai_gateway_policy.AiGatewayPolicyError as exc:
                raise cp.AuthorizationError(str(exc)) from exc
            res["currency"] = cloud_rate_card.currency(plane.conn)
            return bool(handler._send(200, res))
        return False

    if sec == "catalog":
        if parsed.path == "/v1/catalog/packages":
            if method == "GET":
                return bool(handler._send(200, {"items": cloud_catalog_packages.list_packages(plane.conn)}))
            if method == "POST":
                if principal.get("org_id"):
                    raise cp.AuthorizationError("Project-scoped API keys cannot register global catalog packages")
                plane._enforce(actor, role, "host.enroll", "platform", "platform", allowed_actions=allowed_actions)
                body = handler._read_json()
                try:
                    pkg = cloud_catalog_packages.register_package(plane.conn, body, actor=actor)
                    return bool(handler._send(201, {"package": pkg}))
                except cloud_catalog_packages.CatalogPackageError as exc:
                    return bool(handler._send(400, {"error": str(exc)}))
        return False

    if sec == "finops":
        if parsed.path == "/v1/finops/bill-quote" and method == "POST":
            if ctx.cloud_bill_quote is None:
                raise cp.NotFoundError("cloud-bill-quote module unavailable")
            body = handler._read_json()
            rows = body.get("rows")
            if rows is None:
                csv_text = str(body.get("csv_text") or "").strip()
                if not csv_text:
                    raise ValueError("Provide either 'csv_text' or 'rows' list")
                rows = list(csv.DictReader(io.StringIO(csv_text)))
            usd_rate = _strict_float(body, "usd_to_eur", 0.90)
            base_cat = cloud_sizes.load_catalogue(plane.catalog_path)
            eff_cat = {
                "priceDate": base_cat["priceDate"],
                "catalog": cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path),
            }
            return bool(handler._send(200, ctx.cloud_bill_quote.quote_bill_rows(
                rows,
                usd_to_eur=usd_rate,
                catalog_path=plane.catalog_path,
                catalog=eff_cat,
                currency=cloud_rate_card.currency(plane.conn),
            )))
        if parsed.path == "/v1/finops/office-hours/simulate" and method == "POST":
            body = handler._read_json()
            sched = office_hours.define_schedule(
                name=body.get("name") or "eu-office-hours",
                timezone_name=body.get("timezone") or "Europe/Paris",
                weekdays=tuple(int(d) for d in (body.get("weekdays") or [0, 1, 2, 3, 4])),
                start_hour=_strict_int(body, "start_hour", 8),
                end_hour=_strict_int(body, "end_hour", 19),
                holidays=body.get("holidays") or [],
            )
            workloads = body.get("workloads") or [
                {"name": "storefront-int", "env": "int", "base_replicas": 2, "vcpu_per_replica": 1.0, "memory_mib_per_replica": 2048},
                {"name": "storefront-uat", "env": "uat", "base_replicas": 2, "vcpu_per_replica": 2.0, "memory_mib_per_replica": 4096},
                {"name": "storefront-prod", "env": "prod", "base_replicas": 3, "vcpu_per_replica": 2.0, "memory_mib_per_replica": 4096},
            ]
            at_raw = body.get("at_utc")
            at_dt = datetime.fromisoformat(str(at_raw).replace("Z", "+00:00")) if at_raw else datetime.now(timezone.utc)
            decisions = office_hours.evaluate_workload_scaling(workloads, sched, at_utc=at_dt)
            reclaim = office_hours.estimate_monthly_reclaimed_capacity(workloads, sched)
            return bool(handler._send(200, {
                "schedule": sched,
                "evaluated_at_utc": at_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "within_office_hours": office_hours.is_within_office_hours(sched, at_dt),
                "decisions": decisions,
                "reclaimed_monthly": reclaim,
            }))
        return False

    if sec == "migrations":
        if parsed.path == "/v1/migrations/vmware/plan" and method == "POST":
            if ctx.import_vmware is None:
                raise cp.NotFoundError("import-vmware module unavailable")
            body = handler._read_json()
            raw_vms = body.get("vms")
            if raw_vms is None:
                csv_text = str(body.get("csv_text") or "").strip()
                if not csv_text:
                    raise ValueError("Provide either 'csv_text' or 'vms' list")
                raw_vms = [r for r in csv.DictReader(io.StringIO(csv_text)) if any((v or "").strip() for v in r.values())]
            norm_vms = [ctx.import_vmware._normalize_vm(v) for v in raw_vms]
            org_id = str(body.get("org_id") or principal.get("org_id") or "migration")
            project_id = str(body.get("project_id") or principal.get("project_id") or "prod")
            if principal.get("org_id") and (
                principal["org_id"] != org_id
                or (principal.get("project_id") and principal["project_id"] != project_id)
            ):
                raise cp.AuthorizationError("API key is scoped to another organization/project")
            ns = str(body.get("namespace") or cozystack_driver.tenant_namespace(org_id, project_id))
            plan = ctx.import_vmware.plan_vmware_migration(
                norm_vms,
                namespace=ns,
                catalog_path=plane.catalog_path,
                vm_sizes=cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path, "vm"),
                vol_sizes=cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path, "volume"),
                currency=cloud_rate_card.currency(plane.conn),
                include_manifests=True,
                vcenter_url=body.get("vcenter_url") or None,
                vcenter_secret_ref=body.get("vcenter_secret_ref") or None,
                vcenter_thumbprint=body.get("vcenter_thumbprint") or None,
                storage_class=str(body.get("storage_class") or "longhorn"),
            )
            all_docs = []
            for docs in (plan.pop("manifests", {}) or {}).values():
                all_docs.extend(docs)
            plan["yaml"] = "---\n".join(cozystack_driver._dump_doc(d) for d in all_docs)
            applied_live = False
            if body.get("apply"):
                plane._enforce(actor, role, "resource.create", org_id, project_id, allowed_actions=allowed_actions)
                if plan.get("blockers"):
                    return bool(handler._send(409, {"error": "Cannot apply VMware migration while blockers remain", "blockers": plan["blockers"]}))
                if not isinstance(plane.driver, cozystack_driver.KubectlCozystackDriver):
                    return bool(handler._send(400, {"error": "Live VMware CDI/KubeVirt migration apply requires --driver kubectl"}))
                quota_info = plane.get_quota(org_id, project_id)
                plane.driver.apply_tenant_manifests(
                    org_id, project_id, all_docs,
                    required_apis=("kubevirt.io/v1", "cdi.kubevirt.io/v1beta1"),
                    quota=quota_info.get("limits"),
                )
                plane._record_audit(
                    actor, role, "vmware.migration.apply", org_id, project_id, f"vmware-{len(norm_vms)}-vms",
                    None, {"vms": len(norm_vms), "manifests": len(all_docs), "namespace": ns},
                    "allowed", "VMware CDI DataVolume and KubeVirt VM migration manifests reconciled live", None,
                )
                plane.conn.commit()
                applied_live = True
            plan["applied"] = applied_live
            plan["applied_count"] = len(all_docs) if applied_live else 0
            return bool(handler._send(200, plan))
        return False

    if sec == "directory":
        if parsed.path == "/v1/directory":
            if method == "GET":
                return bool(handler._send(200, plane.list_directory(
                    org_id=principal.get("org_id"),
                    project_id=principal.get("project_id"),
                    actor=actor, role=role, allowed_actions=allowed_actions,
                )))
            if method == "POST":
                body = handler._read_json()
                target_org = body["org_id"]
                target_proj = body["project_id"]
                if principal.get("org_id") and (
                    principal["org_id"] != target_org
                    or (principal.get("project_id") and principal["project_id"] != target_proj)
                ):
                    raise cp.AuthorizationError("API key is scoped to another organization/project")
                proj = plane.upsert_project(
                    target_org, target_proj,
                    display_name=body.get("display_name"),
                    description=body.get("description", ""),
                    environment=body.get("environment", "dev"),
                    default_region=body.get("default_region", "eu-west-1"),
                    actor=actor, role=role, allowed_actions=allowed_actions,
                )
                return bool(handler._send(201, {"project": proj}))
        return False

    if sec == "hosts":
        if len(parts) == 2 and method == "GET":
            query = parse_qs(parsed.query)
            region = query.get("region", [None])[0]
            return bool(handler._send(200, {"items": plane.list_hosts(region=region, actor=actor, role=role, allowed_actions=allowed_actions)}))
        if principal.get("org_id"):
            raise cp.AuthorizationError("Project-scoped API keys cannot manage platform hypervisor hosts")
        if len(parts) == 2 and method == "POST":
            body = handler._read_json()
            host = plane.enroll_host(
                name=body["name"], region=body.get("region", "eu-west-1"),
                zone=body.get("zone", "a"), arch=body.get("arch", "x86_64"),
                total_vcpu=body["total_vcpu"], total_memory_mib=body["total_memory_mib"],
                total_disk_gib=body["total_disk_gib"], total_gpus=body.get("total_gpus", 0),
                actor=actor, role=role, allowed_actions=allowed_actions,
            )
            return bool(handler._send(201, {"host": host}))
        if len(parts) == 4 and parts[3] == "drain" and method == "POST":
            return bool(handler._send(200, plane.drain_host(parts[2], actor=actor, role=role, allowed_actions=allowed_actions)))
        if len(parts) == 4 and parts[3] == "retire" and method == "POST":
            return bool(handler._send(200, plane.retire_host(parts[2], actor=actor, role=role, allowed_actions=allowed_actions)))
        return False

    return False
