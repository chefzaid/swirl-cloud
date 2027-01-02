#!/usr/bin/env python3
"""REST API router for Sovereign European Bare-Metal Dedicated Server Provisioning (TODO §68)."""

from __future__ import annotations

from urllib.parse import parse_qs

import cloud_control_plane as cp
import eu_baremetal
import eu_baremetal_adapters as bm_adapters
import eu_baremetal_catalog as bm_cat
from cloud_api.common import RouteContext, _strict_bool, _strict_float, _strict_int


def _require_bm_admin(principal: dict, *, allow_operator: bool = True) -> tuple[str, str]:
    actor, role = principal["actor"], principal["role"]
    if principal.get("org_id"):
        raise cp.AuthorizationError("Project-scoped API keys cannot manage bare-metal dedicated servers")
    allowed = ("admin", "owner", "operator") if allow_operator else ("admin", "owner")
    if role not in allowed:
        raise cp.AuthorizationError(f"Role {role!r} is not permitted to perform bare-metal mutations")
    return actor, role


def _qs_bool(qs: dict[str, list[str]], key: str) -> bool:
    return (qs.get(key, [""])[0] or "").strip().lower() in ("1", "true", "yes")


def _qs_int(qs: dict[str, list[str]], key: str) -> int:
    raw = (qs.get(key, [""])[0] or "").strip()
    if not raw:
        return 0
    try:
        return int(raw)
    except ValueError:
        raise eu_baremetal.BareMetalError(f"Invalid integer query param {key}={raw!r}") from None


def _qs_opt_float(qs: dict[str, list[str]], key: str) -> float | None:
    raw = (qs.get(key, [""])[0] or "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        raise eu_baremetal.BareMetalError(f"Invalid numeric query param {key}={raw!r}") from None


def _handle_offerings_get(handler, parsed) -> bool:
    qs = parse_qs(parsed.query)
    extra: list[dict] = []
    auction_error = None
    if _qs_bool(qs, "include_live_auction"):
        extra, auction_error = bm_cat.fetch_hetzner_auction_offerings(timeout=4)
    res = bm_cat.search_offerings(
        provider=(qs.get("provider", [""])[0] or "").strip() or None,
        country=(qs.get("country", [""])[0] or "").strip() or None,
        certification=(qs.get("certification", [""])[0] or "").strip() or None,
        min_cores=_qs_int(qs, "min_cores"),
        min_ram_gib=_qs_int(qs, "min_ram_gib"),
        min_storage_gib=_qs_int(qs, "min_storage_gib"),
        max_monthly_eur=_qs_opt_float(qs, "max_monthly_eur"),
        require_gpu=_qs_bool(qs, "require_gpu"),
        require_ecc=_qs_bool(qs, "require_ecc"),
        zero_setup_only=_qs_bool(qs, "zero_setup_only"),
        auction_only=_qs_bool(qs, "auction_only"),
        sort_by=(qs.get("sort_by", ["monthly_eur"])[0] or "monthly_eur").strip(),
        extra_offerings=extra,
    )
    res["liveAuctionCount"] = len(extra)
    if auction_error:
        res["liveAuctionWarning"] = auction_error
    return bool(handler._send(200, res))


def _handle_provider_action(ctx: RouteContext, handler, parts: list[str], principal: dict) -> bool:
    provider, action = parts[3], parts[4]
    actor, role = _require_bm_admin(principal, allow_operator=action == "sync")
    body = handler._read_json()
    if action == "credentials":
        secrets = body.get("credentials") if isinstance(body.get("credentials"), dict) else body
        res = eu_baremetal.bind_provider_credentials(
            ctx.plane, provider, secrets, vault_client=ctx.vault_client, actor=actor, role=role,
        )
        return bool(handler._send(200, res))
    if action == "sync":
        discovered = body.get("servers")
        if not isinstance(discovered, list):
            creds = body.get("credentials") if isinstance(body.get("credentials"), dict) else {}
            try:
                discovered = bm_adapters.discover_provider_servers(provider, creds)
            except bm_adapters.ProviderAdapterError as exc:
                raise eu_baremetal.BareMetalError(str(exc)) from None
        res = eu_baremetal.sync_provider_inventory(ctx.plane, provider, discovered, actor=actor, role=role)
        return bool(handler._send(200, res))
    return False


def _handle_providers_route(ctx: RouteContext, handler, method: str, parts: list[str], principal: dict) -> bool:
    if len(parts) == 3 and method == "GET":
        return bool(handler._send(200, eu_baremetal.list_provider_accounts(ctx.plane)))
    if len(parts) == 5 and method == "POST":
        return _handle_provider_action(ctx, handler, parts, principal)
    if len(parts) == 4 and method == "PUT":
        actor, role = _require_bm_admin(principal, allow_operator=False)
        body = handler._read_json()
        updated = eu_baremetal.configure_provider_account(
            ctx.plane,
            parts[3],
            label=body.get("label"),
            monthly_budget_eur=_strict_float(body, "monthly_budget_eur", 1500.0),
            approval_threshold_eur=_strict_float(body, "approval_threshold_eur", 250.0),
            default_datacenter=str(body.get("default_datacenter") or ""),
            default_vlan_id=str(body.get("default_vlan_id") or ""),
            enabled=_strict_bool(body, "enabled", True),
            vault_bound=body["vault_bound"] if "vault_bound" in body and isinstance(body["vault_bound"], bool) else None,
            actor=actor,
            role=role,
        )
        return bool(handler._send(200, {"provider": updated}))
    return False


def _handle_server_item_get(ctx: RouteContext, handler, server_id: str, action: str) -> bool:
    srv = eu_baremetal.get_server(ctx.plane, server_id)
    if action == "bootstrap":
        _, meta = eu_baremetal._lookup_provider(srv["provider"])
        return bool(handler._send(200, eu_baremetal.render_bootstrap_kit(srv, meta)))
    if action == "burn-in-script":
        return bool(handler._send(200, eu_baremetal.render_burn_in_collector_script(srv)))
    if action == "order-payload":
        return bool(handler._send(200, eu_baremetal.build_server_order_payload(ctx.plane, server_id)))
    return False


def _handle_server_item_route(ctx: RouteContext, handler, method: str, parts: list[str], principal: dict) -> bool:
    server_id, action = parts[3], parts[4]
    if method == "GET":
        return _handle_server_item_get(ctx, handler, server_id, action)
    if method != "POST":
        return False
    actor, role = _require_bm_admin(principal, allow_operator=True)
    body = handler._read_json()
    if action == "burn-in":
        res = eu_baremetal.evaluate_burn_in(
            ctx.plane, server_id, body.get("metrics") if isinstance(body.get("metrics"), dict) else body,
            auto_enroll=_strict_bool(body, "auto_enroll", True), actor=actor, role=role,
        )
        return bool(handler._send(200, res))
    if action == "power":
        res = eu_baremetal.run_power_action(
            ctx.plane, server_id, str(body.get("action") or ""),
            reason=str(body.get("reason") or ""),
            live_dispatch=_strict_bool(body, "live_dispatch", False),
            vault_client=ctx.vault_client,
            actor=actor, role=role,
        )
        return bool(handler._send(200, res))
    if action == "bmc":
        res = eu_baremetal.issue_bmc_session(
            ctx.plane, server_id, ttl_minutes=_strict_int(body, "ttl_minutes", 30), actor=actor, role=role,
        )
        return bool(handler._send(200, res))
    if action == "decommission":
        actor_d, role_d = _require_bm_admin(principal, allow_operator=False)
        res = eu_baremetal.decommission_server(
            ctx.plane, server_id,
            wipe_method=str(body.get("wipe_method") or "nvme-crypto-erase"),
            cancel_provider_billing=_strict_bool(body, "cancel_provider_billing", False),
            actor=actor_d, role=role_d,
        )
        return bool(handler._send(200, res))
    return False


def _handle_servers_collection(ctx: RouteContext, handler, method: str, parsed, principal: dict) -> bool:
    if method == "GET":
        inc = _qs_bool(parse_qs(parsed.query), "include_decommissioned")
        items = eu_baremetal.list_servers(ctx.plane, include_decommissioned=inc)
        return bool(handler._send(200, {"count": len(items), "items": items}))
    if method == "POST":
        actor, role = _require_bm_admin(principal, allow_operator=True)
        body = handler._read_json()
        res = eu_baremetal.provision_server(
            ctx.plane,
            provider=str(body.get("provider") or ""),
            sku=str(body.get("sku") or ""),
            hostname=str(body.get("hostname") or ""),
            datacenter=str(body.get("datacenter") or ""),
            k3s_role=str(body.get("k3s_role") or "worker"),
            os_template=str(body.get("os_template") or ""),
            disk_layout=str(body.get("disk_layout") or "raid1-nvme-luks"),
            vlan_id=str(body.get("vlan_id") or ""),
            tenant_slug=str(body.get("tenant_slug") or ""),
            mode=str(body.get("mode") or "order"),
            provider_server_ref=str(body.get("provider_server_ref") or ""),
            approved_by=str(body.get("approved_by") or "").strip() or None,
            dry_run=_strict_bool(body, "dry_run", False),
            actor=actor,
            role=role,
        )
        return bool(handler._send(200 if res["dryRun"] else 201, res))
    return False


def _handle_recommend_and_topology(ctx: RouteContext, handler, method: str, parts: list[str], principal: dict) -> bool:
    if len(parts) == 3 and parts[2] == "recommend" and method == "POST":
        body = handler._read_json()
        raw_nodes = body.get("node_count")
        raw_budget = body.get("max_total_monthly_eur")
        res = bm_cat.recommend_for_workload(
            str(body.get("workload_role") or ""),
            node_count=int(raw_nodes) if raw_nodes is not None and not isinstance(raw_nodes, bool) else None,
            max_total_monthly_eur=float(raw_budget) if raw_budget is not None and not isinstance(raw_budget, bool) else None,
            preferred_country=str(body.get("preferred_country") or "").strip() or None,
        )
        return bool(handler._send(200, res))
    if len(parts) == 4 and parts[2] == "topology" and parts[3] == "analyze" and method == "POST":
        body = handler._read_json()
        fleet = eu_baremetal.list_servers(ctx.plane, include_decommissioned=False)
        nodes = [
            {"provider": s["provider"], "datacenter": s["datacenter"], "country": s["country"], "hostname": s["hostname"]}
            for s in fleet
        ]
        if isinstance(body.get("planned"), list):
            nodes.extend(n for n in body["planned"] if isinstance(n, dict))
        return bool(handler._send(200, bm_cat.analyze_topology_resilience(nodes)))
    if len(parts) == 3 and parts[2] == "compare" and method == "POST":
        body = handler._read_json()
        skus = body.get("skus") if isinstance(body.get("skus"), list) else None
        return bool(handler._send(200, eu_baremetal.compare_offerings_tco(skus, months=_strict_int(body, "months", 12))))
    return False


def _handle_fleet_read_routes(ctx: RouteContext, handler, method: str, parsed, parts: list[str]) -> bool:
    sub = parts[2]
    if method != "GET":
        return False
    if sub == "wipe-certificates" and len(parts) == 3:
        certs = eu_baremetal.list_wipe_certificates(ctx.plane)
        return bool(handler._send(200, {"count": len(certs), "items": certs}))
    if sub == "summary" and len(parts) == 3:
        return bool(handler._send(200, eu_baremetal.summarize_fleet_finops(ctx.plane)))
    if sub == "network" and len(parts) == 4 and parts[3] == "plan":
        prov = (parse_qs(parsed.query).get("provider", [""])[0] or "").strip() or None
        return bool(handler._send(200, eu_baremetal.render_private_network_plan(ctx.plane, provider=prov)))
    if sub == "tofu-export" and len(parts) == 3:
        fleet = eu_baremetal.list_servers(ctx.plane, include_decommissioned=False)
        hcl = eu_baremetal.render_baremetal_tofu_hcl(fleet)
        return bool(handler._send(200, {
            "serverCount": len(fleet),
            "hcl": hcl,
            "hclSha256": eu_baremetal.sha256_canonical_json({"hcl": hcl}),
        }))
    if sub == "ansible-inventory" and len(parts) == 3:
        qs = parse_qs(parsed.query)
        return bool(handler._send(200, eu_baremetal.render_ansible_inventory(
            ctx.plane,
            include_quarantined=_qs_bool(qs, "include_quarantined"),
            ansible_user=(qs.get("ansible_user", ["swirl"])[0] or "swirl").strip(),
        )))
    if sub == "tco" and len(parts) == 3:
        months = _qs_int(parse_qs(parsed.query), "months") or 12
        return bool(handler._send(200, eu_baremetal.compute_fleet_tco(ctx.plane, months=months)))
    return False


def _handle_blueprints_route(ctx: RouteContext, handler, method: str, parts: list[str], principal: dict) -> bool:
    if len(parts) == 3 and method == "GET":
        return bool(handler._send(200, eu_baremetal.list_cluster_blueprints()))
    if len(parts) == 4 and method == "POST":
        body = handler._read_json()
        if parts[3] == "plan":
            res = eu_baremetal.plan_cluster_blueprint(
                ctx.plane, str(body.get("blueprint_id") or ""),
                prefix=str(body.get("prefix") or "eu-prod"),
                disk_layout=str(body.get("disk_layout") or "raid1-nvme-luks"),
                mode=str(body.get("mode") or "order"),
            )
            return bool(handler._send(200, res))
        if parts[3] == "apply":
            actor, role = _require_bm_admin(principal, allow_operator=False)
            res = eu_baremetal.apply_cluster_blueprint(
                ctx.plane, str(body.get("blueprint_id") or ""),
                prefix=str(body.get("prefix") or "eu-prod"),
                disk_layout=str(body.get("disk_layout") or "raid1-nvme-luks"),
                mode=str(body.get("mode") or "order"),
                approved_by=str(body.get("approved_by") or "").strip() or None,
                dry_run=_strict_bool(body, "dry_run", False),
                actor=actor, role=role,
            )
            return bool(handler._send(200 if res["dryRun"] else 201, res))
    return False


def _handle_servers_route(ctx: RouteContext, handler, method: str, parsed, parts: list[str], principal: dict) -> bool:
    if len(parts) == 3:
        return _handle_servers_collection(ctx, handler, method, parsed, principal)
    if len(parts) == 5:
        return _handle_server_item_route(ctx, handler, method, parts, principal)
    return False


def dispatch_baremetal_routes(ctx: RouteContext, handler, method: str, parsed, parts: list[str], principal: dict) -> bool:
    """Dispatch /v1/baremetal/* routes."""
    if len(parts) < 3 or parts[1] != "baremetal":
        return False
    sub = parts[2]
    if sub == "providers":
        return _handle_providers_route(ctx, handler, method, parts, principal)
    if sub == "blueprints":
        return _handle_blueprints_route(ctx, handler, method, parts, principal)
    if sub == "offerings" and len(parts) == 3 and method == "GET":
        return _handle_offerings_get(handler, parsed)
    if sub == "servers":
        return _handle_servers_route(ctx, handler, method, parsed, parts, principal)
    return _handle_fleet_read_routes(ctx, handler, method, parsed, parts) or _handle_recommend_and_topology(ctx, handler, method, parts, principal)
