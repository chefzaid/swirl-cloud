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
        metrics = (body, body.get("metrics"))[isinstance(body.get("metrics"), dict)]
        res = eu_baremetal.evaluate_burn_in(
            ctx.plane, server_id, metrics,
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


def _opt_num(val, conv):
    return None if (val is None or isinstance(val, bool)) else conv(val)


def _handle_recommend_and_topology(ctx: RouteContext, handler, method: str, parts: list[str], principal: dict) -> bool:
    if len(parts) == 3 and parts[2] == "recommend" and method == "POST":
        body = handler._read_json()
        res = bm_cat.recommend_for_workload(
            str(body.get("workload_role") or ""),
            node_count=_opt_num(body.get("node_count"), int),
            max_total_monthly_eur=_opt_num(body.get("max_total_monthly_eur"), float),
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
        skus = (None, body.get("skus"))[isinstance(body.get("skus"), list)]
        return bool(handler._send(200, eu_baremetal.compare_offerings_tco(skus, months=_strict_int(body, "months", 12))))
    if len(parts) == 3 and parts[2] == "dr-simulate" and method == "POST":
        body = handler._read_json()
        res = eu_baremetal.simulate_dr_failover(
            ctx.plane,
            scenario=str(body.get("scenario") or "provider"),
            target=str(body.get("target") or ""),
        )
        return bool(handler._send(200, res))
    return False


def _fleet_governance_read_dispatch(ctx: RouteContext, qs: dict[str, list[str]]) -> dict:
    return {
        "firmware-audit": lambda: eu_baremetal.build_firmware_audit(
            ctx.plane, require_secure_boot=not _qs_bool(qs, "allow_no_secure_boot"),
        ),
        "rfp-pack": lambda: eu_baremetal.build_procurement_rfp_pack(
            org_name=(qs.get("org_name", ["Sovereign EU Platform"])[0] or "Sovereign EU Platform").strip(),
            node_count=_qs_int(qs, "nodes") or 3, min_cores=_qs_int(qs, "min_cores") or 8,
            min_ram_gib=_qs_int(qs, "min_ram_gib") or 64, min_storage_gib=_qs_int(qs, "min_storage_gib") or 900,
            max_unit_monthly_eur=_qs_opt_float(qs, "max_unit_eur"),
        ),
        "rack-plan": lambda: eu_baremetal.build_rack_power_plan(
            ctx.plane, rack_u=_qs_int(qs, "rack_u") or 42,
            voltage_v=_qs_int(qs, "voltage_v") or 230, pdu_breaker_amps=_qs_opt_float(qs, "pdu_amps") or 16.0,
        ),
        "jurisdiction-audit": lambda: eu_baremetal.build_jurisdiction_audit(
            ctx.plane, require_eu_owned=not _qs_bool(qs, "allow_non_eu_parent"),
        ),
        "burn-in-summary": lambda: eu_baremetal.build_burn_in_summary(
            ctx.plane, max_wear_pct=_qs_opt_float(qs, "max_wear_pct") or 80.0,
        ),
        "wireguard-mesh": lambda: eu_baremetal.build_wireguard_mesh_configs(
            ctx.plane, listen_port=_qs_int(qs, "port") or 51820,
            mtu=_qs_int(qs, "mtu") or 1420, rotation_days=_qs_int(qs, "rotation_days") or 90,
        ),
        "readiness-seal": lambda: eu_baremetal.build_readiness_seal(
            ctx.plane,
            org_name=(qs.get("org_name", ["Sovereign EU Platform"])[0] or "Sovereign EU Platform").strip(),
            require_secure_boot=not _qs_bool(qs, "allow_no_secure_boot"),
        ),
        "bandwidth-audit": lambda: eu_baremetal.build_bandwidth_audit(
            ctx.plane,
            monthly_egress_tb=_qs_opt_float(qs, "egress_tb") or 20.0,
            hyperscaler_eur_per_gb=_qs_opt_float(qs, "hyperscaler_rate") or 0.085,
        ),
        "storage-layout": lambda: eu_baremetal.build_storage_layout_plan(
            ctx.plane,
            layout=(qs.get("layout", ["raid1-nvme-luks"])[0] or "raid1-nvme-luks").strip(),
            longhorn_reserve_pct=_qs_opt_float(qs, "reserve_pct") or 30.0,
            replica_count=_qs_int(qs, "replicas") or 3,
        ),
    }


def _fleet_planning_read_dispatch(ctx: RouteContext, qs: dict[str, list[str]]) -> dict:
    return {
        "sla-audit": lambda: eu_baremetal.audit_provider_sla_credits(ctx.plane),
        "latency-matrix": lambda: eu_baremetal.build_latency_matrix(
            ctx.plane, target_rtt_ms=_qs_opt_float(qs, "target_rtt_ms") or 15.0,
        ),
        "renewals": lambda: eu_baremetal.build_renewal_calendar(
            ctx.plane, refresh_horizon_months=_qs_int(qs, "refresh_horizon_months") or 36,
            notice_lead_days=_qs_int(qs, "notice_lead_days") or 30,
        ),
        "migration-plan": lambda: eu_baremetal.build_migration_plan(
            ctx.plane, target_provider=(qs.get("target_provider", [""])[0] or "").strip(),
            max_monthly_eur=_qs_opt_float(qs, "max_monthly_eur"),
        ),
        "benchmarks": lambda: eu_baremetal.build_hardware_benchmarks(
            workload=(qs.get("workload", ["general"])[0] or "general").strip(),
            provider=(qs.get("provider", [""])[0] or "").strip(),
            max_monthly_eur=_qs_opt_float(qs, "max_monthly_eur"), limit=_qs_int(qs, "limit") or 25,
        ),
        "budget-forecast": lambda: eu_baremetal.build_budget_forecast(
            ctx.plane, months=_qs_int(qs, "months") or 24,
            growth_nodes_per_quarter=_qs_int(qs, "growth_per_quarter") if "growth_per_quarter" in qs else 1,
            vat_pct=_qs_opt_float(qs, "vat_pct") if "vat_pct" in qs else 20.0,
            avg_growth_node_eur=_qs_opt_float(qs, "avg_node_eur") or 89.0,
        ),
        **_fleet_governance_read_dispatch(ctx, qs),
    }


def _fleet_advisor_read_dispatch(ctx: RouteContext, qs: dict[str, list[str]]) -> dict:
    return {
        "scale-advisor": lambda: eu_baremetal.advise_baremetal_expansion(
            ctx.plane,
            live_capacity=ctx.k8s_client.get_cluster_capacity() if getattr(ctx, "k8s_client", None) and getattr(ctx.k8s_client, "available", False) else None,
            cpu_pct_override=_qs_opt_float(qs, "cpu_pct"),
            ram_pct_override=_qs_opt_float(qs, "ram_pct"),
            node_count_override=_qs_int(qs, "nodes") or None,
            target_pct=_qs_opt_float(qs, "target_pct") or 65.0,
            max_monthly_eur=_qs_opt_float(qs, "max_monthly_eur"),
        ),
        "failover-plan": lambda: eu_baremetal.build_failover_plan(
            ctx.plane,
            base_domain=(qs.get("base_domain", ["example.com"])[0] or "example.com").strip(),
            bgp_asn=_qs_int(qs, "bgp_asn") or 64512,
        ),
        "sustainability": lambda: eu_baremetal.compute_fleet_sustainability(
            ctx.plane,
            horizon_years=_qs_int(qs, "horizon_years") or 4,
            pue_override=_qs_opt_float(qs, "pue_override"),
        ),
        "ipxe-profile": lambda: eu_baremetal.render_ipxe_netboot_profile(
            ctx.plane,
            os_profile=(qs.get("os_profile", ["ubuntu-24.04-lts"])[0] or "ubuntu-24.04-lts").strip(),
            kernel_mirror=(qs.get("kernel_mirror", ["https://boot.example.eu/ipxe"])[0] or "https://boot.example.eu/ipxe").strip(),
            seed_base_url=(qs.get("seed_base_url", ["https://cloud.example.eu/v1/baremetal/seed"])[0] or "https://cloud.example.eu/v1/baremetal/seed").strip(),
        ),
        "backup-placement": lambda: eu_baremetal.plan_offsite_backup_targets(
            ctx.plane,
            retention_days=_qs_int(qs, "retention_days") or 35,
            storage_multiplier=_qs_opt_float(qs, "storage_multiplier") or 1.5,
            require_worm=not _qs_bool(qs, "allow_non_worm"),
        ),
        **_fleet_planning_read_dispatch(ctx, qs),
    }


def _handle_fleet_read_routes(ctx: RouteContext, handler, method: str, parsed, parts: list[str]) -> bool:
    sub = parts[2]
    if method != "GET":
        return False
    if sub == "network" and len(parts) == 4 and parts[3] == "plan":
        prov = (parse_qs(parsed.query).get("provider", [""])[0] or "").strip() or None
        return bool(handler._send(200, eu_baremetal.render_private_network_plan(ctx.plane, provider=prov)))
    if len(parts) != 3:
        return False
    qs = parse_qs(parsed.query)
    dispatch = {
        "wipe-certificates": lambda: (lambda cs: {"count": len(cs), "items": cs})(eu_baremetal.list_wipe_certificates(ctx.plane)),
        "summary": lambda: eu_baremetal.summarize_fleet_finops(ctx.plane),
        "tofu-export": lambda: (lambda fl: {"serverCount": len(fl), "hcl": eu_baremetal.render_baremetal_tofu_hcl(fl), "hclSha256": eu_baremetal.sha256_canonical_json({"hcl": eu_baremetal.render_baremetal_tofu_hcl(fl)})})(eu_baremetal.list_servers(ctx.plane, include_decommissioned=False)),
        "ansible-inventory": lambda: eu_baremetal.render_ansible_inventory(ctx.plane, include_quarantined=_qs_bool(qs, "include_quarantined"), ansible_user=(qs.get("ansible_user", ["swirl"])[0] or "swirl").strip()),
        "tco": lambda: eu_baremetal.compute_fleet_tco(ctx.plane, months=_qs_int(qs, "months") or 12),
        "compliance-report": lambda: eu_baremetal.build_baremetal_compliance_report(ctx.plane),
        "maintenance-plan": lambda: eu_baremetal.build_maintenance_plan(
            ctx.plane,
            target_os=(qs.get("target_os", ["ubuntu-24.04-lts"])[0] or "ubuntu-24.04-lts").strip(),
            max_concurrent_workers=_qs_int(qs, "max_concurrent") or 1,
        ),
        **_fleet_advisor_read_dispatch(ctx, qs),
    }
    fn = dispatch.get(sub)
    return bool(handler._send(200, fn())) if fn is not None else False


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


def _handle_auction_route(ctx: RouteContext, handler, method: str, parsed, parts: list[str], principal: dict) -> bool:
    if len(parts) == 4 and parts[3] == "watchlists":
        if method == "GET":
            return bool(handler._send(200, eu_baremetal.list_auction_watchlists(ctx.plane)))
        if method == "POST":
            actor, role = _require_bm_admin(principal, allow_operator=True)
            body = handler._read_json()
            res = eu_baremetal.create_auction_watchlist(
                ctx.plane,
                name=str(body.get("name") or ""),
                max_monthly_eur=_strict_float(body, "max_monthly_eur", 0.0),
                min_cores=_strict_int(body, "min_cores", 4),
                min_ram_gib=_strict_int(body, "min_ram_gib", 32),
                min_storage_gib=_strict_int(body, "min_storage_gib", 400),
                require_ecc=_strict_bool(body, "require_ecc", False),
                require_gpu=_strict_bool(body, "require_gpu", False),
                preferred_dcs=body.get("preferred_dcs") if isinstance(body.get("preferred_dcs"), list) else [],
                provider=str(body.get("provider") or ""),
                actor=actor, role=role,
            )
            return bool(handler._send(201, res))
    if len(parts) == 5 and parts[3] == "watchlists" and method == "DELETE":
        actor, role = _require_bm_admin(principal, allow_operator=True)
        return bool(handler._send(200, eu_baremetal.delete_auction_watchlist(ctx.plane, parts[4], actor=actor, role=role)))
    if len(parts) == 4 and parts[3] == "matches" and method == "GET":
        qs = parse_qs(parsed.query)
        return bool(handler._send(200, eu_baremetal.evaluate_auction_watchlists(ctx.plane, include_live_auction=_qs_bool(qs, "live"))))
    return False


def _handle_incidents_route(ctx: RouteContext, handler, method: str, parsed, parts: list[str], principal: dict) -> bool:
    if len(parts) != 3:
        return False
    if method == "GET":
        prov = (parse_qs(parsed.query).get("provider", [""])[0] or "").strip() or None
        return bool(handler._send(200, eu_baremetal.list_provider_incidents(ctx.plane, provider=prov)))
    if method == "POST":
        actor, role = _require_bm_admin(principal, allow_operator=True)
        body = handler._read_json()
        res = eu_baremetal.record_provider_incident(
            ctx.plane,
            provider=str(body.get("provider") or ""),
            downtime_minutes=_strict_int(body, "downtime_minutes", 0),
            summary=str(body.get("summary") or ""),
            datacenter=str(body.get("datacenter") or ""),
            server_id=str(body.get("server_id") or ""),
            category=str(body.get("category") or "network"),
            ticket_ref=str(body.get("ticket_ref") or ""),
            occurred_at=str(body.get("occurred_at") or ""),
            actor=actor, role=role,
        )
        return bool(handler._send(201, res))
    return False


def dispatch_baremetal_routes(ctx: RouteContext, handler, method: str, parsed, parts: list[str], principal: dict) -> bool:
    """Dispatch /v1/baremetal/* routes."""
    if len(parts) < 3 or parts[1] != "baremetal":
        return False
    sub = parts[2]
    routes = {
        "providers": lambda: _handle_providers_route(ctx, handler, method, parts, principal),
        "blueprints": lambda: _handle_blueprints_route(ctx, handler, method, parts, principal),
        "auction": lambda: _handle_auction_route(ctx, handler, method, parsed, parts, principal),
        "incidents": lambda: _handle_incidents_route(ctx, handler, method, parsed, parts, principal),
        "servers": lambda: _handle_servers_route(ctx, handler, method, parsed, parts, principal),
    }
    fn = routes.get(sub)
    if fn is not None:
        return fn()
    if sub == "offerings" and len(parts) == 3 and method == "GET":
        return _handle_offerings_get(handler, parsed)
    return _handle_fleet_read_routes(ctx, handler, method, parsed, parts) or _handle_recommend_and_topology(ctx, handler, method, parts, principal)
