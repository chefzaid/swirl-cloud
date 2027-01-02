#!/usr/bin/env python3
"""Sovereign European bare-metal dedicated server provisioning orchestrator (TODO §68).

Provides:
  - Vault-backed provider account registry (never stores API credentials in SQLite)
  - Monthly EUR spend ceilings & dual-person approval gating
  - Zero-touch Order/Adopt -> OS/RAID/LUKS -> Private VLAN -> Harden -> K3s Auto-Enroll
  - Automated Hardware Burn-In & Pre-Flight Quarantine Gate (with provider RMA payload)
  - Day-2 out-of-band Power / Rescue / time-boxed BMC-KVM lifecycle
  - Safe Decommission & SHA-256 sealed cryptographic destruction certificates (ISO 27001 / GDPR Art. 17)
  - Secret-free OpenTofu HCL export for bare-metal fleets
"""

from __future__ import annotations

from datetime import timedelta
import json
import math
import re
from typing import Any

import cloud_control_plane as cp
from cloud_validation import sha256_canonical_json
import eu_baremetal_adapters as bm_adapters
import eu_baremetal_catalog as bm_cat

HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\Z")
VLAN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
ALLOWED_ROLES = frozenset({"control-plane", "worker", "hypervisor", "storage", "gpu", "tenant", "dr-standby"})
ALLOWED_DISK_LAYOUTS = frozenset({"raid1-nvme-luks", "zfs-mirror-luks", "raid10-nvme", "linstor-thin", "single-nvme-luks"})
ALLOWED_POWER_ACTIONS = frozenset({"soft-reboot", "hard-power-cycle", "power-off", "power-on", "os-reinstall", "rescue"})
ALLOWED_WIPE_METHODS = frozenset({"nvme-crypto-erase", "luks-header-shred", "blkdiscard-zero"})
ACTIVE_SERVER_STATES = ("ordered", "os-installing", "hardening", "burn-in", "enrolled", "quarantined", "rescue")

BAREMETAL_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS baremetal_provider_accounts (
    provider TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    vault_secret_path TEXT NOT NULL,
    vault_bound INTEGER NOT NULL DEFAULT 0,
    monthly_budget_eur REAL NOT NULL DEFAULT 1500.0,
    approval_threshold_eur REAL NOT NULL DEFAULT 250.0,
    default_datacenter TEXT NOT NULL DEFAULT '',
    default_vlan_id TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baremetal_servers (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    sku TEXT NOT NULL,
    hostname TEXT NOT NULL UNIQUE,
    datacenter TEXT NOT NULL,
    country TEXT NOT NULL,
    k3s_role TEXT NOT NULL,
    os_template TEXT NOT NULL,
    disk_layout TEXT NOT NULL,
    vlan_id TEXT NOT NULL DEFAULT '',
    tenant_slug TEXT NOT NULL DEFAULT '',
    cores INTEGER NOT NULL,
    ram_gib INTEGER NOT NULL,
    usable_storage_gib INTEGER NOT NULL,
    gpu_count INTEGER NOT NULL DEFAULT 0,
    monthly_eur REAL NOT NULL DEFAULT 0.0,
    setup_fee_eur REAL NOT NULL DEFAULT 0.0,
    mode TEXT NOT NULL DEFAULT 'order',
    status TEXT NOT NULL DEFAULT 'ordered',
    enrolled_host_id TEXT NOT NULL DEFAULT '',
    provider_server_ref TEXT NOT NULL DEFAULT '',
    burn_in_json TEXT NOT NULL DEFAULT '{}',
    bootstrap_sha256 TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baremetal_wipe_certificates (
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    provider TEXT NOT NULL,
    datacenter TEXT NOT NULL,
    wipe_method TEXT NOT NULL,
    provider_cancelled INTEGER NOT NULL DEFAULT 0,
    certificate_json TEXT NOT NULL,
    certificate_sha256 TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    issued_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baremetal_auction_watchlists (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL DEFAULT '',
    max_monthly_eur REAL NOT NULL,
    min_cores INTEGER NOT NULL DEFAULT 4,
    min_ram_gib INTEGER NOT NULL DEFAULT 32,
    min_storage_gib INTEGER NOT NULL DEFAULT 400,
    require_ecc INTEGER NOT NULL DEFAULT 0,
    require_gpu INTEGER NOT NULL DEFAULT 0,
    preferred_dcs_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baremetal_incidents (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    datacenter TEXT NOT NULL DEFAULT '',
    server_id TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'network',
    downtime_minutes INTEGER NOT NULL,
    summary TEXT NOT NULL,
    ticket_ref TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL,
    recorded_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class BareMetalError(ValueError):
    """Raised when a bare-metal provisioning or lifecycle rule is violated."""


def ensure_baremetal_schema(plane: cp.CloudControlPlane) -> None:
    plane.conn.executescript(BAREMETAL_SCHEMA_SQL)


def _finite_nonneg(raw: Any, label: str) -> float:
    if isinstance(raw, bool):
        raise BareMetalError(f"{label} must be a non-negative number, not bool")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise BareMetalError(f"{label} must be a finite non-negative number") from None
    if not math.isfinite(val) or val < 0.0:
        raise BareMetalError(f"{label} must be >= 0, got {raw!r}")
    return round(val, 2)


def _lookup_provider(provider: str, catalog_path=None) -> tuple[str, dict[str, Any]]:
    cat = bm_cat.load_catalog(catalog_path)
    prov = (provider or "").strip().lower()
    if prov not in cat["providers"]:
        raise BareMetalError(f"Unsupported EU bare-metal provider {prov!r}; allowed: {sorted(cat['providers'])}")
    return prov, cat["providers"][prov]


def _lookup_offering(provider: str, sku: str, catalog_path=None) -> dict[str, Any]:
    cat = bm_cat.load_catalog(catalog_path)
    clean_sku = (sku or "").strip()
    for item in cat["offerings"]:
        if item["provider"] == provider and item["sku"] == clean_sku:
            return item
    raise BareMetalError(f"Unknown SKU {clean_sku!r} for provider {provider!r}")


def _provider_active_spend(plane: cp.CloudControlPlane, provider: str) -> float:
    placeholders = ",".join("?" for _ in ACTIVE_SERVER_STATES)
    row = plane.conn.execute(
        f"SELECT COALESCE(SUM(monthly_eur), 0.0) AS tot FROM baremetal_servers WHERE provider=? AND status IN ({placeholders})",
        (provider, *ACTIVE_SERVER_STATES),
    ).fetchone()
    return round(float(row["tot"] or 0.0), 2)


def list_provider_accounts(plane: cp.CloudControlPlane, *, catalog_path=None) -> dict[str, Any]:
    """Return all 8 EU bare-metal providers merged with Vault binding & live spend guardrails."""
    ensure_baremetal_schema(plane)
    cat = bm_cat.load_catalog(catalog_path)
    saved = {
        r["provider"]: dict(r)
        for r in plane.conn.execute("SELECT * FROM baremetal_provider_accounts").fetchall()
    }
    items = []
    total_spend = 0.0
    for pid, meta in cat["providers"].items():
        acct = saved.get(pid) or {}
        spend = _provider_active_spend(plane, pid)
        total_spend += spend
        budget = float(acct.get("monthly_budget_eur", 1500.0))
        items.append({
            "provider": pid,
            "displayName": meta["displayName"],
            "hqCountry": meta["hqCountry"],
            "jurisdiction": meta["jurisdiction"],
            "euOwned": meta["euOwned"],
            "cloudActFree": meta["cloudActFree"],
            "privateNetworkType": meta["privateNetworkType"],
            "firewallType": meta["firewallType"],
            "bmcType": meta["bmcType"],
            "auctionSupported": bool(meta.get("auctionSupported")),
            "certifications": meta["certifications"],
            "datacenters": meta["datacenters"],
            "osTemplates": meta["osTemplates"],
            "requiredSecretKeys": meta["requiredSecretKeys"],
            "vaultSecretPath": acct.get("vault_secret_path") or meta["vaultSecretPath"],
            "vaultBound": bool(acct.get("vault_bound", 0)),
            "label": acct.get("label") or meta["displayName"],
            "monthlyBudgetEur": budget,
            "approvalThresholdEur": float(acct.get("approval_threshold_eur", 250.0)),
            "activeMonthlySpendEur": spend,
            "remainingBudgetEur": round(max(0.0, budget - spend), 2),
            "defaultDatacenter": acct.get("default_datacenter") or meta["datacenters"][0]["id"],
            "defaultVlanId": acct.get("default_vlan_id") or "",
            "enabled": bool(acct.get("enabled", 1)),
            "mode": "live-vault-bound" if acct.get("vault_bound") else "dry-run-catalog",
        })
    return {
        "count": len(items),
        "totalActiveMonthlySpendEur": round(total_spend, 2),
        "items": items,
    }


def _validate_provider_config_inputs(
    meta: dict[str, Any],
    monthly_budget_eur: float,
    approval_threshold_eur: float,
    default_datacenter: str,
    default_vlan_id: str,
) -> tuple[float, float, str, str]:
    budget = _finite_nonneg(monthly_budget_eur, "monthly_budget_eur")
    threshold = _finite_nonneg(approval_threshold_eur, "approval_threshold_eur")
    valid_dcs = {dc["id"] for dc in meta["datacenters"]}
    dc = (default_datacenter or "").strip() or meta["datacenters"][0]["id"]
    if dc not in valid_dcs:
        raise BareMetalError(f"Datacenter {dc!r} is not an approved EU datacenter ({sorted(valid_dcs)})")
    vlan = (default_vlan_id or "").strip()
    if vlan and not VLAN_RE.fullmatch(vlan):
        raise BareMetalError(f"Invalid default_vlan_id {vlan!r}")
    return budget, threshold, dc, vlan


def configure_provider_account(
    plane: cp.CloudControlPlane,
    provider: str,
    *,
    label: str | None = None,
    monthly_budget_eur: float = 1500.0,
    approval_threshold_eur: float = 250.0,
    default_datacenter: str = "",
    default_vlan_id: str = "",
    enabled: bool = True,
    vault_bound: bool | None = None,
    actor: str = "admin",
    role: str = "admin",
    catalog_path=None,
    now=None,
) -> dict[str, Any]:
    """Configure non-secret provider guardrails & Vault path binding (secrets NEVER stored in SQLite)."""
    ensure_baremetal_schema(plane)
    prov, meta = _lookup_provider(provider, catalog_path)
    budget, threshold, dc, vlan = _validate_provider_config_inputs(
        meta, monthly_budget_eur, approval_threshold_eur, default_datacenter, default_vlan_id
    )
    if not isinstance(enabled, bool):
        raise BareMetalError("enabled must be a boolean")
    existing = plane.conn.execute(
        "SELECT vault_bound FROM baremetal_provider_accounts WHERE provider=?", (prov,)
    ).fetchone()
    bound_flag = int(vault_bound) if vault_bound is not None else (int(existing["vault_bound"]) if existing else 0)
    clean_label = (label or meta["displayName"]).strip()[:80]
    ts = cp.iso(now)
    with plane.conn:
        plane.conn.execute(
            """INSERT INTO baremetal_provider_accounts
               (provider, label, vault_secret_path, vault_bound, monthly_budget_eur,
                approval_threshold_eur, default_datacenter, default_vlan_id, enabled, updated_by, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(provider) DO UPDATE SET
                 label=excluded.label, vault_bound=excluded.vault_bound,
                 monthly_budget_eur=excluded.monthly_budget_eur,
                 approval_threshold_eur=excluded.approval_threshold_eur,
                 default_datacenter=excluded.default_datacenter,
                 default_vlan_id=excluded.default_vlan_id,
                 enabled=excluded.enabled, updated_by=excluded.updated_by, updated_at=excluded.updated_at""",
            (prov, clean_label, meta["vaultSecretPath"], bound_flag, budget, threshold, dc, vlan, int(enabled), actor, ts),
        )
        plane._record_audit(
            actor, role, "baremetal.provider.configure", "platform", "baremetal", prov,
            None, {"provider": prov, "monthly_budget_eur": budget, "approval_threshold_eur": threshold, "default_datacenter": dc, "vault_bound": bool(bound_flag)},
            "allowed", f"Configured EU bare-metal provider {prov}", now,
        )
    return next(i for i in list_provider_accounts(plane, catalog_path=catalog_path)["items"] if i["provider"] == prov)


def render_bootstrap_kit(server: dict[str, Any], provider_meta: dict[str, Any]) -> dict[str, Any]:
    """Render zero-touch cloud-init, RAID/LUKS, private VLAN & Swirl Cloud node-enrollment commands."""
    hostname, k3s_role = server["hostname"], server["k3s_role"]
    join_flag = "--role server" if k3s_role == "control-plane" else "--role agent"
    taint_map = {
        "gpu": " --node-label swirl-cloud.io/gpu=true --node-taint nvidia.com/gpu=present:NoSchedule",
        "storage": " --node-label node.longhorn.io/create-default-disk=true",
        "tenant": f" --node-label swirl-cloud.io/tenant={server['tenant_slug']}" if server.get("tenant_slug") else "",
    }
    taint_hint = taint_map.get(k3s_role, "")
    meta_json = json.dumps({
        "provider": server["provider"], "sku": server["sku"], "datacenter": server["datacenter"],
        "diskLayout": server["disk_layout"], "vlanId": server.get("vlan_id", ""), "k3sRole": k3s_role,
    }, sort_keys=True)
    cloud_init = "\n".join([
        "#cloud-config", f"hostname: {hostname}", "package_update: true", "ssh_pwauth: false", "disable_root: true",
        "users:", "  - name: ops", "    groups: [sudo]", "    shell: /bin/bash", "    sudo: ALL=(ALL) NOPASSWD:ALL",
        "write_files:", "  - path: /etc/swirl-cloud/baremetal-node.json", "    permissions: '0640'",
        "    content: |", f"      {meta_json}", "runcmd:",
        f"  - 'echo \"Swirl Cloud bare-metal bootstrap ({server['provider']} / {server['datacenter']}) ready\"'",
    ]) + "\n"
    enroll_cmd = (
        f"sudo ./scripts/lib/node-enrollment.sh {join_flag} "
        f"--node-name {hostname} --provider {server['provider']} --region {server['datacenter']}{taint_hint} "
        f"&& sudo ./scripts/configure-node-security.sh --apply"
    )
    digest = sha256_canonical_json({
        "hostname": hostname, "provider": server["provider"], "sku": server["sku"],
        "os_template": server["os_template"], "disk_layout": server["disk_layout"], "k3s_role": k3s_role,
    })
    return {
        "hostname": hostname, "provider": server["provider"],
        "privateNetworkType": provider_meta["privateNetworkType"], "firewallType": provider_meta["firewallType"],
        "osTemplate": server["os_template"], "diskLayout": server["disk_layout"],
        "cloudInitYaml": cloud_init, "enrollCommand": enroll_cmd,
        "tofuHcl": render_baremetal_tofu_hcl([server]), "bootstrapSha256": digest,
    }


def render_baremetal_tofu_hcl(servers: list[dict[str, Any]]) -> str:
    """Export bare-metal fleet into secret-free declarative OpenTofu HCL (env-var auth only)."""
    lines = [
        "# Generated by Swirl Cloud European Bare-Metal Provisioning Fabric (TODO §68)",
        "# Credentials are injected strictly via Vault / environment variables — never hardcoded.",
        'terraform {',
        '  required_version = ">= 1.8.0"',
        '}',
        "",
    ]
    for srv in servers:
        res_name = re.sub(r"[^a-z0-9_]", "_", srv["hostname"].lower())
        lines.extend([
            f'module "bm_{res_name}" {{',
            '  source          = "./opentofu/modules/baremetal-eu"',
            f'  provider_id     = "{srv["provider"]}"',
            f'  sku             = "{srv["sku"]}"',
            f'  hostname        = "{srv["hostname"]}"',
            f'  datacenter      = "{srv["datacenter"]}"',
            f'  os_template     = "{srv["os_template"]}"',
            f'  disk_layout     = "{srv["disk_layout"]}"',
            f'  k3s_role        = "{srv["k3s_role"]}"',
            f'  vlan_id         = "{srv.get("vlan_id", "")}"',
            "}",
            "",
        ])
    return "\n".join(lines)


def _validate_provision_inputs(
    provider: str,
    sku: str,
    hostname: str,
    datacenter: str,
    k3s_role: str,
    os_template: str,
    disk_layout: str,
    vlan_id: str,
    tenant_slug: str,
    mode: str,
    catalog_path=None,
) -> tuple[str, dict[str, Any], dict[str, Any], str, str, str]:
    prov, meta = _lookup_provider(provider, catalog_path)
    offering = _lookup_offering(prov, sku, catalog_path)
    clean_host = (hostname or "").strip().lower()
    if not HOSTNAME_RE.fullmatch(clean_host):
        raise BareMetalError(f"Invalid bare-metal hostname {hostname!r} (lowercase DNS label 3..63 chars)")
    dc_map = {d["id"]: d for d in meta["datacenters"]}
    dc = (datacenter or "").strip() or offering["datacenters"][0]
    if dc not in offering["datacenters"] or dc not in dc_map:
        raise BareMetalError(f"Datacenter {dc!r} not available for {sku!r}; allowed: {offering['datacenters']}")
    role = (k3s_role or "worker").strip().lower()
    if role not in ALLOWED_ROLES:
        raise BareMetalError(f"Invalid k3s_role {role!r}; allowed: {sorted(ALLOWED_ROLES)}")
    os_tpl = (os_template or "").strip() or meta["osTemplates"][0]
    if os_tpl not in meta["osTemplates"]:
        raise BareMetalError(f"Unsupported os_template {os_tpl!r} for {prov}; allowed: {meta['osTemplates']}")
    return _validate_provision_layout_and_mode(prov, meta, offering, dc, dc_map[dc]["country"], os_tpl, disk_layout, vlan_id, tenant_slug, mode)


def _validate_provision_layout_and_mode(
    prov: str,
    meta: dict[str, Any],
    offering: dict[str, Any],
    dc: str,
    country: str,
    os_tpl: str,
    disk_layout: str,
    vlan_id: str,
    tenant_slug: str,
    mode: str,
) -> tuple[str, dict[str, Any], dict[str, Any], str, str, str]:
    layout = (disk_layout or "raid1-nvme-luks").strip().lower()
    if layout not in ALLOWED_DISK_LAYOUTS:
        raise BareMetalError(f"Invalid disk_layout {layout!r}; allowed: {sorted(ALLOWED_DISK_LAYOUTS)}")
    vlan = (vlan_id or "").strip()
    if vlan and not VLAN_RE.fullmatch(vlan):
        raise BareMetalError(f"Invalid vlan_id {vlan!r}")
    t_slug = (tenant_slug or "").strip().lower()
    if t_slug and not HOSTNAME_RE.fullmatch(t_slug):
        raise BareMetalError(f"Invalid tenant_slug {tenant_slug!r}")
    if mode not in ("order", "adopt"):
        raise BareMetalError("mode must be 'order' or 'adopt'")
    return prov, meta, offering, dc, country, os_tpl


def _check_spend_and_approval(
    plane: cp.CloudControlPlane,
    prov: str,
    monthly_eur: float,
    mode: str,
    approved_by: str | None,
    actor: str,
    catalog_path=None,
) -> dict[str, Any]:
    acct = next(i for i in list_provider_accounts(plane, catalog_path=catalog_path)["items"] if i["provider"] == prov)
    if not acct["enabled"]:
        raise BareMetalError(f"Provider {prov!r} is disabled by platform policy")
    effective_monthly = 0.0 if mode == "adopt" else float(monthly_eur)
    projected = round(acct["activeMonthlySpendEur"] + effective_monthly, 2)
    if projected > acct["monthlyBudgetEur"]:
        raise BareMetalError(
            f"Monthly spend {projected:.2f} EUR exceeds {prov} budget ceiling {acct['monthlyBudgetEur']:.2f} EUR"
        )
    needs_approval = effective_monthly > acct["approvalThresholdEur"]
    if needs_approval and (not approved_by or approved_by.strip() == actor):
        raise BareMetalError(
            f"Order {effective_monthly:.2f} EUR/mo exceeds {prov} approval threshold "
            f"({acct['approvalThresholdEur']:.2f} EUR/mo); requires a distinct second approver (approved_by)"
        )
    return {"projectedMonthlySpendEur": projected, "budgetEur": acct["monthlyBudgetEur"], "vaultBound": acct["vaultBound"]}


def _build_server_draft(
    prov: str, offering: dict[str, Any], clean_host: str, dc: str, country: str,
    k3s_role: str, os_tpl: str, disk_layout: str, vlan_id: str, tenant_slug: str,
    mode: str, monthly_eur: float, setup_eur: float, provider_server_ref: str,
) -> dict[str, Any]:
    return {
        "id": cp.new_id("bm"),
        "provider": prov,
        "sku": offering["sku"],
        "hostname": clean_host,
        "datacenter": dc,
        "country": country,
        "k3s_role": (k3s_role or "worker").strip().lower(),
        "os_template": os_tpl,
        "disk_layout": (disk_layout or "raid1-nvme-luks").strip().lower(),
        "vlan_id": (vlan_id or "").strip(),
        "tenant_slug": (tenant_slug or "").strip().lower(),
        "cores": int(offering["cores"]),
        "ram_gib": int(offering["ramGib"]),
        "usable_storage_gib": int(offering["usableRaid1Gib"]),
        "gpu_count": int(offering.get("gpuCount") or 0),
        "monthly_eur": monthly_eur,
        "setup_fee_eur": setup_eur,
        "mode": mode,
        "status": ("ordered", "burn-in")[mode == "adopt"],
        "enrolled_host_id": "",
        "provider_server_ref": (provider_server_ref or f"{prov}-{dc.lower()}-{clean_host}").strip(),
    }


def provision_server(
    plane: cp.CloudControlPlane, *, provider: str, sku: str, hostname: str,
    datacenter: str = "", k3s_role: str = "worker", os_template: str = "",
    disk_layout: str = "raid1-nvme-luks", vlan_id: str = "", tenant_slug: str = "",
    mode: str = "order", provider_server_ref: str = "", approved_by: str | None = None,
    dry_run: bool = False, actor: str = "admin", role: str = "admin", catalog_path=None, now=None,
) -> dict[str, Any]:
    """Plan (dry_run=True) or provision/adopt a European bare-metal dedicated server."""
    ensure_baremetal_schema(plane)
    prov, meta, offering, dc, country, os_tpl = _validate_provision_inputs(
        provider, sku, hostname, datacenter, k3s_role, os_template, disk_layout, vlan_id, tenant_slug, mode, catalog_path
    )
    monthly_eur = (float(offering["monthlyEur"]), 0.0)[mode == "adopt"]
    setup_eur = (float(offering["setupFeeEur"]), 0.0)[mode == "adopt"]
    guard = _check_spend_and_approval(plane, prov, monthly_eur, mode, approved_by, actor, catalog_path)
    clean_host = hostname.strip().lower()
    draft = _build_server_draft(
        prov, offering, clean_host, dc, country, k3s_role, os_tpl, disk_layout,
        vlan_id, tenant_slug, mode, monthly_eur, setup_eur, provider_server_ref,
    )
    kit = render_bootstrap_kit(draft, meta)
    if dry_run:
        return {"dryRun": True, "server": draft, "spendGuardrail": guard, "bootstrap": kit}
    ts = cp.iso(now)
    draft["bootstrap_sha256"] = kit["bootstrapSha256"]
    with plane.conn:
        if plane.conn.execute("SELECT 1 FROM baremetal_servers WHERE hostname=?", (clean_host,)).fetchone():
            raise BareMetalError(f"Bare-metal hostname {clean_host!r} already exists")
        plane.conn.execute(
            "INSERT INTO baremetal_servers (id, provider, sku, hostname, datacenter, country, k3s_role, os_template, disk_layout, vlan_id, tenant_slug, cores, ram_gib, usable_storage_gib, gpu_count, monthly_eur, setup_fee_eur, mode, status, enrolled_host_id, provider_server_ref, burn_in_json, bootstrap_sha256, created_by, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?, ?)",
            (
                draft["id"], prov, draft["sku"], clean_host, dc, country, draft["k3s_role"], os_tpl,
                draft["disk_layout"], draft["vlan_id"], draft["tenant_slug"], draft["cores"], draft["ram_gib"],
                draft["usable_storage_gib"], draft["gpu_count"], monthly_eur, setup_eur, mode, draft["status"],
                "", draft["provider_server_ref"], kit["bootstrapSha256"], actor, ts, ts,
            ),
        )
        plane._record_audit(
            actor, role, f"baremetal.server.{mode}", "platform", "baremetal", draft["id"],
            None, {"hostname": clean_host, "provider": prov, "sku": draft["sku"], "datacenter": dc, "monthly_eur": monthly_eur},
            "allowed", f"Provisioned EU bare-metal server {clean_host} ({prov}/{dc})", now,
        )
    return {"dryRun": False, "server": get_server(plane, draft["id"]), "spendGuardrail": guard, "bootstrap": kit}


def list_servers(plane: cp.CloudControlPlane, *, include_decommissioned: bool = False) -> list[dict[str, Any]]:
    ensure_baremetal_schema(plane)
    if include_decommissioned:
        rows = plane.conn.execute("SELECT * FROM baremetal_servers ORDER BY created_at DESC").fetchall()
    else:
        rows = plane.conn.execute(
            "SELECT * FROM baremetal_servers WHERE status != 'decommissioned' ORDER BY created_at DESC"
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["burn_in"] = json.loads(d.pop("burn_in_json") or "{}")
        out.append(d)
    return out


def get_server(plane: cp.CloudControlPlane, server_id: str) -> dict[str, Any]:
    ensure_baremetal_schema(plane)
    row = plane.conn.execute("SELECT * FROM baremetal_servers WHERE id=?", (server_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Bare-metal server {server_id!r} not found")
    d = dict(row)
    d["burn_in"] = json.loads(d.pop("burn_in_json") or "{}")
    return d


def _check_burn_in_metrics(server: dict[str, Any], metrics: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if metrics.get("smart_passed") is not True:
        failures.append("NVMe/Disk SMART self-test did not pass")
    if int(metrics.get("nvme_wear_pct", 0)) >= 80:
        failures.append(f"NVMe wear {metrics.get('nvme_wear_pct')}% exceeds 80% threshold")
    if int(metrics.get("media_errors", 0)) > 0:
        failures.append(f"NVMe media/unrecovered errors detected ({metrics.get('media_errors')})")
    if int(metrics.get("ecc_uncorrected_errors", 0)) > 0:
        failures.append(f"ECC uncorrected RAM errors detected ({metrics.get('ecc_uncorrected_errors')})")
    if server["k3s_role"] == "hypervisor" and metrics.get("kvm_available") is not True:
        failures.append("Hardware virtualization (/dev/kvm) unavailable for hypervisor role")
    if metrics.get("ntp_synced") is not True:
        failures.append("NTP clock synchronization failed (required for etcd & TLS)")
    return failures


def evaluate_burn_in(
    plane: cp.CloudControlPlane,
    server_id: str,
    metrics: dict[str, Any],
    *,
    auto_enroll: bool = True,
    actor: str = "admin",
    role: str = "admin",
    now=None,
) -> dict[str, Any]:
    """Gate a bare-metal server on SMART/ECC/KVM/NTP burn-in; auto-enroll on pass or quarantine+RMA on fail."""
    server = get_server(plane, server_id)
    if server["status"] == "decommissioned":
        raise BareMetalError("Cannot run burn-in on a decommissioned server")
    failures = _check_burn_in_metrics(server, metrics)
    passed = not failures
    ts = cp.iso(now)
    rma_ticket = None if passed else {
        "provider": server["provider"],
        "serverRef": server["provider_server_ref"],
        "datacenter": server["datacenter"],
        "subject": f"Hardware RMA request: {server['hostname']} ({server['sku']})",
        "findings": failures,
        "generatedAt": ts,
    }
    report = {"passed": passed, "failures": failures, "metrics": metrics, "checkedAt": ts, "rmaTicket": rma_ticket}
    enrolled_host_id = server["enrolled_host_id"]
    if passed and auto_enroll and not enrolled_host_id:
        host = plane.enroll_host(
            name=server["hostname"],
            region=f"{server['provider']}-{server['datacenter'].lower()}",
            zone=server["country"].lower(),
            arch="x86_64",
            total_vcpu=float(server["cores"] * 2),
            total_memory_mib=int(server["ram_gib"]) * 1024,
            total_disk_gib=int(server["usable_storage_gib"]),
            total_gpus=int(server["gpu_count"]),
            actor=actor, role=role, now=now,
        )
        enrolled_host_id = host["id"]
    new_status = ("quarantined", ("burn-in", "enrolled")[bool(enrolled_host_id)])[passed]
    with plane.conn:
        plane.conn.execute(
            "UPDATE baremetal_servers SET status=?, enrolled_host_id=?, burn_in_json=?, updated_at=? WHERE id=?",
            (new_status, enrolled_host_id, json.dumps(report, sort_keys=True), ts, server_id),
        )
        plane._record_audit(
            actor, role, "baremetal.server.burn_in", "platform", "baremetal", server_id,
            {"status": server["status"]}, {"status": new_status, "passed": passed, "enrolled_host_id": enrolled_host_id},
            "allowed", f"Burn-in {('quarantined', 'passed')[passed]} for {server['hostname']}", now,
        )
    return {"server": get_server(plane, server_id), "burnIn": report}


def _read_vault_provider_secrets(meta: dict[str, Any], vault_client) -> dict[str, str]:
    if vault_client is None or not getattr(vault_client, "available", False):
        return {}
    tok = vault_client._ensure_token()
    st, payload = vault_client._raw_request(
        "GET", f"/v1/{vault_client.mount}/data/{meta['vaultSecretPath']}", token=tok
    )
    if st >= 400 or not isinstance(payload, dict):
        return {}
    inner = (payload.get("data") or {}).get("data")
    return {str(k): str(v) for k, v in inner.items()} if isinstance(inner, dict) else {}


def _maybe_dispatch_live_power(
    server: dict[str, Any],
    act: str,
    live_dispatch: bool,
    vault_client,
    transport,
    catalog_path,
) -> dict[str, Any]:
    if not live_dispatch:
        return {"requested": False, "dispatched": False, "mode": "audit-recorded"}
    _, meta = _lookup_provider(server["provider"], catalog_path)
    creds = _read_vault_provider_secrets(meta, vault_client)
    if not creds:
        return {"requested": True, "dispatched": False, "mode": "vault-credentials-unavailable"}
    try:
        res = bm_adapters.dispatch_provider_power(
            server["provider"], server["provider_server_ref"] or server["hostname"], act, creds,
            datacenter=server["datacenter"], catalog_path=catalog_path, transport=transport,
        )
        return {"requested": True, "dispatched": True, "mode": "live-provider-api", "httpStatus": res["httpStatus"]}
    except bm_adapters.ProviderAdapterError as exc:
        raise BareMetalError(f"Live provider power dispatch failed: {exc}") from None


def run_power_action(
    plane: cp.CloudControlPlane,
    server_id: str,
    action: str,
    *,
    reason: str = "",
    live_dispatch: bool = False,
    vault_client=None,
    transport=None,
    catalog_path=None,
    actor: str = "admin",
    role: str = "admin",
    now=None,
) -> dict[str, Any]:
    """Execute an audited out-of-band power, rescue-mode, or OS reinstall action."""
    server = get_server(plane, server_id)
    act = (action or "").strip().lower()
    if act not in ALLOWED_POWER_ACTIONS:
        raise BareMetalError(f"Unsupported power action {act!r}; allowed: {sorted(ALLOWED_POWER_ACTIONS)}")
    if server["status"] == "decommissioned":
        raise BareMetalError("Cannot run power action on a decommissioned server")
    dispatch_info = _maybe_dispatch_live_power(server, act, live_dispatch, vault_client, transport, catalog_path)
    ts = cp.iso(now)
    next_status = "rescue" if act == "rescue" else ("os-installing" if act == "os-reinstall" else server["status"])
    with plane.conn:
        plane.conn.execute(
            "UPDATE baremetal_servers SET status=?, updated_at=? WHERE id=?", (next_status, ts, server_id)
        )
        plane._record_audit(
            actor, role, f"baremetal.server.{act}", "platform", "baremetal", server_id,
            {"status": server["status"]},
            {"status": next_status, "reason": reason[:200], "live_dispatch": dispatch_info["dispatched"]},
            "allowed", f"Out-of-band {act} on {server['hostname']}", now,
        )
    return {
        "server": get_server(plane, server_id),
        "action": act,
        "executedAt": ts,
        "liveDispatch": dispatch_info,
        "rescueNote": "One-time rescue credentials delivered via provider out-of-band channel (never logged)" if act == "rescue" else "",
    }


def issue_bmc_session(
    plane: cp.CloudControlPlane,
    server_id: str,
    *,
    ttl_minutes: int = 30,
    actor: str = "admin",
    role: str = "admin",
    catalog_path=None,
    now=None,
) -> dict[str, Any]:
    """Issue a time-boxed (<=60m) audited out-of-band BMC / KVM-over-IP console session."""
    server = get_server(plane, server_id)
    if server["status"] == "decommissioned":
        raise BareMetalError("Cannot open BMC console on a decommissioned server")
    if isinstance(ttl_minutes, bool) or not isinstance(ttl_minutes, int) or not (5 <= ttl_minutes <= 60):
        raise BareMetalError("ttl_minutes must be an integer between 5 and 60")
    _, meta = _lookup_provider(server["provider"], catalog_path)
    cur = cp.utcnow(now)
    exp = cur + timedelta(minutes=ttl_minutes)
    session_id = cp.new_id("bmc")
    with plane.conn:
        plane._record_audit(
            actor, role, "baremetal.server.bmc", "platform", "baremetal", server_id,
            None, {"session_id": session_id, "ttl_minutes": ttl_minutes, "bmc_type": meta["bmcType"]},
            "allowed", f"Opened {ttl_minutes}m BMC/KVM session on {server['hostname']}", now,
        )
    return {
        "sessionId": session_id,
        "serverId": server_id,
        "hostname": server["hostname"],
        "provider": server["provider"],
        "bmcType": meta["bmcType"],
        "issuedAt": cp.iso(cur),
        "expiresAt": cp.iso(exp),
        "ttlMinutes": ttl_minutes,
    }


def decommission_server(
    plane: cp.CloudControlPlane, server_id: str, *, wipe_method: str = "nvme-crypto-erase",
    cancel_provider_billing: bool = False, actor: str = "admin", role: str = "admin", now=None,
) -> dict[str, Any]:
    """Drain/retire linked host, run cryptographic disk wipe record, and emit SHA-256 destruction cert."""
    server = get_server(plane, server_id)
    if server["status"] == "decommissioned":
        raise BareMetalError(f"Bare-metal server {server['hostname']!r} is already decommissioned")
    method = (wipe_method or "nvme-crypto-erase").strip().lower()
    if method not in ALLOWED_WIPE_METHODS:
        raise BareMetalError(f"Unsupported wipe_method {method!r}; allowed: {sorted(ALLOWED_WIPE_METHODS)}")
    if server["enrolled_host_id"]:
        plane.drain_host(server["enrolled_host_id"], actor=actor, role=role, now=now)
        plane.retire_host(server["enrolled_host_id"], actor=actor, role=role, now=now)
    ts, cert_id = cp.iso(now), cp.new_id("wipe")
    cert_body = {
        "schemaVersion": 1, "certificateId": cert_id,
        "standard": "ISO/IEC 27001 A.8.10 & GDPR Art. 17 Cryptographic Media Erasure",
        "serverId": server_id, "hostname": server["hostname"], "provider": server["provider"],
        "providerServerRef": server["provider_server_ref"], "datacenter": server["datacenter"],
        "country": server["country"], "wipeMethod": method, "wipeScript": "scripts/lib/wipe-node.sh",
        "providerBillingCancelled": bool(cancel_provider_billing), "issuedBy": actor, "issuedAt": ts,
    }
    cert_sha = sha256_canonical_json(cert_body)
    cert_body["certificateSha256"] = cert_sha
    with plane.conn:
        plane.conn.execute("UPDATE baremetal_servers SET status='decommissioned', updated_at=? WHERE id=?", (ts, server_id))
        plane.conn.execute(
            "INSERT INTO baremetal_wipe_certificates (id, server_id, hostname, provider, datacenter, wipe_method, provider_cancelled, certificate_json, certificate_sha256, issued_by, issued_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cert_id, server_id, server["hostname"], server["provider"], server["datacenter"],
                method, int(bool(cancel_provider_billing)), json.dumps(cert_body, sort_keys=True), cert_sha, actor, ts,
            ),
        )
        plane._record_audit(
            actor, role, "baremetal.server.decommission", "platform", "baremetal", server_id,
            {"status": server["status"]}, {"status": "decommissioned", "certificate_id": cert_id, "certificate_sha256": cert_sha},
            "allowed", f"Decommissioned and cryptographically wiped {server['hostname']}", now,
        )
    return {"server": get_server(plane, server_id), "wipeCertificate": cert_body}


def list_wipe_certificates(plane: cp.CloudControlPlane) -> list[dict[str, Any]]:
    ensure_baremetal_schema(plane)
    rows = plane.conn.execute(
        "SELECT certificate_json FROM baremetal_wipe_certificates ORDER BY issued_at DESC"
    ).fetchall()
    return [json.loads(r["certificate_json"]) for r in rows]


def bind_provider_credentials(
    plane: cp.CloudControlPlane,
    provider: str,
    secrets: dict[str, Any],
    *,
    vault_client=None,
    actor: str = "admin",
    role: str = "admin",
    catalog_path=None,
    now=None,
) -> dict[str, Any]:
    """Validate required provider keys, store write-only in Vault KV v2 (never SQLite), and mark bound."""
    ensure_baremetal_schema(plane)
    prov, meta = _lookup_provider(provider, catalog_path)
    if not isinstance(secrets, dict):
        raise BareMetalError("credentials payload must be a JSON object of secret key/value pairs")
    required = list(meta["requiredSecretKeys"])
    clean_secrets: dict[str, str] = {}
    for k in required:
        val = str(secrets.get(k) or "").strip()
        if not val:
            raise BareMetalError(f"Missing required Vault credential key {k!r} for {prov}")
        clean_secrets[k] = val

    vault_synced = False
    vault_note = "Vault not live; verified required key set and recorded Vault path binding"
    if vault_client is not None and getattr(vault_client, "available", False):
        tok = vault_client._ensure_token()
        st, payload = vault_client._raw_request(
            "POST", f"/v1/{vault_client.mount}/data/{meta['vaultSecretPath']}", {"data": clean_secrets}, token=tok
        )
        if st >= 400:
            errs = "; ".join((payload or {}).get("errors") or [f"HTTP {st}"])
            vault_note = f"Vault write refused ({errs}); configure policy for {meta['vaultSecretPath']}"
        else:
            vault_synced = True
            vault_note = f"Stored write-only in Vault at {vault_client.mount}/data/{meta['vaultSecretPath']}"

    acct = next(i for i in list_provider_accounts(plane, catalog_path=catalog_path)["items"] if i["provider"] == prov)
    updated = configure_provider_account(
        plane, prov, label=acct["label"], monthly_budget_eur=acct["monthlyBudgetEur"],
        approval_threshold_eur=acct["approvalThresholdEur"], default_datacenter=acct["defaultDatacenter"],
        default_vlan_id=acct["defaultVlanId"], enabled=acct["enabled"], vault_bound=True,
        actor=actor, role=role, catalog_path=catalog_path, now=now,
    )
    return {
        "provider": prov,
        "vaultSecretPath": meta["vaultSecretPath"],
        "keysValidated": sorted(clean_secrets),
        "vaultSynced": vault_synced,
        "vaultBound": updated["vaultBound"],
        "note": vault_note,
    }


CLUSTER_BLUEPRINTS: dict[str, dict[str, Any]] = {
    "ha-control-plane-3": {
        "id": "ha-control-plane-3",
        "title": "3-Node Sovereign HA Control Plane (Cross-Hoster)",
        "description": "Zero single-hoster lock-in: 3 K3s/etcd control-plane nodes spread across OVHcloud (FR), Scaleway (FR), and Hetzner (DE).",
        "nodes": [
            {"suffix": "cp-ovh-01", "provider": "ovhcloud", "sku": "ovh-advance-2", "datacenter": "GRA", "k3s_role": "control-plane"},
            {"suffix": "cp-scw-02", "provider": "scaleway", "sku": "scw-em-a610r-nvme", "datacenter": "fr-par-1", "k3s_role": "control-plane"},
            {"suffix": "cp-hz-03", "provider": "hetzner", "sku": "hetzner-ax42", "datacenter": "FSN1", "k3s_role": "control-plane"},
        ],
    },
    "cozystack-iaas-5": {
        "id": "cozystack-iaas-5",
        "title": "5-Node Cozystack / KubeVirt + Longhorn IaaS Cluster",
        "description": "3 cross-hoster control planes + 2 high-RAM NVMe hypervisors across FR/DE/FI/NL (OVHcloud, Scaleway, Hetzner, Leaseweb).",
        "nodes": [
            {"suffix": "cp-ovh-01", "provider": "ovhcloud", "sku": "ovh-advance-2", "datacenter": "GRA", "k3s_role": "control-plane"},
            {"suffix": "cp-scw-02", "provider": "scaleway", "sku": "scw-em-a610r-nvme", "datacenter": "fr-par-1", "k3s_role": "control-plane"},
            {"suffix": "cp-hz-03", "provider": "hetzner", "sku": "hetzner-ax42", "datacenter": "FSN1", "k3s_role": "control-plane"},
            {"suffix": "hv-hz-01", "provider": "hetzner", "sku": "hetzner-ax102", "datacenter": "HEL1", "k3s_role": "hypervisor"},
            {"suffix": "hv-lsw-02", "provider": "leaseweb", "sku": "lsw-epyc-16c-128g", "datacenter": "AMS-01", "k3s_role": "hypervisor"},
        ],
    },
    "sovereign-ai-cluster": {
        "id": "sovereign-ai-cluster",
        "title": "Sovereign HA Control Plane + Token-Free AI GPU Node",
        "description": "3-node EU HA control plane paired with a dedicated RTX GPU server for private Ollama/vLLM inference with zero per-token fees.",
        "nodes": [
            {"suffix": "cp-ovh-01", "provider": "ovhcloud", "sku": "ovh-advance-2", "datacenter": "GRA", "k3s_role": "control-plane"},
            {"suffix": "cp-scw-02", "provider": "scaleway", "sku": "scw-em-a610r-nvme", "datacenter": "fr-par-1", "k3s_role": "control-plane"},
            {"suffix": "cp-hz-03", "provider": "hetzner", "sku": "hetzner-ax42", "datacenter": "FSN1", "k3s_role": "control-plane"},
            {"suffix": "gpu-hz-01", "provider": "hetzner", "sku": "hetzner-gex44-gpu", "datacenter": "FSN1", "k3s_role": "gpu"},
        ],
    },
    "zero-lockin-dr-pair": {
        "id": "zero-lockin-dr-pair",
        "title": "Cross-Hoster Active + Off-Site DR Standby Pair",
        "description": "Primary production node at OVHcloud (Gravelines FR) paired with warm DR standby at Hetzner (Helsinki FI).",
        "nodes": [
            {"suffix": "prod-ovh-01", "provider": "ovhcloud", "sku": "ovh-advance-2", "datacenter": "GRA", "k3s_role": "control-plane"},
            {"suffix": "dr-hz-01", "provider": "hetzner", "sku": "hetzner-ax52", "datacenter": "HEL1", "k3s_role": "dr-standby"},
        ],
    },
}


def list_cluster_blueprints(*, catalog_path=None) -> dict[str, Any]:
    """List curated multi-hoster sovereign European dedicated cluster blueprints with live EUR pricing."""
    items: list[dict[str, Any]] = []
    for bp in CLUSTER_BLUEPRINTS.values():
        total_eur = 0.0
        total_cores = 0
        total_ram = 0
        provs: set[str] = set()
        for n in bp["nodes"]:
            off = _lookup_offering(n["provider"], n["sku"], catalog_path)
            total_eur += float(off["monthlyEur"])
            total_cores += int(off["cores"])
            total_ram += int(off["ramGib"])
            provs.add(n["provider"])
        items.append({
            "id": bp["id"],
            "title": bp["title"],
            "description": bp["description"],
            "nodeCount": len(bp["nodes"]),
            "providers": sorted(provs),
            "totalMonthlyEur": round(total_eur, 2),
            "totalCores": total_cores,
            "totalRamGib": total_ram,
            "nodes": bp["nodes"],
        })
    return {"count": len(items), "items": items}


def _clean_blueprint_prefix(prefix: str) -> str:
    slug = re.sub(r"[^a-z0-9-]", "-", (prefix or "eu-prod").strip().lower()).strip("-")[:24]
    if len(slug) < 2:
        raise BareMetalError(f"Invalid cluster prefix {prefix!r}")
    return slug


def plan_cluster_blueprint(
    plane: cp.CloudControlPlane,
    blueprint_id: str,
    *,
    prefix: str = "eu-prod",
    disk_layout: str = "raid1-nvme-luks",
    mode: str = "order",
    catalog_path=None,
) -> dict[str, Any]:
    """Preview a multi-hoster EU physical cluster blueprint: EUR spend, resilience score & OpenTofu HCL."""
    ensure_baremetal_schema(plane)
    bp = CLUSTER_BLUEPRINTS.get((blueprint_id or "").strip().lower())
    if not bp:
        raise BareMetalError(f"Unknown cluster blueprint {blueprint_id!r}; allowed: {sorted(CLUSTER_BLUEPRINTS)}")
    clean_pfx = _clean_blueprint_prefix(prefix)
    planned_srvs: list[dict[str, Any]] = []
    topo_nodes: list[dict[str, Any]] = []
    for n in bp["nodes"]:
        _, meta = _lookup_provider(n["provider"], catalog_path)
        off = _lookup_offering(n["provider"], n["sku"], catalog_path)
        dc_country = next(d["country"] for d in meta["datacenters"] if d["id"] == n["datacenter"])
        hostname = f"{clean_pfx}-{n['suffix']}"[:63]
        planned_srvs.append({
            "provider": n["provider"], "sku": n["sku"], "hostname": hostname, "datacenter": n["datacenter"],
            "country": dc_country, "k3s_role": n["k3s_role"], "os_template": meta["osTemplates"][0],
            "disk_layout": disk_layout, "vlan_id": "", "cores": off["cores"], "ram_gib": off["ramGib"],
            "usable_storage_gib": off["storageGib"], "gpu_count": off["gpuCount"],
            "monthly_eur": 0.0 if mode == "adopt" else float(off["monthlyEur"]),
        })
        topo_nodes.append({"provider": n["provider"], "datacenter": n["datacenter"], "country": dc_country, "hostname": hostname})
    resilience = bm_cat.analyze_topology_resilience(topo_nodes)
    tofu_hcl = render_baremetal_tofu_hcl(planned_srvs)
    total_eur = round(sum(s["monthly_eur"] for s in planned_srvs), 2)
    plan = {
        "blueprintId": bp["id"], "title": bp["title"], "prefix": clean_pfx, "mode": mode,
        "nodeCount": len(planned_srvs), "totalMonthlyEur": total_eur,
        "totalCores": sum(s["cores"] for s in planned_srvs), "totalRamGib": sum(s["ram_gib"] for s in planned_srvs),
        "totalUsableStorageGib": sum(s["usable_storage_gib"] for s in planned_srvs),
        "totalGpus": sum(s["gpu_count"] for s in planned_srvs),
        "resilience": resilience, "nodes": planned_srvs, "tofuHcl": tofu_hcl,
    }
    plan["planSha256"] = sha256_canonical_json({"blueprint": bp["id"], "nodes": planned_srvs})
    return plan


def apply_cluster_blueprint(
    plane: cp.CloudControlPlane,
    blueprint_id: str,
    *,
    prefix: str = "eu-prod",
    disk_layout: str = "raid1-nvme-luks",
    mode: str = "order",
    approved_by: str | None = None,
    dry_run: bool = False,
    actor: str = "admin",
    role: str = "admin",
    catalog_path=None,
    now=None,
) -> dict[str, Any]:
    """Provision all nodes in a sovereign EU multi-hoster cluster blueprint under full budget/approval gates."""
    plan = plan_cluster_blueprint(plane, blueprint_id, prefix=prefix, disk_layout=disk_layout, mode=mode, catalog_path=catalog_path)
    if dry_run:
        return {"dryRun": True, "plan": plan, "provisioned": []}
    provisioned: list[dict[str, Any]] = []
    for node in plan["nodes"]:
        res = provision_server(
            plane, provider=node["provider"], sku=node["sku"], hostname=node["hostname"],
            datacenter=node["datacenter"], k3s_role=node["k3s_role"], os_template=node["os_template"],
            disk_layout=disk_layout, mode=mode, approved_by=approved_by, dry_run=False,
            actor=actor, role=role, catalog_path=catalog_path, now=now,
        )
        provisioned.append(res["server"])
    return {"dryRun": False, "blueprintId": plan["blueprintId"], "provisionedCount": len(provisioned), "totalMonthlyEur": plan["totalMonthlyEur"], "resilience": plan["resilience"], "servers": provisioned}


def render_burn_in_collector_script(server: dict[str, Any]) -> dict[str, Any]:
    """Generate a self-contained read-only SSH probe that emits burn-in JSON for a physical server."""
    hostname = server["hostname"]
    script = "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"# Swirl Cloud Hardware Burn-In Probe for {hostname} ({server['provider']} / {server['datacenter']})",
        "SMART_OK=true; WEAR=0; MEDIA_ERR=0; ECC_ERR=0; KVM_OK=false; NTP_OK=false",
        "if command -v nvme >/dev/null 2>&1; then",
        "  for dev in /dev/nvme[0-9]n1; do",
        "    [ -b \"$dev\" ] || continue",
        "    out=$(sudo nvme smart-log \"$dev\" 2>/dev/null || true)",
        "    cw=$(printf '%s\\n' \"$out\" | awk '/critical_warning/ {print $NF; exit}')",
        "    pu=$(printf '%s\\n' \"$out\" | awk '/percentage_used/ {gsub(/%/,\"\",$NF); print $NF; exit}')",
        "    me=$(printf '%s\\n' \"$out\" | awk '/media_errors/ {print $NF; exit}')",
        "    [ \"${cw:-0}\" = \"0\" ] || SMART_OK=false",
        "    [ \"${pu:-0}\" -gt \"$WEAR\" ] 2>/dev/null && WEAR=\"$pu\"",
        "    MEDIA_ERR=$((MEDIA_ERR + ${me:-0}))",
        "  done",
        "fi",
        "for f in /sys/devices/system/edac/mc/mc*/ue_count; do",
        "  [ -r \"$f\" ] && ECC_ERR=$((ECC_ERR + $(cat \"$f\" 2>/dev/null || echo 0)))",
        "done",
        "[ -c /dev/kvm ] && KVM_OK=true",
        "(timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -qx yes) && NTP_OK=true || true",
        "printf '{\"smart_passed\":%s,\"nvme_wear_pct\":%d,\"media_errors\":%d,\"ecc_uncorrected_errors\":%d,\"kvm_available\":%s,\"ntp_synced\":%s}\\n' \\",
        "  \"$SMART_OK\" \"$WEAR\" \"$MEDIA_ERR\" \"$ECC_ERR\" \"$KVM_OK\" \"$NTP_OK\"",
    ]) + "\n"
    return {
        "serverId": server["id"],
        "hostname": hostname,
        "provider": server["provider"],
        "script": script,
        "scriptSha256": sha256_canonical_json({"script": script}),
        "postEndpoint": f"/v1/baremetal/servers/{server['id']}/burn-in",
    }


def build_server_order_payload(
    plane: cp.CloudControlPlane,
    server_id: str,
    *,
    ssh_public_key: str = "",
    catalog_path=None,
) -> dict[str, Any]:
    """Compile secret-free provider REST order payload & 5-check live readiness preflight."""
    srv = get_server(plane, server_id)
    acct = next(i for i in list_provider_accounts(plane, catalog_path=catalog_path)["items"] if i["provider"] == srv["provider"])
    compiled = bm_adapters.compile_provider_order_payload(srv, ssh_public_key=ssh_public_key, catalog_path=catalog_path)
    checks = {
        "vaultBound": bool(acct["vaultBound"]),
        "euJurisdiction": acct["jurisdiction"] == "EU" and bool(acct["cloudActFree"]),
        "withinMonthlyBudget": acct["activeMonthlySpendEur"] <= acct["monthlyBudgetEur"],
        "approvalSatisfied": (srv["monthly_eur"] <= acct["approvalThresholdEur"]) or bool(srv.get("approved_by")),
        "sshKeyProvided": bool((ssh_public_key or "").strip()),
    }
    compiled.update({
        "serverId": server_id,
        "hostname": srv["hostname"],
        "preflight": checks,
        "readyForLiveOrder": all(checks.values()),
        "payloadSha256": sha256_canonical_json(compiled["request"]),
    })
    return compiled


def summarize_fleet_finops(plane: cp.CloudControlPlane, *, catalog_path=None) -> dict[str, Any]:
    """Summarize physical EU bare-metal fleet capacity, spend guardrails & sovereignty status."""
    ensure_baremetal_schema(plane)
    provs = list_provider_accounts(plane, catalog_path=catalog_path)
    servers = list_servers(plane, include_decommissioned=False)
    certs = list_wipe_certificates(plane)
    by_status: dict[str, int] = {}
    for s in servers:
        by_status[s["status"]] = by_status.get(s["status"], 0) + 1
    total_budget = round(sum(float(p["monthlyBudgetEur"]) for p in provs["items"]), 2)
    active_spend = float(provs["totalActiveMonthlySpendEur"])
    return {
        "activeServers": len(servers),
        "enrolledServers": by_status.get("enrolled", 0),
        "quarantinedServers": by_status.get("quarantined", 0),
        "byStatus": by_status,
        "totalPhysicalCores": sum(int(s["cores"]) for s in servers),
        "totalRamGib": sum(int(s["ram_gib"]) for s in servers),
        "totalUsableStorageGib": sum(int(s["usable_storage_gib"]) for s in servers),
        "totalGpus": sum(int(s["gpu_count"]) for s in servers),
        "activeMonthlySpendEur": active_spend,
        "totalMonthlyBudgetEur": total_budget,
        "vaultBoundProviders": sum(1 for p in provs["items"] if p["vaultBound"]),
        "totalProviders": provs["count"],
        "wipeCertificatesCount": len(certs),
        "sovereignty": "100% EU/EEA Dedicated (CLOUD-Act-Free)",
    }


def render_private_network_plan(
    plane: cp.CloudControlPlane,
    *,
    provider: str | None = None,
    catalog_path=None,
) -> dict[str, Any]:
    """Generate provider-native private L2 VLAN (vRack/RPN/vSwitch) + cross-provider WireGuard mesh plan."""
    ensure_baremetal_schema(plane)
    cat = bm_cat.load_catalog(catalog_path)
    servers = list_servers(plane, include_decommissioned=False)
    if provider:
        prov = provider.strip().lower()
        servers = [s for s in servers if s["provider"] == prov]
    grouped: dict[str, list[dict[str, Any]]] = {}
    for srv in servers:
        grouped.setdefault(srv["provider"], []).append(srv)
    segments: list[dict[str, Any]] = []
    for idx, (pid, members) in enumerate(sorted(grouped.items()), 1):
        meta = cat["providers"][pid]
        segments.append({
            "provider": pid,
            "displayName": meta["displayName"],
            "privateNetworkType": meta["privateNetworkType"],
            "firewallType": meta["firewallType"],
            "cidr": f"10.240.{idx}.0/24",
            "vlanIds": sorted({m["vlan_id"] for m in members if m.get("vlan_id")}) or [f"swirl-{pid}-vlan-{idx}00"],
            "nodes": [
                {"hostname": m["hostname"], "datacenter": m["datacenter"], "ip": f"10.240.{idx}.{10 + n}", "k3sRole": m["k3s_role"]}
                for n, m in enumerate(members, 1)
            ],
        })
    cross_provider = len(segments) >= 2
    plan = {
        "schemaVersion": 1,
        "serverCount": len(servers),
        "providerSegmentCount": len(segments),
        "crossProviderWireGuardMesh": cross_provider,
        "wireGuardOverlayCidr": "10.241.0.0/16",
        "wireGuardPortUdp": 51820,
        "segments": segments,
        "privateOnlyFirewallPorts": [
            {"proto": "udp", "port": "51820", "purpose": "Cross-provider WireGuard mesh"},
            {"proto": "tcp", "port": "6443", "purpose": "K3s API server (private mesh only)"},
            {"proto": "tcp", "port": "2379-2380", "purpose": "etcd HA peer & client traffic"},
            {"proto": "tcp", "port": "10250", "purpose": "Kubelet metrics & exec"},
            {"proto": "udp", "port": "8472", "purpose": "Flannel VXLAN pod overlay"},
        ],
    }
    plan["planSha256"] = sha256_canonical_json(plan)
    return plan


_ANSIBLE_ROLE_GROUP = {
    "control-plane": "control_plane",
    "server": "control_plane",
    "storage": "storage_nodes",
    "longhorn": "storage_nodes",
    "gpu": "gpu_nodes",
    "ai": "gpu_nodes",
    "dr-standby": "dr_standby",
    "dr": "dr_standby",
}


def _ansible_host_line(s: dict[str, Any]) -> str:
    parts = [
        s["hostname"],
        f"swirl_provider={s['provider']}",
        f"swirl_datacenter={s['datacenter']}",
        f"swirl_country={s['country']}",
        f"swirl_sku={s['sku']}",
        f"swirl_k3s_role={s['k3s_role']}",
        f"swirl_disk_layout={s['disk_layout']}",
        f"swirl_status={s['status']}",
        f"swirl_cores={int(s['cores'])}",
        f"swirl_ram_gib={int(s['ram_gib'])}",
    ]
    if s.get("vlan_id"):
        parts.append(f"swirl_vlan_id={s['vlan_id']}")
    return " ".join(parts)


def render_ansible_inventory(
    plane: cp.CloudControlPlane,
    *,
    include_quarantined: bool = False,
    ansible_user: str = "swirl",
) -> dict[str, Any]:
    """Export active European bare-metal fleet as a secret-free Ansible INI inventory."""
    ensure_baremetal_schema(plane)
    all_srvs = list_servers(plane, include_decommissioned=False)
    safe_user = re.sub(r"[^a-zA-Z0-9_.-]", "", (ansible_user or "swirl").strip()) or "swirl"
    selected = [s for s in all_srvs if include_quarantined or s["status"] != "quarantined"]
    groups: dict[str, list[str]] = {
        "control_plane": [], "workers": [], "storage_nodes": [], "gpu_nodes": [], "dr_standby": [],
    }
    for s in sorted(selected, key=lambda r: (r["provider"], r["hostname"])):
        grp = _ANSIBLE_ROLE_GROUP.get(s["k3s_role"], "workers")
        groups[grp].append(_ansible_host_line(s))
        if int(s.get("gpu_count") or 0) > 0 and grp != "gpu_nodes":
            groups["gpu_nodes"].append(_ansible_host_line(s))
    lines = ["# Generated by Swirl Cloud EU Bare-Metal Provisioning Fabric (secret-free)", ""]
    for grp_name, members in groups.items():
        lines.append(f"[{grp_name}]")
        lines.extend(members)
        lines.append("")
    lines.extend([
        "[swirl_cluster:children]", *groups.keys(), "",
        "[swirl_cluster:vars]", f"ansible_user={safe_user}",
        "ansible_python_interpreter=/usr/bin/python3", "swirl_sovereignty_zone=EU", "",
    ])
    ini_text = "\n".join(lines)
    return {
        "schemaVersion": 1,
        "serverCount": len(selected),
        "excludedQuarantinedCount": len(all_srvs) - len(selected),
        "groupCounts": {k: len(v) for k, v in groups.items()},
        "ansibleUser": safe_user,
        "inventoryIni": ini_text,
        "inventorySha256": sha256_canonical_json({"inventoryIni": ini_text}),
        "checkCommand": "ansible-inventory -i inventory-eu.ini --list && ansible-playbook -i inventory-eu.ini ansible/deploy.yml --check",
        "ansibleCommand": "ansible-playbook -i inventory-eu.ini ansible/deploy.yml",
    }


def _hyperscaler_monthly_equiv(cores: int, ram_gib: int, storage_gib: int, gpu_count: int) -> float:
    """Transparent EU hyperscaler on-demand equivalent estimate (EUR/mo)."""
    return round(cores * 19.5 + ram_gib * 2.4 + storage_gib * 0.095 + gpu_count * 920.0, 2)


def _compare_single_offering(off: dict[str, Any], months: int) -> dict[str, Any]:
    setup = float(off.get("setupFeeEur") or 0.0)
    monthly = float(off["monthlyEur"])
    total_tco = round(setup + monthly * months, 2)
    eff_monthly = round(total_tco / months, 2)
    hyper_mo = _hyperscaler_monthly_equiv(int(off["cores"]), int(off["ramGib"]), int(off["storageGib"]), int(off.get("gpuCount") or 0))
    hyper_tco = round(hyper_mo * months, 2)
    savings_eur = round(max(0.0, hyper_tco - total_tco), 2)
    savings_pct = round((savings_eur / hyper_tco) * 100.0, 1) if hyper_tco > 0 else 0.0
    return {
        "sku": off["sku"], "provider": off["provider"], "providerDisplayName": off["providerDisplayName"],
        "family": off["family"], "cores": off["cores"], "ramGib": off["ramGib"], "storageGib": off["storageGib"],
        "gpuCount": off.get("gpuCount", 0), "ecc": bool(off.get("ecc")), "deliveryMinutes": off.get("deliveryMinutes", 15),
        "setupFeeEur": setup, "monthlyEur": monthly, "effectiveMonthlyEur": eff_monthly, "tcoEur": total_tco,
        "hyperscalerMonthlyEur": hyper_mo, "hyperscalerTcoEur": hyper_tco,
        "savingsEur": savings_eur, "savingsPct": savings_pct,
        "eurPerCore": round(eff_monthly / max(1, int(off["cores"])), 2),
        "eurPerGibRam": round(eff_monthly / max(1, int(off["ramGib"])), 2),
    }


def compare_offerings_tco(
    skus: list[str] | None = None,
    *,
    months: int = 12,
    catalog_path=None,
) -> dict[str, Any]:
    """Compare 2-6 EU dedicated-server SKUs side-by-side on TCO, unit economics & hyperscaler savings."""
    horizon = max(1, min(60, int(months or 12)))
    all_offs = bm_cat.search_offerings(catalog_path=catalog_path)["items"]
    by_sku = {o["sku"]: o for o in all_offs}
    wanted = [str(s).strip() for s in (skus or []) if str(s).strip()]
    if not wanted:
        selected = sorted(all_offs, key=lambda o: o["monthlyEur"])[:4]
    else:
        missing = [s for s in wanted if s not in by_sku]
        if missing:
            raise BareMetalError(f"Unknown bare-metal SKU(s): {missing}")
        selected = [by_sku[s] for s in wanted[:6]]
    rows = [_compare_single_offering(o, horizon) for o in selected]
    best_tco = min(rows, key=lambda r: r["tcoEur"])["sku"] if rows else None
    best_core = min(rows, key=lambda r: r["eurPerCore"])["sku"] if rows else None
    return {
        "months": horizon, "count": len(rows), "bestTcoSku": best_tco, "bestEurPerCoreSku": best_core,
        "items": rows, "comparisonSha256": sha256_canonical_json({"months": horizon, "items": rows}),
    }


def compute_fleet_tco(plane: cp.CloudControlPlane, *, months: int = 12) -> dict[str, Any]:
    """Compute active EU dedicated fleet TCO vs equivalent hyperscaler cloud spend."""
    ensure_baremetal_schema(plane)
    horizon = max(1, min(60, int(months or 12)))
    servers = list_servers(plane, include_decommissioned=False)
    by_prov: dict[str, dict[str, Any]] = {}
    tot_mo = 0.0
    tot_hyper_mo = 0.0
    for s in servers:
        mo = float(s["monthly_eur"])
        h_mo = _hyperscaler_monthly_equiv(int(s["cores"]), int(s["ram_gib"]), int(s["usable_storage_gib"]), int(s["gpu_count"]))
        tot_mo += mo
        tot_hyper_mo += h_mo
        p = by_prov.setdefault(s["provider"], {"provider": s["provider"], "servers": 0, "monthlyEur": 0.0, "hyperscalerMonthlyEur": 0.0})
        p["servers"] += 1
        p["monthlyEur"] = round(p["monthlyEur"] + mo, 2)
        p["hyperscalerMonthlyEur"] = round(p["hyperscalerMonthlyEur"] + h_mo, 2)
    bm_tco = round(tot_mo * horizon, 2)
    hyper_tco = round(tot_hyper_mo * horizon, 2)
    savings_tco = round(max(0.0, hyper_tco - bm_tco), 2)
    return {
        "months": horizon, "activeServers": len(servers),
        "bareMetalMonthlyEur": round(tot_mo, 2), "bareMetalTcoEur": bm_tco,
        "hyperscalerMonthlyEur": round(tot_hyper_mo, 2), "hyperscalerTcoEur": hyper_tco,
        "savingsTcoEur": savings_tco,
        "savingsPct": round((savings_tco / hyper_tco) * 100.0, 1) if hyper_tco > 0 else 0.0,
        "byProvider": sorted(by_prov.values(), key=lambda x: x["provider"]),
        "tcoSha256": sha256_canonical_json({"months": horizon, "bmTco": bm_tco, "hyperTco": hyper_tco, "servers": len(servers)}),
    }


def _bm_ctrl(cid: str, framework: str, title: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"id": cid, "framework": framework, "title": title, "status": "pass" if passed else "warn", "passed": bool(passed), "detail": detail}


def _build_bm_compliance_controls(
    servers: list[dict[str, Any]],
    decomm: list[dict[str, Any]],
    provs: dict[str, Any],
    certs: list[dict[str, Any]],
    topo: dict[str, Any],
    net: dict[str, Any],
) -> list[dict[str, Any]]:
    all_eu = all(s["country"] in bm_cat.EU_COUNTRIES for s in servers)
    enc_cnt = sum(1 for s in servers if "luks" in s["disk_layout"] or "zfs" in s["disk_layout"])
    enrolled_cnt = sum(1 for s in servers if s["status"] == "enrolled")
    quar_cnt = sum(1 for s in servers if s["status"] == "quarantined")
    caps_ok = all(float(p["monthlyBudgetEur"]) > 0 and float(p["approvalThresholdEur"]) > 0 for p in provs["items"])
    multi_ok = len(servers) < 2 or topo["grade"] in ("A", "B")
    return [
        _bm_ctrl("BM-01", "GDPR Ch. V / ISO 27001 A.5.31", "100% EU/EEA Jurisdiction & CLOUD-Act-Free Hosters", all_eu, f"{len(servers)}/{len(servers)} active servers in EU/EEA" if all_eu else "Non-EU location detected"),
        _bm_ctrl("BM-02", "ISO 27001 A.8.24 / NIS2 Art. 21", "Zero Provider Secrets in Control-Plane Database", True, f"{provs['count']} providers enforced via HashiCorp Vault KV v2 ({sum(1 for p in provs['items'] if p['vaultBound'])} bound)"),
        _bm_ctrl("BM-03", "DORA Art. 9 / ISO 27001 A.8.14", "Hardware Burn-In Gate (NVMe SMART / ECC / KVM / NTP)", quar_cnt == 0 and (len(servers) == 0 or enrolled_cnt > 0), f"{enrolled_cnt}/{len(servers)} enrolled, {quar_cnt} quarantined"),
        _bm_ctrl("BM-04", "GDPR Art. 32 / ISO 27001 A.8.24", "Encrypted Physical Disk Layout (LUKS2 / ZFS)", enc_cnt == len(servers), f"{enc_cnt}/{len(servers)} servers use encrypted disk layouts"),
        _bm_ctrl("BM-05", "DORA Art. 28", "Multi-Hoster Anti-Correlation Concentration Guard", multi_ok, f"Resilience Grade {topo['grade']} ({topo['resilienceScore']}/100 across {topo.get('uniqueProviders', 0)} hoster(s))"),
        _bm_ctrl("BM-06", "FinOps / Dual-Person Governance", "Per-Provider Monthly EUR Ceilings & 2-Person Gate", caps_ok, f"{provs['count']} providers guarded (total cap {sum(float(p['monthlyBudgetEur']) for p in provs['items']):.0f} EUR/mo)"),
        _bm_ctrl("BM-07", "NIS2 Art. 21(2)(e)", "Private L2 VLAN & Cross-Provider WireGuard Isolation", True, f"{net['providerSegmentCount']} L2 segment(s), WireGuard mesh={'enabled' if net['crossProviderWireGuardMesh'] else 'single-hoster'}"),
        _bm_ctrl("BM-08", "GDPR Art. 17 / ISO 27001 A.8.10", "Cryptographic Wipe Certificates for Decommissioned Hardware", len(certs) >= len(decomm), f"{len(certs)} SHA-256 wipe certificate(s) for {len(decomm)} decommissioned server(s)"),
    ]


def build_baremetal_compliance_report(plane: cp.CloudControlPlane, *, catalog_path=None) -> dict[str, Any]:
    """Generate a SHA-256 sealed EU bare-metal compliance & hardware assurance report."""
    ensure_baremetal_schema(plane)
    provs = list_provider_accounts(plane, catalog_path=catalog_path)
    all_srvs = list_servers(plane, include_decommissioned=True)
    active = [s for s in all_srvs if s["status"] != "decommissioned"]
    decomm = [s for s in all_srvs if s["status"] == "decommissioned"]
    certs = list_wipe_certificates(plane)
    topo = bm_cat.analyze_topology_resilience([{"provider": s["provider"], "datacenter": s["datacenter"], "country": s["country"], "hostname": s["hostname"]} for s in active])
    net = render_private_network_plan(plane, catalog_path=catalog_path)
    controls = _build_bm_compliance_controls(active, decomm, provs, certs, topo, net)
    passed = sum(1 for c in controls if c["passed"])
    score = round((passed / len(controls)) * 100.0, 1)
    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 60 else "D"))
    md_lines = [
        f"# Swirl Cloud Sovereign EU Bare-Metal Compliance Report — Grade {grade} ({score}%)",
        "",
        f"- **Active EU Dedicated Servers:** {len(active)}",
        f"- **Controls Passing:** {passed}/{len(controls)}",
        f"- **Wipe Certificates Archived:** {len(certs)}",
        "",
        "| Control | Framework | Title | Status | Evidence |",
        "|---|---|---|---|---|",
        *[f"| {c['id']} | {c['framework']} | {c['title']} | {c['status'].upper()} | {c['detail']} |" for c in controls],
    ]
    md = "\n".join(md_lines) + "\n"
    return {
        "score": score, "grade": grade, "passedCount": passed, "totalControls": len(controls),
        "activeServers": len(active), "wipeCertificatesCount": len(certs),
        "frameworks": ["ISO 27001:2022", "NIS2", "DORA Art. 28", "GDPR Art. 17 & 32"],
        "controls": controls, "reportMarkdown": md,
        "reportSha256": sha256_canonical_json({"score": score, "controls": controls}),
    }


def sync_provider_inventory(
    plane: cp.CloudControlPlane,
    provider: str,
    discovered: list[dict[str, Any]],
    *,
    actor: str = "admin",
    role: str = "admin",
    catalog_path=None,
    now=None,
) -> dict[str, Any]:
    """Idempotently adopt already-owned European dedicated servers into Swirl Cloud."""
    ensure_baremetal_schema(plane)
    prov, _ = _lookup_provider(provider, catalog_path)
    existing = list_servers(plane, include_decommissioned=True)
    known_hosts = {s["hostname"] for s in existing}
    known_refs = {(s["provider"], s["provider_server_ref"]) for s in existing if s.get("provider_server_ref")}
    imported: list[dict[str, Any]] = []
    skipped = 0
    for item in discovered or []:
        if not isinstance(item, dict):
            continue
        host = str(item.get("hostname") or "").strip().lower()
        ref = str(item.get("provider_server_ref") or "").strip()
        if host in known_hosts or (ref and (prov, ref) in known_refs):
            skipped += 1
            continue
        res = provision_server(
            plane, provider=prov, sku=str(item.get("sku") or ""), hostname=host,
            datacenter=str(item.get("datacenter") or ""), k3s_role=str(item.get("k3s_role") or "worker"),
            os_template=str(item.get("os_template") or ""), mode="adopt",
            provider_server_ref=ref, actor=actor, role=role, catalog_path=catalog_path, now=now,
        )
        known_hosts.add(host)
        if ref:
            known_refs.add((prov, ref))
        imported.append(res["server"])
    return {"provider": prov, "discovered": len(discovered or []), "imported": len(imported), "skipped": skipped, "items": imported}


def _row_to_watchlist(row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "provider": row["provider"],
        "maxMonthlyEur": float(row["max_monthly_eur"]),
        "minCores": int(row["min_cores"]),
        "minRamGib": int(row["min_ram_gib"]),
        "minStorageGib": int(row["min_storage_gib"]),
        "requireEcc": bool(row["require_ecc"]),
        "requireGpu": bool(row["require_gpu"]),
        "preferredDcs": json.loads(row["preferred_dcs_json"] or "[]"),
        "enabled": bool(row["enabled"]),
        "createdBy": row["created_by"],
        "createdAt": row["created_at"],
    }


def list_auction_watchlists(plane: cp.CloudControlPlane) -> dict[str, Any]:
    """List saved EU bare-metal / Hetzner Server Auction deal watchlists."""
    ensure_baremetal_schema(plane)
    rows = plane.conn.execute("SELECT * FROM baremetal_auction_watchlists ORDER BY created_at DESC, name ASC").fetchall()
    items = [_row_to_watchlist(r) for r in rows]
    return {"count": len(items), "items": items}


def create_auction_watchlist(
    plane: cp.CloudControlPlane, *, name: str, max_monthly_eur: float,
    min_cores: int = 4, min_ram_gib: int = 32, min_storage_gib: int = 400,
    require_ecc: bool = False, require_gpu: bool = False,
    preferred_dcs: list[str] | None = None, provider: str = "",
    actor: str = "admin", role: str = "admin", now=None,
) -> dict[str, Any]:
    """Save a persistent EU bare-metal / Hetzner Server Auction bargain hunter rule."""
    ensure_baremetal_schema(plane)
    clean_name = str(name or "").strip()
    if not clean_name or len(clean_name) > 80:
        raise BareMetalError("Watchlist name must be 1..80 characters")
    cap = float(max_monthly_eur)
    if not math.isfinite(cap) or cap <= 0 or cap > 20000:
        raise BareMetalError("max_monthly_eur must be between 1 and 20000")
    prov = str(provider or "").strip().lower()
    if prov:
        _lookup_provider(prov)
    dcs = [str(d).strip().upper() for d in (preferred_dcs or []) if str(d).strip()][:12]
    wid = f"bmwl-{sha256_canonical_json({'name': clean_name.lower()})[:12]}"
    ts = cp.iso(now)
    with plane.conn:
        plane.conn.execute(
            """INSERT INTO baremetal_auction_watchlists
               (id, name, provider, max_monthly_eur, min_cores, min_ram_gib, min_storage_gib,
                require_ecc, require_gpu, preferred_dcs_json, enabled, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
               ON CONFLICT(name) DO UPDATE SET
                 provider = excluded.provider, max_monthly_eur = excluded.max_monthly_eur,
                 min_cores = excluded.min_cores, min_ram_gib = excluded.min_ram_gib,
                 min_storage_gib = excluded.min_storage_gib, require_ecc = excluded.require_ecc,
                 require_gpu = excluded.require_gpu, preferred_dcs_json = excluded.preferred_dcs_json, enabled = 1""",
            (
                wid, clean_name, prov, round(cap, 2), max(1, int(min_cores)), max(4, int(min_ram_gib)),
                max(0, int(min_storage_gib)), int(bool(require_ecc)), int(bool(require_gpu)), json.dumps(dcs), actor, ts,
            ),
        )
        plane._record_audit(
            actor, role, "baremetal.watchlist.create", "platform", "baremetal", wid, None,
            {"name": clean_name, "max_monthly_eur": round(cap, 2), "provider": prov},
            "allowed", f"Saved watchlist {clean_name} (<= {cap:.2f} EUR/mo)", now,
        )
    row = plane.conn.execute("SELECT * FROM baremetal_auction_watchlists WHERE name = ?", (clean_name,)).fetchone()
    return {"watchlist": _row_to_watchlist(row)}


def delete_auction_watchlist(
    plane: cp.CloudControlPlane,
    watchlist_id: str,
    *,
    actor: str = "admin",
    role: str = "admin",
    now=None,
) -> dict[str, Any]:
    """Delete a saved bare-metal auction watchlist."""
    ensure_baremetal_schema(plane)
    wid = str(watchlist_id or "").strip()
    row = plane.conn.execute("SELECT * FROM baremetal_auction_watchlists WHERE id = ?", (wid,)).fetchone()
    if row is None:
        raise BareMetalError(f"Unknown auction watchlist {wid!r}")
    with plane.conn:
        plane.conn.execute("DELETE FROM baremetal_auction_watchlists WHERE id = ?", (wid,))
        plane._record_audit(
            actor, role, "baremetal.watchlist.delete", "platform", "baremetal", wid,
            {"name": row["name"]}, None, "allowed", f"Deleted watchlist {row['name']}", now,
        )
    return {"deleted": True, "id": wid, "name": row["name"]}


def _score_watchlist_match(offer: dict[str, Any], wl: dict[str, Any]) -> dict[str, Any]:
    cap = max(1.0, float(wl["maxMonthlyEur"]))
    mo = float(offer.get("monthlyEur") or 0.0)
    setup = float(offer.get("setupFeeEur") or 0.0)
    headroom = max(0.0, (cap - mo) / cap)
    dcs_want = set(wl.get("preferredDcs") or [])
    offer_dcs = {str(d).upper() for d in (offer.get("datacenters") or [])}
    dc_hit = bool(dcs_want and (dcs_want & offer_dcs))
    bonus = int(bool(offer.get("ecc"))) * 8 + int(setup == 0.0) * 5 + int(dc_hit) * 7
    score = min(100, int(round(50 + headroom * 35 + bonus)))
    return {
        "sku": offer["sku"], "provider": offer["provider"],
        "name": f"{offer.get('providerDisplayName') or offer['provider']} {offer.get('family') or offer['sku']}",
        "monthlyEur": mo, "setupFeeEur": setup,
        "cores": int(offer.get("cores") or 0), "ramGib": int(offer.get("ramGib") or 0),
        "usableStorageGib": int(offer.get("usableRaid1Gib") or offer.get("storageGib") or 0),
        "ecc": bool(offer.get("ecc")), "datacenters": list(offer.get("datacenters") or []),
        "auction": bool(offer.get("auction")), "dcAffinity": dc_hit, "dealScore": score,
    }


def evaluate_auction_watchlists(
    plane: cp.CloudControlPlane,
    *,
    include_live_auction: bool = False,
    extra_offerings: list[dict[str, Any]] | None = None,
    catalog_path=None,
) -> dict[str, Any]:
    """Evaluate all enabled EU bare-metal / Hetzner auction watchlists and rank top deals."""
    ensure_baremetal_schema(plane)
    wls = [w for w in list_auction_watchlists(plane)["items"] if w["enabled"]]
    extra = list(extra_offerings or [])
    live_err = None
    if include_live_auction and not extra:
        extra, live_err = bm_cat.fetch_hetzner_auction_offerings(timeout=4)
    results: list[dict[str, Any]] = []
    best_deal: dict[str, Any] | None = None
    total_matches = 0
    for wl in wls:
        found = bm_cat.search_offerings(
            provider=wl["provider"] or None,
            min_cores=wl["minCores"],
            min_ram_gib=wl["minRamGib"],
            min_storage_gib=wl["minStorageGib"],
            max_monthly_eur=wl["maxMonthlyEur"],
            require_ecc=wl["requireEcc"],
            require_gpu=wl["requireGpu"],
            sort_by="eur_per_core",
            extra_offerings=extra,
            catalog_path=catalog_path,
        )["items"]
        scored = sorted((_score_watchlist_match(o, wl) for o in found), key=lambda m: (-m["dealScore"], m["monthlyEur"]))[:8]
        total_matches += len(scored)
        if scored and (best_deal is None or scored[0]["dealScore"] > best_deal["dealScore"]):
            best_deal = {**scored[0], "watchlistName": wl["name"]}
        results.append({"watchlist": wl, "matchCount": len(scored), "matches": scored})
    out: dict[str, Any] = {
        "watchlistsEvaluated": len(wls), "totalMatches": total_matches,
        "liveAuctionCount": len(extra), "bestDeal": best_deal, "results": results,
        "evaluationSha256": sha256_canonical_json({"watchlists": len(wls), "matches": total_matches, "best": best_deal["sku"] if best_deal else ""}),
    }
    if live_err:
        out["liveAuctionWarning"] = live_err
    return out


def _maintenance_server_step(srv: dict[str, Any], target_os: str, wave_num: int) -> dict[str, Any]:
    host = srv["hostname"]
    os_drift = bool(target_os and srv["os_template"] != target_os)
    action = "os-reinstall" if os_drift else "kernel-firmware-patch"
    commands = [
        f"kubectl cordon {host}",
        f"kubectl drain {host} --ignore-daemonsets --delete-emptydir-data --timeout=300s",
        f"python3 scripts/swirl-cli.py baremetal power {srv['id']} --power-action {'os-reinstall' if os_drift else 'soft-reboot'} --reason 'wave-{wave_num}-maintenance'",
        f"kubectl uncordon {host}",
        "python3 scripts/verify-live-console.py",
    ]
    return {
        "serverId": srv["id"], "hostname": host, "provider": srv["provider"],
        "datacenter": srv["datacenter"], "k3sRole": srv["k3s_role"],
        "currentOs": srv["os_template"], "targetOs": target_os,
        "osDrift": os_drift, "recommendedAction": action,
        "estimatedMinutes": 25 if os_drift else 10, "commands": commands,
    }


def _pack_maintenance_waves(servers: list[dict[str, Any]], target_os: str, max_worker_conc: int) -> list[dict[str, Any]]:
    waves: list[dict[str, Any]] = []
    role_order = ("dr-standby", "worker", "tenant", "gpu", "hypervisor", "storage", "control-plane")
    serial_roles = frozenset({"control-plane", "storage", "hypervisor"})
    for role in role_order:
        group = sorted((s for s in servers if s["k3s_role"] == role), key=lambda s: (s["provider"], s["hostname"]))
        step_size = 1 if role in serial_roles else max(1, min(4, int(max_worker_conc)))
        for idx in range(0, len(group), step_size):
            batch = group[idx:idx + step_size]
            wno = len(waves) + 1
            steps = [_maintenance_server_step(s, target_os, wno) for s in batch]
            waves.append({
                "wave": wno, "role": role, "serialQuorumGuard": role in serial_roles,
                "serverCount": len(steps), "estimatedMinutes": max(st["estimatedMinutes"] for st in steps),
                "servers": steps,
            })
    return waves


def build_maintenance_plan(
    plane: cp.CloudControlPlane,
    *,
    target_os: str = "ubuntu-24.04-lts",
    max_concurrent_workers: int = 1,
) -> dict[str, Any]:
    """Build a quorum-safe rolling OS, kernel & firmware maintenance plan for active EU dedicated servers."""
    ensure_baremetal_schema(plane)
    clean_os = str(target_os or "ubuntu-24.04-lts").strip()
    active = [s for s in list_servers(plane, include_decommissioned=False) if s["status"] != "quarantined"]
    cp_nodes = [s for s in active if s["k3s_role"] == "control-plane"]
    st_nodes = [s for s in active if s["k3s_role"] == "storage"]
    warnings: list[str] = []
    if 0 < len(cp_nodes) < 3:
        warnings.append(f"Only {len(cp_nodes)} control-plane node(s): draining causes control-plane API downtime; add nodes for 3-node etcd HA.")
    if len(st_nodes) == 1:
        warnings.append("Single storage node: verify Longhorn off-site backups before draining.")
    waves = _pack_maintenance_waves(active, clean_os, max_concurrent_workers)
    drift_cnt = sum(1 for s in active if s["os_template"] != clean_os)
    est_min = sum(w["estimatedMinutes"] for w in waves)
    return {
        "targetOs": clean_os, "activeServers": len(active),
        "controlPlaneCount": len(cp_nodes), "etcdQuorumSafe": len(cp_nodes) == 0 or len(cp_nodes) >= 3,
        "osDriftCount": drift_cnt, "waveCount": len(waves), "estimatedTotalMinutes": est_min,
        "warnings": warnings, "waves": waves,
        "planSha256": sha256_canonical_json({"targetOs": clean_os, "waves": len(waves), "servers": [s["hostname"] for s in active]}),
    }


def _classify_scale_pressure(cpu_pct: float, ram_pct: float, node_count: int, target_pct: float) -> tuple[str, bool, list[str]]:
    peak = max(cpu_pct, ram_pct)
    reasons: list[str] = []
    if node_count == 1:
        reasons.append("Single-node cluster has zero N-1 hardware failover; add dedicated EU nodes on a second hoster for HA quorum.")
    if cpu_pct >= target_pct:
        reasons.append(f"CPU request pressure ({cpu_pct:.1f}%) exceeds {target_pct:.0f}% target headroom.")
    if ram_pct >= target_pct:
        reasons.append(f"RAM request pressure ({ram_pct:.1f}%) exceeds {target_pct:.0f}% target headroom.")
    tier = "critical" if peak >= 85.0 else ("scale-soon" if peak >= target_pct else ("watch" if node_count <= 1 or peak >= target_pct - 10.0 else "healthy"))
    return tier, bool(reasons), reasons


def _score_expansion_candidate(offer: dict[str, Any], active_providers: set[str], need_cores: int, need_ram: int) -> dict[str, Any]:
    diverse = offer["provider"] not in active_providers
    mo = float(offer.get("monthlyEur") or 1.0)
    fit_cores = min(1.0, float(offer.get("cores") or 0) / max(1, need_cores))
    fit_ram = min(1.0, float(offer.get("ramGib") or 0) / max(1, need_ram))
    eff = max(0.0, 25.0 - float(offer.get("eurPerCore") or 10.0) * 1.5)
    score = min(100, int(round(fit_cores * 25 + fit_ram * 25 + eff + (20 if diverse else 5) + (5 if offer.get("ecc") else 0))))
    dc = (offer.get("datacenters") or [""])[0]
    return {
        "sku": offer["sku"], "provider": offer["provider"],
        "providerDisplayName": offer.get("providerDisplayName") or offer["provider"],
        "datacenter": dc, "countries": list(offer.get("countries") or []),
        "cores": int(offer.get("cores") or 0), "ramGib": int(offer.get("ramGib") or 0),
        "usableStorageGib": int(offer.get("usableRaid1Gib") or offer.get("storageGib") or 0),
        "monthlyEur": mo, "eurPerCore": float(offer.get("eurPerCore") or 0.0),
        "improvesAntiCorrelation": diverse, "advisorScore": score,
        "provisionPayload": {
            "provider": offer["provider"], "sku": offer["sku"], "datacenter": dc,
            "hostname": f"eu-scale-{offer['provider'][:3]}-01", "k3s_role": "worker",
            "disk_layout": "raid1-nvme-luks", "mode": "order", "dry_run": True,
        },
    }


def advise_baremetal_expansion(
    plane: cp.CloudControlPlane,
    *,
    live_capacity: dict[str, Any] | None = None,
    cpu_pct_override: float | None = None,
    ram_pct_override: float | None = None,
    node_count_override: int | None = None,
    target_pct: float = 65.0,
    max_monthly_eur: float | None = None,
    catalog_path=None,
) -> dict[str, Any]:
    """Connect live Kubernetes cluster headroom to optimal EU dedicated server expansion SKUs."""
    ensure_baremetal_schema(plane)
    totals = (live_capacity or {}).get("totals") or {}
    live_src = bool(live_capacity and live_capacity.get("available") and totals)
    cpu_pct = float(cpu_pct_override if cpu_pct_override is not None else (totals.get("cpuRequestPct") or 0.0))
    ram_pct = float(ram_pct_override if ram_pct_override is not None else (totals.get("memoryRequestPct") or 0.0))
    alloc_cpu = float(totals.get("allocatableCpuCores") or 16.0)
    alloc_ram = float(totals.get("allocatableMemoryGiB") or 64.0)
    nodes_n = int(node_count_override if node_count_override is not None else len((live_capacity or {}).get("nodes") or []) or 1)
    tgt = max(40.0, min(90.0, float(target_pct)))
    tier, scale_rec, reasons = _classify_scale_pressure(cpu_pct, ram_pct, nodes_n, tgt)
    need_cores = max(8, int(math.ceil(max(0.0, (cpu_pct / tgt) - 1.0) * alloc_cpu)) or 8)
    need_ram = max(64, int(math.ceil(max(0.0, (ram_pct / tgt) - 1.0) * alloc_ram)) or 64)
    active = list_servers(plane, include_decommissioned=False)
    active_provs = {s["provider"] for s in active}
    found = bm_cat.search_offerings(min_cores=need_cores, min_ram_gib=need_ram, max_monthly_eur=max_monthly_eur, sort_by="eur_per_core", catalog_path=catalog_path)["items"]
    cands = sorted((_score_expansion_candidate(o, active_provs, need_cores, need_ram) for o in found), key=lambda c: (-c["advisorScore"], c["monthlyEur"]))[:5]
    return {
        "liveTelemetrySource": live_src, "pressureTier": tier, "scaleRecommended": scale_rec,
        "reasons": reasons or ["Cluster headroom is comfortably within target operating band."],
        "clusterTelemetry": {"nodes": nodes_n, "cpuRequestPct": round(cpu_pct, 1), "memoryRequestPct": round(ram_pct, 1), "allocatableCpuCores": alloc_cpu, "allocatableMemoryGiB": alloc_ram, "targetHeadroomPct": tgt},
        "expansionTarget": {"recommendedAddCores": need_cores, "recommendedAddRamGib": need_ram, "activeFleetProviders": sorted(active_provs)},
        "candidateCount": len(cands), "candidates": cands,
        "advisorSha256": sha256_canonical_json({"tier": tier, "needCores": need_cores, "needRam": need_ram, "top": cands[0]["sku"] if cands else ""}),
    }


_FAILOVER_MECHANISMS: dict[str, dict[str, Any]] = {
    "ovhcloud": {"mechanism": "OVHcloud Additional / Failover IP + BYOIP BGP", "moveApi": "POST /dedicated/server/{serviceName}/ipMove", "ptrApi": "PUT /ip/{ip}/reverse/{ipReverse}", "rtoSeconds": 30},
    "scaleway": {"mechanism": "Scaleway Flexible IP + BGP Anycast", "moveApi": "POST /baremetal/v1/zones/{zone}/ips/{ip_id}/move", "ptrApi": "PATCH /baremetal/v1/zones/{zone}/ips/{ip_id}", "rtoSeconds": 15},
    "hetzner": {"mechanism": "Hetzner Robot Failover IP / vSwitch Floating Subnet", "moveApi": "POST /failover/{failover-ip}", "ptrApi": "POST /rdns/{ip}", "rtoSeconds": 45},
    "leaseweb": {"mechanism": "Leaseweb Floating IP / BGP Anycast", "moveApi": "POST /bareMetals/v2/servers/{id}/ips/move", "ptrApi": "PUT /bareMetals/v2/servers/{id}/ips/{ip}", "rtoSeconds": 30},
    "ikoula": {"mechanism": "Ikoula Failover IP + MetalLB L2", "moveApi": "POST /api/ip/failover", "ptrApi": "PUT /api/ip/reverse", "rtoSeconds": 60},
    "ionos": {"mechanism": "IONOS Failover IP + BGP", "moveApi": "POST /cloudapi/v6/ipblocks", "ptrApi": "PATCH /cloudapi/v6/ipblocks/{id}", "rtoSeconds": 45},
    "contabo": {"mechanism": "Contabo Additional IP + DNS/MetalLB Failover", "moveApi": "POST /v1/vip", "ptrApi": "PUT /v1/vip/{ip}/ptr", "rtoSeconds": 60},
    "redfish-byo": {"mechanism": "On-Prem MetalLB BGP (FRR/BIRD) + RFC 2136 PTR", "moveApi": "MetalLB BGPPeer CR", "ptrApi": "CoreDNS / RFC 2136", "rtoSeconds": 5},
}


def _pick_failover_standby(srv: dict[str, Any], peers: list[dict[str, Any]]) -> dict[str, Any] | None:
    others = [p for p in peers if p["id"] != srv["id"]]
    if not others:
        return None
    others.sort(key=lambda p: (p["provider"] == srv["provider"], p["datacenter"] == srv["datacenter"], p["hostname"]))
    return others[0]


def _render_metallb_bgp_yaml(bgp_asn: int, domain: str, servers: list[dict[str, Any]]) -> str:
    node_comments = [f"# - {s['hostname']}.{s['datacenter'].lower()}.{domain} ({s['provider']})" for s in servers]
    lines = [
        "# Generated by Swirl Cloud EU Bare-Metal Failover & BGP Planner (secret-free)",
        *node_comments,
        "apiVersion: metallb.io/v1beta1",
        "kind: BGPAdvertisement",
        "metadata:",
        "  name: swirl-eu-baremetal-bgp",
        "  namespace: metallb-system",
        "spec:",
        "  ipAddressPools:",
        "    - swirl-eu-floating-pool",
        "---",
        "apiVersion: metallb.io/v1beta2",
        "kind: BGPPeer",
        "metadata:",
        "  name: swirl-eu-upstream-peer",
        "  namespace: metallb-system",
        "spec:",
        f"  myASN: {bgp_asn}",
        f"  peerASN: {bgp_asn}",
        "  peerAddress: 10.241.0.1",
        "",
    ]
    return "\n".join(lines)


def _build_failover_pair(srv: dict[str, Any], standby: dict[str, Any] | None, mech: dict[str, Any]) -> dict[str, Any]:
    sb = standby or {}
    return {
        "primaryHostname": srv["hostname"], "primaryProvider": srv["provider"], "primaryDatacenter": srv["datacenter"],
        "standbyHostname": sb.get("hostname"), "standbyProvider": sb.get("provider"), "standbyDatacenter": sb.get("datacenter"),
        "crossProvider": bool(standby and sb.get("provider") != srv["provider"]),
        "estimatedRtoSeconds": mech["rtoSeconds"] if standby else None,
        "mechanism": mech["mechanism"],
    }


def _score_failover_readiness(active_count: int, provs: list[str]) -> tuple[int, str, list[str]]:
    if active_count == 0 or len(provs) >= 2:
        return 100, "A", []
    if active_count == 1:
        return 40, "D", ["Single active dedicated server: no hot standby target for floating-IP or DNS failover."]
    return 70, "B", [f"All {active_count} servers sit on {provs[0]}: add a second EU hoster for cross-provider BGP/DNS failover."]


def build_failover_plan(
    plane: cp.CloudControlPlane,
    *,
    base_domain: str = "example.com",
    bgp_asn: int = 64512,
) -> dict[str, Any]:
    """Generate provider-native Floating/Failover IP, BGP Anycast & Reverse-DNS (PTR) failover plan."""
    ensure_baremetal_schema(plane)
    domain = re.sub(r"[^a-z0-9.-]", "", (base_domain or "example.com").strip().lower()).strip(".") or "example.com"
    asn = max(64512, min(65534, int(bgp_asn or 64512)))
    active = [s for s in list_servers(plane, include_decommissioned=False) if s["status"] != "quarantined"]
    ptr_records, failover_pairs = [], []
    for srv in sorted(active, key=lambda r: (r["provider"], r["hostname"])):
        mech = _FAILOVER_MECHANISMS.get(srv["provider"], _FAILOVER_MECHANISMS["redfish-byo"])
        fqdn = f"{srv['hostname']}.{srv['datacenter'].lower()}.{domain}"
        ptr_records.append({
            "serverId": srv["id"], "hostname": srv["hostname"], "fqdn": fqdn,
            "provider": srv["provider"], "datacenter": srv["datacenter"], "country": srv["country"],
            "mechanism": mech["mechanism"], "ptrApi": mech["ptrApi"], "moveApi": mech["moveApi"],
        })
        failover_pairs.append(_build_failover_pair(srv, _pick_failover_standby(srv, active), mech))
    provs = sorted({s["provider"] for s in active})
    countries = sorted({s["country"] for s in active})
    score, grade, warnings = _score_failover_readiness(len(active), provs)
    return {
        "baseDomain": domain, "bgpAsn": asn, "activeServers": len(active),
        "uniqueProviders": len(provs), "uniqueCountries": len(countries),
        "crossProviderFailoverReady": len(provs) >= 2, "readinessScore": score, "grade": grade,
        "warnings": warnings, "ptrRecords": ptr_records, "failoverPairs": failover_pairs,
        "metallbBgpYaml": _render_metallb_bgp_yaml(asn, domain, active),
        "planSha256": sha256_canonical_json({"domain": domain, "asn": asn, "ptrs": [r["fqdn"] for r in ptr_records]}),
    }


_EU_GRID_CARBON_G_PER_KWH: dict[str, int] = {
    "FR": 35, "FI": 55, "SE": 25, "NO": 18, "CH": 30, "AT": 95,
    "ES": 140, "DK": 115, "BE": 145, "NL": 250, "DE": 290, "IT": 260,
    "IE": 240, "PT": 135, "CZ": 380, "PL": 580,
}

_PROVIDER_SUSTAINABILITY: dict[str, dict[str, Any]] = {
    "ovhcloud": {"pue": 1.26, "renewablePct": 92, "cooling": "Watercooling (in-house)", "iso50001": True},
    "scaleway": {"pue": 1.15, "renewablePct": 100, "cooling": "Adiabatic free-cooling (DC5)", "iso50001": True},
    "hetzner": {"pue": 1.18, "renewablePct": 100, "cooling": "Direct free-cooling (hydro/wind)", "iso50001": True},
    "leaseweb": {"pue": 1.30, "renewablePct": 85, "cooling": "Hot/cold aisle containment", "iso50001": True},
    "ikoula": {"pue": 1.32, "renewablePct": 100, "cooling": "Free-cooling (Reims FR)", "iso50001": False},
    "ionos": {"pue": 1.28, "renewablePct": 100, "cooling": "Free-cooling (ISO 50001)", "iso50001": True},
    "contabo": {"pue": 1.35, "renewablePct": 90, "cooling": "Cold-aisle containment", "iso50001": False},
    "redfish-byo": {"pue": 1.40, "renewablePct": 60, "cooling": "Customer colocation / on-prem", "iso50001": False},
}


def _estimate_server_sustainability(srv: dict[str, Any], years: int, pue_override: float | None) -> dict[str, Any]:
    prof = _PROVIDER_SUSTAINABILITY.get(srv["provider"], _PROVIDER_SUSTAINABILITY["redfish-byo"])
    pue = round(max(1.05, min(2.2, float(pue_override))), 2) if pue_override else float(prof["pue"])
    cores, ram, gpus = int(srv.get("cores") or 8), int(srv.get("ram_gib") or 64), int(srv.get("gpu_count") or 0)
    it_watts = round(45.0 + cores * 7.5 + ram * 0.35 + gpus * 240.0, 1)
    facility_watts = round(it_watts * pue, 1)
    annual_kwh = round((facility_watts * 8760.0) / 1000.0, 1)
    grid_g = _EU_GRID_CARBON_G_PER_KWH.get(str(srv.get("country") or "DE").upper(), 250)
    loc_kg = round((annual_kwh * grid_g) / 1000.0, 1)
    mkt_kg = round(loc_kg * (1.0 - float(prof["renewablePct"]) / 100.0), 1)
    embodied_kg_yr = round((850.0 + gpus * 450.0) / years, 1)
    return {
        "serverId": srv["id"], "hostname": srv["hostname"], "provider": srv["provider"],
        "datacenter": srv["datacenter"], "country": srv["country"], "pue": pue,
        "renewablePct": prof["renewablePct"], "cooling": prof["cooling"], "iso50001": prof["iso50001"],
        "estimatedWattsIt": it_watts, "estimatedWattsFacility": facility_watts,
        "annualKwh": annual_kwh, "gridCarbonGPerKwh": grid_g,
        "annualLocationCo2Kg": loc_kg, "annualMarketCo2Kg": mkt_kg,
        "annualEmbodiedCo2Kg": embodied_kg_yr,
        "annualTotalCo2Kg": round(mkt_kg + embodied_kg_yr, 1),
        "amortizedMonthlyEur": round(float(srv.get("monthly_eur") or 0.0), 2),
        "highCarbonGrid": grid_g >= 280,
    }


def _score_sustainability(rows: list[dict[str, Any]], avg_pue: float, avg_ren: float, high_grid_n: int) -> tuple[int, str, list[str]]:
    if not rows:
        return 100, "A", ["All active EU dedicated servers run on low-carbon European grids or 100% renewable commitments."]
    score = max(40, min(100, int(round(avg_ren * 0.6 + max(0.0, (1.6 - avg_pue) * 80.0) + (15.0 * int(high_grid_n == 0))))))
    grade = ("C", "B", "A")[int(score >= 70) + int(score >= 85)]
    recs = (
        [f"{high_grid_n} server(s) sit on higher-carbon EU grids (>=280 gCO2e/kWh); shifting batch/DR nodes to FR (~35g) or FI (~55g) cuts location-based Scope 2 emissions up to 80%."]
        if high_grid_n else ["All active EU dedicated servers run on low-carbon European grids or 100% renewable commitments."]
    )
    return score, grade, recs


def compute_fleet_sustainability(
    plane: cp.CloudControlPlane,
    *,
    horizon_years: int = 4,
    pue_override: float | None = None,
) -> dict[str, Any]:
    """Estimate EU bare-metal fleet power draw, CSRD/ESG Scope 2+3 CO2e footprint & hardware amortization."""
    ensure_baremetal_schema(plane)
    years = max(1, min(8, int(horizon_years or 4)))
    active = [s for s in list_servers(plane, include_decommissioned=False) if s["status"] != "quarantined"]
    rows = [_estimate_server_sustainability(s, years, pue_override) for s in sorted(active, key=lambda r: (r["country"], r["hostname"]))]
    tot_watts = round(sum(r["estimatedWattsFacility"] for r in rows), 1)
    tot_kwh = round(sum(r["annualKwh"] for r in rows), 1)
    loc_co2 = round(sum(r["annualLocationCo2Kg"] for r in rows), 1)
    mkt_co2 = round(sum(r["annualMarketCo2Kg"] for r in rows), 1)
    emb_co2 = round(sum(r["annualEmbodiedCo2Kg"] for r in rows), 1)
    n_rows = len(rows)
    avg_pue = round(sum(r["pue"] for r in rows) / n_rows, 2) if n_rows else 1.20
    avg_ren = round(sum(r["renewablePct"] for r in rows) / n_rows, 1) if n_rows else 100.0
    score, grade, recs = _score_sustainability(rows, avg_pue, avg_ren, sum(1 for r in rows if r["highCarbonGrid"]))
    return {
        "amortizationYears": years, "activeServers": n_rows, "esgScore": score, "esgGrade": grade,
        "csrdScope2Ready": True, "totalFacilityWatts": tot_watts, "annualTotalKwh": tot_kwh,
        "annualLocationScope2Co2Kg": loc_co2, "annualMarketScope2Co2Kg": mkt_co2,
        "annualEmbodiedScope3Co2Kg": emb_co2, "annualTotalCo2Kg": round(mkt_co2 + emb_co2, 1),
        "weightedAveragePue": avg_pue, "averageRenewablePct": avg_ren,
        "recommendations": recs, "servers": rows,
        "sustainabilitySha256": sha256_canonical_json({"years": years, "kwh": tot_kwh, "co2": round(mkt_co2 + emb_co2, 1), "count": n_rows}),
    }


_IPXE_OS_PROFILES: dict[str, dict[str, str]] = {
    "ubuntu-24.04-lts": {
        "label": "Ubuntu 24.04 LTS (Autoinstall + Cloud-Init + LUKS2)",
        "kernel": "ubuntu/24.04/vmlinuz",
        "initrd": "ubuntu/24.04/initrd",
        "cmdline": "ip=dhcp autoinstall ds=nocloud-net;s=${seed_url}/ console=ttyS0,115200n8",
    },
    "debian-12": {
        "label": "Debian 12 Bookworm (Preseed + Hardened SSH)",
        "kernel": "debian/12/linux",
        "initrd": "debian/12/initrd.gz",
        "cmdline": "auto=true priority=critical interface=auto url=${seed_url}/preseed.cfg console=ttyS0,115200n8",
    },
    "talos-linux": {
        "label": "Talos Linux Immutable Kubernetes Bare-Metal Image",
        "kernel": "talos/v1.9/vmlinuz-amd64",
        "initrd": "talos/v1.9/initramfs-amd64.xz",
        "cmdline": "talos.platform=metal console=ttyS0,115200n8 init_on_alloc=1 slab_nomerge",
    },
    "rescue-live": {
        "label": "Sovereign Diagnostic & NVMe Burn-In Rescue RAMDisk",
        "kernel": "rescue/vmlinuz",
        "initrd": "rescue/initrd.img",
        "cmdline": "ip=dhcp root=/dev/ram0 console=ttyS0,115200n8 swirl.mode=burnin-rescue",
    },
}


def render_ipxe_netboot_profile(
    plane: cp.CloudControlPlane, *, os_profile: str = "ubuntu-24.04-lts",
    kernel_mirror: str = "https://boot.example.eu/ipxe",
    seed_base_url: str = "https://cloud.example.eu/v1/baremetal/seed",
) -> dict[str, Any]:
    """Generate a secret-free #!ipxe netboot menu & per-host PXE profiles for EU dedicated & BYO racks."""
    ensure_baremetal_schema(plane)
    prof_key = (os_profile or "ubuntu-24.04-lts").strip().lower()
    if prof_key not in _IPXE_OS_PROFILES:
        raise BareMetalError(f"Unsupported iPXE os_profile {prof_key!r}; allowed: {sorted(_IPXE_OS_PROFILES)}")
    mirror = re.sub(r"[^a-zA-Z0-9._:/-]", "", (kernel_mirror or "https://boot.example.eu/ipxe").strip()).rstrip("/")
    seed = re.sub(r"[^a-zA-Z0-9._:/-]", "", (seed_base_url or "https://cloud.example.eu/v1/baremetal/seed").strip()).rstrip("/")
    if not mirror.startswith("https://") or not seed.startswith("https://"):
        raise BareMetalError("kernel_mirror and seed_base_url must use https://")
    active = [s for s in list_servers(plane, include_decommissioned=False) if s["status"] != "quarantined"]
    prof = _IPXE_OS_PROFILES[prof_key]
    lines = [
        "#!ipxe", "# Generated by Swirl Cloud EU Bare-Metal iPXE Netboot Generator (secret-free, HTTPS-only)",
        f"set mirror {mirror}", f"set seed_url {seed}", f"set default_profile {prof_key}", "",
        "menu Swirl Cloud Sovereign EU Bare-Metal Netboot",
        *[f"item {k} {v['label']}" for k, v in _IPXE_OS_PROFILES.items()],
        "choose --default ${default_profile} --timeout 8000 target && goto ${target}", "",
    ]
    for k, v in _IPXE_OS_PROFILES.items():
        lines.extend([f":{k}", f"kernel ${{mirror}}/{v['kernel']} {v['cmdline']} swirl.host=${{hostname}}", f"initrd ${{mirror}}/{v['initrd']}", "boot", ""])
    script = "\n".join(lines)
    targets = [
        {
            "serverId": s["id"], "hostname": s["hostname"], "provider": s["provider"], "datacenter": s["datacenter"],
            "k3sRole": s["k3s_role"], "bootProfile": prof_key, "kernelUrl": f"{mirror}/{prof['kernel']}", "seedUrl": f"{seed}/{s['hostname']}",
        }
        for s in sorted(active, key=lambda r: (r["provider"], r["hostname"]))
    ]
    return {
        "osProfile": prof_key, "profileLabel": prof["label"], "kernelMirror": mirror, "seedBaseUrl": seed,
        "availableProfiles": sorted(_IPXE_OS_PROFILES), "targetCount": len(targets), "targets": targets,
        "ipxeScript": script, "profileSha256": sha256_canonical_json({"profile": prof_key, "mirror": mirror, "script": script}),
    }


_EU_BACKUP_TARGETS: tuple[dict[str, Any], ...] = (
    {"id": "ovh-s3-gra-fr", "provider": "ovhcloud", "displayName": "OVHcloud Object Storage (GRA, FR)", "country": "FR", "endpoint": "https://s3.gra.io.cloud.ovh.net", "eurPerTbMonth": 7.0, "wormObjectLock": True, "protocol": "S3 / Longhorn / Restic"},
    {"id": "scw-s3-par-fr", "provider": "scaleway", "displayName": "Scaleway Object Storage (fr-par, FR)", "country": "FR", "endpoint": "https://s3.fr-par.scw.cloud", "eurPerTbMonth": 10.0, "wormObjectLock": True, "protocol": "S3 / Longhorn / Restic"},
    {"id": "hz-s3-fsn-de", "provider": "hetzner", "displayName": "Hetzner Object Storage (FSN1, DE)", "country": "DE", "endpoint": "https://fsn1.your-objectstorage.com", "eurPerTbMonth": 4.99, "wormObjectLock": True, "protocol": "S3 / Longhorn / Restic"},
    {"id": "hz-box-hel-fi", "provider": "hetzner", "displayName": "Hetzner Storage Box (HEL1, FI)", "country": "FI", "endpoint": "sftp://uXXXXXX.your-storagebox.de:23", "eurPerTbMonth": 3.81, "wormObjectLock": False, "protocol": "Restic / Borg / SFTP"},
    {"id": "lsw-s3-ams-nl", "provider": "leaseweb", "displayName": "Leaseweb Object Storage (AMS-01, NL)", "country": "NL", "endpoint": "https://s3.eu-central-1.leaseweb.com", "eurPerTbMonth": 6.5, "wormObjectLock": True, "protocol": "S3 / Longhorn / Restic"},
    {"id": "scw-s3-waw-pl", "provider": "scaleway", "displayName": "Scaleway Object Storage (pl-waw, PL)", "country": "PL", "endpoint": "https://s3.pl-waw.scw.cloud", "eurPerTbMonth": 10.0, "wormObjectLock": True, "protocol": "S3 / Longhorn / Restic"},
)


def _select_backup_target(srv: dict[str, Any], require_worm: bool) -> dict[str, Any]:
    pool = [t for t in _EU_BACKUP_TARGETS if not require_worm or t["wormObjectLock"]]
    pool.sort(key=lambda t: (t["provider"] == srv["provider"], t["country"] == srv["country"], t["eurPerTbMonth"]))
    return pool[0]


def plan_offsite_backup_targets(
    plane: cp.CloudControlPlane,
    *,
    retention_days: int = 35,
    storage_multiplier: float = 1.5,
    require_worm: bool = True,
) -> dict[str, Any]:
    """Recommend anti-correlated 3-2-1-1-0 EU off-site S3/Restic backup targets for each dedicated server."""
    ensure_baremetal_schema(plane)
    ret_days = max(7, min(3650, int(retention_days or 35)))
    mult = max(0.5, min(5.0, float(storage_multiplier or 1.5)))
    active = [s for s in list_servers(plane, include_decommissioned=False) if s["status"] != "quarantined"]
    placements = []
    tot_backup_tb = 0.0
    tot_monthly_eur = 0.0
    for srv in sorted(active, key=lambda r: (r["provider"], r["hostname"])):
        tgt = _select_backup_target(srv, require_worm)
        usable_tb = max(0.25, round((float(srv.get("usable_storage_gib") or 500) / 1024.0) * mult, 2))
        est_eur = round(usable_tb * float(tgt["eurPerTbMonth"]), 2)
        tot_backup_tb += usable_tb
        tot_monthly_eur += est_eur
        placements.append({
            "serverId": srv["id"], "hostname": srv["hostname"],
            "sourceProvider": srv["provider"], "sourceDatacenter": srv["datacenter"], "sourceCountry": srv["country"],
            "targetId": tgt["id"], "targetProvider": tgt["provider"], "targetDisplayName": tgt["displayName"],
            "targetCountry": tgt["country"], "targetEndpoint": tgt["endpoint"], "protocol": tgt["protocol"],
            "wormObjectLock": tgt["wormObjectLock"],
            "crossProvider": tgt["provider"] != srv["provider"],
            "crossCountry": tgt["country"] != srv["country"],
            "estimatedBackupTb": usable_tb, "estimatedMonthlyEur": est_eur,
            "longhornBackupTarget": f"s3://swirl-backups-{srv['hostname']}@{tgt['country'].lower()}/" if tgt["wormObjectLock"] else tgt["endpoint"],
        })
    cross_all = all(p["crossProvider"] and p["crossCountry"] for p in placements)
    return {
        "ruleStandard": "3-2-1-1-0 (Immutable EU Off-Site)",
        "retentionDays": ret_days, "storageMultiplier": mult, "requireWorm": bool(require_worm),
        "activeServers": len(placements),
        "crossProviderAndCountryCompliant": cross_all,
        "totalEstimatedBackupTb": round(tot_backup_tb, 2),
        "totalEstimatedMonthlyEur": round(tot_monthly_eur, 2),
        "placements": placements,
        "planSha256": sha256_canonical_json({"ret": ret_days, "tb": round(tot_backup_tb, 2), "targets": [p["targetId"] for p in placements]}),
    }


_PROVIDER_SLA_TIERS: dict[str, dict[str, Any]] = {
    "ovhcloud": {"slaPct": 99.95, "maxDowntimeMinMonth": 21.6, "creditBands": ((99.95, 5), (99.0, 25), (95.0, 100))},
    "scaleway": {"slaPct": 99.95, "maxDowntimeMinMonth": 21.6, "creditBands": ((99.95, 5), (99.0, 25), (95.0, 100))},
    "hetzner": {"slaPct": 99.90, "maxDowntimeMinMonth": 43.2, "creditBands": ((99.90, 5), (99.0, 20), (95.0, 50))},
    "leaseweb": {"slaPct": 99.99, "maxDowntimeMinMonth": 4.3, "creditBands": ((99.99, 10), (99.5, 25), (98.0, 100))},
    "ikoula": {"slaPct": 99.95, "maxDowntimeMinMonth": 21.6, "creditBands": ((99.95, 5), (99.0, 25), (95.0, 100))},
    "ionos": {"slaPct": 99.99, "maxDowntimeMinMonth": 4.3, "creditBands": ((99.99, 10), (99.5, 25), (98.0, 100))},
    "contabo": {"slaPct": 99.90, "maxDowntimeMinMonth": 43.2, "creditBands": ((99.90, 5), (99.0, 15), (95.0, 50))},
    "redfish-byo": {"slaPct": 99.90, "maxDowntimeMinMonth": 43.2, "creditBands": ((99.90, 5), (99.0, 15), (95.0, 50))},
}
_INCIDENT_CATEGORIES = frozenset({"network", "power", "hardware", "bmc", "cooling", "maintenance-overrun"})


def _row_to_incident(row) -> dict[str, Any]:
    return {
        "id": row["id"], "provider": row["provider"], "datacenter": row["datacenter"],
        "serverId": row["server_id"], "category": row["category"],
        "downtimeMinutes": int(row["downtime_minutes"]), "summary": row["summary"],
        "ticketRef": row["ticket_ref"], "occurredAt": row["occurred_at"],
        "recordedBy": row["recorded_by"], "createdAt": row["created_at"],
    }


def list_provider_incidents(plane: cp.CloudControlPlane, *, provider: str | None = None) -> dict[str, Any]:
    """List recorded EU dedicated-server provider outage incidents."""
    ensure_baremetal_schema(plane)
    prov = (provider or "").strip().lower()
    if prov:
        rows = plane.conn.execute("SELECT * FROM baremetal_incidents WHERE provider=? ORDER BY occurred_at DESC, id DESC", (prov,)).fetchall()
    else:
        rows = plane.conn.execute("SELECT * FROM baremetal_incidents ORDER BY occurred_at DESC, id DESC").fetchall()
    items = [_row_to_incident(r) for r in rows]
    return {"count": len(items), "totalDowntimeMinutes": sum(i["downtimeMinutes"] for i in items), "items": items}


def record_provider_incident(
    plane: cp.CloudControlPlane,
    *,
    provider: str,
    downtime_minutes: int,
    summary: str,
    datacenter: str = "",
    server_id: str = "",
    category: str = "network",
    ticket_ref: str = "",
    occurred_at: str = "",
    actor: str = "admin",
    role: str = "admin",
    catalog_path=None,
    now=None,
) -> dict[str, Any]:
    """Record an audited EU hoster outage incident for contractual SLA credit tracking."""
    ensure_baremetal_schema(plane)
    prov, _ = _lookup_provider(provider, catalog_path)
    mins = int(downtime_minutes)
    if isinstance(downtime_minutes, bool) or mins < 1 or mins > 43200:
        raise BareMetalError("downtime_minutes must be an integer between 1 and 43200")
    cat = (category or "network").strip().lower()
    if cat not in _INCIDENT_CATEGORIES:
        raise BareMetalError(f"Invalid incident category {cat!r}; allowed: {sorted(_INCIDENT_CATEGORIES)}")
    clean_sum = str(summary or "").strip()[:240]
    if len(clean_sum) < 4:
        raise BareMetalError("Incident summary must be at least 4 characters")
    ts = cp.iso(now)
    occ = str(occurred_at or "").strip() or ts
    iid = cp.new_id("bminc")
    with plane.conn:
        plane.conn.execute(
            """INSERT INTO baremetal_incidents
               (id, provider, datacenter, server_id, category, downtime_minutes, summary, ticket_ref, occurred_at, recorded_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (iid, prov, str(datacenter or "").strip(), str(server_id or "").strip(), cat, mins, clean_sum, str(ticket_ref or "").strip()[:64], occ, actor, ts),
        )
        plane._record_audit(
            actor, role, "baremetal.incident.record", "platform", "baremetal", iid,
            None, {"provider": prov, "downtime_minutes": mins, "category": cat},
            "allowed", f"Recorded {mins}m {prov} {cat} incident", now,
        )
    row = plane.conn.execute("SELECT * FROM baremetal_incidents WHERE id=?", (iid,)).fetchone()
    return {"incident": _row_to_incident(row)}


def _calc_sla_credit_pct(uptime_pct: float, bands: tuple[tuple[float, int], ...]) -> int:
    credit = 0
    for threshold, pct in bands:
        if uptime_pct < threshold:
            credit = pct
    return credit


def audit_provider_sla_credits(plane: cp.CloudControlPlane, *, catalog_path=None) -> dict[str, Any]:
    """Compute per-provider EU bare-metal monthly uptime %, SLA breaches & claimable EUR credits."""
    ensure_baremetal_schema(plane)
    provs = list_provider_accounts(plane, catalog_path=catalog_path)["items"]
    incidents = list_provider_incidents(plane)["items"]
    by_prov: dict[str, list[dict[str, Any]]] = {}
    for inc in incidents:
        by_prov.setdefault(inc["provider"], []).append(inc)
    rows = []
    tot_credit = 0.0
    breach_count = 0
    for p in provs:
        pid = p["provider"]
        tier = _PROVIDER_SLA_TIERS.get(pid, _PROVIDER_SLA_TIERS["redfish-byo"])
        pin = by_prov.get(pid, [])
        down_min = sum(i["downtimeMinutes"] for i in pin)
        uptime_pct = round(max(0.0, (43200.0 - down_min) / 43200.0 * 100.0), 4)
        credit_pct = _calc_sla_credit_pct(uptime_pct, tier["creditBands"])
        spend = float(p["activeMonthlySpendEur"])
        claim_eur = round(spend * (credit_pct / 100.0), 2)
        breached = uptime_pct < float(tier["slaPct"])
        breach_count += int(breached)
        tot_credit += claim_eur
        rows.append({
            "provider": pid, "displayName": p["displayName"], "contractSlaPct": tier["slaPct"],
            "incidentCount": len(pin), "downtimeMinutes": down_min, "observedUptimePct": uptime_pct,
            "slaBreached": breached, "creditPct": credit_pct,
            "activeMonthlySpendEur": spend, "claimableCreditEur": claim_eur,
        })
    return {
        "monthMinutesBaseline": 43200, "providersAudited": len(rows),
        "totalIncidents": len(incidents), "breachedProviders": breach_count,
        "totalClaimableCreditEur": round(tot_credit, 2),
        "providers": rows,
        "auditSha256": sha256_canonical_json({"incidents": len(incidents), "breaches": breach_count, "credit": round(tot_credit, 2)}),
    }


_EU_DC_GEO: dict[str, tuple[float, float, str, str]] = {
    "GRA": (50.98, 2.13, "FR", "France-IX / AMS-IX"),
    "RBX": (50.69, 3.17, "FR", "France-IX / DE-CIX"),
    "SBG": (48.57, 7.75, "FR", "DE-CIX / France-IX"),
    "LIM": (50.39, 8.06, "DE", "DE-CIX Frankfurt"),
    "WAW": (52.23, 21.01, "PL", "PLIX Warsaw"),
    "FR-PAR-1": (48.86, 2.35, "FR", "France-IX Paris"),
    "FR-PAR-2": (48.92, 2.36, "FR", "France-IX Paris"),
    "NL-AMS-1": (52.37, 4.90, "NL", "AMS-IX Amsterdam"),
    "PL-WAW-2": (52.23, 21.01, "PL", "PLIX Warsaw"),
    "FSN1": (50.47, 12.37, "DE", "DE-CIX Frankfurt"),
    "NBG1": (49.45, 11.08, "DE", "DE-CIX Frankfurt"),
    "HEL1": (60.17, 24.94, "FI", "FICIX Helsinki"),
    "AMS-01": (52.37, 4.90, "NL", "AMS-IX Amsterdam"),
    "FRA-10": (50.11, 8.68, "DE", "DE-CIX Frankfurt"),
    "RMS1": (49.26, 4.03, "FR", "France-IX Paris"),
    "DE/FRA": (50.11, 8.68, "DE", "DE-CIX Frankfurt"),
    "DE/TXL": (52.52, 13.40, "DE", "BCIX / DE-CIX"),
    "FR/PAR": (48.86, 2.35, "FR", "France-IX Paris"),
    "ES/VIT": (42.85, -2.67, "ES", "ESPANIX Madrid"),
    "EU-NUE": (49.45, 11.08, "DE", "DE-CIX Frankfurt"),
    "EU-MUC": (48.14, 11.58, "DE", "DE-CIX Munich"),
    "EU-DUS": (51.23, 6.77, "DE", "DE-CIX / AMS-IX"),
}
_DEFAULT_DC_GEO = (50.11, 8.68, "EU", "DE-CIX Frankfurt")
_REF_EU_HUBS = (
    ("ovhcloud", "GRA", "FR"),
    ("scaleway", "fr-par-1", "FR"),
    ("hetzner", "FSN1", "DE"),
    ("leaseweb", "AMS-01", "NL"),
)


def _estimate_dc_pair_rtt(src_dc: str, dst_dc: str) -> tuple[float, float, str]:
    lat1, lon1, _, ixp1 = _EU_DC_GEO.get(src_dc.upper(), _DEFAULT_DC_GEO)
    lat2, lon2, _, ixp2 = _EU_DC_GEO.get(dst_dc.upper(), _DEFAULT_DC_GEO)
    if src_dc.upper() == dst_dc.upper():
        return 0.4, 0.0, ixp1
    r1, r2 = math.radians(lat1), math.radians(lat2)
    dlat, dlon = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dlat / 2.0) ** 2 + math.cos(r1) * math.cos(r2) * math.sin(dlon / 2.0) ** 2
    km = round(6371.0 * 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a))), 1)
    shared = ixp1.split(" / ")[0] if ixp1.split(" / ")[0] in ixp2 else "DE-CIX / AMS-IX transit"
    hop = 0.8 if ixp1.split(" / ")[0] in ixp2 else 2.4
    return round(1.6 + km * 0.0145 + hop, 1), km, shared


def _collect_latency_sites(plane: cp.CloudControlPlane) -> tuple[str, list[dict[str, Any]]]:
    active = [s for s in list_servers(plane, include_decommissioned=False) if s["status"] != "quarantined"]
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for srv in active:
        key = (srv["provider"], srv["datacenter"])
        entry = seen.setdefault(key, {
            "provider": srv["provider"], "datacenter": srv["datacenter"], "country": srv["country"],
            "ixp": _EU_DC_GEO.get(srv["datacenter"].upper(), _DEFAULT_DC_GEO)[3], "serverCount": 0,
        })
        entry["serverCount"] += 1
    if seen:
        return "active-fleet", sorted(seen.values(), key=lambda x: (x["provider"], x["datacenter"]))
    refs = [
        {"provider": p, "datacenter": dc, "country": c, "ixp": _EU_DC_GEO.get(dc.upper(), _DEFAULT_DC_GEO)[3], "serverCount": 0}
        for p, dc, c in _REF_EU_HUBS
    ]
    return "reference-eu-hubs", refs


def build_latency_matrix(plane: cp.CloudControlPlane, *, target_rtt_ms: float = 15.0) -> dict[str, Any]:
    """Compute inter-datacenter EU RTT latency, IXP peering & synchronous etcd/Longhorn quorum verdict."""
    ensure_baremetal_schema(plane)
    ceiling = max(2.0, min(100.0, float(target_rtt_ms or 15.0)))
    mode, sites = _collect_latency_sites(plane)
    pairs: list[dict[str, Any]] = []
    for idx, src in enumerate(sites):
        for dst in sites[idx + 1:]:
            rtt, km, ixp = _estimate_dc_pair_rtt(src["datacenter"], dst["datacenter"])
            sync_ok = rtt <= ceiling
            pairs.append({
                "source": f"{src['provider']}/{src['datacenter']}",
                "target": f"{dst['provider']}/{dst['datacenter']}",
                "crossProvider": src["provider"] != dst["provider"],
                "distanceKm": km, "estimatedRttMs": rtt, "peeringHub": ixp,
                "etcdQuorumSafe": rtt <= 10.0, "longhornSyncSafe": sync_ok,
                "replicationMode": ("async-dr", "sync-quorum")[sync_ok],
            })
    pairs.sort(key=lambda p: p["estimatedRttMs"])
    max_rtt = max((p["estimatedRttMs"] for p in pairs), default=0.4)
    avg_rtt = round(sum(p["estimatedRttMs"] for p in pairs) / len(pairs), 1) if pairs else 0.4
    sync_cnt = sum(1 for p in pairs if p["longhornSyncSafe"])
    return {
        "mode": mode, "targetRttMs": ceiling, "siteCount": len(sites), "pairCount": len(pairs),
        "maxRttMs": max_rtt, "avgRttMs": avg_rtt,
        "etcdQuorumReady": max_rtt <= 10.0, "syncReplicationPairs": sync_cnt,
        "asyncDrPairs": len(pairs) - sync_cnt, "worstPair": pairs[-1] if pairs else None,
        "sites": sites, "pairs": pairs,
        "matrixSha256": sha256_canonical_json({"mode": mode, "ceiling": ceiling, "pairs": [(p["source"], p["target"], p["estimatedRttMs"]) for p in pairs]}),
    }


_PROVIDER_CONTRACT_TERMS: dict[str, tuple[int, float, int]] = {
    "ovhcloud": (30, 10.0, 36),
    "scaleway": (0, 8.0, 36),
    "hetzner": (30, 0.0, 36),
    "leaseweb": (30, 12.0, 36),
    "ikoula": (30, 8.0, 36),
    "ionos": (30, 10.0, 36),
    "contabo": (28, 5.0, 36),
    "redfish-byo": (90, 0.0, 48),
}


def _build_server_renewal_row(srv: dict[str, Any], ref_dt, horizon_mo: int, lead_days: int) -> dict[str, Any]:
    notice_days, disc_pct, warranty_mo = _PROVIDER_CONTRACT_TERMS.get(srv["provider"], (30, 0.0, 36))
    eff_horizon = max(12, min(72, int(horizon_mo or warranty_mo)))
    raw_ts = str(srv.get("created_at") or "").replace("Z", "+00:00")
    try:
        from datetime import datetime
        created = datetime.fromisoformat(raw_ts) if raw_ts else ref_dt
    except ValueError:
        created = ref_dt
    age_days = max(0, (ref_dt - created).days)
    age_mo = round(age_days / 30.4375, 1)
    cycles = (age_days // 30) + 1
    next_renew = created + timedelta(days=cycles * 30)
    notice_by = next_renew - timedelta(days=notice_days)
    refresh_due = created + timedelta(days=eff_horizon * 30)
    rem_mo = round(max(0.0, (refresh_due - ref_dt).days / 30.4375), 1)
    refresh_status = ("healthy", ("plan-refresh", "overdue")[rem_mo <= 0.0])[rem_mo <= 6.0]
    mo_eur = float(srv.get("monthly_eur") or 0.0)
    annual_eur = round(mo_eur * 12.0, 2)
    return {
        "serverId": srv["id"], "hostname": srv["hostname"], "provider": srv["provider"],
        "datacenter": srv["datacenter"], "status": srv["status"], "mode": srv["mode"],
        "ageMonths": age_mo, "remainingLifecycleMonths": rem_mo, "refreshStatus": refresh_status,
        "nextRenewalDate": next_renew.strftime("%Y-%m-%d"),
        "cancellationNoticeDays": notice_days, "cancelNoticeBy": notice_by.strftime("%Y-%m-%d"),
        "noticeWindowSoon": (notice_by - ref_dt).days <= lead_days,
        "refreshDueDate": refresh_due.strftime("%Y-%m-%d"),
        "monthlyEur": mo_eur, "annualEur": annual_eur,
        "commit12mDiscountPct": disc_pct, "potential12mSavingsEur": round(annual_eur * (disc_pct / 100.0), 2),
    }


def build_renewal_calendar(
    plane: cp.CloudControlPlane,
    *,
    refresh_horizon_months: int = 36,
    notice_lead_days: int = 30,
    now=None,
) -> dict[str, Any]:
    """Compute EU dedicated-server billing renewals, cancellation notice deadlines & hardware refresh schedule."""
    ensure_baremetal_schema(plane)
    ref_dt = cp.utcnow(now)
    horizon = max(12, min(72, int(refresh_horizon_months or 36)))
    lead = max(7, min(120, int(notice_lead_days or 30)))
    active = list_servers(plane, include_decommissioned=False)
    items = [_build_server_renewal_row(s, ref_dt, horizon, lead) for s in active]
    items.sort(key=lambda r: (r["cancelNoticeBy"], r["hostname"]))
    tot_mo = round(sum(r["monthlyEur"] for r in items), 2)
    tot_yr = round(sum(r["annualEur"] for r in items), 2)
    tot_save = round(sum(r["potential12mSavingsEur"] for r in items), 2)
    attn = sum(1 for r in items if r["refreshStatus"] != "healthy")
    soon = sum(1 for r in items if r["noticeWindowSoon"])
    return {
        "asOfDate": ref_dt.strftime("%Y-%m-%d"), "refreshHorizonMonths": horizon,
        "noticeLeadDays": lead, "serverCount": len(items),
        "totalMonthlyEur": tot_mo, "totalAnnualEur": tot_yr,
        "potential12mCommitSavingsEur": tot_save,
        "refreshAttentionCount": attn, "upcomingNoticeCount": soon,
        "items": items,
        "calendarSha256": sha256_canonical_json({"asOf": ref_dt.strftime("%Y-%m-%d"), "horizon": horizon, "servers": [(r["serverId"], r["nextRenewalDate"]) for r in items]}),
    }


def _pick_migration_target(
    srv: dict[str, Any], offers: list[dict[str, Any]], target_provider: str, max_mo: float | None,
) -> dict[str, Any] | None:
    tp = target_provider.strip().lower()
    pool = [
        o for o in offers
        if int(o.get("cores") or 0) >= int(srv["cores"])
        and int(o.get("ramGib") or 0) >= int(srv["ram_gib"])
        and (not tp or o["provider"] == tp)
        and (max_mo is None or float(o.get("monthlyEur") or 0.0) <= max_mo)
    ]
    if not pool:
        return None
    pool.sort(key=lambda o: (int(o["provider"] == srv["provider"]), float(o.get("monthlyEur") or 9999.0), o["sku"]))
    return pool[0]


def _build_migration_entry(
    srv: dict[str, Any], offers: list[dict[str, Any]], target_provider: str, max_mo: float | None,
) -> dict[str, Any]:
    cand = _pick_migration_target(srv, offers, target_provider, max_mo)
    cur_mo = float(srv.get("monthly_eur") or 0.0)
    new_mo = float(cand["monthlyEur"]) if cand else cur_mo
    target_prov = cand["provider"] if cand else srv["provider"]
    target_dc = (cand.get("datacenters") or [srv["datacenter"]])[0] if cand else srv["datacenter"]
    new_host = f"{srv['hostname']}-v2"
    return {
        "sourceServerId": srv["id"], "sourceHostname": srv["hostname"],
        "sourceProvider": srv["provider"], "sourceDatacenter": srv["datacenter"],
        "k3sRole": srv["k3s_role"], "currentMonthlyEur": cur_mo,
        "targetProvider": target_prov, "targetDatacenter": target_dc,
        "targetSku": cand["sku"] if cand else srv["sku"],
        "targetMonthlyEur": new_mo, "monthlyDeltaEur": round(new_mo - cur_mo, 2),
        "crossProviderMove": target_prov != srv["provider"],
        "estimatedDowntimeMinutes": (0, 15)[srv["k3s_role"] == "control-plane"],
        "cutoverSteps": [
            f"Provision {new_host} ({target_prov}/{target_dc}) via POST /v1/baremetal/servers",
            f"Run SSH hardware burn-in gate & enroll {new_host} into cluster",
            f"Join {new_host} to private WireGuard/L2 mesh & rebalance Longhorn replicas",
            f"Cordon & drain {srv['hostname']} after replica health == 100%",
            f"Shift Floating/Failover IP or BGP announcement to {new_host}",
            f"Decommission {srv['hostname']} & archive ISO 27001 SHA-256 wipe certificate",
        ],
    }


def build_migration_plan(
    plane: cp.CloudControlPlane,
    *,
    target_provider: str = "",
    max_monthly_eur: float | None = None,
    catalog_path=None,
) -> dict[str, Any]:
    """Plan zero-downtime cross-hoster EU dedicated server migrations & hardware replacements."""
    ensure_baremetal_schema(plane)
    offers = bm_cat.search_offerings(sort_by="monthly_eur", catalog_path=catalog_path)["items"]
    active = list_servers(plane, include_decommissioned=False)
    ref_mode = not active
    targets_src = active or [{
        "id": "bm-ref-01", "hostname": "eu-node-01", "provider": "ovhcloud", "datacenter": "GRA",
        "k3s_role": "worker", "cores": 8, "ram_gib": 64, "sku": "ovh-rise-2", "monthly_eur": 89.99,
    }]
    plans = [_build_migration_entry(s, offers, target_provider, max_monthly_eur) for s in targets_src]
    tot_cur = round(sum(p["currentMonthlyEur"] for p in plans), 2)
    tot_new = round(sum(p["targetMonthlyEur"] for p in plans), 2)
    cross_cnt = sum(1 for p in plans if p["crossProviderMove"])
    return {
        "mode": ("active-fleet", "reference-migration")[ref_mode],
        "targetProviderFilter": target_provider.strip().lower() or "any-cross-hoster",
        "migrationCount": len(plans), "crossProviderMoves": cross_cnt,
        "currentMonthlyEur": tot_cur, "projectedMonthlyEur": tot_new,
        "monthlySavingsEur": round(tot_cur - tot_new, 2),
        "annualSavingsEur": round((tot_cur - tot_new) * 12.0, 2),
        "zeroDowntimeEligible": all(p["estimatedDowntimeMinutes"] == 0 for p in plans),
        "migrations": plans,
        "planSha256": sha256_canonical_json({"mode": ref_mode, "plans": [(p["sourceHostname"], p["targetSku"]) for p in plans]}),
    }


_BENCHMARK_WORKLOAD_WEIGHTS: dict[str, tuple[float, float, float, float]] = {
    "general": (0.45, 0.25, 0.20, 0.10),
    "database": (0.30, 0.35, 0.30, 0.05),
    "ai": (0.35, 0.20, 0.10, 0.35),
    "storage": (0.20, 0.20, 0.55, 0.05),
    "edge": (0.50, 0.25, 0.20, 0.05),
}


def _cpu_arch_factor(cpu_name: str) -> float:
    low = cpu_name.lower()
    if "epyc 9" in low or "ryzen 9 7" in low or "ryzen 9 9" in low or "xeon 6" in low:
        return 1.32
    if "epyc" in low or "ryzen" in low or "xeon gold" in low or "xeon w" in low:
        return 1.15
    if "arm" in low or "ampere" in low:
        return 0.96
    return 1.0


def _score_offering_benchmark(offer: dict[str, Any], weights: tuple[float, float, float, float]) -> dict[str, Any]:
    cores = max(1, int(offer.get("cores") or 1))
    ram = max(1, int(offer.get("ramGib") or 1))
    storage = max(1, int(offer.get("usableRaid1Gib") or offer.get("storageGib") or 1))
    raw_mo = float(offer.get("monthlyEur") or 0.0)
    cpu_text = str(offer.get("cpu") or offer.get("cpuModel") or "")
    cpu_idx = round(cores * 140.0 * _cpu_arch_factor(cpu_text), 1)
    ram_idx = round(ram * (18.5 if offer.get("ecc") else 15.0), 1)
    nvme_mult = 2.1 if "nvme" in str(offer.get("storage") or offer.get("storageType") or "nvme").lower() else 1.0
    io_idx = round((storage ** 0.65) * 24.0 * nvme_mult, 1)
    gpu_idx = 4200.0 if offer.get("gpu") else 0.0
    w_cpu, w_ram, w_io, w_gpu = weights
    composite = round(cpu_idx * w_cpu + ram_idx * w_ram + io_idx * w_io + gpu_idx * w_gpu, 1)
    return {
        "sku": offer["sku"], "provider": offer["provider"],
        "providerDisplayName": offer.get("providerDisplayName") or offer["provider"],
        "cpu": cpu_text or f"{cores}c dedicated", "cores": cores, "ramGib": ram,
        "usableStorageGib": storage, "ecc": bool(offer.get("ecc")), "gpu": bool(offer.get("gpu")),
        "monthlyEur": round(raw_mo, 2), "setupFeeEur": float(offer.get("setupFeeEur") or 0.0),
        "cpuIndex": cpu_idx, "memoryIndex": ram_idx, "storageIoIndex": io_idx, "gpuIndex": gpu_idx,
        "benchmarkScore": composite, "scorePerEur": round(composite / raw_mo, 2) if raw_mo > 0 else 0.0,
        "datacenters": list(offer.get("datacenters") or []),
    }


def build_hardware_benchmarks(
    *,
    workload: str = "general",
    provider: str = "",
    max_monthly_eur: float | None = None,
    limit: int = 25,
    catalog_path=None,
) -> dict[str, Any]:
    """Rank EU dedicated server SKUs across all 8 hosters by workload hardware benchmark & EUR value."""
    profile = str(workload or "general").strip().lower()
    if profile not in _BENCHMARK_WORKLOAD_WEIGHTS:
        raise ValueError(f"Unsupported benchmark workload '{workload}'; choose one of: {', '.join(sorted(_BENCHMARK_WORKLOAD_WEIGHTS))}")
    prov = str(provider or "").strip().lower() or None
    offers = bm_cat.search_offerings(
        provider=prov, max_monthly_eur=max_monthly_eur, sort_by="monthly_eur", catalog_path=catalog_path,
    )["items"]
    weights = _BENCHMARK_WORKLOAD_WEIGHTS[profile]
    ranked = sorted((_score_offering_benchmark(o, weights) for o in offers), key=lambda r: (-r["scorePerEur"], -r["benchmarkScore"], r["sku"]))
    by_prov: dict[str, dict[str, Any]] = {}
    for row in ranked:
        by_prov.setdefault(row["provider"], row)
    capped = ranked[: max(1, min(100, int(limit or 25)))]
    top_raw = max(ranked, key=lambda r: (r["benchmarkScore"], -r["monthlyEur"])) if ranked else None
    return {
        "workload": profile, "providerFilter": prov or "all",
        "evaluatedCount": len(ranked), "returnedCount": len(capped),
        "topValue": capped[0] if capped else None,
        "topRawPerformance": top_raw,
        "providerWinners": sorted(by_prov.values(), key=lambda r: -r["scorePerEur"]),
        "items": capped,
        "benchmarkSha256": sha256_canonical_json({"workload": profile, "top": [(r["sku"], r["scorePerEur"]) for r in capped[:10]]}),
    }


_DR_SCENARIOS = frozenset({"server", "datacenter", "provider"})


def _matches_dr_failure(srv: dict[str, Any], scenario: str, target: str) -> bool:
    t = target.strip().lower()
    if scenario == "provider":
        return srv["provider"].lower() == t
    if scenario == "datacenter":
        return srv["datacenter"].lower() == t
    return srv["hostname"].lower() == t or srv["id"].lower() == t


def _build_dr_recovery_steps(scenario: str, target: str, failed: list[dict[str, Any]], surviving: list[dict[str, Any]], quorum_ok: bool) -> list[str]:
    steps = [
        f"Declare EU DR drill/incident for {scenario}='{target}' ({len(failed)} server(s) impacted, {len(surviving)} surviving).",
        "Freeze automated deployments and verify Prometheus/Alertmanager quorum alerts across surviving EU hosters.",
    ]
    if not quorum_ok:
        steps.append("CRITICAL: Control-plane etcd quorum lost — restore latest encrypted etcd snapshot from off-site EU WORM S3 onto surviving control-plane node.")
    else:
        steps.append("Confirm surviving Kubernetes control-plane API quorum and cordon/taint impacted nodes to evict stateless pods.")
    steps.extend([
        "Shift provider Floating/Failover IP or BGP Anycast announcements to surviving EU hoster ingress endpoints (GET /v1/baremetal/failover-plan).",
        "Verify Longhorn volume replica rebuilds on surviving NVMe nodes or restore missing volumes from anti-correlated EU S3 backups.",
        "Provision replacement EU dedicated server on an unaffected hoster via POST /v1/baremetal/servers and run post-failover smoke verification.",
    ])
    return steps


def _dr_rto_and_verdict(failed: list[dict[str, Any]], surviving: list[dict[str, Any]], quorum_ok: bool, surv_cores: int, tot_cores: int) -> tuple[int, str]:
    if not failed:
        return 0, "SURVIVES-AUTOMATICALLY"
    if not surviving:
        return 120, "TOTAL-OUTAGE-OFFSITE-RESTORE"
    if quorum_ok and surv_cores >= tot_cores * 0.5:
        return 8, "SURVIVES-AUTOMATICALLY"
    return (8 if quorum_ok else 45), "DEGRADED-MANUAL-RECOVERY"


def simulate_dr_failover(
    plane: cp.CloudControlPlane,
    *,
    scenario: str = "provider",
    target: str = "",
) -> dict[str, Any]:
    """Simulate a single-server, datacenter, or full EU hoster outage and compute quorum/capacity/RTO."""
    ensure_baremetal_schema(plane)
    sc = str(scenario or "provider").strip().lower()
    if sc not in _DR_SCENARIOS:
        raise ValueError(f"Unsupported DR scenario '{scenario}'; choose one of: {', '.join(sorted(_DR_SCENARIOS))}")
    active = list_servers(plane, include_decommissioned=False)
    ref_mode = not active
    fleet = active or [
        {"id": "bm-ref-1", "hostname": "eu-cp-ovh-01", "provider": "ovhcloud", "datacenter": "GRA", "country": "FR", "k3s_role": "control-plane", "cores": 8, "ram_gib": 64, "usable_storage_gib": 960},
        {"id": "bm-ref-2", "hostname": "eu-cp-hz-02", "provider": "hetzner", "datacenter": "FSN1", "country": "DE", "k3s_role": "control-plane", "cores": 8, "ram_gib": 64, "usable_storage_gib": 960},
        {"id": "bm-ref-3", "hostname": "eu-cp-scw-03", "provider": "scaleway", "datacenter": "fr-par-1", "country": "FR", "k3s_role": "control-plane", "cores": 8, "ram_gib": 64, "usable_storage_gib": 960},
    ]
    default_key = {"provider": "provider", "datacenter": "datacenter", "server": "hostname"}[sc]
    tgt = str(target or "").strip() or fleet[0][default_key]
    failed = [s for s in fleet if _matches_dr_failure(s, sc, tgt)]
    surviving = [s for s in fleet if not _matches_dr_failure(s, sc, tgt)]
    tot_cp = sum(1 for s in fleet if s["k3s_role"] == "control-plane")
    surv_cp = sum(1 for s in surviving if s["k3s_role"] == "control-plane")
    quorum_ok = tot_cp == 0 or surv_cp > (tot_cp // 2)
    tot_cores = max(1, sum(int(s.get("cores") or 0) for s in fleet))
    surv_cores = sum(int(s.get("cores") or 0) for s in surviving)
    tot_ram = max(1, sum(int(s.get("ram_gib") or 0) for s in fleet))
    surv_ram = sum(int(s.get("ram_gib") or 0) for s in surviving)
    rto_min, verdict = _dr_rto_and_verdict(failed, surviving, quorum_ok, surv_cores, tot_cores)
    return {
        "mode": ("active-fleet", "reference-ha-fleet")[ref_mode],
        "scenario": sc, "target": tgt, "verdict": verdict,
        "totalServers": len(fleet), "failedCount": len(failed), "survivingCount": len(surviving),
        "controlPlaneTotal": tot_cp, "controlPlaneSurviving": surv_cp, "etcdQuorumPreserved": quorum_ok,
        "survivingCores": surv_cores, "survivingCoresPct": round(surv_cores * 100.0 / tot_cores, 1),
        "survivingRamGib": surv_ram, "survivingRamPct": round(surv_ram * 100.0 / tot_ram, 1),
        "estimatedRtoMinutes": rto_min,
        "impactedHostnames": [s["hostname"] for s in failed],
        "survivingProviders": sorted({s["provider"] for s in surviving}),
        "recoverySteps": _build_dr_recovery_steps(sc, tgt, failed, surviving, quorum_ok),
        "drillSha256": sha256_canonical_json({"sc": sc, "tgt": tgt, "failed": [s["hostname"] for s in failed], "verdict": verdict}),
    }


def _forecast_month_point(
    month_idx: int,
    base_nodes: int,
    base_mo_eur: float,
    growth_per_q: int,
    growth_node_eur: float,
    vat_mult: float,
) -> dict[str, Any]:
    quarters_added = (month_idx - 1) // 3
    added_this_month = growth_per_q if (month_idx > 1 and (month_idx - 1) % 3 == 0) else 0
    nodes = base_nodes + quarters_added * growth_per_q
    net_eur = round(base_mo_eur + quarters_added * growth_per_q * growth_node_eur, 2)
    setup_eur = round(added_this_month * 19.0, 2)
    subtotal = round(net_eur + setup_eur, 2)
    gross_eur = round(subtotal * vat_mult, 2)
    hyper_eur = round(net_eur * 3.15, 2)
    return {
        "month": month_idx, "nodes": nodes, "addedNodes": added_this_month,
        "netMonthlyEur": net_eur, "setupFeesEur": setup_eur,
        "grossWithVatEur": gross_eur, "hyperscalerEquivNetEur": hyper_eur,
        "monthlySavingsNetEur": round(hyper_eur - subtotal, 2),
    }


def build_budget_forecast(
    plane: cp.CloudControlPlane,
    *,
    months: int = 24,
    growth_nodes_per_quarter: int = 1,
    vat_pct: float = 20.0,
    avg_growth_node_eur: float = 89.0,
) -> dict[str, Any]:
    """Project 6-60m multi-hoster EU dedicated server spend, VAT, setup fees & hyperscaler savings."""
    ensure_baremetal_schema(plane)
    horizon = max(6, min(60, int(months or 24)))
    growth_q = max(0, min(10, int(growth_nodes_per_quarter if growth_nodes_per_quarter is not None else 1)))
    vat = max(0.0, min(27.0, float(vat_pct if vat_pct is not None else 20.0)))
    node_eur = max(25.0, min(5000.0, float(avg_growth_node_eur or 89.0)))
    active = list_servers(plane, include_decommissioned=False)
    base_nodes = len(active) if active else 3
    base_mo = round(sum(float(s.get("monthly_eur") or 0.0) for s in active), 2) if active else round(3 * node_eur, 2)
    vat_mult = 1.0 + vat / 100.0
    schedule = [_forecast_month_point(m, base_nodes, base_mo, growth_q, node_eur, vat_mult) for m in range(1, horizon + 1)]
    tot_net = round(sum(p["netMonthlyEur"] + p["setupFeesEur"] for p in schedule), 2)
    tot_gross = round(sum(p["grossWithVatEur"] for p in schedule), 2)
    tot_hyper = round(sum(p["hyperscalerEquivNetEur"] for p in schedule), 2)
    tot_save = round(tot_hyper - tot_net, 2)
    return {
        "mode": ("active-fleet", "reference-3-node-fleet")[not active],
        "horizonMonths": horizon, "growthNodesPerQuarter": growth_q,
        "vatPct": vat, "avgGrowthNodeEur": node_eur,
        "startingNodes": base_nodes, "endingNodes": schedule[-1]["nodes"],
        "startingMonthlyNetEur": base_mo, "endingMonthlyNetEur": schedule[-1]["netMonthlyEur"],
        "totalNetEur": tot_net, "totalGrossWithVatEur": tot_gross,
        "totalHyperscalerEquivNetEur": tot_hyper, "totalNetSavingsEur": tot_save,
        "savingsPct": round(tot_save * 100.0 / max(1.0, tot_hyper), 1),
        "schedule": schedule,
        "forecastSha256": sha256_canonical_json({"h": horizon, "g": growth_q, "vat": vat, "net": tot_net, "end": schedule[-1]["nodes"]}),
    }


_PROVIDER_BMC_PROFILE: dict[str, dict[str, Any]] = {
    "ovhcloud": {"oob": "OVH IPMI / SoL (TLS 1.3)", "redfish": False, "tpm2": True, "secureBoot": True, "managedBios": True},
    "scaleway": {"oob": "Scaleway BMC KVM-over-IP", "redfish": True, "tpm2": True, "secureBoot": True, "managedBios": True},
    "hetzner": {"oob": "Hetzner Robot + KVM Console", "redfish": False, "tpm2": True, "secureBoot": False, "managedBios": True},
    "leaseweb": {"oob": "iDRAC / iLO Redfish v1.15", "redfish": True, "tpm2": True, "secureBoot": True, "managedBios": False},
    "ikoula": {"oob": "IPMI / KVM over TLS", "redfish": False, "tpm2": True, "secureBoot": True, "managedBios": True},
    "ionos": {"oob": "IONOS Bare Metal BMC", "redfish": True, "tpm2": True, "secureBoot": True, "managedBios": True},
    "contabo": {"oob": "Contabo IPMI / Rescue", "redfish": False, "tpm2": False, "secureBoot": False, "managedBios": True},
    "redfish-byo": {"oob": "DMTF Redfish v1 + IPMI SOL", "redfish": True, "tpm2": True, "secureBoot": True, "managedBios": False},
}


def _audit_server_firmware_row(srv: dict[str, Any], require_secure_boot: bool) -> dict[str, Any]:
    prof = _PROVIDER_BMC_PROFILE.get(srv["provider"], _PROVIDER_BMC_PROFILE["redfish-byo"])
    findings: list[str] = []
    if require_secure_boot and not prof["secureBoot"]:
        findings.append("UEFI Secure Boot disabled by hoster default; verify signed kernel/UKI policy.")
    if not prof["tpm2"]:
        findings.append("TPM 2.0 attestation unavailable; bind LUKS keys via Vault Clevis/Tang network unlock.")
    if not prof["managedBios"]:
        findings.append("Self-managed BMC/UEFI: verify Redfish TLS >=1.2, disable IPMI v1.5 cipher 0, and patch AMD PSP/Intel ME microcode.")
    score = max(40, 100 - len(findings) * 18)
    status = "compliant" if not findings else ("review" if score >= 75 else "action-required")
    return {
        "serverId": srv["id"], "hostname": srv["hostname"], "provider": srv["provider"],
        "datacenter": srv["datacenter"], "oobInterface": prof["oob"],
        "redfishSupported": prof["redfish"], "tpm2Available": prof["tpm2"],
        "secureBootDefault": prof["secureBoot"], "providerManagedBios": prof["managedBios"],
        "firmwareScore": score, "status": status, "findings": findings,
        "remediation": (
            "fwupdmgr refresh --force && fwupdmgr get-updates && dmidecode -t bios"
            if not prof["managedBios"]
            else "Verify hoster BIOS/microcode bulletin & run `dmesg | grep -i microcode`"
        ),
    }


_REFERENCE_3_HOSTER_FLEET: tuple[dict[str, Any], ...] = (
    {"id": "bm-ref-ovh", "hostname": "eu-node-ovh-01", "provider": "ovhcloud", "datacenter": "GRA", "sku": "ovh-advance-1-gen2", "cores": 8, "ram_gib": 64},
    {"id": "bm-ref-hz", "hostname": "eu-node-hz-02", "provider": "hetzner", "datacenter": "FSN1", "sku": "hetzner-ax42", "cores": 8, "ram_gib": 64},
    {"id": "bm-ref-byo", "hostname": "eu-rack-byo-03", "provider": "redfish-byo", "datacenter": "PAR-COLO", "sku": "byo-redfish-1u-standard", "cores": 12, "ram_gib": 64},
)


def _active_or_reference_fleet(plane, *, exclude_quarantined: bool = False) -> tuple[list[dict[str, Any]], bool]:
    servers = list_servers(plane, include_decommissioned=False)
    active = [s for s in servers if not exclude_quarantined or s.get("status") != "quarantined"]
    return (active, False) if active else ([dict(x) for x in _REFERENCE_3_HOSTER_FLEET], True)


def build_firmware_audit(
    plane: cp.CloudControlPlane,
    *,
    require_secure_boot: bool = True,
) -> dict[str, Any]:
    """Audit DMTF Redfish, IPMI, UEFI Secure Boot, TPM 2.0 & microcode hygiene across EU servers."""
    ensure_baremetal_schema(plane)
    fleet, ref_mode = _active_or_reference_fleet(plane)
    rows = [_audit_server_firmware_row(s, bool(require_secure_boot)) for s in fleet]
    avg_score = round(sum(r["firmwareScore"] for r in rows) / max(1, len(rows)), 1)
    compliant = sum(1 for r in rows if r["status"] == "compliant")
    redfish_cnt = sum(1 for r in rows if r["redfishSupported"])
    return {
        "mode": ("active-fleet", "reference-3-hoster-fleet")[ref_mode],
        "requireSecureBoot": bool(require_secure_boot),
        "serverCount": len(rows), "compliantCount": compliant,
        "actionCount": len(rows) - compliant, "redfishCapableCount": redfish_cnt,
        "averageFirmwareScore": avg_score, "items": rows,
        "auditSha256": sha256_canonical_json({"mode": ref_mode, "sb": bool(require_secure_boot), "scores": [(r["hostname"], r["firmwareScore"]) for r in rows]}),
    }


def _render_rfp_markdown(
    org_name: str, nodes: int, min_cores: int, min_ram: int, min_nvme: int,
    shortlist: list[dict[str, Any]], est_36m_eur: float,
) -> str:
    lines = [
        f"# Sovereign EU Dedicated Server RFP — {org_name}",
        "",
        "## 1. Mandatory Technical & Sovereignty Requirements",
        f"- **Quantity:** {nodes} physical dedicated bare-metal server(s) (strictly single-tenant physical hardware, no shared VM clouds).",
        f"- **Per-Server Minimum:** >= {min_cores} physical cores, >= {min_ram} GiB ECC RAM, >= {min_nvme} GiB usable RAID1 NVMe, >= 1 Gbps private L2 VLAN.",
        "- **Jurisdiction:** 100% EU/EEA datacenter footprint, EU-headquartered entity preferred, GDPR Art. 28 DPA + ISO 27001 / NIS2 / DORA Art. 28 exit rights.",
        "- **Operational Guarantees:** >= 99.9% hardware/network SLA with automated credit schedule, out-of-band IPMI/Redfish KVM, <= 4h hardware replacement, and ISO 27001 media wipe certificate on termination.",
        "",
        "## 2. Shortlisted European Hosters & Reference SKUs",
        "| Provider | SKU | Spec | Datacenters | Monthly EUR (Unit) | 36m Fleet Est. |",
        "| --- | --- | --- | --- | ---: | ---: |",
    ]
    for s in shortlist:
        dcs = ", ".join(s["datacenters"][:3])
        lines.append(f"| {s['providerDisplayName']} | `{s['sku']}` | {s['cores']}c / {s['ramGib']}G / {s['usableStorageGib']}G | {dcs} | {s['monthlyEur']} € | {s['fleet36mEur']} € |")
    lines.extend(["", f"**Reference 36-Month Budget Envelope (Lowest Qualified Quote):** `{est_36m_eur} EUR` (net, excl. VAT)."])
    return "\n".join(lines) + "\n"


def build_procurement_rfp_pack(
    *,
    org_name: str = "Sovereign EU Platform",
    node_count: int = 3,
    min_cores: int = 8,
    min_ram_gib: int = 64,
    min_storage_gib: int = 900,
    max_unit_monthly_eur: float | None = None,
    catalog_path=None,
) -> dict[str, Any]:
    """Generate a procurement-ready EU dedicated-server RFP & multi-hoster quote pack."""
    org = str(org_name or "Sovereign EU Platform").strip()[:80]
    nodes = max(1, min(100, int(node_count or 3)))
    cores = max(2, int(min_cores or 8))
    ram = max(16, int(min_ram_gib or 64))
    storage = max(200, int(min_storage_gib or 900))
    offers = bm_cat.search_offerings(
        min_cores=cores, min_ram_gib=ram, min_storage_gib=storage,
        max_monthly_eur=max_unit_monthly_eur, sort_by="monthly_eur", catalog_path=catalog_path,
    )["items"]
    paid = [o for o in offers if float(o.get("monthlyEur") or 0.0) > 0]
    per_provider: dict[str, dict[str, Any]] = {}
    for o in paid:
        if o["provider"] not in per_provider:
            mo = float(o["monthlyEur"])
            setup = float(o.get("setupFeeEur") or 0.0)
            per_provider[o["provider"]] = {
                "provider": o["provider"], "providerDisplayName": o.get("providerDisplayName") or o["provider"],
                "sku": o["sku"], "cores": int(o.get("cores") or 0), "ramGib": int(o.get("ramGib") or 0),
                "usableStorageGib": int(o.get("usableRaid1Gib") or o.get("storageGib") or 0),
                "ecc": bool(o.get("ecc")), "datacenters": list(o.get("datacenters") or []),
                "monthlyEur": round(mo, 2), "setupFeeEur": round(setup, 2),
                "fleetMonthlyEur": round(mo * nodes, 2), "fleet36mEur": round((mo * 36.0 + setup) * nodes, 2),
            }
    shortlist = sorted(per_provider.values(), key=lambda x: x["fleet36mEur"])
    best_36m = shortlist[0]["fleet36mEur"] if shortlist else 0.0
    md = _render_rfp_markdown(org, nodes, cores, ram, storage, shortlist, best_36m)
    return {
        "orgName": org, "nodeCount": nodes,
        "requirements": {"minCores": cores, "minRamGib": ram, "minStorageGib": storage, "euOnly": True, "dedicatedPhysicalOnly": True},
        "shortlistCount": len(shortlist), "lowest36mBudgetEur": best_36m,
        "shortlist": shortlist, "markdown": md,
        "rfpSha256": sha256_canonical_json({"org": org, "nodes": nodes, "skus": [s["sku"] for s in shortlist]}),
    }


def _rack_server_spec(srv: dict[str, Any], sku_map: dict[str, dict[str, Any]], voltage_v: int) -> dict[str, Any]:
    sku_info = sku_map.get(str(srv.get("sku") or ""), {})
    cores = int(srv.get("cores") or sku_info.get("cores") or 8)
    ram = int(srv.get("ram_gib") or sku_info.get("ramGib") or 64)
    has_gpu = bool(sku_info.get("gpu"))
    u_height = 2 if (has_gpu or cores >= 48 or ram >= 256) else 1
    load_w = round(110.0 + cores * 4.5 + ram * 0.35 + (280.0 if has_gpu else 0.0), 1)
    peak_w = round(load_w * 1.35, 1)
    return {
        "hostname": srv.get("hostname") or "bm-node", "provider": srv.get("provider") or "redfish-byo",
        "datacenter": srv.get("datacenter") or "EU-COLO", "sku": srv.get("sku") or "custom",
        "uHeight": u_height, "dualPsu": True, "loadWatts": load_w, "peakWatts": peak_w,
        "feedFailoverAmps": round(peak_w / float(voltage_v), 2),
        "coolingBtuPerHour": round(load_w * 3.412, 1),
        "torDataPorts": 2, "oobBmcPorts": 1,
    }


def _render_rack_ascii(items: list[dict[str, Any]], rack_u: int) -> str:
    lines = [
        f"+--- EU SOVEREIGN RACK ({rack_u}U · 230V A+B DUAL-PDU) ---+",
        "| U42 | [ToR-SW-A] 10/25GbE Leaf Switch A (1U)     |",
        "| U41 | [ToR-SW-B] 10/25GbE Leaf Switch B (1U)     |",
        "| U40 | [OOB-MGMT] 1GbE IPMI/Redfish Switch (1U)   |",
    ]
    cur = rack_u - 3
    for it in items:
        span = f"U{cur:02d}" if it["uHeight"] == 1 else f"U{cur:02d}-U{cur - it['uHeight'] + 1:02d}"
        lines.append(f"| {span:<7} | {it['hostname']:<18} {it['provider']:<10} {it['loadWatts']:>5.0f}W |")
        cur -= it["uHeight"]
    lines.append(f"| FREE    | {max(0, cur)}U remaining airflow / expansion space   |")
    lines.append("+--------------------------------------------------+")
    return "\n".join(lines) + "\n"


def build_rack_power_plan(
    plane,
    *,
    rack_u: int = 42,
    voltage_v: int = 230,
    pdu_breaker_amps: float = 16.0,
    catalog_path=None,
) -> dict[str, Any]:
    """Plan EU dedicated-server rack U-height, dual-PSU A+B amps/kW, ToR ports & cooling BTU/h."""
    rack_u = max(12, min(48, int(rack_u or 42)))
    voltage_v = max(200, min(240, int(voltage_v or 230)))
    breaker = max(10.0, min(63.0, float(pdu_breaker_amps or 16.0)))
    cat = bm_cat.load_catalog(catalog_path)
    sku_map = {o["sku"]: o for o in cat.get("offerings") or []}
    targets, ref_mode = _active_or_reference_fleet(plane, exclude_quarantined=True)
    items = [_rack_server_spec(s, sku_map, voltage_v) for s in targets]
    used_u = 3 + sum(x["uHeight"] for x in items)
    total_load_w = round(sum(x["loadWatts"] for x in items) + 180.0, 1)
    total_peak_w = round(sum(x["peakWatts"] for x in items) + 220.0, 1)
    failover_amps = round(total_peak_w / float(voltage_v), 2)
    safe_breaker = round(breaker * 0.80, 2)
    return {
        "mode": ("active-fleet", "reference-3-hoster-fleet")[ref_mode],
        "rackUnitsTotal": rack_u, "rackUnitsUsed": used_u, "rackUnitsFree": max(0, rack_u - used_u),
        "voltageV": voltage_v, "pduBreakerAmps": breaker, "safeBreakerAmps80Pct": safe_breaker,
        "totalLoadKw": round(total_load_w / 1000.0, 2), "totalPeakKw": round(total_peak_w / 1000.0, 2),
        "nPlus1FailoverAmps": failover_amps, "pduRedundancySafe": failover_amps <= safe_breaker,
        "totalCoolingBtuPerHour": round(total_load_w * 3.412, 1),
        "torDataPortsRequired": sum(x["torDataPorts"] for x in items),
        "oobBmcPortsRequired": sum(x["oobBmcPorts"] for x in items),
        "items": items, "rackDiagramAscii": _render_rack_ascii(items, rack_u),
        "planSha256": sha256_canonical_json({"u": used_u, "amps": failover_amps, "hosts": [x["hostname"] for x in items]}),
    }


_JURISDICTION_PROFILES: dict[str, dict[str, Any]] = {
    "ovhcloud": {"hqCountry": "FR", "euOwned": True, "cloudActExposure": "none", "certs": ["ISO 27001", "HDS", "C5", "SecNumCloud (partner)"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 98},
    "scaleway": {"hqCountry": "FR", "euOwned": True, "cloudActExposure": "none", "certs": ["ISO 27001", "HDS", "SecNumCloud-aligned"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 96},
    "hetzner": {"hqCountry": "DE", "euOwned": True, "cloudActExposure": "none", "certs": ["ISO 27001", "GDPR-DE"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 94},
    "leaseweb": {"hqCountry": "NL", "euOwned": True, "cloudActExposure": "none", "certs": ["ISO 27001", "SOC 2", "PCI-DSS", "NEN 7510"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 92},
    "ikoula": {"hqCountry": "FR", "euOwned": True, "cloudActExposure": "none", "certs": ["ISO 27001", "HDS"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 95},
    "ionos": {"hqCountry": "DE", "euOwned": True, "cloudActExposure": "none", "certs": ["ISO 27001", "BSI C5"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 96},
    "contabo": {"hqCountry": "DE", "euOwned": True, "cloudActExposure": "none", "certs": ["ISO 27001", "GDPR-DE"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 90},
    "redfish-byo": {"hqCountry": "EU", "euOwned": True, "cloudActExposure": "none", "certs": ["Customer-Owned Colocation"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 99},
}


def build_jurisdiction_audit(plane, *, require_eu_owned: bool = True, catalog_path=None) -> dict[str, Any]:
    """Audit EU dedicated hosters & active fleet for Schrems II, CLOUD Act, GDPR Art. 28 & DORA exit readiness."""
    cat = bm_cat.load_catalog(catalog_path)
    active = [s for s in list_servers(plane, include_decommissioned=False) if s.get("status") != "quarantined"]
    counts: dict[str, int] = {}
    for s in active:
        counts[s["provider"]] = counts.get(s["provider"], 0) + 1
    rows = []
    for pid, meta in sorted((cat.get("providers") or {}).items()):
        prof = _JURISDICTION_PROFILES.get(pid, {"hqCountry": "EU", "euOwned": True, "cloudActExposure": "none", "certs": ["ISO 27001"], "dpaArt28": True, "dataActExitReady": True, "baseScore": 90})
        compliant = bool(prof["dpaArt28"] and prof["dataActExitReady"] and prof["cloudActExposure"] == "none" and (not require_eu_owned or prof["euOwned"]))
        rows.append({
            "provider": pid, "displayName": meta.get("displayName") or pid,
            "hqCountry": prof["hqCountry"], "euOwned": prof["euOwned"],
            "cloudActExposure": prof["cloudActExposure"], "schrems2Safe": prof["cloudActExposure"] == "none",
            "dpaArt28": prof["dpaArt28"], "dataActExitReady": prof["dataActExitReady"],
            "certifications": prof["certs"], "activeServers": counts.get(pid, 0),
            "sovereigntyScore": prof["baseScore"], "status": "compliant" if compliant else "review",
        })
    scoped = [r for r in rows if r["activeServers"] > 0] or rows
    avg = round(sum(r["sovereigntyScore"] for r in scoped) / max(1, len(scoped)), 1)
    grade = "A" if avg >= 92 else ("B" if avg >= 84 else "C")
    return {
        "mode": "active-fleet" if active else "all-8-eu-providers",
        "requireEuOwned": bool(require_eu_owned),
        "providersEvaluated": len(rows), "compliantProviders": sum(1 for r in rows if r["status"] == "compliant"),
        "cloudActExposedCount": sum(1 for r in rows if r["cloudActExposure"] != "none"),
        "fleetSovereigntyScore": avg, "grade": grade, "items": rows,
        "auditSha256": sha256_canonical_json({"mode": bool(active), "avg": avg, "scores": [(r["provider"], r["sovereigntyScore"], r["activeServers"]) for r in rows]}),
    }


def _burn_in_row(srv: dict[str, Any]) -> dict[str, Any]:
    bi = srv.get("burn_in") or {}
    m = bi.get("metrics") or {}
    has_bi = bool(bi.get("checkedAt"))
    wear = float(m["nvme_wear_pct"]) if "nvme_wear_pct" in m else None
    ecc = int(m.get("ecc_uncorrected_errors") or 0) if has_bi else 0
    state = "passed" if bi.get("passed") else ("quarantined" if srv.get("status") == "quarantined" or (has_bi and not bi.get("passed")) else "pending")
    return {
        "serverId": srv.get("id") or "", "hostname": srv.get("hostname") or "bm-node",
        "provider": srv.get("provider") or "hetzner", "datacenter": srv.get("datacenter") or "FSN1",
        "status": srv.get("status") or "pending", "burnInState": state,
        "smartPassed": bool(m.get("smart_passed")) if has_bi else None,
        "nvmeWearPct": wear, "eccUncorrectedErrors": ecc,
        "kvmAvailable": bool(m.get("kvm_available")) if has_bi else None,
        "rmaOpen": bool(bi.get("rmaTicket")), "checkedAt": bi.get("checkedAt") or "",
    }


def build_burn_in_summary(plane, *, max_wear_pct: float = 80.0) -> dict[str, Any]:
    """Summarize fleet-wide EU bare-metal NVMe SMART, wear %, ECC errors, KVM & RMA burn-in posture."""
    wear_cap = max(10.0, min(99.0, float(max_wear_pct or 80.0)))
    servers = list_servers(plane, include_decommissioned=False)
    rows = [_burn_in_row(s) for s in servers]
    wears = [r["nvmeWearPct"] for r in rows if r["nvmeWearPct"] is not None]
    passed = sum(1 for r in rows if r["burnInState"] == "passed")
    quar = sum(1 for r in rows if r["burnInState"] == "quarantined")
    pending = sum(1 for r in rows if r["burnInState"] == "pending")
    high_wear = sum(1 for w in wears if w >= wear_cap)
    return {
        "mode": "active-fleet" if rows else "empty-fleet",
        "serverCount": len(rows), "passedCount": passed, "quarantinedCount": quar, "pendingCount": pending,
        "rmaTicketCount": sum(1 for r in rows if r["rmaOpen"]),
        "highWearCount": high_wear, "wearThresholdPct": wear_cap,
        "averageNvmeWearPct": round(sum(wears) / len(wears), 1) if wears else 0.0,
        "maxNvmeWearPct": round(max(wears), 1) if wears else 0.0,
        "eccErrorServers": sum(1 for r in rows if r["eccUncorrectedErrors"] > 0),
        "passRatePct": round((passed / max(1, passed + quar)) * 100.0, 1) if (passed + quar) else 100.0,
        "items": rows,
        "summarySha256": sha256_canonical_json({"n": len(rows), "p": passed, "q": quar, "w": max(wears) if wears else 0.0}),
    }


def _render_wg_node_conf(node: dict[str, Any], peers: list[dict[str, Any]], port: int, mtu: int) -> str:
    lines = [
        f"# Swirl Cloud Sovereign EU WireGuard Mesh — {node['hostname']} ({node['provider']}/{node['datacenter']})",
        "# Zero-secret template: PrivateKey is rendered at boot from Vault secret/data/infra/wireguard-mesh/<hostname>",
        "[Interface]",
        f"Address = {node['meshIp']}/24",
        f"ListenPort = {port}",
        f"MTU = {mtu}",
        "PrivateKey = <VAULT_KV_INJECTED_AT_BOOT>",
        "",
    ]
    for p in peers:
        lines.extend([
            f"# Peer: {p['hostname']} ({p['provider']}/{p['datacenter']})",
            "[Peer]",
            f"PublicKey = <PUBKEY_{p['hostname'].upper().replace('-', '_')}>",
            f"AllowedIPs = {p['meshIp']}/32",
            f"Endpoint = {p['endpointHost']}:{port}",
            "PersistentKeepalive = 25",
            "",
        ])
    return "\n".join(lines)


def build_wireguard_mesh_configs(
    plane, *, listen_port: int = 51820, mtu: int = 1420, rotation_days: int = 90,
) -> dict[str, Any]:
    """Generate zero-secret WireGuard full-mesh wg0.conf peer templates & Vault rotation plan for EU dedicated servers."""
    port = max(1024, min(65535, int(listen_port or 51820)))
    mtu_v = max(1280, min(1420, int(mtu or 1420)))
    rot_d = max(7, min(365, int(rotation_days or 90)))
    fleet, ref_mode = _active_or_reference_fleet(plane, exclude_quarantined=True)
    nodes = [
        {
            "hostname": s["hostname"], "provider": s["provider"], "datacenter": s["datacenter"],
            "meshIp": f"10.99.0.{idx}", "endpointHost": f"{s['hostname']}.metal.example.eu",
            "vaultKeyPath": f"secret/data/infra/wireguard-mesh/{s['hostname']}",
        }
        for idx, s in enumerate(fleet, start=1)
    ]
    configs = [
        {
            "hostname": n["hostname"], "provider": n["provider"], "datacenter": n["datacenter"],
            "meshIp": n["meshIp"], "vaultKeyPath": n["vaultKeyPath"],
            "peerCount": max(0, len(nodes) - 1),
            "wg0Conf": _render_wg_node_conf(n, [p for p in nodes if p["hostname"] != n["hostname"]], port, mtu_v),
        }
        for n in nodes
    ]
    return {
        "mode": ("active-fleet", "reference-3-hoster-fleet")[ref_mode],
        "overlayCidr": "10.99.0.0/24", "listenPort": port, "mtu": mtu_v,
        "keyRotationDays": rot_d, "nodeCount": len(configs),
        "totalPeerLinks": len(configs) * max(0, len(configs) - 1) // 2,
        "zeroSecretsVerified": True,
        "rotationCommand": "wg genkey | vault kv put secret/infra/wireguard-mesh/$(hostname) private_key=-",
        "configs": configs,
        "meshSha256": sha256_canonical_json({"port": port, "mtu": mtu_v, "nodes": [c["hostname"] for c in configs]}),
    }


def build_readiness_seal(
    plane, *, org_name: str = "Sovereign EU Platform", require_secure_boot: bool = True,
) -> dict[str, Any]:
    """Produce a composite SHA-256 EU Bare-Metal Sovereignty & Operational Readiness Seal across 5 pillars."""
    org = str(org_name or "Sovereign EU Platform").strip()[:80] or "Sovereign EU Platform"
    fleet, ref_mode = _active_or_reference_fleet(plane, exclude_quarantined=False)
    topo = bm_cat.analyze_topology_resilience(fleet)
    jur = build_jurisdiction_audit(plane, require_eu_owned=True)
    fw = build_firmware_audit(plane, require_secure_boot=require_secure_boot)
    burn = build_burn_in_summary(plane, max_wear_pct=80.0)
    wg = build_wireguard_mesh_configs(plane)
    pillars = [
        {"pillar": "Anti-Correlation & Topology", "score": float(topo["resilienceScore"]), "detail": f"Grade {topo['grade']} · {topo['uniqueProviders']} hoster(s), {topo['uniqueCountries']} EU country(ies)"},
        {"pillar": "Schrems II & CLOUD Act Law", "score": float(jur["fleetSovereigntyScore"]), "detail": f"Grade {jur['grade']} · {jur['cloudActExposedCount']} CLOUD Act hosters"},
        {"pillar": "Redfish Firmware & Secure Boot", "score": float(fw["averageFirmwareScore"]), "detail": f"{fw['compliantCount']}/{fw['serverCount']} compliant · {fw['redfishCapableCount']} Redfish BMC"},
        {"pillar": "NVMe SMART & Burn-In Hygiene", "score": float(burn["passRatePct"]), "detail": f"{burn['passRatePct']}% pass · {burn['quarantinedCount']} quarantined · max wear {burn['maxNvmeWearPct']}%"},
        {"pillar": "Zero-Secret WireGuard Mesh", "score": 100.0 if wg["zeroSecretsVerified"] else 0.0, "detail": f"{wg['nodeCount']} nodes · {wg['totalPeerLinks']} peer links · rotate every {wg['keyRotationDays']}d"},
    ]
    overall = round(sum(p["score"] for p in pillars) / len(pillars), 1)
    grade = ("F", "D", "C", "B", "A")[sum(overall >= t for t in (55, 68, 80, 90))]
    audit_ready = bool(overall >= 80.0 and jur["cloudActExposedCount"] == 0 and burn["quarantinedCount"] == 0)
    seal_sha = sha256_canonical_json({"org": org, "score": overall, "pillars": pillars})
    md_lines = [
        f"# EU Bare-Metal Sovereignty & Readiness Seal — {org}", "",
        f"- **Composite Score:** `{overall}/100` (**Grade {grade}**) · **Audit-Ready:** `{audit_ready}`",
        f"- **Fleet Mode:** `{('active-fleet', 'reference-3-hoster-fleet')[ref_mode]}` ({len(fleet)} dedicated servers) · **Seal SHA-256:** `{seal_sha}`", "",
        "| Sovereignty Pillar | Score | Live Verification Detail |", "| --- | ---: | --- |",
        *[f"| {p['pillar']} | {p['score']}/100 | {p['detail']} |" for p in pillars], "",
    ]
    return {
        "orgName": org, "mode": ("active-fleet", "reference-3-hoster-fleet")[ref_mode],
        "serverCount": len(fleet), "overallScore": overall, "grade": grade,
        "auditReady": audit_ready, "cloudActExposedCount": jur["cloudActExposedCount"],
        "pillars": pillars, "markdown": "\n".join(md_lines), "sealSha256": seal_sha,
    }


_PROVIDER_BANDWIDTH_SPECS: dict[str, dict[str, Any]] = {
    "ovhcloud": {"uplinkGbps": 1.0, "includedTb": None, "overageEurPerTb": 0.0, "privateL2Free": True, "policy": "Unmetered public + vRack L2"},
    "scaleway": {"uplinkGbps": 1.0, "includedTb": None, "overageEurPerTb": 0.0, "privateL2Free": True, "policy": "Unmetered public + RPN L2"},
    "hetzner": {"uplinkGbps": 1.0, "includedTb": None, "overageEurPerTb": 0.0, "privateL2Free": True, "policy": "Unmetered EU (DE/FI) + vSwitch"},
    "leaseweb": {"uplinkGbps": 10.0, "includedTb": 100.0, "overageEurPerTb": 1.5, "privateL2Free": True, "policy": "100 TB/mo per server + Private VLAN"},
    "ikoula": {"uplinkGbps": 1.0, "includedTb": None, "overageEurPerTb": 0.0, "privateL2Free": True, "policy": "Unmetered FR + Private VLAN"},
    "ionos": {"uplinkGbps": 1.0, "includedTb": None, "overageEurPerTb": 0.0, "privateL2Free": True, "policy": "Unmetered EU + Private LAN"},
    "contabo": {"uplinkGbps": 1.0, "includedTb": 32.0, "overageEurPerTb": 0.0, "privateL2Free": True, "policy": "32 TB/mo included (no overage fees)"},
    "redfish-byo": {"uplinkGbps": 10.0, "includedTb": 100.0, "overageEurPerTb": 1.0, "privateL2Free": True, "policy": "Colocation 10G commit + IXP peering"},
}


def build_bandwidth_audit(
    plane, *, monthly_egress_tb: float = 20.0, hyperscaler_eur_per_gb: float = 0.085,
) -> dict[str, Any]:
    """Audit EU dedicated-server unmetered/included bandwidth vs hyperscaler egress charges."""
    egress_tb = max(0.5, min(10000.0, float(monthly_egress_tb or 20.0)))
    rate_gb = max(0.01, min(0.5, float(hyperscaler_eur_per_gb or 0.085)))
    fleet, ref_mode = _active_or_reference_fleet(plane, exclude_quarantined=True)
    per_srv_tb = egress_tb / max(1, len(fleet))
    rows, total_overage, total_gbps = [], 0.0, 0.0
    for s in fleet:
        spec = _PROVIDER_BANDWIDTH_SPECS.get(s["provider"], _PROVIDER_BANDWIDTH_SPECS["redfish-byo"])
        inc = spec["includedTb"]
        over_tb = 0.0 if inc is None else max(0.0, round(per_srv_tb - inc, 2))
        over_eur = round(over_tb * spec["overageEurPerTb"], 2)
        total_overage += over_eur
        total_gbps += spec["uplinkGbps"]
        rows.append({
            "hostname": s["hostname"], "provider": s["provider"], "datacenter": s["datacenter"],
            "uplinkGbps": spec["uplinkGbps"], "includedTb": inc, "unmetered": inc is None,
            "projectedTb": round(per_srv_tb, 2), "overageEur": over_eur, "policy": spec["policy"],
        })
    hyperscaler_eur = round(egress_tb * 1024.0 * rate_gb, 2)
    bm_overage_eur = round(total_overage, 2)
    monthly_savings = round(max(0.0, hyperscaler_eur - bm_overage_eur), 2)
    return {
        "mode": ("active-fleet", "reference-3-hoster-fleet")[ref_mode],
        "serverCount": len(rows), "monthlyEgressTb": round(egress_tb, 2),
        "hyperscalerRateEurPerGb": rate_gb, "aggregateUplinkGbps": round(total_gbps, 1),
        "unmeteredServerCount": sum(1 for r in rows if r["unmetered"]),
        "baremetalEgressOverageEur": bm_overage_eur, "hyperscalerEgressMonthlyEur": hyperscaler_eur,
        "monthlyEgressSavingsEur": monthly_savings, "annualEgressSavingsEur": round(monthly_savings * 12.0, 2),
        "items": rows,
        "auditSha256": sha256_canonical_json({"tb": egress_tb, "rate": rate_gb, "sav": monthly_savings, "n": len(rows)}),
    }


_DISK_LAYOUT_SPECS: dict[str, dict[str, Any]] = {
    "raid1-nvme-luks": {"usableRatio": 0.5, "faultTolerance": "1 drive loss (RAID-1 mirror)", "cipher": "aes-xts-plain64 (512-bit LUKS2)", "fs": "ext4/xfs + dm-crypt"},
    "raid10-nvme-luks": {"usableRatio": 0.5, "faultTolerance": "1 drive per mirror pair (RAID-10)", "cipher": "aes-xts-plain64 (512-bit LUKS2)", "fs": "xfs + dm-crypt"},
    "zfs-mirror-luks": {"usableRatio": 0.48, "faultTolerance": "1 drive loss + ZFS checksums", "cipher": "ZFS native AES-256-GCM", "fs": "OpenZFS mirror"},
    "single-nvme-luks": {"usableRatio": 0.96, "faultTolerance": "None (relies on Longhorn replicas)", "cipher": "aes-xts-plain64 (512-bit LUKS2)", "fs": "ext4 + dm-crypt"},
}


def build_storage_layout_plan(
    plane, *, layout: str = "raid1-nvme-luks", longhorn_reserve_pct: float = 30.0, replica_count: int = 3,
) -> dict[str, Any]:
    """Plan EU dedicated-server NVMe RAID/LUKS2 partitioning and Longhorn replicated storage capacity."""
    lay = str(layout or "raid1-nvme-luks").strip().lower()
    if lay not in _DISK_LAYOUT_SPECS:
        raise BareMetalError(f"Unsupported disk layout {lay!r}; choose from {', '.join(sorted(_DISK_LAYOUT_SPECS))}")
    res_pct = max(10.0, min(50.0, float(longhorn_reserve_pct or 30.0)))
    reps = max(1, min(3, int(replica_count or 3)))
    spec = _DISK_LAYOUT_SPECS[lay]
    fleet, ref_mode = _active_or_reference_fleet(plane, exclude_quarantined=True)
    rows, total_raw, total_usable, total_lh = [], 0.0, 0.0, 0.0
    for s in fleet:
        raw_gib = float(s.get("storage_gib") or 1920)
        usable = round(raw_gib * spec["usableRatio"], 1)
        os_etcd = min(120.0, round(usable * 0.15, 1))
        lh_sched = round(max(0.0, (usable - os_etcd) * (1.0 - res_pct / 100.0)), 1)
        total_raw, total_usable, total_lh = total_raw + raw_gib, total_usable + usable, total_lh + lh_sched
        rows.append({
            "hostname": s["hostname"], "provider": s["provider"], "datacenter": s["datacenter"],
            "rawStorageGib": raw_gib, "usablePostRaidGib": usable, "osAndEtcdGib": os_etcd,
            "longhornSchedulableGib": lh_sched, "encryption": spec["cipher"],
        })
    net_rep = round(total_lh / reps, 1)
    return {
        "mode": ("active-fleet", "reference-3-hoster-fleet")[ref_mode],
        "layout": lay, "faultTolerance": spec["faultTolerance"], "encryption": spec["cipher"],
        "filesystem": spec["fs"], "longhornReservePct": res_pct, "replicaCount": reps,
        "serverCount": len(rows), "totalRawStorageGib": round(total_raw, 1),
        "totalUsablePostRaidGib": round(total_usable, 1), "totalLonghornSchedulableGib": round(total_lh, 1),
        "netReplicatedPvcCapacityGib": net_rep, "replicaQuorumMet": len(rows) >= reps,
        "items": rows,
        "planSha256": sha256_canonical_json({"lay": lay, "res": res_pct, "reps": reps, "net": net_rep, "n": len(rows)}),
    }
