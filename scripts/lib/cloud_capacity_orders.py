#!/usr/bin/env python3
"""Hypervisor host capacity planning, provider order approval, and safe return (TODO §54/§55).

Evaluates per-region free capacity across enrolled hypervisors, proposes dedicated-server
orders from EU providers (OVHcloud first, then Hetzner/Scaleway) strictly under a monthly
hardware spending ceiling, requires explicit owner approval (forbidding self-approval),
enrolls provisioned hosts into the control plane, and gates empty-host returns.
"""

from __future__ import annotations

import math

import cloud_control_plane as cp

PROVIDER_SERVER_CATALOG = (
    {
        "sku": "ovh-advance-2",
        "provider": "ovhcloud",
        "regions": ("eu-west-1", "eu-central-1", "fr-gra", "fr-sbg"),
        "arch": "x86_64",
        "total_vcpu": 16,
        "total_memory_mib": 65536,
        "total_disk_gib": 1920,
        "total_gpus": 0,
        "monthly_eur": 109.0,
    },
    {
        "sku": "ovh-advance-4",
        "provider": "ovhcloud",
        "regions": ("eu-west-1", "eu-central-1", "fr-gra", "fr-sbg"),
        "arch": "x86_64",
        "total_vcpu": 32,
        "total_memory_mib": 131072,
        "total_disk_gib": 3840,
        "total_gpus": 0,
        "monthly_eur": 189.0,
    },
    {
        "sku": "hetzner-ax102",
        "provider": "hetzner",
        "regions": ("eu-central-1", "de-fsn", "de-nbg", "fi-hel"),
        "arch": "x86_64",
        "total_vcpu": 32,
        "total_memory_mib": 131072,
        "total_disk_gib": 3840,
        "total_gpus": 0,
        "monthly_eur": 124.0,
    },
    {
        "sku": "scaleway-em-a610r",
        "provider": "scaleway",
        "regions": ("eu-west-1", "fr-par"),
        "arch": "x86_64",
        "total_vcpu": 24,
        "total_memory_mib": 131072,
        "total_disk_gib": 3200,
        "total_gpus": 0,
        "monthly_eur": 169.0,
    },
)

CAPACITY_ORDER_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS capacity_orders (
    id TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    provider TEXT NOT NULL,
    sku TEXT NOT NULL,
    arch TEXT NOT NULL,
    monthly_eur REAL NOT NULL,
    status TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by TEXT,
    host_id TEXT,
    reason TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);
"""


def ensure_capacity_order_schema(plane) -> None:
    plane.conn.executescript(CAPACITY_ORDER_SCHEMA_SQL)


def _find_sku(sku: str) -> dict:
    for item in PROVIDER_SERVER_CATALOG:
        if item["sku"] == sku:
            return dict(item)
    raise cp.ControlPlaneError(f"Unknown provider server SKU {sku!r}")


def _validate_capacity_inputs(low_free_ratio: float, monthly_hardware_ceiling_eur: float, current_hardware_spend_eur: float) -> None:
    if (
        isinstance(low_free_ratio, bool)
        or isinstance(monthly_hardware_ceiling_eur, bool)
        or isinstance(current_hardware_spend_eur, bool)
        or not math.isfinite(float(low_free_ratio))
        or not (0.0 <= float(low_free_ratio) <= 1.0)
        or not math.isfinite(float(monthly_hardware_ceiling_eur))
        or not math.isfinite(float(current_hardware_spend_eur))
        or float(monthly_hardware_ceiling_eur) < 0
        or float(current_hardware_spend_eur) < 0
    ):
        raise cp.ControlPlaneError("Capacity ratios and hardware ceiling/spend must be finite valid numbers")


def _pick_affordable_server_sku(region: str, arch: str, preferred_provider: str, budget_remaining: float):
    candidates = [item for item in PROVIDER_SERVER_CATALOG if region in item["regions"] and item["arch"] == arch]
    candidates.sort(key=lambda item: (0 if item["provider"] == preferred_provider else 1, item["monthly_eur"]))
    affordable = [item for item in candidates if item["monthly_eur"] <= budget_remaining]
    return affordable[0] if affordable else None


def evaluate_region_capacity(
    plane,
    region: str,
    *,
    low_free_ratio: float = 0.20,
    monthly_hardware_ceiling_eur: float,
    current_hardware_spend_eur: float,
    preferred_provider: str = "ovhcloud",
    arch: str = "x86_64",
) -> dict:
    """Inspect free CPU/RAM ratios in a region and recommend a ceiling-safe server SKU."""
    _validate_capacity_inputs(low_free_ratio, monthly_hardware_ceiling_eur, current_hardware_spend_eur)
    hosts = [
        dict(h) for h in plane.conn.execute(
            "SELECT * FROM hosts WHERE region=? AND status='ready' ORDER BY name ASC", (region,),
        ).fetchall()
    ]
    usage = plane._host_usage_map()
    total_vcpu = sum(float(h["total_vcpu"]) for h in hosts)
    used_vcpu = sum(float(usage.get(h["id"], {}).get("vcpu", 0.0)) for h in hosts)
    total_mem = sum(int(h["total_memory_mib"]) for h in hosts)
    used_mem = sum(int(usage.get(h["id"], {}).get("memory_mib", 0)) for h in hosts)
    free_vcpu_ratio = round((total_vcpu - used_vcpu) / total_vcpu, 4) if total_vcpu > 0 else 0.0
    free_mem_ratio = round((total_mem - used_mem) / total_mem, 4) if total_mem > 0 else 0.0
    needs_capacity = (not hosts) or (free_vcpu_ratio < low_free_ratio) or (free_mem_ratio < low_free_ratio)
    budget_remaining = round(float(monthly_hardware_ceiling_eur) - float(current_hardware_spend_eur), 2)
    result = {
        "region": region, "ready_hosts": len(hosts), "free_vcpu_ratio": free_vcpu_ratio,
        "free_memory_ratio": free_mem_ratio, "low_free_ratio": low_free_ratio,
        "needs_capacity": needs_capacity, "budget_remaining_eur": budget_remaining,
        "recommended_sku": None, "status": "sufficient",
    }
    if not needs_capacity:
        return result
    chosen = _pick_affordable_server_sku(region, arch, preferred_provider, budget_remaining)
    result["recommended_sku"] = chosen
    result["status"] = "order_proposed" if chosen else "ceiling_blocked"
    return result


def propose_host_order(
    plane,
    *,
    region: str,
    sku: str,
    monthly_hardware_ceiling_eur: float,
    current_hardware_spend_eur: float,
    reason: str = "low regional headroom",
    actor: str = "capacity-planner",
    role: str = "admin",
    now=None,
) -> dict:
    """Create a pending provider host order strictly under the monthly hardware spending ceiling."""
    ensure_capacity_order_schema(plane)
    plane._enforce(actor, role, "host.enroll", "platform", "platform", now=now)
    spec = _find_sku(sku)
    if region not in spec["regions"]:
        raise cp.ControlPlaneError(f"SKU {sku!r} is not available in region {region!r}")
    if (
        isinstance(monthly_hardware_ceiling_eur, bool)
        or isinstance(current_hardware_spend_eur, bool)
        or not math.isfinite(float(monthly_hardware_ceiling_eur))
        or not math.isfinite(float(current_hardware_spend_eur))
        or float(monthly_hardware_ceiling_eur) < 0
        or float(current_hardware_spend_eur) < 0
    ):
        raise cp.ControlPlaneError("Hardware ceiling and current spend must be finite non-negative numbers")
    projected = round(float(current_hardware_spend_eur) + float(spec["monthly_eur"]), 2)
    if projected > float(monthly_hardware_ceiling_eur):
        raise cp.QuotaExceededError(
            f"Hardware order {sku} ({spec['monthly_eur']:.2f} EUR) would push spend to "
            f"{projected:.2f} EUR > ceiling {float(monthly_hardware_ceiling_eur):.2f} EUR"
        )

    order_id = cp.new_id("ord")
    ts = cp.iso(now)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO capacity_orders
               (id, region, provider, sku, arch, monthly_eur, status, requested_by,
                approved_by, host_id, reason, created_at, decided_at)
               VALUES (?, ?, ?, ?, ?, ?, 'pending_approval', ?, NULL, NULL, ?, ?, NULL)""",
            (order_id, region, spec["provider"], sku, spec["arch"], spec["monthly_eur"], actor, reason, ts),
        )
        rec = dict(plane.conn.execute("SELECT * FROM capacity_orders WHERE id=?", (order_id,)).fetchone())
        plane._record_audit(
            actor, role, "capacity.order.propose", "platform", "platform", order_id,
            None, rec, "allowed", reason, now,
        )
        plane.conn.execute("COMMIT")
        return rec
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def approve_host_order(plane, order_id: str, *, actor: str, role: str = "owner", now=None) -> dict:
    """Approve a pending provider host order; strictly refuses self-approval."""
    ensure_capacity_order_schema(plane)
    plane._enforce(actor, role, "host.enroll", "platform", "platform", now=now)
    row = plane.conn.execute("SELECT * FROM capacity_orders WHERE id=?", (order_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Capacity order {order_id!r} not found")
    if row["status"] != "pending_approval":
        raise cp.ControlPlaneError(f"Capacity order {order_id!r} is in status {row['status']!r}")
    if not str(actor or "").strip() or str(row["requested_by"]).strip().casefold() == str(actor).strip().casefold():
        raise cp.AuthorizationError("Capacity order approver must be different from requester")

    ts = cp.iso(now)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        updated = plane.conn.execute(
            "UPDATE capacity_orders SET status='approved', approved_by=?, decided_at=? WHERE id=? AND status='pending_approval'",
            (actor, ts, order_id),
        ).rowcount
        if updated != 1:
            raise cp.ControlPlaneError(f"Capacity order {order_id!r} is no longer pending approval")
        rec = dict(plane.conn.execute("SELECT * FROM capacity_orders WHERE id=?", (order_id,)).fetchone())
        plane._record_audit(
            actor, role, "capacity.order.approve", "platform", "platform", order_id,
            dict(row), rec, "allowed", "provider server order approved", now,
        )
        plane.conn.execute("COMMIT")
        return rec
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def enroll_ordered_host(
    plane,
    order_id: str,
    *,
    host_name: str,
    zone: str,
    actor: str = "installer",
    role: str = "admin",
    now=None,
) -> dict:
    """Enroll an approved provider server into the control plane as active capacity."""
    ensure_capacity_order_schema(plane)
    row = plane.conn.execute("SELECT * FROM capacity_orders WHERE id=?", (order_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Capacity order {order_id!r} not found")
    if row["status"] != "approved":
        raise cp.ControlPlaneError(f"Capacity order {order_id!r} must be approved before enrollment")
    spec = _find_sku(row["sku"])

    host = plane.enroll_host(
        name=host_name,
        region=row["region"],
        zone=zone,
        arch=spec["arch"],
        total_vcpu=spec["total_vcpu"],
        total_memory_mib=spec["total_memory_mib"],
        total_disk_gib=spec["total_disk_gib"],
        total_gpus=spec["total_gpus"],
        actor=actor,
        role=role,
        now=now,
    )
    plane.conn.execute(
        "UPDATE capacity_orders SET status='enrolled', host_id=? WHERE id=? AND status='approved'",
        (host["id"], order_id),
    )
    plane.conn.commit()
    return {"order_id": order_id, "status": "enrolled", "host": host}


def plan_empty_host_return(plane, host_id: str) -> dict:
    """Verify a host is drained/empty before authorizing provider cancellation/return."""
    row = plane.conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Host {host_id!r} not found")
    active = plane.conn.execute(
        "SELECT id, kind, name FROM resources WHERE host_id=? AND deleted_at IS NULL",
        (host_id,),
    ).fetchall()
    if active:
        raise cp.ControlPlaneError(
            f"Host {row['name']!r} still hosts {len(active)} active resource(s); drain before returning to provider"
        )
    if row["status"] not in ("maintenance", "retired"):
        raise cp.ControlPlaneError(
            f"Host {row['name']!r} must be in maintenance or retired state before provider return"
        )
    return {
        "host_id": host_id,
        "host_name": row["name"],
        "region": row["region"],
        "safe_to_return": True,
        "active_workloads": 0,
    }
