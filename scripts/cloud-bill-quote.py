#!/usr/bin/env python3
"""Offline cloud-bill-to-fixed-price estimator and FinOps FOCUS 1.0 exporter (TODO §61, ADR 0043).

Runs strictly offline (zero network calls) so prospect cloud bills never leave their machine:
  scripts/cloud-bill-quote.py quote --input bill.csv [--usd-to-eur 0.90]
  scripts/cloud-bill-quote.py export-focus --db cloud.db --org acme --project web [--format csv|json]
"""

import argparse
import csv
import io
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_rate_card  # noqa: E402
import cloud_sizes  # noqa: E402

FOCUS_COLUMNS = [
    "BillingPeriodStart",
    "BillingPeriodEnd",
    "ProviderName",
    "BillingAccountId",
    "SubAccountId",
    "ServiceCategory",
    "ServiceName",
    "ResourceId",
    "SkuId",
    "ConsumedQuantity",
    "ConsumedUnit",
    "BilledCost",
    "BillingCurrency",
]

SERVICE_CATEGORY_MAP = {
    "vm": ("Compute", "Swirl Cloud Virtual Machines"),
    "volume": ("Storage", "Swirl Cloud Block Storage"),
    "postgres": ("Databases", "Swirl Cloud Managed PostgreSQL"),
    "kubernetes": ("Compute", "Swirl Cloud Managed Kubernetes"),
    "bucket": ("Storage", "Swirl Cloud Object Storage"),
    "runner": ("Developer Tools", "Swirl Cloud CI VM Runners"),
    "loadbalancer": ("Networking", "Swirl Cloud Load Balancers"),
    "public_ip": ("Networking", "Swirl Cloud Public IP"),
    "valkey": ("Databases", "Swirl Cloud Managed Valkey"),
    "clickhouse": ("Databases", "Swirl Cloud Managed ClickHouse"),
}


def _match_size(category, *, vcpu=0, mem_gib=0, storage_gib=0, ha=False, catalog=None):
    sizes = (catalog or cloud_sizes.load_catalogue())["catalog"][category]
    mem_mib = int(round(float(mem_gib) * 1024))
    storage_gib = int(round(float(storage_gib)))
    vcpu = int(round(float(vcpu)))
    fits = []
    for entry in sizes:
        if category == "vm":
            if entry["vcpu"] >= max(1, vcpu) and entry["memoryMiB"] >= max(1024, mem_mib) and entry["rootDiskGiB"] >= max(20, storage_gib):
                fits.append(entry)
        elif category == "postgres":
            if (entry["vcpu"] >= max(1, vcpu) and entry["memoryMiB"] >= max(1024, mem_mib)
                    and entry["storageGiB"] >= max(20, storage_gib) and (not ha or entry["ha"])):
                fits.append(entry)
        elif category == "volume":
            if entry["sizeGiB"] >= max(1, storage_gib):
                fits.append(entry)
        elif category == "bucket":
            if entry["quotaGiB"] >= max(1, storage_gib):
                fits.append(entry)
        elif category == "valkey":
            if entry["vcpu"] >= max(1, vcpu) and entry["memoryMiB"] >= max(512, mem_mib) and (not ha or entry["ha"]):
                fits.append(entry)
        elif category == "clickhouse":
            if entry["vcpu"] >= max(1, vcpu) and entry["memoryMiB"] >= max(1024, mem_mib) and entry["storageGiB"] >= max(20, storage_gib):
                fits.append(entry)
        elif category in ("loadbalancer", "public_ip", "kubernetes", "runner"):
            fits.append(entry)
    if not fits:
        return max(sizes, key=lambda e: float(e["monthlyEur"]))
    return min(fits, key=lambda e: float(e["monthlyEur"]))


def _classify_row(row):
    svc = str(row.get("ServiceName") or row.get("service") or "").lower()
    cat = str(row.get("ServiceCategory") or row.get("category") or "").lower()
    if any(k in svc for k in ("rds", "postgres", "cloud sql", "database for postgresql")):
        return "postgres"
    if any(k in svc for k in ("elasticache", "redis", "valkey", "memorystore")):
        return "valkey"
    if "clickhouse" in svc:
        return "clickhouse"
    if any(k in svc for k in ("eks", "gke", "aks", "kapsule", "mks", "kubernetes")):
        return "kubernetes"
    if any(k in svc for k in ("s3", "object storage", "blob", "cloud storage", "cellar")):
        return "bucket"
    if any(k in svc for k in ("ebs", "persistent disk", "block storage", "volume")):
        return "volume"
    if any(k in svc for k in ("elb", "alb", "nlb", "load balancer")):
        return "loadbalancer"
    if any(k in svc for k in ("elastic ip", "floating ip", "public ip", "ipv4")):
        return "public_ip"
    if any(k in svc for k in ("ec2", "compute engine", "virtual machine", "droplet", "instance")) or cat == "compute":
        return "vm"
    return None


def _finite_non_neg(val, name):
    if isinstance(val, bool):
        raise ValueError(f"{name} must be a number, not boolean")
    num = float(val)
    if not math.isfinite(num) or num < 0.0:
        raise ValueError(f"{name} must be a finite non-negative number, got {val!r}")
    return num


def _spreadsheet_safe(value):
    text = str(value if value is not None else "")
    stripped = text.lstrip(" ")
    if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") or stripped[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + text
    return text


def quote_bill_rows(rows, *, usd_to_eur=0.90, catalog_path=cloud_sizes.DEFAULT_CATALOG_PATH,
                    catalog=None, currency=None):
    """Map bill rows to Swirl Cloud fixed-price sizes and flag any unmapped proprietary services."""
    if isinstance(usd_to_eur, bool) or not math.isfinite(float(usd_to_eur)) or float(usd_to_eur) <= 0.0:
        raise ValueError(f"usd_to_eur must be a finite positive number, got {usd_to_eur!r}")
    usd_to_eur = float(usd_to_eur)
    catalog = catalog if catalog is not None else cloud_sizes.load_catalogue(catalog_path)
    out_currency = str(currency or "EUR").upper()
    mapped = []
    unmapped = []
    current_eur = 0.0
    swirl_eur = 0.0
    total_vcpu = 0
    total_mem_mib = 0

    for row in rows:
        raw_cost = _finite_non_neg(row.get("BilledCost") or row.get("monthlyCost") or 0.0, "BilledCost")
        currency = str(row.get("BillingCurrency") or row.get("currency") or "EUR").upper()
        cost_eur = round(raw_cost * (usd_to_eur if currency == "USD" else 1.0), 2)
        current_eur += cost_eur

        kind = _classify_row(row)
        if kind is None:
            unmapped.append({
                "service": row.get("ServiceName") or row.get("service") or "unknown",
                "resource": row.get("ResourceId") or row.get("name") or "",
                "current_monthly_eur": cost_eur,
                "reason": "No direct fixed-price equivalent in config/cloud-sizes.yaml",
            })
            continue

        ha = str(row.get("HA") or row.get("ha") or "").lower() in ("true", "1", "yes")
        size = _match_size(
            kind,
            vcpu=_finite_non_neg(row.get("vCPU") or row.get("vcpu") or 0, "vCPU"),
            mem_gib=_finite_non_neg(row.get("MemoryGiB") or row.get("memoryGiB") or 0, "MemoryGiB"),
            storage_gib=_finite_non_neg(row.get("StorageGiB") or row.get("storageGiB") or 0, "StorageGiB"),
            ha=ha,
            catalog=catalog,
        )
        fp = cloud_sizes.quota_footprint(kind, size)
        total_vcpu += fp["vcpu"]
        total_mem_mib += fp["memory_mib"]
        price = float(size["monthlyEur"])
        swirl_eur += price
        mapped.append({
            "source_service": row.get("ServiceName") or row.get("service") or kind,
            "source_resource": row.get("ResourceId") or row.get("name") or "",
            "current_monthly_eur": cost_eur,
            "swirl_kind": kind,
            "swirl_size": size["name"],
            "swirl_monthly_eur": price,
            "monthly_savings_eur": round(cost_eur - price, 2),
        })

    # Estimate dedicated 16-core / 128 GiB servers needed (with N+1 headroom when >1 server).
    servers_for_cpu = max(1, -(-total_vcpu // 14)) if total_vcpu else 1
    servers_for_mem = max(1, -(-total_mem_mib // (96 * 1024))) if total_mem_mib else 1
    estimated_servers = max(servers_for_cpu, servers_for_mem)

    return {
        "price_date": catalog["priceDate"],
        "currency": out_currency,
        "current_mapped_monthly_eur": round(current_eur - sum(u["current_monthly_eur"] for u in unmapped), 2),
        "current_total_monthly_eur": round(current_eur, 2),
        "swirl_fixed_monthly_eur": round(swirl_eur, 2),
        "estimated_monthly_savings_eur": round((current_eur - sum(u["current_monthly_eur"] for u in unmapped)) - swirl_eur, 2),
        "estimated_servers_16c_128g": estimated_servers,
        "mapped": mapped,
        "unmapped": unmapped,
        "migration_order": ["network", "bucket", "volume", "postgres", "valkey", "clickhouse", "kubernetes", "vm", "loadbalancer"],
    }


def export_focus_records(plane, org_id, project_id, *, as_of=None):
    """Export a project's exact relational metering intervals as FinOps FOCUS 1.0 records."""
    report = plane.metering_report(org_id, project_id, as_of=as_of, role="billing")
    rows = plane.conn.execute(
        "SELECT * FROM metering_intervals WHERE org_id=? AND project_id=? ORDER BY started_at ASC",
        (org_id, project_id),
    ).fetchall()
    by_res = {(r["resource_id"], r["size"]): r for r in rows}
    billing_currency = cloud_rate_card.currency(plane.conn)
    records = []
    for item in report["items"]:
        meta = by_res.get((item["resource_id"], item["size"]))
        svc_cat, svc_name = SERVICE_CATEGORY_MAP.get(item["kind"], ("Other", f"Swirl Cloud {item['kind']}"))
        records.append({
            "BillingPeriodStart": meta["started_at"] if meta else report["as_of"],
            "BillingPeriodEnd": (meta["ended_at"] or report["as_of"]) if meta else report["as_of"],
            "ProviderName": "Swirl Cloud",
            "BillingAccountId": org_id,
            "SubAccountId": project_id,
            "ServiceCategory": svc_cat,
            "ServiceName": svc_name,
            "ResourceId": item["resource_id"],
            "SkuId": item["size"],
            "ConsumedQuantity": item["hours"],
            "ConsumedUnit": "Hours",
            "BilledCost": item["accrued_eur"],
            "BillingCurrency": billing_currency,
        })
    return records


def format_focus_csv(records):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=FOCUS_COLUMNS)
    writer.writeheader()
    for row in records:
        writer.writerow({k: _spreadsheet_safe(row.get(k, "")) for k in FOCUS_COLUMNS})
    return buf.getvalue()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    q = sub.add_parser("quote", help="Map an offline FOCUS CSV or JSON cloud bill to fixed EUR Swirl Cloud sizes")
    q.add_argument("--input", required=True, help="CSV or JSON cloud bill file")
    q.add_argument("--usd-to-eur", type=float, default=0.90)

    ef = sub.add_parser("export-focus", help="Export project metering intervals in FinOps FOCUS 1.0 format")
    ef.add_argument("--db", required=True)
    ef.add_argument("--org", required=True)
    ef.add_argument("--project", required=True)
    ef.add_argument("--format", choices=("csv", "json"), default="csv")

    args = parser.parse_args(argv)
    if args.command == "quote":
        path = Path(args.input)
        try:
            if path.is_symlink():
                raise ValueError(f"Refusing symlinked bill input file: {path}")
            if path.suffix.lower() == ".json":
                rows = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(rows, list):
                    raise ValueError(f"JSON bill input {path} must be a list of rows")
            else:
                with path.open(encoding="utf-8", newline="") as handle:
                    rows = list(csv.DictReader(handle))
            print(json.dumps(quote_bill_rows(rows, usd_to_eur=args.usd_to_eur), indent=2, sort_keys=True))
        except (OSError, ValueError, json.JSONDecodeError, csv.Error) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        return 0

    plane = cp.CloudControlPlane(args.db)
    try:
        records = export_focus_records(plane, args.org, args.project)
        if args.format == "json":
            print(json.dumps(records, indent=2, sort_keys=True))
        else:
            print(format_focus_csv(records), end="")
        return 0
    finally:
        plane.close()


if __name__ == "__main__":
    sys.exit(main())
