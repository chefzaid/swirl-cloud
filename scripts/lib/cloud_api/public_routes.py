#!/usr/bin/env python3
"""Public read-only catalog, docs, OpenAPI, metrics, compliance controls, and price-promise routes."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs

import cloud_billing
import cloud_images
import cloud_rate_card
import cloud_regions
from cloud_api.common import RouteContext, SOVEREIGN_MARKETPLACE_APPS
from cloud_api.openapi import openapi_spec


def dispatch_public_routes(ctx: RouteContext, handler, method: str, parsed, parts: list[str]) -> bool:
    """Dispatch unauthenticated read-only /v1/* catalog, docs, metrics, and metadata endpoints."""
    if method != "GET" or not parts or parts[0] != "v1":
        return False

    plane = ctx.plane
    path = parsed.path

    if path == "/v1/metrics":
        return bool(handler._send_text(200, plane.prometheus_metrics()))
    if path == "/v1/openapi.json":
        return bool(handler._send(200, openapi_spec()))
    if path == "/v1/sizes":
        query = parse_qs(parsed.query)
        category = query.get("category", [None])[0]
        return bool(handler._send(200, {
            "sizes": cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path, category),
            "currency": cloud_rate_card.currency(plane.conn),
        }))
    if path == "/v1/images":
        sibling = Path(plane.catalog_path).with_name("vm-images.json")
        img_path = sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH
        return bool(handler._send(200, {"images": cloud_images.load_and_validate_images(img_path)}))
    if path == "/v1/images/manifests":
        sibling = Path(plane.catalog_path).with_name("vm-images.json")
        img_path = sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH
        q = parse_qs(parsed.query)
        try:
            return bool(handler._send(200, cloud_images.render_golden_image_manifests(
                img_path,
                arch=(q.get("arch", ["x86_64"])[0] or "x86_64").strip(),
                namespace=(q.get("namespace", ["swirl-vm-images"])[0] or "swirl-vm-images").strip(),
                storage_class=(q.get("storageClass", ["longhorn"])[0] or "longhorn").strip(),
                registry_prefix=(q.get("registryPrefix", ["registry.example.com/swirl-vm-images"])[0] or "registry.example.com/swirl-vm-images").strip(),
            )))
        except cloud_images.VmImageError as exc:
            return bool(handler._send(400, {"error": str(exc)}))
    if path == "/v1/regions":
        return bool(handler._send(200, {"regions": cloud_regions.EU_REGIONS}))
    if path == "/v1/docs":
        docs = ctx.load_help_docs()
        query = parse_qs(parsed.query)
        term = (query.get("q", [""])[0] or "").strip().lower()
        sec_filter = (query.get("section", [""])[0] or "").strip()
        arts = []
        for a in docs.get("articles") or []:
            if sec_filter and a.get("section") != sec_filter:
                continue
            if term and term not in f"{a.get('title', '')} {a.get('description', '')} {a.get('body', '')}".lower():
                continue
            arts.append({k: a[k] for k in ("id", "section", "slug", "title", "description", "order", "updated") if k in a})
        return bool(handler._send(200, {"sections": docs.get("sections") or [], "articles": arts, "total": len(arts)}))
    if len(parts) == 4 and parts[1] == "docs":
        docs = ctx.load_help_docs()
        target_id = f"{parts[2]}/{parts[3]}"
        match = next((a for a in (docs.get("articles") or []) if a.get("id") == target_id), None)
        if not match:
            return bool(handler._send(404, {"error": f"Help article {target_id!r} not found"}))
        return bool(handler._send(200, {"article": match}))
    if path == "/v1/catalog/addons":
        return bool(handler._send(200, ctx.load_bundle_json("addon-catalogue.json", "config/addon-catalogue.yaml")))
    if path == "/v1/catalog/marketplace-apps":
        return bool(handler._send(200, {"apps": SOVEREIGN_MARKETPLACE_APPS, "count": len(SOVEREIGN_MARKETPLACE_APPS)}))
    if path == "/v1/catalog/modules":
        cat = ctx.load_module_catalog()
        q = parse_qs(parsed.query)
        category = (q.get("category", [""])[0] or "").strip().lower()
        term = (q.get("q", [""])[0] or "").strip().lower()
        mods = cat.get("modules") or []
        if category:
            mods = [m for m in mods if str(m.get("category", "")).lower() == category]
        if term:
            mods = [
                m for m in mods
                if term in f"{m.get('slug', '')} {m.get('name', '')} {m.get('category', '')} {m.get('spdxLicence', '')}".lower()
            ]
        return bool(handler._send(200, {"modules": mods, "count": len(mods), "summary": cat.get("summary") or {}}))
    if path == "/v1/catalog/ai-models":
        return bool(handler._send(200, ctx.load_bundle_json("ai-models.json", "config/ai-models.yaml")))
    if path == "/v1/catalog/runtimes":
        return bool(handler._send(200, ctx.load_bundle_json("runtime-support.json", "config/runtime-support.yaml")))
    if path == "/v1/compliance/controls":
        raw = ctx.load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
        frameworks = raw.get("frameworks") or {}
        controls = []
        fw_counts = dict.fromkeys(frameworks, 0)
        for c in raw.get("controls") or []:
            c_fws = c.get("frameworks") or {}
            for fk in c_fws:
                if fk in fw_counts:
                    fw_counts[fk] += 1
            checks = [
                {
                    "id": chk.get("id"),
                    "description": chk.get("description", ""),
                    "proves": chk.get("proves", "control"),
                }
                for chk in (c.get("checks") or [])
            ]
            controls.append({
                "id": c.get("id"),
                "title": c.get("title", ""),
                "objective": c.get("objective", ""),
                "frameworks": c_fws,
                "checks": checks,
                "manual_evidence": c.get("manual_evidence") or [],
                "duties": c.get("duties") or [],
            })
        return bool(handler._send(200, {"frameworks": frameworks, "framework_counts": fw_counts, "controls": controls}))
    if path == "/v1/price-promise":
        hist = ctx.price_history_path
        if hist is None:
            sibling = Path(plane.catalog_path).with_name("price-history.json")
            hist = sibling if sibling.is_file() else cloud_billing.DEFAULT_PRICE_HISTORY_PATH
        return bool(handler._send(200, cloud_billing.load_and_validate_price_history(
            history_path=hist, catalog_path=plane.catalog_path,
        )))
    return False
