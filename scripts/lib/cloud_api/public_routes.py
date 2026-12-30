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


def _resolve_vm_images_path(plane) -> Path:
    sibling = Path(plane.catalog_path).with_name("vm-images.json")
    return sibling if sibling.is_file() else cloud_images.DEFAULT_VM_IMAGES_PATH


def _filter_help_docs(docs: dict, query_str: str) -> dict:
    query = parse_qs(query_str)
    term = (query.get("q", [""])[0] or "").strip().lower()
    sec_filter = (query.get("section", [""])[0] or "").strip()
    arts = []
    for a in docs.get("articles") or []:
        if sec_filter and a.get("section") != sec_filter:
            continue
        if term and term not in f"{a.get('title', '')} {a.get('description', '')} {a.get('body', '')}".lower():
            continue
        arts.append({k: a[k] for k in ("id", "section", "slug", "title", "description", "order", "updated") if k in a})
    return {"sections": docs.get("sections") or [], "articles": arts, "total": len(arts)}


def _filter_module_catalog(cat: dict, query_str: str) -> dict:
    q = parse_qs(query_str)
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
    return {"modules": mods, "count": len(mods), "summary": cat.get("summary") or {}}


def _format_compliance_controls(raw: dict) -> dict:
    frameworks = raw.get("frameworks") or {}
    controls = []
    fw_counts = dict.fromkeys(frameworks, 0)
    for c in raw.get("controls") or []:
        c_fws = c.get("frameworks") or {}
        for fk in c_fws:
            if fk in fw_counts:
                fw_counts[fk] += 1
        checks = [
            {"id": chk.get("id"), "description": chk.get("description", ""), "proves": chk.get("proves", "control")}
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
    return {"frameworks": frameworks, "framework_counts": fw_counts, "controls": controls}


_BUNDLE_CATALOG_ROUTES = {
    "/v1/catalog/addons": ("addon-catalogue.json", "config/addon-catalogue.yaml"),
    "/v1/catalog/ai-models": ("ai-models.json", "config/ai-models.yaml"),
    "/v1/catalog/runtimes": ("runtime-support.json", "config/runtime-support.yaml"),
}


def _handle_public_images_manifests(plane, handler, parsed) -> bool:
    q = parse_qs(parsed.query)
    try:
        return bool(handler._send(200, cloud_images.render_golden_image_manifests(
            _resolve_vm_images_path(plane),
            arch=(q.get("arch", ["x86_64"])[0] or "x86_64").strip(),
            namespace=(q.get("namespace", ["swirl-vm-images"])[0] or "swirl-vm-images").strip(),
            storage_class=(q.get("storageClass", ["longhorn"])[0] or "longhorn").strip(),
            registry_prefix=(q.get("registryPrefix", ["registry.example.com/swirl-vm-images"])[0] or "registry.example.com/swirl-vm-images").strip(),
        )))
    except cloud_images.VmImageError as exc:
        return bool(handler._send(400, {"error": str(exc)}))


def _handle_public_doc_article(ctx: RouteContext, handler, parts: list[str]) -> bool:
    target_id = f"{parts[2]}/{parts[3]}"
    match = next((a for a in (ctx.load_help_docs().get("articles") or []) if a.get("id") == target_id), None)
    if not match:
        return bool(handler._send(404, {"error": f"Help article {target_id!r} not found"}))
    return bool(handler._send(200, {"article": match}))


def _handle_public_price_promise(ctx: RouteContext, plane, handler) -> bool:
    hist = ctx.price_history_path
    if hist is None:
        sibling = Path(plane.catalog_path).with_name("price-history.json")
        hist = sibling if sibling.is_file() else cloud_billing.DEFAULT_PRICE_HISTORY_PATH
    return bool(handler._send(200, cloud_billing.load_and_validate_price_history(
        history_path=hist, catalog_path=plane.catalog_path,
    )))


def dispatch_public_routes(ctx: RouteContext, handler, method: str, parsed, parts: list[str]) -> bool:
    """Dispatch unauthenticated read-only /v1/* catalog, docs, metrics, and metadata endpoints."""
    if method != "GET" or not parts or parts[0] != "v1":
        return False

    plane = ctx.plane
    path = parsed.path

    if path in _BUNDLE_CATALOG_ROUTES:
        json_name, yaml_rel = _BUNDLE_CATALOG_ROUTES[path]
        return bool(handler._send(200, ctx.load_bundle_json(json_name, yaml_rel)))
    if path == "/v1/metrics":
        return bool(handler._send_text(200, plane.prometheus_metrics()))
    if path == "/v1/openapi.json":
        return bool(handler._send(200, openapi_spec()))
    if path == "/v1/sizes":
        category = parse_qs(parsed.query).get("category", [None])[0]
        return bool(handler._send(200, {
            "sizes": cloud_rate_card.effective_sizes(plane.conn, plane.catalog_path, category),
            "currency": cloud_rate_card.currency(plane.conn),
        }))
    if path == "/v1/images":
        return bool(handler._send(200, {"images": cloud_images.load_and_validate_images(_resolve_vm_images_path(plane))}))
    if path == "/v1/images/manifests":
        return _handle_public_images_manifests(plane, handler, parsed)
    if path == "/v1/regions":
        return bool(handler._send(200, {"regions": cloud_regions.EU_REGIONS}))
    if path == "/v1/docs":
        return bool(handler._send(200, _filter_help_docs(ctx.load_help_docs(), parsed.query)))
    if len(parts) == 4 and parts[1] == "docs":
        return _handle_public_doc_article(ctx, handler, parts)
    if path == "/v1/catalog/marketplace-apps":
        return bool(handler._send(200, {"apps": SOVEREIGN_MARKETPLACE_APPS, "count": len(SOVEREIGN_MARKETPLACE_APPS)}))
    if path == "/v1/catalog/modules":
        return bool(handler._send(200, _filter_module_catalog(ctx.load_module_catalog(), parsed.query)))
    if path == "/v1/compliance/controls":
        raw = ctx.load_bundle_json("compliance-controls.json", "k8s/files/compliance-controls.yaml")
        return bool(handler._send(200, _format_compliance_controls(raw)))
    if path == "/v1/price-promise":
        return _handle_public_price_promise(ctx, plane, handler)
    return False
