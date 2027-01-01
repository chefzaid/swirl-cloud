#!/usr/bin/env python3
"""Declarative SwirlCatalogPackage extensibility registry (Cozystack package parity, Phase 2).

Allows platform operators and partners to register, validate, list, install, and
uninstall declarative cloud packages (Helm charts, OCI bundles, or Kubernetes
manifests) with mandatory supply-chain and security-policy enforcement:
  - Every container image pinned by 64-hex @sha256 digest
  - Explicit SPDX licence & PSS tier (restricted or baseline)
  - Project-scoped installs persisted in SQLite/PostgreSQL with full audit trail
"""

from __future__ import annotations

import json
import re
import uuid

import cloud_control_plane as cp
import cloud_validation as cv

PACKAGE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS catalog_packages (
    slug TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    category TEXT NOT NULL,
    version TEXT NOT NULL,
    spdx_licence TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    pss_tier TEXT NOT NULL DEFAULT 'restricted',
    images_json TEXT NOT NULL DEFAULT '[]',
    default_values_json TEXT NOT NULL DEFAULT '{}',
    registered_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS package_installs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    package_slug TEXT NOT NULL REFERENCES catalog_packages(slug),
    release_name TEXT NOT NULL,
    values_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    installed_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    UNIQUE(org_id, project_id, release_name)
);
"""

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]\Z")
DIGEST_RE = cv.DIGEST_IMAGE_RE
ALLOWED_SOURCE_TYPES = frozenset({"helm", "oci", "manifest"})
ALLOWED_PSS_TIERS = frozenset({"restricted", "baseline"})


class CatalogPackageError(ValueError):
    """Raised when a declarative SwirlCatalogPackage fails validation."""


def ensure_schema(conn) -> None:
    conn.executescript(PACKAGE_SCHEMA_SQL)


def _validate_package_spec(spec: dict) -> tuple:
    slug = str(spec.get("slug") or "").strip().lower()
    if not SLUG_RE.fullmatch(slug):
        raise CatalogPackageError(f"Invalid package slug {slug!r}; must match ^[a-z0-9][a-z0-9-]{{1,48}}[a-z0-9]$")
    display_name = str(spec.get("displayName") or spec.get("display_name") or slug).strip()
    category = str(spec.get("category") or "extension").strip().lower()
    version = str(spec.get("version") or "").strip()
    if not version:
        raise CatalogPackageError("Package version is required")
    licence = str(spec.get("spdxLicence") or spec.get("spdx_licence") or "").strip()
    if not licence:
        raise CatalogPackageError("Package spdxLicence is required for supply-chain governance")
    source_type = str(spec.get("sourceType") or spec.get("source_type") or "helm").strip().lower()
    if source_type not in ALLOWED_SOURCE_TYPES:
        raise CatalogPackageError(f"Unsupported sourceType {source_type!r}; choose from {sorted(ALLOWED_SOURCE_TYPES)}")
    source_ref = str(spec.get("sourceRef") or spec.get("source_ref") or "").strip()
    if not source_ref:
        raise CatalogPackageError("Package sourceRef is required")
    pss_tier = str(spec.get("pssTier") or spec.get("pss_tier") or "restricted").strip().lower()
    if pss_tier not in ALLOWED_PSS_TIERS:
        raise CatalogPackageError(f"Package pssTier must be restricted or baseline, got {pss_tier!r}")
    return slug, display_name, category, version, licence, source_type, source_ref, pss_tier


def _validate_package_images_and_values(spec: dict) -> tuple[list[str], dict]:
    images = list(spec.get("images") or [])
    if not images:
        raise CatalogPackageError("Package must declare at least one @sha256 digest-pinned container image")
    for img in images:
        if not isinstance(img, str) or not DIGEST_RE.fullmatch(img.strip()):
            raise CatalogPackageError(f"Unpinned image in SwirlCatalogPackage: {img!r} (must use @sha256:<64 hex>)")
    default_values = spec.get("defaultValues") or spec.get("default_values") or {}
    if not isinstance(default_values, dict):
        raise CatalogPackageError("defaultValues must be a JSON object")
    return images, default_values


def register_package(conn, spec: dict, *, actor: str = "system", now=None) -> dict:
    """Validate and upsert a declarative SwirlCatalogPackage."""
    ensure_schema(conn)
    slug, display_name, category, version, licence, source_type, source_ref, pss_tier = _validate_package_spec(spec)
    images, default_values = _validate_package_images_and_values(spec)

    ts = cp.iso(now)
    existing = conn.execute("SELECT created_at FROM catalog_packages WHERE slug=?", (slug,)).fetchone()
    created_at = existing["created_at"] if existing else ts
    conn.execute(
        """INSERT INTO catalog_packages
           (slug, display_name, category, version, spdx_licence, source_type, source_ref,
            pss_tier, images_json, default_values_json, registered_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(slug) DO UPDATE SET
             display_name=excluded.display_name, category=excluded.category,
             version=excluded.version, spdx_licence=excluded.spdx_licence,
             source_type=excluded.source_type, source_ref=excluded.source_ref,
             pss_tier=excluded.pss_tier, images_json=excluded.images_json,
             default_values_json=excluded.default_values_json,
             registered_by=excluded.registered_by, updated_at=excluded.updated_at""",
        (slug, display_name, category, version, licence, source_type, source_ref,
         pss_tier, json.dumps(images), json.dumps(default_values, sort_keys=True),
         actor, created_at, ts),
    )
    return get_package(conn, slug)


def _row_to_pkg(row) -> dict:
    return {
        "slug": row["slug"],
        "displayName": row["display_name"],
        "category": row["category"],
        "version": row["version"],
        "spdxLicence": row["spdx_licence"],
        "sourceType": row["source_type"],
        "sourceRef": row["source_ref"],
        "pssTier": row["pss_tier"],
        "images": json.loads(row["images_json"]),
        "defaultValues": json.loads(row["default_values_json"]),
        "registeredBy": row["registered_by"],
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
    }


def get_package(conn, slug: str) -> dict | None:
    ensure_schema(conn)
    row = conn.execute("SELECT * FROM catalog_packages WHERE slug=?", (slug,)).fetchone()
    return _row_to_pkg(row) if row else None


def list_packages(conn) -> list[dict]:
    ensure_schema(conn)
    rows = conn.execute("SELECT * FROM catalog_packages ORDER BY slug ASC").fetchall()
    return [_row_to_pkg(r) for r in rows]


def install_package(
    conn,
    *,
    org_id: str,
    project_id: str,
    slug: str,
    release_name: str | None = None,
    values: dict | None = None,
    actor: str = "system",
    now=None,
) -> dict:
    ensure_schema(conn)
    pkg = get_package(conn, slug)
    if pkg is None:
        raise CatalogPackageError(f"Package {slug!r} is not registered")
    rel = str(release_name or slug).strip().lower()
    if not SLUG_RE.fullmatch(rel):
        raise CatalogPackageError(f"Invalid release_name {rel!r}")
    merged = {**pkg["defaultValues"], **(values or {})}
    iid = f"pkg_{uuid.uuid4().hex[:12]}"
    ts = cp.iso(now)
    conn.execute(
        """INSERT INTO package_installs
           (id, org_id, project_id, package_slug, release_name, values_json, status, installed_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'installed', ?, ?, ?)
           ON CONFLICT(org_id, project_id, release_name) DO UPDATE SET
             package_slug=excluded.package_slug, values_json=excluded.values_json,
             status='installed', deleted_at=NULL, updated_at=excluded.updated_at""",
        (iid, org_id, project_id, slug, rel, json.dumps(merged, sort_keys=True), actor, ts, ts),
    )
    row = conn.execute(
        "SELECT * FROM package_installs WHERE org_id=? AND project_id=? AND release_name=?",
        (org_id, project_id, rel),
    ).fetchone()
    return {
        "id": row["id"],
        "org_id": row["org_id"],
        "project_id": row["project_id"],
        "package_slug": row["package_slug"],
        "release_name": row["release_name"],
        "values": json.loads(row["values_json"]),
        "status": row["status"],
        "installed_by": row["installed_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_installs(conn, org_id: str, project_id: str) -> list[dict]:
    ensure_schema(conn)
    rows = conn.execute(
        "SELECT * FROM package_installs WHERE org_id=? AND project_id=? AND deleted_at IS NULL ORDER BY created_at ASC",
        (org_id, project_id),
    ).fetchall()
    return [
        {
            "id": r["id"],
            "org_id": r["org_id"],
            "project_id": r["project_id"],
            "package_slug": r["package_slug"],
            "release_name": r["release_name"],
            "values": json.loads(r["values_json"]),
            "status": r["status"],
            "installed_by": r["installed_by"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def uninstall_package(conn, *, org_id: str, project_id: str, release_name: str, now=None) -> dict:
    ensure_schema(conn)
    ts = cp.iso(now)
    cur = conn.execute(
        "UPDATE package_installs SET status='uninstalled', deleted_at=?, updated_at=? WHERE org_id=? AND project_id=? AND release_name=? AND deleted_at IS NULL",
        (ts, ts, org_id, project_id, release_name),
    )
    if cur.rowcount == 0:
        raise CatalogPackageError(f"Package release {release_name!r} not installed in {org_id}/{project_id}")
    return {"org_id": org_id, "project_id": project_id, "release_name": release_name, "status": "uninstalled"}
