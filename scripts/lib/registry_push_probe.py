#!/usr/bin/env python3
"""Synthetic OCI registry push/pull/delete probe & per-service SLA targets (TODO §38).

Exercises the full OCI Distribution v2 lifecycle (HEAD/POST blob upload -> PUT
tiny config+manifest -> GET pull & SHA-256 verification -> DELETE manifest)
using a strictly scoped non-admin synthetic probe credential, and emits
Prometheus gauge metrics (`swirl_registry_push_pull_probe_success`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

# Managed-service per-service monthly availability targets (%, aligned with docs/support-policy.md).
SERVICE_SLA_TARGETS: dict[str, dict[str, Any]] = {
    "edge-ingress": {"availabilityPct": 99.9, "errorBudgetMinutes30d": 43.2, "owner": "platform"},
    "keycloak-sso": {"availabilityPct": 99.9, "errorBudgetMinutes30d": 43.2, "owner": "platform"},
    "cloud-control-plane": {"availabilityPct": 99.9, "errorBudgetMinutes30d": 43.2, "owner": "platform"},
    "container-registry": {"availabilityPct": 99.5, "errorBudgetMinutes30d": 216.0, "owner": "platform"},
    "gitlab-git-ci": {"availabilityPct": 99.5, "errorBudgetMinutes30d": 216.0, "owner": "platform"},
    "managed-postgresql-ha": {"availabilityPct": 99.95, "errorBudgetMinutes30d": 21.6, "owner": "platform"},
}

OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_MEDIA_TYPE = "application/vnd.oci.empty.v1+json"


@dataclass(frozen=True)
class RegistryProbeConfig:
    registry_url: str
    repository: str
    username: str
    scopes: tuple[str, ...] = ("read_registry", "write_registry")
    tag_prefix: str = "probe"

    def validate(self) -> None:
        parsed = urlparse(self.registry_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("registry_url must use HTTPS with a host and no embedded credentials")
        clean_repo = self.repository.strip("/")
        if (
            "/" not in clean_repo
            or ".." in clean_repo
            or "//" in clean_repo
            or not re.fullmatch(r"[a-z0-9][a-z0-9._/-]{0,254}", clean_repo)
        ):
            raise ValueError(f"Invalid probe repository path: {self.repository!r}")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", self.tag_prefix):
            raise ValueError(f"Invalid probe tag_prefix: {self.tag_prefix!r}")
        if not self.username or self.username.lower() in {"root", "admin", "administrator"}:
            raise ValueError(
                "Registry push/pull probe must use a dedicated non-admin push-scoped credential"
            )
        if not set(self.scopes).issubset({"read_registry", "write_registry"}):
            raise ValueError(f"Probe credential holds overly broad scopes: {self.scopes}")
        if "write_registry" not in self.scopes or "read_registry" not in self.scopes:
            raise ValueError("Probe credential requires both read_registry and write_registry scopes")


def build_synthetic_oci_artifact(stamp: str) -> dict[str, Any]:
    """Construct a tiny deterministic OCI config + manifest pair (no external image needed)."""
    config_bytes = json.dumps({"probe": "swirl-cloud-registry", "stamp": stamp}, sort_keys=True).encode()
    config_digest = f"sha256:{hashlib.sha256(config_bytes).hexdigest()}"
    manifest_obj = {
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": OCI_CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": len(config_bytes),
        },
        "layers": [],
    }
    manifest_bytes = json.dumps(manifest_obj, sort_keys=True).encode()
    manifest_digest = f"sha256:{hashlib.sha256(manifest_bytes).hexdigest()}"
    return {
        "configBytes": config_bytes,
        "configDigest": config_digest,
        "manifestBytes": manifest_bytes,
        "manifestDigest": manifest_digest,
    }


def _resolve_upload_location(cfg: RegistryProbeConfig, hdrs: dict[str, str], repo: str, probe_stamp: str) -> str:
    upload_loc = hdrs.get("Location") or hdrs.get("location") or f"/v2/{repo}/blobs/uploads/{probe_stamp}"
    if upload_loc.startswith(("http://", "https://")):
        loc_parsed = urlparse(upload_loc)
        reg_parsed = urlparse(cfg.registry_url)
        if loc_parsed.scheme != "https" or loc_parsed.netloc != reg_parsed.netloc:
            raise RuntimeError("Blob upload Location header points to an unexpected origin")
        return loc_parsed.path + (f"?{loc_parsed.query}" if loc_parsed.query else "")
    if not upload_loc.startswith("/"):
        raise RuntimeError("Blob upload Location header must be a same-origin path")
    return upload_loc


def _delete_probe_manifest(
    http_call: Callable[[str, str, bytes | None, dict[str, str]], tuple[int, dict[str, str], bytes]],
    repo: str,
    artifact: dict[str, Any],
    fixed_tag: str | None,
    steps: list[dict[str, Any]],
) -> None:
    st, _, _ = http_call("DELETE", f"/v2/{repo}/manifests/{artifact['manifestDigest']}", None, {})
    steps.append({"step": "delete-manifest", "status": st})
    if st not in (200, 202, 204):
        if fixed_tag is not None and st in (401, 405):
            steps[-1]["note"] = "overwrite-in-place (least-privilege write_registry scope)"
        else:
            raise RuntimeError(f"delete-manifest returned HTTP {st}")


def _execute_oci_probe_steps(
    cfg: RegistryProbeConfig,
    http_call: Callable[[str, str, bytes | None, dict[str, str]], tuple[int, dict[str, str], bytes]],
    repo: str,
    tag: str,
    probe_stamp: str,
    artifact: dict[str, Any],
    fixed_tag: str | None,
    steps: list[dict[str, Any]],
) -> None:
    st, hdrs, _ = http_call("POST", f"/v2/{repo}/blobs/uploads/", None, {})
    steps.append({"step": "start-blob-upload", "status": st})
    if st not in (201, 202):
        raise RuntimeError(f"start-blob-upload returned HTTP {st}")
    upload_loc = _resolve_upload_location(cfg, hdrs, repo, probe_stamp)
    sep = "&" if "?" in upload_loc else "?"

    st, _, _ = http_call(
        "PUT", f"{upload_loc}{sep}digest={artifact['configDigest']}",
        artifact["configBytes"], {"Content-Type": "application/octet-stream"},
    )
    steps.append({"step": "put-config-blob", "status": st})
    if st not in (200, 201):
        raise RuntimeError(f"put-config-blob returned HTTP {st}")

    st, _, _ = http_call(
        "PUT", f"/v2/{repo}/manifests/{tag}",
        artifact["manifestBytes"], {"Content-Type": OCI_MANIFEST_MEDIA_TYPE},
    )
    steps.append({"step": "put-manifest", "status": st})
    if st not in (200, 201):
        raise RuntimeError(f"put-manifest returned HTTP {st}")

    st, _, body = http_call("GET", f"/v2/{repo}/manifests/{tag}", None, {"Accept": OCI_MANIFEST_MEDIA_TYPE})
    steps.append({"step": "get-manifest", "status": st})
    if st != 200:
        raise RuntimeError(f"get-manifest returned HTTP {st}")
    pulled_digest = f"sha256:{hashlib.sha256(body).hexdigest()}"
    if not hmac.compare_digest(pulled_digest, artifact["manifestDigest"]):
        raise RuntimeError(f"digest mismatch: expected {artifact['manifestDigest']}, got {pulled_digest}")

    _delete_probe_manifest(http_call, repo, artifact, fixed_tag, steps)


def run_synthetic_probe(
    cfg: RegistryProbeConfig,
    *,
    http_call: Callable[[str, str, bytes | None, dict[str, str]], tuple[int, dict[str, str], bytes]],
    stamp: str | None = None,
    fixed_tag: str | None = None,
) -> dict[str, Any]:
    """Execute push -> pull -> digest verify -> delete against an OCI v2 endpoint.

    `http_call(method, path, body, headers) -> (status, response_headers, response_bytes)`
    is injectable for deterministic offline tests and live HTTPS transport.

    When `fixed_tag` is set (for least-privilege GitLab `read_registry`+`write_registry`
    tokens that intentionally exclude `api`/`admin_container_image`), each run writes a
    fresh unique config digest to that single tag, verifies exact SHA-256 read-back, and
    treats HTTP 401/405 on DELETE as overwrite-in-place (zero tag accumulation).
    """
    cfg.validate()
    t0 = time.monotonic()
    probe_stamp = stamp or str(int(time.time()))
    if fixed_tag is not None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", fixed_tag):
            raise ValueError(f"Invalid fixed_tag: {fixed_tag!r}")
        tag = fixed_tag
    else:
        tag = f"{cfg.tag_prefix}-{probe_stamp}"
    artifact = build_synthetic_oci_artifact(probe_stamp)
    repo = cfg.repository.strip("/")
    steps: list[dict[str, Any]] = []

    try:
        _execute_oci_probe_steps(cfg, http_call, repo, tag, probe_stamp, artifact, fixed_tag, steps)
        ok, error = True, None
    except Exception as exc:  # noqa: BLE001
        ok, error = False, str(exc)

    return {
        "ok": ok,
        "repository": repo,
        "tag": tag,
        "manifestDigest": artifact["manifestDigest"],
        "durationSeconds": round(max(0.0, time.monotonic() - t0), 6),
        "steps": steps,
        "error": error,
    }


def render_prometheus_metrics(result: dict[str, Any]) -> str:
    repo = str(result["repository"]).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    val = 1 if result["ok"] else 0
    return (
        "# HELP swirl_registry_push_pull_probe_success 1 if synthetic OCI push/pull/delete succeeded.\n"
        "# TYPE swirl_registry_push_pull_probe_success gauge\n"
        f'swirl_registry_push_pull_probe_success{{repository="{repo}"}} {val}\n'
        "# HELP swirl_registry_push_pull_probe_duration_seconds Elapsed time of the synthetic probe.\n"
        "# TYPE swirl_registry_push_pull_probe_duration_seconds gauge\n"
        f'swirl_registry_push_pull_probe_duration_seconds{{repository="{repo}"}} {result["durationSeconds"]}\n'
    )
