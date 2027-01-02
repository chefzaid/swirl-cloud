#!/usr/bin/env python3
"""Air-gapped whole-lifecycle transfer bundle builder, Ed25519 verifier,
and zero-internet manifest gate for SOVEREIGNTY_MODE=airgap (TODO §59).
"""

from __future__ import annotations

import hmac
import json
import pathlib
import re
import subprocess

import cloud_validation as cv

REQUIRED_FEED_TYPES = frozenset({
    "platform-release",
    "oci-images",
    "trivy-db",
    "clamav-cvd",
    "ai-model-catalogue",
    "os-packages",
    "breached-passwords",
})

PUBLIC_REGISTRY_PREFIXES = (
    "docker.io/",
    "index.docker.io/",
    "ghcr.io/",
    "quay.io/",
    "registry.k8s.io/",
    "gcr.io/",
    "mirror.gcr.io/",
    "public.ecr.aws/",
    "docker.elastic.co/",
    "cr.fluentbit.io/",
)

FORBIDDEN_AIRGAP_DOMAINS_RE = re.compile(
    r"(cloudflare\.com|tailscale\.com|github\.com|raw\.githubusercontent\.com|"
    r"acme-v02\.api\.letsencrypt\.org|cdn\.jsdelivr\.net|unpkg\.com|fonts\.googleapis\.com)",
    flags=re.IGNORECASE,
)


_SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}\Z")
_DIGEST_IMAGE_RE = cv.DIGEST_IMAGE_RE


class AirgapError(ValueError):
    """Raised when an air-gapped bundle or manifest violates offline sovereignty rules."""


_sha256_file = cv.sha256_file


def _sign_airgap_manifest(sign_key: str | pathlib.Path, namespace: str, manifest_path: pathlib.Path) -> pathlib.Path:
    if str(sign_key).startswith("-") or str(manifest_path).startswith("-") or not _SAFE_ARG_RE.fullmatch(str(namespace or "")):
        raise AirgapError("Invalid sign_key path or ssh-keygen signing namespace")
    try:
        res = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(sign_key), "-n", namespace, str(manifest_path)],
            capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise AirgapError("Signing air-gap manifest timed out after 30s") from None
    if res.returncode != 0:
        raise AirgapError(f"Failed to sign air-gap manifest: {res.stderr.strip()}")
    return manifest_path.with_suffix(".json.sig")


def _record_airgap_feeds(feeds: dict[str, str | pathlib.Path]) -> dict[str, dict]:
    recorded_feeds: dict[str, dict] = {}
    for feed_name in sorted(feeds):
        fpath = pathlib.Path(feeds[feed_name])
        if fpath.is_symlink() or not fpath.is_file():
            raise AirgapError(f"Feed {feed_name!r} artifact not found or symlinked: {fpath}")
        recorded_feeds[feed_name] = {
            "filename": fpath.name,
            "sizeBytes": fpath.stat().st_size,
            "sha256": _sha256_file(fpath),
        }
    return recorded_feeds


def build_airgap_transfer_bundle(
    *,
    release_version: str,
    bundle_dir: str | pathlib.Path,
    feeds: dict[str, str | pathlib.Path],
    local_registry: str,
    local_ntp_server: str,
    sign_key: str | pathlib.Path | None = None,
    namespace: str = "swirl-cloud-airgap",
) -> dict:
    """Create a SHA-256 + optional Ed25519-signed air-gapped transfer manifest covering all 7 lifecycle feeds."""
    missing = sorted(REQUIRED_FEED_TYPES - set(feeds))
    if missing:
        raise AirgapError(f"Air-gap transfer bundle missing required feeds: {', '.join(missing)}")
    if not local_registry or local_registry.startswith(PUBLIC_REGISTRY_PREFIXES):
        raise AirgapError(f"local_registry must be an internal mirror, got {local_registry!r}")
    if not local_ntp_server or "." not in local_ntp_server:
        raise AirgapError("local_ntp_server must specify a local/internal time source")

    bdir = pathlib.Path(bundle_dir)
    if bdir.is_symlink():
        raise AirgapError(f"Refusing to write air-gap bundle through symlinked directory: {bdir}")
    bdir.mkdir(parents=True, exist_ok=True)
    recorded_feeds = _record_airgap_feeds(feeds)

    manifest: dict[str, object] = {
        "schemaVersion": 1,
        "sovereigntyMode": "airgap",
        "releaseVersion": release_version,
        "localRegistry": local_registry,
        "localNtpServer": local_ntp_server,
        "feeds": recorded_feeds,
    }
    manifest_path = bdir / "AIRGAP_BUNDLE_MANIFEST.json"
    canonical = json.dumps(manifest, sort_keys=True, indent=2) + "\n"
    cv.safe_write_text(
        manifest_path, canonical, mode=0o600, label="air-gap manifest", error_cls=AirgapError,
    )

    sig_path = _sign_airgap_manifest(sign_key, namespace, manifest_path) if sign_key is not None else None

    return {
        "manifestPath": str(manifest_path),
        "signaturePath": str(sig_path) if sig_path else None,
        "manifest": manifest,
    }


_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


def _verify_airgap_signature(
    mpath: pathlib.Path,
    allowed_signers_file: str | pathlib.Path,
    signer_identity: str,
    namespace: str,
) -> list[str]:
    sig_path = mpath.with_suffix(".json.sig")
    if (
        str(allowed_signers_file).startswith("-")
        or str(sig_path).startswith("-")
        or not _SAFE_ARG_RE.fullmatch(str(signer_identity or ""))
        or not _SAFE_ARG_RE.fullmatch(str(namespace or ""))
    ):
        return ["Invalid ssh-keygen allowed_signers_file, signer_identity, or namespace"]
    if sig_path.is_symlink() or not sig_path.is_file():
        return [f"Missing or invalid Ed25519 signature file: {sig_path}"]
    with mpath.open("rb") as fh:
        try:
            res = subprocess.run(
                [
                    "ssh-keygen", "-Y", "verify",
                    "-f", str(allowed_signers_file),
                    "-I", signer_identity,
                    "-n", namespace,
                    "-s", str(sig_path),
                ],
                stdin=fh, capture_output=True, text=True, check=False, timeout=30,
            )
        except subprocess.TimeoutExpired:
            return ["Ed25519 signature verification timed out after 30s"]
    if res.returncode != 0:
        return [f"Ed25519 signature verification failed: {res.stderr.strip()}"]
    return []


def _verify_airgap_feed_artifact(adir: pathlib.Path, adir_root: pathlib.Path, feed_name: str, meta) -> str | None:
    fname = str((meta or {}).get("filename") or "")
    if not fname or pathlib.Path(fname).name != fname or fname in (".", ".."):
        return f"Invalid feed filename for {feed_name}: {fname!r}"
    raw_path = adir / fname
    if raw_path.is_symlink():
        return f"Refusing symlink artifact for {feed_name}: {fname!r}"
    fpath = raw_path.resolve()
    if fpath.parent != adir_root:
        return f"Path traversal detected for {feed_name}: {fname!r}"
    if not fpath.is_file():
        return f"Missing feed artifact for {feed_name}: {fname}"
    expected_sha = meta.get("sha256") if isinstance(meta, dict) else None
    if not isinstance(expected_sha, str) or not _SHA256_HEX_RE.fullmatch(expected_sha):
        return f"Invalid SHA-256 digest in manifest for {feed_name} ({fname})"
    if not hmac.compare_digest(_sha256_file(fpath), expected_sha):
        return f"SHA-256 mismatch for {feed_name} ({fname}): tamper detected"
    return None


def _load_airgap_manifest_feeds(mpath: pathlib.Path) -> tuple[dict | None, str | None]:
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Manifest is unreadable or malformed JSON: {exc}"
    if not isinstance(manifest, dict):
        return None, "Manifest root must be a JSON object"
    feeds = manifest.get("feeds")
    if not isinstance(feeds, dict):
        return None, "Manifest 'feeds' must be a mapping"
    return feeds, None


def verify_airgap_transfer_bundle(
    *,
    manifest_path: str | pathlib.Path,
    artifacts_dir: str | pathlib.Path,
    allowed_signers_file: str | pathlib.Path | None = None,
    signer_identity: str = "swirl-cloud-airgap",
    namespace: str = "swirl-cloud-airgap",
) -> tuple[bool, list[str]]:
    """Verify Ed25519 signature and SHA-256 checksums of all 7 offline lifecycle feeds on entry."""
    mpath = pathlib.Path(manifest_path)
    adir = pathlib.Path(artifacts_dir)
    errors: list[str] = []
    if mpath.is_symlink() or not mpath.is_file():
        return False, [f"Manifest not found or invalid: {mpath}"]
    if adir.is_symlink() or not adir.is_dir():
        return False, [f"Artifacts directory not found or invalid: {adir}"]

    if allowed_signers_file is not None:
        errors.extend(_verify_airgap_signature(mpath, allowed_signers_file, signer_identity, namespace))

    feeds, manifest_err = _load_airgap_manifest_feeds(mpath)
    if manifest_err is not None or feeds is None:
        return False, errors + [manifest_err or "Manifest 'feeds' must be a mapping"]
    missing = sorted(REQUIRED_FEED_TYPES - set(feeds))
    if missing:
        errors.append(f"Manifest missing required feeds: {', '.join(missing)}")

    adir_root = adir.resolve()
    for feed_name, meta in sorted(feeds.items()):
        err = _verify_airgap_feed_artifact(adir, adir_root, feed_name, meta)
        if err is not None:
            errors.append(err)

    return len(errors) == 0, errors


def _extract_images(obj) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "image" and isinstance(v, str):
                found.append(v)
            else:
                found.extend(_extract_images(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_extract_images(item))
    return found


def verify_airgap_manifests(docs: list[dict], *, local_registry: str) -> tuple[bool, list[str]]:
    """SOVEREIGNTY_MODE=airgap gate: fail if any manifest reaches outside local_registry or public domains."""
    errors: list[str] = []
    clean_reg = str(local_registry or "").strip()
    if not clean_reg or any(ch.isspace() for ch in clean_reg) or (clean_reg.rstrip("/") + "/").startswith(PUBLIC_REGISTRY_PREFIXES):
        return False, [f"Invalid or public local_registry {local_registry!r} for airgap mode"]
    reg_prefix = clean_reg.rstrip("/") + "/"

    for idx, doc in enumerate(docs):
        name = f"{doc.get('kind', 'Resource')}/{(doc.get('metadata') or {}).get('name', idx)}"
        for img in _extract_images(doc):
            if not img.startswith(reg_prefix):
                errors.append(f"{name}: image {img!r} does not come from local air-gap registry {reg_prefix!r}")
            if not _DIGEST_IMAGE_RE.fullmatch(img):
                errors.append(f"{name}: image {img!r} must be pinned by a 64-hex @sha256 digest in airgap mode")
        serialized = json.dumps(doc)
        m = FORBIDDEN_AIRGAP_DOMAINS_RE.search(serialized)
        if m:
            errors.append(f"{name}: forbidden external internet domain reference {m.group(0)!r} in airgap mode")

    return len(errors) == 0, errors
