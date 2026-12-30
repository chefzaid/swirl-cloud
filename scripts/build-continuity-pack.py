#!/usr/bin/env python3
"""Build and verify a self-contained Swirl Cloud Continuity & Escrow Pack (TODO §61, DORA).

Packages everything a customer or third-party escrow partner needs to keep building,
signing, qualifying, and upgrading Swirl Cloud independently if the vendor stops:
  - Clean Git source archive (source.tar.gz via git archive HEAD; zero untracked files)
  - Standalone third-party rebuild & update-feed takeover guide (CONTINUITY_GUIDE.md)
  - Core runbooks and governance catalogs (self-operation, exit plan, releases, licences, sizes, price history)
  - SHA-256 CONTINUITY_MANIFEST.json + optional Ed25519 signature (ssh-keygen -Y sign)
"""

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re

_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
from cloud_validation import safe_write_text as _cv_safe_write_text  # noqa: E402

SIGN_NAMESPACE = "swirl-cloud-continuity-pack"

INCLUDED_FILES = (
    "docs/guides/self-operation.md",
    "docs/guides/exit-plan.md",
    "docs/guides/releases.md",
    "config/third-party-licences.yaml",
    "config/cloud-sizes.yaml",
    "config/price-history.yaml",
)


class ContinuityPackError(RuntimeError):
    """Raised when building or verifying a continuity pack fails."""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _git_head_sha(repo_root=ROOT):
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL, timeout=30,
    )
    return proc.stdout.strip()


def _render_guide(commit_sha, built_at):
    return f"""# Swirl Cloud Third-Party Continuity & Rebuild Guide

- **Source commit:** `{commit_sha}`
- **Pack built at:** `{built_at}`

This pack contains everything required for a customer or partner to rebuild,
sign, qualify, and distribute Swirl Cloud releases independently without any
vendor infrastructure.

## 1. Verify Pack Integrity

Verify `CONTINUITY_MANIFEST.json` SHA-256 hashes (and `CONTINUITY_MANIFEST.json.sig`
using `ssh-keygen -Y verify -n {SIGN_NAMESPACE}` against the published signing key).

## 2. Extract Source & Generate Your Own Release Signing Key

```bash
mkdir -p swirl-rebuild && tar -xzf source.tar.gz -C swirl-rebuild
cd swirl-rebuild
ssh-keygen -t ed25519 -f ./third-party-release-key -C "continuity@your-org.example"
```

## 3. Qualify & Rebuild Release Artifacts

```bash
./scripts/validate-repository.sh
python3 scripts/release.py notices
python3 scripts/release.py support
```

## 4. Point an Existing Installation at Your Update Feed

Publish your rebuilt release bundle and `third-party-release-key.pub` to an
internal HTTPS server, update the installation's `UPDATE_FEED_URL` and
`UPDATE_ALLOWED_SIGNERS` configuration, and run the standard upgrade runbook
(`docs/guides/self-operation.md`).
"""


def _safe_write_text(path: Path, text: str, label: str) -> None:
    _cv_safe_write_text(path, text, mode=0o644, label=label, error_cls=ContinuityPackError)


def build_continuity_pack(output_dir, *, repo_root=ROOT, sign_key=None):
    out = Path(output_dir)
    if out.is_symlink():
        raise ContinuityPackError(f"Refusing to build continuity pack through symlinked directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    commit_sha = _git_head_sha(repo_root)
    built_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Clean Git archive of HEAD (excludes untracked local files & credentials).
    source_tar = out / "source.tar.gz"
    if source_tar.is_symlink():
        raise ContinuityPackError(f"Refusing to overwrite symlinked archive: {source_tar}")
    subprocess.run(
        ["git", "-C", str(repo_root), "archive", "--format=tar.gz", "-o", str(source_tar), "HEAD"],
        check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120,
    )

    # 2. Write standalone rebuild guide.
    guide_path = out / "CONTINUITY_GUIDE.md"
    _safe_write_text(guide_path, _render_guide(commit_sha, built_at), "guide")

    # 3. Copy key runbooks and governance catalogs.
    files_manifest = {
        "source.tar.gz": {"sha256": sha256_file(source_tar), "bytes": source_tar.stat().st_size},
        "CONTINUITY_GUIDE.md": {"sha256": sha256_file(guide_path), "bytes": guide_path.stat().st_size},
    }
    for rel in INCLUDED_FILES:
        src = Path(repo_root) / rel
        if not src.exists():
            raise ContinuityPackError(f"Required continuity file missing: {rel}")
        dst = out / "reference" / rel
        if dst.is_symlink() or dst.parent.is_symlink():
            raise ContinuityPackError(f"Refusing to copy continuity reference through symlink: {dst}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        manifest_rel = f"reference/{rel}"
        files_manifest[manifest_rel] = {"sha256": sha256_file(dst), "bytes": dst.stat().st_size}

    if sign_key:
        if str(sign_key).startswith("-") or not Path(sign_key).is_file():
            raise ContinuityPackError(f"Invalid sign_key path {sign_key!r}")

    manifest = {
        "schemaVersion": 1,
        "commit": commit_sha,
        "builtAt": built_at,
        "files": files_manifest,
        "signed": bool(sign_key),
    }
    if sign_key:
        manifest["signature_file"] = "CONTINUITY_MANIFEST.json.sig"
        manifest["signature_namespace"] = SIGN_NAMESPACE

    manifest_path = out / "CONTINUITY_MANIFEST.json"
    _safe_write_text(manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n", "manifest")

    if sign_key:
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(sign_key), "-n", SIGN_NAMESPACE, str(manifest_path)],
            check=True, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30,
        )

    return {
        "output_dir": str(out),
        "commit": commit_sha,
        "file_count": len(files_manifest),
        "signed": bool(sign_key),
    }


def _verify_continuity_signature(root: Path, manifest: dict, manifest_path: Path, allowed_signers) -> list[str]:
    errors: list[str] = []
    sig_path = root / "CONTINUITY_MANIFEST.json.sig"
    if manifest.get("signed") is not True:
        errors.append("CONTINUITY_MANIFEST.json is not marked signed")
    if manifest.get("signature_namespace") != SIGN_NAMESPACE:
        errors.append(f"Unexpected signature_namespace {manifest.get('signature_namespace')!r}")
    if str(allowed_signers).startswith("-"):
        errors.append(f"Invalid allowed_signers path {allowed_signers!r}")
        return errors
    if sig_path.is_symlink() or not sig_path.is_file():
        errors.append("Missing or invalid CONTINUITY_MANIFEST.json.sig")
        return errors
    signer_lines = [
        ln.strip() for ln in Path(allowed_signers).read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    identity = signer_lines[0].split()[0] if signer_lines else ""
    if not identity or identity.startswith("-"):
        errors.append("Invalid or empty allowed_signers identity")
        return errors
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", identity, "-n", SIGN_NAMESPACE, "-s", str(sig_path)],
            input=manifest_path.read_bytes(), capture_output=True, check=False, timeout=30,
        )
    except subprocess.TimeoutExpired:
        errors.append("Signature verification timed out after 30s")
        return errors
    if proc.returncode != 0:
        errors.append(f"Signature verification failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
    return errors


def _verify_continuity_entry(root: Path, root_resolved: Path, rel: str, meta: object, listed_paths: set[str], errors: list[str]) -> None:
    rel_path = Path(rel)
    expected_sha = meta.get("sha256") if isinstance(meta, dict) else None
    if (
        rel_path.is_absolute()
        or ".." in rel_path.parts
        or not isinstance(expected_sha, str)
        or not _SHA256_HEX_RE.fullmatch(expected_sha)
    ):
        errors.append(f"Unsafe or malformed manifest entry {rel!r}")
        return
    fpath = root / rel_path
    if fpath.is_symlink():
        errors.append(f"Refusing symlink in continuity pack: {rel}")
        return
    if not fpath.resolve().is_relative_to(root_resolved):
        errors.append(f"Path traversal in continuity pack entry {rel!r}")
        return
    if not fpath.is_file():
        errors.append(f"Missing bundled file {rel}")
        return
    listed_paths.add(rel_path.as_posix())
    if not hmac.compare_digest(sha256_file(fpath), expected_sha):
        errors.append(f"{rel}: sha256 mismatch")


def _verify_continuity_files(root: Path, files: dict) -> tuple[set[str], list[str]]:
    errors: list[str] = []
    for req_file in ("source.tar.gz", "CONTINUITY_GUIDE.md"):
        if req_file not in files:
            errors.append(f"CONTINUITY_MANIFEST.json missing required entry {req_file}")
    root_resolved = root.resolve()
    listed_paths: set[str] = set()
    for rel, meta in files.items():
        _verify_continuity_entry(root, root_resolved, rel, meta, listed_paths, errors)
    allowed_meta = {"CONTINUITY_MANIFEST.json", "CONTINUITY_MANIFEST.json.sig"}
    for entry in sorted(root.rglob("*")):
        if entry.is_dir() and not entry.is_symlink():
            continue
        rel_str = entry.relative_to(root).as_posix()
        if entry.is_symlink():
            errors.append(f"Unlisted symlink in continuity pack: {rel_str}")
        elif rel_str not in listed_paths and rel_str not in allowed_meta:
            errors.append(f"Unlisted file in continuity pack: {rel_str}")
    return listed_paths, errors


def verify_continuity_pack(pack_dir, *, allowed_signers=None):
    root = Path(pack_dir)
    if root.is_symlink() or not root.is_dir():
        return {"valid": False, "errors": [f"Continuity pack directory not found or invalid: {root}"]}
    manifest_path = root / "CONTINUITY_MANIFEST.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return {"valid": False, "errors": ["Missing or invalid CONTINUITY_MANIFEST.json"]}

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"valid": False, "errors": [f"Malformed or unreadable CONTINUITY_MANIFEST.json: {exc}"]}
    if not isinstance(manifest, dict):
        return {"valid": False, "errors": ["CONTINUITY_MANIFEST.json must contain a JSON object"]}

    errors: list[str] = []
    if allowed_signers:
        errors.extend(_verify_continuity_signature(root, manifest, manifest_path, allowed_signers))

    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        errors.append("CONTINUITY_MANIFEST.json has empty or invalid files inventory")
        listed_paths: set[str] = set()
    else:
        listed_paths, file_errors = _verify_continuity_files(root, files)
        errors.extend(file_errors)

    return {
        "valid": len(errors) == 0,
        "commit": manifest.get("commit"),
        "files_checked": len(listed_paths),
        "errors": errors,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="Build a Continuity & Escrow Pack from Git HEAD")
    b.add_argument("--output", required=True)
    b.add_argument("--sign-key", help="Optional SSH Ed25519 private key to sign CONTINUITY_MANIFEST.json")
    b.add_argument("--json", action="store_true")

    v = sub.add_parser("verify", help="Verify checksums and optional Ed25519 signature of a pack")
    v.add_argument("pack_dir")
    v.add_argument("--allowed-signers", help="Optional allowed_signers file for Ed25519 verification")
    v.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        if args.cmd == "build":
            res = build_continuity_pack(args.output, sign_key=args.sign_key)
            print(json.dumps(res, indent=2, sort_keys=True) if args.json else f"Built continuity pack in {res['output_dir']}")
            return 0

        res = verify_continuity_pack(args.pack_dir, allowed_signers=args.allowed_signers)
        print(json.dumps(res, indent=2, sort_keys=True) if args.json else ("PASS" if res["valid"] else f"FAIL: {res['errors']}"))
        return 0 if res["valid"] else 1
    except (ContinuityPackError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
