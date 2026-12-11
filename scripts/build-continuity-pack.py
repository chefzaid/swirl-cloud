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
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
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
        capture_output=True, text=True, check=True,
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


def build_continuity_pack(output_dir, *, repo_root=ROOT, sign_key=None):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    commit_sha = _git_head_sha(repo_root)
    built_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Clean Git archive of HEAD (excludes untracked local files & credentials).
    source_tar = out / "source.tar.gz"
    subprocess.run(
        ["git", "-C", str(repo_root), "archive", "--format=tar.gz", "-o", str(source_tar), "HEAD"],
        check=True, capture_output=True,
    )

    # 2. Write standalone rebuild guide.
    guide_path = out / "CONTINUITY_GUIDE.md"
    guide_path.write_text(_render_guide(commit_sha, built_at), encoding="utf-8")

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
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        manifest_rel = f"reference/{rel}"
        files_manifest[manifest_rel] = {"sha256": sha256_file(dst), "bytes": dst.stat().st_size}

    manifest = {
        "schemaVersion": 1,
        "commit": commit_sha,
        "builtAt": built_at,
        "files": files_manifest,
        "signed": False,
    }
    manifest_path = out / "CONTINUITY_MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if sign_key:
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(sign_key), "-n", SIGN_NAMESPACE, str(manifest_path)],
            check=True, capture_output=True, text=True,
        )
        manifest["signed"] = True
        manifest["signature_file"] = "CONTINUITY_MANIFEST.json.sig"
        manifest["signature_namespace"] = SIGN_NAMESPACE

    return {
        "output_dir": str(out),
        "commit": commit_sha,
        "file_count": len(files_manifest),
        "signed": bool(sign_key),
    }


def verify_continuity_pack(pack_dir, *, allowed_signers=None):
    root = Path(pack_dir)
    manifest_path = root / "CONTINUITY_MANIFEST.json"
    if not manifest_path.exists():
        return {"valid": False, "errors": ["Missing CONTINUITY_MANIFEST.json"]}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    errors = []

    sig_path = root / "CONTINUITY_MANIFEST.json.sig"
    if allowed_signers:
        if not sig_path.exists():
            errors.append("Missing CONTINUITY_MANIFEST.json.sig")
        else:
            identity = Path(allowed_signers).read_text(encoding="utf-8").strip().split()[0]
            proc = subprocess.run(
                [
                    "ssh-keygen", "-Y", "verify",
                    "-f", str(allowed_signers),
                    "-I", identity,
                    "-n", SIGN_NAMESPACE,
                    "-s", str(sig_path),
                ],
                input=manifest_path.read_bytes(),
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(f"Signature verification failed: {proc.stderr.decode('utf-8', 'replace').strip()}")

    for rel, meta in (manifest.get("files") or {}).items():
        fpath = root / rel
        if not fpath.exists():
            errors.append(f"Missing bundled file {rel}")
            continue
        actual = sha256_file(fpath)
        if actual != meta["sha256"]:
            errors.append(f"{rel}: sha256 mismatch")

    return {
        "valid": len(errors) == 0,
        "commit": manifest.get("commit"),
        "files_checked": len(manifest.get("files") or {}),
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

    if args.cmd == "build":
        res = build_continuity_pack(args.output, sign_key=args.sign_key)
        print(json.dumps(res, indent=2, sort_keys=True) if args.json else f"Built continuity pack in {res['output_dir']}")
        return 0

    res = verify_continuity_pack(args.pack_dir, allowed_signers=args.allowed_signers)
    print(json.dumps(res, indent=2, sort_keys=True) if args.json else ("PASS" if res["valid"] else f"FAIL: {res['errors']}"))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
