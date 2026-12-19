#!/usr/bin/env python3
"""Age of every credential stored in Vault, against a rotation limit.

Lists every secret in Vault's KV mounts with its current version and when it
was last written, oldest first, and flags those older than --max-age-days
(default 365), then the active signing keys of the master and platform Keycloak
realms, dated by their last rotation (./install.sh --keycloak-keys; a key
never rotated there has no date), and the cluster's own keys, dated by the
rotation their script records (the K3s secrets-encryption key and server token). Values are never
read: only KV metadata and key provider names are queried. The Vault
bootstrap token is read with passwordless sudo and passed to the Vault pod on
standard input, never in arguments or the environment of this host.
"""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TOKEN_FILE = "/var/lib/swirl-cloud/vault-bootstrap-token"
NEVER_ROTATED = "never rotated"
UTC_OFFSET = "+00:00"

# Runs inside the Vault pod: walk each KV mount and print metadata as JSON
# lines between markers. The token arrives on standard input.
WALK = r'''
IFS= read -r token
export VAULT_TOKEN="$token" VAULT_ADDR=http://127.0.0.1:8200
unset token
walk() {
  vault kv list "$1" 2>/dev/null | tail -n +3 | while IFS= read -r key; do
    case "$key" in
      */) walk "$1$key" ;;
      *) echo "##SECRET $1$key"; vault kv metadata get -format=json "$1$key" 2>/dev/null || echo '{}' ;;
    esac
  done
}
for mount in $(vault secrets list 2>/dev/null | awk '$2 == "kv" {print $1}'); do
  walk "$mount"
done
'''


def keycloak_keys(now, max_age_days, keys=None):
    """Rows for the realms' active generated keys, from their rotation date in the name."""
    if keys is None:
        spec = importlib.util.spec_from_file_location("keycloak_keys", ROOT / "scripts/rotate-keycloak-keys.py")
        keys = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(keys)
    rows = []
    for realm in ("master", keys.platform_realm()):
        _, components = keys.realm_components(realm)
        for component in components:
            config = component.get("config", {})
            if keys.kind(component) is None or keys.first(config, "active", "true") != "true":
                continue
            when = keys.rotated_on(component)
            rows.append({"path": f"keycloak {realm} {component.get('name', component.get('id'))}", "version": "-",
                         "updated": when.isoformat(timespec="minutes") if when else NEVER_ROTATED,
                         "age_days": (now - when).days if when else None,
                         "overdue": bool(when) and (now - when).days > max_age_days})
    return rows


# The cluster's own keys, dated by the rotation each script records on the
# control plane (root-only directory, read with passwordless sudo).
ROTATIONS = "/var/lib/swirl-cloud/key-rotations"
CLUSTER_KEYS = {"k3s-secrets-encryption": "k3s secrets-encryption key (scripts/rotate-k3s-secrets-key.sh)",
                "k3s-server-token": "k3s server token (scripts/rotate-k3s-token.sh)"}


def read_rotation(name):
    result = subprocess.run(["sudo", "-n", "cat", f"{ROTATIONS}/{name}"], capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, timeout=30)
    return result.stdout.strip() if result.returncode == 0 else ""


def cluster_keys(now, max_age_days, read=read_rotation):
    """Rows for the cluster's own keys; one never rotated by its script has no date."""
    rows = []
    for name, label in CLUSTER_KEYS.items():
        try:
            when = datetime.fromisoformat(read(name).replace("Z", UTC_OFFSET))
        except ValueError:
            when = None
        rows.append({"path": label, "version": "-",
                     "updated": when.isoformat(timespec="minutes") if when else NEVER_ROTATED,
                     "age_days": (now - when).days if when else None,
                     "overdue": bool(when) and (now - when).days > max_age_days})
    return rows


def vault_listing():
    """The walk's output from an unsealed Vault pod, given the bootstrap token on standard input."""
    token = subprocess.run(["sudo", "-n", "cat", TOKEN_FILE], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=30)
    if token.returncode or not token.stdout.strip():
        raise SystemExit(f"Cannot read {TOKEN_FILE} with passwordless sudo; run on a control plane.")
    pod = subprocess.run(["bash", "-c", 'source "$1"; vault_runtime_pod', "_", str(ROOT / "scripts/lib/vault-access.sh")],
                         capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
    if pod.returncode:
        raise SystemExit(pod.stderr.strip() or "No unsealed Vault pod")
    result = subprocess.run(["kubectl", "--request-timeout=120s", "-n", "infra", "exec", "-i", pod.stdout.strip(), "-c", "vault",
                             "--", "sh", "-c", WALK], input=token.stdout.strip() + "\n", capture_output=True, text=True, timeout=600)
    if result.returncode:
        raise SystemExit(result.stderr.strip() or "Vault metadata listing failed")
    return result.stdout


def secret_row(path, metadata, now, max_age_days):
    """The row for one KV secret, from the metadata lines the walk printed after it."""
    data = json.loads("\n".join(metadata) or "{}").get("data", {})
    updated = data.get("updated_time") or data.get("created_time")
    when = datetime.fromisoformat(updated.replace("Z", UTC_OFFSET)[:26] + UTC_OFFSET) if updated else None
    return {"path": path, "version": data.get("current_version"), "updated": when.isoformat(timespec="minutes") if when else "",
            "age_days": (now - when).days if when else None,
            "overdue": bool(when) and (now - when).days > max_age_days}


def vault_rows(listing, now, max_age_days):
    """Rows for the secrets in the walk's output: a ##SECRET line, then that secret's metadata."""
    rows, path, buffer = [], None, []
    for line in listing.splitlines():
        if line.startswith("##SECRET "):
            if path:
                rows.append(secret_row(path, buffer, now, max_age_days))
            path, buffer = line.removeprefix("##SECRET "), []
        else:
            buffer.append(line)
    if path:
        rows.append(secret_row(path, buffer, now, max_age_days))
    return rows


def print_markdown(rows, header):
    print(f"# Credential age\n\n{header}\n\n| Secret | Version | Last written (UTC) | Age (days) |\n|---|---|---|---|")
    for r in rows:
        safe_path = str(r["path"]).replace("\r", " ").replace("\n", " ").replace("|", "/")
        print(f"| {safe_path}{' **(over limit)**' if r['overdue'] else ''} | {r['version']} | {r['updated']} | {r['age_days']} |")


def print_text(rows, header):
    print(header)
    for r in rows:
        age = f"{r['age_days']:>5}d" if r["age_days"] is not None else "    ?"
        print(f"  {'OVER ' if r['overdue'] else '     '}{age}  v{r['version']:<3} {r['path']}"
              + ("  (never rotated)" if r["updated"] == NEVER_ROTATED else ""))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--max-age-days", type=int, default=365)
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    args = parser.parse_args()
    listing = vault_listing()
    now = datetime.now(timezone.utc)
    rows = vault_rows(listing, now, args.max_age_days)
    try:
        rows += keycloak_keys(now, args.max_age_days)
    except (SystemExit, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"[WARN] Keycloak keys not listed: {error}", file=sys.stderr)
    rows += cluster_keys(now, args.max_age_days)
    rows.sort(key=lambda r: -(r["age_days"] or 0))
    overdue = [r for r in rows if r["overdue"]]
    if args.format == "json":
        print(json.dumps({"generated_at": now.isoformat(timespec="minutes"), "max_age_days": args.max_age_days, "secrets": rows}, indent=2))
        return 0
    header = (f"{len(rows)} credentials; {len(overdue)} older than {args.max_age_days} days; "
              f"oldest {rows[0]['age_days'] if rows else 0} days ({rows[0]['path'] if rows else '-'}).")
    if args.format == "markdown":
        print_markdown(rows, header)
    else:
        print_text(rows, header)
    return 1 if overdue else 0


if __name__ == "__main__":
    sys.exit(main())
