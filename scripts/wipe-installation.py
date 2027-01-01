#!/usr/bin/env python3
"""Permanently remove a Swirl Cloud installation: ./install.sh --wipe.

Removes, on every node, K3s and every platform volume, database, key,
credential and setting (scripts/lib/wipe-node.sh lists them), then writes an
erasure record of what it removed. The CRA (Annex I) asks for a way to remove
all data and settings; the Data Act asks for erasure after an exit.

Owner's decisions (2026-11-29): the host baseline stays (firewall, intrusion
prevention, audit, Lynis, Tailscale, SSH), off-node backups are not touched,
and the operator confirms by typing the installation's public domain.

  ./install.sh --wipe --plan          what would be removed, changing nothing
  ./install.sh --wipe                 asks for the public domain, then erases
  ./install.sh --wipe --confirm-domain DOMAIN   unattended confirmation

Run it as root on a control plane. Before anything is removed, every node must
answer over SSH with passwordless sudo, and when off-node backups are set up a
recovery kit must have been exported (their password goes with the wipe), unless
--without-recovery-kit says the backups may become unreadable. Workers are wiped
first, then the other control planes, then this one. The record is written to
--record-dir (default /root/swirl-cloud-erasure), which the wipe keeps.
"""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import socket
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
NODE_SCRIPT = ROOT / "scripts/lib/wipe-node.sh"
STATE = Path(os.environ.get("SWIRL_CLOUD_STATE_DIR", "/var/lib/swirl-cloud"))
BACKUP_ENV = Path(os.environ.get("SWIRL_CLOUD_BACKUP_ENV", "/etc/swirl-cloud/backup.env"))
KEPT = [
    "Off-node backups (restic repository and bucket): delete them at the storage provider if they must go too.",
    "Cloudflare DNS records, tunnel and Access applications for the public domain.",
    "Tailscale devices, OVHcloud vRack attachments and provider accounts.",
    "The host baseline on each node: UFW, Fail2ban, CrowdSec, auditd, AIDE, Lynis, SSH.",
    "Disk blocks: files are deleted, not overwritten; ask the provider for a disk wipe or reinstall to sanitise the media.",
    "Copies held outside the installation: the recovery kit, exported evidence packs, GitLab mirrors elsewhere.",
]


# The login account the shell scripts accept (lib/control-plane-access.sh).
ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*\$?")
# RFC 1918 and Tailscale, as lib/network.sh's trusted_private_ipv4.
PRIVATE_NETWORKS = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


class WipeError(Exception):
    pass


def run(*command, stdin=None, timeout=120):
    kw = {"capture_output": True, "text": True, "timeout": timeout}
    if stdin is not None:
        kw["input"] = stdin
    else:
        kw["stdin"] = subprocess.DEVNULL
    result = subprocess.run(command, **kw)
    if result.returncode != 0:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise WipeError(lines[-1] if lines else f"{command[0]} failed")
    return result.stdout


def kubectl_json(*args):
    return json.loads(run("kubectl", "--request-timeout=30s", *args, "-o", "json"))


def platform_domain(application):
    helm = application["spec"]["source"].get("helm", {})
    values = {item["name"]: item.get("value") for item in helm.get("parameters", [])}
    values.update(helm.get("valuesObject") or {})
    domain = (values.get("publicDomain") or "").strip().lower()
    if not domain:
        raise WipeError("the Argo CD application records no publicDomain")
    return domain


def local_addresses():
    try:
        return set(run("hostname", "-I").split())
    except (WipeError, OSError):
        return set()


def plan_nodes(nodes, hostname, addresses):
    """Nodes in wipe order (workers, other control planes, this one), each with
    its role, private address, SSH account annotation and whether it is local."""
    planned = []
    for node in nodes["items"]:
        labels = node["metadata"].get("labels", {})
        control = "node-role.kubernetes.io/control-plane" in labels or "node-role.kubernetes.io/master" in labels
        address = next((a["address"] for a in node.get("status", {}).get("addresses", []) if a["type"] == "InternalIP"), "")
        name = node["metadata"]["name"]
        planned.append({"name": name, "role": "control-plane" if control else "worker", "address": address,
                        "ssh_user": node["metadata"].get("annotations", {}).get("node.swirl-cloud.io/ssh-user"),
                        "local": name == hostname or address in addresses})
    local = [n for n in planned if n["local"]]
    if len(local) != 1:
        raise WipeError("run the wipe on a control plane of this cluster" if not local
                        else "more than one node matches this host")
    if local[0]["role"] != "control-plane":
        raise WipeError(f"{local[0]['name']} is a worker; run the wipe on a control plane")
    return sorted(planned, key=lambda n: (n["local"], n["role"] == "control-plane", n["name"]))


def inventory():
    """What the cluster holds before the wipe, for the record."""
    found = {}
    for key, args in {"namespaces": ("get", "namespaces"), "volumes": ("get", "persistentvolumeclaims", "-A"),
                      "secrets": ("get", "secrets", "-A")}.items():
        try:
            items = kubectl_json(*args)["items"]
        except (WipeError, ValueError, OSError, subprocess.SubprocessError) as error:
            found[key] = {"error": str(error)}
            continue
        if key == "namespaces":
            found[key] = sorted(i["metadata"]["name"] for i in items)
        elif key == "volumes":
            found[key] = sorted(f"{i['metadata']['namespace']}/{i['metadata']['name']} "
                                f"({i['spec'].get('resources', {}).get('requests', {}).get('storage', '?')})" for i in items)
        else:
            found[key] = len(items)
    return found


def _file_exists_or_sudo(path):
    """Return True if path exists, False if absent, or None if unreadable without root."""
    try:
        path.stat()
        return True
    except FileNotFoundError:
        return False
    except PermissionError:
        if os.geteuid() == 0:
            return False
        res = subprocess.run(["sudo", "-n", "test", "-f", str(path)],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
        if res.returncode == 0:
            return True
        if res.returncode == 1 and not res.stderr.strip():
            return False
        return None


def _read_text_or_sudo(path):
    try:
        return path.read_text()
    except PermissionError:
        if os.geteuid() == 0:
            raise
        res = subprocess.run(["sudo", "-n", "cat", "--", str(path)],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
        if res.returncode == 0:
            return res.stdout
        raise PermissionError(res.stderr.strip() or f"cannot read {path}")


def recovery_kit_problem(state=STATE, backup_env=BACKUP_ENV):
    """Why the off-node backups would become unreadable, or None."""
    has_backup_env = _file_exists_or_sudo(backup_env)
    if has_backup_env is False:
        return None
    if has_backup_env is None:
        return (f"cannot inspect {backup_env} without root; run with sudo to verify recovery-kit status "
                "before wiping, or pass --without-recovery-kit")
    manifest = state / "recovery-kit.json"
    try:
        exported = json.loads(_read_text_or_sudo(manifest)).get("exported")
    except (OSError, ValueError):
        exported = None
    if exported:
        return None
    return ("off-node backups are configured but no recovery kit was exported, so their password would go with "
            "the wipe; run scripts/export-recovery-kit.sh first, or pass --without-recovery-kit")


class Nodes:
    def __init__(self, ssh_user, ssh_port, identity_file):
        if isinstance(ssh_port, bool) or not isinstance(ssh_port, int) or not (1 <= ssh_port <= 65535):
            raise WipeError(f"Invalid SSH port {ssh_port!r}")
        if identity_file and (str(identity_file).startswith("-") or any(ord(ch) < 32 for ch in str(identity_file))):
            raise WipeError(f"Invalid SSH identity file {identity_file!r}")
        self.options = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10",
                        "-p", str(ssh_port)] + (["-i", identity_file] if identity_file else [])
        self.ssh_user = ssh_user

    def target(self, node):
        """user@address, after the checks the shell scripts make: a node can set its
        own annotation and address, and neither may become an ssh option."""
        account = node["ssh_user"] or self.ssh_user
        if account and not ACCOUNT.fullmatch(account):
            raise WipeError(f"{node['name']}: invalid SSH account {account!r}")
        try:
            address = ipaddress.IPv4Address(node["address"])
        except ValueError:
            raise WipeError(f"{node['name']}: no IPv4 InternalIP to reach it over SSH") from None
        if not any(address in network for network in PRIVATE_NETWORKS):
            raise WipeError(f"{node['name']}: {address} is not a private address")
        return f"{account}@{address}" if account else str(address)

    def check(self, node):
        if node["local"]:
            if os.geteuid() != 0:
                raise WipeError("run the wipe as root (sudo ./install.sh --wipe)")
            return
        run("ssh", *self.options, "--", self.target(node), 'test "$(id -u)" -eq 0 || sudo -n true', timeout=30)

    def wipe(self, node, script):
        """(records, error) from wipe-node.sh on the node."""
        if node["local"]:
            command = ["bash", "-s", "--", "--role", node["role"]]
        else:
            role = node["role"]
            remote = (f'if [ "$(id -u)" -eq 0 ]; then bash -s -- --role {role}; '
                      f'else sudo -n bash -s -- --role {role}; fi')
            command = ["ssh", *self.options, "--", self.target(node), remote]
        result = subprocess.run(command, input=script, capture_output=True, text=True, timeout=3600)
        records = []
        for line in result.stdout.splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
        error = None if result.returncode == 0 else ((result.stderr.strip().splitlines() or ["failed"])[-1])
        return records, error


def confirm(domain, given, ask=input, interactive=None):
    interactive = sys.stdin.isatty() if interactive is None else interactive
    if given is None:
        if not interactive:
            raise WipeError("pass --confirm-domain DOMAIN to confirm without a terminal")
        given = ask(f"This erases the whole installation. Type its public domain ({domain}) to continue: ")
    if given.strip().lower() != domain:
        raise WipeError("the domain typed does not match; nothing was removed")


def render(record):
    lines = [f"# Erasure record: {record['domain']}", "",
             f"Started {record['started']}, finished {record.get('finished', '-')}, by {record['operator']} on {record['host']}.",
             f"Result: **{record['result']}**.", ""]
    before = record["inventory"]
    if isinstance(before.get("volumes"), list):
        lines += [f"Before the wipe the cluster held {len(before['volumes'])} volumes, "
                  f"{before.get('secrets', '?')} Kubernetes Secrets and {len(before.get('namespaces', []))} namespaces.", ""]
    for node in record["nodes"]:
        removed = [r for r in node.get("items", []) if r["result"] == "removed"]
        freed = sum(int(r.get("bytes") or 0) for r in removed)
        lines += [f"## {node['name']} ({node['role']})", "",
                  f"{len(removed)} items removed, {freed / 2**30:.2f} GiB." +
                  (f" **Error:** {node['error']}" if node.get("error") else ""), "",
                  "| Item | Kind | Result |", "| --- | --- | --- |"]
        lines += [f"| `{r['item']}` | {r['kind']} | {r['result']} |" for r in node.get("items", []) if r["result"] != "absent"]
        lines.append("")
    lines += ["## Not removed", ""] + [f"- {item}" for item in record["kept"]]
    return "\n".join(lines) + "\n"


def _write_private_text(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def save(record, directory):
    if directory.is_symlink():
        raise WipeError(f"Refusing to write erasure record through symlinked directory: {directory}")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    stem = directory / f"erasure-{record['started'].replace(':', '')}"
    _write_private_text(stem.with_suffix(".json"), json.dumps(record, indent=2) + "\n")
    _write_private_text(stem.with_suffix(".md"), render(record))
    return stem.with_suffix(".md")


def print_plan(domain, nodes):
    print(f"Installation: {domain}")
    for node in nodes:
        print(f"  {'this host' if node['local'] else node['address']:<16} {node['name']} ({node['role']})")
    print("On each node: platform timers, K3s, /var/lib/longhorn, /var/lib/rancher, /var/lib/swirl-cloud, "
          "/etc/swirl-cloud, /var/backups/swirl-cloud and the rest listed in scripts/lib/wipe-node.sh.")
    print("Kept:\n" + "\n".join(f"  - {item}" for item in KEPT))


def _prepare_wipe_plan(args, nodes_client):
    if args.record_dir.is_symlink():
        raise WipeError(f"Refusing symlinked --record-dir: {args.record_dir}")
    domain = platform_domain(kubectl_json("-n", "infra", "get", "application", "swirl-cloud"))
    nodes = plan_nodes(kubectl_json("get", "nodes"), socket.gethostname(), local_addresses())
    script = NODE_SCRIPT.read_text()
    print_plan(domain, nodes)
    problem = recovery_kit_problem()
    if problem and not args.without_recovery_kit:
        raise WipeError(problem)
    if args.plan:
        print("Plan only: nothing was removed.")
        return None
    client = nodes_client or Nodes(args.ssh_user, args.ssh_port, args.identity_file)
    for node in nodes:
        try:
            client.check(node)
        except (WipeError, OSError, subprocess.SubprocessError) as error:
            raise WipeError(f"{node['name']} cannot be wiped over SSH ({error}); nothing was removed") from None
    confirm(domain, args.confirm_domain)
    return domain, nodes, script, problem, client


def main(argv=None, nodes_client=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--plan", action="store_true", help="show what would be removed and change nothing")
    parser.add_argument("--confirm-domain", help="the installation's public domain, to confirm without a prompt")
    parser.add_argument("--without-recovery-kit", action="store_true",
                        help="wipe even though no recovery kit was exported (off-node backups become unreadable)")
    parser.add_argument("--ssh-user", default=os.environ.get("K3S_NODE_SSH_USER") or os.environ.get("SUDO_USER") or "")
    parser.add_argument("--ssh-port", type=int, default=int(os.environ.get("K3S_NODE_SSH_PORT", "22")))
    parser.add_argument("--identity-file", default=os.environ.get("K3S_NODE_SSH_IDENTITY_FILE") or None)
    parser.add_argument("--record-dir", type=Path, default=Path("/root/swirl-cloud-erasure"))
    args = parser.parse_args(argv)
    try:
        prepared = _prepare_wipe_plan(args, nodes_client)
        if prepared is None:
            return 0
        domain, nodes, script, problem, client = prepared
    except WipeError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    record = {"domain": domain, "started": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "operator": os.environ.get("SUDO_USER") or os.environ.get("USER") or "root", "host": socket.gethostname(),
              "recovery_kit": problem is None, "inventory": inventory(), "nodes": [], "kept": KEPT, "result": "in progress"}
    path = save(record, args.record_dir)
    for node in nodes:
        print(f"Wiping {node['name']}...", flush=True)
        items, error = client.wipe(node, script)
        record["nodes"].append({**node, "items": items, "error": error})
        save(record, args.record_dir)
    failed = [n["name"] for n in record["nodes"] if n["error"]]
    record["result"] = "complete" if not failed else "incomplete on " + ", ".join(failed)
    record["finished"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    path = save(record, args.record_dir)
    print(f"Erasure record: {path} (and .json). Result: {record['result']}.")
    if failed:
        print("Rerun on each node listed: sudo bash scripts/lib/wipe-node.sh --role worker|control-plane", file=sys.stderr)
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
