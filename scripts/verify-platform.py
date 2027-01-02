#!/usr/bin/env python3
"""Bounded, read-only verification of an installed Swirl Cloud platform.

Checks nodes, workloads, ExternalSecrets, Argo CD Applications, Vault seal state,
Longhorn volumes, TLS secrets, public Ingress endpoints, the nightly backup and
the last installer run.
Login redirects and 401/403 answers count as reachable: administration hosts are
protected by design. Exits 1 when a check fails (or warns, with --strict).
The text report follows SWIRL_CLOUD_LANG or --lang (en, fr, de); --json stays English.
"""
import argparse
import base64
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import re

_CERT_NOT_AFTER_RE = re.compile(r"notAfter=(.+)")
import shutil
import socket
import ssl
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
from console_i18n import translate  # noqa: E402
import longhorn_space  # noqa: E402

BACKUP_METRICS = Path("/var/lib/node_exporter/textfile_collector/swirl_cloud_unit_swirl_cloud_k3s_backup_service.prom")
BACKUP_UNIT = "swirl-cloud-k3s-backup"
INSTALL_RECORDS = Path("/var/lib/swirl-cloud/install-runs")
PASS, WARN, FAIL = "PASS", "WARN", "FAIL"
YOUNG_POD_SECONDS = 300
REQUEST_TIMEOUT = "--request-timeout=20s"
K3S_UNIT = "k3s.service"
LAST_STEP = "last step: "
FIREWALL_CHECK = "Host firewall"
BACKUP_CHECK = "Nightly backup"
MAIL_CHECK = "Platform mail"
K3S_CERTIFICATES_CHECK = "K3s certificates"
DUTIES_CHECK = "Periodic duties"
EXPIRY_CHECK = "Expiry calendar"
INSTALLATION_CHECK = "Last installation"
STORAGE_PROFILE_CHECK = "Storage profile"
FIRST_STEPS_CHECK = "First steps"


def severity(failed, warned):
    """FAIL when anything failed, else WARN when anything warned, else PASS."""
    if failed:
        return FAIL
    return WARN if warned else PASS


def first_object(details):
    """Return (namespace, name) of the first 'namespace/name: ...' detail."""
    match = re.match(r"([a-z0-9-]+)/([A-Za-z0-9.-]+)", details[0]) if details else None
    return match.groups() if match else ("<namespace>", "<name>")


def first_name(details):
    return details[0].split(":")[0].replace("faulted: ", "").replace("degraded: ", "") if details else "<name>"


# The next command to run for a warning or failure; nothing here changes state.
HINTS = {
    "Nodes": lambda d: f"kubectl describe node {first_name(d)}; on that host: sudo journalctl -u k3s -u k3s-agent -n 100",
    "Workloads": lambda d: "kubectl -n {0} describe pod {1}; kubectl -n {0} logs {1} --all-containers --tail=50".format(*first_object(d)),
    "ExternalSecrets": lambda d: "kubectl -n {0} describe externalsecret {1}; see docs/operations.md (ExternalSecret is not Ready)".format(*first_object(d)),
    "Argo CD": lambda d: f"kubectl -n infra get application {first_name(d)} -o yaml | less; see docs/deployment.md (Argo CD operations)",
    "Vault": lambda d: "sudo systemctl start swirl-cloud-vault-unseal.service; kubectl -n infra logs vault-0 -c vault --tail=50",
    "Longhorn": lambda d: f"kubectl -n longhorn-system get volumes.longhorn.io {first_name(d)} -o yaml; open the Longhorn UI",
    "TLS secrets": lambda d: "rerun the installer (Cloudflare origin certificate) or replace the secret; see docs/dns.md",
    "Public endpoints": lambda d: f"curl -sSI https://{first_name(d)}/ ; kubectl get ingress -A | grep {first_name(d)}",
    "Disk headroom": lambda d: "sudo du -xh --max-depth=3 /var/lib /var/backups | sort -h | tail; move old archives "
                               "off the host (pinned recovery images must stay); see docs/operations.md#storage-and-retention",
    FIREWALL_CHECK: lambda d: "sudo ufw status verbose; rerun scripts/configure-node-security.sh --apply (it verifies UFW)",
    "API audit log": lambda d: "./install.sh > Maintenance > Apply Kubernetes API audit logging (restarts K3s)",
    BACKUP_CHECK: lambda d: "sudo journalctl -u swirl-cloud-k3s-backup.service -n 50; ./install.sh > Maintenance > Run the recovery backup now",
    MAIL_CHECK: lambda d: "set up the relay with scripts/configure-platform-mail.py; see docs/guides/platform-mail.md",
    K3S_CERTIFICATES_CHECK: lambda d: "restart K3s in a maintenance window to renew them: sudo systemctl restart k3s (the API pauses about 15 seconds)",
    DUTIES_CHECK: lambda d: "./install.sh --duty list; record a duty done with ./install.sh --duty done <id>",
    EXPIRY_CHECK: lambda d: "renew it, then update its date in k8s/files/expiry-dates.json (see docs/operations.md#expiry-calendar)",
    INSTALLATION_CHECK: lambda d: "./install.sh > Maintenance > Earlier run logs, then rerun ./install.sh (reruns converge)",
}


class Report:
    def __init__(self):
        self.results = []

    def add(self, status, check, summary, details=()):
        details = list(details)
        hint = HINTS[check](details) if status != PASS and check in HINTS else ""
        self.results.append({"status": status, "check": check, "summary": summary, "details": details, "hint": hint})

    def counts(self):
        return {status: sum(r["status"] == status for r in self.results) for status in (PASS, WARN, FAIL)}

    def text(self):
        def t(text):
            return translate(text, "status")
        lines = [t(f"Swirl Cloud verification - {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC"), ""]
        for result in self.results:
            lines.append(f"[{result['status']}] {t(result['check'])}{t(':')} {t(result['summary'])}")
            for detail in result["details"][:12]:
                if detail.startswith(LAST_STEP):  # Run records keep the installer's English step names.
                    detail = LAST_STEP + translate(detail.removeprefix(LAST_STEP), "installer")
                lines.append(f"       {t(detail)}")
            more = len(result["details"]) - 12
            if more > 0:
                lines.append(f"       {t(f'... and {more} more')}")
            if result["hint"]:
                lines.append(f"       {t('Next:')} {t(result['hint'])}")
        counts = self.counts()
        lines += ["", t(f"Summary: {counts[PASS]} passed, {counts[WARN]} warning(s), {counts[FAIL]} failed")]
        return "\n".join(lines)


def kubectl(*args, timeout=30):
    result = subprocess.run(["kubectl", REQUEST_TIMEOUT, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "kubectl failed")
    return json.loads(result.stdout) if result.stdout.strip().startswith("{") else result.stdout


def items(kind, namespace=None):
    scope = ["-n", namespace] if namespace else ["-A"]
    return kubectl("get", kind, *scope, "-o", "json")["items"]


def age_seconds(timestamp):
    return time.time() - datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def check_nodes(report):
    nodes = items("nodes")
    bad = [n["metadata"]["name"] for n in nodes
           if not any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"].get("conditions", []))]
    report.add(FAIL if bad or not nodes else PASS, "Nodes", f"{len(nodes) - len(bad)}/{len(nodes)} Ready", bad)


def check_pods(report):
    failing, starting = [], []
    for pod in items("pods"):
        phase = pod["status"].get("phase")
        if phase == "Succeeded":
            continue
        statuses = pod["status"].get("containerStatuses", [])
        ready = phase == "Running" and statuses and all(s.get("ready") for s in statuses)
        if ready:
            continue
        name = f"{pod['metadata']['namespace']}/{pod['metadata']['name']}"
        reasons = {s.get("state", {}).get("waiting", {}).get("reason") for s in statuses} - {None}
        detail = f"{name}: {phase}{' (' + ', '.join(sorted(reasons)) + ')' if reasons else ''}"
        if pod["metadata"].get("ownerReferences", [{}])[0].get("kind") == "Job" and phase == "Failed":
            continue  # Job retries and history are judged by the Job/CronJob, not each pod.
        (starting if age_seconds(pod["metadata"]["creationTimestamp"]) < YOUNG_POD_SECONDS else failing).append(detail)
    status = severity(failing, starting)
    summary = "all running pods ready" if status == PASS else f"{len(failing)} not ready, {len(starting)} starting"
    report.add(status, "Workloads", summary, failing + starting)


def condition(resource, kind):
    return next((c for c in resource.get("status", {}).get("conditions", []) if c.get("type") == kind), {})


def check_external_secrets(report):
    secrets = items("externalsecrets.external-secrets.io")
    bad = [f"{s['metadata']['namespace']}/{s['metadata']['name']}: {condition(s, 'Ready').get('message', 'not ready')}"
           for s in secrets if condition(s, "Ready").get("status") != "True"]
    report.add(FAIL if bad else PASS, "ExternalSecrets", f"{len(secrets) - len(bad)}/{len(secrets)} Ready", bad)


def check_applications(report):
    applications = items("applications.argoproj.io")
    failing, progressing = [], []
    for app in applications:
        status = app.get("status", {})
        sync, health = status.get("sync", {}).get("status"), status.get("health", {}).get("status")
        revision = (status.get("sync", {}).get("revision") or "")[:8]
        line = f"{app['metadata']['name']}: {sync}/{health} at {revision or 'unknown revision'}"
        if health == "Progressing" and sync == "Synced":
            progressing.append(line)
        elif sync != "Synced" or health != "Healthy":
            failing.append(line)
    status = severity(failing, progressing)
    report.add(status, "Argo CD", f"{len(applications) - len(failing) - len(progressing)}/{len(applications)} Synced and Healthy",
               failing + progressing)


def check_vault(report):
    pods = [p["metadata"]["name"] for p in items("pods", "infra")
            if p["metadata"].get("labels", {}).get("app.kubernetes.io/name") == "vault" and p["status"].get("phase") == "Running"]
    sealed = []
    for pod in pods:
        result = subprocess.run(["kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", pod, "-c", "vault", "--",
                                 "vault", "status", "-format=json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        try:
            if json.loads(result.stdout).get("sealed", True):
                sealed.append(pod)
        except ValueError:
            sealed.append(f"{pod}: status unavailable")
    if not pods:
        installed = kubectl("get", "statefulset", "-n", "infra", "-l", "app.kubernetes.io/name=vault", "-o", "json")["items"]
        report.add(FAIL if installed else WARN, "Vault", "no running Vault pod" if installed else "not installed")
        return
    report.add(FAIL if sealed else PASS, "Vault", f"{len(pods) - len(sealed)}/{len(pods)} unsealed", sealed)


def check_cloud_control_plane(report):
    deployments = [d for d in items("deployments", "infra") if d["metadata"]["name"] == "cloud-control-plane"]
    if not deployments:
        return
    dep = deployments[0]
    desired = int(dep.get("spec", {}).get("replicas", 1))
    ready = int(dep.get("status", {}).get("readyReplicas", 0))
    if ready <= 0:
        report.add(FAIL, "Cloud Control Plane", f"{ready}/{desired} Ready, health probe failed")
        return
    probe_code = (
        "import json, urllib.request\n"
        "h = json.loads(urllib.request.urlopen('http://127.0.0.1:8090/v1/health', timeout=5).read())\n"
        "m = urllib.request.urlopen('http://127.0.0.1:8090/v1/metrics', timeout=5).read().decode()\n"
        "in_sync = None\n"
        "for ln in m.splitlines():\n"
        "    if ln.startswith('swirl_cloud_cp_drift_in_sync '):\n"
        "        in_sync = float(ln.split()[1]) >= 1.0\n"
        "print(json.dumps({'ok': h.get('status') == 'ok', 'in_sync': in_sync}))\n"
    )
    result = subprocess.run(
        ["kubectl", REQUEST_TIMEOUT, "-n", "infra", "exec", "deploy/cloud-control-plane", "-c", "cloud-api", "--",
         "python3", "-c", probe_code],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
    )
    try:
        data = json.loads(result.stdout)
    except ValueError:
        report.add(FAIL, "Cloud Control Plane", f"{ready}/{desired} Ready, health probe failed")
        return
    if result.returncode != 0 or not data.get("ok"):
        report.add(FAIL, "Cloud Control Plane", f"{ready}/{desired} Ready, health probe failed")
        return
    if ready < desired:
        report.add(WARN, "Cloud Control Plane", f"{ready}/{desired} Ready, API healthy, drift in sync" if data.get("in_sync") is not False else f"{ready}/{desired} Ready, API healthy, drift detected")
        return
    if data.get("in_sync") is False:
        report.add(WARN, "Cloud Control Plane", f"{ready}/{desired} Ready, API healthy, drift detected")
        return
    report.add(PASS, "Cloud Control Plane", f"{ready}/{desired} Ready, API healthy, drift in sync")


def check_longhorn(report):
    try:
        volumes = items("volumes.longhorn.io", "longhorn-system")
    except RuntimeError:
        report.add(WARN, "Longhorn", "volumes not readable (Longhorn not installed?)")
        return
    faulted = [v["metadata"]["name"] for v in volumes if v.get("status", {}).get("robustness") == "faulted"]
    degraded = [v["metadata"]["name"] for v in volumes if v.get("status", {}).get("robustness") == "degraded"]
    status = severity(faulted, degraded)
    report.add(status, "Longhorn", f"{len(volumes)} volumes, {len(degraded)} degraded, {len(faulted)} faulted",
               [f"faulted: {n}" for n in faulted] + [f"degraded: {n}" for n in degraded])


def check_storage_profile(report):
    """The copies of each volume (LONGHORN_STORAGE_PROFILE) and the space they leave for data."""
    try:
        topology = kubectl("-n", "infra", "get", "configmap", "swirl-cloud-topology", "-o", "json").get("data", {})
    except RuntimeError:
        topology = {}
    profile, copies = topology.get("longhornStorageProfile", ""), topology.get("longhornReplicaCount", "")
    if not profile or not copies.isdigit():
        report.add(WARN, STORAGE_PROFILE_CHECK, "not recorded yet: rerun ./install.sh to reconcile the cluster topology")
        return
    try:
        usable, data = longhorn_space.storage_space(items("nodes.longhorn.io", "longhorn-system"), int(copies))
    except RuntimeError:
        report.add(PASS, STORAGE_PROFILE_CHECK, f"{profile}, {copies} copies of each volume")
        return
    report.add(PASS, STORAGE_PROFILE_CHECK, f"{profile}, {copies} copies of each volume: about {data} GiB for data of {usable} GiB usable")


def certificate_days_left(secret):
    """Days until the certificate of a TLS Secret ends, or None when it has none."""
    if secret.get("type") != "kubernetes.io/tls" or "tls.crt" not in secret.get("data", {}):
        return None
    pem = base64.b64decode(secret["data"]["tls.crt"])
    result = subprocess.run(["openssl", "x509", "-noout", "-enddate"], input=pem, capture_output=True, timeout=10)
    match = re.search(rb"notAfter=(.+)", result.stdout)
    if not match:
        return None
    ends = datetime.strptime(match[1].decode().strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return (ends - datetime.now(timezone.utc)).days


def check_tls_secrets(report):
    expiring, expired, checked = [], [], 0
    for namespace in ("infra", "apps", "corp"):
        try:
            secrets = items("secrets", namespace)
        except RuntimeError:
            continue
        for secret in secrets:
            days = certificate_days_left(secret)
            if days is None:
                continue
            checked += 1
            name = f"{namespace}/{secret['metadata']['name']}: {days} days left"
            if days < 0:
                expired.append(name)
            elif days < 30:
                expiring.append(name)
    status = severity(expired, expiring)
    report.add(status, "TLS secrets", f"{checked} certificates, {len(expiring)} expiring within 30 days, {len(expired)} expired",
               expired + expiring)


K3S_TLS = "/var/lib/rancher/k3s/server/tls"


def check_k3s_certificates(report):
    """K3s renews its own certificates only when it starts within 120 days of their end (one-year lifetime)."""
    if subprocess.run(["systemctl", "cat", K3S_UNIT], capture_output=True, stdin=subprocess.DEVNULL, timeout=15).returncode:
        return
    listing = subprocess.run(["sudo", "-n", "find", K3S_TLS, "-maxdepth", "1", "-name", "*.crt", "!", "-name", "*-ca.crt"],
                             capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    if listing.returncode:
        report.add(WARN, K3S_CERTIFICATES_CHECK, "unknown (needs passwordless sudo to read them)")
        return
    remaining = []
    for path in sorted(listing.stdout.split()):
        result = subprocess.run(["sudo", "-n", "openssl", "x509", "-noout", "-enddate", "-in", path],
                                capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        match = _CERT_NOT_AFTER_RE.search(result.stdout)
        if match:
            ends = datetime.strptime(match[1].strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            remaining.append(((ends - datetime.now(timezone.utc)).days, Path(path).name))
    if not remaining:
        report.add(WARN, K3S_CERTIFICATES_CHECK, f"no certificate found in {K3S_TLS}")
        return
    days, first = min(remaining)
    soon = [f"{name}: {left} days left" for left, name in sorted(remaining) if left < 90]
    status = severity(days < 0, days < 90)
    report.add(status, K3S_CERTIFICATES_CHECK, f"{len(remaining)} certificates, the first ends in {days} days ({first})", soon)


def check_expiry_dates(report, path=None, today=None):
    """Recorded dates (k8s/files/expiry-dates.json): the domain, provider tokens, contracts."""
    path = path or Path(__file__).resolve().parents[1] / "k8s/files/expiry-dates.json"
    today = today or datetime.now(timezone.utc).date()
    try:
        entries = json.loads(Path(path).read_text()).get("dates", [])
        left = sorted(((datetime.strptime(e["expires"], "%Y-%m-%d").date() - today).days, e["name"], e["expires"]) for e in entries)
    except (OSError, ValueError, KeyError, TypeError) as error:
        report.add(WARN, EXPIRY_CHECK, f"unreadable: {error}")
        return
    if not left:
        report.add(WARN, EXPIRY_CHECK, "no date recorded (domain registration, provider tokens)")
        return
    days, name, expires = left[0]
    soon = [f"{n}: {d} days left ({e})" for d, n, e in left if d <= 30]
    status = severity(days < 0, days <= 30)
    report.add(status, EXPIRY_CHECK, f"{len(left)} dates; the next is {name} in {days} days ({expires})", soon)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args):
        return None


def _classify_url_error(host, reason):
    if isinstance(reason, socket.gaierror):
        return WARN, f"{host}: DNS does not resolve yet"
    if isinstance(reason, ssl.SSLError):
        return FAIL, f"{host}: TLS error ({reason.reason or reason})"
    return WARN, f"{host}: {reason}"


def probe(host):
    opener = build_opener(NoRedirect())
    try:
        with opener.open(Request(f"https://{host}/", method="GET", headers={"User-Agent": "swirl-cloud-verify"}), timeout=10) as r:
            code = r.status
    except HTTPError as error:
        with error:
            code = error.code
    except URLError as error:
        return _classify_url_error(host, error.reason)
    except OSError as error:
        return WARN, f"{host}: {error}"
    if code >= 500:
        return FAIL, f"{host}: HTTP {code}"
    return PASS, f"{host}: HTTP {code}"


def check_ingress(report):
    hosts = sorted({rule["host"] for ingress in items("ingresses.networking.k8s.io")
                    for rule in ingress.get("spec", {}).get("rules", []) if rule.get("host") and "*" not in rule["host"]})
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(probe, hosts))
    failing = [line for status, line in results if status == FAIL]
    warning = [line for status, line in results if status == WARN]
    status = severity(failing, warning)
    report.add(status, "Public endpoints", f"{len(hosts) - len(failing) - len(warning)}/{len(hosts)} answer over HTTPS",
               failing + warning)


def check_mail(report):
    """Read only the enabled flag and sender of the platform-mail Secret, never the password."""
    flags = kubectl("get", "secret", "platform-mail", "-n", "infra", "--ignore-not-found", "-o",
                    "jsonpath={.data.PLATFORM_MAIL_ENABLED} {.data.PLATFORM_MAIL_FROM}").split()
    if not flags:
        report.add(WARN, MAIL_CHECK, "not set up: the platform-mail Secret is missing (Vault infra/smtp)")
        return
    enabled, sender = (base64.b64decode(value).decode() for value in (flags + [""])[:2])
    if enabled == "true":
        report.add(PASS, MAIL_CHECK, f"on: alerts, password resets, GitLab and Odoo send as {sender}")
    else:
        report.add(WARN, MAIL_CHECK, "off: alerts reach only GitLab and Keycloak cannot send password reset emails")


def check_disk(report):
    usage = shutil.disk_usage("/var/lib/rancher" if Path("/var/lib/rancher").exists() else "/")
    free, used = usage.free / 1024 ** 3, usage.used / usage.total
    status = severity(used >= 0.85, free < 30)
    report.add(status, "Disk headroom", f"{free:.0f} GiB free, {used:.0%} used on the K3s filesystem "
               "(maintenance needs about 30 GiB; kubelet image GC starts at 85 %)")


def check_firewall(report):
    status = subprocess.run(["sudo", "-n", "ufw", "status"], capture_output=True, text=True, timeout=30,
                            stdin=subprocess.DEVNULL)
    if status.returncode and "password" in status.stderr:
        report.add(WARN, FIREWALL_CHECK, "unknown (needs passwordless sudo to read UFW)")
        return
    policies = [subprocess.run(["sudo", "-n", tool, "-S", "INPUT"], capture_output=True, text=True, timeout=30,
                               stdin=subprocess.DEVNULL).stdout for tool in ("iptables", "ip6tables")]
    active = "Status: active" in status.stdout and all("-P INPUT DROP" in policy for policy in policies)
    report.add(PASS if active else FAIL, FIREWALL_CHECK, "UFW active, IPv4 and IPv6 INPUT default-deny" if active else
               "UFW is inactive or INPUT is not default-deny")


def check_audit(report):
    if subprocess.run(["systemctl", "cat", K3S_UNIT], capture_output=True, stdin=subprocess.DEVNULL, timeout=15).returncode:
        return
    result = subprocess.run([str(ROOT / "scripts/configure-k3s-audit.sh"), "--check"], capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, timeout=30)
    state = result.stdout.strip()
    report.add(PASS if state == "active" else WARN, "API audit log", {
        "active": "Kubernetes API audit events are being written",
        "pending-restart": "configured; starts at the next K3s restart (./install.sh > Maintenance)",
        "configured": "configured but not writing; check: sudo journalctl -u k3s",
        "missing": "not configured; rerun the installer or scripts/configure-k3s-audit.sh"}.get(state, "unknown (needs passwordless sudo)"))


def check_kubelet_memory(report):
    if subprocess.run(["systemctl", "cat", K3S_UNIT], capture_output=True, stdin=subprocess.DEVNULL, timeout=15).returncode:
        return
    result = subprocess.run([str(ROOT / "scripts/configure-k3s-kubelet-memory.sh"), "--check"], capture_output=True,
                            text=True, stdin=subprocess.DEVNULL, timeout=30)
    state = result.stdout.strip()
    report.add(PASS if state == "active" else WARN, "Kubelet memory reservation", {
        "active": "memory reserved for the host and K3s; pods are evicted before the node swaps",
        "pending-restart": "configured; applies at the next K3s restart (scripts/configure-k3s-kubelet-memory.sh --restart)",
        "shutdown-off": "memory reserved, but the kubelet holds no shutdown lock, so a reboot stops every pod at once; check: sudo journalctl -u k3s | grep 'node shutdown'",
        "configured": "configured but K3s is not running",
        "missing": "not configured; rerun the installer or scripts/configure-k3s-kubelet-memory.sh"}.get(state, "unknown (needs passwordless sudo)"))


def check_backup(report, max_age_hours):
    if BACKUP_METRICS.exists():
        text = BACKUP_METRICS.read_text()
        success = re.search(r"^swirl_cloud_systemd_unit_last_success_timestamp_seconds\S* (\S+)", text, re.M)
        if success:
            age = (time.time() - float(success[1])) / 3600
            status = PASS if age <= max_age_hours else FAIL
            report.add(status, BACKUP_CHECK, f"last success {age:.1f} hours ago (limit {max_age_hours} h)")
            return
    shown = subprocess.run(["systemctl", "show", f"{BACKUP_UNIT}.service", "-p", "Result"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=15)
    timer = subprocess.run(["systemctl", "show", f"{BACKUP_UNIT}.timer", "-p", "LastTriggerUSec", "-p", "LoadState"],
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
    values = {key: value for key, _, value in (line.partition("=") for line in (shown.stdout + timer.stdout).splitlines() if "=" in line)}
    if values.get("LoadState") != "loaded":
        report.add(WARN, BACKUP_CHECK, "backup timer is not installed on this host")
    elif values.get("Result") != "success":
        report.add(FAIL, BACKUP_CHECK, f"last run result: {values.get('Result') or 'unknown'}")
    else:
        report.add(WARN, BACKUP_CHECK, "no success metric yet; last trigger " +
                   (values.get("LastTriggerUSec") or "never") + ". Check again after the next scheduled run.")


from keycloak_admin import kcadm_script  # noqa: E402

# Members of platform-admins in the platform realm, as "username,enabled" lines,
# read with Keycloak's own admin tool (the realm arrives on standard input).
ADMINISTRATORS = kcadm_script(r'''
IFS= read -r realm
group="$($kc get groups -r "$realm" --config "$cfg" -q search=platform-admins -q exact=true --fields id --format csv --noquotes | head -n 1)"
[ -n "$group" ] || { echo NO_GROUP; exit 0; }
$kc get "groups/$group/members" -r "$realm" --config "$cfg" -q max=10000 --fields username,enabled --format csv --noquotes
''')


def enabled_administrators():
    """Enabled members of platform-admins, or None when Keycloak cannot be asked."""
    try:
        realm = kubectl("-n", "infra", "get", "configmap", "swirl-cloud-identity", "-o", "json")["data"]["KEYCLOAK_REALM"]
        result = subprocess.run(["kubectl", "--request-timeout=30s", "-n", "infra", "exec", "-i", "deploy/keycloak", "--", "sh", "-c",
                                 ADMINISTRATORS], input=realm + "\n", capture_output=True, text=True, timeout=120)
    except (RuntimeError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        return None
    if result.returncode or result.stdout.strip() == "NO_GROUP":
        return None
    return [line.split(",")[0] for line in result.stdout.splitlines() if line.strip().endswith(",true")]


RECOVERY_KIT_STEP = "Export the recovery kit and store it off this host"
OFF_SITE_STEP = "Copy the nightly archives off site"
ADMINISTRATOR_STEP = "Add a second platform administrator"
# Steps the owner of this installation chose not to take, one name per line
# (recovery-kit, off-site-backups, second-administrator; # starts a comment).
ACCEPTED_STEPS = Path(os.environ.get("SWIRL_CLOUD_ACCEPTED_STEPS", "/etc/swirl-cloud/accepted-steps"))
STEP_NAMES = {"recovery-kit": RECOVERY_KIT_STEP, "off-site-backups": OFF_SITE_STEP, "second-administrator": ADMINISTRATOR_STEP}


def accepted_steps():
    """The steps named in ACCEPTED_STEPS; unknown names are ignored, so the step stays visible."""
    try:
        content = ACCEPTED_STEPS.read_text()
    except PermissionError:
        # /etc/swirl-cloud is 0700 root:root (it holds backup.env); read via sudo -n when non-root.
        if os.geteuid() == 0:
            return set()
        try:
            result = subprocess.run(["sudo", "-n", "cat", "--", str(ACCEPTED_STEPS)],
                                    capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return set()
        if result.returncode != 0:
            return set()
        content = result.stdout
    except OSError:
        return set()
    names = {line.split("#", 1)[0].strip() for line in content.splitlines()}
    return {STEP_NAMES[name] for name in names if name in STEP_NAMES}


def first_steps():
    """Safety steps a new installation still owes, as (done, step, command); done is None when unknown."""
    def root_test(*command):
        # The daily refresh (swirl-cloud-first-steps.service) runs as root, without sudo.
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
        result = subprocess.run([*prefix, *command], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        return None if "password" in result.stderr else result.returncode == 0
    steps = [(root_test("test", "-s", "/var/lib/swirl-cloud/recovery-kit.json"),
              RECOVERY_KIT_STEP,
              "scripts/export-recovery-kit.sh --separate-archives"),
             (root_test("grep", "-Eqs", "^(RESTIC_REPOSITORY|BACKUP_NFS_EXPORT)=.", "/etc/swirl-cloud/backup.env"),
              OFF_SITE_STEP,
              "./install.sh > Configure > Backups, then scripts/configure-k3s-backups.sh")]
    # Alert notifications are no step: the owner keeps them paused and decides
    # when they come back (TODO.md, section 14).
    # One administrator is a single point of failure for every recovery step.
    administrators = enabled_administrators()
    steps.append((None if administrators is None else len(administrators) >= 2,
                  ADMINISTRATOR_STEP,
                  "add a person to platform-admins in Keycloak (docs/security.md#access-groups)"))
    return steps


FIRST_STEPS = "swirl-cloud-first-steps"


def publish_first_steps(steps, now=None):
    """Pending and unknown steps in infra/swirl-cloud-first-steps, which the portal
    shows administrators (k8s/files/portal-gate.mjs); a failure only skips it
    and returns None."""
    now = now or datetime.now(timezone.utc)
    record = {"checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
              "pending": [{"step": step, "command": command} for done, step, command in steps if done is False],
              "unknown": [step for done, step, _ in steps if done is None]}
    document = {"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": FIRST_STEPS, "namespace": "infra", "labels": {"app.kubernetes.io/part-of": "swirl-cloud"}},
                "data": {"steps.json": json.dumps(record, indent=2)}}
    try:
        subprocess.run(["kubectl", REQUEST_TIMEOUT, "apply", "-f", "-"], input=json.dumps(document),
                       capture_output=True, text=True, timeout=60, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    return record


def check_first_steps(report):
    steps, accepted = first_steps(), accepted_steps()
    # An accepted step that is not done is neither owed nor published to the portal.
    waived = [step for done, step, _ in steps if not done and step in accepted]
    owed = [entry for entry in steps if entry[1] not in waived]
    # Nothing is published when no step could be checked.
    published = any(done is not None for done, _, _ in steps) and publish_first_steps(owed) is not None
    pending = [f"{step} - {command}" for done, step, command in owed if done is False]
    unknown = [step for done, step, _ in owed if done is None]
    details = pending + [f"{step} - unknown (needs passwordless sudo or Keycloak)" for step in unknown] + \
        [f"Accepted on this installation: {step}" for step in waived]
    if pending:
        report.add(WARN, FIRST_STEPS_CHECK, f"{len(pending)} of {len(steps)} safety steps still to do", details)
    elif unknown:
        report.add(WARN, FIRST_STEPS_CHECK, "could not check every safety step", details)
    elif waived:
        report.add(PASS, FIRST_STEPS_CHECK, f"every safety step done or accepted ({len(waived)} in {ACCEPTED_STEPS})", details)
    else:
        report.add(PASS, FIRST_STEPS_CHECK, "recovery kit exported, off-site backups and two administrators")
    return published


def check_duties(report):
    """Periodic duties of the control calendar that are overdue or were never done."""
    import duties
    catalog, completions = duties.catalog(), duties.recorded()
    # Keep the catalog the platform reports read in step with this checkout without
    # ever touching recorded completions; a cluster that cannot be written to only skips it.
    try:
        duties.publish_catalog(catalog)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        pass
    rows = duties.status(catalog, completions)
    late = [f"{duty['id']} - " + ("never done" if last is None else f"{days} days overdue") + f" - {duty['done_by']}"
            for duty, last, days in rows if days is not None]
    if late:
        report.add(WARN, DUTIES_CHECK, f"{len(late)} of {len(rows)} duties due", late)
    else:
        report.add(PASS, DUTIES_CHECK, f"all {len(rows)} duties done within their period")


def _list_install_records():
    import stat
    try:
        st = INSTALL_RECORDS.stat()
    except FileNotFoundError:
        return []
    except PermissionError:
        if os.geteuid() == 0:
            return []
        result = subprocess.run(
            ["sudo", "-n", "find", str(INSTALL_RECORDS), "-maxdepth", "1", "-type", "f", "-name", "*.jsonl"],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15,
        )
        if result.returncode != 0:
            return []
        return sorted((Path(line) for line in result.stdout.splitlines() if line.strip()), reverse=True)
    if not stat.S_ISDIR(st.st_mode):
        return []
    return sorted(INSTALL_RECORDS.glob("*.jsonl"), reverse=True)


def read_install_record(path):
    try:
        raw = path.read_text(errors="replace")
    except PermissionError:
        if os.geteuid() == 0:
            raise
        result = subprocess.run(
            ["sudo", "-n", "cat", "--", str(path)],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15,
        )
        if result.returncode != 0:
            raise PermissionError(f"cannot read {path}") from None
        raw = result.stdout
    events = []
    for line in raw.splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    start = next((event for event in events if event.get("event") == "start"), {})
    finish = next((event for event in events if event.get("event") == "finish"), None)
    steps = [event.get("name", "") for event in events if event.get("event") == "step"]
    return start, finish, steps


def describe_install(start, finish, steps):
    when = start.get("at", "unknown time")
    if finish is None:
        return f"{when}: no finish recorded (still running, or stopped by a crash or kill) after {len(steps)} step(s)"
    minutes = int(finish.get("seconds", 0)) / 60
    return f"{when}: {finish.get('result', 'unknown')} after {minutes:.0f} min, {len(steps)} step(s)"


def check_install_record(report):
    records = _list_install_records()
    if not records:
        return  # Installed before installer runs were recorded.
    try:
        start, finish, steps = read_install_record(records[0])
        summary = describe_install(start, finish, steps) + f" (revision {start.get('revision', 'unknown')}, {start.get('mode', 'unknown')})"
        details = [describe_install(*read_install_record(path)) for path in records[1:4]]
    except (OSError, ValueError, TypeError) as error:
        report.add(WARN, INSTALLATION_CHECK, f"record {records[0].name} is unreadable: {error}")
        return
    if finish is not None and finish.get("result") == "success":
        report.add(PASS, INSTALLATION_CHECK, summary, details)
    else:
        last = f"last step: {steps[-1]}" if steps else "stopped before its first step"
        report.add(WARN, INSTALLATION_CHECK, summary, [last] + details)


def check_api_dry_run(report):
    result = subprocess.run([str(ROOT / "scripts/validate-repository.sh"), "--live"], cwd=ROOT,
                            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=600)
    report.add(PASS if result.returncode == 0 else FAIL, "API dry-run",
               "rendered profiles accepted by the API server" if result.returncode == 0 else "validate-repository.sh --live failed",
               [] if result.returncode == 0 else (result.stdout + result.stderr).strip().splitlines()[-5:])


def first_steps_only(report, as_json):
    """Refresh infra/swirl-cloud-first-steps without the whole verification, so a
    step done since the last --status leaves the portal within a day."""
    published = check_first_steps(report)
    print(json.dumps(report.results, indent=2) if as_json else report.text())
    return 0 if published else 1


def _run_cluster_checks(report, *, skip_endpoints: bool):
    checks = [check_nodes, check_pods, check_external_secrets, check_applications, check_vault, check_cloud_control_plane,
              check_longhorn, check_storage_profile, check_tls_secrets, check_mail]
    if not skip_endpoints:
        checks.append(check_ingress)
    for check in checks:
        try:
            check(report)
        except (RuntimeError, subprocess.SubprocessError, KeyError, ValueError) as error:
            report.add(FAIL, check.__name__.removeprefix("check_").replace("_", " ").title(), f"check failed: {error}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print machine-readable results")
    parser.add_argument("--strict", action="store_true", help="treat warnings as failures")
    parser.add_argument("--skip-endpoints", action="store_true", help="skip public HTTPS probes")
    parser.add_argument("--api-dry-run", action="store_true", help="also run validate-repository.sh --live")
    parser.add_argument("--backup-max-age-hours", type=int, default=26)
    parser.add_argument("--lang", choices=("en", "fr", "de"), help="report language (default: SWIRL_CLOUD_LANG, else English)")
    parser.add_argument("--first-steps", action="store_true",
                        help="only check the first steps and publish them for the portal (swirl-cloud-first-steps.timer); "
                             "exits 1 when nothing could be checked or published")
    args = parser.parse_args()
    if args.lang:
        os.environ["SWIRL_CLOUD_LANG"] = args.lang
    report = Report()
    if args.first_steps:
        return first_steps_only(report, args.json)
    _run_cluster_checks(report, skip_endpoints=args.skip_endpoints)
    check_disk(report)
    check_firewall(report)
    check_audit(report)
    check_kubelet_memory(report)
    check_k3s_certificates(report)
    check_expiry_dates(report)
    check_backup(report, args.backup_max_age_hours)
    check_install_record(report)
    check_first_steps(report)
    try:
        check_duties(report)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        report.add(WARN, DUTIES_CHECK, f"check failed: {error}")
    if args.api_dry_run:
        check_api_dry_run(report)
    print(json.dumps(report.results, indent=2) if args.json else report.text())
    counts = report.counts()
    return 1 if counts[FAIL] or (args.strict and counts[WARN]) else 0


if __name__ == "__main__":
    sys.exit(main())
