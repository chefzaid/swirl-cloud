"""Host preflight and credential checks for the installer TUI.

Every check is read-only. Credentials are sent only to their own provider API,
in request headers, and never appear in results.
"""
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from install_inputs import resolve
from platform_mail import MailError, check, default_port

PASS, WARN, FAIL, INFO = "PASS", "WARN", "FAIL", "INFO"
GIB = 1024 ** 3
BEARER = "Bearer "
MAX_API_BYTES = 4 * 1024 * 1024
MAX_ERR_BYTES = 65_536


def command(*args, timeout=10):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def unit_exists(name):
    return command("systemctl", "cat", name)[0] == 0


def os_release():
    try:
        lines = Path("/etc/os-release").read_text().splitlines()
    except OSError:
        return {}
    return {key: value for key, sep, value in (line.partition("=") for line in lines) if sep}


def reachable(url):
    try:
        with urlopen(Request(url, method="HEAD", headers={"User-Agent": "swirl-cloud-preflight"}), timeout=8):
            return True
    except HTTPError as error:
        error.close()
        return True  # Any HTTP answer proves egress and TLS.
    except (OSError, ValueError):
        return False


def tier(amount, recommended, minimum):
    """PASS from the recommended amount, WARN from the minimum, FAIL below it."""
    if amount >= recommended:
        return PASS
    return WARN if amount >= minimum else FAIL


def platform_settings(root):
    """config/platform.env as the installer sources it."""
    settings = {}
    for line in (Path(root) / "config/platform.env").read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep and not key.startswith("#"):
            settings[key.strip()] = value.strip()
    return settings


def supported(root):
    """The tested systems and architectures in config/platform.env, as the installer reads them."""
    settings = platform_settings(root)
    return ([s for s in settings.get("SUPPORTED_SYSTEMS", "").split(",") if s],
            [a for a in settings.get("SUPPORTED_ARCHITECTURES", "").split(",") if a])


UNTESTED = "the installer refuses it unless you choose Install anyway (--allow-untested-system)"
# Checks whose failure the installer refuses on a first installation unless --allow-undersized-host.
SIZE_CHECKS = ("CPU", "Memory", "Free disk")


def sizes(root):
    """{"CPUS"|"MEMORY_GIB"|"FREE_DISK_GIB": (minimum, recommended)} from config/platform.env,
    which scripts/lib/host-size.sh reads too."""
    settings = platform_settings(root)
    return {name: (int(settings[f"MINIMUM_{name}"]), int(settings[f"RECOMMENDED_{name}"]))
            for name in ("CPUS", "MEMORY_GIB", "FREE_DISK_GIB")}


def system_checks(root=Path(__file__).resolve().parents[2]):
    """The operating system, architecture, sudo, CPUs, memory and free disk."""
    results = []
    info = os_release()
    name = info.get("PRETTY_NAME", "unknown").strip('"')
    systems, architectures = supported(root)
    system = f"{info.get('ID', 'unknown').strip(chr(34))}-{info.get('VERSION_ID', 'unknown').strip(chr(34))}"
    results.append((PASS, "Operating system", name) if system in systems else
                   (FAIL, "Operating system", f"{name}: tested on {', '.join(systems)} only; {UNTESTED}"))
    machine = platform.machine()
    results.append((PASS, "Architecture", machine) if machine in architectures else
                   (FAIL, "Architecture", f"{machine}: tested on {', '.join(architectures)} only; {UNTESTED}"))
    code, _ = command("sudo", "-n", "true")
    results.append((PASS, "sudo", "passwordless") if code == 0 else
                   (WARN, "sudo", "will ask for your password when the installation starts"))
    size = sizes(root)
    cpus = os.cpu_count() or 0
    minimum, recommended = size["CPUS"]
    results.append((tier(cpus, recommended, minimum), "CPU", f"{cpus} cores ({recommended}+ recommended)"))
    memory = next((int(line.split()[1]) * 1024 for line in Path("/proc/meminfo").read_text().splitlines()
                   if line.startswith("MemTotal:")), 0)
    minimum, recommended = size["MEMORY_GIB"]
    results.append((tier(memory, recommended * GIB, minimum * GIB), "Memory",
                    f"{memory / GIB:.0f} GiB ({recommended}+ GiB recommended for every platform service)"))
    free = shutil.disk_usage("/var/lib" if Path("/var/lib").exists() else "/").free
    minimum, recommended = size["FREE_DISK_GIB"]
    results.append((tier(free, recommended * GIB, minimum * GIB), "Free disk",
                    f"{free / GIB:.0f} GiB under /var/lib ({recommended}+ GiB recommended)"))
    return results


def k3s_check():
    """K3s already on this host, or else whether the ports it needs are free."""
    if unit_exists("k3s-agent.service"):
        return (FAIL, "K3s", "this host is a K3s worker; run the installer on the first control plane")
    if unit_exists("k3s.service"):
        return (INFO, "K3s", "control plane already installed; reruns keep it unless you choose a reinstall")
    code, listeners = command("ss", "-ltnH")
    busy = sorted({port for line in listeners.splitlines() for port in ("80", "443", "6443")
                   if line.split()[3].rsplit(":", 1)[-1] == port}) if code == 0 else []
    return ((WARN, "Ports", "already in use: " + ", ".join(busy)) if busy else
            (PASS, "Ports", "80, 443 and 6443 are free"))


def domain_check(domain):
    try:
        socket.getaddrinfo(domain, 443)
        return (INFO, "Domain", f"{domain} resolves")
    except OSError:
        return (INFO, "Domain", f"{domain} does not resolve yet; Cloudflare setup can create the zone")


def _clock_and_egress_checks():
    _code, synced = command("timedatectl", "show", "-p", "NTPSynchronized", "--value")
    clock = (PASS if synced == "yes" else WARN, "Clock", "synchronized" if synced == "yes" else
             "not NTP-synchronized; certificates and etcd need accurate time")
    targets = {"K3s releases": "https://github.com", "container images": "https://registry-1.docker.io/v2/",
               "Helm releases": "https://get.helm.sh"}
    unreachable = [label for label, url in targets.items() if not reachable(url)]
    egress = (FAIL if unreachable else PASS, "Internet egress",
              "cannot reach " + ", ".join(unreachable) if unreachable else "downloads are reachable")
    return [clock, egress]


def host_checks(root, values):
    results = system_checks(root)
    results.append(k3s_check())
    results.extend(_clock_and_egress_checks())
    for tool in ("python3", "git", "curl"):
        if not shutil.which(tool):
            results.append((FAIL, tool, "missing; install it with apt-get"))
    code, revision = command("git", "-C", str(root), "describe", "--always", "--dirty")
    results.append((INFO, "Checkout", revision if code == 0 else "not a Git checkout"))
    domain = values.get("PLATFORM_DOMAIN")
    if domain:
        results.append(domain_check(domain))
    return results


def api(url, headers, timeout=15):
    request = Request(url, headers={"User-Agent": "swirl-cloud-installer", "Accept": "application/json", **headers})
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_API_BYTES + 1)
            if len(raw) > MAX_API_BYTES:
                return 0, f"API response exceeded {MAX_API_BYTES} byte safety limit"
            return response.status, json.loads(raw or b"null")
    except HTTPError as error:
        with error:
            try:
                return error.code, json.loads(error.read(MAX_ERR_BYTES) or b"null")
            except ValueError:
                return error.code, None
    except (OSError, ValueError) as error:
        return 0, str(getattr(error, "reason", error))


def cloudflare(token, domain):
    headers = {"Authorization": BEARER + token}
    status, body = api("https://api.cloudflare.com/client/v4/user/tokens/verify", headers)
    result_obj = body.get("result") if isinstance(body, dict) else None
    if status != 200 or not isinstance(result_obj, dict) or result_obj.get("status") != "active":
        return [(FAIL, "Cloudflare token", f"not accepted (HTTP {status})")]
    results = [(PASS, "Cloudflare token", "active")]
    if domain:
        status, body = api(f"https://api.cloudflare.com/client/v4/zones?name={quote(domain)}", headers)
        zones = body.get("result") if isinstance(body, dict) and isinstance(body.get("result"), list) else []
        if zones and isinstance(zones[0], dict):
            zone = zones[0]
            acct = zone.get("account") if isinstance(zone.get("account"), dict) else {}
            results.append((PASS if zone.get("status") == "active" else WARN, "Cloudflare zone",
                            f"{domain}: {zone.get('status')} in account {acct.get('name', '?')}"))
        else:
            results.append((INFO, "Cloudflare zone", f"{domain} is not in this account yet; the installer can add it"))
    return results


def repository_check(path, status, body):
    perms = body.get("permissions") if isinstance(body, dict) else None
    admin = isinstance(perms, dict) and bool(perms.get("admin"))
    if status == 200 and admin:
        return (PASS, f"Repository {path}", "accessible with admin rights")
    if status == 200:
        return (WARN, f"Repository {path}", "readable, but sync setup needs Administration access")
    return (FAIL, f"Repository {path}", f"HTTP {status}")


def github(username, token, repositories):
    headers = {"Authorization": BEARER + token, "X-GitHub-Api-Version": "2022-11-28"}
    status, body = api("https://api.github.com/user", headers)
    if status != 200 or not isinstance(body, dict):
        return [(FAIL, "GitHub token", f"not accepted (HTTP {status})")]
    login = body.get("login", "")
    results = [(PASS if login.lower() == (username or login).lower() else WARN, "GitHub token",
                f"authenticates as {login}" + ("" if login.lower() == (username or login).lower() else f", not {username}"))]
    for repository in filter(None, (repositories or "").split(",")):
        path = repository if "/" in repository else f"{username or login}/{repository}"
        status, body = api(f"https://api.github.com/repos/{quote(path)}", headers)
        results.append(repository_check(path, status, body))
    return results


def tailscale(token, tailnet):
    status, _ = api(f"https://api.tailscale.com/api/v2/tailnet/{quote(tailnet or '-')}/devices?fields=default",
                    {"Authorization": BEARER + token})
    return [(PASS, "Tailscale token", "can list tailnet devices") if status == 200 else
            (FAIL, "Tailscale token", f"not accepted (HTTP {status})")]


def smtp_relay(values):
    """Log in to the platform mail relay and offer the sender; nothing is sent."""
    tls = values.get("PLATFORM_MAIL_TLS") or "ssl"
    sender = values.get("PLATFORM_MAIL_FROM") or f"cloud@{values.get('PLATFORM_DOMAIN') or 'localhost'}"
    relay = {"host": values.get("PLATFORM_MAIL_HOST", ""), "port": values.get("PLATFORM_MAIL_PORT") or default_port(tls),
             "tls": tls, "username": values.get("PLATFORM_MAIL_USERNAME", ""), "sender": sender}
    try:
        check(relay, values["PLATFORM_MAIL_PASSWORD"])
    except MailError as error:
        return [(FAIL, "SMTP relay", str(error))]
    return [(PASS, "SMTP relay", f"login and sender {sender} accepted")]


def credential_checks(values):
    # Secrets may come from protected files (NAME_FILE); test those too. Unreadable
    # files are left to Review, which reports them.
    values, _ = resolve(values)
    results = []
    if values.get("CLOUDFLARE_API_TOKEN"):
        results += cloudflare(values["CLOUDFLARE_API_TOKEN"], values.get("PLATFORM_DOMAIN"))
    if values.get("GITHUB_ADMIN_TOKEN"):
        results += github(values.get("GITHUB_USERNAME"), values["GITHUB_ADMIN_TOKEN"], values.get("GITHUB_REPOSITORIES"))
    if values.get("TAILSCALE_API_TOKEN"):
        results += tailscale(values["TAILSCALE_API_TOKEN"], values.get("TAILSCALE_TAILNET"))
    if values.get("PLATFORM_MAIL_PASSWORD") and values.get("PLATFORM_MAIL_HOST"):
        results += smtp_relay(values)
    for name, label in (("OVH_APPLICATION_SECRET", "OVHcloud API keys"), ("BACKUP_S3_SECRET_KEY", "S3 backup keys")):
        if values.get(name):
            results.append((INFO, label, "checked by the installer when it runs (requests must be signed)"))
    return results or [(INFO, "Credentials", "no Cloudflare, GitHub, Tailscale or SMTP credentials entered yet")]


def render(results):
    return "\n".join(f"[{status}] {title}: {detail}" for status, title, detail in results)
