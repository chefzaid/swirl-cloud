#!/usr/bin/env python3
"""Swirl Cloud setup hub, started by ./install.sh.

Explains what will be installed, checks this host and the entered credentials,
collects the installation inputs (express or advanced) into a 0600 input file,
runs the installer engine with a log, verifies the result, and hands over to
node enrollment and repository import. Reruns load the saved file as defaults.
"""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import secrets
import string
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import longhorn_space  # noqa: E402
from install_inputs import (FILE_SUFFIX, INPUTS, SCHEMA_VERSION, SECTIONS, TRUE, VERSION_KEY, InputError,  # noqa: E402
                            applies, check_value, parse, read, read_secret_file, resolve, validate, write)
from tui_checks import FAIL, SIZE_CHECKS, credential_checks, host_checks, render, unit_exists  # noqa: E402
from tui_dialog import Cancelled, Dialog  # noqa: E402
from tui_i18n import set_language  # noqa: E402
from install_plan import plan, render as render_plan  # noqa: E402

STATE = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "swirl-cloud"
DEFAULT_OUTPUT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "swirl-cloud/install.env"
ENGINE = ROOT / "install-control-plane.sh"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
GITHUB_URL = "https://github.com/"
K3S_UNIT = "k3s.service"
ADD_SERVERS = "Add servers"
# ask_secret's outcomes besides a typed value: the input is settled, or is asked again.
SETTLED, AGAIN = object(), object()

OVERVIEW = """Swirl Cloud turns this server into a private cloud:

  Cluster     K3s, Longhorn storage, Traefik ingress, optional extra servers
  Security    Vault + External Secrets, Keycloak SSO, Cloudflare DNS/TLS/Access,
              host firewall, Fail2ban/CrowdSec on internet-exposed servers
  Data        PostgreSQL, Kafka, Redis and MongoDB shared by applications
  Delivery    GitLab with CI runners and registry, Argo CD, SonarQube
  Operations  Prometheus, Grafana, Elasticsearch/Kibana, Homepage portal,
              nightly backups (optionally encrypted in S3)
  Business    Odoo ERP (scope "apps")

Steps: Check this host -> Configure (express or advanced) -> Test credentials
-> Install. Answers are saved to the input file shown at the top; nothing
changes on the host until you choose Install."""

GUIDES = """Files and commands

  Input file     {output}
  Logs           {logs}
  Setup hub      ./install.sh
  Unattended     ./install.sh --env-file FILE
  Validate file  ./install.sh --env-file FILE --validate-only
  Status         ./install.sh --status
  Rerun plan     ./install.sh --plan [--env-file FILE]
  Support bundle ./install.sh --support-bundle
  Compliance     ./install.sh --compliance [--evidence-pack]
  Access review  ./install.sh --access-review [--output-dir DIR]
  Incident       ./install.sh --incident-report --start TIME [--aware TIME]

Guides

  docs/deployment.md                     installation, inputs, Ansible
  docs/guides/node-enrollment.md         adding servers, private transport
  docs/guides/repository-onboarding.md   importing and deploying repositories
  docs/operations.md                     day-2 operations, backups, incidents
  docs/security.md                       administrator sign-in, recovery credentials
  docs/dns.md                            Cloudflare token permissions"""


# ---------------------------------------------------------------- input file

def load_values(output):
    if output.exists():
        try:
            return read(output), "loaded from the input file"
        except InputError:
            values = {k: v for k, v in parse(output.read_text())[0].items() if k != VERSION_KEY}
            return values, "loaded from the input file (has problems; see Review)"
    try:
        result = subprocess.run([sys.executable, str(ROOT / "scripts/platform-identity.py"), "--discover"],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        installed = json.loads(result.stdout) if result.returncode == 0 else {}
    except (OSError, subprocess.SubprocessError, ValueError):
        installed = {}
    known = {item.name for item in INPUTS}
    values = {key: value for key, value in installed.items() if key in known and value}
    return values, "identity loaded from the running installation" if values else "new configuration"


def problems_of(values):
    return validate({**values, VERSION_KEY: str(SCHEMA_VERSION)})


def generate_password(length=24):
    alphabet = string.ascii_letters + string.digits + "!#%+-=?@_"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in value) and any(c.isupper() for c in value)
                and any(c.isdigit() for c in value) and any(not c.isalnum() for c in value)):
            return value


# ---------------------------------------------------------------- questions

def describe(item):
    return item.prompt + (f"\n\n{item.help}" if item.help else "")


def choice_notes(item):
    """A line beside each option: for the storage profile, what it survives and,
    on an installed cluster, how much data fits in its disks."""
    if item.name != "LONGHORN_STORAGE_PROFILE":
        return {}
    return longhorn_space.profile_notes(longhorn_space.live_nodes())


def secret_options(item, current, reference):
    options = [("enter", "Type the value")]
    if item.name.endswith("PASSWORD"):
        options.append(("generate", "Generate a strong password"))
    options.append(("file", "Read it from a protected file (keeps it out of the input file)"))
    if current or reference:
        options.append(("keep", "Keep the current " + ("file: " + reference if reference else "value")))
    return options


def secret_file(dialog, item, values, reference):
    path = dialog.text(f"Path of the file holding {item.prompt}.\n\nOne line, owned by you, mode 600.", reference)
    value, problem = read_secret_file(path) if path else (None, "a path is required")
    error = problem or (check_value(item, value) and "its content " + check_value(item, value))
    if error:
        dialog.message(f"{path}: {error}.", 8)
        return AGAIN
    values.pop(item.name, None)
    values[item.name + FILE_SUFFIX] = path
    return SETTLED


def generated_secret(dialog, item, values):
    value = generate_password()
    dialog.private(f"{item.prompt}:\n\n    {value}\n\nRecord it in your password manager now. "
                   "It is saved in the input file and not shown again.")
    values.pop(item.name + FILE_SUFFIX, None)
    values[item.name] = value
    return SETTLED


def typed_secret(dialog, item, current):
    keep = "\n\nLeave empty to keep the current value." if current else ""
    value = dialog.password(describe(item) + keep)
    if not value and current:
        return SETTLED
    if value and dialog.password("Confirm: " + item.prompt) != value:
        dialog.message("The values do not match. Try again.", 8)
        return AGAIN
    return value


def ask_secret(dialog, item, values, current):
    """A typed secret, or SETTLED once kept, read from a file or generated, or AGAIN."""
    reference = values.get(item.name + FILE_SUFFIX, "")
    choice = dialog.menu(describe(item), secret_options(item, current, reference), "keep" if current or reference else "enter")
    if choice == "keep":
        return SETTLED
    if choice == "file":
        return secret_file(dialog, item, values, reference)
    if choice == "generate":
        return generated_secret(dialog, item, values)
    return typed_secret(dialog, item, current)


def answer(dialog, item, values, current):
    if item.kind == "bool":
        return "true" if dialog.yes_no(describe(item), (current or item.default or "false").lower() in TRUE) else "false"
    if item.kind == "choice":
        notes = choice_notes(item)
        return dialog.menu(describe(item), [(choice, notes.get(choice, "")) for choice in item.choices],
                           current or item.default or None)
    if item.secret:
        return ask_secret(dialog, item, values, current)
    hint = "" if item.required else "\n\nLeave empty for the default."
    return dialog.text(describe(item) + hint, current or item.default)


def ask(dialog, item, values):
    """Ask one input until it is valid; an empty answer leaves it unset."""
    current = values.get(item.name, "")
    while True:
        value = answer(dialog, item, values, current)
        if value is SETTLED:
            return
        if value is AGAIN:
            continue
        error = check_value(item, value) if value else None
        if error:
            dialog.message(f"{item.prompt}: {error}.", 8)
            continue
        if value:
            values[item.name] = value
            values.pop(item.name + FILE_SUFFIX, None)
        else:
            values.pop(item.name, None)
        return


def walk(dialog, values, items):
    for item in items:
        if applies(item, values):
            ask(dialog, item, values)


def github_remote():
    for remote in ("github", "origin"):
        try:
            result = subprocess.run(["git", "-C", str(ROOT), "remote", "get-url", remote],
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            continue
        url = result.stdout.strip().replace("git@github.com:", GITHUB_URL)
        url = url.replace("ssh://git@github.com/", GITHUB_URL)
        if result.returncode == 0 and url.startswith(GITHUB_URL) and url.endswith(".git"):
            return url
    return ""


def express(dialog, values):
    dialog.message(OVERVIEW + "\n\nExpress asks only what a default installation needs. "
                   "Change anything later under Advanced.")
    if "GITOPS_REPOSITORY_URL" not in values and github_remote():
        values["GITOPS_REPOSITORY_URL"] = github_remote()
    for section in SECTIONS:
        items = [item for item in INPUTS if item.section == section and item.express]
        if section == "Nodes":
            more = int(values.get("CLUSTER_NODE_COUNT") or 1) > 1
            if not dialog.yes_no("Add more servers to this cluster during installation?\n\nChoose No for one "
                                 "server; you can add servers later from the main menu.", more):
                for item in items:
                    values.pop(item.name, None)
                continue
        walk(dialog, values, items)
    problems = problems_of(values)
    dialog.message("Express configuration complete." + (
        "\n\nStill missing or invalid:\n" + "\n".join(f"- {p}" for p in problems) if problems else
        "\n\nNext: Test credentials, then Install."), 16)


def advanced(dialog, values):
    while True:
        try:
            choice = dialog.menu("Each section walks every input that applies to your answers.",
                                 [(str(n), section) for n, section in enumerate(SECTIONS, 1)])
        except Cancelled:
            return
        if choice.isdigit() and 1 <= int(choice) <= len(SECTIONS):
            try:
                walk(dialog, values, [item for item in INPUTS if item.section == SECTIONS[int(choice) - 1]])
            except Cancelled:
                continue


def review(values):
    lines = []
    for section in SECTIONS:
        entries = [(item, values[item.name]) for item in INPUTS if item.section == section and values.get(item.name)]
        if entries or any(values.get(i.name + FILE_SUFFIX) for i in INPUTS if i.section == section and i.secret):
            lines.append(f"[{section}]")
            lines += [f"  {item.name} = {'(set)' if item.secret else value}" for item, value in entries]
            lines += [f"  {item.name} = (file {values[item.name + FILE_SUFFIX]})" for item in INPUTS
                      if item.section == section and item.secret and values.get(item.name + FILE_SUFFIX)]
    problems = problems_of(values)
    lines += ["", "Problems:" if problems else "No problems found."] + [f"  - {p}" for p in problems]
    return "\n".join(lines)


# ---------------------------------------------------------------- actions

class Redactor:
    """Replace known secret values in log output, even when split across chunks."""

    def __init__(self, secrets):
        self.secrets = sorted({s for s in secrets if len(s) >= 6}, key=len, reverse=True)
        self.keep = max((len(s) for s in self.secrets), default=1) - 1
        self.pending = ""

    def feed(self, text, final=False):
        text = self.pending + text
        for secret in self.secrets:
            text = text.replace(secret, "[redacted]")
        if final or not self.keep:
            self.pending = ""
            return text
        self.pending, text = text[-self.keep:], text[:-self.keep]
        return text


def secret_values(values):
    resolved, _ = resolve(values)
    return [resolved[item.name] for item in INPUTS if item.secret and resolved.get(item.name)]


REDACT = []


def run_logged(title, command, env=None, stdin_data=None):
    """Run a command on the terminal; its output is also saved to a private log.

    stdin_data (for example a password) is written to the process's stdin and
    never placed in arguments, the environment or the log."""
    logs = STATE / "logs"
    logs.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_path = logs / f"{datetime.now():%Y%m%d-%H%M%S}-{title.lower().replace(' ', '-')}.log"
    descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    subprocess.run(["clear"])
    print(f"== {title} ==\nLog: {log_path}\n", flush=True)
    redactor = Redactor(REDACT + ([stdin_data.strip()] if stdin_data else []))
    with os.fdopen(descriptor, "wb") as log:
        process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.PIPE if stdin_data is not None else None,
                                   env={**os.environ, **(env or {})})
        try:
            if stdin_data is not None:
                try:
                    process.stdin.write(stdin_data.encode())
                except BrokenPipeError:
                    pass
                finally:
                    process.stdin.close()
            while chunk := os.read(process.stdout.fileno(), 4096):
                sys.stdout.buffer.write(chunk)
                sys.stdout.flush()
                log.write(redactor.feed(ANSI.sub("", chunk.decode(errors="replace"))).encode())
                # Keep the log current: it can be followed during a long run, and the
                # last lines (usually the error) survive if the hub itself is killed.
                log.flush()
            log.write(redactor.feed("", final=True).encode())
            code = process.wait()
        finally:
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    record = {"title": title, "code": code, "log": str(log_path), "finished": f"{datetime.now():%Y-%m-%d %H:%M}"}
    last_run = STATE / "last-run.json"
    if not last_run.is_symlink():
        last_run.write_text(json.dumps(record))
    input(f"\n{title} finished with exit code {code}. Press Enter to return to the menu...")
    return code, log_path


def tail(path, lines=25):
    return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])


def save(dialog, values, output):
    problems = problems_of(values)
    if problems:
        dialog.message("Fix these first (Review lists them too):\n\n" + "\n".join(f"- {p}" for p in problems))
        return False
    write(output, values)
    check = subprocess.run([str(ENGINE), "--env-file", str(output), "--validate-only"],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if check.returncode:
        dialog.message(f"Saved {output}, but the installer rejected it:\n\n" + ANSI.sub("", check.stdout + check.stderr))
        return False
    return True


def verify_report():
    result = subprocess.run([sys.executable, str(ROOT / "scripts/verify-platform.py")],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
    return result.returncode, result.stdout + result.stderr


def install(dialog, values, output):
    if not save(dialog, values, output):
        return
    failures = [check for check in host_checks(ROOT, values) if check[0] == FAIL]
    if failures and not dialog.yes_no("This host has blocking problems:\n\n" + render(failures) +
                                      "\n\nInstall anyway?", False):
        return
    dialog.message("What the next run will do\n\n" + render_plan(plan(ROOT, values, STATE)))
    if not dialog.yes_no("Install or update the platform now?\n\nThis changes this host: packages, firewall, "
                         "K3s and every selected platform service. A first installation takes 30-60 minutes. "
                         "Reruns keep existing data.", False, "Install", "Cancel"):
        return
    # Confirmed despite an untested system or a host below the minimum size: the
    # installer would refuse it otherwise.
    untested = ["--allow-untested-system"] if any(c[1] in ("Operating system", "Architecture") for c in failures) else []
    undersized = ["--allow-undersized-host"] if any(c[1] in SIZE_CHECKS for c in failures) else []
    code, log = run_logged("Install", [str(ENGINE), "--env-file", str(output), *untested, *undersized])
    if code:
        dialog.message(f"The installation stopped (exit code {code}). Last lines:\n\n{tail(log)}\n\nFull log: {log}")
        return
    status, report = verify_report()
    dialog.message(("Installation complete and verified.\n\n" if status == 0 else
                    "Installation finished, but verification found problems:\n\n") + report + f"\n\nLog: {log}")


def transport_environment(values):
    names = ("TAILSCALE_API_TOKEN", "TAILSCALE_TAILNET", "TAILSCALE_MESH_NAME", "OVH_API_ENDPOINT",
             "OVH_APPLICATION_KEY", "OVH_APPLICATION_SECRET", "OVH_CONSUMER_KEY", "OVH_VRACK_SERVICE_NAME")
    return {name: values[name] for name in names if values.get(name)}


def add_servers(dialog, values):
    choice = dialog.menu(ADD_SERVERS, [
        ("control-plane", "Enroll new control planes from this server over SSH"),
        ("worker", "Enroll new workers from this server over SSH"),
        ("join", "Join THIS machine to an existing cluster")])
    if choice == "join":
        role = dialog.menu("Role of this machine", [("worker", "Worker"), ("control-plane", "Control plane")])
        command = [str(ROOT / "add-node.sh"), "--role", role, "--mode", "local"]
    else:
        if not unit_exists(K3S_UNIT):
            dialog.message("Install the platform on this server first; it enrolls the new servers.", 8)
            return
        command = [str(ROOT / "add-node.sh"), "--role", choice, "--mode", "remote"]
        if values.get("K3S_NODE_TRANSPORT"):
            command += ["--transport", values["K3S_NODE_TRANSPORT"]]
    code, log = run_logged(ADD_SERVERS, command, transport_environment(values))
    if code:
        dialog.message(f"Enrollment stopped (exit code {code}). Last lines:\n\n{tail(log)}\n\nLog: {log}")


def import_repositories(dialog, values):
    if not unit_exists(K3S_UNIT):
        dialog.message("Install the platform first; repositories are imported into its GitLab.", 8)
        return
    names = ("REPOSITORY_SOURCE", "GITLAB_PROJECTS", "GITHUB_USERNAME", "GITHUB_ADMIN_TOKEN", "GITHUB_REPOSITORIES",
             "DEPLOY_REPOSITORIES")
    # The GitHub token may come from a protected file (GITHUB_ADMIN_TOKEN_FILE).
    resolved, _ = resolve(values)
    code, log = run_logged("Import repositories", [str(ROOT / "add-repos.sh")],
                           {name: resolved[name] for name in names if resolved.get(name)})
    if code:
        dialog.message(f"Repository import stopped (exit code {code}). Last lines:\n\n{tail(log)}\n\nLog: {log}")


def journal(unit, lines=30):
    try:
        result = subprocess.run(["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return "Could not read journal entries for this unit."
    return result.stdout or result.stderr or "No journal entries are readable for this account."


def start_unit(dialog, choice):
    unit = f"swirl-cloud-{'k3s-backup' if choice == 'backup' else 'vault-unseal'}.service"
    if not unit_exists(unit):
        dialog.message(f"{unit} is not installed on this host.", 8)
        return
    code, _ = run_logged(f"Start {unit}", ["sudo", "systemctl", "start", unit])
    dialog.message(f"{unit} finished with exit code {code}.\n\n{journal(unit)}")


def audit_logging(dialog):
    if dialog.yes_no("Install the API audit policy and restart K3s if needed?\n\nThe Kubernetes API is "
                     "unavailable for about a minute; running workloads keep running. Prefer a maintenance "
                     "window on single-server clusters.", False, "Restart K3s", "Cancel"):
        run_logged("API audit logging", [str(ROOT / "scripts/configure-k3s-audit.sh"), "--restart"])


def rotate_passwords(dialog):
    if not dialog.yes_no("Rotate the local administrator passwords of PostgreSQL, MongoDB, Grafana, "
                         "Keycloak, GitLab, SonarQube and the other local superusers, and store them in "
                         "Vault? SSO accounts and application credentials do not change.", False):
        return
    item = next(i for i in INPUTS if i.name == "LOCAL_ADMIN_PASSWORD")
    scratch = {}
    ask(dialog, item, scratch)
    if scratch.get(item.name):
        code, log = run_logged("Rotate local administrator passwords",
                               [str(ROOT / "scripts/rotate-local-admin-passwords.sh"), "--password-stdin"],
                               stdin_data=scratch[item.name] + "\n")
        if code:
            dialog.message(f"Rotation stopped (exit code {code}); rerun resumes with START_AT. "
                           f"Last lines:\n\n{tail(log)}")


def export_kit(dialog):
    separate = dialog.yes_no("The recovery kit holds the Vault keys, K3s token and encryption state and the "
                             "off-node backup credentials, encrypted with a passphrase you choose.\n\nAfter you "
                             "store it offline, should nightly archives stop including the Vault keys? They "
                             "are archived again automatically if the keys change.", False,
                             "Separate keys", "Keep in archives")
    run_logged("Export recovery kit", [str(ROOT / "scripts/export-recovery-kit.sh")]
               + (["--separate-archives"] if separate else []))


def verify_kit(dialog):
    path = dialog.text("Path of the recovery kit to verify")
    if path:
        run_logged("Verify recovery kit", [str(ROOT / "scripts/export-recovery-kit.sh"), "--verify", path])


def support_bundle(dialog):
    result = subprocess.run([sys.executable, str(ROOT / "scripts/support-bundle.py")],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
    dialog.message(("Support bundle written:\n\n" + result.stdout) if result.returncode == 0 else
                   "The support bundle failed:\n\n" + result.stderr[-2000:], 12)


def record_cost(dialog, values):
    amount = dialog.text("Monthly cost of this server (for example 89.90); rent, or purchase price spread "
                         "over its service life plus hosting", values.get("SERVER_MONTHLY_COST", ""))
    if not amount:
        return
    currency = dialog.text("Currency (ISO 4217 code)", values.get("COST_CURRENCY") or "EUR")
    if currency:
        source = dialog.text("Where the price comes from, for example the offer or invoice (optional)", "")
        run_logged("Server cost", [str(ROOT / "scripts/configure-node-cost.sh"), "--monthly-cost", amount,
                                   "--currency", currency] + (["--price-source", source] if source else []))


def failed_units(dialog):
    try:
        result = subprocess.run(["systemctl", "list-units", "swirl-cloud-*", "--all", "--failed", "--no-pager",
                                 "--no-legend"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        body = result.stdout.strip() or "none"
    except (OSError, subprocess.SubprocessError):
        body = "unavailable"
    dialog.message("Failed swirl-cloud units:\n\n" + body, 14)


def run_logs(dialog):
    logs = sorted((STATE / "logs").glob("*.log"), reverse=True)[:20] if (STATE / "logs").exists() else []
    if not logs:
        dialog.message("No run logs yet.", 8)
        return
    try:
        name = dialog.menu("Run logs (newest first)", [(log.name, "") for log in logs])
    except Cancelled:
        return
    dialog.run("--scrolltext", "--textbox", str(STATE / "logs" / name), str(dialog.height), str(dialog.width))


def maintenance(dialog, values):
    actions = {
        "backup": lambda: start_unit(dialog, "backup"),
        "unseal": lambda: start_unit(dialog, "unseal"),
        "audit-log": lambda: audit_logging(dialog),
        "rotate": lambda: rotate_passwords(dialog),
        "audit": lambda: run_logged("Lynis audit", [str(ROOT / "scripts/audit-cluster-nodes.sh")]),
        "dry-run": lambda: run_logged("API dry-run", [str(ROOT / "scripts/validate-repository.sh"), "--live"]),
        "kit": lambda: export_kit(dialog),
        "kit-verify": lambda: verify_kit(dialog),
        "bundle": lambda: support_bundle(dialog),
        "cost": lambda: record_cost(dialog, values),
        "compliance": lambda: run_logged("Compliance report", [sys.executable, str(ROOT / "scripts/compliance-report.py"),
                                                               "--evidence-pack", "--access-review"]),
        "access-review": lambda: run_logged("Access review", [sys.executable, str(ROOT / "scripts/access-review.py"),
                                                              "--output-dir", str(STATE / "compliance")]),
        "units": lambda: failed_units(dialog),
        "logs": lambda: run_logs(dialog),
    }
    while True:
        try:
            choice = dialog.menu("Maintenance", [
                ("backup", "Run the recovery backup now"),
                ("unseal", "Unseal Vault now"),
                ("audit-log", "Apply Kubernetes API audit logging now (restarts K3s)"),
                ("rotate", "Rotate local infrastructure administrator passwords"),
                ("audit", "Audit cluster hosts with Lynis"),
                ("dry-run", "Validate rendered profiles against the API server"),
                ("units", "Failed host maintenance units"),
                ("logs", "Earlier run logs"),
                ("bundle", "Create a support bundle (secrets redacted)"),
                ("compliance", "Compliance report and evidence pack"),
                ("access-review", "Access review sheet (who has access to what)"),
                ("cost", "Record this server's monthly cost (cost showback)"),
                ("kit", "Export the encrypted recovery kit"),
                ("kit-verify", "Verify a recovery kit against the current keys")])
        except Cancelled:
            return
        if choice in actions:
            actions[choice]()


def deploy_application(dialog):
    result = subprocess.run([sys.executable, str(ROOT / "scripts/deploy-application.py"), "list"],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    applications = re.findall(r"^(\S+) {2}\((.+)\)$", result.stdout, re.M)
    if result.returncode or not applications:
        dialog.message("No environment-aware applications are registered yet.\n\n" + (result.stdout + result.stderr)[-1500:], 12)
        return
    dialog.message("Current deployments\n\n" + result.stdout)
    application = dialog.menu("Application", [(name, project) for name, project in applications])
    block = re.split(r"\n(?=\S)", result.stdout.split(application + "  (", 1)[1], maxsplit=1)[0]
    environments = re.findall(r"^ {2}([a-z][a-z0-9-]*) ", block, re.M)
    labels = {"int": "integration snapshot from any branch", "uat": "acceptance release", "prod": "production release"}
    environment = dialog.menu(f"Environment for {application}", [(e, labels.get(e, f"{e} release")) for e in environments])
    command = [sys.executable, str(ROOT / "scripts/deploy-application.py"), "deploy", "--application", application,
               "--environment", environment]
    if environment in ("dev", "int"):
        ref = dialog.text("Branch or tag to build and deploy (empty: default branch)")
        if ref:
            command += ["--ref", ref]
    elif dialog.menu("What to deploy", [("release", "Publish a new release from the default branch"),
                                        ("promote", "Promote an existing release version")]) == "promote":
        command += ["--release-version", dialog.text("Release version to promote (for example 1.2.3)")]
    code, log = run_logged(f"Deploy {application} to {environment}", command)
    if code == 2:
        dialog.message("The release gate is waiting for approval in GitLab; the log shows its link.\n\n" + tail(log, 8), 14)
    elif code:
        dialog.message(f"The deployment did not complete (exit code {code}). Last lines:\n\n{tail(log)}")


def service_links(values):
    try:
        result = subprocess.run(["kubectl", "--request-timeout=20s", "get", "ingress", "-A", "-o", "json"],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return "The cluster API is not reachable from this account yet."
    if result.returncode:
        return "The cluster API is not reachable from this account yet."
    try:
        items = json.loads(result.stdout).get("items", [])
    except (ValueError, AttributeError):
        return "The cluster API returned unreadable ingress data."
    rows = sorted({(i["metadata"]["namespace"], rule["host"]) for i in items
                   for rule in i["spec"].get("rules", []) if rule.get("host")})
    domain = values.get("PLATFORM_DOMAIN", "")
    lines = ([f"Portal: https://cloud.{domain}"] if domain else []) + ["Sign in with the platform administrator login.", ""]
    groups = {"infra": "Platform", "corp": "Corporate", "apps": "Applications"}
    for namespace, label in groups.items():
        hosts = [host for ns, host in rows if ns == namespace]
        if hosts:
            lines += [label] + [f"  https://{host}" for host in hosts]
    others = [f"  https://{host} ({ns})" for ns, host in rows if ns not in groups]
    return "\n".join(lines + (["Other environments"] + others if others else []))


def overview(values, origin, output):
    installed = unit_exists(K3S_UNIT)
    nodes = None
    if installed:
        try:
            nodes = subprocess.run(["kubectl", "--request-timeout=10s", "get", "nodes", "--no-headers"],
                                   stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            nodes = None
    state = ["Current state",
             f"  K3s on this host:  {'installed' if installed else 'not installed'}",
             f"  Cluster nodes:     {len(nodes.stdout.splitlines()) if nodes and nodes.returncode == 0 else '-'}",
             f"  Input file:        {output} ({'saved' if output.exists() else 'not saved yet'})",
             f"  Answers:           {origin}",
             f"  Open problems:     {len(problems_of(values))}"]
    return OVERVIEW + "\n\n" + "\n".join(state)


# ---------------------------------------------------------------- hub

MENU = [("overview", "What gets installed and the current state"),
        ("preflight", "Check this host"),
        ("express", "Configure: express (few questions)"),
        ("advanced", "Configure: advanced (every input by section)"),
        ("credentials", "Test credentials (Cloudflare, GitHub, Tailscale, SMTP)"),
        ("review", "Review answers and problems"),
        ("save", "Save the input file"),
        ("plan", "Plan: installed, missing or drifted stages and the next run"),
        ("install", "Install or update the platform"),
        ("servers", ADD_SERVERS),
        ("repositories", "Import and deploy repositories (GitHub, or existing GitLab projects)"),
        ("deploy", "Deploy an application to int, uat or prod"),
        ("status", "Platform status and verification"),
        ("links", "Service links"),
        ("maintenance", "Maintenance: backup, unseal, password rotation, audits, logs"),
        ("help", "Files, commands and guides"),
        ("quit", "Quit")]


def save_and_confirm(dialog, values, output):
    if save(dialog, values, output):
        dialog.message(f"Saved and validated {output}.\n\nUnattended reruns:\n  ./install.sh --env-file {output}", 10)


def hub_steps(dialog, values, origin, output):
    """Each menu step's action, except quit."""
    return {
        "overview": lambda: dialog.message(overview(values, origin, output)),
        "preflight": lambda: dialog.message("Host checks\n\n" + render(host_checks(ROOT, values))),
        "express": lambda: express(dialog, values),
        "advanced": lambda: advanced(dialog, values),
        "credentials": lambda: dialog.message("Credential checks\n\n" + render(credential_checks(values))),
        "review": lambda: dialog.message(review(values)),
        "save": lambda: save_and_confirm(dialog, values, output),
        "plan": lambda: dialog.message(render_plan(plan(ROOT, values, STATE))),
        "install": lambda: install(dialog, values, output),
        "servers": lambda: add_servers(dialog, values),
        "repositories": lambda: import_repositories(dialog, values),
        "deploy": lambda: deploy_application(dialog),
        "status": lambda: dialog.message(verify_report()[1] if unit_exists(K3S_UNIT) else
                                         "The platform is not installed on this host yet."),
        "maintenance": lambda: maintenance(dialog, values),
        "links": lambda: dialog.message(service_links(values)),
        "help": lambda: dialog.message(GUIDES.format(output=output, logs=STATE / "logs")),
    }


# Steps that lead on to another: once one completes, the menu preselects the next.
NEXT_STEP = {"express": "credentials", "credentials": "install", "install": "status"}


def offer_save(dialog, values, output):
    if values and not output.exists() and not problems_of(values) and \
            dialog.yes_no("Save your answers before quitting?", True):
        save(dialog, values, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help=f"input file (default: {DEFAULT_OUTPUT})")
    parser.add_argument("--lang", choices=("en", "fr", "de"), help="hub language (default: SWIRL_CLOUD_LANG, else English)")
    args = parser.parse_args()
    if args.lang:
        set_language(args.lang)
    output = args.output.expanduser().resolve()
    if ROOT in output.parents:
        raise SystemExit("Keep the input file outside the repository checkout; it contains credentials.")
    values, origin = load_values(output)
    REDACT[:] = secret_values(values)
    dialog = Dialog(f"Swirl Cloud setup  |  {output}")
    default = "status" if unit_exists(K3S_UNIT) and output.exists() else "overview"
    steps = hub_steps(dialog, values, origin, output)
    while True:
        try:
            choice = dialog.menu("Choose a step. Answers are written only by Save or Install.", MENU, default, "Quit")
        except Cancelled:
            choice = "quit"
        default = choice
        REDACT[:] = secret_values(values)
        try:
            if choice == "quit":
                offer_save(dialog, values, output)
                return
            if choice in steps:
                steps[choice]()
                default = NEXT_STEP.get(choice, default)
        except Cancelled:
            continue


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
