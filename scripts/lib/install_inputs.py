"""Versioned installation-input schema and the per-install `.env` data format.

Every operator-facing input of install-control-plane.sh is declared here once.
The TUI walks this schema, and the installer engine (`--env-file`) validates a
file against it before importing it. Files are parsed as data and never sourced
or evaluated by a shell. Version pins and service inventories stay in the
checked-in config/platform.env contract and are not installation inputs.
"""

from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
import stat
import tempfile

SCHEMA_VERSION = 1
VERSION_KEY = "SWIRL_CLOUD_INSTALL_INPUTS"

TRUE, FALSE = ("true", "1", "yes", "y"), ("false", "0", "no", "n")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\Z")
# The domain splits at its first dot after the first character, so a failed match never backtracks.
EMAIL = re.compile(r"[^@\s]+@[^@\s][^@\s.]*\.[^@\s]+\Z")
GIT_URL = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9_.~%+-]+)+\.git\Z", re.ASCII)
KEY = re.compile(r"[A-Z][A-Z0-9_]*\Z")
WHOLE_NUMBER = re.compile(r"\d{1,9}", re.ASCII)
# The pods a node's /24 pod range (K3s's default node-cidr-mask-size) holds, less a
# reserve; scripts/configure-k3s-kubelet-memory.sh checks the node's actual range.
MAX_PODS_PER_NODE = 252


@dataclass(frozen=True)
class Input:
    name: str
    section: str
    prompt: str
    kind: str = "text"            # text, bool, int, choice, secret, list, emails, path
    default: str = ""             # empty means the installer derives or detects it
    choices: tuple = ()
    pattern: re.Pattern = None
    express: bool = False         # asked on the TUI express screen
    when: object = None           # values -> bool; the input applies only then
    required: object = None       # values -> bool; must be set when it applies
    help: str = ""
    extra: tuple = field(default=())

    @property
    def secret(self):
        return self.kind == "secret"


def flag(values, name, default="false"):
    return (values.get(name) or default).lower() in TRUE


def s3_backups(values):
    return flag(values, "CONFIGURE_OFFSITE_BACKUPS") and (values.get("BACKUP_STORAGE") or "s3") == "s3"


def nfs_backups(values):
    return flag(values, "CONFIGURE_OFFSITE_BACKUPS") and values.get("BACKUP_STORAGE") == "nfs"


def nodes_added(values):
    return any(values.get(name) for name in ("K3S_CONTROL_PLANE_HOSTS", "K3S_CONTROL_PLANE_IPS",
                                             "K3S_WORKER_HOSTS", "K3S_WORKER_IPS"))


def github_source(values):
    """True for GitHub import, False for existing GitLab projects, None when onboarding is off."""
    if not flag(values, "CONFIGURE_REPOSITORY_SYNC"):
        return None
    return (values.get("REPOSITORY_SOURCE") or "github") == "github"


def transport(values):
    return values.get("K3S_NODE_TRANSPORT", "")


def control_planes(values):
    count = values.get("CONTROL_PLANE_COUNT", "")
    return int(count) if WHOLE_NUMBER.fullmatch(count) else 1


def cloudflare(values):
    exposure = values.get("SERVER_EXPOSURE") or "internet"
    return flag(values, "CONFIGURE_CLOUDFLARE", "true" if exposure == "internet" else "false") \
        or flag(values, "HIGH_AVAILABILITY_ENABLED")


def tls_source(values):
    """Where the certificate comes from (ADR 0042): as chosen, else Cloudflare's Origin
    CA with Cloudflare, ACME on other internet-exposed servers, self-signed locally."""
    if values.get("TLS_SOURCE"):
        return values["TLS_SOURCE"]
    if cloudflare(values):
        return "cloudflare"
    return "acme" if (values.get("SERVER_EXPOSURE") or "internet") == "internet" else "self-signed"


def acme(values):
    return tls_source(values) == "acme"


def platform_services(values):
    return flag(values, "DEPLOY_PLATFORM_SERVICES", "true") or (values.get("INSTALL_SCOPE") or "apps") == "apps"


def platform_mail(values):
    return flag(values, "CONFIGURE_PLATFORM_MAIL")


EXPOSURE_SECTION, PUBLIC_ACCESS_SECTION = "Exposure and scope", "Public access"
SECTIONS = ("Identity", "Repositories", EXPOSURE_SECTION, "Nodes", "Storage", "Components",
            "Backups", "Email", PUBLIC_ACCESS_SECTION, "Administrators")
# Copies of each Longhorn volume per storage profile (scripts/reconcile-cluster-topology.sh).
STORAGE_COPIES = {"capacity": 1, "two-copies": 2, "three-copies": 3}

INPUTS = (
    # Identity
    Input("ORGANIZATION_NAME", "Identity", "Company or organization display name", express=True,
          required=lambda v: True, help="Shown in the portal, GitLab and Access; spaces and punctuation are allowed."),
    Input("PLATFORM_DOMAIN", "Identity", "Public base domain for this cluster", pattern=DOMAIN, express=True,
          required=lambda v: True, help="For example example.com. Services use subdomains of it."),
    Input("ORGANIZATION_SLUG", "Identity", "Organization identifier (lowercase DNS label)", pattern=LABEL,
          help="Defaults to the first label of the public domain."),
    Input("INTERNAL_DNS_ZONE", "Identity", "Private service DNS zone", pattern=DOMAIN,
          help="Defaults to internal.<public domain>."),
    Input("GITLAB_GROUP_PATH", "Identity", "GitLab group path", pattern=NAME, help="Defaults to the organization identifier."),
    Input("GITLAB_GROUP_NAME", "Identity", "GitLab group display name", help="Defaults to the organization name."),
    Input("GITLAB_PROJECT_NAME", "Identity", "Platform GitLab project name", pattern=NAME, help="Defaults to swirl-cloud."),
    Input("KEYCLOAK_REALM", "Identity", "Application SSO realm", pattern=NAME, help="Defaults to the organization identifier."),
    Input("TLS_SECRET_NAME", "Identity", "Shared TLS secret name", pattern=re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\Z"),
          help="Defaults to the public domain with dots replaced by hyphens, plus -tls."),
    Input("SONAR_ALM_SETTING", "Identity", "SonarQube GitLab integration name", pattern=NAME),
    Input("CLOUDFLARE_ACCESS_IDP_NAME", "Identity", "Cloudflare Access identity provider name"),
    Input("CLOUDFLARE_ACCESS_TEAM_NAME", "Identity", "Cloudflare Zero Trust team label", pattern=LABEL,
          help="Existing team label, or swirl-cloud-<domain-with-hyphens> for a new team."),
    Input("PORTAL_LANGUAGE", "Identity", "Portal language", kind="choice", choices=("en", "fr", "de"), default="en",
          help="Language for the staff portal and service descriptions (en, fr or de)."),
    Input("CONTROL_PLANE_NODE_NAME", "Identity", "Kubernetes name of this node", pattern=LABEL,
          help="Defaults to the lowercase host name."),
    # Repositories
    Input("GITOPS_REPOSITORY_URL", "Repositories", "Cluster GitOps repository URL (.git)", pattern=GIT_URL, express=True,
          help="Argo CD reconciles the platform from it. Defaults to this checkout's GitHub remote."),
    Input("CONFIGURE_REPOSITORY_SYNC", "Repositories", "Import GitHub repositories into GitLab with two-way sync?",
          kind="bool", default="false", express=True),
    Input("REPOSITORY_SOURCE", "Repositories", "Repository source", kind="choice", choices=("github", "gitlab"),
          default="github", when=lambda v: flag(v, "CONFIGURE_REPOSITORY_SYNC"),
          help="gitlab deploys projects already in the platform GitLab group, with no GitHub account (reruns)."),
    Input("GITLAB_PROJECTS", "Repositories", "GitLab projects to deploy (comma-separated)", kind="list",
          when=lambda v: github_source(v) is False, required=lambda v: True),
    Input("GITHUB_USERNAME", "Repositories", "GitHub username", express=True,
          when=github_source, required=lambda v: True),
    Input("GITHUB_ADMIN_TOKEN", "Repositories", "GitHub fine-grained personal access token", kind="secret", express=True,
          when=github_source, required=lambda v: True),
    Input("GITHUB_REPOSITORIES", "Repositories", "Repositories to import (comma-separated)", kind="list", express=True,
          when=github_source, required=lambda v: True),
    Input("DEPLOY_REPOSITORIES", "Repositories", "Repositories to deploy: all, none, or comma-separated names", express=True,
          default="none", when=lambda v: flag(v, "CONFIGURE_REPOSITORY_SYNC"), required=lambda v: True),
    Input("DEPLOYMENT_ENVIRONMENTS_FILE", "Repositories", "Deployment environments inventory file (optional)", kind="path",
          help="A YAML inventory of int/uat/prod targets; see docs/deployment.md."),
    # Exposure and scope
    Input("SERVER_EXPOSURE", EXPOSURE_SECTION, "Is this server internet-exposed or local-only?", kind="choice",
          choices=("internet", "local"), default="internet", express=True),
    Input("INSTALL_SCOPE", EXPOSURE_SECTION, "Deployment scope", kind="choice", choices=("apps", "infra"), default="apps",
          help="apps also installs Odoo in corp; infra omits it."),
    # Nodes
    Input("CONTROL_PLANE_COUNT", "Nodes", "Control-plane nodes including this host (1, 3, 5, ...)", kind="int", express=True,
          help="Desired final count, including registered nodes; must be odd."),
    Input("CLUSTER_NODE_COUNT", "Nodes", "Total cluster nodes including control planes", kind="int", express=True),
    Input("CONTROL_PLANE_SCHEDULABLE", "Nodes", "Allow control planes to run workloads?", kind="bool",
          help="Defaults to true without workers, otherwise false."),
    Input("K3S_NODE_TRANSPORT", "Nodes", "Private node transport", kind="choice", choices=("vrack", "tailscale", "lan"),
          express=True, required=nodes_added),
    Input("K3S_CONTROL_PLANE_HOSTS", "Nodes", "Additional control planes as SSH targets (user@host, comma-separated)",
          kind="list", express=True, when=lambda v: transport(v) == "tailscale"),
    Input("K3S_WORKER_HOSTS", "Nodes", "Workers as SSH targets (user@host, comma-separated)", kind="list", express=True,
          when=lambda v: transport(v) == "tailscale"),
    Input("K3S_CONTROL_PLANE_IPS", "Nodes", "Additional control-plane private IPv4 addresses (comma-separated)", kind="list",
          express=True, when=lambda v: transport(v) in ("vrack", "lan")),
    Input("K3S_WORKER_IPS", "Nodes", "Worker private IPv4 addresses (comma-separated)", kind="list", express=True,
          when=lambda v: transport(v) in ("vrack", "lan")),
    Input("K3S_CONTROL_PLANE_SSH_USER", "Nodes", "SSH user for additional control planes",
          when=lambda v: transport(v) in ("vrack", "lan")),
    Input("K3S_WORKER_SSH_USER", "Nodes", "SSH user for workers", when=lambda v: transport(v) in ("vrack", "lan")),
    Input("K3S_CONTROL_PLANE_SSH_PORT", "Nodes", "SSH port for additional control planes", kind="int", when=nodes_added),
    Input("K3S_WORKER_SSH_PORT", "Nodes", "SSH port for workers", kind="int", when=nodes_added),
    Input("K3S_CONTROL_PLANE_IDENTITY_FILE", "Nodes", "SSH private key for additional control planes", kind="path",
          when=nodes_added),
    Input("K3S_WORKER_IDENTITY_FILE", "Nodes", "SSH private key for workers", kind="path", when=nodes_added),
    Input("K3S_PRIVATE_ADDRESS", "Nodes", "This control plane's private RFC1918 IPv4 address", express=True,
          when=lambda v: transport(v) in ("vrack", "lan"), required=lambda v: transport(v) == "vrack"),
    Input("K3S_NODE_NETWORK_CIDR", "Nodes", "Trusted private node CIDR (every address in it reaches cluster ports)",
          express=True, when=lambda v: transport(v) in ("vrack", "lan"), required=lambda v: True),
    Input("K3S_API_VIP", "Nodes", "Unused node-network IPv4 for the Kubernetes API VIP", express=True,
          when=lambda v: transport(v) in ("vrack", "lan") and control_planes(v) > 1, required=lambda v: True,
          help="keepalived moves it to a control plane whose API is ready; it must not be a node address."),
    Input("K3S_PRIVATE_INTERFACE", "Nodes", "Private NIC name (vRack)", when=lambda v: transport(v) == "vrack"),
    Input("K3S_PRIVATE_INTERFACE_MAC", "Nodes", "Expected private NIC MAC address (vRack)",
          pattern=re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z"), when=lambda v: transport(v) == "vrack"),
    Input("K3S_VRACK_VLAN_ID", "Nodes", "vRack VLAN ID (blank for untagged)", kind="int", when=lambda v: transport(v) == "vrack"),
    Input("TAILSCALE_API_TOKEN", "Nodes", "Tailscale API access token (tskey-api-...)", kind="secret", express=True,
          when=lambda v: transport(v) == "tailscale", required=nodes_added),
    Input("TAILSCALE_TAILNET", "Nodes", "Tailnet name ('-' uses the token's tailnet)", when=lambda v: transport(v) == "tailscale"),
    Input("TAILSCALE_MESH_NAME", "Nodes", "Tailscale mesh/cluster name", when=lambda v: transport(v) == "tailscale"),
    Input("TAILSCALE_NODE_HOSTNAME", "Nodes", "Tailscale hostname for this node", when=lambda v: transport(v) == "tailscale"),
    Input("TAILSCALE_AUTH_KEY_EXPIRY_SECONDS", "Nodes", "One-use node auth-key lifetime in seconds", kind="int",
          when=lambda v: transport(v) == "tailscale"),
    Input("OVH_VRACK_AUTOMATE_ACCOUNT", "Nodes", "Attach servers to the vRack through the OVHcloud API?", kind="bool",
          default="false", express=True, when=lambda v: transport(v) == "vrack"),
    Input("OVH_API_ENDPOINT", "Nodes", "OVHcloud API endpoint", kind="choice", choices=("ovh-eu", "ovh-ca", "ovh-us"),
          default="ovh-eu", when=lambda v: transport(v) == "vrack" and flag(v, "OVH_VRACK_AUTOMATE_ACCOUNT")),
    *(Input(name, "Nodes", prompt, kind=kind, express=True,
            when=lambda v: transport(v) == "vrack" and flag(v, "OVH_VRACK_AUTOMATE_ACCOUNT"), required=lambda v: True)
      for name, prompt, kind in (("OVH_APPLICATION_KEY", "OVHcloud API application key", "text"),
                                 ("OVH_APPLICATION_SECRET", "OVHcloud API application secret", "secret"),
                                 ("OVH_CONSUMER_KEY", "OVHcloud API consumer key", "secret"),
                                 ("OVH_VRACK_SERVICE_NAME", "OVHcloud vRack service name (pn-...)", "text"),
                                 ("OVH_CONTROL_PLANE_SERVICE_NAME", "This server's OVHcloud service name", "text"))),
    Input("SERVER_MONTHLY_COST", "Nodes", "Monthly cost of this server for cost showback (optional)",
          pattern=re.compile(r"\d{1,9}(?:[.]\d{1,2})?\Z", re.ASCII),
          help="Rent, or purchase price spread over its service life plus hosting. Blank skips cost showback."),
    Input("COST_CURRENCY", "Nodes", "Currency of server costs (ISO 4217 code)", pattern=re.compile(r"[A-Z]{3}\Z"),
          default="EUR", when=lambda v: bool(v.get("SERVER_MONTHLY_COST"))),
    Input("HIGH_AVAILABILITY_ENABLED", "Nodes", "Activate the opt-in high-availability profile?", kind="bool", default="false",
          help="Refused until three control planes exist; see docs/guides/high-availability.md."),
    Input("SIZING_PROFILE", "Nodes", "Service sizing profile", kind="choice", choices=("light", "standard", "large"),
          help="Empty keeps the installed profile, or suggests large for 16+ threads and 96+ GiB; "
               "light targets a 16 GiB small-company server; volumes only grow. See docs/guides/capacity-planning.md."),
    Input("KUBELET_MAX_PODS", "Nodes", "Pods per node", kind="int",
          help="Empty follows the sizing profile: 200 on large, else the K3s default of 110. "
               f"At most {MAX_PODS_PER_NODE} on a node's /24 pod range."),
    # Storage
    Input("LONGHORN_STORAGE_PROFILE", "Storage", "Copies of each storage volume", kind="choice",
          choices=tuple(STORAGE_COPIES),
          help="Each extra copy stores the same data again. capacity: one copy, all disk space usable, "
               "but a lost disk or node loses its volumes (backups only). two-copies: about half the space, "
               "survives the loss of one node. three-copies: about a third, survives two; HA requires it. "
               "Empty: one copy per storage node, up to three."),
    # Components
    Input("INSTALL_PREREQS", "Components", "Install/upgrade system prerequisites?", kind="bool", default="true"),
    Input("INSTALL_DEVELOPER_TOOLS", "Components", "Also install developer tools (Java 21, Maven, Docker)?", kind="bool",
          default="false"),
    Input("INSTALL_K3S", "Components", "Install or reinstall the K3s control plane?", kind="bool",
          help="Defaults to true only when K3s is not installed."),
    *(Input(name, "Components", prompt, kind="bool", default="true") for name, prompt in (
        ("INSTALL_LONGHORN", "Install/upgrade Longhorn storage?"),
        ("INSTALL_INGRESS", "Install/upgrade the Traefik ingress controller?"),
        ("INSTALL_VAULT_STACK", "Install/upgrade Vault and External Secrets?"),
        ("DEPLOY_DATA_STORES", "Deploy/upgrade data stores (PostgreSQL, Kafka, Redis, MongoDB)?"),
        ("DEPLOY_PLATFORM_SERVICES", "Deploy/upgrade platform services?"),
        ("INSTALL_DESCHEDULER", "Install/upgrade Descheduler resources?"),
        ("INSTALL_ARGOCD", "Install/upgrade Argo CD?"))),
    # Backups
    Input("CONFIGURE_OFFSITE_BACKUPS", "Backups", "Configure encrypted off-node backups?",
          kind="bool", default="false", express=True),
    Input("BACKUP_STORAGE", "Backups", "Off-node backup storage", kind="choice", choices=("s3", "nfs"), default="s3",
          express=True, when=lambda v: flag(v, "CONFIGURE_OFFSITE_BACKUPS"),
          help="s3: object storage. nfs: an NFS version 3 export, such as OVHcloud Backup Storage."),
    Input("BACKUP_S3_ENDPOINT", "Backups", "S3-compatible HTTPS endpoint", pattern=re.compile(r"https://\S+\Z"), express=True,
          when=s3_backups, required=lambda v: True),
    Input("BACKUP_S3_REGION", "Backups", "S3 region", pattern=re.compile(r"[A-Za-z0-9._-]+\Z"), express=True,
          when=s3_backups, required=lambda v: True),
    Input("BACKUP_S3_BUCKET", "Backups", "Private backup bucket", pattern=re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{1,61}[A-Za-z0-9]\Z"),
          express=True, when=s3_backups, required=lambda v: True),
    Input("BACKUP_S3_ACCESS_KEY", "Backups", "S3 access-key ID", kind="secret", express=True,
          when=s3_backups, required=lambda v: True),
    Input("BACKUP_S3_SECRET_KEY", "Backups", "S3 secret access key", kind="secret", express=True,
          when=s3_backups, required=lambda v: True),
    Input("BACKUP_NFS_EXPORT", "Backups", "NFS export of the backup storage (host:/path)",
          pattern=re.compile(r"[A-Za-z0-9.-]+:/[A-Za-z0-9._/-]+\Z"), express=True, when=nfs_backups, required=lambda v: True,
          help="At OVHcloud ftpback-<zone>-<n>.ovh.net:/export/ftpbackup/<server name>, with NFS allowed for this server."),
    Input("BACKUP_NFS_PATH", "Backups", "Folder of the encrypted repository on the export", default="swirl-cloud",
          pattern=re.compile(r"(?!backupstore)[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\Z"), when=nfs_backups),
    Input("BACKUP_REPOSITORY_PASSWORD", "Backups", "Recovery-archive encryption password (16+ characters)", kind="secret",
          express=True, pattern=re.compile(r".{12,}\Z", re.S), when=lambda v: flag(v, "CONFIGURE_OFFSITE_BACKUPS"),
          required=lambda v: True, help="Keep a copy outside this cluster; restores need it."),
    Input("BACKUP_REPOSITORY_PASSWORD_MIN_LENGTH", "Backups", "Shortest accepted encryption password", kind="int",
          default="16", when=lambda v: flag(v, "CONFIGURE_OFFSITE_BACKUPS"),
          help="12 at least; under 16 is an accepted risk, as whoever holds the repository can guess offline."),
    Input("BACKUP_KEEP_LOCAL", "Backups", "Also keep the recovery archives on this server?", kind="bool", default="true",
          when=lambda v: flag(v, "CONFIGURE_OFFSITE_BACKUPS"),
          help="false keeps them only off-node, once each upload succeeds."),
    Input("BACKUP_TIME", "Backups", "Daily backup start (HH:MM and time zone)", default="02:15 UTC",
          pattern=re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d [A-Za-z][A-Za-z0-9_+/-]*\Z", re.ASCII), help="For example 06:00 Europe/Paris."),
    Input("LONGHORN_BACKUP_CRON", "Backups", "Daily Longhorn volume backup (cron, UTC)", default="15 3 * * *",
          pattern=re.compile(r"[0-9*/,-]+(?: [0-9*/,-]+){4}\Z"), when=lambda v: flag(v, "CONFIGURE_OFFSITE_BACKUPS")),
    Input("LONGHORN_BACKUP_EXCLUDE", "Backups", "Volumes left out of the volume backup (namespace/claim, space-separated)",
          default="gitlab-runners/gitlab-runner-cache trivy-system/data-trivy-server-0 infra/signatures-clamav-0 infra/signatures-clamav-1 infra/elasticsearch-data infra/prometheus-data infra/gitlab-artifacts",
          pattern=re.compile(r"(?:[a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9.-]*(?: |\Z))*\Z"),
          when=lambda v: flag(v, "CONFIGURE_OFFSITE_BACKUPS"), help="Caches, logs, metrics and CI artifacts: a full backup of the rest stays under 30 minutes."),
    # Email
    Input("CONFIGURE_PLATFORM_MAIL", "Email", "Send platform email (alerts, password resets) through an SMTP relay?",
          kind="bool", default="false", express=True,
          help="Alerts, Keycloak password resets, GitLab and Odoo use it; see docs/guides/platform-mail.md."),
    Input("PLATFORM_MAIL_HOST", "Email", "SMTP relay host", pattern=re.compile(r"[A-Za-z0-9.:-]+\Z"), express=True,
          when=platform_mail, required=lambda v: True, help="For example smtp.example.com."),
    Input("PLATFORM_MAIL_TLS", "Email", "SMTP TLS mode", kind="choice", choices=("ssl", "starttls"), default="ssl",
          when=platform_mail, help="ssl is implicit TLS (usually port 465); starttls usually uses port 587."),
    Input("PLATFORM_MAIL_PORT", "Email", "SMTP relay port", kind="int", when=platform_mail,
          help="Defaults to 465 for ssl and 587 for starttls."),
    Input("PLATFORM_MAIL_USERNAME", "Email", "SMTP username", express=True, when=platform_mail, required=lambda v: True),
    Input("PLATFORM_MAIL_PASSWORD", "Email", "SMTP password or API key", kind="secret", express=True,
          when=platform_mail, required=lambda v: True),
    Input("PLATFORM_MAIL_FROM", "Email", "Sender address", pattern=EMAIL, when=platform_mail,
          help="Defaults to cloud@<public domain>; the relay must accept it as a sender."),
    Input("PLATFORM_MAIL_FROM_NAME", "Email", "Sender display name", when=platform_mail,
          help="Defaults to '<organization> Cloud'."),
    Input("PLATFORM_MAIL_ALERT_TO", "Email", "Alert recipients (comma-separated)", kind="list", when=platform_mail,
          help="Critical and warning alerts are emailed here; defaults to the platform administrator's email."),
    # Public access
    Input("CONFIGURE_CLOUDFLARE", PUBLIC_ACCESS_SECTION, "Configure Cloudflare public DNS, TLS and Access?", kind="bool",
          help="Defaults to true for internet-exposed servers."),
    Input("TLS_SOURCE", PUBLIC_ACCESS_SECTION, "Where should the HTTPS certificate come from?", kind="choice",
          choices=("cloudflare", "acme", "self-signed"),
          help="Defaults to cloudflare with Cloudflare, acme (Let's Encrypt, renewed automatically) for other "
               "internet-exposed servers, and self-signed for local ones."),
    Input("TLS_ACME_SERVER", PUBLIC_ACCESS_SECTION, "ACME directory URL", when=acme,
          pattern=re.compile(r"https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9._~/%-]*\Z"),
          help="Empty is Let's Encrypt; use its staging directory for test installations."),
    Input("TLS_ACME_EMAIL", PUBLIC_ACCESS_SECTION, "Email for the certificate authority's notices (optional)", when=acme,
          pattern=re.compile(r"[^@\s]+@[^@\s.]+(?:\.[^@\s.]+)+\Z")),
    Input("CLOUDFLARE_API_TOKEN", PUBLIC_ACCESS_SECTION, "Cloudflare User API Token (cfut_...)", kind="secret", express=True,
          pattern=re.compile(r"cfut_\S+\Z"), when=cloudflare, required=lambda v: True,
          help="Permissions are listed in docs/dns.md#cloudflare."),
    Input("CLOUDFLARE_ENABLE_ACCESS", PUBLIC_ACCESS_SECTION, "Protect administration hosts with Cloudflare Access?", kind="bool",
          default="true", when=cloudflare),
    Input("CLOUDFLARE_ACCESS_ALLOWED_EMAILS", PUBLIC_ACCESS_SECTION, "Emails allowed into administration UIs (space-separated)",
          kind="emails", express=True, when=lambda v: cloudflare(v) and flag(v, "CLOUDFLARE_ENABLE_ACCESS", "true"),
          required=lambda v: True),
    Input("CLOUDFLARE_ACCOUNT_ID", PUBLIC_ACCESS_SECTION, "Cloudflare account ID (only if the token sees several)",
          pattern=re.compile(r"[a-f0-9]{32}\Z"), when=cloudflare),
    Input("CLOUDFLARE_NODE_DNS_LABEL", PUBLIC_ACCESS_SECTION, "Public administration DNS label for this node", pattern=LABEL,
          when=cloudflare),
    Input("CLOUDFLARE_PUBLISH_APEX", PUBLIC_ACCESS_SECTION, "Also manage the zone apex DNS record?", kind="bool", default="false",
          when=cloudflare),
    *(Input(name, PUBLIC_ACCESS_SECTION, prompt, kind=kind, when=cloudflare) for name, prompt, kind in (
        ("CLOUDFLARE_PUBLISH_NODE_DNS", "Publish the node's unproxied administration record?", "bool"),
        ("CLOUDFLARE_MIN_TLS_VERSION", "Minimum TLS version (1.3 by default)", "text"),
        ("CLOUDFLARE_ENABLE_HSTS", "Enable HSTS?", "bool"),
        ("CLOUDFLARE_HSTS_MAX_AGE", "HSTS max-age in seconds", "int"),
        ("CLOUDFLARE_ENABLE_DNSSEC", "Enable DNSSEC?", "bool"),
        ("CLOUDFLARE_LOCK_ORIGIN", "Allow web ports only from Cloudflare?", "bool"),
        ("CLOUDFLARE_ENABLE_WAF", "Enable the managed WAF rules?", "bool"),
        ("CLOUDFLARE_ENABLE_RATE_LIMIT", "Enable the login rate limit?", "bool"),
        ("CLOUDFLARE_ENABLE_CACHE_RULES", "Enable the private-response cache bypass?", "bool"),
        ("CLOUDFLARE_ENABLE_REGISTRY_API_COMPATIBILITY", "Exempt the Registry API from browser challenges?", "bool"),
        ("CLOUDFLARE_ACCESS_SESSION_DURATION", "Access session duration (for example 24h)", "text"),
        ("CLOUDFLARE_HOST_LABELS", "Public host labels replacing the defaults (space-separated)", "text"),
        ("CLOUDFLARE_ACCESS_HOST_LABELS", "Access-protected host labels replacing the defaults (space-separated)", "text"))),
    # Administrators
    Input("KEYCLOAK_SSO_BOOTSTRAP_USERNAME", "Administrators", "Platform administrator login (username or email)",
          express=True, when=platform_services, required=lambda v: True),
    Input("KEYCLOAK_SSO_BOOTSTRAP_PASSWORD", "Administrators", "Platform administrator password", kind="secret", express=True,
          when=platform_services, required=lambda v: True,
          help="12+ characters with lowercase, uppercase, digit and symbol."),
    Input("ROTATE_LOCAL_ADMIN_PASSWORDS", "Administrators", "Use one password for all local infrastructure superusers?",
          kind="bool", default="false", when=platform_services),
    Input("LOCAL_ADMIN_PASSWORD", "Administrators", "Local infrastructure administrator password", kind="secret",
          when=lambda v: platform_services(v) and flag(v, "ROTATE_LOCAL_ADMIN_PASSWORDS"), required=lambda v: True),
)

BY_NAME = {item.name: item for item in INPUTS}
assert len(BY_NAME) == len(INPUTS) and {item.section for item in INPUTS} <= set(SECTIONS)

# Any secret may instead name a protected file (NAME_FILE=/path), keeping
# credentials out of the input file. It is read at import, before Vault exists.
FILE_SUFFIX = "_FILE"
SECRET_FILES = {item.name + FILE_SUFFIX: item for item in INPUTS if item.secret}
MAX_SECRET_FILE = 64 * 1024


def read_secret_file(path):
    """Return (value, problem); the value is the file's single line."""
    path = Path(path).expanduser()
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            return None, "must name a regular file"
        if info.st_mode & 0o077:
            return None, "file must not be accessible by group or others (chmod 600)"
        if info.st_uid not in (os.getuid(), 0):
            return None, "file must be owned by the installing user or root"
        if info.st_size > MAX_SECRET_FILE:
            return None, "file is too large for a single secret"
        value = path.read_text().removesuffix("\n").removesuffix("\r")
    except (OSError, UnicodeError):
        return None, "file cannot be read"
    if not value or "\n" in value or any(ord(c) < 32 for c in value):
        return None, "file must contain exactly one non-empty line"
    return value, None


def resolve(values):
    """Replace NAME_FILE references with their contents; return (values, problems)."""
    resolved, problems = dict(values), []
    for reference, item in SECRET_FILES.items():
        path = resolved.pop(reference, "")
        if not path:
            continue
        if values.get(item.name):
            problems.append(f"{item.name}: set either the value or {reference}, not both")
            continue
        value, problem = read_secret_file(path)
        if problem:
            problems.append(f"{reference}: {problem}")
        else:
            resolved[item.name] = value
    return resolved, problems


class InputError(ValueError):
    """A list of operator-facing problems; never includes secret values."""

    def __init__(self, problems):
        super().__init__("\n".join(problems))
        self.problems = list(problems)


def applies(item, values):
    return item.when is None or bool(item.when(values))


def check_value(item, value):
    if item.kind == "bool":
        return "must be true or false" if value.lower() not in TRUE + FALSE else None
    if item.kind == "int" and not WHOLE_NUMBER.fullmatch(value):
        return "must be a whole number"
    if item.kind == "choice" and value not in item.choices:
        return "must be one of: " + ", ".join(item.choices)
    if item.kind == "emails" and not all(EMAIL.fullmatch(part) for part in value.split()):
        return "must be space-separated email addresses"
    if item.kind == "list" and any(not part or any(c.isspace() for c in part) for part in value.split(",")):
        return "must be a comma-separated list without spaces or empty entries"
    if item.kind != "int" and item.pattern is not None and not item.pattern.fullmatch(value):
        return "has an invalid format"
    return None


def input_problems(values, referenced):
    """Each input's own value, and required inputs left empty."""
    problems = []
    for item in INPUTS:
        value = values.get(item.name, "")
        if value and (error := check_value(item, value)):
            problems.append(f"{item.name}: {error}")
        elif not value and item.name not in referenced and applies(item, values) and item.required and item.required(values):
            problems.append(f"{item.name}: required — {item.prompt}")
    return problems


def count_problems(values, counts):
    problems = []
    if counts.get("CONTROL_PLANE_COUNT", 1) % 2 == 0 or counts.get("CONTROL_PLANE_COUNT", 1) == 0:
        problems.append("CONTROL_PLANE_COUNT: must be odd (1, 3, 5, ...)")
    if counts.get("CLUSTER_NODE_COUNT", 10**9) < counts.get("CONTROL_PLANE_COUNT", 0):
        problems.append("CLUSTER_NODE_COUNT: must be at least CONTROL_PLANE_COUNT")
    max_pods = values.get("KUBELET_MAX_PODS", "")
    if WHOLE_NUMBER.fullmatch(max_pods) and not 1 <= int(max_pods) <= MAX_PODS_PER_NODE:
        problems.append(f"KUBELET_MAX_PODS: must be 1 to {MAX_PODS_PER_NODE} (a node's /24 pod range)")
    return problems


def address_problems(values):
    problems = []
    for name in ("K3S_CONTROL_PLANE_IPS", "K3S_WORKER_IPS", "K3S_PRIVATE_ADDRESS", "K3S_API_VIP"):
        for part in filter(None, values.get(name, "").split(",")):
            try:
                ipaddress.IPv4Address(part)
            except ValueError:
                problems.append(f"{name}: {part!r} is not an IPv4 address")
    if values.get("K3S_NODE_NETWORK_CIDR"):
        try:
            ipaddress.IPv4Network(values["K3S_NODE_NETWORK_CIDR"])
        except ValueError:
            problems.append("K3S_NODE_NETWORK_CIDR: is not an IPv4 CIDR")
    return problems


def _relationship_problems(values):
    problems = []
    for left, right in (("K3S_CONTROL_PLANE_HOSTS", "K3S_CONTROL_PLANE_IPS"), ("K3S_WORKER_HOSTS", "K3S_WORKER_IPS")):
        if values.get(left) and values.get(right):
            problems.append(f"{left}/{right}: use only one")
    if values.get("TLS_SOURCE") == "cloudflare" and not cloudflare(values):
        problems.append("TLS_SOURCE: cloudflare needs CONFIGURE_CLOUDFLARE=true")
    if values.get("TLS_SOURCE") in ("acme", "self-signed") and cloudflare(values):
        problems.append("TLS_SOURCE: with Cloudflare the certificate comes from its Origin CA (cloudflare)")
    if values.get("INTERNAL_DNS_ZONE") and values.get("INTERNAL_DNS_ZONE") == values.get("PLATFORM_DOMAIN"):
        problems.append("INTERNAL_DNS_ZONE: must differ from PLATFORM_DOMAIN")
    return problems


def validate(values):
    """Return every problem in a parsed value mapping; an empty list means valid."""
    referenced = {item.name for reference, item in SECRET_FILES.items() if values.get(reference)}
    values, problems = resolve(values)
    for name in values:
        if name != VERSION_KEY and name not in BY_NAME:
            problems.append(f"{name}: unknown input (version pins belong to config/platform.env)")
    if values.get(VERSION_KEY) != str(SCHEMA_VERSION):
        problems.append(f"{VERSION_KEY}: must be {SCHEMA_VERSION} (this file uses schema version {values.get(VERSION_KEY) or 'none'})")
    problems.extend(input_problems(values, referenced))
    counts = {name: int(values[name]) for name in ("CONTROL_PLANE_COUNT", "CLUSTER_NODE_COUNT")
              if WHOLE_NUMBER.fullmatch(values.get(name, ""))}
    problems.extend(count_problems(values, counts))
    problems.extend(address_problems(values))
    problems.extend(api_vip_problems(values))
    problems.extend(_relationship_problems(values))
    problems.extend(backup_problems(values))
    problems.extend(storage_problems(values, counts))
    return problems


def storage_problems(values, counts):
    """A storage profile needs a storage node per copy: the workers, or the control
    planes when there are none; HA keeps three copies."""
    profile = values.get("LONGHORN_STORAGE_PROFILE", "")
    if profile not in STORAGE_COPIES:
        return []
    if flag(values, "HIGH_AVAILABILITY_ENABLED") and profile != "three-copies":
        return ["LONGHORN_STORAGE_PROFILE: HA keeps three copies of every volume; choose three-copies"]
    nodes, planes = counts.get("CLUSTER_NODE_COUNT"), counts.get("CONTROL_PLANE_COUNT", 1)
    storage = (nodes - planes or planes) if nodes else None
    if storage is not None and STORAGE_COPIES[profile] > storage:
        return [f"LONGHORN_STORAGE_PROFILE: {profile} keeps {STORAGE_COPIES[profile]} copies on distinct nodes; "
                f"the planned cluster has {storage} storage node(s)"]
    return []


def backup_problems(values):
    """The encryption password's floor is an input, so its length is checked here."""
    minimum = values.get("BACKUP_REPOSITORY_PASSWORD_MIN_LENGTH") or "16"
    if not WHOLE_NUMBER.fullmatch(minimum) or int(minimum) < 12:
        return ["BACKUP_REPOSITORY_PASSWORD_MIN_LENGTH: must be 12 or more"]
    password = values.get("BACKUP_REPOSITORY_PASSWORD", "")
    if flag(values, "CONFIGURE_OFFSITE_BACKUPS") and password and len(password) < int(minimum):
        return [f"BACKUP_REPOSITORY_PASSWORD: must contain at least {minimum} characters"]
    if not flag(values, "BACKUP_KEEP_LOCAL", "true") and not flag(values, "CONFIGURE_OFFSITE_BACKUPS"):
        return ["BACKUP_KEEP_LOCAL: false needs off-node backups"]
    return []


def api_vip_problems(values):
    """The API VIP floats between control planes, so it must be a usable host
    address of the node network that no node already holds."""
    try:
        vip = ipaddress.IPv4Address(values.get("K3S_API_VIP", ""))
        network = ipaddress.IPv4Network(values.get("K3S_NODE_NETWORK_CIDR", ""))
    except ValueError:
        return []
    if vip not in network or (network.prefixlen < 31 and vip in (network.network_address, network.broadcast_address)):
        return [f"K3S_API_VIP: must be a host address inside {network}"]
    nodes = {part for name in ("K3S_CONTROL_PLANE_IPS", "K3S_WORKER_IPS", "K3S_PRIVATE_ADDRESS")
             for part in values.get(name, "").split(",") if part}
    return [f"K3S_API_VIP: {vip} is already a node address"] if str(vip) in nodes else []


def unquote(value):
    """(value without its quotes and escapes, None), or (None, what is wrong with its quoting)."""
    if value.startswith("'"):
        if len(value) < 2 or not value.endswith("'") or "'" in value[1:-1]:
            return None, "unterminated single-quoted"
        return value[1:-1], None
    if value.startswith('"'):
        match = re.fullmatch(r'"((?:[^"\\]|\\["\\])*)"', value)
        if not match:
            return None, "malformed double-quoted"
        return re.sub(r'\\(["\\])', r"\1", match[1]), None
    return value, None


def parse(text):
    """Parse KEY=VALUE lines as data. Values may be bare, 'single-quoted' or
    "double-quoted" with \\" and \\\\ escapes; nothing is expanded or executed."""
    values, problems = {}, []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or not KEY.fullmatch(key):
            problems.append(f"line {number}: expected KEY=VALUE")
            continue
        value, problem = unquote(value.strip())
        if problem:
            problems.append(f"line {number}: {problem} value for {key}")
            continue
        if key in values:
            problems.append(f"line {number}: {key} is set more than once")
        values[key] = value
    return values, problems


def render(values):
    lines = [f"# Swirl Cloud installation inputs; schema version {SCHEMA_VERSION}.",
             "# Contains credentials: keep this file mode 0600 and outside Git.",
             f'{VERSION_KEY}="{SCHEMA_VERSION}"']
    for section in SECTIONS:
        items = [item for item in INPUTS if item.section == section and values.get(item.name, "") != ""]
        if items or any(values.get(name) for name, item in SECRET_FILES.items() if item.section == section):
            lines.append(f"\n# {section}")
            for item in items:
                escaped = values[item.name].replace("\\", "\\\\").replace('"', '\\"')
                lines.append(f'{item.name}="{escaped}"')
        references = [name for name, item in SECRET_FILES.items() if item.section == section and values.get(name)]
        for name in references:
            escaped = values[name].replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'{name}="{escaped}"')
    return "\n".join(lines) + "\n"


def merge_secrets(values, text):
    """Merge NAME=value secret lines (for example from stdin); return (values, problems)."""
    extra, problems = parse(text)
    merged = dict(values)
    for name, value in extra.items():
        item = BY_NAME.get(name)
        if not item or not item.secret:
            problems.append(f"{name}: only secret inputs may be supplied on stdin")
        elif values.get(name) or values.get(name + FILE_SUFFIX):
            problems.append(f"{name}: set in both the input file and stdin")
        else:
            merged[name] = value
    return merged, problems


def _file_permission_problems(path, info):
    problems = []
    if not stat.S_ISREG(info.st_mode):
        problems.append(f"{path}: must be a regular file")
    if info.st_mode & 0o077:
        problems.append(f"{path}: must not be accessible by group or others (chmod 600)")
    if info.st_uid not in (os.getuid(), 0):
        problems.append(f"{path}: must be owned by the installing user")
    return problems


def read(path, *, check_permissions=True, secrets_text=None):
    """Read and validate a file; raise InputError listing every problem."""
    path = Path(path)
    try:
        info = path.stat()
        text = path.read_text()
    except (OSError, UnicodeError):
        raise InputError([f"{path}: cannot be read"]) from None
    problems = _file_permission_problems(path, info) if check_permissions else []
    if any(ord(c) < 32 and c not in "\n\t\r" for c in text):
        problems.append(f"{path}: contains control characters")
    values, parse_problems = parse(text)
    if secrets_text is not None:
        values, secret_problems = merge_secrets(values, secrets_text)
        parse_problems += secret_problems
    problems += parse_problems + validate(values)
    if problems:
        raise InputError(problems)
    values.pop(VERSION_KEY)
    return values


def write(path, values):
    """Atomically write a 0600 file; the directory is created 0700 when missing."""
    path = Path(path)
    if path.is_symlink():
        raise OSError(f"Refusing to write installer inputs through symlink: {path}")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".install-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as handle:
            handle.write(render(values))
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
