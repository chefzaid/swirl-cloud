#!/usr/bin/env python3
"""Compile a single-file Swirl application contract (<30 lines) into platform manifests (TODO §64).

Eliminates multi-file boilerplate from application repositories: developers commit one
short swirl-app.yaml (or .json) declaring name, image, port, healthPath, hosts, and
needed data services; the platform generates version-2 onboarding.json, hardened
PSS-restricted Kubernetes manifests, ExternalSecrets, NetworkPolicies, PDBs, Ingress/
HTTPRoute, Argo CD Applications, and a concise shared-CI include outside the app repo.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

_LIB_DIR = str(Path(__file__).resolve().parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import custom_environments as _custom_envs  # noqa: E402
from cloud_validation import safe_write_text as _cv_safe_write_text, strict_int as _cv_strict_int  # noqa: E402

try:
    import yaml
except ImportError:
    yaml = None

DNS_LABEL_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
CUSTOM_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
FORBIDDEN_CUSTOM_SUFFIXES = (".local", ".internal", ".localhost", ".cluster.local")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
ALLOWED_DATA_SERVICES = ("postgres", "redis", "kafka", "valkey", "bucket")
ONBOARDING_DATA_SERVICES = {"postgres", "redis", "kafka"}
ENV_PRIORITIES = {
    "int": "integration",
    "uat": "preproduction",
    "prod": "production",
}
DEFAULT_ENV_QUOTAS = {
    "int": {
        "requests.cpu": "2",
        "limits.cpu": "4",
        "requests.memory": "2Gi",
        "limits.memory": "4Gi",
        "pods": "15",
        "persistentvolumeclaims": "5",
    },
    "uat": {
        "requests.cpu": "4",
        "limits.cpu": "8",
        "requests.memory": "4Gi",
        "limits.memory": "8Gi",
        "pods": "25",
        "persistentvolumeclaims": "10",
    },
    "prod": {
        "requests.cpu": "8",
        "limits.cpu": "16",
        "requests.memory": "8Gi",
        "limits.memory": "16Gi",
        "pods": "50",
        "persistentvolumeclaims": "20",
    },
}
DEFAULT_CUSTOM_ENV_QUOTA = {
    "requests.cpu": "2",
    "limits.cpu": "4",
    "requests.memory": "2Gi",
    "limits.memory": "4Gi",
    "pods": "15",
    "persistentvolumeclaims": "5",
}
K8S_QUANTITY_RE = re.compile(r"^[0-9]+(\.[0-9]+)?(m|Ki|Mi|Gi|Ti|k|M|G|T)?\Z")
DATA_SECRET_KEYS = {
    "postgres": ("database", "DATABASE_URL"),
    "redis": ("redis", "REDIS_URL"),
    "kafka": ("kafka", "KAFKA_BOOTSTRAP_SERVERS"),
    "valkey": ("valkey", "VALKEY_URL"),
    "bucket": ("bucket", "S3_BUCKET_ENDPOINT"),
}
DATA_EGRESS_PORTS = {
    "postgres": 5432,
    "redis": 6379,
    "valkey": 6379,
    "kafka": 9094,
    "bucket": 9000,
}


class AppContractError(ValueError):
    """Raised when a swirl-app contract violates platform rules."""


def _dump_yaml(docs):
    if yaml is not None:
        if isinstance(docs, list):
            return yaml.safe_dump_all(docs, sort_keys=False)
        return yaml.safe_dump(docs, sort_keys=False)
    if isinstance(docs, list):
        return "\n---\n".join(json.dumps(d, indent=2, sort_keys=True) for d in docs) + "\n"
    return json.dumps(docs, indent=2, sort_keys=True) + "\n"


def load_contract(path):
    p = Path(path)
    if p.is_symlink():
        raise AppContractError(f"Refusing symlinked contract file: {p}")
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise AppContractError(f"Failed to read contract {p}: {exc}") from None
    non_empty_lines = [ln for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    try:
        if p.suffix.lower() == ".json":
            data = json.loads(raw)
        elif yaml is not None:
            data = yaml.safe_load(raw)
        else:
            data = json.loads(raw)
    except Exception as exc:
        raise AppContractError(f"Malformed contract {p}: {exc}") from None
    if not isinstance(data, dict):
        raise AppContractError("App contract must be a mapping")
    data["_line_count"] = len(non_empty_lines)
    return data


DEFAULT_KIND_QUOTAS = {
    "development": DEFAULT_ENV_QUOTAS["int"],
    "testing": DEFAULT_ENV_QUOTAS["int"],
    "staging": DEFAULT_ENV_QUOTAS["uat"],
    "production": DEFAULT_ENV_QUOTAS["prod"],
}
INFERRED_ENV_KINDS = {
    "int": "development",
    "dev": "development",
    "development": "development",
    "qa": "testing",
    "test": "testing",
    "testing": "testing",
    "uat": "staging",
    "staging": "staging",
    "preprod": "staging",
    "prod": "production",
    "production": "production",
}


def _parse_topology_entries(p, raw):
    try:
        data = json.loads(raw) if (p.suffix.lower() == ".json" or yaml is None) else yaml.safe_load(raw)
    except Exception as exc:
        raise AppContractError(f"Malformed environments topology {p}: {exc}") from None
    if isinstance(data, dict) and "environments" in data:
        return data["environments"]
    if isinstance(data, list):
        return data
    raise AppContractError("Environments topology file must be a list or {environments: [...]} mapping")


def load_environments_topology(path):
    """Load and validate an installation environment topology file (JSON or YAML)."""
    p = Path(path)
    if p.is_symlink():
        raise AppContractError(f"Refusing symlinked environments topology file: {p}")
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise AppContractError(f"Failed to read environments topology {p}: {exc}") from None
    entries = _parse_topology_entries(p, raw)
    try:
        return _custom_envs.validate_environment_topology(entries)
    except _custom_envs.CustomEnvironmentError as exc:
        raise AppContractError(str(exc)) from exc


def _strict_int(val, label):
    return _cv_strict_int(val, label, error_cls=AppContractError)


def _build_env_meta_from_kinds(environments, raw_kinds) -> dict:
    if raw_kinds is None:
        return {
            env: {"kind": INFERRED_ENV_KINDS.get(env, "development"), "order": idx, **_custom_envs.behavior_for_kind(INFERRED_ENV_KINDS.get(env, "development"))}
            for idx, env in enumerate(environments)
        }
    entries = [
        {"name": env, "kind": str(raw_kinds.get(env, INFERRED_ENV_KINDS.get(env, ""))).strip().lower()}
        for env in environments
    ]
    try:
        validated_topo = _custom_envs.validate_environment_topology(entries)
    except _custom_envs.CustomEnvironmentError as exc:
        raise AppContractError(str(exc)) from exc
    return {entry["name"]: {"kind": entry["kind"], "order": entry["order"], **entry["behavior"]} for entry in validated_topo}


def _validate_contract_environments(contract, topology):
    environments = list(contract.get("environments") or ([e["name"] for e in topology] if topology else ["int", "uat", "prod"]))
    if not environments:
        raise AppContractError("Contract must declare at least one environment")
    bad_env = next((env for env in environments if not DNS_LABEL_RE.fullmatch(str(env))), None)
    if bad_env is not None:
        raise AppContractError(f"Invalid environment name {bad_env!r}")

    raw_kinds = contract.get("environmentKinds")
    if raw_kinds is not None and not isinstance(raw_kinds, dict):
        raise AppContractError("environmentKinds must be a mapping of {env: kind}")

    if topology is not None:
        topo_by_name = {e["name"]: e for e in topology}
        unknown = [e for e in environments if e not in topo_by_name]
        if unknown:
            raise AppContractError(f"Contract environment(s) {', '.join(unknown)} not declared in installation topology")
        environments = [e["name"] for e in topology if e["name"] in set(environments)]
        env_meta = {env: {"kind": topo_by_name[env]["kind"], "order": topo_by_name[env]["order"], **topo_by_name[env]["behavior"]} for env in environments}
        return environments, env_meta
    return environments, _build_env_meta_from_kinds(environments, raw_kinds)


def _validate_contract_autoscaling(raw_as, resources):
    if raw_as is None:
        return None
    if not isinstance(raw_as, dict):
        raise AppContractError("autoscaling must be a mapping")
    min_r = _strict_int(raw_as.get("minReplicas", 1), "autoscaling.minReplicas")
    max_r = _strict_int(raw_as.get("maxReplicas", max(min_r, 3)), "autoscaling.maxReplicas")
    if min_r < 1 or max_r < min_r or max_r > 50:
        raise AppContractError(f"autoscaling requires 1 <= minReplicas ({min_r}) <= maxReplicas ({max_r}) <= 50")
    target_cpu = _strict_int(raw_as.get("targetCpuUtilization", 70), "autoscaling.targetCpuUtilization")
    if target_cpu < 30 or target_cpu > 95:
        raise AppContractError(f"autoscaling.targetCpuUtilization must be 30..95, got {target_cpu}")
    max_cpu = str(raw_as.get("maxCpu", resources["limits"]["cpu"])).strip()
    max_mem = str(raw_as.get("maxMemory", resources["limits"]["memory"])).strip()
    if not K8S_QUANTITY_RE.fullmatch(max_cpu) or not K8S_QUANTITY_RE.fullmatch(max_mem):
        raise AppContractError("autoscaling maxCpu and maxMemory must be valid Kubernetes quantities")
    return {
        "minReplicas": min_r, "maxReplicas": max_r, "targetCpuUtilization": target_cpu,
        "maxCpu": max_cpu, "maxMemory": max_mem, "inPlaceResize": bool(raw_as.get("inPlaceResize", True)),
    }


def _apply_env_quota_overrides(base_q, override, env):
    if not isinstance(override, dict):
        raise AppContractError(f"quotas.{env} must be a mapping")
    for qk, qv in override.items():
        if qk not in base_q:
            raise AppContractError(f"Unsupported quota key {qk!r} for environment {env!r}")
        qvs = str(qv).strip()
        if qk in ("pods", "persistentvolumeclaims"):
            if not qvs.isdigit() or int(qvs) < 1:
                raise AppContractError(f"Quota {qk} for {env} must be a positive integer")
        elif not K8S_QUANTITY_RE.fullmatch(qvs):
            raise AppContractError(f"Invalid Kubernetes quantity {qvs!r} for quota {qk} in {env}")
        base_q[qk] = qvs


def _validate_contract_quotas(raw_quotas, environments, env_meta):
    if not isinstance(raw_quotas, dict):
        raise AppContractError("quotas must be a mapping keyed by environment name")
    quotas = {}
    for env in environments:
        kind = env_meta[env]["kind"]
        base_q = dict(DEFAULT_ENV_QUOTAS.get(env, DEFAULT_KIND_QUOTAS.get(kind, DEFAULT_CUSTOM_ENV_QUOTA)))
        override = raw_quotas.get(env)
        if override is not None:
            _apply_env_quota_overrides(base_q, override, env)
        quotas[env] = base_q
    return quotas


def _validate_single_custom_domain(raw_d, seen_domains):
    d = str(raw_d or "").strip().lower()
    if "*" in d:
        raise AppContractError(f"Wildcard custom domain {d!r} is refused")
    if not CUSTOM_DOMAIN_RE.fullmatch(d) or len(d) > 253 or d.endswith(FORBIDDEN_CUSTOM_SUFFIXES):
        raise AppContractError(f"Invalid public custom domain {d!r}")
    if d in seen_domains:
        raise AppContractError(f"Duplicate custom domain {d!r}")
    seen_domains.add(d)
    return d


def _validate_contract_custom_domains(raw_custom, environments, env_meta):
    custom_domains = {env: [] for env in environments}
    if raw_custom is None:
        return custom_domains
    if isinstance(raw_custom, list):
        prod_targets = [e for e in environments if env_meta[e]["kind"] == "production"]
        raw_map = {(prod_targets or [environments[-1]])[0]: raw_custom}
    elif isinstance(raw_custom, dict):
        raw_map = raw_custom
    else:
        raise AppContractError("customDomains must be a list of FQDNs or a {env: [fqdns]} mapping")
    seen_domains = set()
    for env_key, dom_list in raw_map.items():
        if env_key not in custom_domains:
            raise AppContractError(f"customDomains references undeclared environment {env_key!r}")
        if not isinstance(dom_list, list):
            raise AppContractError(f"customDomains.{env_key} must be a list of FQDNs")
        custom_domains[env_key] = [_validate_single_custom_domain(raw_d, seen_domains) for raw_d in dom_list]
    return custom_domains


_ENV_VAR_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]*")


def _validate_contract_replicas(raw_replicas, environments):
    if isinstance(raw_replicas, bool):
        raise AppContractError("replicas must be an integer or {env: count} mapping, not boolean")
    if isinstance(raw_replicas, int):
        replicas = {env: raw_replicas for env in environments}
    elif isinstance(raw_replicas, dict):
        replicas = {env: _strict_int(raw_replicas.get(env, 1), f"replicas.{env}") for env in environments}
    else:
        raise AppContractError("replicas must be an integer or {env: count} mapping")
    for env, count in replicas.items():
        if count < 1 or count > 50:
            raise AppContractError(f"Replica count for {env} must be between 1 and 50")
    return replicas


def _validate_contract_env_vars(raw_env):
    env_vars = {}
    for k, v in (raw_env or {}).items():
        ks = str(k)
        if not _ENV_VAR_NAME_RE.fullmatch(ks):
            raise AppContractError(f"Invalid environment variable name {ks!r}")
        if any(tok in ks for tok in ("SECRET", "PASSWORD", "TOKEN", "PRIVATE_KEY")):
            raise AppContractError(f"Plaintext secret-like env var {ks!r} is forbidden in swirl-app contract; store in Vault")
        env_vars[ks] = str(v)
    return env_vars


def _validate_contract_resources(res_cfg):
    cfg = dict(res_cfg or {})
    resources = {
        "requests": {"cpu": str(cfg.get("cpuRequest", "100m")).strip(), "memory": str(cfg.get("memoryRequest", "256Mi")).strip()},
        "limits": {"cpu": str(cfg.get("cpuLimit", "500m")).strip(), "memory": str(cfg.get("memoryLimit", "512Mi")).strip()},
    }
    for scope, qmap in resources.items():
        for rk, rv in qmap.items():
            if not K8S_QUANTITY_RE.fullmatch(rv):
                raise AppContractError(f"Invalid Kubernetes quantity {rv!r} for resources.{scope}.{rk}")
    return resources


def _validate_contract_core_fields(contract, *, allow_mutable_tag=False):
    if contract.get("schemaVersion", 1) != 1:
        raise AppContractError(f"Unsupported schemaVersion {contract.get('schemaVersion')!r}")
    name = str(contract.get("name") or "").strip()
    if not DNS_LABEL_RE.fullmatch(name) or len(name) > 40:
        raise AppContractError(f"Invalid application name {name!r}: must be lowercase DNS-1123 <= 40 chars")
    image = str(contract.get("image") or "").strip()
    if not image or any(c.isspace() or ord(c) < 32 for c in image):
        raise AppContractError("Contract must specify a valid container image reference")
    if not allow_mutable_tag and (image.lower().endswith(":latest") or (":" not in image.split("/")[-1] and "@" not in image)):
        raise AppContractError(f"Mutable or untagged image {image!r} is refused; pin a tag or @sha256 digest")
    raw_port = contract.get("port")
    port = _strict_int((0, raw_port)[raw_port is not None], "port")
    if port < 1024 or port > 65535:
        raise AppContractError(f"Container port {port} must be unprivileged (1024..65535) for PSS restricted")
    health_path = str(contract.get("healthPath") or "/healthz").strip()
    if not health_path.startswith("/") or any(c.isspace() or ord(c) < 32 for c in health_path):
        raise AppContractError(f"Invalid healthPath {health_path!r}")
    return name, image, port, health_path


def validate_contract(contract, *, allow_mutable_tag=False, topology=None):
    """Validate and normalize a single-file app contract."""
    name, image, port, health_path = _validate_contract_core_fields(contract, allow_mutable_tag=allow_mutable_tag)
    environments, env_meta = _validate_contract_environments(contract, topology)
    replicas = _validate_contract_replicas(contract.get("replicas", 1), environments)

    data_services = list(contract.get("data") or [])
    for svc in data_services:
        if svc not in ALLOWED_DATA_SERVICES:
            raise AppContractError(f"Unsupported data service {svc!r}; allowed: {', '.join(ALLOWED_DATA_SERVICES)}")

    host_prefix = str(contract.get("hostPrefix") or name).strip()
    if not DNS_LABEL_RE.fullmatch(host_prefix):
        raise AppContractError(f"Invalid hostPrefix {host_prefix!r}")

    resources = _validate_contract_resources(contract.get("resources"))
    env_vars = _validate_contract_env_vars(contract.get("env"))

    return {
        "schemaVersion": 1, "name": name, "image": image, "digestPinned": bool(DIGEST_RE.search(image)),
        "port": port, "healthPath": health_path, "environments": environments, "envMeta": env_meta,
        "replicas": replicas, "data": data_services, "hostPrefix": host_prefix,
        "customDomains": _validate_contract_custom_domains(contract.get("customDomains"), environments, env_meta),
        "mail": bool(contract.get("mail", False)), "tracing": bool(contract.get("tracing", False)),
        "resources": resources,
        "quotas": _validate_contract_quotas(contract.get("quotas") or {}, environments, env_meta),
        "autoscaling": _validate_contract_autoscaling(contract.get("autoscaling"), resources),
        "env": env_vars, "lineCount": int(contract.get("_line_count", 0)),
    }


def compile_custom_domains(cfg):
    """Render DNS ownership TXT records, ACME Certificate refs, and SLO probe URLs for custom domains (TODO §35)."""
    name = cfg["name"]
    entries = []
    for env in cfg["environments"]:
        for idx, dom in enumerate(cfg.get("customDomains", {}).get(env, []), 1):
            token = hashlib.sha256(f"{name}:{env}:{dom}".encode("utf-8")).hexdigest()[:32]
            entries.append({
                "environment": env,
                "domain": dom,
                "ownershipTxtRecord": f"_swirl-verify.{dom}",
                "ownershipTxtValue": f"swirl-verify={token}",
                "certificateIssuer": "swirl-acme-http01",
                "tlsSecretName": f"{name}-{env}-custom-{idx}-tls",
                "sloProbeUrl": f"https://{dom}{cfg['healthPath']}",
            })
    return {"version": 1, "application": name, "customDomains": entries}


def compile_project_namespace(cfg, env):
    """Render per-application isolated Namespace (PSS-restricted), ResourceQuota (including prod), and LimitRange (TODO §64)."""
    name = cfg["name"]
    ns = f"apps-{name}-{env}"
    labels = {
        "app.kubernetes.io/name": name,
        "app.kubernetes.io/managed-by": "swirl-app-contract",
        "swirl.cloud/application": name,
        "swirl.cloud/environment": env,
        "swirl.cloud/isolation": "per-app-namespace",
    }
    ns_labels = {
        **labels,
        "pod-security.kubernetes.io/enforce": "restricted",
        "pod-security.kubernetes.io/audit": "restricted",
        "pod-security.kubernetes.io/warn": "restricted",
    }
    return [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": ns, "labels": ns_labels},
        },
        {
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": {"name": f"{name}-{env}-quota", "namespace": ns, "labels": labels},
            "spec": {"hard": dict(cfg["quotas"][env])},
        },
        {
            "apiVersion": "v1",
            "kind": "LimitRange",
            "metadata": {"name": f"{name}-{env}-defaults", "namespace": ns, "labels": labels},
            "spec": {
                "limits": [
                    {
                        "type": "Container",
                        "defaultRequest": dict(cfg["resources"]["requests"]),
                        "default": dict(cfg["resources"]["limits"]),
                    }
                ]
            },
        },
    ]


def compile_project_access(cfg):
    """Render per-application Keycloak groups (owner, developer, viewer) mapped to GitLab, Argo CD, Grafana and Kibana (TODO §64)."""
    name = cfg["name"]
    namespaces = [f"apps-{name}-{env}" for env in cfg["environments"]]
    return {
        "version": 1,
        "application": name,
        "isolation": "per-app-namespace",
        "namespaces": namespaces,
        "keycloakGroups": [
            {
                "role": "owner",
                "name": f"project-{name}-owner",
                "gitlab": {"project": name, "accessLevel": "Owner", "accessLevelId": 50},
                "argocd": {"project": f"project-{name}", "role": f"proj:project-{name}:owner"},
                "grafana": {"folder": f"app-{name}", "permission": "Admin"},
                "kibana": {
                    "space": f"app-{name}",
                    "namespaceFilter": namespaces,
                    "privilege": "all",
                },
            },
            {
                "role": "developer",
                "name": f"project-{name}-developer",
                "gitlab": {"project": name, "accessLevel": "Developer", "accessLevelId": 30},
                "argocd": {"project": f"project-{name}", "role": f"proj:project-{name}:developer"},
                "grafana": {"folder": f"app-{name}", "permission": "Editor"},
                "kibana": {
                    "space": f"app-{name}",
                    "namespaceFilter": namespaces,
                    "privilege": "all",
                },
            },
            {
                "role": "viewer",
                "name": f"project-{name}-viewer",
                "gitlab": {"project": name, "accessLevel": "Reporter", "accessLevelId": 20},
                "argocd": {"project": f"project-{name}", "role": f"proj:project-{name}:viewer"},
                "grafana": {"folder": f"app-{name}", "permission": "Viewer"},
                "kibana": {
                    "space": f"app-{name}",
                    "namespaceFilter": namespaces,
                    "privilege": "read",
                },
            },
        ],
    }


def _env_meta_for(cfg, env):
    env_meta = cfg.get("envMeta") or {}
    if env in env_meta:
        return env_meta[env]
    kind = INFERRED_ENV_KINDS.get(env, "development")
    return {"kind": kind, "order": 0, **_custom_envs.behavior_for_kind(kind)}


def compile_argocd_project(cfg, *, repo_url, argocd_namespace="infra"):
    """Render an isolated Argo CD AppProject scoped strictly to this application's namespaces and Keycloak groups."""
    name = cfg["name"]
    proj = f"project-{name}"
    non_prod_envs = [e for e in cfg["environments"] if _env_meta_for(cfg, e)["kind"] != "production"]
    dev_policies = [f"p, proj:{proj}:developer, applications, get, {proj}/*, allow"]
    for env in non_prod_envs:
        dev_policies.append(f"p, proj:{proj}:developer, applications, sync, {proj}/{name}-{env}, allow")
        dev_policies.append(f"p, proj:{proj}:developer, applications, action/*, {proj}/{name}-{env}, allow")
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AppProject",
        "metadata": {
            "name": proj,
            "namespace": argocd_namespace,
            "labels": {"swirl.cloud/application": name, "swirl.cloud/isolation": "per-app-namespace"},
        },
        "spec": {
            "description": f"Isolated project for {name} (TODO §64 / ADR 0037)",
            "sourceRepos": [repo_url],
            "destinations": [
                {"name": "in-cluster", "namespace": f"apps-{name}-{env}"}
                for env in cfg["environments"]
            ],
            "clusterResourceWhitelist": [],
            "namespaceResourceBlacklist": [
                {"group": "", "kind": "ResourceQuota"},
                {"group": "", "kind": "LimitRange"},
                {"group": "rbac.authorization.k8s.io", "kind": "Role"},
                {"group": "rbac.authorization.k8s.io", "kind": "RoleBinding"},
            ],
            "roles": [
                {
                    "name": "owner",
                    "description": f"Owners of {name}",
                    "groups": [f"project-{name}-owner"],
                    "policies": [
                        f"p, proj:{proj}:owner, applications, get, {proj}/*, allow",
                        f"p, proj:{proj}:owner, applications, sync, {proj}/*, allow",
                        f"p, proj:{proj}:owner, applications, action/*, {proj}/*, allow",
                        f"p, proj:{proj}:owner, applications, override, {proj}/*, allow",
                    ],
                },
                {
                    "name": "developer",
                    "description": f"Developers of {name} (non-prod sync, read-only prod)",
                    "groups": [f"project-{name}-developer"],
                    "policies": dev_policies,
                },
                {
                    "name": "viewer",
                    "description": f"Read-only viewers of {name} (sees no other application)",
                    "groups": [f"project-{name}-viewer"],
                    "policies": [
                        f"p, proj:{proj}:viewer, applications, get, {proj}/*, allow",
                    ],
                },
            ],
        },
    }


def compile_onboarding_json(cfg):
    """Render Swirl Cloud onboarding contract version 2 (infra/onboarding.json)."""
    deployment = {
        "inventory": "infra/deployment-environments.json",
        "settingsDirectory": "infra/environments",
        "defaultEnvironment": cfg["environments"][0],
        "dataServices": [s for s in cfg["data"] if s in ONBOARDING_DATA_SERVICES],
    }
    if cfg["mail"]:
        deployment["mail"] = True
    if cfg["tracing"]:
        deployment["observability"] = {"tracing": True}
    return {"version": 2, "deployment": deployment}


def compile_promotion_order(cfg):
    """Render the ordered release promotion plan derived from environment kinds (TODO §52)."""
    stages = []
    for idx, env in enumerate(cfg["environments"]):
        meta = cfg["envMeta"][env]
        stages.append({
            "name": env,
            "kind": meta["kind"],
            "order": idx,
            "namespace": f"apps-{cfg['name']}-{env}",
            "requires": list(cfg["environments"][:idx]),
            "automatedSync": not meta["require_release_promotion"],
            "protectedReleaseRunner": meta["protected_release_runner"],
            "priorityClass": meta["priority_class"],
            "mailCatcherEnabled": meta["mail_catcher_enabled"],
            "traceSampleRate": meta["trace_sample_rate"],
        })
    return {
        "version": 1,
        "application": cfg["name"],
        "stages": stages,
    }


def _build_external_secrets(cfg, name, ns, env, labels):
    """Build Vault-backed ExternalSecrets and matching envFrom secretRefs for data/mail/tracing."""
    leaves = [DATA_SECRET_KEYS[svc][0] for svc in cfg["data"]]
    if cfg["mail"]:
        leaves.append("mail")
    if cfg["tracing"]:
        leaves.append("observability")
    secret_refs = []
    external_secrets = []
    for vault_leaf in leaves:
        sec_name = f"{name}-{vault_leaf}"
        secret_refs.append({"secretRef": {"name": sec_name}})
        external_secrets.append({
            "apiVersion": "external-secrets.io/v1",
            "kind": "ExternalSecret",
            "metadata": {"name": sec_name, "namespace": ns, "labels": labels},
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": {"kind": "ClusterSecretStore", "name": f"vault-backend-{env}"},
                "target": {"name": sec_name, "creationPolicy": "Owner"},
                "dataFrom": [{"extract": {"key": f"apps/{name}/{env}/{vault_leaf}"}}],
            },
        })
    return secret_refs, external_secrets


def _build_app_container_spec(cfg, name, secret_refs):
    """Build hardened PSS-restricted container spec with probes and optional in-place resize policy."""
    container = {
        "name": name,
        "image": cfg["image"],
        "imagePullPolicy": "IfNotPresent",
        "ports": [{"name": "http", "containerPort": cfg["port"], "protocol": "TCP"}],
        "env": [{"name": k, "value": v} for k, v in sorted(cfg["env"].items())],
        "envFrom": secret_refs,
        "resources": cfg["resources"],
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "runAsNonRoot": True,
            "runAsUser": 10001,
            "runAsGroup": 10001,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
        "readinessProbe": {
            "httpGet": {"path": cfg["healthPath"], "port": "http"},
            "initialDelaySeconds": 5,
            "periodSeconds": 10,
        },
        "livenessProbe": {
            "httpGet": {"path": cfg["healthPath"], "port": "http"},
            "initialDelaySeconds": 15,
            "periodSeconds": 20,
        },
    }
    as_cfg = cfg.get("autoscaling")
    if as_cfg and as_cfg["inPlaceResize"]:
        container["resizePolicy"] = [
            {"resourceName": "cpu", "restartPolicy": "NotRequired"},
            {"resourceName": "memory", "restartPolicy": "NotRequired"},
        ]
    return container


def _build_workload_manifests(cfg, name, ns, env, meta, labels, secret_refs):
    """Build ServiceAccount, hardened PSS-restricted Deployment, and ClusterIP Service."""
    sa = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": name, "namespace": ns, "labels": labels},
        "automountServiceAccountToken": False,
    }
    as_cfg = cfg.get("autoscaling")
    pod_spec = {
        "serviceAccountName": name,
        "automountServiceAccountToken": False,
        "hostUsers": False,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 10001,
            "runAsGroup": 10001,
            "fsGroup": 10001,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [_build_app_container_spec(cfg, name, secret_refs)],
        "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}],
        "priorityClassName": meta["priority_class"],
    }
    dep_meta = {"name": name, "namespace": ns, "labels": labels}
    if as_cfg:
        dep_meta["annotations"] = {
            "swirl.cloud/autoscaling-max-cpu": as_cfg["maxCpu"],
            "swirl.cloud/autoscaling-max-memory": as_cfg["maxMemory"],
            "swirl.cloud/autoscaling-mode": "InPlaceOrRecreate" if as_cfg["inPlaceResize"] else "Recreate",
        }
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": dep_meta,
        "spec": {
            "replicas": max(cfg["replicas"][env], as_cfg["minReplicas"]) if as_cfg else cfg["replicas"][env],
            "selector": {"matchLabels": {"app.kubernetes.io/name": name}},
            "template": {"metadata": {"labels": labels}, "spec": pod_spec},
        },
    }
    service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": ns, "labels": labels},
        "spec": {
            "type": "ClusterIP",
            "selector": {"app.kubernetes.io/name": name},
            "ports": [{"name": "http", "port": 80, "targetPort": "http", "protocol": "TCP"}],
        },
    }
    return sa, deployment, service


def _build_app_netpol(cfg, name, ns, labels):
    egress_rules = [{
        "to": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
        }],
        "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
    }]
    for svc in cfg["data"]:
        egress_rules.append({
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}}}],
            "ports": [{"protocol": "TCP", "port": DATA_EGRESS_PORTS[svc]}],
        })
    if cfg["tracing"]:
        egress_rules.append({
            "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}}}],
            "ports": [{"protocol": "TCP", "port": 4318}],
        })
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"{name}-isolation", "namespace": ns, "labels": labels},
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{
                "from": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}},
                }],
                "ports": [{"protocol": "TCP", "port": cfg["port"]}],
            }],
            "egress": egress_rules,
        },
    }


def _build_app_route(name, ns, env, all_hosts, env_custom_domains, labels, *, use_gateway_api):
    if use_gateway_api:
        return {
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {
                "parentRefs": [{"name": "swirl-gateway", "namespace": "infra", "sectionName": "https"}],
                "hostnames": all_hosts,
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                    "backendRefs": [{"name": name, "port": 80}],
                }],
            },
        }
    ingress_spec = {
        "ingressClassName": "traefik",
        "rules": [
            {
                "host": h,
                "http": {
                    "paths": [{
                        "path": "/",
                        "pathType": "Prefix",
                        "backend": {"service": {"name": name, "port": {"number": 80}}},
                    }]
                },
            }
            for h in all_hosts
        ],
    }
    if env_custom_domains:
        ingress_spec["tls"] = [
            {"hosts": [dom], "secretName": f"{name}-{env}-custom-{idx}-tls"}
            for idx, dom in enumerate(env_custom_domains, 1)
        ]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "Ingress",
        "metadata": {
            "name": name,
            "namespace": ns,
            "labels": labels,
            "annotations": {"traefik.ingress.kubernetes.io/router.entrypoints": "websecure"},
        },
        "spec": ingress_spec,
    }


def _build_custom_domain_docs(cfg, name, ns, env, env_custom_domains, labels):
    if not env_custom_domains:
        return []
    docs = [
        {
            "apiVersion": "cert-manager.io/v1",
            "kind": "Certificate",
            "metadata": {"name": f"{name}-{env}-custom-{idx}-tls", "namespace": ns, "labels": labels},
            "spec": {
                "secretName": f"{name}-{env}-custom-{idx}-tls",
                "dnsNames": [dom],
                "issuerRef": {"kind": "ClusterIssuer", "name": "swirl-acme-http01"},
            },
        }
        for idx, dom in enumerate(env_custom_domains, 1)
    ]
    docs.append({
        "apiVersion": "monitoring.coreos.com/v1",
        "kind": "Probe",
        "metadata": {"name": f"{name}-{env}-custom-domains-slo", "namespace": ns, "labels": labels},
        "spec": {
            "jobName": "availability-probes",
            "interval": "30s",
            "module": "http_2xx",
            "prober": {"url": "blackbox-exporter.infra.svc.cluster.local:9115"},
            "targets": {"staticConfig": {"static": [f"https://{dom}{cfg['healthPath']}" for dom in env_custom_domains]}},
        },
    })
    return docs


def _build_network_and_routing(cfg, name, ns, env, host, labels, *, use_gateway_api=False):
    """Build NetworkPolicy, Ingress/HTTPRoute, and optional custom-domain Certificates and Probe."""
    env_custom_domains = list(cfg.get("customDomains", {}).get(env, []))
    netpol = _build_app_netpol(cfg, name, ns, labels)
    route = _build_app_route(name, ns, env, [host, *env_custom_domains], env_custom_domains, labels, use_gateway_api=use_gateway_api)
    custom_docs = _build_custom_domain_docs(cfg, name, ns, env, env_custom_domains, labels)
    return netpol, route, custom_docs


def _build_autoscaling_and_pdb(cfg, name, ns, env, labels):
    """Build optional HorizontalPodAutoscaler and PodDisruptionBudget."""
    extra = []
    as_cfg = cfg.get("autoscaling")
    if as_cfg:
        extra.append({
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": name},
                "minReplicas": as_cfg["minReplicas"],
                "maxReplicas": as_cfg["maxReplicas"],
                "metrics": [{
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": {"type": "Utilization", "averageUtilization": as_cfg["targetCpuUtilization"]},
                    },
                }],
                "behavior": {
                    "scaleDown": {"stabilizationWindowSeconds": 300},
                    "scaleUp": {"stabilizationWindowSeconds": 30},
                },
            },
        })
    effective_min = max(cfg["replicas"][env], as_cfg["minReplicas"]) if as_cfg else cfg["replicas"][env]
    if effective_min >= 2:
        extra.append({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app.kubernetes.io/name": name}}},
        })
    return extra


def _build_default_alert_rule(name, ns, env, meta, labels):
    """Build default namespace-pinned application PrometheusRule (TODO §52)."""
    return {
        "apiVersion": "monitoring.coreos.com/v1",
        "kind": "PrometheusRule",
        "metadata": {"name": f"{name}-default-alerts", "namespace": ns, "labels": labels},
        "spec": {
            "groups": [{
                "name": f"{ns}.{name}.defaults",
                "rules": [
                    {
                        "alert": "AppPodsCrashLooping",
                        "expr": f'rate(kube_pod_container_status_restarts_total{{namespace="{ns}",pod=~"{name}-.*"}}[15m]) > 0',
                        "for": "10m",
                        "labels": {"severity": "warning", "app": name, "environment": env},
                        "annotations": {"summary": f"{name} ({env}) pods are restarting repeatedly"},
                    },
                    {
                        "alert": "AppDeploymentReplicasUnavailable",
                        "expr": f'kube_deployment_status_replicas_unavailable{{namespace="{ns}",deployment="{name}"}} > 0',
                        "for": "5m",
                        "labels": {
                            "severity": "critical" if meta["kind"] == "production" else "warning",
                            "app": name,
                            "environment": env,
                        },
                        "annotations": {"summary": f"{name} ({env}) has unavailable deployment replicas"},
                    },
                    {
                        "alert": "AppContainerHighMemory",
                        "expr": (
                            f'container_memory_working_set_bytes{{namespace="{ns}",pod=~"{name}-.*",container="{name}"}} / '
                            f'kube_pod_container_resource_limits{{namespace="{ns}",pod=~"{name}-.*",container="{name}",resource="memory"}} > 0.90'
                        ),
                        "for": "10m",
                        "labels": {"severity": "warning", "app": name, "environment": env},
                        "annotations": {"summary": f"{name} ({env}) memory working set exceeds 90% of limit"},
                    },
                ],
            }],
        },
    }


def compile_environment_manifests(cfg, env, *, domain, use_gateway_api=False):
    """Render hardened PSS-restricted Kubernetes manifests for one environment."""
    name = cfg["name"]
    ns = f"apps-{name}-{env}"
    meta = _env_meta_for(cfg, env)
    prod_envs = [e for e in cfg["environments"] if _env_meta_for(cfg, e)["kind"] == "production"]
    is_primary_prod = meta["kind"] == "production" and (env == "prod" or len(prod_envs) == 1)
    host = f"{cfg['hostPrefix']}.{domain}" if is_primary_prod else f"{cfg['hostPrefix']}-{env}.{domain}"
    labels = {
        "app.kubernetes.io/name": name,
        "app.kubernetes.io/managed-by": "swirl-app-contract",
        "swirl.cloud/environment": env,
        "swirl.cloud/environment-kind": meta["kind"],
    }
    secret_refs, external_secrets = _build_external_secrets(cfg, name, ns, env, labels)
    sa, deployment, service = _build_workload_manifests(cfg, name, ns, env, meta, labels, secret_refs)
    netpol, route, custom_docs = _build_network_and_routing(
        cfg, name, ns, env, host, labels, use_gateway_api=use_gateway_api,
    )
    return [
        sa, deployment, service, netpol, route,
        *custom_docs,
        *external_secrets,
        *_build_autoscaling_and_pdb(cfg, name, ns, env, labels),
        _build_default_alert_rule(name, ns, env, meta, labels),
    ]


def compile_argocd_application(cfg, env, *, repo_url, target_revision="HEAD", argocd_namespace="infra"):
    name = cfg["name"]
    ns = f"apps-{name}-{env}"
    meta = _env_meta_for(cfg, env)
    auto_sync = {"prune": True, "selfHeal": True} if not meta["require_release_promotion"] else None
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {
            "name": f"{name}-{env}",
            "namespace": argocd_namespace,
            "labels": {
                "swirl.cloud/application": name,
                "swirl.cloud/environment": env,
                "swirl.cloud/environment-kind": meta["kind"],
            },
        },
        "spec": {
            "project": f"project-{name}",
            "source": {
                "repoURL": repo_url,
                "targetRevision": target_revision,
                "path": f"environments/{env}",
            },
            "destination": {
                "name": "in-cluster",
                "namespace": ns,
            },
            "syncPolicy": {
                "automated": auto_sync,
                "syncOptions": ["CreateNamespace=false", "RespectIgnoreDifferences=true"],
            },
            "ignoreDifferences": [
                {
                    "group": "apps",
                    "kind": kind,
                    "jqPathExpressions": ['.spec.template.metadata.annotations."reloader.stakater.com/last-reloaded-from"'],
                }
                for kind in ("Deployment", "StatefulSet", "DaemonSet")
            ],
        },
    }


def compile_shared_ci_snippet(cfg):
    return (
        "# Generated from single-file swirl-app contract (TODO §64)\n"
        "include:\n"
        "  - project: platform/swirl-cloud\n"
        "    ref: main\n"
        "    file:\n"
        "      - ci/security.gitlab-ci.yml\n"
        "      - ci/swirl-app-v2.gitlab-ci.yml\n"
        "variables:\n"
        f"  SWIRL_APP_NAME: \"{cfg['name']}\"\n"
        f"  SWIRL_DEFAULT_ENV: \"{cfg['environments'][0]}\"\n"
    )


def _safe_write_text(path: Path, text: str, *, base: Path | None = None) -> None:
    _cv_safe_write_text(
        path, text, mode=0o644, label="compiled contract artifact", base=base, mkdir=True, error_cls=AppContractError
    )


def compile_contract_to_dir(contract_path, output_dir, *, domain="apps.example.internal",
                            repo_url="https://gitlab.example.internal/platform/gitops.git",
                            use_gateway_api=False, allow_mutable_tag=False, environments_file=None,
                            argocd_namespace="infra"):
    raw = load_contract(contract_path)
    topology = load_environments_topology(environments_file) if environments_file else None
    cfg = validate_contract(raw, allow_mutable_tag=allow_mutable_tag, topology=topology)
    out = Path(output_dir)
    if out.is_symlink():
        raise AppContractError(f"Refusing symlinked output directory: {out}")
    out.mkdir(parents=True, exist_ok=True)

    written = []
    onboarding = compile_onboarding_json(cfg)
    ob_path = out / "infra/onboarding.json"
    _safe_write_text(ob_path, json.dumps(onboarding, indent=2) + "\n", base=out)
    written.append(str(ob_path))

    promo = compile_promotion_order(cfg)
    promo_path = out / "infra/promotion-order.json"
    _safe_write_text(promo_path, json.dumps(promo, indent=2) + "\n", base=out)
    written.append(str(promo_path))

    custom_info = compile_custom_domains(cfg)
    if custom_info["customDomains"]:
        cd_path = out / "infra/custom-domains.json"
        _safe_write_text(cd_path, json.dumps(custom_info, indent=2) + "\n", base=out)
        written.append(str(cd_path))

    access = compile_project_access(cfg)
    access_path = out / "infra/project-access.json"
    _safe_write_text(access_path, json.dumps(access, indent=2) + "\n", base=out)
    written.append(str(access_path))

    argo_proj = compile_argocd_project(cfg, repo_url=repo_url, argocd_namespace=argocd_namespace)
    argo_proj_path = out / f"argocd/project-{cfg['name']}.yaml"
    _safe_write_text(argo_proj_path, _dump_yaml(argo_proj), base=out)
    written.append(str(argo_proj_path))

    for env in cfg["environments"]:
        ns_docs = compile_project_namespace(cfg, env)
        ns_path = out / f"platform/namespaces/{cfg['name']}-{env}.yaml"
        _safe_write_text(ns_path, _dump_yaml(ns_docs), base=out)
        written.append(str(ns_path))

        docs = compile_environment_manifests(cfg, env, domain=domain, use_gateway_api=use_gateway_api)
        env_path = out / f"environments/{env}/manifests.yaml"
        _safe_write_text(env_path, _dump_yaml(docs), base=out)
        written.append(str(env_path))

        argo = compile_argocd_application(cfg, env, repo_url=repo_url, argocd_namespace=argocd_namespace)
        argo_path = out / f"argocd/{cfg['name']}-{env}.yaml"
        _safe_write_text(argo_path, _dump_yaml(argo), base=out)
        written.append(str(argo_path))

    ci_path = out / ".gitlab-ci-generated.yml"
    _safe_write_text(ci_path, compile_shared_ci_snippet(cfg), base=out)
    written.append(str(ci_path))

    return {
        "name": cfg["name"],
        "lineCount": cfg["lineCount"],
        "compactUnder30Lines": cfg["lineCount"] <= 30,
        "environments": cfg["environments"],
        "namespaces": [f"apps-{cfg['name']}-{e}" for e in cfg["environments"]],
        "accessGroups": [g["name"] for g in access["keycloakGroups"]],
        "dataServices": cfg["data"],
        "gatewayApi": use_gateway_api,
        "files": written,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("contract", help="Path to swirl-app.yaml or swirl-app.json")
    parser.add_argument("--output", required=True, help="Output directory for generated platform manifests")
    parser.add_argument("--domain", default="apps.example.internal", help="Base platform domain")
    parser.add_argument("--repo-url", default="https://gitlab.example.internal/platform/gitops.git")
    parser.add_argument("--gateway-api", action="store_true", help="Emit Gateway API HTTPRoute instead of Ingress")
    parser.add_argument("--environments-file", help="Path to installation custom environment topology (JSON or YAML)")
    parser.add_argument("--argocd-namespace", default="infra", help="Namespace where Argo CD runs (default: infra)")
    parser.add_argument("--allow-mutable-tag", action="store_true", help="Allow :latest/unpinned images (dev only)")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args()

    try:
        summary = compile_contract_to_dir(
            args.contract,
            args.output,
            domain=args.domain,
            repo_url=args.repo_url,
            use_gateway_api=args.gateway_api,
            allow_mutable_tag=args.allow_mutable_tag,
            environments_file=args.environments_file,
            argocd_namespace=args.argocd_namespace,
        )
    except AppContractError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"Compiled {summary['name']} ({summary['lineCount']} lines) -> {len(summary['files'])} files in {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
