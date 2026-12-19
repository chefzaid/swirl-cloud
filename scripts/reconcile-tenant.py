#!/usr/bin/env python3
"""Declarative multi-client Tenant contract reconciler (TODO §50, ADR 0043).

Reconciles a Git-managed tenant specification (tenants/<slug>.yaml) into:
  - PSS-restricted tenant namespaces (tenant-<slug>-<env>)
  - ResourceQuota & LimitRange
  - Default-deny NetworkPolicies isolating tenant-a from tenant-b and infra
  - Tenant-scoped Argo CD AppProject
  - Vault KV + Transit KMS policy bound strictly to tenant namespaces
  - Tier 2 upgrade: Kamaji TenantControlPlane without re-onboarding
  - One-command suspend/quarantine (blocks ingress, preserves data)
  - Offboarding with cryptographic erasure gated on Data Act export verification
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

try:
    import yaml
except ImportError:
    yaml = None

SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,28}[a-z0-9]$")
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


class TenantContractError(ValueError):
    """Raised when a tenant contract violates Swirl Cloud isolation or schema rules."""


def _dump_yaml(docs):
    if yaml is not None:
        if isinstance(docs, list):
            return yaml.safe_dump_all(docs, sort_keys=False)
        return yaml.safe_dump(docs, sort_keys=False)
    if isinstance(docs, list):
        return "\n---\n".join(json.dumps(d, indent=2, sort_keys=True) for d in docs) + "\n"
    return json.dumps(docs, indent=2, sort_keys=True) + "\n"


def load_tenant(path):
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json" or yaml is None:
        data = json.loads(raw)
    else:
        data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise TenantContractError("Tenant contract must be a mapping")
    return data


def validate_tenant(spec):
    if spec.get("schemaVersion", 1) != 1:
        raise TenantContractError(f"Unsupported schemaVersion {spec.get('schemaVersion')!r}")
    slug = str(spec.get("slug") or "").strip()
    if not SLUG_RE.match(slug):
        raise TenantContractError(f"Invalid tenant slug {slug!r}: lowercase DNS-1123 (3..30 chars)")
    if slug in ("infra", "apps", "corp", "kube-system", "argocd", "platform"):
        raise TenantContractError(f"Reserved platform name {slug!r} cannot be used as a tenant slug")

    legal_name = str(spec.get("legalName") or "").strip()
    if len(legal_name) < 2:
        raise TenantContractError("Tenant contract must declare legalName")

    tier = int(spec.get("tier", 1))
    if tier not in (1, 2, 3):
        raise TenantContractError(f"Isolation tier must be 1, 2, or 3, got {tier}")

    envs = list(spec.get("environments") or ["int", "prod"])
    if not envs:
        raise TenantContractError("Tenant must declare at least one environment")

    domains = list(spec.get("domains") or [])
    for dom in domains:
        if not DOMAIN_RE.match(str(dom).lower()):
            raise TenantContractError(f"Invalid custom domain {dom!r}")

    quota = dict(spec.get("quota") or {})
    norm_quota = {
        "vcpu": int(quota.get("vcpu", 8)),
        "memoryGiB": int(quota.get("memoryGiB", 16)),
        "storageGiB": int(quota.get("storageGiB", 200)),
        "pods": int(quota.get("pods", 40)),
    }
    for k, v in norm_quota.items():
        if v <= 0:
            raise TenantContractError(f"Quota {k} must be positive")

    return {
        "schemaVersion": 1,
        "slug": slug,
        "legalName": legal_name,
        "tier": tier,
        "environments": [str(e) for e in envs],
        "domains": [str(d).lower() for d in domains],
        "seatLimit": int(spec.get("seatLimit", 25)),
        "entitledModules": list(spec.get("entitledModules") or ["portal", "gitops"]),
        "quota": norm_quota,
        "gitGroupUrl": str(spec.get("gitGroupUrl") or f"https://gitlab.internal/tenants/{slug}/*"),
        "byokTransitKey": bool(spec.get("byokTransitKey", False)),
        "untrustedWorkloads": bool(spec.get("untrustedWorkloads", False)),
    }


def render_tenant_manifests(cfg, *, argocd_namespace="infra"):
    """Render all GitOps manifests for a tenant (Tier 1 logical, Tier 2 adds Kamaji TenantControlPlane)."""
    slug = cfg["slug"]
    docs = []
    namespaces = []

    for env in cfg["environments"]:
        ns_name = f"tenant-{slug}-{env}"
        namespaces.append(ns_name)
        labels = {
            "swirl.cloud/tenant": slug,
            "swirl.cloud/environment": env,
            "swirl.cloud/isolation-tier": str(cfg["tier"]),
            "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/audit": "restricted",
            "pod-security.kubernetes.io/warn": "restricted",
        }
        if cfg.get("untrustedWorkloads"):
            labels["swirl.cloud/untrusted-workload"] = "true"

        docs.append({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": ns_name, "labels": labels},
        })

        docs.append({
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": {"name": f"{slug}-quota", "namespace": ns_name},
            "spec": {
                "hard": {
                    "requests.cpu": str(cfg["quota"]["vcpu"]),
                    "limits.cpu": str(cfg["quota"]["vcpu"] * 2),
                    "requests.memory": f"{cfg['quota']['memoryGiB']}Gi",
                    "limits.memory": f"{cfg['quota']['memoryGiB']}Gi",
                    "requests.storage": f"{cfg['quota']['storageGiB']}Gi",
                    "pods": str(cfg["quota"]["pods"]),
                }
            },
        })

        docs.append({
            "apiVersion": "v1",
            "kind": "LimitRange",
            "metadata": {"name": f"{slug}-limits", "namespace": ns_name},
            "spec": {
                "limits": [
                    {
                        "type": "Container",
                        "default": {"cpu": "500m", "memory": "512Mi"},
                        "defaultRequest": {"cpu": "100m", "memory": "128Mi"},
                    }
                ]
            },
        })

        docs.append({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "default-deny-cross-tenant", "namespace": ns_name},
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    {"from": [{"podSelector": {}}]},
                    {
                        "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                    },
                ],
                "egress": [
                    {"to": [{"podSelector": {}}]},
                    {
                        "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                        "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                    },
                ],
            },
        })

    # Argo CD AppProject strictly bound to tenant namespaces & tenant Git group.
    docs.append({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AppProject",
        "metadata": {
            "name": f"tenant-{slug}",
            "namespace": argocd_namespace,
            "labels": {"swirl.cloud/tenant": slug},
        },
        "spec": {
            "description": f"Isolated GitOps project for {cfg['legalName']} (tier {cfg['tier']})",
            "sourceRepos": [cfg["gitGroupUrl"]],
            "destinations": [{"server": "https://kubernetes.default.svc", "namespace": ns} for ns in namespaces],
            "clusterResourceWhitelist": [],
        },
    })

    # Tier 2 upgrades seamlessly to a dedicated Kamaji TenantControlPlane without re-onboarding.
    if cfg["tier"] == 2:
        docs.append({
            "apiVersion": "kamaji.clastix.io/v1alpha1",
            "kind": "TenantControlPlane",
            "metadata": {
                "name": f"tcp-{slug}",
                "namespace": namespaces[0],
                "labels": {"swirl.cloud/tenant": slug, "swirl.cloud/isolation-tier": "2"},
            },
            "spec": {
                "controlPlane": {"deployment": {"replicas": 2}, "service": {"serviceType": "ClusterIP"}},
                "kubernetes": {"version": "v1.32.2", "kubelet": {"cgroupfs": "systemd"}},
                "networkProfile": {"port": 6443},
            },
        })

    vault_policy = {
        "tenant": slug,
        "kvMount": f"tenants/{slug}/kv",
        "transitKey": f"tenant-{slug}-kms",
        "byok": cfg["byokTransitKey"],
        "boundNamespaces": namespaces,
        "hcl": (
            f'path "tenants/{slug}/kv/data/*" {{ capabilities = ["read", "list"] }}\n'
            f'path "transit/encrypt/tenant-{slug}-kms" {{ capabilities = ["update"] }}\n'
            f'path "transit/decrypt/tenant-{slug}-kms" {{ capabilities = ["update"] }}\n'
        ),
    }

    return {"manifests": docs, "vault_policy": vault_policy, "namespaces": namespaces}


def render_suspend_quarantine(cfg, *, reason="operator-quarantine"):
    """Render quarantine NetworkPolicies blocking all ingress/egress while keeping PVCs untouched."""
    slug = cfg["slug"]
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    policies = []
    for env in cfg["environments"]:
        ns_name = f"tenant-{slug}-{env}"
        policies.append({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": "tenant-quarantine-block-all",
                "namespace": ns_name,
                "annotations": {
                    "swirl.cloud/quarantined-at": ts,
                    "swirl.cloud/quarantine-reason": reason,
                },
            },
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [],
                "egress": [],
            },
        })
    return {
        "action": "suspend",
        "tenant": slug,
        "quarantined_at": ts,
        "reason": reason,
        "data_deleted": False,
        "keycloak_realm_enabled": False,
        "revoke_active_sessions": True,
        "quarantine_policies": policies,
    }


def plan_offboard_erasure(cfg, *, export_verified=False, argocd_namespace="infra"):
    """Build ordered offboarding + cryptographic erasure plan; refuses unless export is verified."""
    if not export_verified:
        raise TenantContractError(
            "Refusing offboard cryptographic erasure until Data Act export is verified (--export-verified)"
        )
    slug = cfg["slug"]
    namespaces = [f"tenant-{slug}-{env}" for env in cfg["environments"]]
    return {
        "action": "offboard",
        "tenant": slug,
        "cryptographic_erasure": True,
        "steps": [
            {"step": 1, "op": "suspend_ingress_and_realm", "target": slug},
            {"step": 2, "op": "destroy_vault_transit_key", "target": f"transit/keys/tenant-{slug}-kms"},
            {"step": 3, "op": "revoke_vault_kv_and_role", "target": f"tenants/{slug}/kv"},
            {"step": 4, "op": "delete_argocd_appproject", "target": f"{argocd_namespace}/tenant-{slug}"},
            {"step": 5, "op": "delete_namespaces", "targets": namespaces},
            {"step": 6, "op": "delete_dns_records", "targets": cfg["domains"]},
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tenant_file", help="Path to tenants/<slug>.yaml or .json")
    parser.add_argument("--action", choices=("render", "suspend", "offboard"), default="render")
    parser.add_argument("--output", required=True, help="Output directory for reconciled artifacts")
    parser.add_argument("--argocd-namespace", default="infra", help="Namespace where Argo CD runs (default: infra)")
    parser.add_argument("--reason", default="operator-quarantine", help="Reason for suspend action")
    parser.add_argument("--export-verified", action="store_true", help="Confirm Data Act export before offboard erasure")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        cfg = validate_tenant(load_tenant(args.tenant_file))
        out = Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        if args.action == "render":
            res = render_tenant_manifests(cfg, argocd_namespace=args.argocd_namespace)
            (out / f"tenant-{cfg['slug']}.yaml").write_text(_dump_yaml(res["manifests"]), encoding="utf-8")
            (out / f"vault-policy-{cfg['slug']}.json").write_text(
                json.dumps(res["vault_policy"], indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            summary = {
                "action": "render",
                "tenant": cfg["slug"],
                "tier": cfg["tier"],
                "namespaces": res["namespaces"],
                "manifest_count": len(res["manifests"]),
            }
        elif args.action == "suspend":
            res = render_suspend_quarantine(cfg, reason=args.reason)
            (out / f"quarantine-{cfg['slug']}.yaml").write_text(
                _dump_yaml(res["quarantine_policies"]), encoding="utf-8"
            )
            (out / f"quarantine-{cfg['slug']}.json").write_text(
                json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            summary = {
                "action": "suspend",
                "tenant": cfg["slug"],
                "data_deleted": False,
                "policy_count": len(res["quarantine_policies"]),
            }
        else:
            plan = plan_offboard_erasure(
                cfg,
                export_verified=args.export_verified,
                argocd_namespace=args.argocd_namespace,
            )
            (out / f"offboard-{cfg['slug']}.json").write_text(
                json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            summary = plan
    except TenantContractError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"Tenant {cfg['slug']} action={args.action} written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
