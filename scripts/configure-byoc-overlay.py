#!/usr/bin/env python3
"""BYOC overlay installer for existing Kubernetes clusters (TODO §64, ADR 0043).

Renders (and optionally applies) a lightweight, non-invasive Swirl Cloud governance
overlay onto any existing Kubernetes cluster (Cozystack, Scaleway Kapsule, OVHcloud
MKS, Hetzner/K3s, EKS) without replacing CNI, storage or control-plane components:
  - Dedicated PSS-restricted 'swirl-cloud-overlay' namespace
  - Native ValidatingAdmissionPolicy pack (no hostPath, no privileged, digest pinning,
    no ExternalName Services) bound to target namespaces in Audit/Warn or Deny mode
  - Default-deny ingress NetworkPolicy per target namespace (admitting same-namespace traffic)
"""

import argparse
import json
import re
import shlex
import subprocess
import sys

import yaml

NS_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
RESERVED_SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
MIN_K8S_MINOR = 30  # ValidatingAdmissionPolicy GA in Kubernetes 1.30
EVIDENCE_COLLECTOR_IMAGE = (
    "docker.io/library/python:3.14.10-alpine"
    "@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67"
)


def validate_namespaces(names):
    cleaned = [n.strip() for n in names if n.strip()]
    if not cleaned:
        raise ValueError("Provide at least one target namespace")
    for ns in cleaned:
        if not NS_RE.fullmatch(ns):
            raise ValueError(f"Invalid Kubernetes namespace name {ns!r}")
        if ns in RESERVED_SYSTEM_NAMESPACES:
            raise ValueError(f"Reserved Kubernetes system namespace {ns!r} cannot be targeted by BYOC overlay")
    return cleaned


def render_byoc_overlay(namespaces, *, mode="audit", overlay_namespace="swirl-cloud-overlay"):
    """Return declarative Kubernetes manifests for the BYOC governance overlay."""
    targets = validate_namespaces(namespaces)
    if mode not in ("audit", "enforce"):
        raise ValueError(f"mode must be 'audit' or 'enforce', got {mode!r}")
    if not NS_RE.fullmatch(overlay_namespace):
        raise ValueError(f"Invalid overlay namespace {overlay_namespace!r}")

    actions = ["Deny"] if mode == "enforce" else ["Warn", "Audit"]
    labels = {"app.kubernetes.io/managed-by": "swirl-cloud-byoc-overlay"}

    docs = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": overlay_namespace,
                "labels": {
                    **labels,
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/audit": "restricted",
                    "pod-security.kubernetes.io/warn": "restricted",
                },
            },
        },
        {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "swirl-cloud-byoc-baseline", "labels": labels},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [
                        {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["pods", "services"]},
                        {"apiGroups": ["apps"], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["deployments", "statefulsets", "daemonsets"]},
                    ]
                },
                "variables": [
                    {
                        "name": "isWorkload",
                        "expression": "object.kind in ['Pod', 'Deployment', 'StatefulSet', 'DaemonSet']",
                    },
                    {
                        "name": "podSpec",
                        "expression": "object.kind == 'Pod' ? object.spec : object.spec.template.spec",
                    },
                ],
                "validations": [
                    {
                        "expression": "!variables.isWorkload || !has(variables.podSpec.volumes) || variables.podSpec.volumes.all(v, !has(v.hostPath) && !has(v.gitRepo))",
                        "message": "Swirl Cloud BYOC policy forbids hostPath and gitRepo volumes.",
                    },
                    {
                        "expression": (
                            "!variables.isWorkload || ("
                            "variables.podSpec.containers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged)"
                            " && (!has(variables.podSpec.initContainers) || variables.podSpec.initContainers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged))"
                            " && (!has(variables.podSpec.ephemeralContainers) || variables.podSpec.ephemeralContainers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged))"
                            ")"
                        ),
                        "message": "Swirl Cloud BYOC policy forbids privileged containers (including init and ephemeral containers).",
                    },
                    {
                        "expression": (
                            "!variables.isWorkload || ("
                            "variables.podSpec.containers.all(c, c.image.contains('@sha256:'))"
                            " && (!has(variables.podSpec.initContainers) || variables.podSpec.initContainers.all(c, c.image.contains('@sha256:')))"
                            " && (!has(variables.podSpec.ephemeralContainers) || variables.podSpec.ephemeralContainers.all(c, c.image.contains('@sha256:')))"
                            ")"
                        ),
                        "message": "Swirl Cloud BYOC policy requires digest-pinned container images (@sha256:...) across all containers.",
                    },
                    {
                        "expression": "object.kind != 'Service' || !has(object.spec.type) || object.spec.type != 'ExternalName'",
                        "message": "Swirl Cloud BYOC policy forbids ExternalName Services.",
                    },
                ],
            },
        },
        {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": "swirl-cloud-byoc-baseline-binding", "labels": labels},
            "spec": {
                "policyName": "swirl-cloud-byoc-baseline",
                "validationActions": actions,
                "matchResources": {
                    "namespaceSelector": {
                        "matchExpressions": [{
                            "key": "kubernetes.io/metadata.name",
                            "operator": "In",
                            "values": targets,
                        }]
                    }
                },
            },
        },
    ]

    for ns in targets:
        docs.append({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "swirl-cloud-byoc-default-deny-ingress", "namespace": ns, "labels": labels},
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {}}]}],
            },
        })

    # Least-privilege daily compliance evidence collector CronJob inside the PSS-restricted overlay namespace
    evidence_sa = "swirl-cloud-byoc-evidence"
    collector_py = (
        "import datetime, hashlib, json, os, ssl, urllib.request\n"
        "tok = open('/var/run/secrets/kubernetes.io/serviceaccount/token').read().strip()\n"
        "ctx = ssl.create_default_context(cafile='/var/run/secrets/kubernetes.io/serviceaccount/ca.crt')\n"
        "api = f\"https://{os.environ['KUBERNETES_SERVICE_HOST']}:{os.environ['KUBERNETES_SERVICE_PORT']}\"\n"
        "def get(p):\n"
        "    req = urllib.request.Request(api + p, headers={'Authorization': 'Bearer ' + tok})\n"
        "    return json.loads(urllib.request.urlopen(req, context=ctx, timeout=15).read())\n"
        "targets = [n for n in os.environ.get('TARGET_NAMESPACES', '').split(',') if n]\n"
        "report = {'generated_at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'namespaces': {}}\n"
        "for ns in targets:\n"
        "    pods = get(f'/api/v1/namespaces/{ns}/pods').get('items', [])\n"
        "    nps = get(f'/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies').get('items', [])\n"
        "    report['namespaces'][ns] = {'pods': len(pods), 'network_policies': len(nps)}\n"
        "raw = json.dumps(report, sort_keys=True)\n"
        "print(json.dumps({'sha256': hashlib.sha256(raw.encode()).hexdigest(), 'report': report}))\n"
    )
    docs.extend([
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": evidence_sa, "namespace": overlay_namespace, "labels": labels},
            "automountServiceAccountToken": False,
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "swirl-cloud-byoc-evidence-reader", "labels": labels},
            "rules": [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
                {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": ["get", "list"]},
                {"apiGroups": ["admissionregistration.k8s.io"], "resources": ["validatingadmissionpolicies", "validatingadmissionpolicybindings"], "verbs": ["get", "list"]},
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "swirl-cloud-byoc-evidence-reader", "labels": labels},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "swirl-cloud-byoc-evidence-reader"},
            "subjects": [{"kind": "ServiceAccount", "name": evidence_sa, "namespace": overlay_namespace}],
        },
        {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "swirl-cloud-byoc-evidence", "namespace": overlay_namespace, "labels": labels},
            "spec": {
                "schedule": "0 3 * * *",
                "concurrencyPolicy": "Forbid",
                "startingDeadlineSeconds": 600,
                "successfulJobsHistoryLimit": 3,
                "failedJobsHistoryLimit": 3,
                "jobTemplate": {
                    "spec": {
                        "activeDeadlineSeconds": 300,
                        "template": {
                            "metadata": {"labels": {**labels, "app": "swirl-cloud-byoc-evidence"}},
                            "spec": {
                                "serviceAccountName": evidence_sa,
                                "automountServiceAccountToken": True,
                                "hostUsers": False,
                                "restartPolicy": "OnFailure",
                                "securityContext": {
                                    "runAsNonRoot": True,
                                    "runAsUser": 65532,
                                    "runAsGroup": 65532,
                                    "seccompProfile": {"type": "RuntimeDefault"},
                                },
                                "containers": [{
                                    "name": "collector",
                                    "image": EVIDENCE_COLLECTOR_IMAGE,
                                    "command": ["python3", "-c", collector_py],
                                    "env": [{"name": "TARGET_NAMESPACES", "value": ",".join(targets)}],
                                    "resources": {
                                        "requests": {"cpu": "25m", "memory": "48Mi"},
                                        "limits": {"cpu": "200m", "memory": "128Mi"},
                                    },
                                    "securityContext": {
                                        "allowPrivilegeEscalation": False,
                                        "readOnlyRootFilesystem": True,
                                        "capabilities": {"drop": ["ALL"]},
                                    },
                                }],
                            },
                        },
                    },
                },
            },
        },
    ])
    return docs


def check_cluster_version(kubectl_cmd):
    result = subprocess.run(
        [*kubectl_cmd, "version", "-o", "json"],
        capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl version failed: {result.stderr.strip()}")
    info = json.loads(result.stdout or "{}").get("serverVersion") or {}
    major = int(re.sub(r"[^0-9]", "", str(info.get("major", "0"))) or 0)
    minor = int(re.sub(r"[^0-9]", "", str(info.get("minor", "0"))) or 0)
    if major < 1 or (major == 1 and minor < MIN_K8S_MINOR):
        raise RuntimeError(
            f"Cluster Kubernetes version {major}.{minor} is below 1.{MIN_K8S_MINOR} "
            f"(required for ValidatingAdmissionPolicy v1 GA)"
        )
    return f"{major}.{minor}"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespaces", required=True, help="Comma-separated target namespaces to govern")
    parser.add_argument("--mode", choices=("audit", "enforce"), default="audit")
    parser.add_argument("--overlay-namespace", default="swirl-cloud-overlay")
    parser.add_argument("--kubectl", default="kubectl")
    parser.add_argument("--check-cluster", action="store_true", help="Verify cluster Kubernetes >= 1.30 first")
    parser.add_argument("--apply", action="store_true", help="Apply rendered overlay via kubectl apply -f -")
    args = parser.parse_args(argv)

    try:
        kubectl_cmd = shlex.split(args.kubectl)
        if args.check_cluster or args.apply:
            ver = check_cluster_version(kubectl_cmd)
            print(f"[INFO] Verified cluster Kubernetes version {ver}", file=sys.stderr)
        docs = render_byoc_overlay(
            args.namespaces.split(","), mode=args.mode, overlay_namespace=args.overlay_namespace
        )
        rendered = "---\n".join(yaml.safe_dump(doc, sort_keys=False) for doc in docs)
        if args.apply:
            res = subprocess.run([*kubectl_cmd, "apply", "-f", "-"], input=rendered,
                                 capture_output=True, text=True, check=False, timeout=60)
            if res.returncode != 0:
                raise RuntimeError(f"kubectl apply failed: {res.stderr.strip()}")
            print(res.stdout, end="")
        else:
            print(rendered, end="")
        return 0
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
