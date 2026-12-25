#!/usr/bin/env python3
"""Tests for scripts/compile-app-contract.py (one-file app contract compiler, TODO §64)."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/compile-app-contract.py"


def load_compiler():
    spec = importlib.util.spec_from_file_location("compile_app_contract", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SAMPLE_CONTRACT = """schemaVersion: 1
name: sample-shop
image: registry.example.internal/team/sample-shop:1.4.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
port: 8080
healthPath: /actuator/health
environments: [int, uat, prod]
replicas:
  int: 1
  uat: 2
  prod: 3
data: [postgres, redis, kafka]
mail: true
tracing: true
env:
  APP_MODE: production
"""


class AppContractCompilerTests(unittest.TestCase):
    def test_compiles_compact_contract_to_pss_restricted_manifests_and_v2_onboarding(self):
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "swirl-app.yaml"
            out = Path(tmp) / "out"
            contract.write_text(SAMPLE_CONTRACT, encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(contract), "--output", str(out), "--domain", "apps.corp.example", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["compactUnder30Lines"])
            self.assertLessEqual(summary["lineCount"], 20)

            onboarding = json.loads((out / "infra/onboarding.json").read_text(encoding="utf-8"))
            self.assertEqual(onboarding["version"], 2)
            self.assertEqual(onboarding["deployment"]["dataServices"], ["postgres", "redis", "kafka"])
            self.assertTrue(onboarding["deployment"]["mail"])
            self.assertEqual(onboarding["deployment"]["observability"], {"tracing": True})

            prod_docs = list(yaml.safe_load_all((out / "environments/prod/manifests.yaml").read_text(encoding="utf-8")))
            by_kind = {}
            for d in prod_docs:
                by_kind.setdefault(d["kind"], []).append(d)

            self.assertIn("ServiceAccount", by_kind)
            self.assertFalse(by_kind["ServiceAccount"][0]["automountServiceAccountToken"])
            dep = by_kind["Deployment"][0]
            self.assertEqual(dep["spec"]["replicas"], 3)
            self.assertIs(dep["spec"]["template"]["spec"]["hostUsers"], False)
            self.assertEqual(dep["spec"]["template"]["spec"]["priorityClassName"], "production")
            sc = dep["spec"]["template"]["spec"]["containers"][0]["securityContext"]
            self.assertTrue(sc["runAsNonRoot"])
            self.assertTrue(sc["readOnlyRootFilesystem"])
            self.assertFalse(sc["allowPrivilegeEscalation"])
            self.assertEqual(sc["capabilities"]["drop"], ["ALL"])
            self.assertEqual(sc["seccompProfile"]["type"], "RuntimeDefault")

            # PDB created for prod (replicas=3) and uat (replicas=2), omitted for int (replicas=1)
            self.assertIn("PodDisruptionBudget", by_kind)
            int_docs = list(yaml.safe_load_all((out / "environments/int/manifests.yaml").read_text(encoding="utf-8")))
            self.assertFalse(any(d["kind"] == "PodDisruptionBudget" for d in int_docs))

            # 5 ExternalSecrets: postgres, redis, kafka, mail, observability
            self.assertEqual(len(by_kind["ExternalSecret"]), 5)
            # Default-deny NetworkPolicy present
            netpol = by_kind["NetworkPolicy"][0]
            self.assertEqual(netpol["spec"]["policyTypes"], ["Ingress", "Egress"])

            # Default namespace-pinned PrometheusRule alerts generated automatically
            self.assertIn("PrometheusRule", by_kind)
            pr = by_kind["PrometheusRule"][0]
            rules = pr["spec"]["groups"][0]["rules"]
            self.assertEqual(
                ["AppPodsCrashLooping", "AppDeploymentReplicasUnavailable", "AppContainerHighMemory"],
                [r["alert"] for r in rules],
            )
            for r in rules:
                self.assertIn('namespace="apps-sample-shop-prod"', r["expr"])

            # Argo CD Applications: automated sync only on int, manual promotion on uat/prod, isolated AppProject in infra
            argo_int = yaml.safe_load((out / "argocd/sample-shop-int.yaml").read_text(encoding="utf-8"))
            argo_prod = yaml.safe_load((out / "argocd/sample-shop-prod.yaml").read_text(encoding="utf-8"))
            self.assertEqual(argo_int["metadata"]["namespace"], "infra")
            self.assertEqual(argo_prod["metadata"]["namespace"], "infra")
            self.assertEqual(argo_int["spec"]["project"], "project-sample-shop")
            self.assertEqual(argo_prod["spec"]["project"], "project-sample-shop")
            self.assertIsNotNone(argo_int["spec"]["syncPolicy"]["automated"])
            self.assertIsNone(argo_prod["spec"]["syncPolicy"]["automated"])

            # Per-app isolated Namespace (PSS restricted) + ResourceQuota (including prod!) + LimitRange
            prod_ns_docs = list(yaml.safe_load_all((out / "platform/namespaces/sample-shop-prod.yaml").read_text(encoding="utf-8")))
            ns_by_kind = {d["kind"]: d for d in prod_ns_docs}
            self.assertEqual(set(ns_by_kind), {"Namespace", "ResourceQuota", "LimitRange"})
            self.assertEqual(ns_by_kind["Namespace"]["metadata"]["name"], "apps-sample-shop-prod")
            self.assertEqual(ns_by_kind["Namespace"]["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted")
            self.assertEqual(ns_by_kind["ResourceQuota"]["spec"]["hard"]["requests.cpu"], "8")
            self.assertEqual(ns_by_kind["ResourceQuota"]["spec"]["hard"]["pods"], "50")
            self.assertEqual(ns_by_kind["LimitRange"]["spec"]["limits"][0]["default"]["memory"], "512Mi")

            # Three Keycloak groups (owner, developer, viewer) mapped to GitLab, Argo CD, Grafana and Kibana
            access = json.loads((out / "infra/project-access.json").read_text(encoding="utf-8"))
            self.assertEqual(access["namespaces"], ["apps-sample-shop-int", "apps-sample-shop-uat", "apps-sample-shop-prod"])
            by_role = {g["role"]: g for g in access["keycloakGroups"]}
            self.assertEqual(set(by_role), {"owner", "developer", "viewer"})
            self.assertEqual(by_role["viewer"]["name"], "project-sample-shop-viewer")
            self.assertEqual(by_role["viewer"]["gitlab"]["accessLevel"], "Reporter")
            self.assertEqual(by_role["viewer"]["grafana"], {"folder": "app-sample-shop", "permission": "Viewer"})
            self.assertEqual(by_role["viewer"]["kibana"]["space"], "app-sample-shop")
            self.assertEqual(by_role["viewer"]["kibana"]["privilege"], "read")

            # Isolated Argo CD AppProject prevents cross-app access and blocks tenant ResourceQuota tampering
            argo_proj = yaml.safe_load((out / "argocd/project-sample-shop.yaml").read_text(encoding="utf-8"))
            self.assertEqual(argo_proj["kind"], "AppProject")
            self.assertEqual(argo_proj["spec"]["clusterResourceWhitelist"], [])
            dest_ns = [d["namespace"] for d in argo_proj["spec"]["destinations"]]
            self.assertEqual(dest_ns, ["apps-sample-shop-int", "apps-sample-shop-uat", "apps-sample-shop-prod"])
            roles = {r["name"]: r for r in argo_proj["spec"]["roles"]}
            self.assertEqual(roles["viewer"]["groups"], ["project-sample-shop-viewer"])
            self.assertFalse(any("sync" in p for p in roles["viewer"]["policies"]))
            self.assertFalse(any("sample-shop-prod" in p and "sync" in p for p in roles["developer"]["policies"]))
            self.assertTrue(any("sample-shop-int" in p and "sync" in p for p in roles["developer"]["policies"]))

    def test_two_prod_apps_have_disjoint_namespaces_secrets_and_viewer_scopes(self):
        mod = load_compiler()
        with tempfile.TemporaryDirectory() as tmp:
            outs = {}
            for app in ("alpha-billing", "beta-portal"):
                c = Path(tmp) / f"{app}.yaml"
                c.write_text(
                    f"schemaVersion: 1\nname: {app}\n"
                    f"image: registry.example.internal/team/{app}:1.0.0\n"
                    f"port: 8080\nenvironments: [int, prod]\ndata: [postgres]\n"
                    f"quotas:\n  prod:\n    requests.cpu: '4'\n    pods: '20'\n",
                    encoding="utf-8",
                )
                out = Path(tmp) / app
                mod.compile_contract_to_dir(c, out)
                outs[app] = out

            a_access = json.loads((outs["alpha-billing"] / "infra/project-access.json").read_text(encoding="utf-8"))
            b_access = json.loads((outs["beta-portal"] / "infra/project-access.json").read_text(encoding="utf-8"))
            self.assertTrue(set(a_access["namespaces"]).isdisjoint(set(b_access["namespaces"])))
            self.assertNotEqual(
                a_access["keycloakGroups"][2]["grafana"]["folder"],
                b_access["keycloakGroups"][2]["grafana"]["folder"],
            )
            a_quota = list(yaml.safe_load_all((outs["alpha-billing"] / "platform/namespaces/alpha-billing-prod.yaml").read_text(encoding="utf-8")))[1]
            self.assertEqual(a_quota["spec"]["hard"]["requests.cpu"], "4")
            self.assertEqual(a_quota["spec"]["hard"]["pods"], "20")

            # Reject bad quota overrides
            with self.assertRaises(mod.AppContractError):
                mod.validate_contract({
                    "schemaVersion": 1, "name": "bad-q", "image": "reg/app:1.0.0", "port": 8080,
                    "quotas": {"prod": {"pods": "0"}},
                })
            with self.assertRaises(mod.AppContractError):
                mod.validate_contract({
                    "schemaVersion": 1, "name": "bad-q2", "image": "reg/app:1.0.0", "port": 8080,
                    "quotas": {"prod": {"requests.cpu": "unlimited"}},
                })

    def test_gateway_api_mode_emits_httproute(self):
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "swirl-app.yaml"
            out = Path(tmp) / "out"
            contract.write_text(SAMPLE_CONTRACT, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(contract), "--output", str(out), "--gateway-api"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            prod_docs = list(yaml.safe_load_all((out / "environments/prod/manifests.yaml").read_text(encoding="utf-8")))
            routes = [d for d in prod_docs if d["kind"] == "HTTPRoute"]
            self.assertEqual(len(routes), 1)
            self.assertEqual(routes[0]["spec"]["parentRefs"][0]["name"], "swirl-gateway")

    def test_rejects_mutable_latest_privileged_port_and_plaintext_secrets(self):
        mod = load_compiler()
        base = {
            "schemaVersion": 1,
            "name": "bad-app",
            "image": "registry.example.internal/app:1.0.0",
            "port": 8080,
            "healthPath": "/healthz",
        }
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "image": "registry.example.internal/app:latest"})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "port": 80})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "env": {"DB_PASSWORD": "leaked"}})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "data": ["oracle"]})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "customDomains": ["*.example.fr"]})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "customDomains": ["app.internal"]})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "replicas": True})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "resources": {"cpuLimit": "not-a-qty"}})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "autoscaling": {"minReplicas": True, "maxReplicas": 3}})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "autoscaling": {"minReplicas": 1, "maxReplicas": 3, "maxMemory": "bad"}})

    def test_custom_domains_emit_txt_challenge_acme_certificate_and_slo_probe(self):
        mod = load_compiler()
        with tempfile.TemporaryDirectory() as tmp:
            c = Path(tmp) / "swirl-app.yaml"
            out = Path(tmp) / "out"
            c.write_text(
                "schemaVersion: 1\nname: boutique\n"
                "image: registry.example.internal/team/boutique:1.0.0\n"
                "port: 8080\nhealthPath: /healthz\nenvironments: [int, prod]\n"
                "customDomains:\n  prod: [shop.client.example.fr]\n",
                encoding="utf-8",
            )
            mod.compile_contract_to_dir(c, out, domain="apps.platform.example")
            cd = json.loads((out / "infra/custom-domains.json").read_text(encoding="utf-8"))
            self.assertEqual(len(cd["customDomains"]), 1)
            entry = cd["customDomains"][0]
            self.assertEqual(entry["ownershipTxtRecord"], "_swirl-verify.shop.client.example.fr")
            self.assertTrue(entry["ownershipTxtValue"].startswith("swirl-verify="))
            self.assertEqual(entry["sloProbeUrl"], "https://shop.client.example.fr/healthz")

            prod_docs = list(yaml.safe_load_all((out / "environments/prod/manifests.yaml").read_text(encoding="utf-8")))
            by_kind = {}
            for d in prod_docs:
                by_kind.setdefault(d["kind"], []).append(d)
            ing = by_kind["Ingress"][0]
            self.assertEqual([r["host"] for r in ing["spec"]["rules"]], ["boutique.apps.platform.example", "shop.client.example.fr"])
            self.assertEqual(ing["spec"]["tls"][0]["hosts"], ["shop.client.example.fr"])
            cert = by_kind["Certificate"][0]
            self.assertEqual(cert["spec"]["dnsNames"], ["shop.client.example.fr"])
            self.assertEqual(cert["spec"]["issuerRef"]["name"], "swirl-acme-http01")
            probe = by_kind["Probe"][0]
            self.assertEqual(probe["spec"]["targets"]["staticConfig"]["static"], ["https://shop.client.example.fr/healthz"])
            netpol = by_kind["NetworkPolicy"][0]
            ing_from = netpol["spec"]["ingress"][0]["from"][0]
            self.assertEqual(ing_from["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "infra")
            self.assertEqual(ing_from["podSelector"]["matchLabels"]["app.kubernetes.io/name"], "traefik")
            dns_to = netpol["spec"]["egress"][0]["to"][0]
            self.assertEqual(dns_to["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "kube-system")
            self.assertEqual(dns_to["podSelector"]["matchLabels"]["k8s-app"], "kube-dns")
            # Kafka data egress must target SCRAM port 9094 (plaintext 9092 is blocked for apps)
            self.assertEqual(mod.DATA_EGRESS_PORTS["kafka"], 9094)

            # Symlinked contract input and symlinked output directory must be refused cleanly
            link_contract = Path(tmp) / "link-app.yaml"
            link_contract.symlink_to(c)
            with self.assertRaises(mod.AppContractError):
                mod.compile_contract_to_dir(link_contract, Path(tmp) / "out-sym-in")
            link_out = Path(tmp) / "link-out"
            link_out.symlink_to(out)
            with self.assertRaises(mod.AppContractError):
                mod.compile_contract_to_dir(c, link_out)


if __name__ == "__main__":
    unittest.main()
