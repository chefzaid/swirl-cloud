#!/usr/bin/env python3
"""Guards for the credential-age exporter (k8s/files/credential-age-exporter.mjs)
against a fake Vault: it signs in with its service account token through the
credential-age role, walks the KV metadata tree, publishes each secret's last
write and version, never calls a data path, revokes its token, and on a failed
sign-in reports itself down. The Vault policy grants metadata only and the pod
gets a Vault-only token, no Kubernetes API token."""
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import textwrap
import time
import unittest
import urllib.request

import yaml

ROOT = Path(__file__).resolve().parents[1]
MOCK = textwrap.dedent("""\
    import { readFileSync, writeFileSync } from "node:fs";
    const fixture = JSON.parse(readFileSync(process.env.FIXTURE, "utf8"));
    const calls = [];
    globalThis.fetch = async (url, options = {}) => {
      const path = decodeURIComponent(new URL(url).pathname) + new URL(url).search;
      calls.push({ path, method: options.method || "GET", token: options.headers?.["X-Vault-Token"] || null,
                   body: options.body ? JSON.parse(options.body) : null });
      if (path === "/v1/auth/kubernetes/login") {
        const body = JSON.parse(options.body);
        if (fixture.refuse || body.jwt !== "sa-jwt" || body.role !== "credential-age") return new Response("{}", { status: 403 });
        return Response.json({ auth: { client_token: "vault-token" } });
      }
      if (options.headers?.["X-Vault-Token"] !== "vault-token") return new Response("{}", { status: 403 });
      if (path === "/v1/auth/token/revoke-self") return new Response(null, { status: 204 });
      const listing = path.match(/^\\/v1\\/secret\\/metadata\\/(.*)\\?list=true$/);
      if (listing) {
        const keys = fixture.tree[listing[1]];
        return keys ? Response.json({ data: { keys } }) : new Response("{}", { status: 404 });
      }
      const metadata = path.match(/^\\/v1\\/secret\\/metadata\\/(.+)$/);
      if (metadata && fixture.metadata[metadata[1]]) return Response.json({ data: fixture.metadata[metadata[1]] });
      return new Response("{}", { status: 404 });
    };
    process.on("exit", () => writeFileSync(process.env.RESULT, JSON.stringify(calls)));
    """)
FIXTURE = {
    "tree": {"": ["infra/", "apps/"], "infra/": ["keycloak", "smtp"], "apps/": ["shop/"], "apps/shop/": ["prod"]},
    "metadata": {
        "infra/keycloak": {"current_version": 3, "updated_time": "2026-01-02T03:04:05.123456789Z"},
        "infra/smtp": {"current_version": 1, "created_time": "2025-06-01T00:00:00Z", "updated_time": ""},
        "apps/shop/prod": {"current_version": 7, "updated_time": "2026-11-28T12:00:00Z"},
    },
}


@unittest.skipUnless(shutil.which("node"), "Node.js is required")
class Exporter(unittest.TestCase):
    def run_once(self, fixture):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "mock.mjs").write_text(MOCK)
        (directory / "fixture.json").write_text(json.dumps(fixture))
        (directory / "token").write_text("sa-jwt\n")
        env = {"PATH": "/usr/bin:/bin", "FIXTURE": str(directory / "fixture.json"), "RESULT": str(directory / "calls.json"),
               "VAULT_ADDR": "http://vault:8200", "SERVICE_ACCOUNT_TOKEN": str(directory / "token"), "EXPORTER_ONCE": "true"}
        result = subprocess.run([shutil.which("node"), "--import", str(directory / "mock.mjs"),
                                 str(ROOT / "k8s/files/credential-age-exporter.mjs")],
                                capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(0, result.returncode, result.stderr)
        return result, json.loads((directory / "calls.json").read_text())

    def test_the_pod_command_serves_metrics_through_the_configmap_symlink(self):
        # The pod runs node /opt/credential-age/exporter.mjs, a symlink into ..data/.
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "mock.mjs").write_text(MOCK)
        (directory / "fixture.json").write_text(json.dumps(FIXTURE))
        (directory / "token").write_text("sa-jwt\n")
        (directory / "..data").mkdir()
        (directory / "..data/exporter.mjs").write_text((ROOT / "k8s/files/credential-age-exporter.mjs").read_text())
        (directory / "exporter.mjs").symlink_to("..data/exporter.mjs")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        env = {"PATH": "/usr/bin:/bin", "FIXTURE": str(directory / "fixture.json"), "RESULT": str(directory / "calls.json"),
               "VAULT_ADDR": "http://vault:8200", "SERVICE_ACCOUNT_TOKEN": str(directory / "token"), "METRICS_PORT": str(port)}
        process = subprocess.Popen([shutil.which("node"), "--import", str(directory / "mock.mjs"), str(directory / "exporter.mjs")],
                                   env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as response:
                        self.assertEqual(b"ok\n", response.read())
                        break
                except OSError:
                    self.assertIsNone(process.poll(), "the exporter exited instead of serving")
                    time.sleep(0.1)
            else:
                self.fail("the exporter did not serve /healthz")
        finally:
            process.terminate()
            process.wait(timeout=10)
            process.stderr.close()

    def metric(self, text, name, path=None):
        selector = re.escape(name) + (r'\{path="' + re.escape(path) + r'"\}' if path else "")
        match = re.search(rf"^{selector} (\S+)$", text, re.M)
        return float(match.group(1)) if match else None

    def test_ages_of_every_secret_from_metadata_only(self):
        result, calls = self.run_once(FIXTURE)
        text = result.stdout
        self.assertAlmostEqual(1767323045.123, self.metric(text, "swirl_cloud_vault_secret_last_written_timestamp_seconds",
                                                           "secret/infra/keycloak"), places=3)
        self.assertEqual(1748736000, self.metric(text, "swirl_cloud_vault_secret_last_written_timestamp_seconds", "secret/infra/smtp"),
                         "a secret never updated is dated by its creation")
        self.assertEqual(7, self.metric(text, "swirl_cloud_vault_secret_version", "secret/apps/shop/prod"))
        self.assertEqual(1, self.metric(text, "swirl_cloud_credential_age_up"))
        self.assertGreater(self.metric(text, "swirl_cloud_credential_age_last_success_timestamp_seconds"), 0)
        paths = [c["path"] for c in calls]
        self.assertEqual("/v1/auth/kubernetes/login", paths[0])
        self.assertEqual({"role": "credential-age", "jwt": "sa-jwt"}, calls[0]["body"])
        self.assertTrue(all(p.startswith(("/v1/secret/metadata/", "/v1/auth/")) for p in paths), paths)
        self.assertFalse([p for p in paths if "/data/" in p], "a secret value was requested")
        self.assertEqual("/v1/auth/token/revoke-self", paths[-1])
        if shutil.which("promtool"):
            check = subprocess.run(["promtool", "check", "metrics"], input=text, capture_output=True, text=True)
            self.assertEqual(0, check.returncode, check.stdout + check.stderr)

    def test_a_refused_sign_in_reports_the_exporter_down(self):
        result, calls = self.run_once({**FIXTURE, "refuse": True})
        self.assertEqual(0, self.metric(result.stdout, "swirl_cloud_credential_age_up"))
        self.assertEqual(0, self.metric(result.stdout, "swirl_cloud_credential_age_last_success_timestamp_seconds"))
        self.assertIn("HTTP 403", result.stderr)
        self.assertEqual(1, len(calls))

    def test_paths_are_escaped_as_label_values(self):
        fixture = {"tree": {"": ['we"ird', "q?x"]}, "metadata": {
            'we"ird': {"current_version": 1, "updated_time": "2026-01-01T00:00:00Z"},
            "q?x": {"current_version": 2, "updated_time": "2026-01-01T00:00:00Z"}}}
        result, _ = self.run_once(fixture)
        self.assertIn('swirl_cloud_vault_secret_version{path="secret/we\\"ird"} 1', result.stdout)
        self.assertIn('swirl_cloud_vault_secret_version{path="secret/q?x"} 2', result.stdout, "a ? in a key is not a query")


class Wiring(unittest.TestCase):
    def test_the_policy_reads_metadata_only(self):
        script = (ROOT / "scripts/configure-vault.sh").read_text()
        policy = script[script.index("policy write credential-age-policy"):]
        policy = policy[:policy.index("\nEOF")]
        self.assertEqual(['path "secret/metadata/*"'], re.findall(r'path "[^"]+"', policy))
        self.assertIn('capabilities = ["list", "read"]', policy)
        role = script[script.index("auth/kubernetes/role/credential-age"):].split(">/dev/null")[0]
        for setting in ("bound_service_account_names=credential-age", "bound_service_account_namespaces=\"$NAMESPACE\"",
                        "audience=vault", "policies=credential-age-policy"):
            self.assertIn(setting, role)

    def test_the_pod_gets_a_vault_token_and_no_kubernetes_api_token(self):
        documents = [d for d in yaml.safe_load_all((ROOT / "k8s/platform/credential-age.yaml").read_text()) if d]
        account = next(d for d in documents if d["kind"] == "ServiceAccount")
        self.assertFalse(account["automountServiceAccountToken"])
        pod = next(d for d in documents if d["kind"] == "Deployment")["spec"]["template"]["spec"]
        self.assertEqual("credential-age", pod["serviceAccountName"])
        self.assertFalse(pod["automountServiceAccountToken"])
        token = next(v for v in pod["volumes"] if v["name"] == "vault-token")["projected"]["sources"][0]["serviceAccountToken"]
        self.assertEqual("vault", token["audience"])
        container = pod["containers"][0]
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertIn("credential-age.__INTERNAL_DNS_ZONE__:9465", (ROOT / "k8s/files/prometheus/prometheus.yml").read_text())


if __name__ == "__main__":
    unittest.main()
