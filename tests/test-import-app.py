#!/usr/bin/env python3
"""Tests for scripts/import-app.py and end-to-end compilation via scripts/compile-app-contract.py (TODO §56)."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
IMPORTER = ROOT / "scripts/import-app.py"
COMPILER = ROOT / "scripts/compile-app-contract.py"


class AppImporterTests(unittest.TestCase):
    def _import_and_compile(self, src_dir, out_dir, compiled_dir):
        proc = subprocess.run(
            [sys.executable, str(IMPORTER), str(src_dir), "--output", str(out_dir), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)

        # Every imported swirl-app.yaml must compile cleanly with zero secrets leaked!
        comp = subprocess.run(
            [sys.executable, str(COMPILER), str(out_dir / "swirl-app.yaml"), "--output", str(compiled_dir), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(comp.returncode, 0, comp.stderr)
        contract_text = (out_dir / "swirl-app.yaml").read_text(encoding="utf-8")
        return report, yaml.safe_load(contract_text), contract_text

    def test_imports_heroku_strips_secrets_and_flags_proprietary_addons(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "heroku-app"
            src.mkdir()
            (src / "Procfile").write_text("web: gunicorn app:app\n", encoding="utf-8")
            (src / "app.json").write_text(json.dumps({
                "name": "Billing API",
                "addons": ["heroku-postgresql:standard-0", "heroku-redis:mini", "papertrail:choklad"],
                "env": {
                    "APP_ENV": {"value": "prod"},
                    "PAYMENT_SECRET_KEY": {"value": "demo_live_payment_secret_value"},
                    "PORT": {"value": "8080"},
                },
            }), encoding="utf-8")

            report, contract, raw = self._import_and_compile(src, Path(tmp) / "out", Path(tmp) / "compiled")
            self.assertEqual(report["sourcePlatform"], "heroku")
            self.assertEqual(contract["name"], "billing-api")
            self.assertEqual(report["mappedDataServices"], ["postgres", "valkey"])
            self.assertEqual(report["unmappedItems"], ["papertrail:choklad"])
            self.assertIn("PAYMENT_SECRET_KEY", report["vaultSecretsToMigrate"])
            self.assertNotIn("demo_live_payment_secret_value", raw)
            self.assertIn("postgres", report["dataMigrationCommands"])

    def test_imports_clever_cloud_render_and_docker_compose(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Clever Cloud
            c_src = Path(tmp) / "clever"
            (c_src / "clevercloud").mkdir(parents=True)
            (c_src / "clevercloud/application.json").write_text(json.dumps({
                "name": "eu-shop",
                "type": "node",
                "addons": [{"provider": "postgresql-addon"}, {"provider": "cellar-addon"}],
            }), encoding="utf-8")
            (c_src / "clevercloud/env.json").write_text(json.dumps({
                "NODE_ENV": "production",
                "JWT_SECRET": "topsecret",
            }), encoding="utf-8")
            rep_c, _, raw_c = self._import_and_compile(c_src, Path(tmp) / "c-out", Path(tmp) / "c-comp")
            self.assertEqual(rep_c["sourcePlatform"], "clever")
            self.assertEqual(rep_c["mappedDataServices"], ["bucket", "postgres"])
            self.assertNotIn("topsecret", raw_c)

            # 2. Render Blueprint
            r_src = Path(tmp) / "render"
            r_src.mkdir()
            (r_src / "render.yaml").write_text(yaml.safe_dump({
                "services": [
                    {
                        "type": "web",
                        "name": "docs-api",
                        "healthCheckPath": "/health",
                        "envVars": [{"key": "LOG_LEVEL", "value": "info"}, {"key": "API_TOKEN", "value": "tok"}],
                    },
                    {"type": "redis", "name": "cache"},
                ],
                "databases": [{"name": "main-pg"}],
            }), encoding="utf-8")
            rep_r, cont_r, raw_r = self._import_and_compile(r_src, Path(tmp) / "r-out", Path(tmp) / "r-comp")
            self.assertEqual(rep_r["sourcePlatform"], "render")
            self.assertEqual(cont_r["healthPath"], "/health")
            self.assertEqual(rep_r["mappedDataServices"], ["postgres", "valkey"])
            self.assertNotIn("tok", raw_r)

            # 3. Docker Compose
            d_src = Path(tmp) / "compose"
            d_src.mkdir()
            (d_src / "docker-compose.yml").write_text(yaml.safe_dump({
                "services": {
                    "webapp": {
                        "image": "registry.example.internal/org/webapp:2.1.0",
                        "ports": ["8080:8080"],
                        "environment": ["APP_THEME=light", "DB_PASSWORD=secretpass"],
                    },
                    "db": {"image": "postgres:16"},
                    "cache": {"image": "valkey/valkey:8"},
                }
            }), encoding="utf-8")
            rep_d, cont_d, raw_d = self._import_and_compile(d_src, Path(tmp) / "d-out", Path(tmp) / "d-comp")
            self.assertEqual(rep_d["sourcePlatform"], "compose")
            self.assertEqual(cont_d["name"], "webapp")
            self.assertEqual(rep_d["mappedDataServices"], ["postgres", "valkey"])
            self.assertNotIn("secretpass", raw_d)

            # 4. Qovery (.qovery.yml)
            q_src = Path(tmp) / "qovery"
            q_src.mkdir()
            (q_src / ".qovery.yml").write_text(yaml.safe_dump({
                "application": {
                    "name": "qovery-orders",
                    "project": "commerce",
                    "port": 3000,
                    "healthcheck_path": "/ready",
                    "env": {"APP_ENV": "prod", "JWT_SECRET": "qsecret"},
                },
                "databases": [{"type": "POSTGRESQL", "name": "orders-db"}, {"type": "REDIS", "name": "sess"}],
            }), encoding="utf-8")
            rep_q, cont_q, raw_q = self._import_and_compile(q_src, Path(tmp) / "q-out", Path(tmp) / "q-comp")
            self.assertEqual(rep_q["sourcePlatform"], "qovery")
            self.assertEqual(cont_q["name"], "qovery-orders")
            self.assertEqual(cont_q["port"], 3000)
            self.assertEqual(cont_q["healthPath"], "/ready")
            self.assertEqual(rep_q["mappedDataServices"], ["postgres", "valkey"])
            self.assertNotIn("qsecret", raw_q)

            # 5. Railway (railway.toml)
            rw_src = Path(tmp) / "railway-billing"
            rw_src.mkdir()
            (rw_src / "railway.toml").write_text(
                'name = "railway-billing"\n'
                'plugins = ["postgresql", "redis"]\n'
                '[build]\nbuilder = "NIXPACKS"\n'
                '[deploy]\nhealthcheckPath = "/api/health"\n'
                '[variables]\nPORT = "4000"\nREGION_TAG = "eu"\nAPI_KEY = "rwsecret"\n',
                encoding="utf-8",
            )
            rep_rw, cont_rw, raw_rw = self._import_and_compile(rw_src, Path(tmp) / "rw-out", Path(tmp) / "rw-comp")
            self.assertEqual(rep_rw["sourcePlatform"], "railway")
            self.assertEqual(cont_rw["name"], "railway-billing")
            self.assertEqual(cont_rw["port"], 4000)
            self.assertEqual(cont_rw["healthPath"], "/api/health")
            self.assertEqual(rep_rw["mappedDataServices"], ["postgres", "valkey"])
            self.assertNotIn("rwsecret", raw_rw)

            # 6. Plain Kubernetes / Helm export
            k_src = Path(tmp) / "k8s-export"
            k_src.mkdir()
            (k_src / "release.yaml").write_text(
                "---\n".join(yaml.safe_dump(d, sort_keys=False) for d in [
                    {
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "metadata": {"name": "invoice-api"},
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [{
                                        "name": "api",
                                        "image": "registry.eu.internal/fin/invoice-api:3.4.0",
                                        "ports": [{"containerPort": 8090}],
                                        "readinessProbe": {"httpGet": {"path": "/readyz", "port": 8090}},
                                        "env": [
                                            {"name": "CURRENCY", "value": "EUR"},
                                            {"name": "DB_PASSWORD", "value": "inline-secret"},
                                            {"name": "SIGNING_KEY", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}},
                                        ],
                                    }]
                                }
                            }
                        },
                    },
                    {
                        "apiVersion": "apps/v1",
                        "kind": "StatefulSet",
                        "metadata": {"name": "postgres"},
                        "spec": {"template": {"spec": {"containers": [{"name": "pg", "image": "postgres:16"}]}}},
                    },
                ]),
                encoding="utf-8",
            )
            rep_k, cont_k, raw_k = self._import_and_compile(k_src, Path(tmp) / "k-out", Path(tmp) / "k-comp")
            self.assertEqual(rep_k["sourcePlatform"], "k8s")
            self.assertEqual(cont_k["name"], "invoice-api")
            self.assertEqual(cont_k["port"], 8090)
            self.assertEqual(cont_k["healthPath"], "/readyz")
            self.assertEqual(rep_k["mappedDataServices"], ["postgres"])
            self.assertIn("SIGNING_KEY", rep_k["vaultSecretsToMigrate"])
            self.assertNotIn("inline-secret", raw_k)

    def test_handles_template_port_variables_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "templated"
            src.mkdir()
            (src / "app.json").write_text(json.dumps({
                "name": "Templated App",
                "env": {"PORT": {"value": "$PORT"}, "APP_MODE": {"value": "prod"}},
            }), encoding="utf-8")
            out = Path(tmp) / "out"
            report, contract, _ = self._import_and_compile(src, out, Path(tmp) / "comp")
            self.assertEqual(contract["port"], 8080)
            self.assertEqual(report["applicationName"], "templated-app")

            # Compose with variable port string does not crash
            csrc = Path(tmp) / "compose-var"
            csrc.mkdir()
            (csrc / "compose.yaml").write_text(yaml.safe_dump({
                "services": {
                    "api": {"image": "registry.internal/org/api:1.2.3", "ports": ["${HOST_PORT:-8080}:${APP_PORT:-8080}"]},
                }
            }), encoding="utf-8")
            _, cont_c, _ = self._import_and_compile(csrc, Path(tmp) / "cout", Path(tmp) / "ccomp")
            self.assertEqual(cont_c["port"], 8080)

            # Refuses writing through symlink
            sym_out = Path(tmp) / "sym-out"
            sym_out.mkdir()
            outside = Path(tmp) / "outside.yaml"
            outside.write_text("keep", encoding="utf-8")
            (sym_out / "swirl-app.yaml").symlink_to(outside)
            proc = subprocess.run(
                [sys.executable, str(IMPORTER), str(src), "--output", str(sym_out)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("symlink", proc.stderr.lower())
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
