#!/usr/bin/env python3
"""Offline tests for scripts/registry-push-probe.py (Bearer JWT exchange,
atomic Prometheus textfile writing, failure metrics, and scope enforcement)."""
from __future__ import annotations

import importlib.util
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("reg_probe_cli", ROOT / "scripts/registry-push-probe.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class RegistryPushProbeCliTests(unittest.TestCase):
    def test_parse_bearer_challenge_extracts_realm_and_service(self) -> None:
        parsed = cli.parse_bearer_challenge(
            'Bearer realm="https://gitlab.example.eu/jwt/auth",service="container_registry",scope="repository:a/b:pull"'
        )
        self.assertEqual("https://gitlab.example.eu/jwt/auth", parsed["realm"])
        self.assertEqual("container_registry", parsed["service"])
        self.assertEqual({}, cli.parse_bearer_challenge("Basic realm=\"x\""))

    def test_fetch_bearer_token_exchanges_basic_credentials_over_https(self) -> None:
        calls = []

        def fake_open(req, *, timeout, context):
            calls.append((req.full_url, dict(req.header_items())))
            if req.full_url.endswith("/v2/"):
                return 401, {"Www-Authenticate": 'Bearer realm="https://gitlab.example.eu/jwt/auth",service="container_registry"'}, b""
            return 200, {}, json.dumps({"token": "jwt-abc-123"}).encode()

        tok = cli.fetch_bearer_token(
            "https://registry.example.eu", "org/proj/registry-probe", "registry-probe-bot", "secret-val", opener=fake_open
        )
        self.assertEqual("jwt-abc-123", tok)
        self.assertEqual(2, len(calls))
        self.assertIn("scope=repository%3Aorg%2Fproj%2Fregistry-probe%3Apull%2Cpush%2C%2A", calls[1][0])
        self.assertTrue(calls[1][1]["Authorization"].startswith("Basic "))

    def test_fetch_bearer_token_rejects_plaintext_realm(self) -> None:
        def fake_open(req, *, timeout, context):
            return 401, {"Www-Authenticate": 'Bearer realm="http://gitlab.example.eu/jwt/auth",service="container_registry"'}, b""

        with self.assertRaisesRegex(RuntimeError, "HTTPS"):
            cli.fetch_bearer_token("https://registry.example.eu", "org/proj/probe", "bot", "pw", opener=fake_open)

    def test_cli_writes_success_and_failure_metrics_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            tok_file = td / "token"
            tok_file.write_text("deploy-token-secret\n", encoding="utf-8")
            prom_file = td / "probe.prom"

            ok_res = {
                "ok": True,
                "repository": "org/proj/registry-probe",
                "tag": "probe-1",
                "manifestDigest": "sha256:abc",
                "durationSeconds": 0.42,
                "steps": [],
                "error": None,
            }
            out = io.StringIO()
            with mock.patch.object(cli, "fetch_bearer_token", return_value="jwt"), \
                    mock.patch.object(cli, "run_synthetic_probe", return_value=ok_res), \
                    redirect_stdout(out):
                rc = cli.main([
                    "--registry-url", "https://registry.example.eu",
                    "--repository", "org/proj/registry-probe",
                    "--username", "registry-probe-bot",
                    "--token-file", str(tok_file),
                    "--metrics-file", str(prom_file),
                ])
            self.assertEqual(0, rc)
            self.assertIn("[PASS]", out.getvalue())
            metrics = prom_file.read_text(encoding="utf-8")
            self.assertIn('swirl_registry_push_pull_probe_success{repository="org/proj/registry-probe"} 1', metrics)
            self.assertIn("swirl_registry_push_pull_probe_last_run_timestamp_seconds", metrics)
            self.assertEqual(0o644, prom_file.stat().st_mode & 0o777)

            # Failure still writes 0 so RegistryPushPullProbeFailing fires
            out2 = io.StringIO()
            with mock.patch.object(cli, "fetch_bearer_token", side_effect=RuntimeError("503 unavailable")), \
                    redirect_stdout(out2):
                rc2 = cli.main([
                    "--registry-url", "https://registry.example.eu",
                    "--repository", "org/proj/registry-probe",
                    "--username", "registry-probe-bot",
                    "--token-file", str(tok_file),
                    "--metrics-file", str(prom_file),
                ])
            self.assertEqual(1, rc2)
            self.assertIn("[FAIL]", out2.getvalue())
            self.assertIn('swirl_registry_push_pull_probe_success{repository="org/proj/registry-probe"} 0', prom_file.read_text())

            # Symlinked token file and non-positive timeout are rejected cleanly
            link_tok = Path(tmp) / "link-tok"
            link_tok.symlink_to(tok_file)
            with self.assertRaises(SystemExit):
                cli.main([
                    "--registry-url", "https://registry.example.eu",
                    "--repository", "org/proj/registry-probe",
                    "--username", "registry-probe-bot",
                    "--token-file", str(link_tok),
                ])
            with self.assertRaises(SystemExit):
                cli.main([
                    "--registry-url", "https://registry.example.eu",
                    "--repository", "org/proj/registry-probe",
                    "--username", "registry-probe-bot",
                    "--token-file", str(tok_file),
                    "--timeout", "0",
                ])


if __name__ == "__main__":
    unittest.main()
