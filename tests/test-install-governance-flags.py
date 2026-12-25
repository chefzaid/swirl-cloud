#!/usr/bin/env python3
"""End-to-end guards for governance and cloud subcommands wired into install.sh."""

from __future__ import annotations

import json
import os
import pathlib
import pwd
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = ROOT / "install.sh"


def _nobody_pw():
    if os.geteuid() != 0:
        return None
    try:
        return pwd.getpwnam("nobody")
    except KeyError:
        return None


def _grant_tree_to_child(path: pathlib.Path) -> None:
    pw = _nobody_pw()
    if pw is None:
        return
    os.chown(path, pw.pw_uid, pw.pw_gid)
    os.chmod(path, 0o755)
    for root, dirs, files in os.walk(path):
        for d in dirs:
            p = pathlib.Path(root) / d
            os.chown(p, pw.pw_uid, pw.pw_gid)
            os.chmod(p, 0o755)
        for f in files:
            p = pathlib.Path(root) / f
            os.chown(p, pw.pw_uid, pw.pw_gid)
            os.chmod(p, 0o644)


def run_install(*args: str, home: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    pw = _nobody_pw()
    kwargs: dict = {}
    env = dict(os.environ)
    if pw is not None:
        # install.sh refuses root for every command except --wipe by design;
        # drop to nobody when the validation container runs as root.
        kwargs["user"] = pw.pw_uid
        kwargs["group"] = pw.pw_gid
        env["HOME"] = str(home or "/tmp")
    return subprocess.run(
        ["bash", str(INSTALL), *args],
        cwd=str(ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
        **kwargs,
    )


class InstallGovernanceFlagsTests(unittest.TestCase):
    def test_bash_syntax_and_help_lists_new_flags(self) -> None:
        syntax = subprocess.run(["bash", "-n", str(INSTALL)], text=True, capture_output=True, check=False)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        res = run_install("--help")
        self.assertEqual(res.returncode, 0, res.stderr)
        for flag in (
            "--dora-register",
            "--verify-isolation",
            "--sovereignty-report",
            "--proof-on-demand",
            "--tenant",
            "--trust-page",
            "--continuity-pack",
            "--fill-questionnaire",
            "--cloud",
            "--import-app",
            "--compile-app",
            "--detect-app",
            "--bill-quote",
            "--import-vmware",
            "--tofu",
            "--pg-schema",
            "--sector-profile",
            "--upgrade",
            "--pilot-report",
            "--cloud-console",
            "--it-charter",
            "--rollback",
        ):
            self.assertIn(flag, res.stdout, f"Missing {flag} in ./install.sh --help")

    def test_verify_isolation_and_proof_on_demand(self) -> None:
        iso = run_install("--verify-isolation", "--json")
        self.assertEqual(iso.returncode, 0, iso.stderr)
        data = json.loads(iso.stdout)
        self.assertTrue(data["passed"])
        self.assertGreaterEqual(len(data["checks"]), 8)

        proof = run_install("--proof-on-demand", "--proof", "expired-grant-refused", "--json")
        self.assertEqual(proof.returncode, 0, proof.stderr)
        pdata = json.loads(proof.stdout)
        self.assertTrue(pdata["passed"])
        self.assertEqual(len(pdata["proofs"]), 1)

    def test_dora_register_sovereignty_and_questionnaire(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            _grant_tree_to_child(t)
            dora_out = t / "dora"
            res = run_install(
                "--dora-register",
                "--output", str(dora_out),
                "--contract-ref", "SWIRL-2026-001",
                "--entity-lei", "969500TESTENTITY0001",
                "--provider-name", "Swirl Cloud SAS",
                "--provider-id", "SWIRL-EU-01",
                "--start-date", "2026-01-01",
                "--end-date", "2028-12-31",
                home=t,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((dora_out / "B_02.01.csv").is_file())
            self.assertTrue((dora_out / "B_05.02.csv").is_file())

            cfg = t / "strict.env"
            cfg.write_text(
                "SOVEREIGNTY_MODE=strict\n"
                "TLS_SOURCE=acme\n"
                "K3S_NODE_TRANSPORT=wireguard\n"
                "IMAGE_MIRROR_REGISTRY=registry.eu.internal\n"
                "CLOUDFLARE_TUNNEL_ENABLED=false\n"
                "BACKUPS_S3_ENDPOINT=https://s3.fr-par.scw.cloud\n"
                "IAAS_PROVIDER=ovhcloud-secnumcloud\n"
                "IAAS_QUALIFICATION=secnumcloud-3.2\n",
                encoding="utf-8",
            )
            _grant_tree_to_child(t)
            sov = run_install("--sovereignty-report", "--config", str(cfg), "--json", home=t)
            self.assertEqual(sov.returncode, 0, sov.stderr)
            sdata = json.loads(sov.stdout)
            self.assertTrue(sdata["passed"])

            q = run_install("--fill-questionnaire", "cyber-insurance-fr", "--format", "json")
            self.assertEqual(q.returncode, 0, q.stderr)
            qdata = json.loads(q.stdout)
            self.assertGreaterEqual(len(qdata["answers"]), 8)

    def test_cloud_cli_detect_compile_and_trust_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            _grant_tree_to_child(t)
            sizes = run_install("--cloud", "--db", str(t / "cloud.db"), "sizes", home=t)
            self.assertEqual(sizes.returncode, 0, sizes.stderr)
            self.assertIn("vm-standard-2", sizes.stdout)
            src = t / "goapp"
            src.mkdir()
            (src / "go.mod").write_text("module example.com/demo\n\ngo 1.24\n", encoding="utf-8")
            (src / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
            _grant_tree_to_child(src)

            det_out = t / "detected"
            det = run_install("--detect-app", "--output", str(det_out), "--name", "demo-go", "--as-of", "2026-06-01", "--json", str(src), home=t)
            self.assertEqual(det.returncode, 0, det.stderr)
            self.assertTrue((det_out / "swirl-app.yaml").is_file())

            comp_out = t / "compiled"
            comp = run_install("--compile-app", "--output", str(comp_out), "--domain", "example.test", "--allow-mutable-tag", "--json", str(det_out / "swirl-app.yaml"), home=t)
            self.assertEqual(comp.returncode, 0, comp.stderr)
            self.assertTrue((comp_out / "infra/onboarding.json").is_file())

            trust_out = t / "trust"
            tp = run_install("--trust-page", "--output", str(trust_out), "--enable", "--org-name", "Acme EU", "--json", home=t)
            self.assertEqual(tp.returncode, 0, tp.stderr)
            self.assertTrue((trust_out / "index.html").is_file())

    def test_bill_quote_continuity_and_tenant_help(self) -> None:
        for flag in (
            "--bill-quote", "--continuity-pack", "--tenant", "--import-app",
            "--import-vmware", "--tofu", "--upgrade", "--pilot-report", "--cloud-console",
            "--sync-cloud-bundle", "--cozystack-parity", "--cloud-reference", "--telemetry",
        ):
            res = run_install(flag, "--help")
            self.assertEqual(res.returncode, 0, f"{flag} --help failed: {res.stderr}")
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            _grant_tree_to_child(t)
            tstate = t / "telemetry.json"
            tshow = run_install("--telemetry", "show", "--state-file", str(tstate), home=t)
            self.assertEqual(tshow.returncode, 0, tshow.stderr)
            self.assertFalse(json.loads(tshow.stdout)["state"]["enabled"])
            tstrict = run_install("--telemetry", "on", "--state-file", str(tstate), "--sovereignty-mode", "strict", home=t)
            self.assertNotEqual(tstrict.returncode, 0)
        parity = run_install("--cozystack-parity", "--json")
        self.assertEqual(parity.returncode, 0, parity.stderr)
        self.assertTrue(json.loads(parity.stdout)["passed"])
        ddl = run_install("--pg-schema", "ddl")
        self.assertEqual(ddl.returncode, 0, ddl.stderr)
        self.assertIn("swirl_cloud_schema_migrations", ddl.stdout)

        sp = run_install("--sector-profile", "export-env", "health-hds")
        self.assertEqual(sp.returncode, 0, sp.stderr)
        self.assertIn("SWIRL_SECTOR_PROFILE=health-hds", sp.stdout)
        self.assertIn("SOVEREIGNTY_MODE=strict", sp.stdout)


if __name__ == "__main__":
    unittest.main()
