#!/usr/bin/env python3
"""Tests for EU Data Act Art. 25-30 switching terms validator & exit manifest generator (TODO §43)."""

from __future__ import annotations

from datetime import date
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import data_act_exit as da  # noqa: E402


class DataActExitTests(unittest.TestCase):
    def test_compliant_zero_fee_switching_manifest(self) -> None:
        m = da.validate_and_render_switching_schedule(
            org_id="acme-eu",
            notice_days=30,
            transition_days=30,
            post_exit_retrieval_days=30,
            switching_fee_eur=0.0,
            egress_fee_eur=0.0,
            effective_date=date(2027, 2, 1),
        )
        self.assertTrue(m["zeroSwitchingChargesGuaranteed"])
        self.assertEqual(len(m["exportableDataInventory"]), 7)
        self.assertIn("GDPR Art. 48", m["article28JurisdictionStatement"]["thirdCountryAccessSafeguards"])
        self.assertEqual(len(m["manifestSha256"]), 64)

    def test_data_act_violations_refused(self) -> None:
        # Notice > 60d refused
        with self.assertRaises(da.DataActViolationError):
            da.validate_and_render_switching_schedule(org_id="a", notice_days=90, effective_date=date(2027, 2, 1))
        # Post-exit retrieval < 30d refused
        with self.assertRaises(da.DataActViolationError):
            da.validate_and_render_switching_schedule(org_id="a", post_exit_retrieval_days=14, effective_date=date(2027, 2, 1))
        # Switching/egress fees banned from 2027-01-12
        with self.assertRaisesRegex(da.DataActViolationError, "2027-01-12"):
            da.validate_and_render_switching_schedule(org_id="a", egress_fee_eur=50.0, effective_date=date(2027, 1, 12))
        # Transition > 30d without technical reason refused
        with self.assertRaises(da.DataActViolationError):
            da.validate_and_render_switching_schedule(org_id="a", transition_days=90, effective_date=date(2027, 2, 1))
        # NaN / Infinity fees and boolean day counts refused
        for bad_kw in (
            {"switching_fee_eur": float("nan")},
            {"egress_fee_eur": float("inf")},
            {"notice_days": True},
        ):
            with self.assertRaises(da.DataActViolationError):
                da.validate_and_render_switching_schedule(org_id="a", effective_date=date(2027, 2, 1), **bad_kw)

    def test_signed_org_exit_tarball_and_api_endpoint(self) -> None:
        import hashlib
        import importlib.util
        import io
        import json
        import tarfile
        import tempfile
        import threading
        from urllib.error import HTTPError
        from urllib.request import Request, urlopen

        import cloud_control_plane as cp
        import cozystack_driver

        spec = importlib.util.spec_from_file_location("cloud_api_exit_mod", ROOT / "scripts/cloud-api.py")
        api_mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(api_mod)

        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(str(pathlib.Path(tmp) / "exit.db"), driver=cozystack_driver.InMemoryCozystackDriver())
            dev_key = plane.create_api_key(org_id="acme", project_id="web", name="dev", role="developer", actor="root", actor_role="owner")["token"]
            admin_key = plane.create_api_key(org_id="acme", project_id="web", name="adm", role="admin", actor="root", actor_role="owner")["token"]
            plane.upsert_project("acme", "web", display_name="Web", actor="root", role="owner")
            plane.upsert_project("acme", "secret-sibling", display_name="Sibling", actor="root", role="owner")
            plane.create_resource(org_id="acme", project_id="web", kind="volume", name="db-vol", size="vol-replicated-20", actor="alice", role="developer")
            plane.create_resource(org_id="acme", project_id="secret-sibling", kind="volume", name="sibling-vol", size="vol-replicated-20", actor="bob", role="developer")
            plane.reconcile_all()

            srv = api_mod.ThreadingHTTPServer(("127.0.0.1", 0), api_mod.make_handler(plane, {}))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                # Non-admin refused (403)
                req_dev = Request(
                    f"{base}/v1/orgs/acme/data-act/exit-bundle",
                    data=json.dumps({"project_id": "web", "effective_date": "2027-02-01"}).encode("utf-8"),
                    method="POST",
                    headers={"Authorization": f"Bearer {dev_key}", "Content-Type": "application/json"},
                )
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(req_dev, timeout=10)
                with ctx.exception:
                    self.assertEqual(ctx.exception.code, 403)

                # Admin downloads deterministic SHA-256-sealed .tar.gz bundle
                req_adm = Request(
                    f"{base}/v1/orgs/acme/data-act/exit-bundle",
                    data=json.dumps({"project_id": "web", "effective_date": "2027-02-01"}).encode("utf-8"),
                    method="POST",
                    headers={"Authorization": f"Bearer {admin_key}", "Content-Type": "application/json"},
                )
                with urlopen(req_adm, timeout=10) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("Content-Type"), "application/gzip")
                    hdr_sha = resp.headers.get("X-Swirl-Exit-Sha256")
                    self.assertEqual(len(hdr_sha or ""), 64)
                    raw_gz = resp.read()

                with tarfile.open(fileobj=io.BytesIO(raw_gz), mode="r:gz") as tf:
                    members = {m.name.split("/", 1)[1]: tf.extractfile(m).read() for m in tf.getmembers()}
                self.assertEqual(
                    set(members),
                    {"switching-schedule.json", "control-plane-state.json", "infrastructure.tf", "manifests.yaml", "SHA256SUMS", "MANIFEST.json"},
                )
                manifest = json.loads(members["MANIFEST.json"].decode("utf-8"))
                self.assertEqual(manifest["bundleSha256"], hdr_sha)
                self.assertEqual(manifest["resourceCount"], 1)
                self.assertTrue(manifest["zeroSwitchingChargesGuaranteed"])
                # Verify SHA256SUMS matches every file byte-for-byte
                for line in members["SHA256SUMS"].decode("utf-8").strip().splitlines():
                    digest, fname = line.split("  ", 1)
                    self.assertEqual(hashlib.sha256(members[fname]).hexdigest(), digest)
                self.assertIn("PersistentVolumeClaim", members["manifests.yaml"].decode("utf-8"))
                self.assertIn("db-vol", members["infrastructure.tf"].decode("utf-8"))
                # Project-scoped admin key cannot request a sibling project's exit bundle (403)
                req_sib = Request(
                    f"{base}/v1/orgs/acme/data-act/exit-bundle",
                    data=json.dumps({"project_id": "secret-sibling", "effective_date": "2027-02-01"}).encode("utf-8"),
                    method="POST",
                    headers={"Authorization": f"Bearer {admin_key}", "Content-Type": "application/json"},
                )
                with self.assertRaises(HTTPError) as ctx_sib:
                    urlopen(req_sib, timeout=10)
                with ctx_sib.exception:
                    self.assertEqual(ctx_sib.exception.code, 403)

                # Omitting project_id with a project-scoped key must STILL export only its own project (never sibling)
                req_auto = Request(
                    f"{base}/v1/orgs/acme/data-act/exit-bundle",
                    data=json.dumps({"effective_date": "2027-02-01"}).encode("utf-8"),
                    method="POST",
                    headers={"Authorization": f"Bearer {admin_key}", "Content-Type": "application/json"},
                )
                with urlopen(req_auto, timeout=10) as resp_auto:
                    with tarfile.open(fileobj=io.BytesIO(resp_auto.read()), mode="r:gz") as tf_auto:
                        m_auto = {m.name.split("/", 1)[1]: tf_auto.extractfile(m).read() for m in tf_auto.getmembers()}
                        st_auto = json.loads(m_auto["control-plane-state.json"].decode("utf-8"))
                self.assertEqual(st_auto["projects"], ["web"])
                self.assertEqual(len(st_auto["resources"]), 1)
                self.assertNotIn("secret-sibling", json.dumps(st_auto))

                # Audit events recorded (1 explicit + 1 auto-scoped)
                ev = plane.conn.execute("SELECT action FROM audit_events WHERE action='org.data_act.exit_bundle'").fetchall()
                self.assertEqual(len(ev), 2)

                # swirl-cli.py org exit-bundle downloads and verifies X-Swirl-Exit-Sha256 against MANIFEST.json
                import os
                import subprocess
                cli_out = pathlib.Path(tmp) / "cli-exit.tar.gz"
                env_cli = {**os.environ, "SWIRL_CLOUD_API_KEY": admin_key}
                cli_res = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--api-url", base,
                     "--org", "acme", "--project", "web", "org", "exit-bundle", "--output", str(cli_out)],
                    capture_output=True, text=True, env=env_cli, check=False,
                )
                self.assertEqual(cli_res.returncode, 0, cli_res.stderr)
                self.assertTrue(cli_out.is_file())
                cli_meta = json.loads(cli_res.stdout)
                with tarfile.open(cli_out, mode="r:gz") as tf_cli:
                    m_cli = next(m for m in tf_cli.getmembers() if m.name.endswith("/MANIFEST.json"))
                    cli_manifest = json.loads(tf_cli.extractfile(m_cli).read().decode("utf-8"))
                self.assertEqual(cli_meta["bundleSha256"], cli_manifest["bundleSha256"])
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()


if __name__ == "__main__":
    unittest.main()
