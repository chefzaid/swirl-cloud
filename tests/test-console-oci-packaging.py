#!/usr/bin/env python3
"""Tests for ADR 0054 OCI asset packaging graduation path (TODO §67 Phase 3)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE_VALUES = {
    "publicDomain": "example.com",
    "internalDnsZone": "internal.example.com",
    "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
    "cloudflareAccessTeamName": "team",
    "organizationName": "Example",
    "organizationSlug": "example",
    "tlsSecretName": "example-origin-tls",
}


class ConsoleOciPackagingTests(unittest.TestCase):
    def _render_cp(self, cp_overrides: dict) -> subprocess.CompletedProcess:
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({**BASE_VALUES, "cloudControlPlane": {"enabled": True, **cp_overrides}}, f)
            f.flush()
            return subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/cloud-control-plane.yaml"],
                capture_output=True, text=True, check=False,
            )

    def test_stage_oci_context_and_render_from_staged_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Path(tmp) / "ctx"
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts/stage-console-image-context.py"),
                 "--output", str(ctx), "--json"],
                capture_output=True, text=True, check=True,
            )
            meta = json.loads(res.stdout)
            import io
            import lzma
            import zipfile
            app_zip_mods = zipfile.ZipFile(ctx / "app/libs.zip").namelist()
            app_xz_mods = zipfile.ZipFile(io.BytesIO(lzma.decompress((ctx / "app/cloud-api.pkg.xz").read_bytes()))).namelist()
            docs_xz_mods = zipfile.ZipFile(io.BytesIO(lzma.decompress((ctx / "app-docs/docs-libs.pkg.xz").read_bytes()))).namelist()
            self.assertGreaterEqual(meta["appFiles"] + len(app_zip_mods) + len(app_xz_mods), 30)
            self.assertGreaterEqual(meta["docsFiles"] + len(docs_xz_mods), 20)
            self.assertGreaterEqual(meta["appFiles"] + meta["docsFiles"] + len(app_zip_mods) + len(app_xz_mods) + len(docs_xz_mods), 55)
            self.assertEqual(64, len(meta["contextSha256"]))

            cf = (ctx / "Containerfile").read_text(encoding="utf-8")
            self.assertIn("@sha256:", cf)
            self.assertIn("USER 10001:10001", cf)
            self.assertNotIn("pip install", cf)
            self.assertNotIn("curl", cf)
            actual_bytes = sum((ctx / rel).stat().st_size for rel in meta["files"])
            self.assertEqual(meta["totalBytes"], actual_bytes)
            chart_text = (ROOT / "k8s/templates/cloud-control-plane.yaml").read_text(encoding="utf-8")
            self.assertIn(meta["baseImage"], chart_text)

            # Verify staged /app/render-cloud-console.py runs standalone using staged /app-docs
            out_console = Path(tmp) / "console-out"
            run = subprocess.run(
                [sys.executable, str(ctx / "app/render-cloud-console.py"),
                 "--output", str(out_console)],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(0, run.returncode)
            self.assertTrue((out_console / "index.html").is_file())
            self.assertTrue((out_console / "console.js").is_file())

            # Symlinked output directories must be refused by both stage and render CLIs
            sym_ctx = Path(tmp) / "sym-ctx"
            sym_ctx.symlink_to(ctx)
            bad_stage = subprocess.run(
                [sys.executable, str(ROOT / "scripts/stage-console-image-context.py"), "--output", str(sym_ctx)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(0, bad_stage.returncode)
            sym_out = Path(tmp) / "sym-out"
            sym_out.symlink_to(out_console)
            bad_render = subprocess.run(
                [sys.executable, str(ctx / "app/render-cloud-console.py"), "--output", str(sym_out)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(0, bad_render.returncode)

            # Verify EVERY bundled module in libs.zip + cloud-api.pkg.xz + docs-libs.pkg.xz imports cleanly
            # under -I -S (100% stdlib-only, zero site-packages, zero host scripts/lib).
            def _zip_mod_name(entry: str) -> str:
                rel = entry[:-3]
                if rel.endswith("/__init__"):
                    rel = rel[: -len("/__init__")]
                return rel.replace("/", ".")

            bundled_mods = sorted({
                *(_zip_mod_name(n) for n in (*app_zip_mods, *app_xz_mods) if n.endswith(".py") and "-" not in n),
                *(_zip_mod_name(n) for n in docs_xz_mods if n.endswith(".py") and "-" not in n),
            })
            iso_env = {
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": ":".join([
                    str(ctx / "app"),
                    str(ctx / "app/libs.zip"),
                    str(ctx / "app-docs"),
                ]),
            }
            iso_run = subprocess.run(
                [
                    sys.executable, "-I", "-S", "-c",
                    "import importlib, os, pathlib, sys; sys.path[:0] = os.environ['PYTHONPATH'].split(':'); "
                    "import _swirl_pkg_xz; _swirl_pkg_xz.register(pathlib.Path(os.environ['PYTHONPATH'].split(':')[0])); "
                    "mods = sys.argv[1:]; "
                    "bad = []; "
                    "\nfor m in mods:\n"
                    "    try:\n        importlib.import_module(m)\n"
                    "    except Exception as exc:\n        bad.append(f'{m}: {type(exc).__name__}: {exc}')\n"
                    "assert not bad, 'Stdlib-only bundle import failures: ' + '; '.join(bad); "
                    "import importlib.util; "
                    "s = importlib.util.spec_from_file_location('staged_cloud_api', pathlib.Path(os.environ['PYTHONPATH'].split(':')[0]) / 'cloud-api.py'); "
                    "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                    "assert m.cloud_bill_quote is not None, 'cloud_bill_quote failed to load in staged bundle'; "
                    "assert m.import_vmware is not None, 'import_vmware failed to load in staged bundle'; "
                    "import ai_model_catalogue; "
                    "ai_docs = ai_model_catalogue.render_airgapped_model_deployment('mistral-small-3.1-24b', org_id='acme', project_id='web', path=pathlib.Path(os.environ['PYTHONPATH'].split(':')[2]) / 'ai-models.json.gz'); "
                    "assert len(ai_docs) == 2; "
                    "import cloud_pg_schema; "
                    "ddl = cloud_pg_schema.generate_postgres_ddl(); "
                    "assert len(cloud_pg_schema.TABLE_EXPORT_ORDER) >= 40 and 'CREATE TABLE' in ddl",
                    *bundled_mods,
                ],
                cwd=tmp,
                env=iso_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, iso_run.returncode, iso_run.stderr + iso_run.stdout)

    def test_helm_template_supports_configmap_and_digest_pinned_oci_modes(self) -> None:
        # 1. Default ConfigMap mode mounts code & docs ConfigMaps
        r_cm = self._render_cp({})
        self.assertEqual(0, r_cm.returncode, r_cm.stderr)
        dep_cm = next(d for d in yaml.safe_load_all(r_cm.stdout) if d and d["kind"] == "Deployment")
        vol_names_cm = {v["name"] for v in dep_cm["spec"]["template"]["spec"]["volumes"]}
        self.assertIn("code", vol_names_cm)
        self.assertIn("docs", vol_names_cm)

        # 2. Digest-pinned OCI mode omits code & docs ConfigMap volumes and Reloader annotation
        pinned = "registry.example.com/platform/cloud-control-plane:v2.0.0@sha256:" + ("a" * 64)
        r_oci = self._render_cp({"image": pinned})
        self.assertEqual(0, r_oci.returncode, r_oci.stderr)
        dep_oci = next(d for d in yaml.safe_load_all(r_oci.stdout) if d and d["kind"] == "Deployment")
        vol_names_oci = {v["name"] for v in dep_oci["spec"]["template"]["spec"]["volumes"]}
        self.assertNotIn("code", vol_names_oci)
        self.assertNotIn("docs", vol_names_oci)
        self.assertEqual(pinned, dep_oci["spec"]["template"]["spec"]["containers"][0]["image"])
        oci_ann = dep_oci["metadata"].get("annotations") or {}
        self.assertNotIn("configmap.reloader.stakater.com/reload", oci_ann)
        self.assertIn("swirl-cloud.io/backup-sqlite", oci_ann)

        # 2b. OCI + PostgreSQL HA omits both Reloader and SQLite backup annotations cleanly
        r_oci_pg = self._render_cp({"image": pinned, "replicas": 2, "databaseUrlSecret": "cp-pg-dsn"})
        self.assertEqual(0, r_oci_pg.returncode, r_oci_pg.stderr)
        dep_oci_pg = next(d for d in yaml.safe_load_all(r_oci_pg.stdout) if d and d["kind"] == "Deployment")
        self.assertNotIn("annotations", dep_oci_pg["metadata"])

        # 3. Unpinned mutable tag must be refused
        r_bad = self._render_cp({"image": "registry.example.com/platform/cloud-control-plane:latest"})
        self.assertNotEqual(0, r_bad.returncode)
        self.assertIn("@sha256", r_bad.stderr)


if __name__ == "__main__":
    unittest.main()
