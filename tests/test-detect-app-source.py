#!/usr/bin/env python3
"""Tests for scripts/detect-app-source.py and config/runtime-support.yaml (TODO §56)."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DETECTOR = ROOT / "scripts/detect-app-source.py"
COMPILER = ROOT / "scripts/compile-app-contract.py"


class DetectAppSourceTests(unittest.TestCase):
    def test_detects_all_nine_runtimes_and_compiles_every_generated_contract(self):
        samples = [
            ("java", "pom.xml", "<project><properties><java.version>25</java.version></properties></project>"),
            ("nodejs", "package.json", '{"name": "web", "engines": {"node": ">=24"}}'),
            ("python", "pyproject.toml", '[project]\nname = "api"\n'),
            ("go", "go.mod", "module example.com/svc\n\ngo 1.24\n"),
            ("rust", "Cargo.toml", '[package]\nname = "worker"\nversion = "0.1.0"\n'),
            ("php", "composer.json", '{"name": "acme/shop"}'),
            ("ruby", "Gemfile", 'source "https://rubygems.org"\n'),
            ("dotnet", "App.csproj", "<Project><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup></Project>"),
            ("static", "index.html", "<!doctype html><h1>Hello</h1>"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for expected_rt, fname, content in samples:
                src = Path(tmp) / f"src-{expected_rt}"
                out = Path(tmp) / f"out-{expected_rt}"
                comp = Path(tmp) / f"comp-{expected_rt}"
                src.mkdir()
                (src / fname).write_text(content, encoding="utf-8")

                proc = subprocess.run(
                    [sys.executable, str(DETECTOR), str(src), "--output", str(out), "--as-of", "2026-12-11", "--json"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{expected_rt}: {proc.stderr}")
                plan = json.loads(proc.stdout)
                self.assertEqual(plan["runtime"], expected_rt)
                self.assertTrue(plan["rebaseSupported"])
                self.assertIsNone(plan["warning"])

                # Every auto-generated swirl-app.yaml compiles cleanly with PSS-restricted manifests!
                cproc = subprocess.run(
                    [sys.executable, str(COMPILER), str(out / "swirl-app.yaml"), "--output", str(comp)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(cproc.returncode, 0, f"compile {expected_rt}: {cproc.stderr}")

    def test_refuses_past_eol_runtime_and_warns_within_90_days(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Node 18 EOL 2025-04-30 -> refused on 2026-12-11
            old_node = Path(tmp) / "old-node"
            old_node.mkdir()
            (old_node / "package.json").write_text('{"name":"legacy"}', encoding="utf-8")
            (old_node / ".nvmrc").write_text("18\n", encoding="utf-8")
            p_old = subprocess.run(
                [sys.executable, str(DETECTOR), str(old_node), "--output", str(Path(tmp) / "o1"),
                 "--as-of", "2026-12-11"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_old.returncode, 1)
            self.assertIn("end of life", p_old.stderr)

            # Node 22 EOL 2027-04-30 -> within 90 days on 2027-03-01 -> succeeds with warning!
            warn_node = Path(tmp) / "warn-node"
            warn_node.mkdir()
            (warn_node / "package.json").write_text('{"name":"soon"}', encoding="utf-8")
            (warn_node / ".nvmrc").write_text("22\n", encoding="utf-8")
            p_warn = subprocess.run(
                [sys.executable, str(DETECTOR), str(warn_node), "--output", str(Path(tmp) / "o2"),
                 "--as-of", "2027-03-01", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_warn.returncode, 0, p_warn.stderr)
            plan = json.loads(p_warn.stdout)
            self.assertIsNotNone(plan["warning"])
            self.assertIn("2027-04-30", plan["warning"])

    def test_gradle_pyproject_version_detection_clean_errors_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Gradle Kotlin DSL Java 21
            gsrc = Path(tmp) / "gradle-svc"
            gsrc.mkdir()
            (gsrc / "build.gradle.kts").write_text("java { toolchain { languageVersion.set(JavaLanguageVersion.of(21)) } }\n", encoding="utf-8")
            pg = subprocess.run(
                [sys.executable, str(DETECTOR), str(gsrc), "--output", str(Path(tmp) / "gout"), "--as-of", "2026-12-11", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(pg.returncode, 0, pg.stderr)
            self.assertEqual(json.loads(pg.stdout)["version"], "21")

            # pyproject.toml requires-python
            psrc = Path(tmp) / "py-svc"
            psrc.mkdir()
            (psrc / "pyproject.toml").write_text('[project]\nname = "py"\nrequires-python = ">=3.13"\n', encoding="utf-8")
            pp = subprocess.run(
                [sys.executable, str(DETECTOR), str(psrc), "--output", str(Path(tmp) / "pout"), "--as-of", "2026-12-11", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(pp.returncode, 0, pp.stderr)
            self.assertEqual(json.loads(pp.stdout)["version"], "3.13")

            # Bad --as-of date exits cleanly with ERROR: (no traceback)
            bad_date = subprocess.run(
                [sys.executable, str(DETECTOR), str(psrc), "--output", str(Path(tmp) / "bad"), "--as-of", "2026-99-99"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(bad_date.returncode, 1)
            self.assertIn("ERROR:", bad_date.stderr)
            self.assertNotIn("Traceback", bad_date.stderr)

            # Malformed package.json exits cleanly with ERROR:
            bad_pkg = Path(tmp) / "bad-node"
            bad_pkg.mkdir()
            (bad_pkg / "package.json").write_text("{not-json", encoding="utf-8")
            bp = subprocess.run(
                [sys.executable, str(DETECTOR), str(bad_pkg), "--output", str(Path(tmp) / "bpout")],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(bp.returncode, 1)
            self.assertIn("ERROR:", bp.stderr)
            self.assertNotIn("Traceback", bp.stderr)

            # Refuses symlinked output file
            sym_out = Path(tmp) / "sym-out"
            sym_out.mkdir()
            outside = Path(tmp) / "outside.yaml"
            outside.write_text("keep", encoding="utf-8")
            (sym_out / "swirl-app.yaml").symlink_to(outside)
            psym = subprocess.run(
                [sys.executable, str(DETECTOR), str(psrc), "--output", str(sym_out), "--as-of", "2026-12-11"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(psym.returncode, 1)
            self.assertIn("symlink", psym.stderr.lower())
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")

            # Refuses symlinked output directory
            real_dir = Path(tmp) / "real-out"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link-out"
            link_dir.symlink_to(real_dir)
            pdir = subprocess.run(
                [sys.executable, str(DETECTOR), str(psrc), "--output", str(link_dir), "--as-of", "2026-12-11"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(pdir.returncode, 1)
            self.assertIn("symlink", pdir.stderr.lower())


if __name__ == "__main__":
    unittest.main()
