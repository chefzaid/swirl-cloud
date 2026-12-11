#!/usr/bin/env python3
"""Guards for the server package scan, run with a fake trivy: a working scan
writes each finding once with its success and time; a failed scan keeps the
previous findings and their time and reports the failure; the K3s binaries are
scanned as libraries; the platform-reports snapshot tracks the findings; and
the Trivy server's database age is read from its /version answer and kept when
the server cannot be reached."""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
FINDING = 'swirl_cloud_host_vulnerability{vuln_id="CVE-2026-1",severity="High",package="openssl",installed_version="3.0.13-1",fixed_version="3.0.13-2"} 1'
BINARY = 'swirl_cloud_host_vulnerability{vuln_id="CVE-2026-3",severity="High",package="stdlib",installed_version="v1.24.1",fixed_version="1.24.4"} 1'
FAKE_TRIVY = textwrap.dedent(f"""\
    #!/bin/sh
    echo "$*" >> "$CALLS"
    [ "$TRIVY_FAIL" = true ] && exit 1
    case "$*" in
      *"--pkg-types os"*) printf '\\n%s\\n%s\\n' '{FINDING}' '{FINDING}' ;;
      *"--pkg-types library"*) printf '\\n%s\\n' '{BINARY}' ;;
    esac
    """)


# The Trivy server's /version answer (pkg/rpc/server/listen.go, v0.76.2).
VERSION = ('{"Version":"0.76.2","VulnerabilityDB":{"Version":2,"NextUpdate":"2026-11-30T12:11:37.696263532Z",'
           '"UpdatedAt":"2026-11-30T06:11:37.696263932Z","DownloadedAt":"2026-11-30T07:01:41.239158Z"}}')
FAKE_WGET = textwrap.dedent("""\
    #!/bin/sh
    echo "wget $*" >> "$CALLS"
    [ "$WGET_FAIL" = true ] && exit 1
    printf '%s\\n' "$VERSION_ANSWER"
    """)


def scan_script():
    documents = [document for document in yaml.safe_load_all((ROOT / "k8s/platform/host-package-scan.yaml").read_text()) if document]
    return next(document for document in documents if document["kind"] == "ConfigMap")["data"]["scan.sh"]


class HostPackageScan(unittest.TestCase):
    def run_scan(self, directory, fail=False, answer=VERSION, wget_fail=False):
        env = dict(os.environ, PATH=f"{directory / 'bin'}:{os.environ['PATH']}", CALLS=str(directory / "calls"),
                   TRIVY_FAIL="true" if fail else "false", HOST_ROOT=str(directory / "host"),
                   VERSION_ANSWER=answer, WGET_FAIL="true" if wget_fail else "false",
                   TEXTFILE_DIR=str(directory / "textfile"), TMPDIR=str(directory / "work"), SCAN_ONCE="true",
                   TRIVY_SERVER="http://trivy:4954", TEMPLATE="/dev/null")
        result = subprocess.run(["sh", str(directory / "scan.sh")], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return (directory / "textfile/swirl_cloud_host_vulnerabilities.prom").read_text()

    def test_scan_writes_findings_once_and_keeps_them_when_a_scan_fails(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            self.prepare(directory)

            first = self.run_scan(directory)
            self.assertEqual(first.count(FINDING), 1)
            self.assertEqual(first.count(BINARY), 1)
            self.assertIn("swirl_cloud_host_vulnerability_scan_success 1", first)
            stamp = next(line for line in first.splitlines() if line.startswith("swirl_cloud_host_vulnerability_scan_timestamp_seconds"))
            calls = [line for line in (directory / "calls").read_text().splitlines() if not line.startswith("wget ")]
            self.assertEqual(len(calls), 3)
            self.assertIn("--ignore-unfixed", calls[0])
            self.assertIn(f"{directory}/host/var/lib/longhorn", calls[0])
            self.assertTrue(calls[2].endswith("/host/var/lib/rancher/k3s/data/current/bin"))
            self.assertEqual(oct((directory / "textfile/swirl_cloud_host_vulnerabilities.prom").stat().st_mode & 0o777), "0o644")

            second = self.run_scan(directory, fail=True)
            self.assertIn("swirl_cloud_host_vulnerability_scan_success 0", second)
            self.assertIn(FINDING, second)
            self.assertIn(stamp, second)
            self.assertEqual(list((directory / "textfile").glob(".swirl*")), [])

    def prepare(self, directory):
        for sub in ("bin", "textfile", "work", "host/usr/local/bin", "host/var/lib/rancher/k3s/data/current/bin"):
            (directory / sub).mkdir(parents=True, exist_ok=True)
        for name, body in (("trivy", FAKE_TRIVY), ("wget", FAKE_WGET)):
            tool = directory / "bin" / name
            tool.write_text(body)
            tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
        (directory / "scan.sh").write_text(scan_script())

    def test_the_trivy_databases_age_is_recorded_and_kept(self):
        line = "swirl_cloud_trivy_database_updated_timestamp_seconds "
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            self.prepare(directory)
            first = self.run_scan(directory)
            # 2026-11-30T06:11:37Z, from UpdatedAt (not NextUpdate or DownloadedAt).
            self.assertIn(line + "1796019097\n", first)
            self.assertIn("wget -q -T 20 -O - http://trivy:4954/version", (directory / "calls").read_text())
            # The server cannot be reached: the last reading stays.
            self.assertIn(line + "1796019097\n", self.run_scan(directory, wget_fail=True))
            # An answer in another shape is not misread.
            for answer in ('{"Version":"0.77.0","VulnerabilityDB":{"UpdatedAt":"2026-11-30T06:11:37+02:00"}}',
                           '{"Version":"0.77.0"}', "not json", ""):
                with self.subTest(answer):
                    fresh = Path(name) / ("fresh-" + str(abs(hash(answer))))
                    self.prepare(fresh)
                    self.assertNotIn(line, self.run_scan(fresh, answer=answer))
            # Without seconds' fractions it reads the same.
            plain = Path(name) / "plain"
            self.prepare(plain)
            self.assertIn(line + "1796019097\n", self.run_scan(plain, answer=VERSION.replace(".696263932Z", "Z")))

    def test_reports_track_server_findings_as_images(self):
        reports = (ROOT / "k8s/platform/platform-reports.yaml").read_text()
        self.assertIn("or swirl_cloud:host_vulnerability_id{severity=~", reports)
        rules = (ROOT / "k8s/files/prometheus/rules.yaml").read_text()
        self.assertIn("record: swirl_cloud:host_vulnerability_id", rules)
        self.assertIn("alert: HostPackageScanFailing", rules)

    def test_manifest_never_mounts_host_root(self):
        docs = [d for d in yaml.safe_load_all((ROOT / "k8s/platform/host-package-scan.yaml").read_text()) if d]
        ds = next(d for d in docs if d["kind"] == "DaemonSet")
        pod = ds["spec"]["template"]["spec"]
        host_paths = {v["name"]: v["hostPath"]["path"] for v in pod["volumes"] if "hostPath" in v}
        self.assertNotIn("/", host_paths.values())
        self.assertEqual(
            {k: v for k, v in host_paths.items() if k != "textfile"},
            {"os-release": "/etc/os-release", "dpkg": "/var/lib/dpkg",
             "usr-local-bin": "/usr/local/bin", "k3s-bin": "/var/lib/rancher/k3s/data/current/bin"},
        )
        mounts = {m["name"]: m for m in pod["containers"][0]["volumeMounts"]}
        for name in ("os-release", "dpkg", "usr-local-bin", "k3s-bin"):
            self.assertTrue(mounts[name]["readOnly"], name)


if __name__ == "__main__":
    unittest.main()
