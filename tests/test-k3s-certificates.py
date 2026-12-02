#!/usr/bin/env python3
"""The K3s certificate check (k8s/files/k3s-certificates.mjs), run with node on
certificates made by openssl: each .crt file's leaf end date becomes one metric
with its scope and CA flag; keys and other files are never read; an unreadable
certificate is counted, not hidden; an agent without server/tls is not an error;
and the file is written atomically, readable by node-exporter."""
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "k8s/files/k3s-certificates.mjs"


def certificate(directory, name, days, ca=False, chain_with=None):
    key = directory / (name + ".key")
    subject = "/CN=" + name
    command = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
               "-keyout", str(key), "-out", str(directory / name), "-days", str(days), "-subj", subject]
    if ca:
        command += ["-addext", "basicConstraints=critical,CA:TRUE"]
    else:
        command += ["-addext", "basicConstraints=critical,CA:FALSE"]
    subprocess.run(command, check=True, capture_output=True)
    if chain_with:  # A leaf followed by its CA, as K3s writes them.
        (directory / name).write_text((directory / name).read_text() + (directory / chain_with).read_text())
    ends = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-in", str(directory / name)],
                          capture_output=True, text=True, check=True).stdout.split("=", 1)[1].strip()
    return int(datetime.strptime(ends, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).timestamp())


@unittest.skipUnless(shutil.which("node") and shutil.which("openssl"), "node and openssl are needed")
class Check(unittest.TestCase):
    def run_check(self, base, textfile):
        # As the pod runs it: through the symlink a ConfigMap volume mounts.
        mount = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (mount / "..data").mkdir()
        (mount / "..data/check.mjs").write_text(SCRIPT.read_text())
        (mount / "check.mjs").symlink_to("..data/check.mjs")
        result = subprocess.run(["node", str(mount / "check.mjs")], env=dict(os.environ, K3S_DATA_DIR=str(base), TEXTFILE_DIR=str(textfile),
                                CHECK_ONCE="true"), capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = textfile / "swirl_cloud_k3s_certificates.prom"
        self.assertEqual(oct(output.stat().st_mode & 0o777), "0o644")
        self.assertEqual([p.name for p in textfile.iterdir()], [output.name])
        return output.read_text()

    def test_end_dates_by_file(self):
        with tempfile.TemporaryDirectory() as name:
            base, textfile = Path(name) / "k3s", Path(name) / "textfile"
            tls, agent = base / "server/tls", base / "agent"
            for directory in (tls, agent, textfile):
                directory.mkdir(parents=True)
            ca_end = certificate(tls, "server-ca.crt", 3650, ca=True)
            leaf_end = certificate(tls, "serving-kube-apiserver.crt", 30, chain_with="server-ca.crt")
            kubelet_end = certificate(agent, "client-kubelet.crt", 365)
            (agent / "broken.crt").write_text("not a certificate")
            (tls / "notes.txt").write_text("ignored")
            text = self.run_check(base, textfile)
            metric = "swirl_cloud_k3s_certificate_expiry_timestamp_seconds"
            self.assertIn(f'{metric}{{scope="server",file="server-ca.crt",ca="true"}} {ca_end}\n', text)
            # The leaf's end, not its CA's, though the file holds both.
            self.assertIn(f'{metric}{{scope="server",file="serving-kube-apiserver.crt",ca="false"}} {leaf_end}\n', text)
            self.assertIn(f'{metric}{{scope="agent",file="client-kubelet.crt",ca="false"}} {kubelet_end}\n', text)
            self.assertEqual(len(re.findall(f"^{metric}{{", text, re.M)), 3)
            self.assertNotIn(".key", text)
            self.assertIn("swirl_cloud_k3s_certificate_read_errors 1\n", text)
            self.assertRegex(text, r"swirl_cloud_k3s_certificate_check_timestamp_seconds \d{10}\n")

    def test_an_agent_has_no_server_certificates(self):
        with tempfile.TemporaryDirectory() as name:
            base, textfile = Path(name) / "k3s", Path(name) / "textfile"
            (base / "agent").mkdir(parents=True)
            textfile.mkdir()
            certificate(base / "agent", "client-kube-proxy.crt", 365)
            text = self.run_check(base, textfile)
            self.assertIn("swirl_cloud_k3s_certificate_read_errors 0\n", text)
            self.assertIn('scope="agent",file="client-kube-proxy.crt"', text)


class Manifest(unittest.TestCase):
    def test_it_reads_k3s_read_only_and_runs_everywhere(self):
        documents = [d for d in yaml.safe_load_all((ROOT / "k8s/platform/k3s-certificates.yaml").read_text()) if d]
        daemonset = next(d for d in documents if d["kind"] == "DaemonSet")
        pod = daemonset["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(pod["tolerations"], [{"operator": "Exists"}])
        mounts = {m["name"]: m for m in pod["containers"][0]["volumeMounts"]}
        host = {v["name"]: v["hostPath"]["path"] for v in pod["volumes"] if "hostPath" in v}
        # Only the certificate directories: never the datastore or the cluster token.
        self.assertEqual({name: path for name, path in host.items() if path.startswith("/var/lib/rancher")},
                         {"k3s-server-tls": "/var/lib/rancher/k3s/server/tls", "k3s-agent": "/var/lib/rancher/k3s/agent"})
        self.assertTrue(mounts["k3s-server-tls"]["readOnly"] and mounts["k3s-agent"]["readOnly"])
        self.assertEqual((mounts["k3s-server-tls"]["mountPath"], mounts["k3s-agent"]["mountPath"]), ("/k3s/server/tls", "/k3s/agent"))
        config = next(d for d in documents if d["kind"] == "ConfigMap")
        self.assertEqual(config["data"]["check.mjs"].strip(), "# swirl-cloud:file k3s-certificates.mjs")
        self.assertNotIn(".key", SCRIPT.read_text())  # it opens .crt files only


if __name__ == "__main__":
    unittest.main()
