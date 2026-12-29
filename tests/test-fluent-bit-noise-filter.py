#!/usr/bin/env python3
"""Verify Fluent Bit Lua idle-noise dropping for GitLab and KubeVirt virt-operator."""

import json
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _load_lua() -> str:
    raw = (ROOT / "k8s/platform/logging-agent.yaml").read_text(encoding="utf-8")
    for doc in yaml.safe_load_all(raw.replace("__INTERNAL_DNS_ZONE__", "swirl.internal")):
        if doc and doc.get("kind") == "ConfigMap" and "enrich-kubernetes.lua" in doc.get("data", {}):
            return doc["data"]["enrich-kubernetes.lua"]
    raise AssertionError("enrich-kubernetes.lua not found")


def _lua_value(value):
    if value is None:
        return "nil"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, dict):
        items = ", ".join(f"[{json.dumps(str(k))}] = {_lua_value(v)}" for k, v in value.items())
        return "{" + items + "}"
    raise TypeError(f"Unsupported value: {type(value)!r}")


class FluentBitNoiseFilterTest(unittest.TestCase):
    def test_filter_contract_in_configmap(self):
        lua = _load_lua()
        self.assertIn("local function is_gitlab_idle_noise(record, line)", lua)
        self.assertIn("local function is_virt_operator_reconcile_noise(record)", lua)
        self.assertIn('kubernetes["container_name"] == "gitlab"', lua)
        self.assertIn('kubernetes["container_name"] == "virt-operator"', lua)
        self.assertNotIn('kubernetes["container_name"] == "gitlab-audit-log"', lua)
        self.assertIn('record["status"] == 204', lua)
        self.assertIn('record["level"] ~= "info"', lua)

    @unittest.skipUnless(shutil.which("luajit") or shutil.which("lua"), "no Lua interpreter")
    def test_drops_idle_noise_and_preserves_signal(self):
        lua = _load_lua()
        cases = [
            # Dropped GitLab idle chatter
            ("gitlab_blank", True, {"log": "", "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_banner", True, {"log": "==> /var/log/gitlab/nginx/gitlab_access.log <==", "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_nginx_204", True, {"log": '10.42.0.106 - - [29/Dec/2026:22:12:01 +0000] "POST /api/v4/jobs/request HTTP/1.1" 204 0 "" "gitlab-runner"', "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_workhorse_204", True, {"log": "{}", "route_id": "api_jobs_request", "status": 204, "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_metrics_nginx", True, {"log": '10.42.0.160 - - [29/Dec/2026:22:11:34 +0000] "GET /-/metrics HTTP/1.1" 200 3737861 "" "Prometheus"', "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_metrics_rails", True, {"log": "{}", "path": "/-/metrics", "status": 200, "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_metrics_workhorse", True, {"log": "{}", "uri": "/-/readiness", "status": 200, "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_registry_gc_idle", True, {"log": 'time="2026-12-29T22:11:30Z" level=info msg="no task available" component=registry.gc.worker.BlobWorker', "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_registry_gc_sleep", True, {"log": 'time="2026-12-29T22:11:30Z" level=info msg=sleeping component=registry.gc.Agent', "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            # Preserved GitLab signal
            ("gitlab_job_assigned_201", False, {"log": '10.42.0.106 - - [29/Dec/2026:22:12:01 +0000] "POST /api/v4/jobs/request HTTP/1.1" 201 512 "" "gitlab-runner"', "route_id": "api_jobs_request", "status": 201, "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_metrics_500", False, {"log": "{}", "uri": "/-/metrics", "status": 500, "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_registry_gc_err", False, {"log": 'time="2026-12-29T22:11:30Z" level=error msg="gc failure" component=registry.gc.worker.BlobWorker', "kubernetes": {"namespace_name": "infra", "container_name": "gitlab"}}),
            ("gitlab_audit_log_kept", False, {"log": "", "kubernetes": {"namespace_name": "infra", "container_name": "gitlab-audit-log"}}),
            ("other_ns_gitlab_kept", False, {"log": "", "kubernetes": {"namespace_name": "apps", "container_name": "gitlab"}}),
            # Dropped virt-operator 6s steady-state reconcile chatter
            ("virt_op_handling", True, {"log": "{}", "component": "virt-operator", "level": "info", "msg": "Handling KubeVirt resource", "kubernetes": {"namespace_name": "kubevirt", "container_name": "virt-operator"}}),
            ("virt_op_patched", True, {"log": "{}", "component": "virt-operator", "level": "info", "msg": "service virt-api patched", "kubernetes": {"namespace_name": "kubevirt", "container_name": "virt-operator"}}),
            ("virt_op_ca", True, {"log": "{}", "component": "virt-operator", "level": "info", "msg": "Kept old CA certificates for a duration of at least 4h48m0s, dropping them now.", "kubernetes": {"namespace_name": "kubevirt", "container_name": "virt-operator"}}),
            ("virt_op_ready", True, {"log": "{}", "component": "virt-operator", "level": "info", "msg": "All KubeVirt components ready", "kubernetes": {"namespace_name": "kubevirt", "container_name": "virt-operator"}}),
            # Preserved virt-operator signal
            ("virt_op_warn", False, {"log": "{}", "component": "virt-operator", "level": "warning", "msg": "Handling KubeVirt resource", "kubernetes": {"namespace_name": "kubevirt", "container_name": "virt-operator"}}),
            ("virt_op_config_update", False, {"log": "{}", "component": "virt-operator", "level": "info", "msg": "Updating cluster config from KubeVirt to resource version '15252665'", "kubernetes": {"namespace_name": "kubevirt", "container_name": "virt-operator"}}),
        ]

        calls = []
        for name, _, rec in cases:
            calls.append(textwrap.dedent(f"""\
                do
                  local code, _, _ = enrich_kubernetes("kube.x", 0, {_lua_value(rec)})
                  print({json.dumps(name)} .. "|" .. tostring(code))
                end"""))

        with tempfile.TemporaryDirectory() as tmpdir:
            script = Path(tmpdir) / "run.lua"
            script.write_text(lua + "\n" + "\n".join(calls) + "\n", encoding="utf-8")
            proc = subprocess.run(
                [shutil.which("luajit") or shutil.which("lua"), str(script)],
                check=True,
                capture_output=True,
                text=True,
            )

        results = dict(line.split("|", 1) for line in proc.stdout.splitlines() if "|" in line)
        for name, expect_drop, _ in cases:
            expected_code = "-1" if expect_drop else "2"
            self.assertEqual(expected_code, results.get(name), f"case {name}: got {results.get(name)}")


if __name__ == "__main__":
    unittest.main()
