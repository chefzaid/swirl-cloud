#!/usr/bin/env python3
"""The kubernetes-nodes scrape keeps what the alerts read and drops the rest of
K3s's embedded control-plane series (about 57,000). Applies the job's
metric_relabel_configs to sample series the way Prometheus does: source label
values joined with ";", a fully anchored regex, replace by default."""
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
CONFIG = yaml.safe_load((ROOT / "k8s/files/prometheus/prometheus.yml").read_text())
JOB = next(job for job in CONFIG["scrape_configs"] if job["job_name"] == "kubernetes-nodes")
RULES = (ROOT / "k8s/files/prometheus/rules.yaml").read_text()


def relabel(labels, configs=JOB["metric_relabel_configs"]):
    """The series' labels after relabelling, or None when it is dropped."""
    labels = dict(labels)
    for config in configs:
        action = config.get("action", "replace")
        regex = re.compile("^(?:" + config.get("regex", "(.*)") + ")$")
        if action == "labeldrop":
            labels = {name: value for name, value in labels.items() if not regex.match(name)}
            continue
        value = config.get("separator", ";").join(labels.get(name, "") for name in config.get("source_labels", []))
        match = regex.match(value)
        if action == "drop":
            if match:
                return None
        elif action == "keep":
            if not match:
                return None
        elif action == "replace":
            if match:
                result = match.expand(config.get("replacement", "$1").replace("$", "\\"))
                if result:
                    labels[config["target_label"]] = result
                else:
                    labels.pop(config["target_label"], None)
        else:
            raise AssertionError(f"unexpected action {action}")
    return labels


def series(name, **labels):
    return {"__name__": name, **labels}


class NodeMetricsFilter(unittest.TestCase):
    def test_what_the_alerts_read_is_kept_without_the_marker(self):
        for kept in (series("apiserver_request_total", code="500", verb="GET", resource="pods"),
                     series("apiserver_request_total", code="503", verb="LIST", resource="secrets"),
                     series("apiserver_request_sli_duration_seconds_bucket", verb="GET", le="1.0"),
                     series("apiserver_request_sli_duration_seconds_bucket", verb="GET", le="1"),
                     series("apiserver_request_sli_duration_seconds_bucket", verb="GET", le="+Inf"),
                     series("etcd_mvcc_db_total_size_in_bytes", node="n1"),
                     series("etcd_server_quota_backend_bytes", node="n1"),
                     series("etcd_server_leader_changes_seen_total", node="n1"),
                     series("etcd_disk_wal_fsync_duration_seconds_bucket", node="n1", le="0.5"),
                     series("etcd_disk_wal_fsync_duration_seconds_bucket", node="n1", le="+Inf")):
            with self.subTest(kept):
                self.assertEqual(relabel(kept), kept)

    def test_the_control_plane_series_are_dropped(self):
        for dropped in (series("apiserver_request_total", code="200", verb="GET"),
                        series("apiserver_request_total", code="429"),
                        series("apiserver_request_sli_duration_seconds_bucket", le="0.4"),
                        series("apiserver_request_sli_duration_seconds_bucket", le="10.0"),
                        series("apiserver_request_sli_duration_seconds_bucket", le="1.25"),
                        series("apiserver_request_sli_duration_seconds_count"),
                        series("apiserver_request_duration_seconds_bucket", le="1.0"),
                        series("etcd_request_duration_seconds_bucket", le="1.0"),
                        series("etcd_disk_wal_fsync_duration_seconds_bucket", le="0.008"),
                        series("etcd_disk_wal_fsync_duration_seconds_count"),
                        series("kine_sql_total"), series("workqueue_depth", queue="x"),
                        series("rest_client_requests_total", code="500"), series("scheduler_pending_pods")):
            with self.subTest(dropped):
                self.assertIsNone(relabel(dropped))

    def test_the_kubelets_own_series_stay(self):
        for kept in (series("kubelet_running_pods"), series("kubernetes_build_info"),
                     series("process_resident_memory_bytes"), series("go_goroutines")):
            self.assertEqual(relabel(kept), kept)

    def test_every_series_an_alert_reads_from_this_job_survives(self):
        """Each apiserver_* or etcd_* metric the rules name must be one the filter keeps."""
        prefixes = ("apiserver", "apiextensions", "aggregator", "authentication", "authorization", "etcd", "kine",
                    "scheduler", "workqueue", "rest_client", "watch_cache")
        named = set(re.findall(r"\b((?:%s)_[a-z_]+)" % "|".join(prefixes), RULES))
        self.assertEqual(
            named,
            {
                "apiserver_request_total",
                "apiserver_request_sli_duration_seconds_bucket",
                "etcd_mvcc_db_total_size_in_bytes",
                "etcd_server_quota_backend_bytes",
                "etcd_server_leader_changes_seen_total",
                "etcd_disk_wal_fsync_duration_seconds_bucket",
            },
            "a rule reads a series this job drops: keep it in metric_relabel_configs",
        )


if __name__ == "__main__":
    unittest.main()
