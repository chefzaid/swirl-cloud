#!/usr/bin/env python3
"""The hourly platform-reports snapshot (k8s/platform/platform-reports.yaml), run
with node against a fake Prometheus and Elasticsearch: it records the past hour
stamped with its start, replaces that hour on a rerun (IDs from the hour), adds
new mapping fields to this month's index, and counts each alert's firing
minutes, the firings that started in the hour and those that resolved within
15 minutes (flaps), telling a start from a firing carried over from the hour
before."""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

import yaml

ROOT = Path(__file__).resolve().parents[1]
CONFIG = next(d for d in yaml.safe_load_all((ROOT / "k8s/platform/platform-reports.yaml").read_text())
              if d and d["kind"] == "ConfigMap")["data"]


class Fake(BaseHTTPRequestHandler):
    """Prometheus and Elasticsearch on one port; answers from the server's fixture."""
    def log_message(self, *_):
        pass

    def reply(self, body, status=200):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == "/api/v1/query":
            expr = query["query"][0]
            self.server.instant_times.add(query["time"][0])
            result = [{"metric": m, "value": [0, str(v)]} for m, v in self.server.instant.get(expr, [])]
            return self.reply({"status": "success", "data": {"resultType": "vector", "result": result}})
        if url.path == "/api/v1/query_range":
            self.server.ranges.append({key: values[0] for key, values in query.items()})
            start, end = float(query["start"][0]), float(query["end"][0])
            result = [{"metric": metric, "values": [[t, "1"] for t in times if start <= t <= end]}
                      for metric, times in self.server.alerts]
            return self.reply({"status": "success", "data": {"resultType": "matrix", "result": result}})
        self.reply({}, 404)

    def do_PUT(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.server.writes.append(("PUT", self.path, self.rfile.read(length).decode()))
        self.reply({"acknowledged": True})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        self.server.writes.append(("POST", self.path, body))
        lines = [json.loads(line) for line in body.splitlines() if line]
        self.reply({"errors": False, "items": [{"index": {"status": 201}} for _ in lines[::2]]})


class Snapshot(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        self.server.instant, self.server.alerts, self.server.ranges, self.server.writes = {}, [], [], []
        self.server.instant_times = set()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.directory = Path(tempfile.mkdtemp())
        for name, content in CONFIG.items():
            (self.directory / name).write_text(content)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.directory)

    def snapshot(self):
        url = f"http://127.0.0.1:{self.server.server_port}"
        self.server.writes.clear()
        result = subprocess.run(["node", str(self.directory / "snapshot.mjs")], capture_output=True, text=True, timeout=60,
                                env=dict(os.environ, PROMETHEUS_URL=url, ELASTICSEARCH_URL=url, ELASTICSEARCH_USERNAME="u",
                                         ELASTICSEARCH_PASSWORD="p", REPORTS_DIR=str(self.directory),
                                         DUTIES_DIR=str(self.directory / "duties")))
        self.assertEqual(result.returncode, 0, result.stderr)
        bulk = [body for method, path, body in self.server.writes if method == "POST" and path.startswith("/_bulk?refresh=false")]
        self.assertEqual(len(bulk), 1)
        lines = [json.loads(line) for line in bulk[0].splitlines()]
        return list(zip(lines[::2], lines[1::2]))

    @unittest.skipUnless(shutil.which("node"), "node is needed")
    def test_periodic_duties_are_recorded_with_their_lateness(self):
        end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        duties = self.directory / "duties"
        duties.mkdir()
        (duties / "catalog").write_text(json.dumps([
            {"id": "access-review", "name": "Access review", "every_days": 90},
            {"id": "restore-drill", "name": "Restore drill", "every_days": 30},
            {"id": "risk-review", "name": "Risk review", "every_days": 365}]))
        stamp = lambda days: (end - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
        (duties / "completions").write_text(json.dumps({"access-review": {"done": stamp(10)},
                                                        "restore-drill": {"done": stamp(40)}}))
        records = {doc["duty"]: doc for _, doc in self.snapshot() if doc["kind"] == "duty"}
        self.assertEqual({name: (doc["status"], doc["days_overdue"]) for name, doc in records.items()},
                         {"Access review": ("done", 0), "Restore drill": ("overdue", 10), "Risk review": ("never_done", -1)})
        self.assertEqual(records["Access review"]["last_done"], stamp(10))
        self.assertNotIn("last_done", records["Risk review"])

    @unittest.skipUnless(shutil.which("node"), "node is needed")
    def test_the_latest_restore_check_is_recorded_with_its_duration(self):
        labels = {"kind": "postgres-database", "database": "shop", "instance": "cp-1"}
        self.server.instant["swirl_cloud_restore_check_last_success_timestamp_seconds"] = [(labels, 1796717630)]
        self.server.instant["swirl_cloud_restore_check_duration_seconds"] = [(labels, 8)]
        records = [doc for _, doc in self.snapshot() if doc["kind"] == "restore_check"]
        self.assertEqual([{"scope": "shop", "status": "postgres-database", "last_done": "2026-12-08T08:13:50.000Z", "value": 8}],
                         [{key: doc[key] for key in ("scope", "status", "last_done", "value")} for doc in records])

    @unittest.skipUnless(shutil.which("node"), "node is needed")
    def test_without_the_duties_configmap_nothing_is_recorded(self):
        self.assertEqual([doc for _, doc in self.snapshot() if doc["kind"] == "duty"], [])

    @unittest.skipUnless(shutil.which("node"), "node is needed")
    def test_the_hour_is_recorded_once_with_its_alert_noise(self):
        # The hour being recorded ends at the top of the current hour.
        end = int(datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0).timestamp())
        start = end - 3600
        minute = lambda n: start + 60 * n  # noqa: E731
        self.server.instant['avg by (instance, namespace) (avg_over_time(probe_success{job="availability-probes"}[1h]))'] = [
            ({"instance": "https://grafana.example.com", "namespace": "infra"}, 0.99)]
        self.server.alerts = [
            # Carried over from the hour before, until minute 10: 10 minutes, no new firing.
            ({"alertname": "Carried", "node": "n1"}, [minute(n) for n in range(-1, 10)]),
            # Three 2-minute flaps.
            ({"alertname": "Flapping", "node": "n1"}, [minute(n) for n in (5, 6, 20, 21, 40, 41)]),
            # Starts at minute 50 and still fires at the end: one firing, not a flap.
            ({"alertname": "Long", "node": "n1"}, [minute(n) for n in range(50, 61)]),
            # The same alert on two servers: counted together.
            ({"alertname": "Twice", "node": "n1"}, [minute(n) for n in range(0, 30)]),
            ({"alertname": "Twice", "node": "n2"}, [minute(n) for n in range(30, 32)]),
            # Ended just before the hour: nothing recorded.
            ({"alertname": "Earlier", "node": "n1"}, [minute(-5), minute(-4)]),
        ]
        documents = self.snapshot()
        stamp = datetime.fromtimestamp(start, timezone.utc).isoformat().replace("+00:00", ".000Z")
        index = "platform-reports-" + stamp[:7].replace("-", ".")
        for action, document in documents:
            self.assertEqual(action["index"]["_index"], index)
            self.assertEqual(document["@timestamp"], stamp)
            self.assertTrue(action["index"]["_id"].endswith("@" + stamp))
        noise = {doc["alertname"]: {k: doc[k] for k in ("firing_minutes", "firings", "short_firings")}
                 for _, doc in documents if doc["kind"] == "alert"}
        self.assertEqual(noise, {
            "Carried": {"firing_minutes": 10, "firings": 0, "short_firings": 0},
            "Flapping": {"firing_minutes": 6, "firings": 3, "short_firings": 3},
            "Long": {"firing_minutes": 10, "firings": 1, "short_firings": 0},
            "Twice": {"firing_minutes": 32, "firings": 2, "short_firings": 1},
        })
        durations = {doc["alertname"]: doc.get("firing_duration_minutes")
                     for _, doc in documents if doc["kind"] == "alert"}
        self.assertEqual(durations, {
            "Carried": None,
            "Flapping": [2, 2, 2],
            "Long": [10],
            "Twice": [30, 2],
        })
        availability = [doc for _, doc in documents if doc["kind"] == "availability"]
        self.assertEqual(availability, [{"@timestamp": stamp, "kind": "availability", "endpoint": "https://grafana.example.com",
                                         "namespace": "infra", "ratio": 0.99}])
        (window,) = self.server.ranges
        self.assertEqual((float(window["start"]), float(window["end"]), window["step"]), (start - 60, end, "60"))
        self.assertEqual(self.server.instant_times, {str(end)})
        # New fields reach this month's index, not only next month's template.
        mapping = next(json.loads(body) for method, path, body in self.server.writes if path == f"/{index}/_mapping")
        for field in ("alertname", "firings", "short_firings", "firing_minutes", "firing_duration_minutes"):
            self.assertIn(field, mapping["properties"])
        # A rerun writes the same IDs.
        self.server.ranges.clear()
        again = self.snapshot()
        self.assertEqual(sorted(a["index"]["_id"] for a, _ in documents), sorted(a["index"]["_id"] for a, _ in again))

    @unittest.skipUnless(shutil.which("node"), "node is needed")
    def test_team_cost_series_are_recorded_in_platform_report(self):
        self.server.instant["swirl_cloud_cost_team_monthly"] = [
            ({"team": "alpha", "currency": "EUR"}, 60.0),
            ({"team": "beta", "currency": "EUR"}, 40.0),
        ]
        records = {doc["team"]: doc for _, doc in self.snapshot() if doc.get("kind") == "cost" and doc.get("scope") == "team"}
        self.assertEqual(set(records), {"alpha", "beta"})
        self.assertEqual(records["alpha"]["monthly_cost"], 60.0)
        self.assertEqual(records["beta"]["monthly_cost"], 40.0)
        self.assertEqual(records["alpha"]["monthly_cost"] + records["beta"]["monthly_cost"], 100.0)


class Dashboard(unittest.TestCase):
    def test_the_report_shows_alert_noise(self):
        dashboard = json.loads((ROOT / "k8s/files/dashboards/platform-report.json").read_text())
        panel = next(p for p in dashboard["panels"] if p.get("title") == "Alert noise")
        target = panel["targets"][0]
        self.assertIn("kind:alert", target["query"])
        self.assertEqual(target["bucketAggs"][0]["field"], "alertname")
        self.assertEqual({m.get("field") for m in target["metrics"] if m["type"] == "sum"},
                         {"firings", "short_firings", "firing_minutes"})
        median = [m for m in target["metrics"] if m["type"] == "percentiles"]
        self.assertEqual(len(median), 1)
        self.assertEqual(median[0]["field"], "firing_duration_minutes")
        self.assertEqual(median[0]["settings"]["percents"], ["50"])
        renames = panel["transformations"][0]["options"]["renameByName"]
        self.assertEqual(renames.get("p50.0 firing_duration_minutes"), "Median duration (min)")
        duties = next(p for p in dashboard["panels"] if p.get("title") == "Periodic duties")["targets"][0]
        self.assertEqual((duties["query"], duties["bucketAggs"][0]["field"]), ("kind:duty", "duty"))
        self.assertEqual(duties["metrics"][0]["settings"]["metrics"], ["days_overdue"])


if __name__ == "__main__":
    unittest.main()
