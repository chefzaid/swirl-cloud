#!/usr/bin/env python3
"""Guards for the host rules of the security detection job, run against fake
Elasticsearch, Keycloak, Prometheus and Alertmanager: an SSH login after five
failures from the same address alerts and four do not, sudo by a user outside the
learned history alerts while the first run only learns, and a ClamAV detection
names the pod that sent the file. Only findings first stored in the hour are
printed for SOC forwarding."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
NOW = "2026-10-27T12:00:00.000Z"

MOCK = textwrap.dedent("""\
    import { readFileSync, writeFileSync } from "node:fs";
    const fixture = JSON.parse(readFileSync(process.env.FIXTURE, "utf8"));
    const state = fixture.state;
    const posted = [];
    const keycloakCalls = [];
    const updates = [];
    const reply = (status, body) => new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
    Date.now = () => Date.parse(fixture.now);
    globalThis.fetch = async (url, options = {}) => {
      const method = options.method || "GET";
      if (url.includes("/security-detection-state/_doc/")) {
        const id = url.split("/").pop();
        if (method === "PUT") { state[id] = JSON.parse(options.body); return reply(200, {}); }
        return id in state ? reply(200, { _source: state[id] }) : reply(404, {});
      }
      if (url.includes("/access-grants/_update/")) {
        updates.push({ id: decodeURIComponent(url.split("/").pop()), doc: JSON.parse(options.body).doc });
        return reply(200, {});
      }
      if (url.endsWith("/_search?ignore_unavailable=true&allow_no_indices=true")) {
        const index = url.split("/").slice(-2)[0];
        const body = JSON.parse(options.body);
        if (index === "access-grants") {
          const until = Date.parse(body.query.bool.filter[1].range.expires_at.lte);
          const hits = (fixture.grants || []).filter((grant) => grant.state === "active" && Date.parse(grant.expires_at) <= until);
          return reply(200, { hits: { hits: hits.map((grant) => ({ _id: grant.id, _source: grant })) } });
        }
        if (index === "kubernetes-logs-host-*") {
          const identifiers = body.query.bool.filter[0].terms.syslog_identifier;
          const since = body.query.bool.filter[1].range["@timestamp"].gte;
          const floor = since.startsWith("now-") ? 0 : Date.parse(since);
          const hits = fixture.journal.filter((line) => identifiers.includes(line.syslog_identifier)
            && Date.parse(line["@timestamp"]) >= floor);
          return reply(200, { hits: { hits: hits.map((line) => ({ _source: line })) } });
        }
        if (index === "malware-scans-*") {
          // Infected results since the window's start, grouped by signature and sender.
          const wanted = body.query.bool.filter[0].term["clamav.result"];
          const since = Date.parse(body.query.bool.filter[1].range["@timestamp"].gte);
          const groups = new Map();
          for (const scan of fixture.scans || []) {
            if (scan.clamav.result !== wanted || Date.parse(scan["@timestamp"]) < since) continue;
            const key = [scan.clamav.signature, scan.clamav.client_address];
            const group = groups.get(key.join("|")) || { key, doc_count: 0, category: { buckets: [{ key: scan.clamav.category }] } };
            group.doc_count += 1;
            groups.set(key.join("|"), group);
          }
          return reply(200, { hits: { hits: [] }, aggregations: { found: { buckets: [...groups.values()] } } });
        }
        if (index === "kubernetes-logs-v2-*" && body.aggs?.clients) {
          // Traefik's 4xx lines in infra since the window's start, per forwarded client.
          const filter = body.query.bool.filter;
          const [low, high] = [filter[2].range.DownstreamStatus.gte, filter[2].range.DownstreamStatus.lt];
          const since = Date.parse(filter[3].range["@timestamp"].gte);
          const groups = new Map();
          for (const line of fixture.edge || []) {
            const client = line["request_Cf-Connecting-Ip"];
            if (line.kubernetes.namespace_name !== filter[0].term["kubernetes.namespace_name"]
                || line.kubernetes.container_name !== filter[1].term["kubernetes.container_name"]
                || line.DownstreamStatus < low || line.DownstreamStatus >= high || Date.parse(line["@timestamp"]) < since || !client) continue;
            const group = groups.get(client) || { key: client, doc_count: 0, paths: new Set(), hosts: new Map(), statuses: new Map() };
            group.doc_count += 1;
            group.paths.add(line.RequestPath);
            group.hosts.set(line.RequestHost, (group.hosts.get(line.RequestHost) || 0) + 1);
            group.statuses.set(line.DownstreamStatus, (group.statuses.get(line.DownstreamStatus) || 0) + 1);
            groups.set(client, group);
          }
          const buckets = [...groups.values()].filter((group) => group.doc_count >= body.aggs.clients.terms.min_doc_count)
            .map((group) => ({ key: group.key, doc_count: group.doc_count, paths: { value: group.paths.size },
              hosts: { buckets: [...group.hosts].map(([key, doc_count]) => ({ key, doc_count })) },
              statuses: { buckets: [...group.statuses].map(([key, doc_count]) => ({ key, doc_count })) } }));
          return reply(200, { hits: { hits: [] }, aggregations: { clients: { buckets } } });
        }
        if (index === "kubernetes-logs-v2-*" && body.size) {
          // Vault, GitLab and Traefik access lines, matching term, range and prefix filters.
          const value = (line, path) => path.split(".").reduce((node, key) => node?.[key], line);
          const matchClause = (line, clause) => {
            if (clause.term) { const [k, v] = Object.entries(clause.term)[0]; return value(line, k) === v; }
            if (clause.prefix) { const [k, v] = Object.entries(clause.prefix)[0]; return String(value(line, k) || "").startsWith(v); }
            if (clause.range) {
              const [k, r] = Object.entries(clause.range)[0];
              const raw = value(line, k);
              const v = k === "@timestamp" ? Date.parse(raw) : Number(raw);
              const bound = (b) => typeof b === "number" ? b : Date.parse(b);
              if (r.gte !== undefined && v < bound(r.gte)) return false;
              if (r.lt !== undefined && v >= bound(r.lt)) return false;
              return true;
            }
            if (clause.bool) {
              const f = clause.bool.filter || [];
              const s = clause.bool.should || [];
              return f.every((c) => matchClause(line, c)) && (!s.length || s.some((c) => matchClause(line, c)));
            }
            return true;
          };
          const lines = [...(fixture.vault || []), ...(fixture.edge || [])];
          const hits = lines.filter((line) => matchClause(line, body.query));
          return reply(200, { hits: { hits: hits.map((line) => ({ _source: line })) } });
        }
        if (index === "kubernetes-audit-*") {
          const events = fixture.audit || [];
          const val = (obj, path) => path.split(".").reduce((n, k) => n?.[k], obj);
          const matchClause = (ev, clause) => {
            if (clause.term) { const [k, v] = Object.entries(clause.term)[0]; return val(ev, k) === v; }
            if (clause.terms) { const [k, vs] = Object.entries(clause.terms)[0]; return vs.includes(val(ev, k)); }
            if (clause.wildcard) { const [k, p] = Object.entries(clause.wildcard)[0]; return String(val(ev, k) || "").includes(p.replaceAll("*", "")); }
            if (clause.range) {
              const [k, r] = Object.entries(clause.range)[0];
              const raw = val(ev, k);
              const v = k === "@timestamp" ? Date.parse(raw) : Number(raw);
              const parseBound = (b) => typeof b === "number" ? b : (b.startsWith("now-") ? Date.now() - parseInt(b.slice(4), 10) * 86400000 : Date.parse(b));
              if (r.gte !== undefined && v < parseBound(r.gte)) return false;
              if (r.lt !== undefined && v >= parseBound(r.lt)) return false;
              return true;
            }
            if (clause.bool) {
              const f = clause.bool.filter || [];
              const mn = clause.bool.must_not || [];
              return f.every((c) => matchClause(ev, c)) && !mn.some((c) => matchClause(ev, c));
            }
            return true;
          };
          if (body.aggs?.first) {
            const times = events.map((e) => Date.parse(e["@timestamp"]));
            return reply(200, { hits: { hits: [], total: { value: 0 } }, aggregations: { first: { value: times.length ? Math.min(...times) : null } } });
          }
          const matched = events.filter((ev) => matchClause(ev, body.query));
          if (!body.aggs) return reply(200, { hits: { hits: [], total: { value: matched.length } }, aggregations: {} });
          const byUser = new Map();
          for (const ev of matched) {
            const u = ev.user?.username;
            const g = byUser.get(u) || { key: u, doc_count: 0, objects: new Map(), names: new Map() };
            g.doc_count += 1;
            const ok = `${ev.objectRef?.resource}|${ev.objectRef?.name}`;
            g.objects.set(ok, { key: [ev.objectRef?.resource, ev.objectRef?.name], doc_count: (g.objects.get(ok)?.doc_count || 0) + 1 });
            const ns = ev.objectRef?.namespace || "";
            g.names.set(ns, { key: ns, doc_count: (g.names.get(ns)?.doc_count || 0) + 1 });
            byUser.set(u, g);
          }
          const buckets = [...byUser.values()].map((g) => ({
            key: g.key, doc_count: g.doc_count,
            objects: { buckets: [...g.objects.values()] },
            names: { buckets: [...g.names.values()] },
          }));
          return reply(200, { hits: { hits: [], total: { value: matched.length } }, aggregations: { users: { buckets } } });
        }
        if (index === "identity-audit-*" && body.size) {
          // Term filters and must_not terms on the fixture's identity events.
          const value = (event, path) => path.split(".").reduce((node, key) => node?.[key], event);
          const terms = (clauses) => (clauses || []).filter((clause) => clause.term).map((clause) => Object.entries(clause.term)[0]);
          const hits = (fixture.identity || []).filter((event) =>
            terms(body.query.bool.filter).every(([path, wanted]) => value(event, path) === wanted)
            && !terms(body.query.bool.must_not).some(([path, wanted]) => value(event, path) === wanted));
          return reply(200, { hits: { hits: hits.map((event) => ({ _source: event })), total: { value: hits.length } } });
        }
        return reply(200, { hits: { hits: [], total: { value: 0 } }, aggregations: {} });
      }
      if (url.includes("/protocol/openid-connect/token")) return reply(200, { access_token: "token" });
      if (url.includes("/admin/realms/")) {
        const path = url.split("/admin/realms/")[1];
        if (fixture.grants) {
          keycloakCalls.push(`${method} ${decodeURIComponent(path)}${options.body ? " " + options.body : ""}`);
          const user = path.match(/users\\?username=([^&]+)/);
          if (user) return reply(200, [{ id: "u-" + user[1], username: user[1], email: user[1] + "@example.com" }]);
          const group = path.match(/groups\\?search=([^&]+)/);
          if (group) return reply(200, [{ id: "g-" + decodeURIComponent(group[1]), name: decodeURIComponent(group[1]) }]);
          if (method === "GET" && /users\\/u-[^/]+$/.test(path)) return reply(200, { id: path.split("/").pop(), email: "x@example.com", enabled: true });
          if (method !== "GET") return new Response(null, { status: 204 });
        }
        return reply(200, []);
      }
      if (url.startsWith("http://prom/api/v1/query?")) {
        const address = new URL(url).searchParams.get("query").match(/pod_ip="([^"]+)"/)[1];
        const pod = (fixture.pods || {})[address];
        return reply(200, { status: "success", data: { result: pod ? [{ metric: pod }] : [] } });
      }
      if (url.endsWith("/api/v2/alerts")) { posted.push(...JSON.parse(options.body)); return reply(200, {}); }
      if (url.endsWith("/_bulk")) {
        // A finding already stored this hour conflicts, as Elasticsearch's "create" does.
        const actions = options.body.trim().split("\\n").filter((_, line) => line % 2 === 0).map(JSON.parse);
        return reply(200, { items: actions.map(({ create }) => ({ create: { status: (fixture.stored || []).some(
          (prefix) => create._id.startsWith(prefix)) ? 409 : 201 } })) });
      }
      return reply(404, `unexpected ${method} ${url}`);
    };
    process.on("exit", () => writeFileSync(process.env.RESULT, JSON.stringify({ posted, state, keycloakCalls, updates })));
    """)


def ssh(minute, message, host="node-1"):
    return {"@timestamp": f"2026-10-27T11:{minute:02d}:00.000Z", "hostname": host, "syslog_identifier": "sshd-session",
            "message": message}


def sudo(timestamp, user, host="node-1"):
    return {"@timestamp": timestamp, "hostname": host, "syslog_identifier": "sudo",
            "message": f"    {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/true"}


@unittest.skipUnless(shutil.which("node"), "Node.js is required")
class SecurityDetectionTest(unittest.TestCase):
    def run_detection(self, journal, state=None, stored=(), identity=(), grants=None, scans=(), pods=None, extra_env=None, vault=(),
                      edge=(), audit=()):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        documents = yaml.safe_load_all((ROOT / "k8s/platform/security-detection.yaml").read_text())
        script = next(d for d in documents if d and d["kind"] == "ConfigMap")["data"]["detect.mjs"]
        (directory / "detect.mjs").write_text(script)
        (directory / "smtp.mjs").write_text((ROOT / "k8s/files/smtp.mjs").read_text())
        (directory / "mock.mjs").write_text(MOCK)
        fixture = {"now": NOW, "journal": journal, "state": state or {}, "stored": list(stored), "identity": list(identity),
                   "scans": list(scans), "pods": pods or {}, "vault": list(vault),
                   "edge": list(edge), "audit": list(audit)}
        if grants is not None:
            fixture["grants"] = grants
        (directory / "fixture.json").write_text(json.dumps(fixture))
        env = {"PATH": "/usr/bin:/bin", "FIXTURE": str(directory / "fixture.json"), "RESULT": str(directory / "result.json"),
               "ELASTICSEARCH_URL": "http://es", "ALERTMANAGER_URL": "http://am", "PROMETHEUS_URL": "http://prom", "KEYCLOAK_URL": "http://kc",
               "KEYCLOAK_REALM": "example", "RUNBOOK_BASE_URL": "https://runbooks", "ELASTICSEARCH_USERNAME": "u",
               "ELASTICSEARCH_PASSWORD": "p", "KEYCLOAK_ADMIN": "admin", "KEYCLOAK_ADMIN_PASSWORD": "x",
               "KC_BOOTSTRAP_ADMIN_USERNAME": "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD": "x", **(extra_env or {})}
        result = subprocess.run([shutil.which("node"), "--import", str(directory / "mock.mjs"), str(directory / "detect.mjs")],
                                capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.findings = [json.loads(line)["security_finding"] for line in result.stdout.splitlines() if line.startswith("{")]
        output = json.loads((directory / "result.json").read_text())
        self.output = output
        return {(alert["labels"]["alertname"], alert["labels"].get("source_address") or alert["labels"].get("user"))
                for alert in output["posted"]}, output["state"]

    def test_ssh_success_after_repeated_failures(self):
        journal = [ssh(50 + i, f"Failed password for invalid user admin from 203.0.113.9 port {40000 + i} ssh2") for i in range(5)]
        journal += [ssh(51 + i, f"Invalid user test from 198.51.100.4 port {50000 + i}") for i in range(4)]
        journal += [ssh(57, "Accepted publickey for zaid from 203.0.113.9 port 40100 ssh2: ED25519 SHA256:abc"),
                    ssh(58, "Accepted publickey for zaid from 198.51.100.4 port 50100 ssh2: ED25519 SHA256:abc"),
                    ssh(59, "Accepted publickey for zaid from 192.0.2.1 port 1 ssh2: ED25519 SHA256:abc")]
        alerts, _ = self.run_detection(journal)
        self.assertEqual({("HostSSHBruteForceThenSuccess", "203.0.113.9")},
                         {alert for alert in alerts if alert[0].startswith("HostSSH")})
        self.assertEqual([("HostSSHBruteForceThenSuccess", "203.0.113.9", "node-1")],
                         [(f["alertname"], f["source_address"], f["node"]) for f in self.findings])
        # A rerun in the same hour alerts again but prints nothing new for the SOC.
        alerts, _ = self.run_detection(journal, stored=["HostSSHBruteForceThenSuccess|"])
        self.assertIn(("HostSSHBruteForceThenSuccess", "203.0.113.9"), alerts)
        self.assertEqual([], self.findings)

    def test_sudo_by_a_user_outside_the_learned_history(self):
        history = [sudo("2026-10-22T09:00:00.000Z", "zaid"), sudo("2026-10-27T11:55:00.000Z", "zaid")]
        alerts, state = self.run_detection(history)
        self.assertFalse([alert for alert in alerts if alert[0] == "HostSudoByNewUser"])  # The first run only learns.
        self.assertEqual(["zaid"], state["sudo-users"]["users"])
        alerts, state = self.run_detection(history + [sudo("2026-10-27T11:58:00.000Z", "mallory")], state)
        self.assertEqual({("HostSudoByNewUser", "mallory")}, {alert for alert in alerts if alert[0] == "HostSudoByNewUser"})
        self.assertIn("mallory", state["sudo-users"]["pending"])

    def test_emergency_account_used_by_a_person(self):
        def login(client, user="admin", realm="master"):
            return {"@timestamp": "2026-10-27T11:55:00.000Z",
                    "keycloak": {"type": "LOGIN", "realmName": realm, "username": user, "clientId": client, "ipAddress": "192.0.2.7"}}
        # Automation through admin-cli, and other people, raise nothing.
        quiet = [login("admin-cli"), login("security-admin-console", user="zaid"), login("account-console", realm="example")]
        alerts, _ = self.run_detection([], identity=quiet)
        self.assertFalse([alert for alert in alerts if alert[0] == "EmergencyAccountUsed"])
        alerts, _ = self.run_detection([], identity=quiet + [login("security-admin-console")])
        self.assertEqual({("EmergencyAccountUsed", "admin")}, {alert for alert in alerts if alert[0] == "EmergencyAccountUsed"})

    def test_vault_root_token_used_from_outside_the_pod(self):
        def audit(address, name="root", kind="request", path="secret/data/infra/keycloak", namespace="infra"):
            return {"@timestamp": "2026-10-27T11:55:00.000Z", "kubernetes": {"namespace_name": namespace, "container_name": "vault"}, "type": kind,
                    "auth": {"display_name": name, "policies": [name]}, "request": {"remote_address": address, "path": path}}
        automation = [audit("127.0.0.1"), audit("::1"), audit("10.42.0.9", name="kubernetes-infra-external-secrets"),
                      audit("10.42.0.9", kind="response"), audit("10.42.0.17", namespace="apps")]
        alerts, _ = self.run_detection([], vault=automation)
        self.assertFalse([alert for alert in alerts if alert[1] == "vault-root-token"], "automation raises nothing")
        alerts, _ = self.run_detection([], vault=automation + [audit("10.42.0.17", path="sys/policies/acl")])
        self.assertIn(("EmergencyAccountUsed", "vault-root-token"), alerts)
        finding = next(f for f in self.findings if f.get("user") == "vault-root-token")
        self.assertIn("10.42.0.17", finding["description"])
        self.assertIn("sys/policies/acl", finding["description"])

    def test_gitlab_root_web_sign_in(self):
        def line(message, container="gitlab-audit-log", namespace="infra"):
            return {"@timestamp": "2026-10-27T11:55:00.000Z", "kubernetes": {"namespace_name": namespace, "container_name": container}, "message": message}
        quiet = [line("Successful Login: username=zaid ip=192.0.2.4 method=openid_connect admin=true"),
                 line("Successful Login: username=root ip=192.0.2.9 method=standard admin=true", container="gitlab"),
                 line("Successful Login: username=root ip=192.0.2.10 method=standard admin=true", namespace="apps")]
        alerts, _ = self.run_detection([], vault=quiet)
        self.assertFalse([alert for alert in alerts if alert[1] == "gitlab-root"])
        alerts, _ = self.run_detection([], vault=quiet + [line("Successful Login: username=root ip=203.0.113.5 method=standard admin=true")])
        self.assertIn(("EmergencyAccountUsed", "gitlab-root"), alerts)
        finding = next(f for f in self.findings if f.get("user") == "gitlab-root")
        self.assertIn("203.0.113.5", finding["description"])

    def test_local_web_admin_sign_in_through_traefik(self):
        def traefik(service, path, method="POST", status=200, namespace="infra", minute=55, cf_ip="203.0.113.42"):
            return {
                "@timestamp": f"2026-10-27T11:{minute:02d}:00.000Z",
                "kubernetes": {"namespace_name": "infra", "container_name": "traefik"},
                "KubernetesServiceNamespace": namespace,
                "KubernetesServiceName": service,
                "RequestMethod": method,
                "RequestPath": path,
                "DownstreamStatus": status,
                "request_Cf-Connecting-Ip": cf_ip,
                "ClientHost": cf_ip,
            }

        # SSO routes, failed logins, GET page probes, stale hits, and app routes raise nothing.
        quiet = [
            traefik("grafana", "/login?disableAutoLogin=true", method="GET", status=200),
            traefik("grafana", "/login/generic_oauth", method="GET", status=302),
            traefik("grafana", "/login", method="POST", status=401),
            traefik("grafana", "/login", method="POST", status=200, minute=30),
            traefik("portainer", "/api/auth/oauth/validate", method="POST", status=200),
            traefik("portainer", "/api/auth", method="POST", status=422),
            traefik("sonarqube", "/api/authentication/login", method="POST", status=401),
            traefik("argocd-server", "/api/v1/session", method="POST", status=401),
            traefik("app-backend", "/api/auth", method="POST", status=200, namespace="apps"),
        ]
        alerts, _ = self.run_detection([], edge=quiet)
        self.assertFalse([a for a in alerts if a[0] == "EmergencyAccountUsed"], alerts)

        # Successful local sign-ins to Grafana, Portainer, SonarQube, and Argo CD each alert.
        signins = quiet + [
            traefik("grafana", "/login", cf_ip="198.51.100.11"),
            traefik("portainer", "/api/auth/", cf_ip="198.51.100.12"),
            traefik("sonarqube", "/api/authentication/login?foo=1", cf_ip="198.51.100.13"),
            traefik("argocd-server", "/api/v1/session", cf_ip="198.51.100.14"),
        ]
        alerts, _ = self.run_detection([], edge=signins)
        self.assertEqual(
            {
                ("EmergencyAccountUsed", "grafana-admin"),
                ("EmergencyAccountUsed", "portainer-admin"),
                ("EmergencyAccountUsed", "sonarqube-admin"),
                ("EmergencyAccountUsed", "argocd-admin"),
            },
            {a for a in alerts if a[0] == "EmergencyAccountUsed"},
        )
        by_user = {f["user"]: f for f in self.findings if f["alertname"] == "EmergencyAccountUsed"}
        self.assertIn("198.51.100.11", by_user["grafana-admin"]["description"])
        self.assertIn("198.51.100.12", by_user["portainer-admin"]["description"])
        self.assertIn("198.51.100.13", by_user["sonarqube-admin"]["description"])
        self.assertIn("198.51.100.14", by_user["argocd-admin"]["description"])

    def test_malware_found_names_the_sending_pod(self):
        def scan(minute, result, signature=None, address="10.42.0.31", category="malware"):
            fields = {"result": result, "client_address": address}
            if signature:
                fields.update(signature=signature, category=category)
            return {"@timestamp": f"2026-10-27T11:{minute:02d}:00.000Z", "clamav": fields}
        scans = [scan(50, "clean"), scan(52, "infected", "Win.Trojan.Agent-1"), scan(53, "infected", "Win.Trojan.Agent-1"),
                 scan(54, "infected", "Heuristics.OLE2.ContainsMacros", "10.42.0.77", "heuristic"),
                 scan(30, "infected", "Win.Trojan.Older-1")]  # before the 15-minute window
        self.run_detection([], scans=scans, pods={"10.42.0.31": {"namespace": "apps", "pod": "indezy-server-1"}})
        found = {a["labels"]["signature"]: a for a in self.output["posted"] if a["labels"]["alertname"] == "MalwareDetected"}
        self.assertEqual({"Win.Trojan.Agent-1", "Heuristics.OLE2.ContainsMacros"}, set(found))
        trojan = found["Win.Trojan.Agent-1"]
        self.assertEqual(("critical", "apps/indezy-server-1", "security"),
                         (trojan["labels"]["severity"], trojan["labels"]["sender"], trojan["labels"]["owner"]))
        self.assertIn("2 file(s) sent by apps/indezy-server-1 (10.42.0.31)", trojan["annotations"]["description"])
        self.assertTrue(trojan["annotations"]["runbook_url"].endswith("#malwaredetected"))
        # A policy refusal is a warning, and an address no pod held is reported as it is.
        macros = found["Heuristics.OLE2.ContainsMacros"]["labels"]
        self.assertEqual(("warning", "10.42.0.77"), (macros["severity"], macros["sender"]))
        self.assertEqual({"MalwareDetected"}, {f["alertname"] for f in self.findings})

    def test_timed_access_ends_and_warns_a_week_before(self):
        def grant(id, user, expires, granted="2026-09-01T00:00:00+00:00", **fields):
            return {"id": id, "user": user, "state": "active", "granted_at": granted, "expires_at": expires,
                    "approved_by": "bob", **fields}
        grants = [
            grant("a1", "alice", "2026-10-27T11:00:00+00:00", granted="2026-10-27T07:00:00+00:00"),  # administration, older record
            grant("r1", "carol", "2026-10-27T00:00:00+00:00", kind="role", group="access-grafana"),
            grant("g1", "dave", "2026-10-26T00:00:00+00:00", kind="guest", sponsor="erin"),
            grant("w1", "frank", "2026-11-01T00:00:00+00:00", kind="guest", sponsor="erin"),  # ends in five days
            grant("w2", "gina", "2026-11-01T00:00:00+00:00", kind="role", group="access-gitlab", warned_at="2026-10-26T00:00:00Z"),
            grant("s1", "hal", "2026-10-28T00:00:00+00:00", granted="2026-10-27T00:00:00+00:00", kind="role", group="access-kibana"),
        ]
        alerts, _ = self.run_detection([], grants=grants)
        calls = self.output["keycloakCalls"]
        self.assertIn("DELETE example/users/u-alice/groups/g-platform-admins", calls)
        self.assertIn("DELETE example/users/u-carol/groups/g-access-grafana", calls)
        self.assertTrue(any(call.startswith("PUT example/users/u-dave ") and '"enabled":false' in call and '"email":"x@example.com"' in call
                            for call in calls))
        self.assertIn("POST example/users/u-dave/logout", calls)
        self.assertFalse([call for call in calls if "frank" in call or "gina" in call or "hal" in call])
        ended = {update["id"] for update in self.output["updates"] if update["doc"].get("state") == "expired"}
        self.assertEqual({"a1", "r1", "g1"}, ended)
        # Warned once, only for a grant longer than a week that ends within one.
        self.assertEqual({("TimedAccessEndingSoon", "frank")}, {alert for alert in alerts if alert[0] == "TimedAccessEndingSoon"})
        warning = next(a for a in self.output["posted"] if a["labels"]["alertname"] == "TimedAccessEndingSoon")
        self.assertEqual(("account", "erin", "2026-11-01"), (warning["labels"]["access"], warning["labels"]["sponsor"], warning["labels"]["ends"]))
        self.assertEqual([{"id": "w1", "doc": {"warned_at": NOW}}], [u for u in self.output["updates"] if "warned_at" in u["doc"]])

    def test_timed_access_warning_is_mailed_to_the_person_and_sponsor(self):
        import importlib.util
        import socketserver
        import threading
        spec = importlib.util.spec_from_file_location("smtp_test", ROOT / "tests/test-smtp.py")
        smtp_test = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(smtp_test)
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), smtp_test.Relay)
        server.log, server.messages = [], []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        grants = [{"id": "w1", "user": "frank", "state": "active", "granted_at": "2026-09-01T00:00:00+00:00",
                   "expires_at": "2026-11-01T00:00:00+00:00", "approved_by": "erin", "kind": "guest", "sponsor": "erin"}]
        mail = {"PLATFORM_MAIL_ENABLED": "true", "PLATFORM_MAIL_HOST": "127.0.0.1", "PLATFORM_MAIL_PORT": str(server.server_address[1]),
                "PLATFORM_MAIL_TLS": "none", "PLATFORM_MAIL_FROM": "noreply@example.com", "PLATFORM_MAIL_USERNAME": "u", "PLATFORM_MAIL_PASSWORD": "p"}
        try:
            self.run_detection([], grants=grants, extra_env=mail)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(["RCPT TO:<frank@example.com>", "RCPT TO:<erin@example.com>"], [l for l in server.log if l.startswith("RCPT")])
        self.assertEqual([{"id": "w1", "doc": {"warned_at": NOW, "warned_by_mail": 2}}],
                         [u for u in self.output["updates"] if "warned_at" in u["doc"]])


def edge(minute, client, path, status=404, host="www.example.com", container="traefik"):
    return {"@timestamp": f"2026-10-27T11:{minute:02d}:00.000Z", "kubernetes": {"namespace_name": "infra", "container_name": container},
            "DownstreamStatus": status, "RequestPath": path, "RequestHost": host, "request_Cf-Connecting-Ip": client}


@unittest.skipUnless(shutil.which("node"), "Node.js is required")
class WebProbing(SecurityDetectionTest):
    def test_one_client_on_many_missing_paths_alerts(self):
        scanner = [edge(50 + i % 9, "203.0.113.9", f"/wp-admin/{i % 40}.php", status=404 if i % 3 else 403) for i in range(120)]
        alerts, _ = self.run_detection([], edge=scanner)
        self.assertIn(("WebProbingFromOneClient", "203.0.113.9"), alerts)
        alert = next(a for a in self.output["posted"] if a["labels"]["alertname"] == "WebProbingFromOneClient")
        self.assertEqual("warning", alert["labels"]["severity"])
        self.assertIn("on 40 paths of www.example.com", alert["annotations"]["description"])

    def test_repeated_errors_on_few_paths_old_lines_and_unforwarded_clients_do_not(self):
        lines = [edge(50, "198.51.100.7", f"/api/poll/{i % 5}", status=401) for i in range(500)]  # a broken client
        lines += [edge(30, "203.0.113.10", f"/x/{i}") for i in range(200)]                        # before the window
        lines += [edge(55, "", f"/probe/{i}") for i in range(200)]                                 # no forwarded client
        lines += [edge(55, "203.0.113.11", f"/y/{i}", status=500) for i in range(200)]            # server errors
        lines += [edge(55, "203.0.113.12", f"/z/{i}", container="app") for i in range(200)]       # not Traefik
        lines += [edge(55, "203.0.113.13", f"/w/{i}") for i in range(99)]                          # under the count
        alerts, _ = self.run_detection([], edge=lines)
        self.assertFalse([a for a in alerts if a[0] == "WebProbingFromOneClient"], alerts)


class DetectionAccess(unittest.TestCase):
    def test_the_role_reads_every_index_the_job_searches(self):
        """A wildcard search skips an index the role cannot read and answers
        empty, so a rule on an unreadable index never fires and never fails."""
        import fnmatch
        import re
        script = (ROOT / "k8s/platform/security-detection.yaml").read_text()
        searched = set(re.findall(r'search\("([^"]+)"', script))
        elk = (ROOT / "k8s/platform/elk.yaml").read_text()
        body = re.search(r"--data-binary '(\{[^']*\})'\s*\\\s*\n\s*\"\$\{endpoint\}/_security/role/security_detection\"", elk)
        self.assertTrue(body, "security_detection role not found")
        readable = [name for entry in json.loads(body.group(1))["indices"] if "read" in entry["privileges"] for name in entry["names"]]
        self.assertIn("kubernetes-logs-v2-*", searched)
        self.assertEqual([], sorted(index for index in searched if not any(fnmatch.fnmatchcase(index, name) for name in readable)))

    def test_the_access_log_fields_the_rule_counts_are_mapped(self):
        agent = next(d for d in yaml.safe_load_all((ROOT / "k8s/platform/logging-agent.yaml").read_text())
                     if d and d.get("kind") == "ConfigMap" and "index-template.json" in d.get("data", {}))
        properties = json.loads(agent["data"]["index-template.json"])["mappings"]["properties"]
        self.assertEqual("integer", properties["DownstreamStatus"]["type"])
        for field in ("RequestPath", "RequestHost", "request_Cf-Connecting-Ip"):
            self.assertEqual("keyword", properties[field]["type"], field)


@unittest.skipUnless(shutil.which("node"), "Node.js is required")
class ArgocdHookAuditExceptions(SecurityDetectionTest):
    def test_argocd_redis_hook_does_not_alert_but_other_rbac_or_secret_reads_do(self):
        # Baseline event older than 7 days so secretReadByNewIdentity is active.
        baseline = {"@timestamp": "2026-10-15T12:00:00.000Z", "user": {"username": "system:apiserver"},
                    "verb": "get", "objectRef": {"resource": "configmaps", "namespace": "infra", "name": "cm"}}
        # Expected Argo CD Helm pre-upgrade hook activity in infra.
        benign = [
            baseline,
            {"@timestamp": "2026-10-27T11:55:00.000Z", "user": {"username": "system:admin"}, "verb": "create",
             "objectRef": {"resource": "roles", "namespace": "infra", "name": "argocd-redis-secret-init"},
             "responseStatus": {"code": 201}},
            {"@timestamp": "2026-10-27T11:55:01.000Z", "user": {"username": "system:admin"}, "verb": "delete",
             "objectRef": {"resource": "rolebindings", "namespace": "infra", "name": "argocd-redis-secret-init"},
             "responseStatus": {"code": 200}},
            {"@timestamp": "2026-10-27T11:55:02.000Z", "user": {"username": "system:serviceaccount:infra:argocd-redis-secret-init"},
             "verb": "get", "objectRef": {"resource": "secrets", "namespace": "infra", "name": "argocd-redis"},
             "responseStatus": {"code": 200}},
        ]
        alerts, _ = self.run_detection([], audit=benign)
        self.assertFalse(
            [a for a in alerts if a[0] in ("KubernetesRBACChangedOutsideGitOps", "KubernetesSecretReadByNewIdentity")],
            alerts,
        )

        # Any OTHER RBAC write by system:admin OR any OTHER secret read by that SA MUST STILL alert.
        suspicious = benign + [
            {"@timestamp": "2026-10-27T11:56:00.000Z", "user": {"username": "system:admin"}, "verb": "create",
             "objectRef": {"resource": "clusterrolebindings", "namespace": "", "name": "backdoor-admin"},
             "responseStatus": {"code": 201}},
            {"@timestamp": "2026-10-27T11:56:05.000Z", "user": {"username": "system:serviceaccount:infra:argocd-redis-secret-init"},
             "verb": "get", "objectRef": {"resource": "secrets", "namespace": "infra", "name": "vault-bootstrap-token"},
             "responseStatus": {"code": 200}},
        ]
        alerts2, _ = self.run_detection([], audit=suspicious)
        self.assertIn(("KubernetesRBACChangedOutsideGitOps", "system:admin"), alerts2)
        self.assertIn(("KubernetesSecretReadByNewIdentity", "system:serviceaccount:infra:argocd-redis-secret-init"), alerts2)


class DetectionRunbooks(unittest.TestCase):
    def test_every_detection_alert_has_a_runbook(self):
        import re
        names = set(re.findall(r'alertname: "([A-Za-z]+)"', (ROOT / "k8s/platform/security-detection.yaml").read_text()))
        runbooks = (ROOT / "docs/guides/alert-runbooks.md").read_text()
        self.assertTrue(names)
        self.assertEqual([], sorted(name for name in names if f"### {name}\n" not in runbooks))


if __name__ == "__main__":
    unittest.main()
