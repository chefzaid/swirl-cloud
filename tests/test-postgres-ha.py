#!/usr/bin/env python3
"""PostgreSQL HA safety tests; --docker also runs isolated SQL migration/abort."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("postgres_ha", ROOT / "scripts/configure-postgres-ha.py")
HA = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HA)


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="swirl-cloud-postgres-ha-test-")
        self.addCleanup(self.temp.cleanup)
        self.migration = HA.Migration(argparse.Namespace(state_dir=self.temp.name, maintenance=True, desired_values=None))
        self.addCleanup(self.migration.lock.close)

    def test_insufficient_topology_has_no_writes(self):
        self.migration.get = lambda *args, **kwargs: {"items": []}
        with patch.dict(os.environ, {"HIGH_AVAILABILITY_ENABLED": "true"}), self.assertRaisesRegex(RuntimeError, "three Ready"):
            self.migration.preflight()
        self.assertEqual(self.migration.state, {})

    def test_migration_requires_prepared_target(self):
        with self.assertRaisesRegex(RuntimeError, "newly prepared"):
            self.migration.migrate()

    def test_cutover_requires_verified_data(self):
        self.migration.state = {"phase": "restoring"}
        with self.assertRaisesRegex(RuntimeError, "verified"):
            self.migration.cutover()

    def test_no_old_copy_rollback_after_cutover(self):
        for phase in ("cutover-started", "active", "aborted"):
            with self.subTest(phase=phase), self.assertRaisesRegex(RuntimeError, "before cutover"):
                self.migration.state = {"phase": phase}
                self.migration.abort()

    def test_abort_of_another_migration_changes_nothing(self):
        """The cluster checkpoint names the owning migration; a stale state
        directory must not restore its pg_hba.conf onto the source."""
        self.migration.state = {"phase": "fenced", "clusterUid": "this-migration"}
        self.migration.maintenance = lambda: None
        self.migration.get = lambda kind, name=None, *args, **kwargs: {"data": {"clusterUid": "another-migration"}}
        changes = []
        self.migration.legacy = lambda: changes.append("legacy") or "source"
        self.migration.tool = lambda *args, **kwargs: changes.append("tool")
        self.migration.sql = lambda *args, **kwargs: changes.append("sql")
        self.migration.kube = lambda *args, **kwargs: changes.append("kube")
        with self.assertRaisesRegex(RuntimeError, "different migration owns"):
            self.migration.abort()
        self.assertEqual(changes, [])
        self.assertEqual(self.migration.state["phase"], "fenced")

    def test_automatic_gitops_must_be_paused(self):
        self.migration.get = lambda *args: {"items": [{"spec": {"syncPolicy": {"automated": {}}}}]}
        with self.assertRaisesRegex(RuntimeError, "Pause automatic sync"):
            self.migration.maintenance()

    def test_bad_inventory_never_verifies(self):
        expected = {"roles": [{"rolname": "admin", "rolpassword": "original"}], "memberships": [], "data": {"appdb": "original"}}
        self.migration.write("source-inventory.json", expected)
        self.migration.inventory = lambda target: dict(expected, data={"appdb": "changed"})
        with self.assertRaisesRegex(RuntimeError, "inventory differs"):
            self.migration.verify("unused")
        self.assertNotEqual(self.migration.state.get("phase"), "verified")

    def test_bootstrap_grantor_mapping_preserves_options_and_other_grantors(self):
        sql = ('GRANT report TO admin WITH ADMIN OPTION, INHERIT TRUE GRANTED BY admin;\n'
               'GRANT report TO app WITH SET FALSE GRANTED BY "other admin";')
        restored = HA.restore_grantors(sql, "admin")
        self.assertIn("WITH ADMIN OPTION, INHERIT TRUE GRANTED BY postgres;", restored)
        self.assertIn('SET SESSION AUTHORIZATION "other admin";', restored)
        self.assertIn('WITH SET FALSE GRANTED BY "other admin";', restored)

    def test_private_state_rejects_symlink(self):
        link = Path(self.temp.name) / "linked"
        link.symlink_to(self.temp.name)
        arguments = argparse.Namespace(state_dir=str(link))
        with self.assertRaisesRegex(RuntimeError, "symlink"):
            HA.Migration(arguments)

    def test_failed_checkpoint_replacement_retains_prior_resume_state(self):
        self.migration.record(phase="fenced")
        with patch.object(HA.os, "replace", side_effect=OSError("fixture failure")), self.assertRaises(OSError):
            self.migration.record(phase="restoring")
        self.assertEqual(json.loads(self.migration.state_path.read_text())["phase"], "fenced")
        self.assertEqual(list(Path(self.temp.name).glob(".state.json.*")), [])
        self.assertEqual(self.migration.state_path.stat().st_mode & 0o777, 0o600)

    def test_concurrent_migration_commands_cannot_share_a_journal(self):
        arguments = argparse.Namespace(state_dir=self.temp.name)
        with self.assertRaisesRegex(RuntimeError, "Another PostgreSQL migration"):
            HA.Migration(arguments)


class TemplateTests(unittest.TestCase):
    def render(self, overrides):
        import yaml
        base = {
            "publicDomain": "example.com",
            "internalDnsZone": "internal.example.com",
            "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
            "cloudflareAccessTeamName": "team",
            "organizationName": "Example",
            "organizationSlug": "example",
        }
        profile = yaml.safe_load((ROOT / "config/postgres-ha-values.yaml").read_text())
        merged = {**base, **profile}
        for key, value in overrides.items():
            if key == "postgresHa":
                merged["postgresHa"] = {**merged["postgresHa"], **value}
            else:
                merged[key] = value
        with tempfile.NamedTemporaryFile("w", suffix=".json") as values_file:
            json.dump(merged, values_file)
            values_file.flush()
            result = subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", values_file.name, "--show-only", "templates/postgres-ha.yaml"],
                capture_output=True, text=True, check=False,
            )
        if result.returncode != 0:
            return result.returncode, result.stderr, []
        docs = [d for d in yaml.safe_load_all(result.stdout) if d]
        return 0, result.stderr, docs

    def test_standard_keeps_default_ha_resources_and_storage(self):
        rc, err, docs = self.render({"sizingProfile": "standard"})
        self.assertEqual(rc, 0, err)
        cluster = next(d for d in docs if d["kind"] == "Cluster")
        self.assertEqual(cluster["spec"]["storage"]["size"], "2Gi")
        self.assertEqual(cluster["spec"]["resources"]["requests"], {"cpu": "100m", "memory": "256Mi"})
        self.assertEqual(cluster["spec"]["resources"]["limits"], {"cpu": "1", "memory": "1Gi"})
        self.assertNotIn("backup", cluster["spec"])

    def test_large_scales_ha_postgres_and_never_shrinks_storage(self):
        rc, err, docs = self.render({"sizingProfile": "large"})
        self.assertEqual(rc, 0, err)
        cluster = next(d for d in docs if d["kind"] == "Cluster")
        self.assertEqual(cluster["spec"]["storage"]["size"], "20Gi")
        self.assertEqual(cluster["spec"]["resources"]["requests"], {"cpu": "500m", "memory": "2Gi"})
        self.assertEqual(cluster["spec"]["resources"]["limits"], {"cpu": "4", "memory": "8Gi"})
        params = cluster["spec"]["postgresql"]["parameters"]
        self.assertEqual(params["shared_buffers"], "2GB")
        self.assertEqual(params["effective_cache_size"], "6GB")
        self.assertEqual(params["work_mem"], "16MB")
        self.assertEqual(params["maintenance_work_mem"], "256MB")
        self.assertEqual(params["max_connections"], "200")

        rc2, err2, docs2 = self.render({"sizingProfile": "large", "postgresHa": {"storageSize": "50Gi"}})
        self.assertEqual(rc2, 0, err2)
        cluster2 = next(d for d in docs2 if d["kind"] == "Cluster")
        self.assertEqual(cluster2["spec"]["storage"]["size"], "50Gi")

    def test_barman_s3_pitr_backup_renders_and_validates_inputs(self):
        rc, err, docs = self.render({
            "postgresHa": {
                "backup": {
                    "enabled": True,
                    "destinationPath": "s3://swirl-backups/pg-ha",
                    "endpointURL": "https://s3.eu-west-par.io.cloud.ovh.net",
                    "s3CredentialsSecret": "pg-ha-s3-creds",
                    "retentionPolicy": "45d",
                }
            }
        })
        self.assertEqual(rc, 0, err)
        cluster = next(d for d in docs if d["kind"] == "Cluster")
        barman = cluster["spec"]["backup"]["barmanObjectStore"]
        self.assertEqual(cluster["spec"]["backup"]["retentionPolicy"], "45d")
        self.assertEqual(barman["destinationPath"], "s3://swirl-backups/pg-ha")
        self.assertEqual(barman["endpointURL"], "https://s3.eu-west-par.io.cloud.ovh.net")
        self.assertEqual(barman["s3Credentials"]["accessKeyId"], {"name": "pg-ha-s3-creds", "key": "ACCESS_KEY_ID"})
        self.assertEqual(barman["wal"]["compression"], "gzip")
        scheduled = next(d for d in docs if d["kind"] == "ScheduledBackup")
        self.assertEqual(scheduled["spec"]["cluster"]["name"], "postgres-ha")
        self.assertEqual(scheduled["spec"]["method"], "barmanObjectStore")

        rc_bad, err_bad, _ = self.render({
            "postgresHa": {"backup": {"enabled": True, "destinationPath": "https://not-s3", "s3CredentialsSecret": "s"}}
        })
        self.assertNotEqual(rc_bad, 0)
        self.assertIn("s3://", err_bad)

        rc_missing, err_missing, _ = self.render({
            "postgresHa": {"backup": {"enabled": True, "destinationPath": "s3://bucket/path"}}
        })
        self.assertNotEqual(rc_missing, 0)
        self.assertIn("s3CredentialsSecret", err_missing)


def docker_canary():
    import yaml
    image = yaml.safe_load((ROOT / "config/postgres-ha-values.yaml").read_text())["postgresHa"]["image"]
    docker = ["docker"] if os.geteuid() == 0 else ["sudo", "-n", "docker"]
    subprocess.run([*docker, "image", "inspect", image], check=True, stdout=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(prefix="swirl-cloud-postgres-ha-canary-") as directory:
        directory = Path(directory)
        names = ["swirl-cloud-pg-ha-source-" + str(os.getpid()), "swirl-cloud-pg-ha-target-" + str(os.getpid())]
        wrapper = directory / "kubectl"
        wrapper.write_text("#!/usr/bin/env python3\nimport subprocess,sys\na=sys.argv[1:]\n"
                           "assert a[0]=='exec'\ni=a.index('--');p=a[a.index('-n')+2]\n"
                           "raise SystemExit(subprocess.call(" + repr(docker) + "+['exec','-i',p]+a[i+1:]))\n")
        wrapper.chmod(0o700)

        def run(command, data=None, check=True):
            return subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check)

        def sql(name, query, user="postgres", database="postgres"):
            return run([*docker, "exec", "-i", name, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", database], query.encode())

        class Fixture(HA.Migration):
            def get(self, kind, name=None, namespace="infra"):
                if kind in {"pvc", "deployment"}:
                    return {"metadata": {"uid": "fixture-" + kind}}
                if kind == "service":
                    return {"spec": {"selector": {"app": "postgres"}}}
                if kind == "pods":
                    return {"items": [{"metadata": {"name": names[0], "labels": {"app": "postgres"}}}]}
                if kind == "applications.argoproj.io":
                    return {"items": []}
                if kind == "configmap":
                    return None
                raise AssertionError(kind)

            def primary(self):
                # This fixture validates SQL and fencing, not Kubernetes
                # scheduling, operator elections or three-host failover.
                return names[1]

        sleeper = None
        try:
            for name, owner in zip(names, ["admin", "postgres"]):
                run([*docker, "run", "-d", "--name", name, "--network", "none", "--user", "26:26", "--read-only",
                     "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "512m", "--cpus", "0.5",
                     "--tmpfs", "/tmp:rw,nosuid,nodev,size=32m,uid=26,gid=26",
                     "--tmpfs", "/var/run/postgresql:rw,nosuid,nodev,size=16m,uid=26,gid=26",
                     "--tmpfs", "/var/lib/postgresql/data:rw,nosuid,nodev,size=128m,uid=26,gid=26",
                     "-e", "PGDATA=/var/lib/postgresql/data", "-e", "POSTGRES_USER=" + owner, "--entrypoint", "sh", image,
                     "-ceu", 'initdb -U "$POSTGRES_USER" --locale=en_US.utf8 --auth=trust >/dev/null; '
                     'exec postgres -c shared_buffers=32MB -c max_wal_size=64MB -c min_wal_size=32MB'])
                for _ in range(80):
                    if run([*docker, "exec", name, "pg_isready", "-U", owner], check=False).returncode == 0:
                        break
                    time.sleep(0.25)
                else:
                    raise RuntimeError("Fixture did not start")
            sql(names[0], "CREATE DATABASE appdb; CREATE ROLE report LOGIN PASSWORD 'fixture-only-password'; "
                "ALTER ROLE admin PASSWORD 'fixture-admin-password'; GRANT report TO admin WITH ADMIN OPTION; "
                "ALTER ROLE report SET search_path TO public; ALTER ROLE report IN DATABASE appdb SET search_path TO public; "
                "ALTER DATABASE appdb SET timezone TO 'Europe/Paris';", "admin")
            sql(names[0], "CREATE TABLE things(id bigserial PRIMARY KEY,value text); INSERT INTO things(value) VALUES "
                "('alpha'),('beta'),('quotes'' data'),(NULL); SELECT nextval('things_id_seq'); GRANT SELECT ON things TO report;", "admin", "appdb")
            sql(names[0], "CREATE TABLE retained(value text); INSERT INTO retained VALUES('default-db-data');", "admin")
            sql(names[1], "CREATE ROLE admin LOGIN PASSWORD 'fixture-admin-password'; CREATE ROLE streaming_replica REPLICATION LOGIN; "
                "CREATE DATABASE appdb OWNER admin;")
            sleeper = subprocess.Popen([*docker, "exec", names[0], "psql", "-h", "127.0.0.1", "-U", "admin", "-d", "postgres",
                                        "-c", "SELECT pg_sleep(300)"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with patch.dict(os.environ, {"KUBECTL": str(wrapper)}):
                fixture = Fixture(argparse.Namespace(state_dir=str(directory / "state"), maintenance=True, desired_values=None))
                fixture.record(phase="prepared", clusterUid="fixture", bootstrapOwner="admin", bootstrapDatabase="appdb")
                fixture.write("staged-values.yaml", (ROOT / "config/postgres-ha-values.yaml").read_bytes())
                fixture.migrate()
                assert fixture.state["phase"] == "verified"
                assert sleeper.wait(timeout=10) != 0
                rejected = run([*docker, "exec", names[0], "psql", "-h", "127.0.0.1", "-U", "admin", "-d", "postgres", "-c", "SELECT 1"], check=False)
                assert rejected.returncode != 0 and b"pg_hba.conf rejects connection" in rejected.stderr
                fixture.abort()
                assert fixture.state["phase"] == "aborted"
                run([*docker, "exec", names[0], "psql", "-h", "127.0.0.1", "-U", "admin", "-d", "postgres", "-c", "SELECT 1"])
                assert fixture.inventory(names[0], True) == json.loads((directory / "state/source-inventory.json").read_text())
            print("PASS: isolated role/password/database/schema/data/sequence restore, existing session termination, new TCP fence, and abort recovery")
        finally:
            for name in names:
                run([*docker, "rm", "-f", "-v", name], check=False)
            if sleeper:
                sleeper.wait(timeout=10)


if __name__ == "__main__":
    use_docker = "--docker" in sys.argv
    if use_docker:
        sys.argv.remove("--docker")
    result = unittest.main(exit=False)
    if not result.result.wasSuccessful():
        raise SystemExit(1)
    if use_docker:
        docker_canary()
