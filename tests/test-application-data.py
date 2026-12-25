#!/usr/bin/env python3
"""Offline guards for shared data isolation; optional disposable DB/cache probes."""
import base64
from contextlib import nullcontext, redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("application_data", ROOT / "scripts/configure-application-data.py")
data = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data)
ha_spec = importlib.util.spec_from_file_location("ha_profile", ROOT / "scripts/resolve-ha-profile.py")
ha_profile = importlib.util.module_from_spec(ha_spec)
ha_spec.loader.exec_module(ha_profile)


class DataContract(unittest.TestCase):
    def test_auth_preparation_uses_inventory_endpoints_without_writing_credentials_to_values(self):
        inventory = {"platform": {"domain": "example.test", "internalDomain": "services.test", "services": {
            "kafka": {"securityProtocol": "SASL_PLAINTEXT", "brokers": [{"id": 0, "host": "100.100.0.15", "port": 30940}]}}}, "environments": {"int": {}}}
        installed = {"data": {"PLATFORM_DOMAIN": "example.test", "INTERNAL_DNS_ZONE": "services.test"}}
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "values.yaml"
            with patch.object(sys, "argv", ["configure-application-data.py", "--config", "public.yaml", "--prepare-auth", "--legacy-clients-migrated", "--output-values", str(output)]), patch.object(data, "load_inventory", return_value=inventory) as load, patch.object(data, "kubectl", side_effect=[installed, {}]), patch.object(data.Services, "_vault", return_value=nullcontext(object())), patch.object(data, "credentials", return_value={"username": "default", "password": "admin" * 10}), patch.object(data, "apply"), redirect_stdout(io.StringIO()):
                data.main()
            load.assert_called_once_with("public.yaml", allow_partial=True)
            contents = output.read_text()
            self.assertEqual(inventory["platform"]["services"]["kafka"]["brokers"], yaml.safe_load(contents)["applicationData"]["kafkaBrokers"])
            self.assertNotIn("admin" * 10, contents)

    def test_unregistered_environment_is_rejected_before_platform_access(self):
        with patch.object(sys, "argv", ["configure-application-data.py", "--config", "public.yaml", "--environment", "prod"]), patch.object(data, "load_inventory", return_value={"environments": {"int": {}}}), patch.object(data, "kubectl") as access:
            with self.assertRaisesRegex(data.ServiceError, "not registered"):
                data.main()
            access.assert_not_called()

    def test_bad_options_are_rejected_before_platform_access(self):
        """A bad timeout, field-encryption service account or an existing values
        file stops the run before Vault, PostgreSQL, Redis or Kafka change."""
        with tempfile.TemporaryDirectory() as temp:
            existing = Path(temp) / "values.yaml"
            existing.write_text("kept\n")
            for options, message in ((["--environment", "int", "--statement-timeout", "0"], "--statement-timeout must be positive"),
                                     (["--environment", "int", "--lock-timeout", "-5"], "--lock-timeout must be positive"),
                                     (["--environment", "int", "--field-encryption", "My_App"], "valid service account"),
                                     (["--environment", "int"], "Name the application with --application"),
                                     (["--remove-mail"], "Name the application with --application"),
                                     (["--prepare-auth", "--legacy-clients-migrated", "--output-values", str(existing)], "existing files are never overwritten")):
                with self.subTest(options=options), \
                        patch.object(sys, "argv", ["configure-application-data.py", "--config", "public.yaml", *options]), \
                        patch.object(data, "load_inventory", return_value={"environments": {"int": {}}}), \
                        patch.object(data, "kubectl") as access:
                    with self.assertRaisesRegex(data.ServiceError, message.replace("must be positive", "must be a positive")):
                        data.main()
                    access.assert_not_called()
            self.assertEqual("kept\n", existing.read_text())

    def test_installer_reruns_preserve_shared_auth_without_enabling_ha(self):
        supplied = yaml.safe_load((ROOT / "config/application-data-values.yaml").read_text())
        first = ha_profile.resolve({}, {}, "", supplied=supplied)
        self.assertFalse(first["highAvailabilityEnabled"])
        self.assertTrue(first["applicationData"]["enabled"])
        self.assertEqual(first, ha_profile.resolve({}, {}, "", previous=first))
        with self.assertRaisesRegex(ValueError, "downgrade"):
            ha_profile.resolve({}, {}, "", supplied={"applicationData": {"enabled": False}}, previous=first)
        with self.assertRaisesRegex(ValueError, "authenticated Redis"):
            ha_profile.resolve({}, {}, "", supplied={"redis-ha": {"auth": False}}, previous=first)

    def test_identifiers_cannot_escape_the_application_environment(self):
        for app in ("bad/path", "bad;sql", "Swirl Demo App", "x" * 32):
            with self.assertRaises(data.ServiceError):
                data.identity(app, "int")
        with self.assertRaises(data.ServiceError):
            data.identity("swirl-demo-app", "qa")
        self.assertEqual("swirl_demo_app_int", data.identity("swirl-demo-app", "int")["database"])
        self.assertEqual("swirl_demo_app_db", data.identity("swirl-demo-app", "prod", "swirl_demo_app_db")["database"])

    def test_the_platform_only_caps_the_environment_role(self):
        sql = data.guard_rails_sql(data.identity("swirl-demo-app", "int"))
        self.assertIn("ALTER ROLE swirl_demo_app_int CONNECTION LIMIT 30;", sql)
        self.assertIn("idle_in_transaction_session_timeout = '10min'", sql)
        for created in ("CREATE", "PASSWORD", "GRANT", "REVOKE"):
            self.assertNotIn(created, sql)
        with self.assertRaises(data.ServiceError):
            data.guard_rails_sql({"username": "bad;role"})

    def provision(self, owner, role, stored=True):
        """provision_database against a server where the database has owner and the role row is role."""
        login = unittest.mock.MagicMock()
        login.provide.return_value = ({"username": "swirl_demo_app_prod_provisioner", "password": "p" * 40}, [])
        executed = []
        def postgres(sql, _target, credential, database="postgres"):
            executed.append((credential["username"], database, sql))
            if sql.startswith("SELECT pg_get_userbyid"):
                return owner
            if sql.startswith("SELECT rolname"):
                return role
            return "swirl_demo_app_prod" if sql == "SELECT current_user;\n" else ""
        def kv_get(_api, path):
            return ({"username": "admin", "password": "a" * 40} if path == "infra/postgres"
                    else {"username": "swirl_demo_app_prod"} if stored else {}), 1
        credential = {"username": "swirl_demo_app_prod", "database": "swirl_demo_app_db", "password": "r" * 40}
        with patch.object(data.Services, "_kv_get", side_effect=kv_get), patch.object(data, "postgres_target", return_value="pod"), \
                patch.object(data, "postgres", side_effect=postgres), patch.object(data, "credentials", return_value=credential) as create, \
                patch.object(data, "provisioning_login", return_value=login):
            ready = data.provision_database(object(), data.identity("swirl-demo-app", "prod", "swirl_demo_app_db"))
        return ready, executed, create, login

    def test_an_existing_database_is_handed_to_the_environment_login(self):
        ready, executed, create, login = self.provision("swirl_demo_app_prod", "swirl_demo_app_prod:false")
        self.assertTrue(ready)
        create.assert_called_once_with(unittest.mock.ANY, "apps/swirl-demo-app/prod/database",
                                       {"username": "swirl_demo_app_prod", "database": "swirl_demo_app_db"})
        self.assertEqual(("swirl-demo-app", ["swirl_demo_app_prod"], "prod"), login.provide.call_args.args[2:])
        statements = "".join(sql for _, _, sql in executed)
        self.assertIn("ALTER ROLE swirl_demo_app_prod CONNECTION LIMIT 30;", statements)
        for created in ("CREATE ROLE", "CREATE DATABASE", "PASSWORD", "REVOKE", "GRANT"):
            self.assertNotIn(created, statements)
        self.assertEqual(("swirl_demo_app_prod", "swirl_demo_app_db", "SELECT current_user;\n"), executed[-1])

    def test_a_new_environment_gets_only_its_credential_and_login(self):
        ready, executed, create, login = self.provision("", "", stored=False)
        self.assertFalse(ready)
        create.assert_called_once()
        self.assertEqual(("swirl-demo-app", [], "prod"), login.provide.call_args.args[2:])
        self.assertEqual(2, len(executed), "nothing is created, capped or signed in to before the application's Job runs")

    def test_legacy_or_privileged_database_owner_is_rejected_before_credential_write(self):
        # A database another role owns, an elevated role, or one without its Vault credential.
        for owner, role, stored in (("admin", "swirl_demo_app_prod:false", {"username": "swirl_demo_app_prod"}),
                                    ("swirl_demo_app_prod", "swirl_demo_app_prod:true", {"username": "swirl_demo_app_prod"}),
                                    ("swirl_demo_app_prod", "swirl_demo_app_prod:false", {})):
            login = unittest.mock.MagicMock()
            api, spec = object(), data.identity("swirl-demo-app", "prod", "swirl_demo_app_db")
            with self.subTest(owner=owner, role=role), patch.object(data.Services, "_kv_get", return_value=(stored, 1)), \
                    patch.object(data, "postgres_target", return_value="pod"), patch.object(data, "postgres", side_effect=[owner, role]), \
                    patch.object(data, "credentials") as create, patch.object(data, "provisioning_login", return_value=login):
                with self.assertRaises(data.ServiceError):
                    data.provision_database(api, spec)
                create.assert_not_called()
                login.provide.assert_not_called()

    def test_redis_secret_keeps_other_environments_and_prevents_lost_updates(self):
        first = data.redis_secret("admin" * 10, user_line=data.redis_acl_user("swirl_demo_app_int", "x" * 40, "swirl-demo-app:int:"))
        current = {"metadata": {"resourceVersion": "7"}, "data": {key: base64.b64encode(value.encode()).decode() for key, value in first["stringData"].items()}}
        second = data.redis_secret("admin" * 10, current, data.redis_acl_user("swirl_demo_app_uat", "y" * 40, "swirl-demo-app:uat:"))
        self.assertEqual("7", second["metadata"]["resourceVersion"])
        self.assertIn("~swirl-demo-app:int:*", second["stringData"]["users.acl"])
        self.assertIn("~swirl-demo-app:uat:*", second["stringData"]["users.acl"])
        self.assertNotIn("nopass", second["stringData"]["users.acl"])
        self.assertNotIn("x" * 40, second["stringData"]["users.acl"])

    def test_legacy_auth_staging_preserves_anonymous_access_until_profile_activation(self):
        admin, legacy = "a" * 40, "l" * 40
        for authenticated in (False, True):
            applied, commands = [], []
            def run(command, payload=None):
                commands.append((command, payload))
                return "NOAUTH Authentication required." if authenticated and command[-1] == "PING" else "PONG"
            with patch.object(data, "credentials", side_effect=[{"username": "default", "password": admin},
                     {"username": "legacy_platform", "password": legacy}]), \
                    patch.object(data, "kubectl", return_value={}), patch.object(data, "apply", side_effect=applied.append), \
                    patch.object(data, "redis_pods", return_value=["redis-0"]), patch.object(data, "run", side_effect=run), \
                    patch.object(data, "redis_command", return_value="PONG") as authenticated_command:
                data.prepare_legacy_redis(object())
            payload = next(payload for command, payload in commands if command[-1] == "--pipe")
            self.assertEqual(authenticated, data.resp("AUTH", admin) in payload)
            self.assertIn("legacy_platform", payload)
            self.assertNotIn("default", payload)
            self.assertNotIn("nopass", payload)
            self.assertNotIn(admin, str([command for command, _ in commands]))
            self.assertEqual({"username": "legacy_platform", "password": legacy}, applied[1]["stringData"])
            self.assertTrue(any(call.args[2:] == ("--user", "legacy_platform", "PING") for call in authenticated_command.call_args_list))
            current = {"data": {key: base64.b64encode(value.encode()).decode() for key, value in applied[0]["stringData"].items()}}
            activated = data.redis_secret(admin, current, data.redis_acl_user("swirl_demo_app_int", "i" * 40, "swirl-demo-app:int:"))
            self.assertIn("user legacy_platform on #", activated["stringData"]["users.acl"])
            self.assertIn("~swirl-demo-app:int:*", activated["stringData"]["users.acl"])
            self.assertNotIn("nopass", activated["stringData"]["users.acl"])

    def test_legacy_acl_exception_does_not_accept_arbitrary_administrators(self):
        for line in ("user another_admin on #" + "a" * 64 + " ~* &* +@all",
                     "user legacy_platform on nopass ~* &* +@all"):
            current = {"data": {"users.acl": base64.b64encode(line.encode()).decode()}}
            with self.assertRaisesRegex(data.ServiceError, "malformed"):
                data.redis_secret("a" * 40, current)

    def test_redis_users_see_other_key_names_only_under_the_documented_rule(self):
        # Owner's decision (2026-11-29): environments share one Redis, and KEYS/SCAN
        # may list other environments' key names, which must hold no secrets or
        # personal data. Values stay behind the key prefix.
        rules = data.redis_acl_user("swirl_demo_app_int", "p" * 40, "swirl_demo_app:int:").split()
        self.assertIn("~swirl_demo_app:int:*", rules)
        self.assertEqual(["~swirl_demo_app:int:*"], [r for r in rules if r.startswith("~")], "one key prefix only")
        self.assertIn("-@all", rules)
        self.assertLessEqual({"+keys", "+scan"}, set(rules))
        for command in ("+@all", "+flushall", "+flushdb", "+config", "+acl", "+debug", "+eval", "+@admin", "+@dangerous"):
            self.assertNotIn(command, rules)
        self.assertNotIn("allkeys", rules)
        self.assertNotIn("&*", rules)
        guide = (ROOT / "docs/guides/application-onboarding.md").read_text()
        self.assertIn("key names must not hold secrets or personal data", " ".join(guide.split()))

    def test_kafka_acl_includes_dlt_and_groups_without_wildcard_cluster_access(self):
        commands = data.kafka_acls(data.identity("swirl-demo-app", "uat"))
        self.assertIn("--resource-pattern-type", commands[0])
        self.assertIn("swirl-demo-app.uat.", commands[0])
        self.assertIn("swirl-demo-app.uat.", commands[1])
        self.assertEqual("IdempotentWrite", commands[2][-1])
        self.assertNotIn("All", str(commands))
        self.assertNotIn("*", str(commands))

    def test_kafka_quotas_throttle_each_environment(self):
        for environment in ("int", "uat", "prod"):
            identity = data.identity("swirl-demo-app", environment)
            command = data.kafka_quotas(identity)
            self.assertEqual("swirl_demo_app_" + environment, command[command.index("--entity-name") + 1])
            self.assertIn("producer_byte_rate=", command[-1])
            self.assertIn("controller_mutation_rate=", command[-1])
        self.assertLess(data.KAFKA_QUOTAS["int"]["producer_byte_rate"], data.KAFKA_QUOTAS["prod"]["producer_byte_rate"])
        identity = data.identity("swirl-demo-app", "int")
        described = ("Quota configs for user-principal 'swirl_demo_app_int' are producer_byte_rate=4194304.0, "
                     "consumer_byte_rate=8388608.0, controller_mutation_rate=5.0")
        data.validate_kafka_quotas(described, identity)
        raised = described.replace("4194304.0", "1048576000.0")
        with self.assertRaisesRegex(data.ServiceError, "quotas"):
            data.validate_kafka_quotas(raised, identity)
        with self.assertRaisesRegex(data.ServiceError, "quotas"):
            data.validate_kafka_quotas("", identity)
        # Kafka prints 10^7 and more in Java's scientific notation, as for prod.
        described = ("Quota configs for user-principal 'swirl_demo_app_prod' are consumer_byte_rate=3.3554432E7, "
                     "controller_mutation_rate=10.0, producer_byte_rate=1.6777216E7")
        prod = data.identity("swirl-demo-app", "prod")
        data.validate_kafka_quotas(described, prod)
        raised = described.replace("1.6777216E7", "1.6777216E8")
        with self.assertRaisesRegex(data.ServiceError, "quotas"):
            data.validate_kafka_quotas(raised, prod)

    def test_existing_broad_kafka_permissions_stop_reconciliation(self):
        identity = data.identity("swirl-demo-app", "int")
        granted = "Current ACLs for resource `ResourcePattern(resourceType=TOPIC, name=*, patternType=LITERAL)`:\n    (principal=User:swirl_demo_app_int, host=*, operation=ALL, permissionType=ALLOW)\n"
        with self.assertRaisesRegex(data.ServiceError, "overbroad"):
            data.validate_kafka_acls(granted, identity)
        granted_to_all = granted.replace("User:swirl_demo_app_int", "User:*")
        with self.assertRaisesRegex(data.ServiceError, "overbroad"):
            data.validate_kafka_acls(granted_to_all, identity, wildcard=True)
        with self.assertRaisesRegex(data.ServiceError, "Unrecognized"):
            data.validate_kafka_acls("unexpected response", identity)

    def test_anonymous_cache_is_rejected_before_any_kafka_checks(self):
        inventory = {"platform": {"services": {"kafka": {"brokers": [{"id": 0, "host": "100.64.0.10", "port": 30940}]}}}}
        config = {"data": {"BM_REDIS_AUTH_ENABLED": "true", "BM_KAFKA_REMOTE_BROKERS": "100.64.0.10:30940"}}
        with patch.object(data, "kubectl", side_effect=[config, {"spec": {"replicas": 1}, "status": {"readyReplicas": 1}}]), patch.object(data, "redis_pods", return_value=["redis-0"]), patch.object(data, "run", return_value="PONG") as calls:
            with self.assertRaisesRegex(data.ServiceError, "reject anonymous"):
                data.require_ready(inventory, "admin" * 10)
            self.assertEqual(1, calls.call_count)

    def test_remote_listener_keeps_internal_addresses_and_rejects_missing_broker(self):
        script = ROOT / "k8s/files/kafka-remote-env.sh"
        env = dict(os.environ, HOSTNAME="kafka-1", BM_KAFKA_REMOTE_ENABLED="true", KAFKA_PROCESS_ROLES="broker",
                   BM_KAFKA_REMOTE_BROKERS="100.64.0.10:30940,100.64.0.11:30941,100.64.0.12:30942",
                   KAFKA_ADVERTISED_LISTENERS="PLAINTEXT://kafka-1.kafka.infra.svc.cluster.local:9092",
                   KAFKA_LISTENER_SECURITY_PROTOCOL_MAP="PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT")
        command = ["bash", "-ec", 'source "$1"; configure_remote_kafka; echo "$KAFKA_ADVERTISED_LISTENERS"; echo "$KAFKA_LISTENER_SECURITY_PROTOCOL_MAP"', "fixture", str(script)]
        result = subprocess.run(command, env=env, text=True, capture_output=True, check=True)
        self.assertIn("PLAINTEXT://kafka-1.kafka.infra.svc.cluster.local:9092,REMOTE://100.64.0.11:30941", result.stdout)
        self.assertIn("REMOTE:SASL_PLAINTEXT", result.stdout)
        env["BM_KAFKA_REMOTE_BROKERS"] = "100.64.0.10:30940"
        self.assertNotEqual(0, subprocess.run(command, env=env, capture_output=True).returncode)

    def test_opt_in_helm_profile_persists_and_ha_mounts_are_unambiguous(self):
        command = ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--set-string",
                   "publicDomain=example.com,internalDnsZone=internal.example.com,organizationName=Example,gitopsRepositoryURL=https://example.com/platform.git,cloudflareAccessTeamName=example"]
        default = list(yaml.safe_load_all(subprocess.run(command, text=True, capture_output=True, check=True).stdout))
        self.assertFalse(any(r and r["metadata"]["name"] == "application-data-access" for r in default))
        profile = ["--values", str(ROOT / "config/application-data-values.yaml")]
        enabled = list(yaml.safe_load_all(subprocess.run(command + profile, text=True, capture_output=True, check=True).stdout))
        app = next(r for r in enabled if r and r["kind"] == "Application" and r["metadata"]["name"] == "swirl-cloud")
        values = app["spec"]["source"]["helm"]["valuesObject"]
        self.assertTrue(values["applicationData"]["enabled"])
        controller_policy = next(r for r in enabled if r and r["kind"] == "NetworkPolicy" and r["metadata"]["name"] == "kafka-controller-access")
        self.assertEqual({"matchLabels": {"app": "kafka-controller"}}, controller_policy["spec"]["podSelector"])
        self.assertEqual(
            [{"from": [{"podSelector": {"matchExpressions": [{"key": "app", "operator": "In", "values": ["kafka", "kafka-controller"]}]}}],
              "ports": [{"protocol": "TCP", "port": 9093}]}],
            controller_policy["spec"]["ingress"],
        )
        self.assertTrue(values["redis-ha"]["auth"])
        self.assertEqual("/etc/redis-acl/users.acl", values["redis-ha"]["redis"]["config"]["aclfile"])
        ha = ["--set", "highAvailabilityEnabled=true", "--values", str(ROOT / "config/kafka-ha-values.yaml"),
              "--set", "kafkaHa.phase=active", "--set-string", "kafkaHa.clusterId=8ipNY9RxQtWkattTais5yQ"]
        self.assertNotEqual(0, subprocess.run(command + profile + ha, capture_output=True).returncode)
        for index in (1, 2):
            ha += ["--set", f"applicationData.kafkaBrokers[{index}].id={index}", "--set-string", f"applicationData.kafkaBrokers[{index}].host=100.64.0.{10 + index}", "--set", f"applicationData.kafkaBrokers[{index}].port={30940 + index}"]
        rendered = list(yaml.safe_load_all(subprocess.run(command + profile + ha, text=True, capture_output=True, check=True).stdout))
        redis_ingress = next(item for item in rendered if item and item["kind"] == "NetworkPolicy" and item["metadata"]["name"] == "shared-redis-ha-clients")
        self.assertIn({"namespaceSelector": {"matchLabels": {"swirl-cloud.io/application-workloads": "true"}}}, redis_ingress["spec"]["ingress"][0]["from"])
        self.assertEqual([{"protocol": "TCP", "port": 6379}], redis_ingress["spec"]["ingress"][0]["ports"])
        for item in rendered:
            if item and item["kind"] == "StatefulSet" and item["metadata"]["name"] in ("kafka", "kafka-controller"):
                pod = item["spec"]["template"]["spec"]
                paths = [mount["mountPath"] for mount in pod["containers"][0]["volumeMounts"]]
                self.assertEqual(1, paths.count("/opt/swirl-cloud"))

    def test_resolve_ha_profile_rejects_symlinks_and_malformed_yaml(self):
        with tempfile.TemporaryDirectory() as temp:
            real_values = Path(temp) / "real.yaml"
            real_values.write_text("applicationData:\n  enabled: false\n")
            linked_values = Path(temp) / "link.yaml"
            linked_values.symlink_to(real_values)
            output = Path(temp) / "profile.json"
            with patch.object(sys, "argv", ["resolve-ha-profile.py", "--output", str(output)]), \
                    patch.dict(os.environ, {"PLATFORM_HA_VALUES_FILE": str(linked_values)}, clear=False):
                with self.assertRaisesRegex(ValueError, "symlinked PLATFORM_HA_VALUES_FILE"):
                    ha_profile.main()

            real_output = Path(temp) / "real-output.json"
            linked_output = Path(temp) / "linked-output.json"
            linked_output.symlink_to(real_output)
            with patch.object(sys, "argv", ["resolve-ha-profile.py", "--output", str(linked_output)]), \
                    patch.dict(os.environ, {"PLATFORM_HA_VALUES_FILE": ""}, clear=False):
                with self.assertRaisesRegex(ValueError, "symlinked output path"):
                    ha_profile.main()

            bad_yaml = Path(temp) / "bad.yaml"
            bad_yaml.write_text("applicationData: [\n")
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/resolve-ha-profile.py"), "--output", str(output)],
                env={**os.environ, "PLATFORM_HA_VALUES_FILE": str(bad_yaml)},
                text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=30,
            )
            self.assertNotEqual(0, result.returncode)
            self.assertIn("[ERROR]", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_output_values_rejects_symlinked_parent_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            real_dir = Path(temp) / "real"
            real_dir.mkdir()
            link_dir = Path(temp) / "link"
            link_dir.symlink_to(real_dir)
            out_path = link_dir / "values.yaml"
            with patch.object(sys, "argv", ["configure-application-data.py", "--config", "public.yaml", "--prepare-auth", "--legacy-clients-migrated", "--output-values", str(out_path)]), \
                    patch.object(data, "load_inventory", return_value={"environments": {"int": {}}}), \
                    patch.object(data, "kubectl") as access:
                with self.assertRaisesRegex(data.ServiceError, "existing files are never overwritten"):
                    data.main()
                access.assert_not_called()
            with self.assertRaisesRegex(data.ServiceError, "existing files are never overwritten"):
                data.write_values_profile(out_path, {"platform": {"services": {"kafka": {"brokers": []}}}})
            self.assertFalse((real_dir / "values.yaml").exists())


def application_setup_sql(spec, password):
    """What an application's own setup Job creates (the platform no longer does)."""
    role, database = spec["username"], spec["database"]
    return (f"CREATE ROLE {role} LOGIN PASSWORD '{password}';\nCREATE DATABASE {database} OWNER {role};\n"
            f"REVOKE CONNECT ON DATABASE {database} FROM PUBLIC;\n")


@unittest.skipUnless(os.environ.get("BM_TEST_DATA_DOCKER") == "1", "set BM_TEST_DATA_DOCKER=1 for disposable PostgreSQL/Redis checks")
class LiveDataIsolation(unittest.TestCase):
    def docker(self, *args, payload=None, check=True):
        return subprocess.run(["docker", *args], input=payload, text=True, capture_output=True, check=check).stdout.strip()

    def test_postgres_and_cache_reject_other_environment_credentials_and_keys(self):
        prefix = "swirl-cloud-data-test-" + uuid.uuid4().hex[:10]
        pg, redis = prefix + "-pg", prefix + "-redis"
        with tempfile.TemporaryDirectory(prefix=prefix) as temp:
            path = Path(temp) / "users.acl"
            current = data.redis_secret("admin" * 10)
            path.write_text(current["stringData"]["users.acl"])
            path.chmod(0o644)
            try:
                self.docker("run", "-d", "--name", pg, "--hostname", "postgres.infra.svc.cluster.local", "-e", "POSTGRES_PASSWORD=" + "admin" * 10, "postgres:18-alpine")
                self.docker("run", "-d", "--name", redis, "--mount", f"type=bind,source={path},target=/users.acl,readonly", "redis:8.10.0-alpine", "redis-server", "--aclfile", "/users.acl")
                for _ in range(60):
                    if "accepting connections" in self.docker("exec", pg, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", check=False):
                        break
                    time.sleep(0.5)
                original_run = data.run
                def postgres_exec(command, payload=None):
                    return original_run(["docker", "exec", "-i", pg, *command[command.index("--") + 1:]], payload)
                for env in ("int", "uat"):
                    self.docker("exec", "-i", pg, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", payload=application_setup_sql(data.identity("swirl-demo-app", env), env * 20))
                    with patch.object(data, "run", side_effect=postgres_exec):
                        credential = {"username": "swirl_demo_app_" + env, "password": env * 20}
                        own = data.postgres("CREATE TABLE fixture (id int); INSERT INTO fixture VALUES (1); SELECT * FROM fixture;", pg, credential, "swirl_demo_app_" + env)
                        self.assertEqual("1", own)
                        with self.assertRaises(data.ServiceError):
                            data.postgres("SELECT current_user;", pg, {**credential, "password": "wrong" * 10}, "swirl_demo_app_" + env)
                    existing = {"metadata": {"resourceVersion": "1"}, "data": {key: base64.b64encode(value.encode()).decode() for key, value in current["stringData"].items()}}
                    def apply_acl(document):
                        nonlocal current
                        current = document
                    def redis_exec(command, payload=None):
                        return self.docker("exec", "-i", redis, *command[command.index("--") + 1:], payload=payload)
                    with patch.object(data, "credentials", return_value={"username": "swirl_demo_app_" + env, "password": env * 20}), patch.object(data, "kubectl", return_value=existing), patch.object(data, "apply", side_effect=apply_acl), patch.object(data, "redis_pods", return_value=[redis]), patch.object(data, "run", side_effect=redis_exec):
                        data.provision_redis(None, data.identity("swirl-demo-app", env), "admin" * 10)
                with patch.object(data, "run", side_effect=postgres_exec):
                    with self.assertRaises(data.ServiceError):
                        data.postgres("SELECT 1;", pg, {"username": "swirl_demo_app_int", "password": "int" * 20}, "swirl_demo_app_uat")
                self.assertTrue(self.docker("exec", redis, "redis-cli", "PING").startswith("NOAUTH"))
                self.assertEqual("OK", self.docker("exec", "-e", "REDISCLI_AUTH=" + "int" * 20, redis, "redis-cli", "--user", "swirl_demo_app_int", "SET", "swirl-demo-app:int:users::1", "one"))
                self.assertTrue(self.docker("exec", "-e", "REDISCLI_AUTH=" + "uat" * 20, redis, "redis-cli", "--user", "swirl_demo_app_uat", "GET", "swirl-demo-app:int:users::1").startswith("NOPERM"))
                # Shared cache ACLs isolate values, not key-name enumeration.
                self.assertIn("swirl-demo-app:int:users::1", self.docker("exec", "-e", "REDISCLI_AUTH=" + "uat" * 20, redis, "redis-cli", "--user", "swirl_demo_app_uat", "KEYS", "*"))
                self.assertTrue(self.docker("exec", "-e", "REDISCLI_AUTH=" + "int" * 20, redis, "redis-cli", "--user", "swirl_demo_app_int", "FLUSHALL").startswith("NOPERM"))
            finally:
                self.docker("rm", "-f", pg, redis, check=False)

    def test_real_kafka_scram_and_acl_reject_other_environment_topics_and_groups(self):
        prefix = "swirl-cloud-kafka-test-" + uuid.uuid4().hex[:10]
        image = "docker.io/apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f"
        controller, broker = prefix + "-controller", prefix + "-broker"
        shared = {"CLUSTER_ID": "8ipNY9RxQtWkattTais5yQ", "KAFKA_CONTROLLER_QUORUM_VOTERS": "3000@controller:9093",
                  "KAFKA_CONTROLLER_LISTENER_NAMES": "CONTROLLER", "KAFKA_AUTHORIZER_CLASS_NAME": "org.apache.kafka.metadata.authorizer.StandardAuthorizer",
                  "KAFKA_SUPER_USERS": "User:ANONYMOUS", "KAFKA_ALLOW_EVERYONE_IF_NO_ACL_FOUND": "false", "KAFKA_HEAP_OPTS": "-Xms128m -Xmx256m",
                  "LOG_DIR": "/tmp/kafka-logs"}
        def env_args(values):
            return [item for key, value in values.items() for item in ("-e", key + "=" + value)]
        try:
            self.docker("network", "create", prefix)
            controller_env = dict(shared, KAFKA_PROCESS_ROLES="controller", KAFKA_NODE_ID="3000",
                                  KAFKA_LISTENERS="CONTROLLER://0.0.0.0:9093", KAFKA_ADVERTISED_LISTENERS="CONTROLLER://controller:9093",
                                  KAFKA_LISTENER_SECURITY_PROTOCOL_MAP="CONTROLLER:PLAINTEXT", KAFKA_LOG_DIRS="/tmp/controller")
            self.docker("run", "-d", "--name", controller, "--network", prefix, "--network-alias", "controller",
                        "--mount", f"type=bind,source={ROOT / 'k8s/files'},target=/opt/swirl-cloud,readonly",
                        *env_args(controller_env), image, "bash", "/opt/swirl-cloud/kafka-remote-start.sh")
            broker_env = dict(shared, KAFKA_PROCESS_ROLES="broker", KAFKA_NODE_ID="1", KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR="1",
                              KAFKA_ADVERTISED_LISTENERS="PLAINTEXT://kafka-0:9092", KAFKA_LISTENER_SECURITY_PROTOCOL_MAP="PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT",
                              KAFKA_LOG_DIRS="/tmp/broker", BM_KAFKA_REMOTE_ENABLED="true", BM_KAFKA_REMOTE_BROKERS="kafka-0:9094")
            self.docker("run", "-d", "--name", broker, "--hostname", "kafka-0", "--network", prefix, "--network-alias", "kafka-0",
                        "--mount", f"type=bind,source={ROOT / 'k8s/files'},target=/opt/swirl-cloud,readonly", *env_args(broker_env), image, "bash", "/opt/swirl-cloud/kafka-remote-start.sh")
            for _ in range(90):
                if "Transition from STARTING to STARTED" in self.docker("logs", broker):
                    break
                time.sleep(0.5)
            else:
                self.fail("Disposable Kafka did not start with the managed remote listener")
            def execute(*args, payload=None):
                return self.docker("exec", "-i", broker, *args, payload=payload)
            for env in ("int", "uat"):
                with patch.object(data, "credentials", return_value={"username": "swirl_demo_app_" + env, "password": env * 20}), patch.object(data, "kafka", side_effect=execute):
                    data.provision_kafka(None, data.identity("swirl-demo-app", env))
                config = f'security.protocol=SASL_PLAINTEXT\nsasl.mechanism=SCRAM-SHA-512\nsasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="swirl_demo_app_{env}" password="{env * 20}";\ndefault.api.timeout.ms=5000\nrequest.timeout.ms=5000\n'
                execute("sh", "-ec", 'cat > "$1"', "config", "/tmp/" + env + ".properties", payload=config)
            execute("/opt/kafka/bin/kafka-topics.sh", "--bootstrap-server", "kafka-0:9094", "--command-config", "/tmp/int.properties", "--create", "--topic", "swirl-demo-app.int.order_topic", "--partitions", "1", "--replication-factor", "1")
            execute("/opt/kafka/bin/kafka-console-producer.sh", "--bootstrap-server", "kafka-0:9094", "--producer.config", "/tmp/int.properties", "--topic", "swirl-demo-app.int.order_topic", "--producer-property", "enable.idempotence=true", payload="environment-isolation\n")
            received = execute("/opt/kafka/bin/kafka-console-consumer.sh", "--bootstrap-server", "kafka-0:9094", "--consumer.config", "/tmp/int.properties", "--topic", "swirl-demo-app.int.order_topic", "--group", "swirl-demo-app.int.fixture", "--from-beginning", "--max-messages", "1", "--timeout-ms", "10000")
            self.assertIn("environment-isolation", received)
            for credential, group, error in (("uat", "swirl-demo-app.uat.fixture", "TopicAuthorizationException"), ("int", "swirl-demo-app.uat.fixture", "GroupAuthorizationException")):
                result = subprocess.run(["docker", "exec", broker, "/opt/kafka/bin/kafka-console-consumer.sh", "--bootstrap-server", "kafka-0:9094", "--consumer.config", "/tmp/" + credential + ".properties", "--topic", "swirl-demo-app.int.order_topic", "--group", group, "--from-beginning", "--max-messages", "1", "--timeout-ms", "5000"], text=True, capture_output=True, timeout=30)
                self.assertNotIn("environment-isolation", result.stdout)
                self.assertIn(error, result.stderr)
        finally:
            self.docker("rm", "-f", broker, controller, check=False)
            self.docker("network", "rm", prefix, check=False)


if __name__ == "__main__":
    unittest.main()
