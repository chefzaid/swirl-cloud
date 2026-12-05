#!/usr/bin/env python3
"""Application traces and errors (ADR 0034, TODO §53). The onboarding contract's
observability block is off by default, refuses unknown keys and the services the
platform does not have yet, and an environment's settings may override it and set
the trace sample rate. Tracing writes the standard OpenTelemetry SDK variables for
the APM gateway to the application's Vault path, or turns the SDK off. The gateway
keeps the elasticapm processor and connector Kibana's APM views need, sends no copy
to a debug exporter, and listens where its Service and the infra policy point."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/lib"))
import environment_onboarding as onboarding  # noqa: E402
from repository_onboarding import OnboardingError  # noqa: E402
spec = importlib.util.spec_from_file_location("application_data", ROOT / "scripts/configure-application-data.py")
data = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data)

DEPLOYMENT = {"inventory": "infra/deployment-environments.json", "settingsDirectory": "infra/environments",
              "defaultEnvironment": "int", "dataServices": ["postgres", "redis", "kafka"]}


class Contract(unittest.TestCase):
    def test_the_block_is_optional_and_only_known_booleans_pass(self):
        onboarding.validate_declaration({"deployment": dict(DEPLOYMENT)})
        onboarding.validate_declaration({"deployment": {**DEPLOYMENT, "observability": {"tracing": True}}})
        for block, says in (({"traces": True}, "takes"), ({"tracing": "yes"}, "true or false"),
                            ({"traceSampleRate": 0.5}, "takes"), ([], "takes")):
            with self.subTest(block=block), self.assertRaisesRegex(OnboardingError, says):
                onboarding.validate_declaration({"deployment": {**DEPLOYMENT, "observability": block}})

    def test_services_the_platform_lacks_are_refused_not_ignored(self):
        for key in ("errors", "analytics"):
            with self.subTest(key=key), self.assertRaisesRegex(OnboardingError, "not available yet"):
                onboarding.validate_observability({key: True})
            self.assertEqual(onboarding.validate_observability({key: False}), {key: False})

    def test_an_environment_may_override_it_and_set_the_sample_rate(self):
        self.assertEqual(onboarding.validate_observability({"tracing": False, "traceSampleRate": 0.25}, setting=True),
                         {"tracing": False, "traceSampleRate": 0.25})
        for rate in (0, -0.1, 1.5, True, "0.5"):
            with self.subTest(rate=rate), self.assertRaisesRegex(OnboardingError, "above 0 and at most 1"):
                onboarding.validate_observability({"traceSampleRate": rate}, setting=True)


class Arguments(unittest.TestCase):
    def test_nothing_is_written_when_nothing_mentions_it(self):
        self.assertEqual(onboarding.observability_arguments(None, None, "int"), [])

    def test_contract_defaults_and_environment_overrides(self):
        on = {"tracing": True}
        self.assertEqual(onboarding.observability_arguments(on, None, "int"), ["--tracing", "on", "--trace-sample-rate", "1"])
        self.assertEqual(onboarding.observability_arguments(on, None, "prod"), ["--tracing", "on", "--trace-sample-rate", "0.1"])
        self.assertEqual(onboarding.observability_arguments(on, {"traceSampleRate": 0.25}, "prod"),
                         ["--tracing", "on", "--trace-sample-rate", "0.25"])
        self.assertEqual(onboarding.observability_arguments(on, {"tracing": False}, "uat")[:2], ["--tracing", "off"])
        self.assertEqual(onboarding.observability_arguments(None, {"tracing": True}, "uat")[:2], ["--tracing", "on"])
        self.assertEqual(onboarding.observability_arguments({}, None, "int")[:2], ["--tracing", "off"])


class VaultSettings(unittest.TestCase):
    def test_tracing_points_the_sdk_at_the_gateway(self):
        settings = data.observability_settings(data.identity("shop", "uat"), "internal.test", True)
        self.assertEqual(settings, {
            "OTEL_SDK_DISABLED": "false",
            "OTEL_EXPORTER_OTLP_ENDPOINT": "http://apm-gateway.internal.test:4318",
            "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
            "OTEL_SERVICE_NAME": "shop",
            "OTEL_RESOURCE_ATTRIBUTES": "deployment.environment.name=uat",
            "OTEL_TRACES_SAMPLER": "parentbased_traceidratio",
            "OTEL_TRACES_SAMPLER_ARG": "1"})
        prod = data.observability_settings(data.identity("shop", "prod"), "internal.test", True)
        self.assertEqual(prod["OTEL_TRACES_SAMPLER_ARG"], "0.1")
        self.assertEqual(data.observability_settings(data.identity("shop", "prod"), "internal.test", True, 0.5)
                         ["OTEL_TRACES_SAMPLER_ARG"], "0.5")

    def test_off_keeps_the_path_and_turns_the_sdk_off(self):
        self.assertEqual(data.observability_settings(data.identity("shop", "int"), "internal.test", False),
                         {"OTEL_SDK_DISABLED": "true"})

    def test_the_path_is_written_only_when_it_changes(self):
        spec_ = data.identity("shop", "int")
        expected = data.observability_settings(spec_, "internal.test", True)
        with patch.object(data.Services, "_kv_get", return_value=(expected, 4)), \
                patch.object(data.Services, "_kv_write") as write:
            data.provision_observability(object(), spec_, "internal.test", True)
        write.assert_not_called()
        with patch.object(data.Services, "_kv_get", return_value=({"OTEL_SDK_DISABLED": "true"}, 4)), \
                patch.object(data.Services, "_kv_write") as write:
            data.provision_observability("api", spec_, "internal.test", True)
        write.assert_called_once_with("api", "apps/shop/int/observability", expected, 4)


class Gateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = [d for d in yaml.safe_load_all((ROOT / "k8s/platform/apm-gateway.yaml").read_text()) if d]
        cls.find = staticmethod(lambda kind, name: next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name))
        cls.config = yaml.safe_load(cls.find("ConfigMap", "apm-gateway")["data"]["config.yml"])

    def test_kibanas_apm_views_get_what_they_need(self):
        pipelines = self.config["service"]["pipelines"]
        self.assertIn("elasticapm", pipelines["traces"]["processors"])
        self.assertIn("elasticapm", pipelines["traces"]["exporters"])
        self.assertEqual(pipelines["metrics/aggregated-otel-metrics"]["receivers"], ["elasticapm"])
        for name, pipeline in pipelines.items():
            self.assertNotIn("debug", pipeline["exporters"], name)
            if "otlp" in pipeline["receivers"]:
                self.assertEqual(pipeline["processors"][0], "memory_limiter", name)

    def test_ports_match_the_service_and_the_infra_policy(self):
        receivers = self.config["receivers"]["otlp"]["protocols"]
        ports = {int(receivers[p]["endpoint"].rsplit(":", 1)[1]) for p in ("grpc", "http")}
        self.assertEqual(ports, {4317, 4318})
        service = self.find("Service", "apm-gateway")
        self.assertEqual({p["port"] for p in service["spec"]["ports"]}, ports)
        policy = (ROOT / "k8s/templates/infra-ingress.yaml").read_text()
        self.assertIn('(list "apm-gateway-clients" (dict "app" "apm-gateway")\n        (list (list (list $applications) (list 4317 4318))))',
                      policy)

    def test_the_gateway_writes_as_its_own_account_and_runs_read_only(self):
        exporter = self.config["exporters"]["elasticsearch/otel"]
        self.assertEqual((exporter["user"], exporter["password"]),
                         ("${env:ELASTICSEARCH_USERNAME}", "${env:ELASTICSEARCH_PASSWORD}"))
        secret = self.find("ExternalSecret", "apm-gateway-credentials")
        self.assertEqual(secret["spec"]["target"]["template"]["data"]["ELASTICSEARCH_USERNAME"], "apm_gateway")
        pod = self.find("Deployment", "apm-gateway")["spec"]["template"]
        container = pod["spec"]["containers"][0]
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(pod["metadata"]["annotations"]["checksum.swirl-cloud.io/apm-gateway"], "pending")
        bootstrap = (ROOT / "k8s/platform/elk.yaml").read_text()
        role = '"names":["traces-*.otel-*","metrics-*.otel-*","logs-*.otel-*"],"privileges":["auto_configure","create_doc"]'
        self.assertIn(role, bootstrap)
        self.assertIn("put_user apm_gateway \"$APM_GATEWAY_PASSWORD\" '[\"apm_writer\"]'", bootstrap)


if __name__ == "__main__":
    unittest.main()
