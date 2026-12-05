# Application Traces and Errors

Applications send their traces, errors and metrics as OpenTelemetry (OTLP) to the
platform's APM gateway, and Kibana's APM views show them: services, the path of
one request across them, its time per step, and exceptions grouped per service
beside the logs of the same request ([ADR 0034](../adr/0034-application-analytics-and-monitoring.md)).

## Turn it on

Version-2 applications declare `"observability": {"tracing": true}` in the
onboarding contract's `deployment` (an environment's `settings.json` may override
it and set `"traceSampleRate"`). Onboarding writes the variables below to Vault
`apps/<app>/<env>/observability`; the application reads them into its
environment with an ExternalSecret, like its data credentials. With tracing off
the path holds only `OTEL_SDK_DISABLED=true`, so the same manifests work either
way ([application contract](application-onboarding.md)).

## Send telemetry

Use Elastic's OpenTelemetry SDKs or the standard ones (Java and Node first), set
through the usual variables:

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://apm-gateway.infra.svc.cluster.local:4318   # gRPC: :4317
OTEL_SERVICE_NAME=shop-orders
OTEL_RESOURCE_ATTRIBUTES=deployment.environment.name=int,service.version=1.4.2
OTEL_TRACES_SAMPLER=parentbased_traceidratio
OTEL_TRACES_SAMPLER_ARG=1.0          # every request in int and uat; 0.1 in prod to start
```

- Environment namespaces the platform creates (`apps-int`, `apps-uat`) may reach
  the gateway on 4317 and 4318. In the shared `apps` namespace an application's
  own NetworkPolicy must allow egress to `infra` pods labelled
  `app: apm-gateway` on those ports.
- Sampling is decided in the application (the gateway keeps what it receives).
- Never record request or response bodies, cookies or credentials; record
  headers only from an allowlist, and keep personal data out of span attributes.
  The gateway accepts what any application namespace sends, so a service name is
  not proof of the sender.

## What the platform keeps

- Traces, errors and metrics go to Elasticsearch's OpenTelemetry data streams
  (`traces-*.otel-*`, `logs-*.otel-*`, `metrics-*.otel-*`) for 7 days, 14 in the
  `large` sizing profile, like container logs.
- In Kibana, platform administrators and `platform-readers` see every
  application's telemetry. Per-team views come with projects (TODO §34).
- The free licence has no service maps, correlations or tail-based sampling, and
  Kibana cannot email or call a webhook about a new error
  ([what Basic includes](../adr/0034-application-analytics-and-monitoring.md#consequences)).

## Operate the gateway

`infra/apm-gateway` ([apm-gateway.yaml](../../k8s/platform/apm-gateway.yaml)) is
Elastic's OpenTelemetry Collector with its `elasticapm` processor and connector,
which Kibana's APM views need. It writes as `apm_gateway`, an account that may
only add documents to those data streams; its password is generated in the
cluster and the Elasticsearch bootstrap creates the account, the retention policy
`swirl-cloud-apm` and the data streams' `@custom` templates. Prometheus scrapes
its own metrics (received and refused spans, export failures) on port 8888. When
memory reaches 80 % of its limit it refuses data, and senders retry.
