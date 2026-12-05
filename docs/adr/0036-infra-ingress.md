# ADR 0036: Refuse Other Namespaces in `infra` Unless a Service Lists Them

- Status: Accepted
- Date: 2026-12-05

## Context

`infra` holds every shared platform service. Until this decision only some of
them had a NetworkPolicy (Kafka, ClamAV, the mail relay, Alertmanager, the Vault
UI theme, Argo CD's chart), so any pod in any namespace could open a connection to
the rest: Prometheus (whose `/-/quit` and `/-/reload` need no sign-in), Kibana,
DBGate, Portainer, MongoDB, Kafka's controller listener. An application could
publish one of them on its own hostname by proxying it, and a CI job of any
project could do the same. Application, corporate, CI and host-agent namespaces
already refuse incoming traffic by default (ADR 0012, ADR 0025).

The cluster enforces NetworkPolicies with K3s's embedded kube-router. It always
admits traffic from the node itself (kubelet probes, the API server's webhook
calls, host scripts and the registry mirror), and a policy that selects a pod
isolates it at once to that policy's sources.

Three hours of connection tracking on the live node (2026-12-05, K3s's bundled
`conntrack`, read-only) and the manifests of the platform and every onboarded
application gave the cross-namespace clients: applications and `corp` to
PostgreSQL, Redis, Kafka and Keycloak's signing keys; CI jobs to GitLab, the
Registry and SonarQube; the platform repository's own delivery check to
Prometheus, Grafana and Elasticsearch; the host agents to Elasticsearch and
Logstash; Zammad to Elasticsearch; everyone to Traefik.

## Decision

- `default-deny-ingress` selects every pod in `infra`.
- Each service with clients outside `infra` gets one policy listing them by
  namespace label and port ([infra-ingress.yaml](../../k8s/templates/infra-ingress.yaml)).
  Each also admits all of `infra`, so applying it alone never cuts the service
  off; the namespace-wide pair (`allow-infra-internal`, `default-deny-ingress`)
  follows one sync wave later. A rollback removes that pair first, in its own
  commit, then the services' policies: each step leaves every pod at least as
  open as before (Argo CD prunes last, in no guaranteed order within one sync).
- `allow-infra-internal` lets infra's pods reach each other, except the pods
  whose own policy admits fewer infra clients or ports (it must not widen them).
  `tests/test-infra-ingress.py` keeps that list equal to those policies.
- Prometheus, Grafana and Elasticsearch admit CI only from the platform
  repository's own jobs, selected by the project labels GitLab Runner sets on job
  pods (`project.runner.gitlab.com/name` and `root-namespace`), which jobs cannot
  overwrite while the runner sets no `pod_labels_overwrite_allowed`.
- Without the application data profile, Kafka keeps the clients it had (`apps`
  and `corp`); with it, Kafka's own policies apply.

## Rationale

Listing clients per service keeps each exception reviewable next to the service
it opens, and a test checks every listed port against the workload's container
ports. Leaving infra-internal traffic open keeps this change free of outages
across dozens of platform components whose mutual dependencies have no tests yet;
narrowing them is a later step that this structure allows service by service.

## Consequences

- A new client outside `infra` (a new application data service, a remote
  gateway, an agent) gets a rule in `infra-ingress.yaml`; until then its
  connections are refused.
- Argo CD's chart policies stay as the chart writes them: its server API and the
  controllers' metrics ports admit every namespace (the API requires sign-in).
- Pods inside `infra` still reach each other freely; a compromised platform pod is
  not contained by this decision.
- Outbound traffic is unchanged; ADR 0035 covers applications' egress.
