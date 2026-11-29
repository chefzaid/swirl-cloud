# ADR 0035: Outbound Traffic of Applications Through an Egress Proxy

- Status: Proposed (awaiting the owner's decision, TODO Needs Input)
- Date: 2026-11-29

## Context

Application namespaces refuse incoming traffic by default, but their pods may
open a connection to any address on the internet. A compromised application can
therefore send data anywhere, and nobody can say which outside services each
application uses, which the processing records and the external-services
inventory (§36) need. Partners that admit callers by address cannot be given a
stable list either, since every server sends from its own address.

Kubernetes NetworkPolicies select peers by address block, not by host name, and
the addresses behind a SaaS host change. The cluster runs flannel with
kube-router enforcing NetworkPolicies (K3s's default); host-name rules need
either a proxy or a network plugin that resolves names (Cilium's `toFQDNs`),
which is the open cluster-network ADR (TODO §49).

## Options

1. **Egress proxy with NetworkPolicies (proposed).** An HTTP(S) forward proxy in
   its own namespace (Squid, GPL-2.0, or Envoy, Apache-2.0) is the only outside
   destination an environment namespace may reach. Applications use it through
   the standard `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` variables, which onboarding
   sets. The proxy reads each application's declared hosts from the onboarding
   contract (`deployment.egress: ["api.stripe.com", "*.sentry.io"]`), allows
   `CONNECT` to those only, and logs every request (application, host, allowed or
   refused) to `egress-*` indices. TLS is not decrypted: the proxy sees the host
   name of `CONNECT` and SNI, not the content.
   - Works on today's network; no plugin change, so it can ship before the
     expansion.
   - Traffic that ignores proxy variables (raw TCP, some SDKs) is refused by the
     NetworkPolicy, which is the point, but such clients need code changes or an
     explicit rule.
   - Leaves from the proxy's node, or a fixed egress node, so partners can admit
     one or a few addresses.
2. **Cilium with `toFQDNs` policies.** Host names in NetworkPolicies, enforced in
   the kernel for every protocol; Hubble shows flows per service.
   - Needs the cluster-network ADR and a disruptive plugin migration on a live
     cluster; best done with the expansion, not before.
   - No proxy variables in applications.
3. **Report only.** Keep outbound open and record destinations from DNS logs.
   Gives the inventory but blocks nothing.

## Proposed decision

Option 1 now, in stages, and revisit option 2 with the cluster-network ADR:

1. **Report mode.** Deploy the proxy, set the proxy variables in every
   environment, keep outbound open, and log what each application reaches
   through the proxy. `./install.sh --egress-report` proposes each application's
   `egress` entries from 30 days of logs.
2. **Enforce per environment, `prod` first**, once its report is reviewed: the
   environment's NetworkPolicy allows DNS, the platform services it uses and the
   proxy only, and the proxy allows the declared hosts only. A refusal is logged
   with the application's name and shown to its team in Kibana.
3. Declared hosts feed the processing records and the external-services list.

## Consequences

- One more platform service on the request path of every outside call; it runs
  two replicas with a PodDisruptionBudget, and its failure fails outside calls
  closed, which an alert covers.
- Applications that pin certificates or speak non-HTTP protocols to outside hosts
  need a declared exception (a CIDR rule, reviewed) or a change.
- The decision on Squid or Envoy is part of this ADR's approval: Squid is simpler
  to run as a filtering forward proxy; Envoy is already familiar from Traefik's
  ecosystem and exposes Prometheus metrics natively.
